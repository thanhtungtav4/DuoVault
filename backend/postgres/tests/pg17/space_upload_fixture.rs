use super::{
    admin,
    space_fixture::{bound_candidate, new_space},
    store,
};
use duovault_domain::{
    cto_policy::FREE_STORAGE_BYTES,
    ids::{ItemId, SpaceId, UploadId, UploadOperationId},
    upload::UploadObjectKind,
};
use duovault_postgres::{
    FixtureReserveUpload, FixtureReserveUploadOutcome as O, FixtureUploadObject,
};
use uuid::Uuid;
fn upload(space: SpaceId, bytes: u64) -> FixtureReserveUpload {
    FixtureReserveUpload {
        space_id: space,
        upload_id: UploadId::new(),
        item_id: ItemId::new(),
        reserve_operation: UploadOperationId::new(),
        objects: vec![FixtureUploadObject {
            object_id: Uuid::new_v4(),
            kind: UploadObjectKind::Original,
            bytes,
            digest: [42; 32],
        }],
    }
}
#[tokio::test]
async fn space_upload_reserve_domain_quota_registry_exact_retry() {
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let other = bound_candidate(&pg).await;
    let input = upload(space, 100);
    assert!(
        pg.reserve_fake_space_upload(other, input.clone())
            .await
            .is_err()
    );
    assert_eq!(
        pg.reserve_fake_space_upload(owner, input.clone())
            .await
            .unwrap(),
        O::Reserved
    );
    assert_eq!(
        pg.reserve_fake_space_upload(owner, input.clone())
            .await
            .unwrap(),
        O::AlreadyReserved
    );
    let mut mismatch = input.clone();
    mismatch.objects[0].digest = [43; 32];
    assert!(pg.reserve_fake_space_upload(owner, mismatch).await.is_err());
    let mut conn = admin().await;
    let state:(String,String,i64,i64,i64)=sqlx::query_as("SELECT u.state,o.state,o.ciphertext_size,q.bytes::bigint,l.next_sequence FROM app.space_item_uploads u JOIN app.space_upload_object_registry o USING(upload_id) JOIN app.account_quota_ledger_entries q ON q.upload_id=u.upload_id JOIN app.space_operation_ledgers l ON l.space_id=u.space_id WHERE u.upload_id=$1")
        .bind(input.upload_id.as_uuid()).fetch_one(&mut conn).await.unwrap();
    assert_eq!(state, ("reserved".into(), "pending".into(), 100, 100, 4));
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM app.space_upload_operation_refs WHERE space_id=$1",
    )
    .bind(space.as_uuid())
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert_eq!(count, 1);
    // App fixture cannot publish without provider completion; worker does
    // not have registry or ticket credentials.
    use sqlx::Connection;
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(sqlx::query("UPDATE app.space_upload_object_registry SET state='committed',generation=generation+1,committed_at=clock_timestamp(),updated_at=clock_timestamp() WHERE upload_id=$1").bind(input.upload_id.as_uuid()).execute(&mut *tx).await.is_err());
    tx.rollback().await.unwrap();
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_worker")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(
        sqlx::query("SELECT * FROM app.space_upload_object_registry")
            .execute(&mut *tx)
            .await
            .is_err()
    );
    tx.rollback().await.unwrap();
}
#[tokio::test]
async fn space_upload_competing_quota_never_exceeds_free() {
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let a = upload(space, FREE_STORAGE_BYTES - 1);
    let b = upload(space, FREE_STORAGE_BYTES - 1);
    let (one, two) = tokio::join!(
        pg.reserve_fake_space_upload(owner, a),
        pg.reserve_fake_space_upload(owner, b)
    );
    assert_ne!(one.is_ok(), two.is_ok());
    let sum:i64=sqlx::query_scalar("SELECT sum(bytes)::bigint FROM app.account_quota_ledger_entries WHERE account_id=$1 AND state='reserved'").bind(owner.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(sum, i64::try_from(FREE_STORAGE_BYTES - 1).unwrap());
}

#[tokio::test]
async fn space_upload_write_parts_single_use_and_complete_only_full_bundle() {
    use duovault_postgres::FixtureWriteTicket;
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let input = upload(space, 100);
    let object = input.objects[0].object_id;
    pg.reserve_fake_space_upload(owner, input).await.unwrap();
    let first = FixtureWriteTicket {
        ticket_id: Uuid::new_v4(),
        object_id: object,
        part_index: 0,
        byte_offset: 0,
        byte_count: 40,
        body_digest: [1; 32],
    };
    let second = FixtureWriteTicket {
        ticket_id: Uuid::new_v4(),
        object_id: object,
        part_index: 1,
        byte_offset: 40,
        byte_count: 60,
        body_digest: [2; 32],
    };
    assert!(
        pg.issue_fake_write_ticket(bound_candidate(&pg).await, first)
            .await
            .is_err()
    );
    pg.issue_fake_write_ticket(owner, first).await.unwrap();
    assert!(
        pg.issue_fake_write_ticket(
            owner,
            FixtureWriteTicket {
                ticket_id: Uuid::new_v4(),
                part_index: 1,
                byte_offset: 20,
                ..first
            }
        )
        .await
        .is_err()
    );
    assert!(
        pg.consume_fake_write_ticket(first.ticket_id, [9; 32], 40)
            .await
            .is_err()
    );
    let (a, b) = tokio::join!(
        pg.consume_fake_write_ticket(first.ticket_id, first.body_digest, first.byte_count),
        pg.consume_fake_write_ticket(first.ticket_id, first.body_digest, first.byte_count)
    );
    assert_ne!(a.is_ok(), b.is_ok());
    pg.finish_fake_write_ticket(first.ticket_id, first.body_digest, first.byte_count)
        .await
        .unwrap();
    assert!(
        pg.finish_fake_write_ticket(first.ticket_id, first.body_digest, first.byte_count)
            .await
            .is_err()
    );
    assert!(
        pg.prepare_fake_object_complete(owner, object)
            .await
            .is_err()
    );
    pg.issue_fake_write_ticket(owner, second).await.unwrap();
    pg.consume_fake_write_ticket(second.ticket_id, second.body_digest, second.byte_count)
        .await
        .unwrap();
    pg.finish_fake_write_ticket(second.ticket_id, second.body_digest, second.byte_count)
        .await
        .unwrap();
    let complete = pg
        .prepare_fake_object_complete(owner, object)
        .await
        .unwrap();
    assert_eq!(
        (
            complete.part_count,
            complete.ciphertext_size,
            complete.ciphertext_digest
        ),
        (2, 100, [42; 32])
    );
    assert!(
        pg.mark_fake_object_uploaded(owner, object, 101, [42; 32])
            .await
            .is_err()
    );
    assert!(
        pg.mark_fake_object_uploaded(owner, object, 100, [43; 32])
            .await
            .is_err()
    );
    // Test-only provider receipt. Actual TCP proof is exercised separately.
    pg.mark_fake_object_uploaded(owner, object, 100, [42; 32])
        .await
        .unwrap();
    let state: String =
        sqlx::query_scalar("SELECT state FROM app.space_upload_object_registry WHERE object_id=$1")
            .bind(object)
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    assert_eq!(state, "uploaded");
}
