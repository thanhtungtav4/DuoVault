//! Direct app-role statement controls for the same-transaction write fence.
//! No fake durable lifecycle history: raw request/cancel controls roll back.
//! The native transfer regression separately commits the two real operations.
use super::{
    admin,
    space_fixture::{bound_candidate, confirm, confirm_input, issue, new_space},
    store,
};
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

async fn reject(
    result: Result<sqlx::postgres::PgQueryResult, sqlx::Error>,
    conn: &mut PgConnection,
) {
    assert_eq!(
        result
            .unwrap_err()
            .as_database_error()
            .and_then(|e| e.code())
            .as_deref(),
        Some("55000")
    );
    sqlx::raw_sql("ROLLBACK TO SAVEPOINT fence_probe; RELEASE SAVEPOINT fence_probe")
        .execute(conn)
        .await
        .unwrap();
}
async fn save(conn: &mut PgConnection) {
    sqlx::query("SAVEPOINT fence_probe")
        .execute(conn)
        .await
        .unwrap();
}
async fn bump(conn: &mut PgConnection, space: Uuid, manifest_only: bool) {
    assert_eq!(sqlx::query("UPDATE app.spaces SET generation=generation+1,manifest_version=manifest_version+$2,updated_at=date_trunc('second',clock_timestamp()) WHERE space_id=$1")
        .bind(space).bind(i64::from(manifest_only)).execute(conn).await.unwrap().rows_affected(),1);
}
async fn request(
    conn: &mut PgConnection,
    space: Uuid,
    transfer: Uuid,
) -> Result<sqlx::postgres::PgQueryResult, sqlx::Error> {
    // Same exact legal lifecycle statement as the fixture's normal native
    // mutation; journal/audit are deliberately not committed in this raw probe.
    sqlx::query("WITH observed AS (SELECT date_trunc('second',clock_timestamp()) AS at) UPDATE app.space_lifecycles l SET phase_kind='transfer_waiting',transfer_id=$2,transfer_to_member_account_id=member_account_id,transfer_requested_at=observed.at,transfer_origin=NULL,copy_started_at=NULL,required_copy_total_bytes=NULL,last_param_readiness_available_bytes=NULL,last_param_readiness_required_bytes=NULL,generation=generation+1,last_event_at=observed.at,last_operation_id=$3,last_operation_kind='request_transfer',last_operation_actor_account_id=owner_account_id,last_operation_outcome='applied',last_operation_resulting_policy_version=policy_version,last_param_transfer_id=$2,last_param_member_account_id=NULL,last_param_expiry_deadline=NULL,last_param_expiry_behavior=NULL FROM observed WHERE space_id=$1")
        .bind(space).bind(transfer).bind(Uuid::new_v4()).execute(conn).await
}
async fn cancel(
    conn: &mut PgConnection,
    space: Uuid,
    transfer: Uuid,
) -> Result<sqlx::postgres::PgQueryResult, sqlx::Error> {
    sqlx::query("UPDATE app.space_lifecycles SET phase_kind='open',transfer_id=NULL,transfer_to_member_account_id=NULL,transfer_requested_at=NULL,transfer_origin=NULL,copy_started_at=NULL,required_copy_total_bytes=NULL,last_param_readiness_available_bytes=NULL,last_param_readiness_required_bytes=NULL,generation=generation+1,last_event_at=date_trunc('second',clock_timestamp()),last_operation_id=$3,last_operation_kind='cancel_transfer',last_operation_actor_account_id=owner_account_id,last_operation_outcome='applied',last_operation_resulting_policy_version=policy_version,last_param_transfer_id=NULL,last_param_member_account_id=NULL,last_param_expiry_deadline=NULL,last_param_expiry_behavior=NULL WHERE space_id=$1 AND transfer_id=$2")
        .bind(space).bind(transfer).bind(Uuid::new_v4()).execute(conn).await
}
async fn witness_count(conn: &mut PgConnection, space: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM app.space_upload_fence_witnesses WHERE space_id=$1")
        .bind(space)
        .fetch_one(conn)
        .await
        .unwrap()
}
#[tokio::test]
async fn lifecycle_fence_requires_real_head_distinct_one_use_and_cleans_after_commit() {
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let member = bound_candidate(&pg).await;
    let invitation = issue(&pg, owner, space).await;
    pg.consume_fake_invite(member, invitation).await.unwrap();
    confirm(&pg, owner, confirm_input(invitation, member))
        .await
        .unwrap();
    let s = space.as_uuid();
    let t = Uuid::new_v4();
    let mut conn = admin().await;
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    save(&mut tx).await;
    let r = request(&mut tx, s, t).await;
    reject(r, &mut tx).await;
    assert_eq!(witness_count(&mut tx, s).await, 0);
    // A pure manifest advancement creates no authority witness.
    save(&mut tx).await;
    bump(&mut tx, s, true).await;
    assert_eq!(witness_count(&mut tx, s).await, 0);
    let r = request(&mut tx, s, t).await;
    reject(r, &mut tx).await;
    // Subtransaction rollback removes the source row and witness together.
    save(&mut tx).await;
    bump(&mut tx, s, false).await;
    assert_eq!(witness_count(&mut tx, s).await, 1);
    sqlx::raw_sql("ROLLBACK TO SAVEPOINT fence_probe; RELEASE SAVEPOINT fence_probe")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert_eq!(witness_count(&mut tx, s).await, 0);
    bump(&mut tx, s, false).await;
    assert_eq!(witness_count(&mut tx, s).await, 1);
    // Direct role mutation/re-mint of the actual witness is never authorized.
    for query in [
        "UPDATE app.space_upload_fence_witnesses SET consumer='lifecycle' WHERE space_id=$1",
        "DELETE FROM app.space_upload_fence_witnesses WHERE space_id=$1",
        "INSERT INTO app.space_upload_fence_witnesses(space_id,txid,upload_version,head_generation,old_owner,new_owner) SELECT space_id,pg_current_xact_id(),upload_state_version,generation,owner_account_id,owner_account_id FROM app.spaces WHERE space_id=$1",
    ] {
        save(&mut tx).await;
        let r = sqlx::query(query).bind(s).execute(&mut *tx).await;
        reject(r, &mut tx).await;
    }
    assert_eq!(request(&mut tx, s, t).await.unwrap().rows_affected(), 1);
    assert_eq!(witness_count(&mut tx, s).await, 1);
    save(&mut tx).await;
    let r = cancel(&mut tx, s, t).await;
    reject(r, &mut tx).await;
    bump(&mut tx, s, false).await;
    assert_eq!(cancel(&mut tx, s, t).await.unwrap().rows_affected(), 1);
    assert_eq!(witness_count(&mut tx, s).await, 2);
    // Statement-level controls do not fabricate domain journal/audit facts.
    tx.rollback().await.unwrap();
    assert_eq!(witness_count(&mut conn, s).await, 0);
    // An unused legitimate head bump cleans itself even at commit/reconnect.
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    bump(&mut tx, s, false).await;
    assert_eq!(witness_count(&mut tx, s).await, 1);
    tx.commit().await.unwrap();
    drop(conn);
    assert_eq!(witness_count(&mut admin().await, s).await, 0);
}
