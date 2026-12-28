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

async fn reserve_and_fake_verify(
    pg: &duovault_postgres::PgStore,
    actor: duovault_postgres::FixtureVerifiedDevice,
    space: SpaceId,
) -> FixtureReserveUpload {
    use duovault_postgres::FixtureWriteTicket;
    let input = upload(space, 100);
    pg.reserve_fake_space_upload(actor, input.clone())
        .await
        .unwrap();
    let object = input.objects[0];
    let ticket = FixtureWriteTicket {
        ticket_id: Uuid::new_v4(),
        object_id: object.object_id,
        byte_offset: 0,
        byte_count: 100,
        part_index: 0,
        body_digest: object.digest,
    };
    pg.issue_fake_write_ticket(actor, ticket).await.unwrap();
    pg.consume_fake_write_ticket(ticket.ticket_id, ticket.body_digest, ticket.byte_count)
        .await
        .unwrap();
    pg.finish_fake_write_ticket(ticket.ticket_id, ticket.body_digest, ticket.byte_count)
        .await
        .unwrap();
    pg.prepare_fake_object_complete(actor, object.object_id)
        .await
        .unwrap();
    // Independently typed synthetic test receipt; not a claim of real HTTP.
    pg.mark_fake_object_uploaded(actor, object.object_id, object.bytes, object.digest)
        .await
        .unwrap();
    input
}
#[tokio::test]
async fn space_upload_manifest_cas_exact_retry_and_ledger_in_both_orders() {
    use duovault_postgres::{FixtureCommitUpload, FixtureCommitUploadOutcome as C};
    let pg = store().await;
    for first in [0, 1] {
        let (owner, space) = new_space(&pg).await;
        let inputs = [
            reserve_and_fake_verify(&pg, owner, space).await,
            reserve_and_fake_verify(&pg, owner, space).await,
        ];
        let commits = inputs.each_ref().map(|u| FixtureCommitUpload {
            space_id: space,
            upload_id: u.upload_id,
            operation_id: UploadOperationId::new(),
        });
        use sqlx::Connection;
        let mut conn = admin().await;
        let mut blocker = conn.begin().await.unwrap();
        sqlx::query(
            "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
        )
        .bind(owner.expected.account_id.as_uuid())
        .execute(&mut *blocker)
        .await
        .unwrap();
        let launch = |n: usize| {
            let pg = pg.clone();
            let input = commits[n];
            tokio::spawn(async move { pg.commit_fake_space_upload(owner, input).await })
        };
        let win = launch(first);
        super::space_fixture::wait_registry_queue(1).await;
        let lose = launch(1 - first);
        super::space_fixture::wait_registry_queue(2).await;
        blocker.commit().await.unwrap();
        assert_eq!(win.await.unwrap().unwrap(), C::Committed);
        assert!(lose.await.unwrap().is_err());
        assert_eq!(
            pg.commit_fake_space_upload(owner, commits[first])
                .await
                .unwrap(),
            C::AlreadyCommitted
        );
        let state:(i64,i64,i64,i64)=sqlx::query_as("SELECT s.manifest_version,(SELECT count(*) FROM app.space_upload_object_registry WHERE space_id=$1 AND state='committed'),(SELECT count(*) FROM app.space_item_deletions WHERE space_id=$1 AND state='present'),(SELECT count(*) FROM app.space_audit_log_entries WHERE space_id=$1 AND kind='item_added') FROM app.spaces s WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
        assert_eq!(state, (2, 1, 1, 1));
        let quota:(i64,i64)=sqlx::query_as("SELECT COALESCE(sum(bytes) FILTER(WHERE state='used'),0)::bigint,COALESCE(sum(bytes) FILTER(WHERE state='reserved'),0)::bigint FROM app.account_quota_ledger_entries WHERE account_id=$1").bind(owner.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
        assert_eq!(quota, (100, 100));
        // Later unrelated reservation rehydrates the actual previous upload
        // refs/audit and binds to the new manifest fence.
        assert_eq!(
            pg.reserve_fake_space_upload(owner, upload(space, 50))
                .await
                .unwrap(),
            O::Reserved
        );
    }
}

#[tokio::test]
async fn space_upload_revoke_member_vs_commit_both_commit_orders() {
    use super::space_fixture::{
        confirm, confirm_input, create_input, issue, seed_actor, wait_registry_queue,
    };
    use duovault_domain::{
        ids::{LifecycleOperationId, MembershipOperationId, SensitiveOperationId},
        invite::UnixSeconds,
        lease::{AccessMode, PolicyVersion},
        permission::MemberPermissions,
        sensitive_action::{
            GrantSessionBinding, ReauthenticationMethod, SensitiveAction, VerifiedReauthentication,
        },
        space::Epoch,
        space_config::{SpaceConfig, UnknownDevicePolicy},
    };
    use duovault_postgres::{
        FixtureCommitUpload, FixtureCommitUploadOutcome as C, FixtureInviteOutcome,
        FixtureMemberDeparture, fixture_departure_binding,
    };
    use sqlx::Connection;
    let pg = store().await;
    for revoke_first in [true, false] {
        let (owner, cloud) = seed_actor(&pg).await;
        pg.bind_fake_verified_device(owner).await.unwrap();
        let mut created = create_input(cloud);
        created.config = SpaceConfig::new(
            MemberPermissions {
                can_view: true,
                can_add: true,
                can_delete_own_items: false,
                can_delete_space: false,
            },
            AccessMode::Free,
            None,
            true,
            false,
            UnknownDevicePolicy::Block,
        )
        .unwrap();
        pg.create_fake_space(owner, created).await.unwrap();
        let space = created.space_id;
        let member = bound_candidate(&pg).await;
        let proof = issue(&pg, owner, space).await;
        assert_eq!(
            pg.consume_fake_invite(member, proof).await.unwrap(),
            FixtureInviteOutcome::Pending
        );
        confirm(&pg, owner, confirm_input(proof, member))
            .await
            .unwrap();
        let upload = reserve_and_fake_verify(&pg, member, space).await;
        let commit = FixtureCommitUpload {
            space_id: space,
            upload_id: upload.upload_id,
            operation_id: UploadOperationId::new(),
        };
        let departure = FixtureMemberDeparture {
            space,
            owner: owner.expected.account_id,
            member: member.expected.account_id,
            membership_operation: MembershipOperationId::new(),
            lifecycle_operation: LifecycleOperationId::new(),
            epoch: Epoch::from_raw(1).unwrap(),
            policy_version: PolicyVersion::new(2),
        };
        let at = UnixSeconds::new(super::now());
        let grant = || {
            VerifiedReauthentication::from_server_verification_with_binding_and_session(
                owner.expected.account_id,
                Some(owner.device_id),
                SensitiveOperationId::from_uuid(departure.membership_operation.as_uuid()).unwrap(),
                SensitiveAction::RevokeMember {
                    space,
                    member: departure.member,
                },
                ReauthenticationMethod::VaultPassword,
                at,
                UnixSeconds::new(at.get() + 60),
                fixture_departure_binding(owner, departure, true),
                GrantSessionBinding::from_server_session(owner.session_id).unwrap(),
            )
        };
        let mut conn = admin().await;
        let mut blocker = conn.begin().await.unwrap();
        let common = owner
            .expected
            .account_id
            .as_uuid()
            .min(member.expected.account_id.as_uuid());
        sqlx::query(
            "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
        )
        .bind(common)
        .execute(&mut *blocker)
        .await
        .unwrap();
        let launch_revoke = || {
            let pg = pg.clone();
            let grant = grant();
            tokio::spawn(async move {
                pg.depart_fake_space_member(owner, departure, Some(grant))
                    .await
            })
        };
        let launch_commit = || {
            let pg = pg.clone();
            tokio::spawn(async move { pg.commit_fake_space_upload(member, commit).await })
        };
        let (a, b) = if revoke_first {
            let a = launch_revoke();
            wait_registry_queue(1).await;
            let b = launch_commit();
            wait_registry_queue(2).await;
            (a, b)
        } else {
            let b = launch_commit();
            wait_registry_queue(1).await;
            let a = launch_revoke();
            wait_registry_queue(2).await;
            (a, b)
        };
        blocker.commit().await.unwrap();
        a.await.unwrap().unwrap();
        let result = b.await.unwrap();
        if revoke_first {
            assert!(result.is_err())
        } else {
            assert_eq!(result.unwrap(), C::Committed)
        }
        let state:(Option<Uuid>,String,String,i64)=sqlx::query_as("SELECT m.current_account_id,u.state,o.state,s.manifest_version FROM app.space_memberships m JOIN app.spaces s USING(space_id) JOIN app.space_item_uploads u USING(space_id) JOIN app.space_upload_object_registry o USING(upload_id) WHERE u.upload_id=$1").bind(upload.upload_id.as_uuid()).fetch_one(&mut conn).await.unwrap();
        assert_eq!(
            state,
            if revoke_first {
                (None, "reserved".into(), "uploaded".into(), 1)
            } else {
                (None, "committed".into(), "committed".into(), 2)
            }
        );
        assert!(pg.list_fake_spaces(member).await.unwrap().is_empty());
    }
}
