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
pub(super) fn upload(space: SpaceId, bytes: u64) -> FixtureReserveUpload {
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
// A genuine app-role nonmanifest head transition (no trigger bypass).
// Separate native revoke tests exercise the full domain security lock.
async fn nonmanifest_head(space: SpaceId) {
    use sqlx::Connection;
    let mut c = admin().await;
    let mut tx = c.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE app.spaces SET generation=generation+1,updated_at=date_trunc('second',clock_timestamp()) WHERE space_id=$1").bind(space.as_uuid()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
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
    let before: String = sqlx::query_scalar(
        "SELECT md5(to_jsonb(t)::text) FROM app.space_fixture_write_tickets t WHERE ticket_id=$1",
    )
    .bind(first.ticket_id)
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    pg.finish_fake_write_ticket(first.ticket_id, first.body_digest, first.byte_count)
        .await
        .unwrap();
    assert!(
        pg.finish_fake_write_ticket(first.ticket_id, [99; 32], first.byte_count)
            .await
            .is_err()
    );
    assert!(
        pg.finish_fake_write_ticket(first.ticket_id, first.body_digest, first.byte_count + 1)
            .await
            .is_err()
    );
    let after: String = sqlx::query_scalar(
        "SELECT md5(to_jsonb(t)::text) FROM app.space_fixture_write_tickets t WHERE ticket_id=$1",
    )
    .bind(first.ticket_id)
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert_eq!(before, after);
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

pub(super) async fn reserve_and_fake_verify(
    pg: &duovault_postgres::PgStore,
    actor: duovault_postgres::FixtureVerifiedDevice,
    space: SpaceId,
) -> FixtureReserveUpload {
    reserve_and_fake_verify_bytes(pg, actor, space, 100).await
}

/// Fake provider evidence only: partition metadata into legal 64 MiB tickets,
/// never generate or send a large ciphertext payload.
pub(super) async fn reserve_and_fake_verify_bytes(
    pg: &duovault_postgres::PgStore,
    actor: duovault_postgres::FixtureVerifiedDevice,
    space: SpaceId,
    bytes: u64,
) -> FixtureReserveUpload {
    use duovault_postgres::FixtureWriteTicket;
    let input = upload(space, bytes);
    pg.reserve_fake_space_upload(actor, input.clone())
        .await
        .unwrap();
    let object = input.objects[0];
    let mut offset = 0;
    let mut index = 0;
    while offset < bytes {
        let count = (bytes - offset).min(64 * 1024 * 1024);
        let ticket = FixtureWriteTicket {
            ticket_id: Uuid::new_v4(),
            object_id: object.object_id,
            byte_offset: offset,
            byte_count: count,
            part_index: index,
            body_digest: object.digest,
        };
        pg.issue_fake_write_ticket(actor, ticket).await.unwrap();
        pg.consume_fake_write_ticket(ticket.ticket_id, ticket.body_digest, ticket.byte_count)
            .await
            .unwrap();
        pg.finish_fake_write_ticket(ticket.ticket_id, ticket.body_digest, ticket.byte_count)
            .await
            .unwrap();
        offset += count;
        index += 1;
    }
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
            tokio::spawn(async move { pg.commit_fake_space_upload(owner, input, 1).await })
        };
        let win = launch(first);
        super::space_fixture::wait_registry_queue(1).await;
        let lose = launch(1 - first);
        super::space_fixture::wait_registry_queue(2).await;
        blocker.commit().await.unwrap();
        assert_eq!(win.await.unwrap().unwrap(), C::Committed);
        assert!(lose.await.unwrap().is_err());
        assert_eq!(
            pg.commit_fake_space_upload(owner, commits[first], 1)
                .await
                .unwrap(),
            C::AlreadyCommitted
        );
        let state:(i64,i64,i64,i64)=sqlx::query_as("SELECT s.manifest_version,(SELECT count(*) FROM app.space_upload_object_registry WHERE space_id=$1 AND state='committed'),(SELECT count(*) FROM app.space_item_deletions WHERE space_id=$1 AND state='present'),(SELECT count(*) FROM app.space_audit_log_entries WHERE space_id=$1 AND kind='item_added') FROM app.spaces s WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
        assert_eq!(state, (2, 1, 1, 1));
        let quota:(i64,i64)=sqlx::query_as("SELECT COALESCE(sum(bytes) FILTER(WHERE state='used'),0)::bigint,COALESCE(sum(bytes) FILTER(WHERE state='reserved'),0)::bigint FROM app.account_quota_ledger_entries WHERE account_id=$1").bind(owner.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
        assert_eq!(quota, (100, 100));
        // A manifest CAS loser still holds its own verified bytes, not an orphan.
        assert!(
            pg.scan_fake_upload_orphans(Some(space))
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            pg.commit_fake_space_upload(
                owner,
                commits[1 - first],
                pg.fake_upload_manifest_version(owner, inputs[1 - first].objects[0].object_id)
                    .await
                    .unwrap()
            )
            .await
            .unwrap(),
            C::Committed
        );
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
            tokio::spawn(async move { pg.commit_fake_space_upload(member, commit, 1).await })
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

#[tokio::test]
async fn stale_orphan_claim_holds_quota_until_every_exact_provider_absence() {
    use duovault_postgres::FixtureCommitUpload;
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let winner = reserve_and_fake_verify(&pg, owner, space).await;
    let mut stale = upload(space, 100);
    stale.objects.push(FixtureUploadObject {
        object_id: Uuid::new_v4(),
        kind: UploadObjectKind::Preview,
        bytes: 20,
        digest: [25; 32],
    });
    pg.reserve_fake_space_upload(owner, stale.clone())
        .await
        .unwrap();
    let claim = FixtureCommitUpload {
        space_id: space,
        upload_id: stale.upload_id,
        operation_id: UploadOperationId::new(),
    };
    assert!(
        pg.claim_fake_upload_cleanup(claim)
            .await
            .unwrap()
            .is_empty()
    );
    let committed = FixtureCommitUpload {
        space_id: space,
        upload_id: winner.upload_id,
        operation_id: UploadOperationId::new(),
    };
    pg.commit_fake_space_upload(owner, committed, 1)
        .await
        .unwrap();
    assert!(
        pg.claim_fake_upload_cleanup(committed)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        pg.claim_fake_upload_cleanup(claim)
            .await
            .unwrap()
            .is_empty()
    );
    nonmanifest_head(space).await;
    let claims = pg.claim_fake_upload_cleanup(claim).await.unwrap();
    assert_eq!(claims.len(), 2);
    let same = pg.claim_fake_upload_cleanup(claim).await.unwrap();
    assert!(claims == same);
    let mut conn = admin().await;
    async fn states(conn: &mut sqlx::PgConnection, uid: UploadId) -> (String, String, i64) {
        sqlx::query_as("SELECT u.state,q.state,count(*) FILTER(WHERE o.state='purged') FROM app.space_item_uploads u JOIN app.account_quota_ledger_entries q ON q.upload_id=u.upload_id JOIN app.space_upload_object_registry o ON o.upload_id=u.upload_id WHERE u.upload_id=$1 GROUP BY u.state,q.state")
            .bind(uid.as_uuid()).fetch_one(conn).await.unwrap()
    }
    assert_eq!(
        states(&mut conn, stale.upload_id).await,
        ("cleanup_pending".into(), "reserved".into(), 0)
    );
    let close = FixtureCommitUpload {
        operation_id: UploadOperationId::new(),
        ..claim
    };
    assert!(pg.close_fake_upload_cleanup(close).await.is_err());
    let mut wrong = claims[0];
    wrong.claim_id = Uuid::new_v4();
    assert!(pg.mark_fake_orphan_purged(claim, wrong).await.is_err());
    // Native facade tests inject absence at its trusted internal boundary;
    // actual provider delete+HEAD must be exercised separately over TCP.
    pg.mark_fake_orphan_purged(claim, claims[0]).await.unwrap();
    pg.mark_fake_orphan_purged(claim, claims[0]).await.unwrap();
    assert!(pg.close_fake_upload_cleanup(close).await.is_err());
    assert_eq!(
        states(&mut conn, stale.upload_id).await,
        ("cleanup_pending".into(), "reserved".into(), 1)
    );
    pg.mark_fake_orphan_purged(claim, claims[1]).await.unwrap();
    pg.close_fake_upload_cleanup(close).await.unwrap();
    pg.close_fake_upload_cleanup(close).await.unwrap();
    assert_eq!(
        states(&mut conn, stale.upload_id).await,
        ("closed".into(), "released".into(), 2)
    );
    assert_eq!(
        states(&mut conn, winner.upload_id).await,
        ("committed".into(), "used".into(), 0)
    );
    let (released,refs):(i64,i64)=sqlx::query_as("SELECT release_writes,(SELECT count(*) FROM app.space_upload_operation_refs WHERE upload_id=$2) FROM app.account_quota_ledgers WHERE account_id=$1").bind(owner.expected.account_id.as_uuid()).bind(stale.upload_id.as_uuid()).fetch_one(&mut conn).await.unwrap();
    assert_eq!((released, refs), (1, 3));
    let mut reused = upload(space, 100);
    reused.objects[0].object_id = claims[0].object_id;
    assert!(pg.reserve_fake_space_upload(owner, reused).await.is_err());
}

fn single_byte_ticket(object: Uuid, index: u32) -> duovault_postgres::FixtureWriteTicket {
    duovault_postgres::FixtureWriteTicket {
        ticket_id: Uuid::new_v4(),
        object_id: object,
        part_index: index,
        byte_offset: u64::from(index),
        byte_count: 1,
        body_digest: [42; 32],
    }
}

#[tokio::test]
async fn write_ticket_four_per_device_twenty_per_account_atomic() {
    use super::space_fixture::{
        add_secondary, confirm, confirm_input, create_input, issue, seed_actor,
    };
    use duovault_domain::{
        lease::AccessMode,
        permission::MemberPermissions,
        space_config::{SpaceConfig, UnknownDevicePolicy},
    };
    use sqlx::Connection;
    let pg = store().await;
    let (mut owner, space) = new_space(&pg).await;
    let secondary = add_secondary(&pg, &mut owner).await;
    let mut spaces = vec![space];
    for _ in 0..3 {
        let (other, cloud) = seed_actor(&pg).await;
        pg.bind_fake_verified_device(other).await.unwrap();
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
        pg.create_fake_space(other, created).await.unwrap();
        let invite = issue(&pg, other, created.space_id).await;
        pg.consume_fake_invite(owner, invite).await.unwrap();
        confirm(&pg, other, confirm_input(invite, owner))
            .await
            .unwrap();
        spaces.push(created.space_id);
    }
    // Secondary device cannot add bytes. Existing signed READ ledger rows
    // are independently consumed by its read workflow; plant valid rows
    // under normal app-role triggers, not by disabling any guard.
    let mut admin = admin().await;
    let at = super::now();
    let account = owner.expected.account_id.as_uuid();
    let device = secondary.device_id.as_uuid();
    let mut tx = admin.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO app.account_access_tickets(account_id,generation,next_sequence,created_at,last_event_at,policy_ttl_secs,policy_max_range_bytes,policy_max_outstanding_per_device_space,policy_max_outstanding_per_account,policy_max_issued_per_minute,policy_post_revocation_max_bytes_per_device_space,policy_post_revocation_max_bytes_per_account) VALUES($1,1,1,to_timestamp($2),to_timestamp($2),90,67108864,4,20,60,268435456,1342177280)").bind(account).bind(at).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let mut seq = 1_i64;
    for (space, count) in [(spaces[0], 4), (spaces[1], 1)] {
        let lease = Uuid::new_v4();
        let session = Uuid::new_v4();
        let live:(i64,i64,i64,i64,i64)=sqlx::query_as("SELECT epoch,policy_version,membership_version,manifest_version,generation FROM app.spaces WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut admin).await.unwrap();
        let mut tx = admin.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE duetvault_app")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("INSERT INTO app.leases(lease_id,session_id,space_id,account_id,device_id,generation,state,access_mode,issued_at,expires_at,renew_after,absolute_deadline,epoch,policy_version,created_at,updated_at) VALUES($1,$2,$3,$4,$5,1,'active','free',to_timestamp($6),to_timestamp($6+300),to_timestamp($6+150),to_timestamp($6+300),$7,$8,to_timestamp($6),to_timestamp($6))").bind(lease).bind(session).bind(space.as_uuid()).bind(account).bind(device).bind(at).bind(live.0).bind(live.1).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO app.lease_lineage(session_id,lease_id,lineage_position,created_at) VALUES($1,$2,1,to_timestamp($3))").bind(session).bind(lease).bind(at).execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
        for _ in 0..count {
            let ticket = Uuid::new_v4();
            let op = Uuid::new_v4();
            let mut tx = admin.begin().await.unwrap();
            sqlx::query("SET LOCAL ROLE duetvault_app")
                .execute(&mut *tx)
                .await
                .unwrap();
            let at: i64 =
                sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                    .fetch_one(&mut *tx)
                    .await
                    .unwrap();
            sqlx::query("UPDATE app.account_access_tickets SET generation=generation+1,next_sequence=next_sequence+1,last_event_at=to_timestamp($2),last_mutation_kind='issue',last_mutation_operation_id=$3,last_mutation_sequence=$4,last_mutation_ticket_id=$5 WHERE account_id=$1").bind(account).bind(at).bind(op).bind(seq).bind(ticket).execute(&mut *tx).await.unwrap();
            sqlx::query("INSERT INTO app.account_access_ticket_entries(account_id,sequence,ticket_id,device_id,lease_id,space_id,item_id,object_kind,object_version,ciphertext_digest,object_ciphertext_size,operation_kind,purpose_kind,range_start,range_len,audience_digest,fence_epoch,fence_policy_version,fence_membership_version,fence_manifest_version,fence_state_version,issued_at,expires_at,state_kind,issue_operation_id) VALUES($1,$2,$3,$4,$5,$6,$7,'original',1,$8,1024,'read','interactive',0,100,$8,$9,$10,$11,$12,$13,to_timestamp($14),to_timestamp($14+90),'issued',$15)").bind(account).bind(seq).bind(ticket).bind(device).bind(lease).bind(space.as_uuid()).bind(Uuid::new_v4()).bind([42_u8;32].as_slice()).bind(live.0).bind(live.1).bind(live.2).bind(live.3).bind(live.4).bind(at).bind(op).execute(&mut *tx).await.unwrap();
            sqlx::query(
                "INSERT INTO app.account_access_ticket_refs(account_id,ticket_id) VALUES($1,$2)",
            )
            .bind(account)
            .bind(ticket)
            .execute(&mut *tx)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO app.account_access_ticket_refs(account_id,operation_id) VALUES($1,$2)",
            )
            .bind(account)
            .bind(op)
            .execute(&mut *tx)
            .await
            .unwrap();
            tx.commit().await.unwrap();
            seq += 1;
        }
    }
    let mut extra = None;
    for (index, space) in spaces.into_iter().enumerate() {
        let r = upload(space, 5);
        let object = r.objects[0].object_id;
        pg.reserve_fake_space_upload(owner, r).await.unwrap();
        let count = if index == 3 { 3 } else { 4 };
        for part in 0..count {
            pg.issue_fake_write_ticket(owner, single_byte_ticket(object, part))
                .await
                .unwrap();
        }
        if count == 4 {
            assert!(
                pg.issue_fake_write_ticket(owner, single_byte_ticket(object, 4))
                    .await
                    .is_err()
            );
        } else {
            extra = Some(single_byte_ticket(object, 3));
        }
    }
    // 15 fixture writes + 5 issued signed reads. The 21st outstanding
    // account ticket is denied even though its own device+Space has only 3.
    assert!(
        pg.issue_fake_write_ticket(owner, extra.unwrap())
            .await
            .is_err()
    );
    let count:i64=sqlx::query_scalar("SELECT count(*) FROM app.space_fixture_write_tickets WHERE account_id=$1 AND state='issued'").bind(owner.expected.account_id.as_uuid()).fetch_one(&mut admin).await.unwrap();
    assert_eq!(count, 15);
}

#[tokio::test]
async fn write_ticket_sixty_issuances_per_window_counts_finished() {
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let r = upload(space, 61);
    let object = r.objects[0].object_id;
    pg.reserve_fake_space_upload(owner, r).await.unwrap();
    for index in 0..60 {
        let t = single_byte_ticket(object, index);
        pg.issue_fake_write_ticket(owner, t).await.unwrap();
        pg.consume_fake_write_ticket(t.ticket_id, t.body_digest, 1)
            .await
            .unwrap();
        pg.finish_fake_write_ticket(t.ticket_id, t.body_digest, 1)
            .await
            .unwrap();
    }
    assert!(
        pg.issue_fake_write_ticket(owner, single_byte_ticket(object, 60))
            .await
            .is_err()
    );
    let (count,finished):(i64,i64)=sqlx::query_as("SELECT count(*),count(*) FILTER(WHERE state='finished') FROM app.space_fixture_write_tickets WHERE account_id=$1").bind(owner.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!((count, finished), (60, 60));
}

#[tokio::test]
async fn upload_commit_device_revoke_both_orders_and_late_finish_denied() {
    use super::space_fixture::{add_secondary, device_reauth, wait_registry_queue};
    use duovault_domain::ids::DeviceOperationId;
    use duovault_postgres::{
        FixtureCommitUpload, FixtureCommitUploadOutcome as C, FixtureDeviceMutation,
    };
    use sqlx::Connection;
    let pg = store().await;
    for revoke_first in [true, false] {
        let (mut owner, space) = new_space(&pg).await;
        let secondary = add_secondary(&pg, &mut owner).await;
        let ready = reserve_and_fake_verify(&pg, owner, space).await;
        let partial = upload(space, 10);
        let object = partial.objects[0].object_id;
        pg.reserve_fake_space_upload(owner, partial).await.unwrap();
        let ticket = single_byte_ticket(object, 0);
        pg.issue_fake_write_ticket(owner, ticket).await.unwrap();
        pg.consume_fake_write_ticket(ticket.ticket_id, ticket.body_digest, 1)
            .await
            .unwrap();
        let commit = FixtureCommitUpload {
            space_id: space,
            upload_id: ready.upload_id,
            operation_id: UploadOperationId::new(),
        };
        let op = DeviceOperationId::new();
        let mut conn = admin().await;
        let mut blocker = conn.begin().await.unwrap();
        sqlx::query(
            "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
        )
        .bind(owner.expected.account_id.as_uuid())
        .execute(&mut *blocker)
        .await
        .unwrap();
        let launch_revoke = || {
            let pg = pg.clone();
            tokio::spawn(async move {
                pg.revoke_fake_device(
                    owner,
                    secondary.device_id,
                    op,
                    device_reauth(owner, op, secondary.device_id, false),
                )
                .await
            })
        };
        let launch_commit = || {
            let pg = pg.clone();
            tokio::spawn(async move { pg.commit_fake_space_upload(owner, commit, 1).await })
        };
        let (revoke, publication) = if revoke_first {
            let r = launch_revoke();
            wait_registry_queue(1).await;
            let c = launch_commit();
            wait_registry_queue(2).await;
            (r, c)
        } else {
            let c = launch_commit();
            wait_registry_queue(1).await;
            let r = launch_revoke();
            wait_registry_queue(2).await;
            (r, c)
        };
        blocker.commit().await.unwrap();
        assert_eq!(
            revoke.await.unwrap().unwrap(),
            FixtureDeviceMutation::Applied
        );
        let result = publication.await.unwrap();
        if revoke_first {
            assert!(result.is_err());
        } else {
            assert_eq!(result.unwrap(), C::Committed);
        }
        assert!(
            pg.finish_fake_write_ticket(ticket.ticket_id, ticket.body_digest, 1)
                .await
                .is_err()
        );
        let state:(bool,String,String)=sqlx::query_as("SELECT l.security_lock,u.state,o.state FROM app.space_item_uploads u JOIN app.space_upload_object_registry o USING(upload_id) JOIN app.space_lifecycles l ON l.space_id=u.space_id WHERE u.upload_id=$1").bind(ready.upload_id.as_uuid()).fetch_one(&mut conn).await.unwrap();
        assert_eq!(
            state,
            if revoke_first {
                (true, "reserved".into(), "uploaded".into())
            } else {
                (true, "committed".into(), "committed".into())
            }
        );
    }
}

#[tokio::test]
async fn logout_rejects_consume_finish_and_publication_without_refund() {
    use duovault_postgres::FixtureCommitUpload;
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let ready = reserve_and_fake_verify(&pg, owner, space).await;
    let partial = upload(space, 10);
    let object = partial.objects[0].object_id;
    pg.reserve_fake_space_upload(owner, partial).await.unwrap();
    let in_flight = single_byte_ticket(object, 0);
    let issued = single_byte_ticket(object, 1);
    pg.issue_fake_write_ticket(owner, in_flight).await.unwrap();
    pg.issue_fake_write_ticket(owner, issued).await.unwrap();
    pg.consume_fake_write_ticket(in_flight.ticket_id, in_flight.body_digest, 1)
        .await
        .unwrap();
    let tag: Vec<u8> =
        sqlx::query_scalar("SELECT token_tag FROM app.account_auth_sessions WHERE session_id=$1")
            .bind(owner.session_id)
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    pg.logout_otp_session(tag.try_into().unwrap(), 1)
        .await
        .unwrap();
    assert!(
        pg.consume_fake_write_ticket(issued.ticket_id, issued.body_digest, 1)
            .await
            .is_err()
    );
    assert!(
        pg.finish_fake_write_ticket(in_flight.ticket_id, in_flight.body_digest, 1)
            .await
            .is_err()
    );
    assert!(
        pg.commit_fake_space_upload(
            owner,
            FixtureCommitUpload {
                space_id: space,
                upload_id: ready.upload_id,
                operation_id: UploadOperationId::new()
            },
            1
        )
        .await
        .is_err()
    );
    let counts:(i64,i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM app.space_fixture_write_tickets WHERE object_id=$1 AND state='issued'),(SELECT count(*) FROM app.space_fixture_write_tickets WHERE object_id=$1 AND state='in_flight'),(SELECT count(*) FROM app.account_quota_ledger_entries WHERE account_id=$2 AND state='reserved')").bind(object).bind(owner.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(counts, (1, 1, 2));
}

#[tokio::test]
async fn expired_reserved_upload_claims_empty_provider_objects_and_releases_only_after_purge() {
    use duovault_postgres::FixtureCommitUpload;
    use sqlx::Connection;
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let input = upload(space, 15);
    let uid = input.upload_id.as_uuid();
    pg.reserve_fake_space_upload(owner, input.clone())
        .await
        .unwrap();
    let mut conn = admin().await;
    // Test-only historical clock plant: cannot wait real 24h here. Keep the
    // immutable upload, quota and registry timestamps matched exactly.
    let mut tx = conn.begin().await.unwrap();
    for table in [
        "space_item_uploads",
        "account_quota_ledger_entries",
        "account_quota_ledgers",
        "space_upload_object_registry",
    ] {
        sqlx::query(&format!("ALTER TABLE app.{table} DISABLE TRIGGER USER"))
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    let at = super::now() - 1;
    sqlx::query("UPDATE app.space_item_uploads SET reserved_at=to_timestamp($2-86400),deadline_at=to_timestamp($2),last_event_at=to_timestamp($2-86400) WHERE upload_id=$1").bind(uid).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE app.account_quota_ledger_entries SET reserved_at=to_timestamp($2-86400),deadline_at=to_timestamp($2) WHERE upload_id=$1").bind(uid).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE app.account_quota_ledgers SET created_at=to_timestamp($2-86400),last_operation_at=to_timestamp($2-86400),last_occurred_at=to_timestamp($2-86400),last_operation_occurred_at=to_timestamp($2-86400),last_operation_deadline_at=to_timestamp($2) WHERE account_id=$1").bind(owner.expected.account_id.as_uuid()).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE app.space_upload_object_registry SET reserved_at=to_timestamp($2-86400),retain_until=to_timestamp($2),updated_at=to_timestamp($2-86400) WHERE upload_id=$1").bind(uid).bind(at).execute(&mut *tx).await.unwrap();
    for table in [
        "space_item_uploads",
        "account_quota_ledger_entries",
        "account_quota_ledgers",
        "space_upload_object_registry",
    ] {
        sqlx::query(&format!("ALTER TABLE app.{table} ENABLE TRIGGER USER"))
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    let claim = FixtureCommitUpload {
        space_id: space,
        upload_id: input.upload_id,
        operation_id: UploadOperationId::new(),
    };
    let claims = pg.claim_fake_upload_cleanup(claim).await.unwrap();
    assert_eq!(claims.len(), 1);
    let cause:(String,Option<Uuid>,String)=sqlx::query_as("SELECT u.cleanup_cause,u.last_operation_id,q.state FROM app.space_item_uploads u JOIN app.account_quota_ledger_entries q USING(upload_id) WHERE u.upload_id=$1").bind(uid).fetch_one(&mut conn).await.unwrap();
    assert_eq!(cause, ("expired".into(), None, "reserved".into()));
    let close = FixtureCommitUpload {
        operation_id: UploadOperationId::new(),
        ..claim
    };
    assert!(pg.close_fake_upload_cleanup(close).await.is_err());
    pg.mark_fake_orphan_purged(claim, claims[0]).await.unwrap();
    pg.close_fake_upload_cleanup(close).await.unwrap();
    let final_state:(String,String)=sqlx::query_as("SELECT u.state,q.state FROM app.space_item_uploads u JOIN app.account_quota_ledger_entries q USING(upload_id) WHERE u.upload_id=$1").bind(uid).fetch_one(&mut conn).await.unwrap();
    assert_eq!(final_state, ("closed".into(), "released".into()));
}

#[tokio::test]
async fn ticket_event_timestamp_is_db_chosen_on_real_second_rollover() {
    use sqlx::Connection;
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let input = upload(space, 10);
    let object = input.objects[0].object_id;
    pg.reserve_fake_space_upload(owner, input).await.unwrap();
    let ticket = single_byte_ticket(object, 0);
    pg.issue_fake_write_ticket(owner, ticket).await.unwrap();
    // Simulate the app sampling before a real second boundary. All app-role
    // triggers remain enabled, and deadline is still 90 seconds.
    let mut conn = admin().await;
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
    )
    .bind(owner.expected.account_id.as_uuid())
    .execute(&mut *tx)
    .await
    .unwrap();
    let sampled: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    sqlx::query("SELECT pg_sleep(1.05)")
        .execute(&mut *tx)
        .await
        .unwrap();
    let actual:i64=sqlx::query_scalar("UPDATE app.space_fixture_write_tickets SET state='in_flight',generation=generation+1,updated_at=to_timestamp($2) WHERE ticket_id=$1 RETURNING extract(epoch FROM updated_at)::bigint").bind(ticket.ticket_id).bind(sampled).fetch_one(&mut *tx).await.unwrap();
    assert!(actual > sampled);
    tx.commit().await.unwrap();
    pg.finish_fake_write_ticket(ticket.ticket_id, ticket.body_digest, 1)
        .await
        .unwrap();
}

#[tokio::test]
async fn orphan_scan_is_bounded_scoped_and_repeats_until_empty() {
    use duovault_postgres::FixtureCommitUpload;
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let winner = reserve_and_fake_verify(&pg, owner, space).await;
    for _ in 0..17 {
        pg.reserve_fake_space_upload(owner, upload(space, 1))
            .await
            .unwrap();
    }
    assert!(
        pg.scan_fake_upload_orphans(Some(space))
            .await
            .unwrap()
            .is_empty()
    );
    pg.commit_fake_space_upload(
        owner,
        FixtureCommitUpload {
            space_id: space,
            upload_id: winner.upload_id,
            operation_id: UploadOperationId::new(),
        },
        1,
    )
    .await
    .unwrap();
    assert!(
        pg.scan_fake_upload_orphans(Some(space))
            .await
            .unwrap()
            .is_empty()
    );
    nonmanifest_head(space).await;
    let bad = pg.scan_fake_upload_orphans(Some(space)).await.unwrap();
    assert_eq!(bad.len(), 16);
    for &candidate in &bad {
        pg.backoff_fake_upload_cleanup(candidate).await.unwrap();
    }
    let next = pg.scan_fake_upload_orphans(Some(space)).await.unwrap();
    assert_eq!(next.len(), 1);
    assert!(!bad.iter().any(|u| u.upload_id == next[0].upload_id));
    for c in next {
        let claims = pg.claim_fake_upload_cleanup(c).await.unwrap();
        assert_eq!(claims.len(), 1);
        pg.mark_fake_orphan_purged(c, claims[0]).await.unwrap();
        pg.close_fake_upload_cleanup(FixtureCommitUpload {
            operation_id: UploadOperationId::new(),
            ..c
        })
        .await
        .unwrap();
    }
    let counts:(i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM app.space_upload_cleanup_backoffs b JOIN app.space_item_uploads u USING(upload_id) WHERE u.space_id=$1 AND b.attempts=1),(SELECT count(*) FROM app.space_item_uploads WHERE space_id=$1 AND state='reserved')").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(counts, (16, 16));
    // The durable failed candidates become due again at the actual DB bound.
    tokio::time::sleep(std::time::Duration::from_secs(31)).await;
    for count in [16] {
        let candidates = pg.scan_fake_upload_orphans(Some(space)).await.unwrap();
        assert_eq!(candidates.len(), count);
        for c in candidates {
            assert_eq!(c.space_id, space);
            assert_ne!(c.upload_id, winner.upload_id);
            let claims = pg.claim_fake_upload_cleanup(c).await.unwrap();
            assert_eq!(claims.len(), 1);
            // Synthetic native verifier boundary; real provider is separately
            // exercised by the TCP/Compose journey.
            pg.mark_fake_orphan_purged(c, claims[0]).await.unwrap();
            pg.close_fake_upload_cleanup(FixtureCommitUpload {
                operation_id: UploadOperationId::new(),
                ..c
            })
            .await
            .unwrap();
        }
    }
    assert!(
        pg.scan_fake_upload_orphans(Some(space))
            .await
            .unwrap()
            .is_empty()
    );
    let committed:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.space_upload_object_registry WHERE upload_id=$1 AND state='committed')").bind(winner.upload_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert!(committed);
}

#[tokio::test]
async fn space_upload_exact_aborted_part_retry_keeps_quota() {
    use sqlx::Connection;
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let input = upload(space, 1);
    let object = input.objects[0];
    pg.reserve_fake_space_upload(owner, input.clone())
        .await
        .unwrap();
    let first = single_byte_ticket(object.object_id, 0);
    pg.issue_fake_write_ticket(owner, first).await.unwrap();
    pg.consume_fake_write_ticket(first.ticket_id, first.body_digest, 1)
        .await
        .unwrap();
    // Existing guard's legitimate abort transition, not a bypass or time plant.
    let mut c = admin().await;
    let mut tx = c.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE app.space_fixture_write_tickets SET state='aborted',generation=generation+1 WHERE ticket_id=$1").bind(first.ticket_id).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let changed = duovault_postgres::FixtureWriteTicket {
        ticket_id: Uuid::new_v4(),
        body_digest: [43; 32],
        ..first
    };
    assert!(pg.issue_fake_write_ticket(owner, changed).await.is_err());
    let retry = duovault_postgres::FixtureWriteTicket {
        ticket_id: Uuid::new_v4(),
        ..first
    };
    pg.issue_fake_write_ticket(owner, retry).await.unwrap();
    assert!(
        pg.finish_fake_write_ticket(first.ticket_id, first.body_digest, 1)
            .await
            .is_err()
    );
    pg.consume_fake_write_ticket(retry.ticket_id, retry.body_digest, 1)
        .await
        .unwrap();
    pg.finish_fake_write_ticket(retry.ticket_id, retry.body_digest, 1)
        .await
        .unwrap();
    assert_eq!(
        pg.prepare_fake_object_complete(owner, object.object_id)
            .await
            .unwrap()
            .part_count,
        1
    );
    pg.mark_fake_object_uploaded(owner, object.object_id, 1, object.digest)
        .await
        .unwrap();
    let counts:(i64,i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM app.space_fixture_write_tickets WHERE object_id=$1 AND state='aborted'),(SELECT count(*) FROM app.space_fixture_write_tickets WHERE object_id=$1 AND state='finished'),(SELECT sum(bytes)::bigint FROM app.account_quota_ledger_entries WHERE upload_id=$2 AND state='reserved')").bind(object.object_id).bind(input.upload_id.as_uuid()).fetch_one(&mut c).await.unwrap();
    assert_eq!(counts, (1, 1, 1));
}

#[tokio::test]
async fn member_upload_survives_owner_publication_between_parts() {
    use super::space_fixture::{confirm, confirm_input, create_input, issue, seed_actor};
    use duovault_domain::{
        lease::AccessMode,
        permission::MemberPermissions,
        space_config::{SpaceConfig, UnknownDevicePolicy},
    };
    use duovault_postgres::{
        FixtureCommitUpload, FixtureCommitUploadOutcome as C, FixtureInviteOutcome,
    };
    let pg = store().await;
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
    let m = upload(space, 2);
    let object = m.objects[0];
    pg.reserve_fake_space_upload(member, m.clone())
        .await
        .unwrap();
    let first = single_byte_ticket(object.object_id, 0);
    pg.issue_fake_write_ticket(member, first).await.unwrap();
    pg.consume_fake_write_ticket(first.ticket_id, first.body_digest, 1)
        .await
        .unwrap();
    let o = reserve_and_fake_verify(&pg, owner, space).await;
    assert_eq!(
        pg.commit_fake_space_upload(
            owner,
            FixtureCommitUpload {
                space_id: space,
                upload_id: o.upload_id,
                operation_id: UploadOperationId::new()
            },
            1
        )
        .await
        .unwrap(),
        C::Committed
    );
    assert!(
        pg.scan_fake_upload_orphans(Some(space))
            .await
            .unwrap()
            .is_empty()
    );
    pg.finish_fake_write_ticket(first.ticket_id, first.body_digest, 1)
        .await
        .unwrap();
    let second = single_byte_ticket(object.object_id, 1);
    pg.issue_fake_write_ticket(member, second).await.unwrap();
    pg.consume_fake_write_ticket(second.ticket_id, second.body_digest, 1)
        .await
        .unwrap();
    pg.finish_fake_write_ticket(second.ticket_id, second.body_digest, 1)
        .await
        .unwrap();
    pg.prepare_fake_object_complete(member, object.object_id)
        .await
        .unwrap();
    pg.mark_fake_object_uploaded(member, object.object_id, 2, object.digest)
        .await
        .unwrap();
    let req = FixtureCommitUpload {
        space_id: space,
        upload_id: m.upload_id,
        operation_id: UploadOperationId::new(),
    };
    assert!(pg.commit_fake_space_upload(member, req, 1).await.is_err());
    assert_eq!(
        pg.commit_fake_space_upload(
            member,
            req,
            pg.fake_upload_manifest_version(member, object.object_id)
                .await
                .unwrap()
        )
        .await
        .unwrap(),
        C::Committed
    );
    assert_eq!(
        pg.commit_fake_space_upload(member, req, 2).await.unwrap(),
        C::AlreadyCommitted
    );
    assert!(pg.commit_fake_space_upload(member, req, 3).await.is_err());
    let got:(i64,i64,i64)=sqlx::query_as("SELECT manifest_version,(SELECT count(*) FROM app.space_upload_object_registry WHERE space_id=$1 AND state='committed'),(SELECT sum(bytes)::bigint FROM app.account_quota_ledger_entries WHERE space_id=$1 AND state='used') FROM app.spaces WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(got, (3, 2, 102));
}

#[tokio::test]
async fn expired_inflight_part_at_real_db_deadline_can_be_reissued_exactly() {
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let u = upload(space, 1);
    let object = u.objects[0];
    pg.reserve_fake_space_upload(owner, u).await.unwrap();
    let first = single_byte_ticket(object.object_id, 0);
    pg.issue_fake_write_ticket(owner, first).await.unwrap();
    pg.consume_fake_write_ticket(first.ticket_id, first.body_digest, 1)
        .await
        .unwrap();
    let retry = duovault_postgres::FixtureWriteTicket {
        ticket_id: Uuid::new_v4(),
        ..first
    };
    assert!(pg.issue_fake_write_ticket(owner, retry).await.is_err());
    let deadline:i64=sqlx::query_scalar("SELECT extract(epoch FROM deadline_at)::bigint FROM app.space_fixture_write_tickets WHERE ticket_id=$1").bind(first.ticket_id).fetch_one(&mut admin().await).await.unwrap();
    loop {
        let now: i64 =
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                .fetch_one(&mut admin().await)
                .await
                .unwrap();
        if now >= deadline {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    pg.issue_fake_write_ticket(owner, retry).await.unwrap();
    assert!(
        pg.finish_fake_write_ticket(first.ticket_id, first.body_digest, 1)
            .await
            .is_err()
    );
    pg.consume_fake_write_ticket(retry.ticket_id, retry.body_digest, 1)
        .await
        .unwrap();
    pg.finish_fake_write_ticket(retry.ticket_id, retry.body_digest, 1)
        .await
        .unwrap();
    assert_eq!(
        pg.prepare_fake_object_complete(owner, object.object_id)
            .await
            .unwrap()
            .part_count,
        1
    );
}

#[tokio::test]
async fn member_upload_refresh_prepare_and_mark_require_current_unrestricted_actor() {
    use super::space_fixture::{confirm, confirm_input, create_input, issue, seed_actor};
    use duovault_domain::{
        ids::EmailIdentityId,
        lease::AccessMode,
        permission::MemberPermissions,
        space_config::{SpaceConfig, UnknownDevicePolicy},
    };
    use duovault_postgres::FixtureInviteOutcome;
    use sqlx::Connection;
    let pg = store().await;
    for restriction in ["lock", "pending", "close", "logout"] {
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
        let pending = upload(space, 1);
        let object = pending.objects[0];
        pg.reserve_fake_space_upload(member, pending.clone())
            .await
            .unwrap();
        let t = single_byte_ticket(object.object_id, 0);
        pg.issue_fake_write_ticket(member, t).await.unwrap();
        pg.consume_fake_write_ticket(t.ticket_id, t.body_digest, 1)
            .await
            .unwrap();
        pg.finish_fake_write_ticket(t.ticket_id, t.body_digest, 1)
            .await
            .unwrap();
        let uploaded = reserve_and_fake_verify(&pg, member, space).await;
        let done = uploaded.objects[0];
        assert_eq!(
            pg.fake_upload_manifest_version(member, object.object_id)
                .await
                .unwrap(),
            1
        );
        pg.prepare_fake_object_complete(member, object.object_id)
            .await
            .unwrap();
        pg.prepare_fake_object_complete(member, done.object_id)
            .await
            .unwrap();
        pg.mark_fake_object_uploaded(member, done.object_id, done.bytes, done.digest)
            .await
            .unwrap();
        let mut c = admin().await;
        async fn unchanged(
            c: &mut sqlx::PgConnection,
            space: SpaceId,
            a: UploadId,
            b: UploadId,
        ) -> String {
            sqlx::query_scalar("SELECT md5(jsonb_build_array(to_jsonb(s),to_jsonb(h),to_jsonb(a), (SELECT jsonb_agg(to_jsonb(u) ORDER BY u.upload_id) FROM app.space_item_uploads u WHERE u.upload_id IN ($2,$3)),(SELECT jsonb_agg(to_jsonb(o) ORDER BY o.object_id) FROM app.space_upload_object_registry o WHERE o.upload_id IN ($2,$3)),(SELECT jsonb_agg(to_jsonb(q) ORDER BY q.entry_id) FROM app.account_quota_ledger_entries q WHERE q.upload_id IN ($2,$3)))::text) FROM app.spaces s JOIN app.space_operation_ledgers h USING(space_id) JOIN app.space_audit_logs a USING(space_id) WHERE s.space_id=$1").bind(space.as_uuid()).bind(a.as_uuid()).bind(b.as_uuid()).fetch_one(c).await.unwrap()
        }
        let before = unchanged(&mut c, space, pending.upload_id, uploaded.upload_id).await;
        let account = member.expected.account_id;
        let aid = account.as_uuid();
        let identity: Uuid = sqlx::query_scalar(
            "SELECT current_identity_id FROM app.account_email_changes WHERE account_id=$1",
        )
        .bind(aid)
        .fetch_one(&mut c)
        .await
        .unwrap();
        if restriction == "logout" {
            let tag: Vec<u8> = sqlx::query_scalar(
                "SELECT token_tag FROM app.account_auth_sessions WHERE session_id=$1",
            )
            .bind(member.session_id)
            .fetch_one(&mut c)
            .await
            .unwrap();
            pg.logout_otp_session(tag.try_into().unwrap(), 1)
                .await
                .unwrap();
        } else {
            let mut tx = c.begin().await.unwrap();
            sqlx::query("SET LOCAL ROLE duetvault_app")
                .execute(&mut *tx)
                .await
                .unwrap();
            if restriction == "lock" {
                super::otp_effects::fixture_apply_authority(
                    &mut tx,
                    account,
                    EmailIdentityId::from_uuid(identity).unwrap(),
                    "lock",
                )
                .await;
            } else {
                let op = Uuid::new_v4();
                let at: i64 = sqlx::query_scalar(
                    "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
                )
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                let seq:i64=sqlx::query_scalar("SELECT next_sequence FROM app.account_operation_ledgers WHERE account_id=$1 FOR UPDATE").bind(aid).fetch_one(&mut *tx).await.unwrap();
                let (family, kind, outcome) = if restriction == "close" {
                    ("account_closure", "confirm_closure", "closed")
                } else {
                    (
                        "account_email_change",
                        "initiate_without_old_email_access",
                        "pending_initiated",
                    )
                };
                sqlx::query("INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,$5,$6,$7,2,to_timestamp($8))").bind(aid).bind(op).bind(seq).bind([3_u8;32].as_slice()).bind(family).bind(kind).bind(outcome).bind(at).execute(&mut *tx).await.unwrap();
                sqlx::query("UPDATE app.account_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE account_id=$1").bind(aid).bind(at).execute(&mut *tx).await.unwrap();
                if restriction == "close" {
                    sqlx::query("UPDATE app.account_closures SET state_kind='closed',closure_id=$2,closed_at=to_timestamp($3),deletion_deadline=to_timestamp($3+2592000),generation=2,last_event_at=to_timestamp($3),last_operation_id=$4,last_operation_kind='confirm_closure',last_operation_device_id=$5,last_operation_method='vault_password',last_operation_contact_identity_id=$6 WHERE account_id=$1").bind(aid).bind(Uuid::new_v4()).bind(at).bind(op).bind(member.device_id.as_uuid()).bind(identity).execute(&mut *tx).await.unwrap();
                    sqlx::query("INSERT INTO app.account_closure_obligations(account_id,item_kind,backup_disposition,status_kind,completed_kind) VALUES($1,'backup','no_backup','completed','no_backup')").bind(aid).execute(&mut *tx).await.unwrap();
                } else {
                    let next = Uuid::new_v4();
                    let change = Uuid::new_v4();
                    sqlx::query("INSERT INTO app.email_identities(identity_id,lookup_tag,tag_key_version,created_at) VALUES($1,$2,1,to_timestamp($3))").bind(next).bind(super::otp_write::random_tag().as_slice()).bind(at).execute(&mut *tx).await.unwrap();
                    sqlx::query("UPDATE app.account_email_changes SET state_kind='pending_safety_wait',generation=2,last_event_at=to_timestamp($2),pending_change_id=$3,pending_to_identity_id=$4,pending_effective_at=to_timestamp($2+259200),pending_safety_wait_secs=259200,pending_initiated_by_device_id=$5,pending_initiation_method='vault_password',last_operation_id=$6,last_operation_kind='initiate_without_old_email_access',last_operation_outcome='pending_initiated',last_operation_recorded_at=to_timestamp($2),last_operation_device_id=$5,last_operation_method='vault_password',last_operation_change_id=$3,last_operation_from_identity_id=$7,last_operation_to_identity_id=$4 WHERE account_id=$1").bind(aid).bind(at).bind(change).bind(next).bind(member.device_id.as_uuid()).bind(op).bind(identity).execute(&mut *tx).await.unwrap();
                }
            }
            tx.commit().await.unwrap();
            let still_live:bool=sqlx::query_scalar("SELECT revoked_at IS NULL AND expires_at>clock_timestamp() FROM app.account_auth_sessions WHERE session_id=$1").bind(member.session_id).fetch_one(&mut c).await.unwrap();
            assert!(
                still_live,
                "must test independent account head, not merely revoked session"
            );
        }
        for object in [object, done] {
            assert!(
                pg.fake_upload_manifest_version(member, object.object_id)
                    .await
                    .is_err(),
                "{restriction}: manifest refresh"
            );
            assert!(
                pg.prepare_fake_object_complete(member, object.object_id)
                    .await
                    .is_err(),
                "{restriction}: prepare"
            );
            assert!(
                pg.mark_fake_object_uploaded(member, object.object_id, object.bytes, object.digest)
                    .await
                    .is_err(),
                "{restriction}: uploaded/ack"
            );
        }
        let state:(String,String,i64)=sqlx::query_as("SELECT (SELECT state FROM app.space_upload_object_registry WHERE object_id=$1),(SELECT state FROM app.space_upload_object_registry WHERE object_id=$2),(SELECT count(*) FROM app.account_quota_ledger_entries WHERE upload_id IN ($3,$4) AND state='reserved')").bind(object.object_id).bind(done.object_id).bind(pending.upload_id.as_uuid()).bind(uploaded.upload_id.as_uuid()).fetch_one(&mut c).await.unwrap();
        assert_eq!(state, ("pending".into(), "uploaded".into(), 2));
        assert_eq!(
            unchanged(&mut c, space, pending.upload_id, uploaded.upload_id).await,
            before,
            "{restriction}: no Space head, operation/audit, object, upload or quota mutation"
        );
    }
}

#[tokio::test]
async fn owner_account_lock_cuts_member_upload_even_at_database_boundary() {
    use super::space_fixture::{confirm, confirm_input, create_input, issue, seed_actor};
    use duovault_domain::{
        ids::EmailIdentityId,
        lease::AccessMode,
        permission::MemberPermissions,
        space_config::{SpaceConfig, UnknownDevicePolicy},
    };
    use duovault_postgres::FixtureInviteOutcome;
    use sqlx::Connection;
    let pg = store().await;
    let (owner, cloud) = seed_actor(&pg).await;
    pg.bind_fake_verified_device(owner).await.unwrap();
    let mut input = create_input(cloud);
    input.config = SpaceConfig::new(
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
    pg.create_fake_space(owner, input).await.unwrap();
    let member = bound_candidate(&pg).await;
    let proof = issue(&pg, owner, input.space_id).await;
    assert_eq!(
        pg.consume_fake_invite(member, proof).await.unwrap(),
        FixtureInviteOutcome::Pending
    );
    confirm(&pg, owner, confirm_input(proof, member))
        .await
        .unwrap();
    let reservation = upload(input.space_id, 2);
    pg.reserve_fake_space_upload(member, reservation.clone())
        .await
        .unwrap();
    let first = single_byte_ticket(reservation.objects[0].object_id, 0);
    pg.issue_fake_write_ticket(member, first).await.unwrap();
    pg.consume_fake_write_ticket(first.ticket_id, first.body_digest, 1)
        .await
        .unwrap();
    pg.finish_fake_write_ticket(first.ticket_id, first.body_digest, 1)
        .await
        .unwrap();
    let mut conn = admin().await;
    let account = owner.expected.account_id;
    let identity: Uuid = sqlx::query_scalar(
        "SELECT current_identity_id FROM app.account_email_changes WHERE account_id=$1",
    )
    .bind(account.as_uuid())
    .fetch_one(&mut conn)
    .await
    .unwrap();
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
    )
    .bind(account.as_uuid())
    .execute(&mut *tx)
    .await
    .unwrap();
    super::otp_effects::fixture_apply_authority(
        &mut tx,
        account,
        EmailIdentityId::from_uuid(identity).unwrap(),
        "lock",
    )
    .await;
    tx.commit().await.unwrap();
    // A real source cut, not an altered clock or invented account state.
    let cut:i64=sqlx::query_scalar("SELECT count(*) FROM app.space_fixture_account_read_cuts WHERE account_id=$1 AND mark_kind='account' AND lock_epoch=1")
        .bind(account.as_uuid()).fetch_one(&mut conn).await.unwrap();
    assert_eq!(cut, 1);
    let second = single_byte_ticket(reservation.objects[0].object_id, 1);
    assert!(pg.issue_fake_write_ticket(member, second).await.is_err());
    // The database must independently enforce the same account authority;
    // the actor is still a current trusted member, with live session.
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let denied=sqlx::query("WITH t AS MATERIALIZED(SELECT date_trunc('second',clock_timestamp()) AS at) INSERT INTO app.space_fixture_write_tickets(ticket_id,object_id,account_id,device_id,session_id,space_id,part_index,byte_offset,byte_count,body_digest,issued_at,deadline_at,state,generation,updated_at) SELECT $1,$2,$3,$4,$5,$6,1,1,1,$7,at,at+interval '30 seconds','issued',1,at FROM t")
        .bind(second.ticket_id).bind(second.object_id).bind(member.expected.account_id.as_uuid()).bind(member.device_id.as_uuid()).bind(member.session_id).bind(input.space_id.as_uuid()).bind(second.body_digest.as_slice()).execute(&mut *tx).await;
    tx.rollback().await.unwrap();
    assert!(
        matches!(denied,Err(sqlx::Error::Database(ref e)) if e.code().as_deref()==Some("55000")),
        "owner cut must deny the app-role issue"
    );
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM app.space_fixture_write_tickets WHERE object_id=$1",
    )
    .bind(second.object_id)
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
async fn account_cut_empty_journal_has_exact_expiry_receipt_not_mark() {
    use duovault_domain::ids::EmailIdentityId;
    use sqlx::Connection;
    let pg = store().await;
    let (owner, _) = new_space(&pg).await;
    let account = owner.expected.account_id;
    let mut c = admin().await;
    let identity: Uuid = sqlx::query_scalar(
        "SELECT current_identity_id FROM app.account_email_changes WHERE account_id=$1",
    )
    .bind(account.as_uuid())
    .fetch_one(&mut c)
    .await
    .unwrap();
    let mut tx = c.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
    )
    .bind(account.as_uuid())
    .execute(&mut *tx)
    .await
    .unwrap();
    super::otp_effects::fixture_apply_authority(
        &mut tx,
        account,
        EmailIdentityId::from_uuid(identity).unwrap(),
        "lock",
    )
    .await;
    tx.commit().await.unwrap();
    let stamp:(Uuid,i64,bool)=sqlx::query_as("SELECT source_operation_id,cutoff_sequence,app.account_ticket_cut_pending(account_id) FROM app.account_ticket_cut_obligations WHERE account_id=$1")
        .bind(account.as_uuid()).fetch_one(&mut c).await.unwrap();
    assert_eq!((stamp.1, stamp.2), (0, true));
    for op in [Uuid::new_v4(), stamp.0] {
        let mut tx = c.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE duetvault_app")
            .execute(&mut *tx)
            .await
            .unwrap();
        let outcome=sqlx::query("INSERT INTO app.account_ticket_cut_expiry_receipts(account_id,source_kind,source_operation_id,observed_at) VALUES($1,'lock',$2,clock_timestamp())").bind(account.as_uuid()).bind(op).execute(&mut *tx).await;
        if op == stamp.0 {
            outcome.unwrap();
            tx.commit().await.unwrap();
        } else {
            assert_eq!(
                outcome
                    .unwrap_err()
                    .as_database_error()
                    .and_then(|e| e.code())
                    .as_deref(),
                Some("55000")
            );
            tx.rollback().await.unwrap();
        }
    }
    // Exact adapter replay must acknowledge only the immutable historical
    // receipt, not insert a new one or create a mark. Wrong source is denied.
    use duovault_domain::ids::{AccountClosureOperationId, AccountLockOperationId};
    use duovault_postgres::{FixtureAccountCutSource, FixtureCutReceiptOutcome};
    let lock_operation = AccountLockOperationId::from_uuid(stamp.0).unwrap();
    assert_eq!(
        pg.fixture_reconcile_account_cut_expiry(
            account,
            FixtureAccountCutSource::Lock(lock_operation)
        )
        .await
        .unwrap(),
        FixtureCutReceiptOutcome::AlreadyRecorded
    );
    assert!(
        pg.fixture_reconcile_account_cut_expiry(
            account,
            FixtureAccountCutSource::Closure(
                AccountClosureOperationId::from_uuid(stamp.0).unwrap()
            )
        )
        .await
        .is_err()
    );
    let result:(bool,String,i64,i64)=sqlx::query_as("SELECT app.account_ticket_cut_pending($1),(SELECT state_kind FROM app.account_locks WHERE account_id=$1),(SELECT count(*) FROM app.account_ticket_cut_expiry_receipts WHERE account_id=$1),(SELECT count(*) FROM app.account_access_ticket_revocation_marks WHERE account_id=$1)")
        .bind(account.as_uuid()).fetch_one(&mut c).await.unwrap();
    assert_eq!(result, (false, "locked".into(), 1, 0));
    let mut tx = c.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let duplicate=sqlx::query("INSERT INTO app.account_ticket_cut_expiry_receipts(account_id,source_kind,source_operation_id,observed_at) VALUES($1,'lock',$2,clock_timestamp())").bind(account.as_uuid()).bind(stamp.0).execute(&mut *tx).await.unwrap_err();
    assert_eq!(
        duplicate
            .as_database_error()
            .and_then(|e| e.code())
            .as_deref(),
        Some("23505")
    );
    tx.rollback().await.unwrap();
}

/// Exercise real TTL/rate expiry plus observed terminal evidence. No unlock,
/// abbreviated clock, invented journal mark or new authority adapter.
#[tokio::test]
async fn account_cut_receipt_waits_for_actual_write_window_and_terminal() {
    use duovault_domain::ids::{AccountLockOperationId, EmailIdentityId};
    use duovault_postgres::{FixtureAccountCutSource, FixtureCutReceiptOutcome, StoreError};
    use sqlx::{Connection, PgConnection};
    async fn receipt(c: &mut PgConnection, account: Uuid, source: Uuid) -> Result<(), sqlx::Error> {
        let mut tx = c.begin().await?;
        sqlx::query("SET LOCAL ROLE duetvault_app")
            .execute(&mut *tx)
            .await?;
        let result=sqlx::query("INSERT INTO app.account_ticket_cut_expiry_receipts(account_id,source_kind,source_operation_id,observed_at) VALUES($1,'lock',$2,clock_timestamp())")
            .bind(account).bind(source).execute(&mut *tx).await;
        match result {
            Ok(_) => tx.commit().await,
            Err(e) => {
                tx.rollback().await?;
                Err(e)
            }
        }
    }
    fn code(error: &sqlx::Error) -> Option<String> {
        error
            .as_database_error()
            .and_then(|e| e.code())
            .map(|s| s.into_owned())
    }
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let account = owner.expected.account_id;
    let reservation = upload(space, 1);
    pg.reserve_fake_space_upload(owner, reservation.clone())
        .await
        .unwrap();
    let t = single_byte_ticket(reservation.objects[0].object_id, 0);
    pg.issue_fake_write_ticket(owner, t).await.unwrap();
    let mut c = admin().await;
    let identity: Uuid = sqlx::query_scalar(
        "SELECT current_identity_id FROM app.account_email_changes WHERE account_id=$1",
    )
    .bind(account.as_uuid())
    .fetch_one(&mut c)
    .await
    .unwrap();
    let mut tx = c.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
    )
    .bind(account.as_uuid())
    .execute(&mut *tx)
    .await
    .unwrap();
    super::otp_effects::fixture_apply_authority(
        &mut tx,
        account,
        EmailIdentityId::from_uuid(identity).unwrap(),
        "lock",
    )
    .await;
    tx.commit().await.unwrap();
    let source: Uuid = sqlx::query_scalar(
        "SELECT source_operation_id FROM app.account_ticket_cut_obligations WHERE account_id=$1",
    )
    .bind(account.as_uuid())
    .fetch_one(&mut c)
    .await
    .unwrap();
    let cut_source =
        FixtureAccountCutSource::Lock(AccountLockOperationId::from_uuid(source).unwrap());
    let initial: (String, i64) = sqlx::query_as(
        "SELECT state,generation FROM app.space_fixture_write_tickets WHERE ticket_id=$1",
    )
    .bind(t.ticket_id)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(initial, ("issued".into(), 1));
    assert_eq!(
        code(
            &receipt(&mut c, account.as_uuid(), source)
                .await
                .unwrap_err()
        )
        .as_deref(),
        Some("55000")
    );
    assert!(matches!(
        pg.fixture_reconcile_account_cut_expiry(account, cut_source).await,
        Err(StoreError::Rejected(code)) if code.as_str() == "55000"
    ));
    let still_pending: bool = sqlx::query_scalar("SELECT app.account_ticket_cut_pending($1)")
        .bind(account.as_uuid())
        .fetch_one(&mut c)
        .await
        .unwrap();
    assert!(still_pending);
    // Wait for the real database window (the normal fixed ticket deadline
    // and the independently configured rate window); no timestamp plant.
    sqlx::query("SELECT pg_sleep(greatest(0,extract(epoch FROM greatest(deadline_at,issued_at+interval '60 seconds')-clock_timestamp()))) FROM app.space_fixture_write_tickets WHERE ticket_id=$1")
        .bind(t.ticket_id).execute(&mut c).await.unwrap();
    let elapsed:bool=sqlx::query_scalar("SELECT deadline_at<=date_trunc('second',clock_timestamp()) AND issued_at+interval '60 seconds'<=date_trunc('second',clock_timestamp()) FROM app.space_fixture_write_tickets WHERE ticket_id=$1")
        .bind(t.ticket_id).fetch_one(&mut c).await.unwrap();
    assert!(elapsed);
    // Elapsed is not terminal evidence. The receipt cannot silently
    // transition the ticket, and the original source remains unresolved.
    assert_eq!(
        code(
            &receipt(&mut c, account.as_uuid(), source)
                .await
                .unwrap_err()
        )
        .as_deref(),
        Some("55000")
    );
    assert!(matches!(
        pg.fixture_reconcile_account_cut_expiry(account, cut_source).await,
        Err(StoreError::Rejected(code)) if code.as_str() == "55000"
    ));
    let state: (String, i64) = sqlx::query_as(
        "SELECT state,generation FROM app.space_fixture_write_tickets WHERE ticket_id=$1",
    )
    .bind(t.ticket_id)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(state, initial);
    // Real bounded worker terminalizes the write in a single transaction;
    // simulate process restart by using a fresh store for settlement.
    use duovault_postgres::FixtureAccountCutDrain;
    assert_eq!(
        pg.fixture_drain_account_cut(account, cut_source)
            .await
            .unwrap(),
        FixtureAccountCutDrain::Progress {
            signed: 0,
            write: 1
        }
    );
    let pg = store().await;
    assert_eq!(
        pg.fixture_drain_account_cut(account, cut_source)
            .await
            .unwrap(),
        FixtureAccountCutDrain::Settled
    );
    let (first, second) = tokio::join!(
        pg.fixture_reconcile_account_cut_expiry(account, cut_source),
        pg.fixture_reconcile_account_cut_expiry(account, cut_source)
    );
    let outcomes = [first.unwrap(), second.unwrap()];
    assert_eq!(
        outcomes
            .iter()
            .filter(|o| **o == FixtureCutReceiptOutcome::Recorded)
            .count(),
        0
    );
    assert_eq!(
        outcomes
            .iter()
            .filter(|o| **o == FixtureCutReceiptOutcome::AlreadyRecorded)
            .count(),
        2
    );
    let before:(String,String,i64,bool,i64)=sqlx::query_as("SELECT (SELECT state_kind FROM app.account_locks WHERE account_id=$1),(SELECT state FROM app.space_fixture_write_tickets WHERE ticket_id=$2),(SELECT cutoff_sequence FROM app.account_ticket_cut_obligations WHERE account_id=$1),app.account_ticket_cut_pending($1),(SELECT count(*) FROM app.account_access_ticket_revocation_marks WHERE account_id=$1)")
        .bind(account.as_uuid()).bind(t.ticket_id).fetch_one(&mut c).await.unwrap();
    assert_eq!(before, ("locked".into(), "aborted".into(), 0, false, 0));
    let receipt_at:i64=sqlx::query_scalar("SELECT extract(epoch FROM observed_at)::bigint FROM app.account_ticket_cut_expiry_receipts WHERE account_id=$1").bind(account.as_uuid()).fetch_one(&mut c).await.unwrap();
    // Separate current account proves replay cannot affect an unrelated,
    // newer authority. Same-account post-unlock still requires lawful
    // unlock integration; do not substitute this scope check for it.
    let (other, other_space) = new_space(&pg).await;
    let fresh = upload(other_space, 1);
    pg.reserve_fake_space_upload(other, fresh.clone())
        .await
        .unwrap();
    let fresh_t = single_byte_ticket(fresh.objects[0].object_id, 0);
    pg.issue_fake_write_ticket(other, fresh_t).await.unwrap();
    assert_eq!(
        code(
            &receipt(&mut c, account.as_uuid(), source)
                .await
                .unwrap_err()
        )
        .as_deref(),
        Some("23505")
    );
    assert_eq!(
        pg.fixture_reconcile_account_cut_expiry(account, cut_source)
            .await
            .unwrap(),
        FixtureCutReceiptOutcome::AlreadyRecorded
    );
    let after:(String,String,i64,bool,i64)=sqlx::query_as("SELECT (SELECT state_kind FROM app.account_locks WHERE account_id=$1),(SELECT state FROM app.space_fixture_write_tickets WHERE ticket_id=$2),(SELECT cutoff_sequence FROM app.account_ticket_cut_obligations WHERE account_id=$1),app.account_ticket_cut_pending($1),(SELECT count(*) FROM app.account_access_ticket_revocation_marks WHERE account_id=$1)")
        .bind(account.as_uuid()).bind(t.ticket_id).fetch_one(&mut c).await.unwrap();
    assert_eq!(after, before);
    let replay_at:i64=sqlx::query_scalar("SELECT extract(epoch FROM observed_at)::bigint FROM app.account_ticket_cut_expiry_receipts WHERE account_id=$1").bind(account.as_uuid()).fetch_one(&mut c).await.unwrap();
    assert_eq!(receipt_at, replay_at);
    pg.consume_fake_write_ticket(fresh_t.ticket_id, fresh_t.body_digest, 1)
        .await
        .unwrap();
    pg.finish_fake_write_ticket(fresh_t.ticket_id, fresh_t.body_digest, 1)
        .await
        .unwrap();
}

/// Member-cap tests use the same real invite/confirmation and upload facade as
/// the other PG17 tests. Only ciphertext metadata is synthetic.
async fn y3_member_space(
    pg: &duovault_postgres::PgStore,
) -> (
    duovault_postgres::FixtureVerifiedDevice,
    duovault_postgres::FixtureVerifiedDevice,
    SpaceId,
) {
    use super::space_fixture::{confirm, confirm_input, create_input, issue, seed_actor};
    use duovault_domain::{
        lease::AccessMode,
        permission::MemberPermissions,
        space_config::{SpaceConfig, UnknownDevicePolicy},
    };
    let (owner, cloud) = seed_actor(pg).await;
    pg.bind_fake_verified_device(owner).await.unwrap();
    let mut created = create_input(cloud);
    created.config = SpaceConfig::new(
        MemberPermissions {
            can_view: true,
            can_add: true,
            can_delete_own_items: true,
            can_delete_space: false,
        },
        AccessMode::Free,
        None,
        true,
        false,
        UnknownDevicePolicy::Block,
    )
    .unwrap();
    created.delete_mode = duovault_domain::lifecycle::DeleteMode::Immediate;
    pg.create_fake_space(owner, created).await.unwrap();
    let member = bound_candidate(pg).await;
    let invite = issue(pg, owner, created.space_id).await;
    pg.consume_fake_invite(member, invite).await.unwrap();
    confirm(pg, owner, confirm_input(invite, member))
        .await
        .unwrap();
    (owner, member, created.space_id)
}

#[tokio::test]
async fn y3_member_cap_used_reserved_retry_and_cleanup() {
    use duovault_domain::cto_policy::MEMBER_CONTRIBUTION_SUBCAP_BYTES as CAP;
    use duovault_postgres::FixtureCommitUpload;
    let pg = store().await;
    let (owner, member, space) = y3_member_space(&pg).await;
    let used = reserve_and_fake_verify(&pg, member, space).await;
    pg.commit_fake_space_upload(
        member,
        FixtureCommitUpload {
            space_id: space,
            upload_id: used.upload_id,
            operation_id: UploadOperationId::new(),
        },
        1,
    )
    .await
    .unwrap();
    let pending = upload(space, CAP - 100);
    assert_eq!(
        pg.reserve_fake_space_upload(member, pending.clone())
            .await
            .unwrap(),
        O::Reserved
    );
    assert_eq!(
        pg.reserve_fake_space_upload(member, pending.clone())
            .await
            .unwrap(),
        O::AlreadyReserved
    );
    assert!(
        pg.reserve_fake_space_upload(member, upload(space, 1))
            .await
            .is_err()
    );
    // Owner doesn't consume a member's allowance.
    let own = upload(space, CAP + 1);
    assert_eq!(
        pg.reserve_fake_space_upload(owner, own).await.unwrap(),
        O::Reserved
    );
    let totals: (i64,i64,i64) = sqlx::query_as("SELECT COALESCE(sum(bytes) FILTER(WHERE state='used'),0)::bigint,COALESCE(sum(bytes) FILTER(WHERE state='reserved'),0)::bigint,count(*) FROM app.account_quota_ledger_entries WHERE account_id=$1 AND space_id=$2 AND actor_account_id=$3 AND entry_kind='item'").bind(owner.expected.account_id.as_uuid()).bind(space.as_uuid()).bind(member.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(totals, (100, i64::try_from(CAP - 100).unwrap(), 2));
    // Another committed owner object advances the manifest; the pending
    // member object becomes stale, retaining quota until actual cleanup.
    let winner = reserve_and_fake_verify(&pg, owner, space).await;
    pg.commit_fake_space_upload(
        owner,
        FixtureCommitUpload {
            space_id: space,
            upload_id: winner.upload_id,
            operation_id: UploadOperationId::new(),
        },
        2,
    )
    .await
    .unwrap();
    nonmanifest_head(space).await;
    let claim = FixtureCommitUpload {
        space_id: space,
        upload_id: pending.upload_id,
        operation_id: UploadOperationId::new(),
    };
    let claims = pg.claim_fake_upload_cleanup(claim).await.unwrap();
    assert_eq!(claims.len(), 1);
    let close = FixtureCommitUpload {
        operation_id: UploadOperationId::new(),
        ..claim
    };
    assert!(pg.close_fake_upload_cleanup(close).await.is_err());
    assert!(
        pg.reserve_fake_space_upload(member, upload(space, 1))
            .await
            .is_err()
    );
    pg.mark_fake_orphan_purged(claim, claims[0]).await.unwrap();
    pg.close_fake_upload_cleanup(close).await.unwrap();
    pg.close_fake_upload_cleanup(close).await.unwrap();
    assert_eq!(
        pg.reserve_fake_space_upload(member, upload(space, CAP - 100))
            .await
            .unwrap(),
        O::Reserved
    );
    assert!(
        pg.reserve_fake_space_upload(member, upload(space, 1))
            .await
            .is_err()
    );
    // Delete request and worker claim alone do not release a committed item.
    use super::space_item_deletion_fixture::{delete_proof, operation as delete_operation};
    let deletion = delete_operation(space, used.item_id).await;
    pg.request_fake_item_delete(member, deletion, delete_proof(member, deletion))
        .await
        .unwrap();
    assert!(
        pg.reserve_fake_space_upload(member, upload(space, 1))
            .await
            .is_err()
    );
    let worker = Uuid::new_v4();
    let claim = pg.claim_fake_deletion(worker).await.unwrap().unwrap();
    assert_eq!(claim.object, used.objects[0].object_id);
    assert!(
        pg.reserve_fake_space_upload(member, upload(space, 1))
            .await
            .is_err()
    );
    pg.complete_fake_deletion(worker, claim.claim, claim.fence, claim.object)
        .await
        .unwrap();
    assert_eq!(
        pg.reserve_fake_space_upload(member, upload(space, 100))
            .await
            .unwrap(),
        O::Reserved
    );
    assert!(
        pg.reserve_fake_space_upload(member, upload(space, 1))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn y3_member_cap_concurrent_reservation_exact_boundary() {
    use duovault_domain::cto_policy::MEMBER_CONTRIBUTION_SUBCAP_BYTES as CAP;
    let pg = store().await;
    let (owner, member, space) = y3_member_space(&pg).await;
    let a = upload(space, CAP / 2 + 1);
    let b = upload(space, CAP / 2 + 1);
    let (one, two) = tokio::join!(
        pg.reserve_fake_space_upload(member, a),
        pg.reserve_fake_space_upload(member, b)
    );
    assert_ne!(one.is_ok(), two.is_ok());
    let total:i64=sqlx::query_scalar("SELECT sum(bytes)::bigint FROM app.account_quota_ledger_entries WHERE account_id=$1 AND space_id=$2 AND actor_account_id=$3 AND state='reserved'").bind(owner.expected.account_id.as_uuid()).bind(space.as_uuid()).bind(member.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(total, i64::try_from(CAP / 2 + 1).unwrap());
    assert_eq!(
        pg.reserve_fake_space_upload(member, upload(space, CAP / 2 - 1))
            .await
            .unwrap(),
        O::Reserved
    );
    assert!(
        pg.reserve_fake_space_upload(member, upload(space, 1))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn y3_member_cap_sql_head_guard_scope_and_floor() {
    use duovault_domain::cto_policy::MEMBER_CONTRIBUTION_SUBCAP_BYTES as CAP;
    use sqlx::Connection;
    let pg = store().await;
    let (owner, member, space) = y3_member_space(&pg).await;
    let other = bound_candidate(&pg).await;
    let used = reserve_and_fake_verify(&pg, member, space).await;
    pg.commit_fake_space_upload(
        member,
        duovault_postgres::FixtureCommitUpload {
            space_id: space,
            upload_id: used.upload_id,
            operation_id: UploadOperationId::new(),
        },
        1,
    )
    .await
    .unwrap();
    pg.reserve_fake_space_upload(member, upload(space, CAP - 101))
        .await
        .unwrap();
    // The Free facade permits only one owned Space. Test the quota guard's
    // independent multi-space accounting directly with a genuine app-role
    // genesis row inside a rollback-only transaction; no guard is disabled.
    // Positive head-only controls roll back before deferred bundle validation.
    for (other_space, actor, bytes, limit, allowed) in [
        (false, member, 1, FREE_STORAGE_BYTES, true),
        (false, member, 2, FREE_STORAGE_BYTES, false),
        (false, member, 1, FREE_STORAGE_BYTES - 1, false),
        (false, member, 2, FREE_STORAGE_BYTES + 4, false),
        (true, member, 2, FREE_STORAGE_BYTES, true),
        (false, other, 2, FREE_STORAGE_BYTES, true),
        (false, owner, CAP + 1, FREE_STORAGE_BYTES, true),
    ] {
        let mut c = admin().await;
        let mut tx = c.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE duetvault_app")
            .execute(&mut *tx)
            .await
            .unwrap();
        let target = if other_space {
            let id = SpaceId::new();
            sqlx::query("INSERT INTO app.spaces(space_id,owner_account_id,generation,epoch,policy_version,membership_version,manifest_version,created_at,updated_at) VALUES($1,$2,1,1,1,1,1,date_trunc('second',clock_timestamp()),date_trunc('second',clock_timestamp()))").bind(id.as_uuid()).bind(owner.expected.account_id.as_uuid()).execute(&mut *tx).await.unwrap();
            id
        } else {
            space
        };
        let result=sqlx::query("UPDATE app.account_quota_ledgers SET generation=generation+1,entries_created=entries_created+1,reserve_writes=reserve_writes+1,last_operation_id=$2,last_operation_item_id=$3,last_operation_upload_id=$4,last_operation_reserve_operation_id=$5,last_operation_space_id=$6,last_operation_actor_account_id=$7,last_operation_device_id=$8,last_operation_bytes=$9,last_operation_bundle_original_bytes=$9,last_operation_limit_bytes=$10 WHERE account_id=$1").bind(owner.expected.account_id.as_uuid()).bind(Uuid::new_v4()).bind(Uuid::new_v4()).bind(Uuid::new_v4()).bind(Uuid::new_v4()).bind(target.as_uuid()).bind(actor.expected.account_id.as_uuid()).bind(actor.device_id.as_uuid()).bind(i64::try_from(bytes).unwrap()).bind(i64::try_from(limit).unwrap()).execute(&mut *tx).await;
        if allowed {
            assert_eq!(
                result.ok().map(|r| r.rows_affected()),
                Some(1),
                "valid reserve head control"
            );
        } else {
            assert_eq!(
                result
                    .err()
                    .and_then(|e| e
                        .as_database_error()
                        .and_then(|d| d.code().map(|v| v.into_owned())))
                    .as_deref(),
                Some("55000"),
                "member-cap SQL state guard"
            );
        }
        tx.rollback().await.unwrap();
    }
}
