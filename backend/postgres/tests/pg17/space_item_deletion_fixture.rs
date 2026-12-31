use super::{
    admin, now,
    space_fixture::{
        bound_candidate, confirm, confirm_input, create_input, issue, new_space, seed_actor,
        wait_registry_queue,
    },
    space_upload_fixture::reserve_and_fake_verify,
    store,
};
use duovault_domain::{
    ids::{
        ItemId, ItemOperationId, LifecycleOperationId, MembershipOperationId, SensitiveOperationId,
        SpaceId, UploadOperationId,
    },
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
    FixtureCommitUpload, FixtureCommitUploadOutcome, FixtureItemMutation, FixtureItemOperation,
    FixtureItemRestoreProof, FixtureMemberDeparture, FixtureMemberWithdrawProof,
    FixtureReadPresentation, FixtureReserveUpload, FixtureVerifiedDevice, PgStore,
    fixture_item_binding,
};
use sqlx::Connection;

async fn manifest(space: duovault_domain::ids::SpaceId) -> u64 {
    let n: i64 = sqlx::query_scalar("SELECT manifest_version FROM app.spaces WHERE space_id=$1")
        .bind(space.as_uuid())
        .fetch_one(&mut admin().await)
        .await
        .unwrap();
    u64::try_from(n).unwrap()
}

async fn published(
    pg: &PgStore,
    actor: FixtureVerifiedDevice,
    space: SpaceId,
) -> FixtureReserveUpload {
    let upload = reserve_and_fake_verify(pg, actor, space).await;
    assert_eq!(
        pg.commit_fake_space_upload(
            actor,
            FixtureCommitUpload {
                space_id: space,
                upload_id: upload.upload_id,
                operation_id: UploadOperationId::new()
            },
            manifest(space).await
        )
        .await
        .unwrap(),
        FixtureCommitUploadOutcome::Committed
    );
    upload
}
async fn two_people(
    pg: &PgStore,
    can_delete: bool,
) -> (FixtureVerifiedDevice, FixtureVerifiedDevice, SpaceId) {
    let (owner, cloud) = seed_actor(pg).await;
    pg.bind_fake_verified_device(owner).await.unwrap();
    let mut create = create_input(cloud);
    create.config = SpaceConfig::new(
        MemberPermissions {
            can_view: true,
            can_add: true,
            can_delete_own_items: can_delete,
            can_delete_space: false,
        },
        AccessMode::Free,
        None,
        true,
        false,
        UnknownDevicePolicy::Block,
    )
    .unwrap();
    pg.create_fake_space(owner, create).await.unwrap();
    let member = bound_candidate(pg).await;
    let proof = issue(pg, owner, create.space_id).await;
    pg.consume_fake_invite(member, proof).await.unwrap();
    confirm(pg, owner, confirm_input(proof, member))
        .await
        .unwrap();
    (owner, member, create.space_id)
}
pub(super) async fn operation(space: SpaceId, item: ItemId) -> FixtureItemOperation {
    let(e,p,g):(i64,i64,i64)=sqlx::query_as("SELECT s.epoch,s.policy_version,d.generation FROM app.spaces s JOIN app.space_item_deletions d USING(space_id) WHERE s.space_id=$1 AND d.item_id=$2").bind(space.as_uuid()).bind(item.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    FixtureItemOperation {
        space_id: space,
        item_id: item,
        operation_id: ItemOperationId::new(),
        item_generation: u64::try_from(g).unwrap(),
        epoch: Epoch::from_raw(u32::try_from(e).unwrap()).unwrap(),
        policy_version: PolicyVersion::new(u64::try_from(p).unwrap()),
    }
}
pub(super) fn delete_proof(
    actor: FixtureVerifiedDevice,
    input: FixtureItemOperation,
) -> VerifiedReauthentication {
    let at = UnixSeconds::new(now());
    VerifiedReauthentication::from_server_verification_with_binding_and_session(
        actor.expected.account_id,
        Some(actor.device_id),
        SensitiveOperationId::from_uuid(input.operation_id.as_uuid()).unwrap(),
        SensitiveAction::DeleteItem {
            space: input.space_id,
            item: input.item_id,
        },
        ReauthenticationMethod::VaultPassword,
        at,
        UnixSeconds::new(at.get() + 60),
        fixture_item_binding(actor, input, false),
        GrantSessionBinding::from_server_session(actor.session_id).unwrap(),
    )
}
fn restore_proof(
    actor: FixtureVerifiedDevice,
    input: FixtureItemOperation,
) -> FixtureItemRestoreProof {
    let at = UnixSeconds::new(now());
    FixtureItemRestoreProof::from_server_verification(
        actor,
        input,
        ReauthenticationMethod::VaultPassword,
        at,
        UnixSeconds::new(at.get() + 60),
    )
}
async fn state(space: SpaceId, item: ItemId) -> (String, i64, String) {
    sqlx::query_as("SELECT d.state,d.generation,q.state FROM app.space_item_deletions d JOIN app.account_quota_ledger_entries q ON q.space_id=d.space_id AND q.entry_id=d.item_id WHERE d.space_id=$1 AND d.item_id=$2").bind(space.as_uuid()).bind(item.as_uuid()).fetch_one(&mut admin().await).await.unwrap()
}

#[tokio::test]
async fn item_permission_hold_restore_exact_retry_and_no_quota_release() {
    let pg = store().await;
    let (owner, member, space) = two_people(&pg, true).await;
    let own = published(&pg, owner, space).await;
    let member_item = published(&pg, member, space).await;
    let op = operation(space, own.item_id).await;
    assert!(
        pg.request_fake_item_delete(member, op, delete_proof(member, op))
            .await
            .is_err()
    );
    let stranger = bound_candidate(&pg).await;
    assert!(
        pg.request_fake_item_delete(stranger, op, delete_proof(stranger, op))
            .await
            .is_err()
    );
    let op = operation(space, member_item.item_id).await;
    assert_eq!(
        pg.request_fake_item_delete(member, op, delete_proof(member, op))
            .await
            .unwrap(),
        FixtureItemMutation::Applied
    );
    assert_eq!(
        state(space, member_item.item_id).await,
        ("recovery_hold".into(), 1, "used".into())
    );
    assert_eq!(
        pg.request_fake_item_delete(member, op, delete_proof(member, op))
            .await
            .unwrap(),
        FixtureItemMutation::AlreadyApplied
    );
    let r = operation(space, member_item.item_id).await;
    assert!(
        pg.restore_fake_item(member, r, restore_proof(member, r))
            .await
            .is_err()
    );
    assert!(
        pg.restore_fake_item(owner, r, restore_proof(member, r))
            .await
            .is_err()
    );
    assert_eq!(
        pg.restore_fake_item(owner, r, restore_proof(owner, r))
            .await
            .unwrap(),
        FixtureItemMutation::Applied
    );
    assert_eq!(
        state(space, member_item.item_id).await,
        ("present".into(), 2, "used".into())
    );
    assert_eq!(
        pg.restore_fake_item(owner, r, restore_proof(owner, r))
            .await
            .unwrap(),
        FixtureItemMutation::AlreadyApplied
    );
    // Historical exact retry cannot delete a restored item again.
    assert_eq!(
        pg.request_fake_item_delete(member, op, delete_proof(member, op))
            .await
            .unwrap(),
        FixtureItemMutation::AlreadyApplied
    );
    assert_eq!(
        state(space, member_item.item_id).await,
        ("present".into(), 2, "used".into())
    );
    let owner_delete = operation(space, member_item.item_id).await;
    assert_eq!(
        pg.request_fake_item_delete(owner, owner_delete, delete_proof(owner, owner_delete))
            .await
            .unwrap(),
        FixtureItemMutation::Applied
    );
    // Durable notification recipients bound to member, no blanket owner
    // notification for self-deletion and no worker direct DML.
    let notices:i64=sqlx::query_scalar("SELECT count(*) FROM app.notification_deliveries WHERE source_operation_id=$1 AND recipient_account_id=$2 AND source_kind='item_deletion' AND subkind='deletion_requested'").bind(owner_delete.operation_id.as_uuid()).bind(member.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert!(notices >= 1);
    let mut conn = admin().await;
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_worker")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(
        sqlx::query("UPDATE app.space_item_deletions SET generation=generation+1 WHERE item_id=$1")
            .bind(member_item.item_id.as_uuid())
            .execute(&mut *tx)
            .await
            .is_err()
    );
    tx.rollback().await.unwrap();
    assert_eq!(
        state(space, member_item.item_id).await,
        ("recovery_hold".into(), 3, "used".into())
    );
}

#[tokio::test]
async fn item_delete_ticket_issue_both_commit_orders_and_restore_no_replay() {
    let pg = store().await;
    for delete_first in [true, false] {
        let (owner, space) = new_space(&pg).await;
        let upload = published(&pg, owner, space).await;
        let object = upload.objects[0].object_id;
        let op = operation(space, upload.item_id).await;
        let lease = pg.issue_fake_read_lease(owner, space).await.unwrap();
        // Pre-issued challenge must not be usable after deletion, even if
        // subsequent restore makes the item visible again.
        let prior = pg
            .issue_fake_read_ticket(owner, space, lease.lease_id, object, 0, 100, false)
            .await
            .unwrap();
        let challenge = pg
            .issue_fake_read_challenge(owner, prior.ticket_id)
            .await
            .unwrap();
        let presentation = FixtureReadPresentation {
            ticket: prior.ticket_id,
            challenge: challenge.challenge_id,
            proof: challenge.proof,
            start: 0,
            len: 100,
        };
        let mut conn = admin().await;
        let mut blocker = conn.begin().await.unwrap();
        sqlx::query(
            "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
        )
        .bind(owner.expected.account_id.as_uuid())
        .execute(&mut *blocker)
        .await
        .unwrap();
        let launch_delete = || {
            let pg = pg.clone();
            tokio::spawn(async move {
                pg.request_fake_item_delete(owner, op, delete_proof(owner, op))
                    .await
            })
        };
        let launch_issue = || {
            let pg = pg.clone();
            tokio::spawn(async move {
                pg.issue_fake_read_ticket(owner, space, lease.lease_id, object, 0, 100, false)
                    .await
            })
        };
        let (a, b) = if delete_first {
            let a = launch_delete();
            wait_registry_queue(1).await;
            let b = launch_issue();
            wait_registry_queue(2).await;
            (a, b)
        } else {
            let b = launch_issue();
            wait_registry_queue(1).await;
            let a = launch_delete();
            wait_registry_queue(2).await;
            (a, b)
        };
        blocker.commit().await.unwrap();
        assert_eq!(a.await.unwrap().unwrap(), FixtureItemMutation::Applied);
        assert_eq!(b.await.unwrap().is_err(), delete_first);
        assert!(pg.consume_fake_read_ticket(presentation).await.is_err());
        let r = operation(space, upload.item_id).await;
        pg.restore_fake_item(owner, r, restore_proof(owner, r))
            .await
            .unwrap();
        assert!(
            pg.issue_fake_read_challenge(owner, prior.ticket_id)
                .await
                .is_err()
        );
        let fresh = pg
            .issue_fake_read_ticket(owner, space, lease.lease_id, object, 0, 100, false)
            .await
            .unwrap();
        assert!(
            pg.issue_fake_read_challenge(owner, fresh.ticket_id)
                .await
                .is_ok()
        );
    }
}

#[tokio::test]
async fn item_consume_before_delete_has_no_further_egress() {
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let upload = published(&pg, owner, space).await;
    let lease = pg.issue_fake_read_lease(owner, space).await.unwrap();
    let ticket = pg
        .issue_fake_read_ticket(
            owner,
            space,
            lease.lease_id,
            upload.objects[0].object_id,
            0,
            100,
            false,
        )
        .await
        .unwrap();
    let challenge = pg
        .issue_fake_read_challenge(owner, ticket.ticket_id)
        .await
        .unwrap();
    pg.consume_fake_read_ticket(FixtureReadPresentation {
        ticket: ticket.ticket_id,
        challenge: challenge.challenge_id,
        proof: challenge.proof,
        start: 0,
        len: 100,
    })
    .await
    .unwrap();
    let p = pg
        .permit_fake_read_chunk(ticket.ticket_id, 40)
        .await
        .unwrap();
    pg.serve_fake_read_permit(p.permit).await.unwrap();
    let op = operation(space, upload.item_id).await;
    pg.request_fake_item_delete(owner, op, delete_proof(owner, op))
        .await
        .unwrap();
    assert!(pg.egress_fake_read_permit(p.permit, 40).await.is_err());
    assert!(
        pg.permit_fake_read_chunk(ticket.ticket_id, 60)
            .await
            .is_err()
    );
    let bytes: i64 = sqlx::query_scalar(
        "SELECT egress_bytes FROM app.space_fixture_read_progress WHERE ticket_id=$1",
    )
    .bind(ticket.ticket_id.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert_eq!(bytes, 0);
}

#[tokio::test]
async fn member_withdraw_and_owner_commit_both_commit_orders() {
    let pg = store().await;
    for withdraw_first in [true, false] {
        let (owner, member, space) = two_people(&pg, false).await;
        let member_item = published(&pg, member, space).await;
        let owned = published(&pg, owner, space).await;
        let owner_upload = reserve_and_fake_verify(&pg, owner, space).await;
        let op = operation(space, member_item.item_id).await;
        // Member lacks ordinary delete-own permission, but withdrawal is
        // separate domain action for an active primary member.
        assert!(
            pg.request_fake_item_delete(member, op, delete_proof(member, op))
                .await
                .is_err()
        );
        let input = FixtureMemberDeparture {
            space,
            owner: owner.expected.account_id,
            member: member.expected.account_id,
            membership_operation: MembershipOperationId::new(),
            lifecycle_operation: LifecycleOperationId::new(),
            epoch: op.epoch,
            policy_version: op.policy_version,
        };
        let at = UnixSeconds::new(now());
        let proof = FixtureMemberWithdrawProof::from_server_verification(
            member,
            input,
            ReauthenticationMethod::VaultPassword,
            at,
            UnixSeconds::new(at.get() + 60),
        );
        let commit = FixtureCommitUpload {
            space_id: space,
            upload_id: owner_upload.upload_id,
            operation_id: UploadOperationId::new(),
        };
        let mut conn = admin().await;
        let mut blocker = conn.begin().await.unwrap();
        sqlx::query(
            "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
        )
        .bind(owner.expected.account_id.as_uuid())
        .execute(&mut *blocker)
        .await
        .unwrap();
        let launch_withdraw = || {
            let pg = pg.clone();
            tokio::spawn(async move { pg.withdraw_fake_space_member(member, input, proof).await })
        };
        let expected_manifest = manifest(space).await;
        let launch_commit = || {
            let pg = pg.clone();
            tokio::spawn(async move {
                pg.commit_fake_space_upload(owner, commit, expected_manifest)
                    .await
            })
        };
        let (a, b) = if withdraw_first {
            let a = launch_withdraw();
            wait_registry_queue(1).await;
            let b = launch_commit();
            wait_registry_queue(2).await;
            (a, b)
        } else {
            let b = launch_commit();
            wait_registry_queue(1).await;
            let a = launch_withdraw();
            wait_registry_queue(2).await;
            (a, b)
        };
        blocker.commit().await.unwrap();
        a.await.unwrap().unwrap();
        assert_eq!(b.await.unwrap().is_err(), withdraw_first);
        assert_eq!(
            state(space, member_item.item_id).await,
            ("recovery_hold".into(), 1, "used".into())
        );
        assert_eq!(
            state(space, owned.item_id).await,
            ("present".into(), 0, "used".into())
        );
        let pending:(String,Option<uuid::Uuid>,String)=sqlx::query_as("SELECT u.state,m.current_account_id,m.last_departure_cause FROM app.space_item_uploads u JOIN app.space_memberships m USING(space_id) WHERE u.upload_id=$1").bind(owner_upload.upload_id.as_uuid()).fetch_one(&mut conn).await.unwrap();
        assert_eq!(
            pending,
            (
                if withdraw_first {
                    "reserved".into()
                } else {
                    "committed".into()
                },
                None,
                "left_withdraw_own_items".into()
            )
        );
        assert!(pg.issue_fake_read_lease(member, space).await.is_err());
        // Fresh owner publication after a failed stale commit proves audit
        // recovery_deadline was cleared rather than poisoning the append.
        let _ = published(&pg, owner, space).await;
    }
}

#[tokio::test]
async fn n_last_operation_item_audit_quota_cross_family() {
    use duovault_domain::ids::TransferId;
    use duovault_postgres::FixtureQuotaTransferPreview;

    async fn audit(space: SpaceId, kind: &str, item: ItemId, hold: bool) {
        let (actual, target, has_deadline, same, unused): (String, Option<uuid::Uuid>, bool, bool, i64) =
            sqlx::query_as("SELECT h.last_operation_entry_kind,h.last_operation_item_id,h.last_operation_recovery_deadline IS NOT NULL,h.last_operation_id=e.source_operation_id AND h.last_operation_source_kind=e.source_kind AND h.last_operation_actor_kind=e.actor_kind AND h.last_operation_actor_account_id IS NOT DISTINCT FROM e.actor_account_id AND h.last_operation_item_id IS NOT DISTINCT FROM e.item_id AND h.last_operation_recovery_deadline IS NOT DISTINCT FROM e.recovery_deadline AND h.last_operation_recorded_at=e.occurred_at AND h.last_operation_sequence=e.sequence, num_nonnulls(h.last_operation_changed_fields_bits,h.last_operation_migration_mode,h.last_operation_failure_cause,h.last_operation_authorization_lost_side,h.last_operation_aborter,h.last_operation_cleanup_kind,h.last_operation_purged_count,h.last_operation_through_sequence,h.last_operation_entry_count)::bigint FROM app.space_audit_logs h JOIN app.space_audit_log_entries e ON e.space_id=h.space_id AND e.sequence=h.last_sequence WHERE h.space_id=$1 AND h.last_operation_kind='append'")
                .bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
        assert_eq!(
            (actual.as_str(), target, has_deadline, same, unused),
            (kind, Some(item.as_uuid()), hold, true, 0)
        );
    }
    async fn deletion(
        space: SpaceId,
        item: ItemId,
        op: FixtureItemOperation,
        actor: FixtureVerifiedDevice,
        kind: &str,
        has_cause: bool,
    ) {
        let actual: (uuid::Uuid, String, bool, uuid::Uuid) = sqlx::query_as("SELECT last_operation_id,last_operation_kind,last_operation_cause IS NOT NULL,last_operation_actor_account_id FROM app.space_item_deletions WHERE space_id=$1 AND item_id=$2")
            .bind(space.as_uuid()).bind(item.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
        assert_eq!(
            actual,
            (
                op.operation_id.as_uuid(),
                kind.into(),
                has_cause,
                actor.expected.account_id.as_uuid()
            )
        );
    }

    let pg = store().await;
    let (owner, member, space) = two_people(&pg, true).await;
    let first = published(&pg, member, space).await;
    audit(space, "item_added", first.item_id, false).await;
    let cut = operation(space, first.item_id).await;
    assert_eq!(
        pg.request_fake_item_delete(member, cut, delete_proof(member, cut))
            .await
            .unwrap(),
        FixtureItemMutation::Applied
    );
    deletion(space, first.item_id, cut, member, "request_deletion", true).await;
    audit(space, "item_deletion_requested", first.item_id, true).await;

    // Another item publishes while the first is in recovery hold. This is
    // a real append by a different writer after a non-null recovery deadline.
    let pending = reserve_and_fake_verify(&pg, owner, space).await;
    let (kind, item, upload, actor): (String, uuid::Uuid, uuid::Uuid, uuid::Uuid) = sqlx::query_as(
        "SELECT last_operation_kind,last_operation_item_id,last_operation_upload_id,last_operation_actor_account_id FROM app.account_quota_ledgers WHERE account_id=$1")
        .bind(owner.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(
        (kind.as_str(), item, upload, actor),
        (
            "reserve",
            pending.item_id.as_uuid(),
            pending.upload_id.as_uuid(),
            owner.expected.account_id.as_uuid()
        )
    );
    let commit = FixtureCommitUpload {
        space_id: space,
        upload_id: pending.upload_id,
        operation_id: UploadOperationId::new(),
    };
    assert_eq!(
        pg.commit_fake_space_upload(owner, commit, manifest(space).await)
            .await
            .unwrap(),
        FixtureCommitUploadOutcome::Committed
    );
    audit(space, "item_added", pending.item_id, false).await;
    let upload: (String, uuid::Uuid, uuid::Uuid, bool) = sqlx::query_as("SELECT last_operation_kind,last_operation_id,last_operation_actor_account_id,last_operation_abort_cause IS NULL FROM app.space_item_uploads WHERE upload_id=$1")
        .bind(pending.upload_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(
        upload,
        (
            "commit".into(),
            commit.operation_id.as_uuid(),
            owner.expected.account_id.as_uuid(),
            true
        )
    );
    let (kind, item, bytes, unused): (String, uuid::Uuid, i64, i64) = sqlx::query_as(
        "SELECT last_operation_kind,last_operation_item_id,last_operation_bytes::bigint,num_nonnulls(last_operation_upload_id,last_operation_reserve_operation_id,last_operation_actor_account_id,last_operation_device_id,last_operation_owner_at_reserve_account_id,last_operation_destination_connection_id,last_operation_epoch,last_operation_policy_version,last_operation_bundle_original_bytes,last_operation_bundle_optimized_bytes,last_operation_bundle_preview_bytes,last_operation_provider_reserved,last_operation_deadline_at,last_operation_max_evidence_window_secs,last_operation_limit_bytes,last_operation_provider_available_bytes)::bigint FROM app.account_quota_ledgers WHERE account_id=$1")
        .bind(owner.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(
        (kind.as_str(), item, bytes, unused),
        ("convert", pending.item_id.as_uuid(), 100, 0)
    );
    // Independent loader reconstructs the complete actual quota record and
    // performs a domain-only preview (rollback, no ownership mutation).
    assert_eq!(
        pg.test_preview_fixture_transfer_quota(
            owner.expected.account_id,
            member.expected.account_id,
            space,
            TransferId::new()
        )
        .await
        .unwrap(),
        FixtureQuotaTransferPreview {
            moved_count: 2,
            moved_bytes: 200,
            used_after_bytes: 200,
            committed_after_bytes: 200
        }
    );

    let restore = operation(space, first.item_id).await;
    assert_eq!(
        pg.restore_fake_item(owner, restore, restore_proof(owner, restore))
            .await
            .unwrap(),
        FixtureItemMutation::Applied
    );
    deletion(space, first.item_id, restore, owner, "restore", false).await;
    audit(space, "item_restored", first.item_id, false).await;
    assert_eq!(
        pg.restore_fake_item(owner, restore, restore_proof(owner, restore))
            .await
            .unwrap(),
        FixtureItemMutation::AlreadyApplied
    );
    let next = operation(space, first.item_id).await;
    assert_eq!(
        pg.request_fake_item_delete(owner, next, delete_proof(owner, next))
            .await
            .unwrap(),
        FixtureItemMutation::Applied
    );
    deletion(space, first.item_id, next, owner, "request_deletion", true).await;
    audit(space, "item_deletion_requested", first.item_id, true).await;
    assert_eq!(
        state(space, first.item_id).await,
        ("recovery_hold".into(), 3, "used".into())
    );
}
