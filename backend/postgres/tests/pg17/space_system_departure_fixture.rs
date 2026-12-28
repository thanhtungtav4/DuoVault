use super::{
    admin, now,
    space_fixture::{bound_candidate, confirm, confirm_input, create_input, issue, seed_actor},
    space_upload_fixture::reserve_and_fake_verify,
    store,
};
use duovault_domain::{
    ids::{LifecycleOperationId, SensitiveOperationId, SpaceId, UploadOperationId},
    invite::UnixSeconds,
    lease::{AccessMode, PolicyVersion},
    lifecycle::DeleteMode,
    permission::MemberPermissions,
    sensitive_action::{
        GrantSessionBinding, ReauthenticationMethod, SensitiveAction, VerifiedReauthentication,
    },
    space::Epoch,
    space_config::{SpaceConfig, UnknownDevicePolicy},
};
use duovault_postgres::{
    FixtureCommitUpload, FixtureCommitUploadOutcome, FixtureLifecycleOperation,
    FixtureLifecycleRestoreProof, FixtureReadPresentation, FixtureReserveUpload,
    FixtureVerifiedDevice, PgStore, fixture_lifecycle_binding,
};
use sqlx::Connection;
use uuid::Uuid;

async fn joined(
    pg: &PgStore,
    mode: DeleteMode,
) -> (FixtureVerifiedDevice, FixtureVerifiedDevice, SpaceId) {
    let (owner, cloud) = seed_actor(pg).await;
    pg.bind_fake_verified_device(owner).await.unwrap();
    let mut create = create_input(cloud);
    create.delete_mode = mode;
    create.config = SpaceConfig::new(
        MemberPermissions {
            can_view: true,
            can_add: true,
            can_delete_own_items: false,
            can_delete_space: true,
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
async fn publish(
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
            u64::try_from(
                sqlx::query_scalar::<_, i64>(
                    "SELECT manifest_version FROM app.spaces WHERE space_id=$1"
                )
                .bind(space.as_uuid())
                .fetch_one(&mut admin().await)
                .await
                .unwrap()
            )
            .unwrap(),
        )
        .await
        .unwrap(),
        FixtureCommitUploadOutcome::Committed
    );
    upload
}
async fn operation(space: SpaceId) -> FixtureLifecycleOperation {
    let (e, p): (i64, i64) =
        sqlx::query_as("SELECT epoch,policy_version FROM app.spaces WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    FixtureLifecycleOperation {
        space,
        operation: LifecycleOperationId::new(),
        epoch: Epoch::from_raw(u32::try_from(e).unwrap()).unwrap(),
        policy_version: PolicyVersion::new(u64::try_from(p).unwrap()),
    }
}
fn delete_proof(
    actor: FixtureVerifiedDevice,
    input: FixtureLifecycleOperation,
) -> VerifiedReauthentication {
    let at = UnixSeconds::new(now());
    VerifiedReauthentication::from_server_verification_with_binding_and_session(
        actor.expected.account_id,
        Some(actor.device_id),
        SensitiveOperationId::from_uuid(input.operation.as_uuid()).unwrap(),
        SensitiveAction::DeleteSpace { space: input.space },
        ReauthenticationMethod::VaultPassword,
        at,
        UnixSeconds::new(at.get() + 60),
        fixture_lifecycle_binding(actor, input, false),
        GrantSessionBinding::from_server_session(actor.session_id).unwrap(),
    )
}
fn recover_proof(
    actor: FixtureVerifiedDevice,
    input: FixtureLifecycleOperation,
) -> FixtureLifecycleRestoreProof {
    let at = UnixSeconds::new(now());
    FixtureLifecycleRestoreProof::from_server_verification(
        actor,
        input,
        ReauthenticationMethod::VaultPassword,
        at,
        UnixSeconds::new(at.get() + 60),
    )
}
async fn exact_system_state(space: SpaceId) -> (String, Option<Uuid>, String, i64, i64, i64, i64) {
    sqlx::query_as("SELECT l.phase_kind,m.current_account_id,m.last_departure_cause,s.epoch,s.policy_version,s.membership_version,m.generation FROM app.space_lifecycles l JOIN app.space_memberships m USING(space_id) JOIN app.spaces s USING(space_id) WHERE s.space_id=$1").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap()
}

#[tokio::test]
async fn member_requested_recovery_system_departure_and_old_owner_member_reads_deny() {
    let pg = store().await;
    let (owner, member, space) = joined(&pg, DeleteMode::Recovery24h).await;
    let upload = publish(&pg, member, space).await;
    let old_owner_lease = pg.issue_fake_read_lease(owner, space).await.unwrap();
    let old_member_lease = pg.issue_fake_read_lease(member, space).await.unwrap();
    let ot = pg
        .issue_fake_read_ticket(
            owner,
            space,
            old_owner_lease.lease_id,
            upload.objects[0].object_id,
            0,
            100,
            false,
        )
        .await
        .unwrap();
    let mt = pg
        .issue_fake_read_ticket(
            member,
            space,
            old_member_lease.lease_id,
            upload.objects[0].object_id,
            0,
            100,
            false,
        )
        .await
        .unwrap();
    let challenge = pg
        .issue_fake_read_challenge(owner, ot.ticket_id)
        .await
        .unwrap();
    let op = operation(space).await;
    let held = pg
        .request_fake_space_delete(member, op, delete_proof(member, op))
        .await
        .unwrap();
    assert_eq!(held.phase, "recovery_hold");
    let r = operation(space).await;
    let result = pg
        .recover_fake_space(owner, r, recover_proof(owner, r))
        .await
        .unwrap();
    assert_eq!(result.phase, "open");
    assert_eq!(
        exact_system_state(space).await,
        (
            "open".into(),
            None,
            "system_space_recovered_after_deletion".into(),
            2,
            4,
            3,
            3
        )
    );
    let refs:i64=sqlx::query_scalar("SELECT count(*) FROM app.space_fixture_system_departure_refs WHERE space_id=$1 AND member_account_id=$2 AND lifecycle_operation_id=$3 AND cause='space_recovered_after_deletion'").bind(space.as_uuid()).bind(member.expected.account_id.as_uuid()).bind(r.operation.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(refs, 1);
    // Exact replay reconstructs pair fingerprint from durable ref and keeps
    // the same final live fence; no second departure.
    let retry = FixtureLifecycleOperation {
        epoch: Epoch::from_raw(result.epoch).unwrap(),
        policy_version: PolicyVersion::new(result.policy_version),
        ..r
    };
    assert_eq!(
        pg.recover_fake_space(owner, retry, recover_proof(owner, retry))
            .await
            .unwrap(),
        result
    );
    assert!(pg.issue_fake_read_lease(member, space).await.is_err());
    assert!(
        pg.issue_fake_read_challenge(member, mt.ticket_id)
            .await
            .is_err()
    );
    assert!(
        pg.consume_fake_read_ticket(FixtureReadPresentation {
            ticket: ot.ticket_id,
            challenge: challenge.challenge_id,
            proof: challenge.proof,
            start: 0,
            len: 100
        })
        .await
        .is_err()
    );
    assert!(
        pg.issue_fake_read_challenge(owner, ot.ticket_id)
            .await
            .is_err()
    );
    // Owner regains lease, but fake server never claims actual DEK rotation
    // or upgrades old-epoch ciphertext to the new epoch.
    let fresh = pg.issue_fake_read_lease(owner, space).await.unwrap();
    assert!(
        pg.issue_fake_read_ticket(
            owner,
            space,
            fresh.lease_id,
            upload.objects[0].object_id,
            0,
            100,
            false
        )
        .await
        .is_err()
    );
    let wrong_notice:i64=sqlx::query_scalar("SELECT count(*) FROM app.notification_deliveries WHERE source_operation_id=$1 AND recipient_account_id=$2").bind(r.operation.as_uuid()).bind(member.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(wrong_notice, 0);
}

#[tokio::test]
async fn member_terminal_delete_system_departure_and_exact_quota_release() {
    let pg = store().await;
    let (owner, member, space) = joined(&pg, DeleteMode::Immediate).await;
    let upload = publish(&pg, owner, space).await;
    let op = operation(space).await;
    assert_eq!(
        pg.request_fake_space_delete(owner, op, delete_proof(owner, op))
            .await
            .unwrap()
            .phase,
        "delete_pending_provider"
    );
    let worker = Uuid::new_v4();
    let claim = pg.claim_fake_deletion(worker).await.unwrap().unwrap();
    assert_eq!(claim.object, upload.objects[0].object_id);
    assert!(
        pg.complete_fake_deletion(Uuid::new_v4(), claim.claim, claim.fence, claim.object)
            .await
            .is_err()
    );
    assert!(
        pg.complete_fake_deletion(worker, claim.claim, claim.fence, Uuid::new_v4())
            .await
            .is_err()
    );
    // Native proof fixture only: actual TCP worker independently verifies
    // provider absence in separate app tests.
    pg.complete_fake_deletion(worker, claim.claim, claim.fence, claim.object)
        .await
        .unwrap();
    assert_eq!(
        exact_system_state(space).await,
        (
            "deleted".into(),
            None,
            "system_space_deleted".into(),
            2,
            5,
            3,
            3
        )
    );
    let refs:i64=sqlx::query_scalar("SELECT count(*) FROM app.space_fixture_system_departure_refs WHERE space_id=$1 AND member_account_id=$2 AND cause='space_deleted'").bind(space.as_uuid()).bind(member.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(refs, 1);
    let (q, c): (String, String) = sqlx::query_as(
        "SELECT state,release_cause FROM app.account_quota_ledger_entries WHERE entry_id=$1",
    )
    .bind(upload.item_id.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert_eq!((q, c), ("released".into(), "space_deleted".into()));
    assert!(
        pg.complete_fake_deletion(worker, claim.claim, claim.fence, claim.object)
            .await
            .is_err()
    );
    assert!(pg.issue_fake_read_lease(member, space).await.is_err());
}

#[tokio::test]
async fn member_requested_hold_recover_before_deadline_vs_expiry_before_recover() {
    let pg = store().await;
    for expiry_first in [false, true] {
        let (owner, member, space) = joined(&pg, DeleteMode::Recovery24h).await;
        let upload = publish(&pg, owner, space).await;
        let op = operation(space).await;
        pg.request_fake_space_delete(member, op, delete_proof(member, op))
            .await
            .unwrap();
        let r = operation(space).await;
        if expiry_first {
            // Disposable fixture historical time plant: only hold's 24h
            // anchor is aged, all triggers restored in this transaction;
            // subsequent worker uses real DB current time and normal guards.
            let mut conn = admin().await;
            let mut tx = conn.begin().await.unwrap();
            sqlx::query(
                "ALTER TABLE app.space_lifecycles DISABLE TRIGGER trg_space_lifecycles_guard",
            )
            .execute(&mut *tx)
            .await
            .unwrap();
            sqlx::query("UPDATE app.space_lifecycles SET recovery_requested_at=date_trunc('second',clock_timestamp())-interval '86401 seconds',recovery_deadline=date_trunc('second',clock_timestamp())-interval '1 second' WHERE space_id=$1").bind(space.as_uuid()).execute(&mut *tx).await.unwrap();
            sqlx::query("SET CONSTRAINTS ALL IMMEDIATE")
                .execute(&mut *tx)
                .await
                .unwrap();
            sqlx::query(
                "ALTER TABLE app.space_lifecycles ENABLE TRIGGER trg_space_lifecycles_guard",
            )
            .execute(&mut *tx)
            .await
            .unwrap();
            tx.commit().await.unwrap();
            let worker = Uuid::new_v4();
            let claim = pg.claim_fake_deletion(worker).await.unwrap().unwrap();
            assert_eq!(claim.object, upload.objects[0].object_id);
            assert!(
                pg.recover_fake_space(owner, r, recover_proof(owner, r))
                    .await
                    .is_err()
            );
            pg.complete_fake_deletion(worker, claim.claim, claim.fence, claim.object)
                .await
                .unwrap();
            assert_eq!(exact_system_state(space).await.0, "deleted");
        } else {
            pg.recover_fake_space(owner, r, recover_proof(owner, r))
                .await
                .unwrap();
            assert!(
                pg.claim_fake_deletion(Uuid::new_v4())
                    .await
                    .unwrap()
                    .is_none()
            );
            assert_eq!(exact_system_state(space).await.0, "open");
            let jobs: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM app.space_fixture_deletion_jobs WHERE space_id=$1",
            )
            .bind(space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
            assert_eq!(jobs, 0);
        }
    }
}
