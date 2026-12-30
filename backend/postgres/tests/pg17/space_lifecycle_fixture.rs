use super::{
    admin, now,
    space_fixture::{create_input, seed_actor},
    space_upload_fixture::reserve_and_fake_verify,
    store,
};
use duovault_domain::{
    ids::{LifecycleOperationId, SensitiveOperationId, SpaceId, UploadOperationId},
    invite::UnixSeconds,
    lease::PolicyVersion,
    lifecycle::DeleteMode,
    sensitive_action::{
        GrantSessionBinding, ReauthenticationMethod, SensitiveAction, VerifiedReauthentication,
    },
    space::Epoch,
};
use duovault_postgres::{
    FixtureCommitUpload, FixtureLifecycleOperation, FixtureLifecycleRestoreProof,
    FixtureVerifiedDevice, fixture_lifecycle_binding,
};
use uuid::Uuid;
async fn manifest(space: duovault_domain::ids::SpaceId) -> u64 {
    let n: i64 = sqlx::query_scalar("SELECT manifest_version FROM app.spaces WHERE space_id=$1")
        .bind(space.as_uuid())
        .fetch_one(&mut admin().await)
        .await
        .unwrap();
    u64::try_from(n).unwrap()
}

pub(super) async fn operation(space: SpaceId) -> FixtureLifecycleOperation {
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
pub(super) fn delete_proof(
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
pub(super) fn recover_proof(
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
async fn space(
    pg: &duovault_postgres::PgStore,
    mode: DeleteMode,
) -> (FixtureVerifiedDevice, SpaceId) {
    let (owner, cloud) = seed_actor(pg).await;
    pg.bind_fake_verified_device(owner).await.unwrap();
    let mut input = create_input(cloud);
    input.delete_mode = mode;
    pg.create_fake_space(owner, input).await.unwrap();
    (owner, input.space_id)
}
#[tokio::test]
async fn lifecycle_owner_hold_recover_exact_deadline_and_fence() {
    let pg = store().await;
    let (owner, space) = space(&pg, DeleteMode::Recovery24h).await;
    let upload = reserve_and_fake_verify(&pg, owner, space).await;
    let pending = FixtureCommitUpload {
        space_id: space,
        upload_id: upload.upload_id,
        operation_id: UploadOperationId::new(),
    };
    let before: i64 =
        sqlx::query_scalar("SELECT upload_state_version FROM app.spaces WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    let input = operation(space).await;
    let held = pg
        .request_fake_space_delete(owner, input, delete_proof(owner, input))
        .await
        .unwrap();
    assert_eq!(held.phase, "recovery_hold");
    let (at,deadline):(i64,i64)=sqlx::query_as("SELECT extract(epoch FROM recovery_requested_at)::bigint,extract(epoch FROM recovery_deadline)::bigint FROM app.space_lifecycles WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(deadline - at, 86400);
    assert_eq!(held.recovery_deadline, Some(deadline));
    assert!(pg.issue_fake_read_lease(owner, space).await.is_err());
    assert!(
        pg.commit_fake_space_upload(owner, pending, manifest(space).await)
            .await
            .is_err()
    );
    assert!(!pg.escalate_due_fake_space_deletion().await.unwrap());
    // Raw app cannot forge an early receipt or future-date observation to
    // satisfy the exact elapsed 30-day threshold. No clock plant.
    use sqlx::Connection;
    let mut app = sqlx::PgConnection::connect(super::url(super::APP_URL_VAR).as_str())
        .await
        .unwrap();
    let insert = "INSERT INTO app.space_fixture_deletion_escalations(space_id,episode_operation_id,episode_started_at,observed_at,phase_kind) SELECT space_id,episode_operation_id,episode_started_at,CASE WHEN $2 THEN episode_started_at+interval '2592000 seconds' ELSE pg_catalog.date_trunc('second',pg_catalog.clock_timestamp()) END,'recovery_hold' FROM app.space_fixture_deletion_episodes WHERE space_id=$1";
    for future in [false, true] {
        assert!(
            sqlx::query(insert)
                .bind(space.as_uuid())
                .bind(future)
                .execute(&mut app)
                .await
                .is_err()
        );
    }

    let held_version: i64 =
        sqlx::query_scalar("SELECT upload_state_version FROM app.spaces WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    assert!(held_version > before);
    let retry = FixtureLifecycleOperation {
        epoch: Epoch::from_raw(held.epoch).unwrap(),
        policy_version: PolicyVersion::new(held.policy_version),
        ..input
    };
    assert_eq!(
        pg.request_fake_space_delete(owner, retry, delete_proof(owner, retry))
            .await
            .unwrap(),
        held
    );
    let restore = operation(space).await;
    let opened = pg
        .recover_fake_space(owner, restore, recover_proof(owner, restore))
        .await
        .unwrap();
    assert_eq!(opened.phase, "open");
    assert_eq!(opened.epoch, held.epoch + 1);
    assert!(pg.issue_fake_read_lease(owner, space).await.is_ok());
    let reopened_version: i64 =
        sqlx::query_scalar("SELECT upload_state_version FROM app.spaces WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    assert!(reopened_version > held_version);
    assert!(
        pg.commit_fake_space_upload(owner, pending, manifest(space).await)
            .await
            .is_err()
    );
    let actual_episodes:(i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM app.space_fixture_deletion_episodes WHERE space_id=$1),(SELECT count(*) FROM app.space_fixture_deletion_escalations WHERE space_id=$1)").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(actual_episodes, (1, 0));
}
#[tokio::test]
async fn lifecycle_immediate_verified_worker_cas_terminal_quota_audit() {
    let pg = store().await;
    let (owner, space) = space(&pg, DeleteMode::Immediate).await;
    let upload = reserve_and_fake_verify(&pg, owner, space).await;
    pg.commit_fake_space_upload(
        owner,
        FixtureCommitUpload {
            space_id: space,
            upload_id: upload.upload_id,
            operation_id: UploadOperationId::new(),
        },
        manifest(space).await,
    )
    .await
    .unwrap();
    let input = operation(space).await;
    assert_eq!(
        pg.request_fake_space_delete(owner, input, delete_proof(owner, input))
            .await
            .unwrap()
            .phase,
        "delete_pending_provider"
    );
    let w = Uuid::new_v4();
    let c = pg.claim_fake_deletion(w).await.unwrap().unwrap();
    assert!(
        pg.resolve_fake_deletion(Uuid::new_v4(), c.claim, c.fence)
            .await
            .is_err()
    );
    assert!(
        pg.complete_fake_deletion(w, c.claim, c.fence + 1, c.object)
            .await
            .is_err()
    );
    assert!(
        pg.complete_fake_deletion(w, c.claim, c.fence, Uuid::new_v4())
            .await
            .is_err()
    );
    assert_eq!(
        pg.resolve_fake_deletion(w, c.claim, c.fence).await.unwrap(),
        c
    );
    // Native uses a fixture verifier assertion; actual provider evidence is
    // exercised in the app child TCP journey separately.
    pg.complete_fake_deletion(w, c.claim, c.fence, c.object)
        .await
        .unwrap();
    while let Some(c) = pg.claim_fake_deletion(w).await.unwrap() {
        pg.resolve_fake_deletion(w, c.claim, c.fence).await.unwrap();
        pg.complete_fake_deletion(w, c.claim, c.fence, c.object)
            .await
            .unwrap();
    }
    let (phase,audit,markers,remaining):(String,String,i64,i64)=sqlx::query_as("SELECT l.phase_kind,a.phase,(SELECT count(*) FROM app.account_quota_ledger_markers WHERE space_id=l.space_id AND marker_kind='space_release'),(SELECT count(*) FROM app.space_audit_log_entries WHERE space_id=l.space_id) FROM app.space_lifecycles l JOIN app.space_audit_logs a USING(space_id) WHERE l.space_id=$1").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(
        (phase.as_str(), audit.as_str(), markers, remaining),
        ("deleted", "deleted", 1, 0)
    );
    assert!(pg.issue_fake_read_lease(owner, space).await.is_err());
}

pub(super) async fn timed_space(
    pg: &duovault_postgres::PgStore,
    behavior: duovault_domain::lifecycle::ExpiryBehavior,
    mode: DeleteMode,
    duration: i64,
) -> (FixtureVerifiedDevice, SpaceId, i64) {
    use duovault_domain::{
        lease::AccessMode,
        permission::MemberPermissions,
        space_config::{ExpiryStart, SpaceConfig, SpaceExpiry, UnknownDevicePolicy},
    };
    let (owner, cloud) = seed_actor(pg).await;
    pg.bind_fake_verified_device(owner).await.unwrap();
    let mut input = create_input(cloud);
    input.delete_mode = mode;
    input.config = SpaceConfig::new(
        MemberPermissions {
            can_view: true,
            can_add: false,
            can_delete_own_items: false,
            can_delete_space: false,
        },
        AccessMode::TimeLimited,
        Some(SpaceExpiry::new(duration, ExpiryStart::FromCreation, behavior).unwrap()),
        true,
        false,
        UnknownDevicePolicy::Block,
    )
    .unwrap();
    pg.create_fake_space(owner, input).await.unwrap();
    let deadline:i64=sqlx::query_scalar("SELECT extract(epoch FROM created_at)::bigint+expiry_duration_secs FROM app.space_configurations WHERE space_id=$1").bind(input.space_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    (owner, input.space_id, deadline)
}
#[tokio::test]
async fn lifecycle_real_expiry_before_and_after_upload_commit() {
    use duovault_domain::lifecycle::ExpiryBehavior;
    let pg = store().await;
    let (a, sa, da) =
        timed_space(&pg, ExpiryBehavior::CeaseAccess, DeleteMode::Recovery24h, 6).await;
    let (b, sb, db) =
        timed_space(&pg, ExpiryBehavior::CeaseAccess, DeleteMode::Recovery24h, 6).await;
    let ua = reserve_and_fake_verify(&pg, a, sa).await;
    let ub = reserve_and_fake_verify(&pg, b, sb).await;
    pg.commit_fake_space_upload(
        a,
        FixtureCommitUpload {
            space_id: sa,
            upload_id: ua.upload_id,
            operation_id: UploadOperationId::new(),
        },
        manifest(sa).await,
    )
    .await
    .unwrap();
    let pending = FixtureCommitUpload {
        space_id: sb,
        upload_id: ub.upload_id,
        operation_id: UploadOperationId::new(),
    };
    tokio::time::sleep(std::time::Duration::from_secs(
        u64::try_from((da.max(db) - now()).max(0) + 1).unwrap(),
    ))
    .await;
    // Deadline is independently effective before worker observation.
    assert!(
        pg.commit_fake_space_upload(b, pending, manifest(sb).await)
            .await
            .is_err()
    );
    let observed: bool = sqlx::query_scalar(
        "SELECT expired_awaiting_extension FROM app.space_lifecycles WHERE space_id=$1",
    )
    .bind(sb.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert!(!observed);
    assert!(pg.issue_fake_read_lease(b, sb).await.is_err());
    for _ in 0..2 {
        assert!(pg.observe_due_fake_space_expiry().await.unwrap())
    }
    assert!(!pg.observe_due_fake_space_expiry().await.unwrap());
    assert!(
        pg.commit_fake_space_upload(b, pending, manifest(sb).await)
            .await
            .is_err()
    );
    let counts:(i64,i64,i64)=sqlx::query_as("SELECT count(*) FILTER(WHERE l.expired_awaiting_extension), (SELECT count(*) FROM app.space_item_uploads WHERE space_id=$1 AND state='committed'),(SELECT count(*) FROM app.space_item_uploads WHERE space_id=$2 AND state='committed') FROM app.space_lifecycles l WHERE space_id IN($1,$2)").bind(sa.as_uuid()).bind(sb.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(counts, (2, 1, 0));
}
#[tokio::test]
async fn lifecycle_expiry_delete_space_observed_then_verified_empty_terminal() {
    use duovault_domain::lifecycle::ExpiryBehavior;
    let pg = store().await;
    let (owner, space, deadline) =
        timed_space(&pg, ExpiryBehavior::DeleteSpace, DeleteMode::Immediate, 3).await;
    assert!(!pg.observe_due_fake_space_expiry().await.unwrap());
    tokio::time::sleep(std::time::Duration::from_secs(
        u64::try_from((deadline - now()).max(0) + 1).unwrap(),
    ))
    .await;
    assert!(pg.observe_due_fake_space_expiry().await.unwrap());
    let phase: String =
        sqlx::query_scalar("SELECT phase_kind FROM app.space_lifecycles WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    assert_eq!(phase, "delete_pending_provider");
    assert!(pg.issue_fake_read_lease(owner, space).await.is_err());
    assert!(
        pg.claim_fake_deletion(Uuid::new_v4())
            .await
            .unwrap()
            .is_none()
    );
    let phase: String =
        sqlx::query_scalar("SELECT phase_kind FROM app.space_lifecycles WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    assert_eq!(phase, "deleted");
}
