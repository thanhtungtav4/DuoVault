use super::{
    admin, now,
    space_fixture::{bound_candidate, confirm, confirm_input, issue, new_space},
    space_upload_fixture::reserve_and_fake_verify,
    store,
};
use duovault_domain::{
    ids::{LifecycleOperationId, SensitiveOperationId, SpaceId, TransferId, UploadOperationId},
    invite::UnixSeconds,
    lease::PolicyVersion,
    sensitive_action::{
        GrantSessionBinding, ReauthenticationMethod, SensitiveAction, VerifiedReauthentication,
    },
    space::Epoch,
};
use duovault_postgres::{
    FixtureCommitUpload, FixtureReadPresentation, FixtureTransferMutation,
    FixtureTransferOperation, FixtureTransferReadiness, FixtureVerifiedDevice, PgStore,
    fixture_transfer_binding,
};
use sqlx::Connection;

pub(super) async fn joined(
    pg: &PgStore,
) -> (FixtureVerifiedDevice, FixtureVerifiedDevice, SpaceId) {
    let (owner, space) = new_space(pg).await;
    let member = bound_candidate(pg).await;
    let invite = issue(pg, owner, space).await;
    pg.consume_fake_invite(member, invite).await.unwrap();
    confirm(pg, owner, confirm_input(invite, member))
        .await
        .unwrap();
    (owner, member, space)
}

pub(super) async fn intent(
    space: SpaceId,
    member: FixtureVerifiedDevice,
) -> FixtureTransferOperation {
    let (epoch, policy): (i64, i64) =
        sqlx::query_as("SELECT epoch,policy_version FROM app.spaces WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    FixtureTransferOperation {
        space,
        operation: LifecycleOperationId::new(),
        transfer: TransferId::new(),
        recipient: member.expected.account_id,
        epoch: Epoch::from_raw(u32::try_from(epoch).unwrap()).unwrap(),
        policy_version: PolicyVersion::new(u64::try_from(policy).unwrap()),
    }
}

pub(super) fn proof(
    actor: FixtureVerifiedDevice,
    input: FixtureTransferOperation,
) -> VerifiedReauthentication {
    let at = UnixSeconds::new(now());
    VerifiedReauthentication::from_server_verification_with_binding_and_session(
        actor.expected.account_id,
        Some(actor.device_id),
        SensitiveOperationId::from_uuid(input.operation.as_uuid()).unwrap(),
        SensitiveAction::TransferOwnership {
            space: input.space,
            recipient: input.recipient,
        },
        ReauthenticationMethod::VaultPassword,
        at,
        UnixSeconds::new(at.get() + 60),
        fixture_transfer_binding(actor, input, false),
        GrantSessionBinding::from_server_session(actor.session_id).unwrap(),
    )
}

#[tokio::test]
async fn waiting_preserves_read_fences_and_cancel_is_owner_only() {
    let pg = store().await;
    let (owner, member, space) = joined(&pg).await;
    let upload = reserve_and_fake_verify(&pg, owner, space).await;
    pg.commit_fake_space_upload(
        owner,
        FixtureCommitUpload {
            space_id: space,
            upload_id: upload.upload_id,
            operation_id: UploadOperationId::new(),
        },
        u64::try_from(
            sqlx::query_scalar::<_, i64>(
                "SELECT manifest_version FROM app.spaces WHERE space_id=$1",
            )
            .bind(space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap(),
        )
        .unwrap(),
    )
    .await
    .unwrap();
    let object = upload.objects[0].object_id;
    let input = intent(space, member).await;
    assert!(
        pg.request_fake_space_transfer(member, input, proof(member, input))
            .await
            .is_err()
    );
    let other = bound_candidate(&pg).await;
    let wrong = FixtureTransferOperation {
        recipient: other.expected.account_id,
        ..input
    };
    assert!(
        pg.request_fake_space_transfer(owner, wrong, proof(owner, wrong))
            .await
            .is_err()
    );
    let lease = pg.issue_fake_read_lease(member, space).await.unwrap();
    let entered = pg
        .request_fake_space_transfer(owner, input, proof(owner, input))
        .await
        .unwrap();
    assert_eq!(entered, FixtureTransferMutation::Waiting);
    assert_eq!(
        pg.observe_fake_space_transfer_readiness(member, input)
            .await
            .unwrap(),
        FixtureTransferReadiness::ConnectedCapacityUnknown
    );
    assert!(
        pg.observe_fake_space_transfer_readiness(owner, input)
            .await
            .is_err()
    );
    assert!(
        pg.observe_fake_space_transfer_readiness(other, input)
            .await
            .is_err()
    );

    assert_eq!(
        pg.request_fake_space_transfer(owner, input, proof(owner, input))
            .await
            .unwrap(),
        entered
    );
    let status:(String,i64,i64,bool)=sqlx::query_as("SELECT l.phase_kind,s.epoch,s.policy_version,s.owner_account_id=$2 FROM app.space_lifecycles l JOIN app.spaces s USING(space_id) WHERE l.space_id=$1")
        .bind(space.as_uuid()).bind(owner.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(
        status,
        (
            "transfer_waiting".into(),
            i64::from(input.epoch.get()),
            i64::try_from(input.policy_version.get()).unwrap(),
            true
        )
    );
    assert!(pg.issue_fake_read_lease(owner, space).await.is_ok());
    let ticket = pg
        .issue_fake_read_ticket(member, space, lease.lease_id, object, 0, 100, false)
        .await
        .unwrap();
    let c = pg
        .issue_fake_read_challenge(member, ticket.ticket_id)
        .await
        .unwrap();
    pg.consume_fake_read_ticket(FixtureReadPresentation {
        ticket: ticket.ticket_id,
        challenge: c.challenge_id,
        proof: c.proof,
        start: 0,
        len: 100,
    })
    .await
    .unwrap();
    let permit = pg
        .permit_fake_read_chunk(ticket.ticket_id, 100)
        .await
        .unwrap();
    let served = pg.serve_fake_read_permit(permit.permit).await.unwrap();
    assert_eq!(served.object, object);
    pg.egress_fake_read_permit(permit.permit, 100)
        .await
        .unwrap();
    pg.finish_fake_read_ticket(ticket.ticket_id, true)
        .await
        .unwrap();

    let cancel = FixtureTransferOperation {
        operation: LifecycleOperationId::new(),
        ..input
    };
    assert!(pg.cancel_fake_space_transfer(member, cancel).await.is_err());
    assert!(
        pg.cancel_fake_space_transfer(
            owner,
            FixtureTransferOperation {
                transfer: TransferId::new(),
                ..cancel
            }
        )
        .await
        .is_err()
    );
    assert_eq!(
        pg.cancel_fake_space_transfer(owner, cancel).await.unwrap(),
        FixtureTransferMutation::Cancelled
    );
    assert_eq!(
        pg.cancel_fake_space_transfer(owner, cancel).await.unwrap(),
        FixtureTransferMutation::Cancelled
    );
    assert!(
        pg.request_fake_space_transfer(owner, input, proof(owner, input))
            .await
            .is_err(),
        "old request cannot replay or resurrect after cancellation"
    );
    let status:(String,i64,i64,bool,bool)=sqlx::query_as("SELECT l.phase_kind,s.epoch,s.policy_version,l.transfer_id IS NULL,s.owner_account_id=$2 FROM app.space_lifecycles l JOIN app.spaces s USING(space_id) WHERE s.space_id=$1")
        .bind(space.as_uuid()).bind(owner.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(
        status,
        (
            "open".into(),
            i64::from(input.epoch.get()),
            i64::try_from(input.policy_version.get()).unwrap(),
            true,
            true
        )
    );
    assert!(
        pg.observe_fake_space_transfer_readiness(member, input)
            .await
            .is_err()
    );
    let counts:(i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM app.space_fixture_transfer_refs WHERE space_id=$1),(SELECT count(*) FROM app.space_audit_log_entries WHERE space_id=$1 AND kind IN ('transfer_requested','transfer_cancelled'))")
        .bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(counts, (2, 2));
    let mut conn = admin().await;
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_worker")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(
        sqlx::query("SELECT * FROM app.space_fixture_transfer_refs LIMIT 1")
            .execute(&mut *tx)
            .await
            .is_err()
    );
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn concurrent_waiting_request_and_cancellation_duplicate_are_atomic() {
    let pg = store().await;
    let (owner, member, space) = joined(&pg).await;
    let left = intent(space, member).await;
    let right = intent(space, member).await;
    let (a, b) = tokio::join!(
        pg.request_fake_space_transfer(owner, left, proof(owner, left)),
        pg.request_fake_space_transfer(owner, right, proof(owner, right))
    );
    let winner = match (a, b) {
        (Ok(FixtureTransferMutation::Waiting), Err(_)) => left,
        (Err(_), Ok(FixtureTransferMutation::Waiting)) => right,
        _ => panic!("only one transfer request can win"),
    };
    let cancel = FixtureTransferOperation {
        operation: LifecycleOperationId::new(),
        ..winner
    };
    let (a, b) = tokio::join!(
        pg.cancel_fake_space_transfer(owner, cancel),
        pg.cancel_fake_space_transfer(owner, cancel)
    );
    assert_eq!(a.unwrap(), FixtureTransferMutation::Cancelled);
    assert_eq!(b.unwrap(), FixtureTransferMutation::Cancelled);
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM app.space_fixture_transfer_refs WHERE space_id=$1",
    )
    .bind(space.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert_eq!(n, 2);
}

#[tokio::test]
async fn device_revocation_cuts_transfer_waiting_in_both_commit_orders() {
    use super::space_fixture::{add_secondary, device_reauth};
    use duovault_domain::ids::DeviceOperationId;
    use duovault_postgres::FixtureDeviceMutation;
    let pg = store().await;
    for waiting_first in [true, false] {
        let (mut owner, member, space) = joined(&pg).await;
        let secondary = add_secondary(&pg, &mut owner).await;
        let waiting = intent(space, member).await;
        if waiting_first {
            assert_eq!(
                pg.request_fake_space_transfer(owner, waiting, proof(owner, waiting))
                    .await
                    .unwrap(),
                FixtureTransferMutation::Waiting
            );
        }
        let rev = DeviceOperationId::new();
        assert_eq!(
            pg.revoke_fake_device(
                owner,
                secondary.device_id,
                rev,
                device_reauth(owner, rev, secondary.device_id, false)
            )
            .await
            .unwrap(),
            FixtureDeviceMutation::Applied
        );
        owner.expected.generation += 1;
        assert!(pg.list_fake_spaces(secondary).await.is_err());
        assert!(pg.issue_fake_read_lease(member, space).await.is_err());
        let next = intent(space, member).await;
        assert!(
            pg.request_fake_space_transfer(owner, next, proof(owner, next))
                .await
                .is_err()
        );
        let (phase,cut,revoked,unchanged):(String,bool,bool,bool)=sqlx::query_as("SELECT l.phase_kind,l.security_lock OR EXISTS(SELECT 1 FROM app.space_fixture_security_fences f WHERE f.space_id=l.space_id),d.status='revoked',l.owner_account_id=$2 FROM app.space_lifecycles l JOIN app.account_devices d ON d.account_id=$2 AND d.device_id=$3 WHERE l.space_id=$1")
            .bind(space.as_uuid()).bind(owner.expected.account_id.as_uuid()).bind(secondary.device_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
        assert_eq!(
            phase,
            if waiting_first {
                "transfer_waiting"
            } else {
                "open"
            }
        );
        assert!(cut && revoked && unchanged);
    }
}

#[tokio::test]
async fn nonempty_copy_registry_before_bytes_cancel_purges_destination_only() {
    use duovault_postgres::{
        FixtureTransferCapacityProof, FixtureTransferPurgeKind, fixture_transfer_begin_binding,
        fixture_transfer_commit_binding,
    };
    use uuid::Uuid;
    let pg = store().await;
    let (owner, member, space) = joined(&pg).await;
    let upload = reserve_and_fake_verify(&pg, owner, space).await;
    pg.commit_fake_space_upload(
        owner,
        FixtureCommitUpload {
            space_id: space,
            upload_id: upload.upload_id,
            operation_id: UploadOperationId::new(),
        },
        u64::try_from(
            sqlx::query_scalar::<_, i64>(
                "SELECT manifest_version FROM app.spaces WHERE space_id=$1",
            )
            .bind(space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap(),
        )
        .unwrap(),
    )
    .await
    .unwrap();
    let request = intent(space, member).await;
    pg.request_fake_space_transfer(owner, request, proof(owner, request))
        .await
        .unwrap();
    let begin = FixtureTransferOperation {
        operation: LifecycleOperationId::new(),
        ..request
    };
    let req = pg
        .observe_fake_transfer_requirements(member, begin)
        .await
        .unwrap();
    let at = UnixSeconds::new(now());
    let capacity = FixtureTransferCapacityProof::from_server_verification(
        member,
        begin,
        req.destination_cloud,
        req.destination_storage,
        req.required,
        req.required,
        at,
        UnixSeconds::new(at.get() + 60),
    );
    let reauth = VerifiedReauthentication::from_server_verification_with_binding_and_session(
        member.expected.account_id,
        Some(member.device_id),
        SensitiveOperationId::from_uuid(begin.operation.as_uuid()).unwrap(),
        SensitiveAction::TransferOwnership {
            space,
            recipient: member.expected.account_id,
        },
        ReauthenticationMethod::VaultPassword,
        at,
        UnixSeconds::new(at.get() + 60),
        fixture_transfer_begin_binding(member, begin, capacity),
        GrantSessionBinding::from_server_session(member.session_id).unwrap(),
    );
    let started = pg
        .begin_fake_space_transfer_copy(member, begin, reauth, capacity)
        .await
        .unwrap();
    assert_eq!(started.object_count, upload.objects.len() as u64);
    assert_eq!(started.required_bytes, req.required);
    let worker = Uuid::new_v4();
    let plan = pg.claim_fake_transfer_copy(worker).await.unwrap().unwrap();
    assert_eq!(plan.fence, 1);
    assert_eq!(plan.source.owner, owner.expected.account_id.as_uuid());
    assert_eq!(plan.destination.owner, member.expected.account_id.as_uuid());
    assert_ne!(plan.source.object, plan.destination.object);
    let reserved:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.space_fixture_object_ids WHERE object_id=$1 AND origin='transfer_destination')").bind(plan.destination.object).fetch_one(&mut admin().await).await.unwrap();
    assert!(reserved);
    let mut raw = sqlx::PgConnection::connect(super::url(super::APP_URL_VAR).as_str())
        .await
        .unwrap();
    assert!(sqlx::query("INSERT INTO app.space_fixture_object_ids(object_id,origin) VALUES($1,'transfer_destination')").bind(Uuid::new_v4()).execute(&mut raw).await.is_err());
    let mut worker_raw = admin().await;
    let mut worker_role = worker_raw.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_worker")
        .execute(&mut *worker_role)
        .await
        .unwrap();
    assert!(
        sqlx::query("SELECT object_id FROM app.space_fixture_object_ids")
            .execute(&mut *worker_role)
            .await
            .is_err()
    );
    worker_role.rollback().await.unwrap();
    let mut worker_role = worker_raw.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_worker")
        .execute(&mut *worker_role)
        .await
        .unwrap();
    assert!(sqlx::query("INSERT INTO app.space_fixture_object_ids(object_id,origin) VALUES($1,'transfer_destination')").bind(Uuid::new_v4()).execute(&mut *worker_role).await.is_err());
    worker_role.rollback().await.unwrap();
    assert!(
        pg.resolve_fake_transfer_copy(Uuid::new_v4(), plan.claim, plan.fence)
            .await
            .is_err()
    );
    assert!(
        pg.mark_fake_transfer_object_verified(worker, plan.claim, plan.fence, plan.size, [0; 32])
            .await
            .is_err()
    );
    assert!(
        pg.claim_fake_transfer_purge(worker)
            .await
            .unwrap()
            .is_none()
    );
    pg.mark_fake_transfer_object_verified(worker, plan.claim, plan.fence, plan.size, plan.digest)
        .await
        .unwrap();
    let cancel = FixtureTransferOperation {
        transfer: request.transfer,
        ..intent(space, member).await
    };
    for _ in 1..started.object_count {
        let other = pg.claim_fake_transfer_copy(worker).await.unwrap().unwrap();
        pg.mark_fake_transfer_object_verified(
            worker,
            other.claim,
            other.fence,
            other.size,
            other.digest,
        )
        .await
        .unwrap();
    }
    let commit = FixtureTransferOperation {
        operation: LifecycleOperationId::new(),
        ..cancel
    };
    let at = UnixSeconds::new(now());
    let commit_proof = VerifiedReauthentication::from_server_verification_with_binding_and_session(
        member.expected.account_id,
        Some(member.device_id),
        SensitiveOperationId::from_uuid(commit.operation.as_uuid()).unwrap(),
        SensitiveAction::TransferOwnership {
            space,
            recipient: member.expected.account_id,
        },
        ReauthenticationMethod::VaultPassword,
        at,
        UnixSeconds::new(at.get() + 60),
        fixture_transfer_commit_binding(member, commit),
        GrantSessionBinding::from_server_session(member.session_id).unwrap(),
    );
    pg.cancel_fake_space_transfer(owner, cancel).await.unwrap();
    assert!(
        pg.commit_fake_space_transfer(member, commit, commit_proof)
            .await
            .is_err(),
        "fully verified copy cannot publish after cancellation wins"
    );
    assert!(
        pg.resolve_fake_transfer_copy(worker, plan.claim, plan.fence)
            .await
            .is_err()
    );
    for _ in 0..started.object_count {
        let purge = pg.claim_fake_transfer_purge(worker).await.unwrap().unwrap();
        assert_eq!(purge.kind, FixtureTransferPurgeKind::CancelledDestination);
        assert_eq!(purge.endpoint.owner, member.expected.account_id.as_uuid());
        assert!(
            !upload
                .objects
                .iter()
                .any(|o| o.object_id == purge.endpoint.object)
        );
        assert!(
            pg.complete_fake_transfer_purge(worker, purge.claim, purge.fence, plan.source.object)
                .await
                .is_err()
        );
        pg.complete_fake_transfer_purge(worker, purge.claim, purge.fence, purge.endpoint.object)
            .await
            .unwrap();
    }
    assert!(
        pg.claim_fake_transfer_purge(worker)
            .await
            .unwrap()
            .is_none()
    );
    let source_count:i64=sqlx::query_scalar("SELECT count(*) FROM app.space_upload_object_registry WHERE space_id=$1 AND state='committed'").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(source_count, started.object_count as i64);
}

#[path = "space_transfer_quota_fixture.rs"]
mod quota;

// V5 diagnostic only: measure the disposable fixture database clock without
// altering server guards, clocks, or retrying an operation.
async fn v5_db_clock(conn: &mut sqlx::PgConnection) -> f64 {
    sqlx::query_scalar("SELECT extract(epoch FROM clock_timestamp())::double precision")
        .fetch_one(conn)
        .await
        .unwrap()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TransferProbe {
    Natural,
    HostAheadAtCommit,
    HostAheadAtFormerOwnerRevoke,
    MemberQuotaAfterTransfer,
    MemberOverCapAfterTransfer,
}

// Positive fixtures use the same authority as the adapter; the optional
// ahead hint exercises a synthetic host skew without changing either clock.
async fn v5_positive_proof_at(simulate_ahead: bool) -> UnixSeconds {
    super::fixture_positive_proof_at(simulate_ahead.then_some(3)).await
}

fn v5_assert_future_domain_denial(
    actor: FixtureVerifiedDevice,
    proof: VerifiedReauthentication,
    db_now: UnixSeconds,
) {
    use duovault_domain::{
        lease::AccountState,
        sensitive_action::{
            AccountRestriction, DeviceTrustState, SensitiveActionContext, SensitiveActionDenial,
            SensitiveActionPolicy, SessionAuthentication, authorize_sensitive_action,
        },
    };
    let action = proof.action();
    assert_eq!(
        authorize_sensitive_action(
            SensitiveActionContext {
                account_id: actor.expected.account_id,
                account_state: AccountState::Active,
                device_id: Some(actor.device_id),
                device_trust: DeviceTrustState::TrustedPrimary,
                session_authentication: SessionAuthentication::TrustedDevice,
                restriction: AccountRestriction::None,
            },
            action,
            Some(proof),
            SensitiveActionPolicy::cto(),
            db_now
        )
        .err(),
        Some(SensitiveActionDenial::EvidenceOutsideValidityWindow)
    );
}

async fn verified_copy_commit_and_source_cleanup(
    existing_space: bool,
    revoke_first: bool,
    revoke_overlimit: bool,
    leave_first: bool,
    revoke_source_pending: bool,
    expiry_start: Option<duovault_domain::space_config::ExpiryStart>,
) {
    verified_copy_commit_and_source_cleanup_with_probe(
        existing_space,
        revoke_first,
        revoke_overlimit,
        leave_first,
        revoke_source_pending,
        expiry_start,
        TransferProbe::Natural,
    )
    .await;
}

async fn verified_copy_commit_and_source_cleanup_with_probe(
    existing_space: bool,
    revoke_first: bool,
    revoke_overlimit: bool,
    leave_first: bool,
    revoke_source_pending: bool,
    expiry_start: Option<duovault_domain::space_config::ExpiryStart>,
    clock_probe: TransferProbe,
) {
    use duovault_postgres::{
        FixtureTransferCapacityProof, FixtureTransferPurgeKind, fixture_transfer_begin_binding,
        fixture_transfer_commit_binding,
    };
    use uuid::Uuid;
    let pg = store().await;
    let (mut owner, space) = if let Some(start) = expiry_start {
        use duovault_domain::{
            lease::AccessMode,
            lifecycle::ExpiryBehavior,
            permission::MemberPermissions,
            space_config::{SpaceConfig, SpaceExpiry, UnknownDevicePolicy},
        };
        let (owner, cloud) = super::space_fixture::seed_actor(&pg).await;
        pg.bind_fake_verified_device(owner).await.unwrap();
        let mut create = super::space_fixture::create_input(cloud);
        create.config = SpaceConfig::new(
            MemberPermissions {
                can_view: true,
                can_add: true,
                can_delete_own_items: false,
                can_delete_space: false,
            },
            AccessMode::TimeLimited,
            Some(SpaceExpiry::new(120, start, ExpiryBehavior::CeaseAccess).unwrap()),
            true,
            false,
            UnknownDevicePolicy::Block,
        )
        .unwrap();
        pg.create_fake_space(owner, create).await.unwrap();
        (owner, create.space_id)
    } else {
        new_space(&pg).await
    };
    let secondary = super::space_fixture::add_secondary(&pg, &mut owner).await;
    let member = bound_candidate(&pg).await;
    let existing_used = if existing_space {
        let cloud:uuid::Uuid=sqlx::query_scalar("SELECT cloud_connection_id FROM app.account_cloud_connections WHERE owner_account_id=$1").bind(member.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
        let create = super::space_fixture::create_input(
            duovault_domain::ids::CloudConnectionId::from_uuid(cloud).unwrap(),
        );
        pg.create_fake_space(member, create).await.unwrap();
        // Actual recipient-owned item, independently committed before transfer.
        // No fake account quota or lifted ownership limit.
        let extra = reserve_and_fake_verify(&pg, member, create.space_id).await;
        let version: i64 =
            sqlx::query_scalar("SELECT manifest_version FROM app.spaces WHERE space_id=$1")
                .bind(create.space_id.as_uuid())
                .fetch_one(&mut admin().await)
                .await
                .unwrap();
        pg.commit_fake_space_upload(
            member,
            FixtureCommitUpload {
                space_id: create.space_id,
                upload_id: extra.upload_id,
                operation_id: UploadOperationId::new(),
            },
            u64::try_from(version).unwrap(),
        )
        .await
        .unwrap();
        let independently_used:i64=sqlx::query_scalar("SELECT COALESCE(sum(bytes),0)::bigint FROM app.account_quota_ledger_entries WHERE account_id=$1 AND space_id=$2 AND state='used'").bind(member.expected.account_id.as_uuid()).bind(create.space_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
        assert_eq!(independently_used, 100);
        100
    } else {
        0
    };
    let invite = issue(&pg, owner, space).await;
    pg.consume_fake_invite(member, invite).await.unwrap();
    confirm(&pg, owner, confirm_input(invite, member))
        .await
        .unwrap();
    let prior_deadline: Option<i64>=sqlx::query_scalar("SELECT extract(epoch FROM deadline)::bigint FROM app.space_fixture_expiry_deadline($1) WHERE known").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    let old_contribution = if clock_probe == TransferProbe::MemberOverCapAfterTransfer {
        duovault_domain::cto_policy::MEMBER_CONTRIBUTION_SUBCAP_BYTES + 1
    } else {
        100
    };
    let upload = super::space_upload_fixture::reserve_and_fake_verify_bytes(
        &pg,
        owner,
        space,
        old_contribution,
    )
    .await;
    pg.commit_fake_space_upload(
        owner,
        FixtureCommitUpload {
            space_id: space,
            upload_id: upload.upload_id,
            operation_id: UploadOperationId::new(),
        },
        u64::try_from(
            sqlx::query_scalar::<_, i64>(
                "SELECT manifest_version FROM app.spaces WHERE space_id=$1",
            )
            .bind(space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap(),
        )
        .unwrap(),
    )
    .await
    .unwrap();
    // Actual old source authority exists before transfer. Commit must
    // revoke both lease rows, not just make their old epoch unusable.
    let owner_lease = pg.issue_fake_read_lease(owner, space).await.unwrap();
    let member_lease = pg.issue_fake_read_lease(member, space).await.unwrap();
    let old_ticket = pg
        .issue_fake_read_ticket(
            member,
            space,
            member_lease.lease_id,
            upload.objects[0].object_id,
            0,
            100,
            false,
        )
        .await
        .unwrap();
    let challenge = pg
        .issue_fake_read_challenge(member, old_ticket.ticket_id)
        .await
        .unwrap();
    pg.consume_fake_read_ticket(FixtureReadPresentation {
        ticket: old_ticket.ticket_id,
        challenge: challenge.challenge_id,
        proof: challenge.proof,
        start: 0,
        len: 100,
    })
    .await
    .unwrap();
    let old_permit = pg
        .permit_fake_read_chunk(old_ticket.ticket_id, 100)
        .await
        .unwrap();
    let request = intent(space, member).await;
    pg.request_fake_space_transfer(owner, request, proof(owner, request))
        .await
        .unwrap();
    let begin = FixtureTransferOperation {
        operation: LifecycleOperationId::new(),
        ..request
    };
    let req = pg
        .observe_fake_transfer_requirements(member, begin)
        .await
        .unwrap();
    let at = UnixSeconds::new(now());
    let capacity = FixtureTransferCapacityProof::from_server_verification(
        member,
        begin,
        req.destination_cloud,
        req.destination_storage,
        req.required,
        req.required + 37,
        at,
        UnixSeconds::new(at.get() + 60),
    );
    let reauth = VerifiedReauthentication::from_server_verification_with_binding_and_session(
        member.expected.account_id,
        Some(member.device_id),
        SensitiveOperationId::from_uuid(begin.operation.as_uuid()).unwrap(),
        SensitiveAction::TransferOwnership {
            space,
            recipient: member.expected.account_id,
        },
        ReauthenticationMethod::VaultPassword,
        at,
        UnixSeconds::new(at.get() + 60),
        fixture_transfer_begin_binding(member, begin, capacity),
        GrantSessionBinding::from_server_session(member.session_id).unwrap(),
    );
    let started = pg
        .begin_fake_space_transfer_copy(member, begin, reauth, capacity)
        .await
        .unwrap();
    assert_eq!(started.object_count, upload.objects.len() as u64);
    assert_eq!(started.required_bytes, req.required);
    // Native column values, not just presence/count: available is deliberately
    // different from required to detect swapped binds.
    let readiness: (Uuid,String,Option<Uuid>,Option<i64>,Option<i64>,i32) = sqlx::query_as(
        "SELECT last_operation_id,last_operation_kind,last_operation_actor_account_id,last_param_readiness_available_bytes::bigint,last_param_readiness_required_bytes::bigint,num_nonnulls(last_param_transfer_id,last_param_commit_total_bytes,last_param_commit_used_after_bytes,last_param_commit_limit_bytes,last_param_commit_owned_spaces_before,last_param_commit_max_owned_spaces,last_param_within_owned_spaces,last_param_within_max_owned_spaces,last_param_within_used_bytes,last_param_within_limit_bytes) FROM app.space_lifecycles WHERE space_id=$1"
    ).bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(
        readiness,
        (
            begin.operation.as_uuid(),
            "begin_transfer_copy".into(),
            Some(member.expected.account_id.as_uuid()),
            Some(i64::try_from(req.required + 37).unwrap()),
            Some(i64::try_from(req.required).unwrap()),
            0
        )
    );

    let worker = Uuid::new_v4();
    let commit = FixtureTransferOperation {
        transfer: request.transfer,
        ..intent(space, member).await
    };
    let make_commit_proof = |at: UnixSeconds| {
        VerifiedReauthentication::from_server_verification_with_binding_and_session(
            member.expected.account_id,
            Some(member.device_id),
            SensitiveOperationId::from_uuid(commit.operation.as_uuid()).unwrap(),
            SensitiveAction::TransferOwnership {
                space,
                recipient: member.expected.account_id,
            },
            ReauthenticationMethod::VaultPassword,
            at,
            UnixSeconds::new(at.get() + 60),
            fixture_transfer_commit_binding(member, commit),
            GrantSessionBinding::from_server_session(member.session_id).unwrap(),
        )
    };
    assert!(
        pg.commit_fake_space_transfer(
            member,
            commit,
            make_commit_proof(super::fixture_positive_proof_at(None).await)
        )
        .await
        .is_err(),
        "incomplete copy cannot publish"
    );
    let mut plans = Vec::new();
    for _ in 0..started.object_count {
        let plan = pg.claim_fake_transfer_copy(worker).await.unwrap().unwrap();
        pg.mark_fake_transfer_object_verified(
            worker,
            plan.claim,
            plan.fence,
            plan.size,
            plan.digest,
        )
        .await
        .unwrap();
        plans.push(plan);
    }
    assert!(
        pg.claim_fake_transfer_purge(worker)
            .await
            .unwrap()
            .is_none()
    );
    if leave_first {
        let dep = duovault_postgres::FixtureMemberDeparture {
            space,
            owner: owner.expected.account_id,
            member: member.expected.account_id,
            membership_operation: duovault_domain::ids::MembershipOperationId::new(),
            lifecycle_operation: LifecycleOperationId::new(),
            epoch: commit.epoch,
            policy_version: commit.policy_version,
        };
        pg.depart_fake_space_member(member, dep, None)
            .await
            .unwrap();
        assert!(
            pg.commit_fake_space_transfer(
                member,
                commit,
                make_commit_proof(super::fixture_positive_proof_at(None).await)
            )
            .await
            .is_err()
        );
        let state:(String,Uuid,Option<Uuid>)=sqlx::query_as("SELECT phase_kind,owner_account_id,member_account_id FROM app.space_lifecycles WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
        assert_eq!(
            state,
            ("open".into(), owner.expected.account_id.as_uuid(), None)
        );
        for _ in 0..started.object_count {
            let purge = pg.claim_fake_transfer_purge(worker).await.unwrap().unwrap();
            assert_eq!(purge.kind, FixtureTransferPurgeKind::CancelledDestination);
            assert_eq!(purge.endpoint.owner, member.expected.account_id.as_uuid());
            pg.complete_fake_transfer_purge(
                worker,
                purge.claim,
                purge.fence,
                purge.endpoint.object,
            )
            .await
            .unwrap();
        }
        return;
    }
    if revoke_first {
        let revoke = duovault_domain::ids::DeviceOperationId::new();
        pg.revoke_fake_device(
            owner,
            secondary.device_id,
            revoke,
            super::space_fixture::device_reauth(owner, revoke, secondary.device_id, false),
        )
        .await
        .unwrap();
        owner.expected.generation += 1;
        assert!(
            pg.commit_fake_space_transfer(
                member,
                commit,
                make_commit_proof(super::fixture_positive_proof_at(None).await)
            )
            .await
            .is_err(),
            "revocation-first cuts fully verified commit"
        );
        let state:(Uuid,bool)=sqlx::query_as("SELECT owner_account_id,security_lock OR EXISTS(SELECT 1 FROM app.space_fixture_security_fences f WHERE f.space_id=l.space_id) FROM app.space_lifecycles l WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
        assert_eq!(state, (owner.expected.account_id.as_uuid(), true));
        assert!(
            pg.claim_fake_transfer_purge(worker)
                .await
                .unwrap()
                .is_none()
        );
        let cancel = FixtureTransferOperation {
            transfer: request.transfer,
            ..intent(space, member).await
        };
        if pg.cancel_fake_space_transfer(owner, cancel).await.is_ok() {
            for _ in 0..started.object_count {
                let p = pg.claim_fake_transfer_purge(worker).await.unwrap().unwrap();
                assert_eq!(p.kind, FixtureTransferPurgeKind::CancelledDestination);
                pg.complete_fake_transfer_purge(worker, p.claim, p.fence, p.endpoint.object)
                    .await
                    .unwrap();
            }
        }
        return;
    }
    let mut clock = admin().await;
    if clock_probe == TransferProbe::HostAheadAtCommit {
        // Explicit negative control, not a retry of an expected success:
        // the same valid intent with a future proof remains refused.
        let db = super::fixture_positive_proof_at(None).await;
        let future = UnixSeconds::new(db.get().checked_add(3).unwrap());
        v5_assert_future_domain_denial(member, make_commit_proof(future), db);
        assert!(matches!(
            pg.commit_fake_space_transfer(member, commit, make_commit_proof(future))
                .await,
            Err(duovault_postgres::StoreError::InvalidStoredState)
        ));
        let untouched: (String, bool) = sqlx::query_as("SELECT phase,NOT EXISTS(SELECT 1 FROM app.space_operation_ledger_entries e WHERE e.space_id=r.space_id AND e.operation_id=$2) FROM app.space_fixture_transfer_runs r WHERE transfer_id=$1").bind(request.transfer.as_uuid()).bind(commit.operation.as_uuid()).fetch_one(&mut clock).await.unwrap();
        assert_eq!(untouched, ("copying".into(), true));
    }
    let db_before = v5_db_clock(&mut clock).await;
    let commit_proof = make_commit_proof(
        v5_positive_proof_at(clock_probe == TransferProbe::HostAheadAtCommit).await,
    );
    let observed = commit_proof.observed_at().get();
    let result = pg
        .commit_fake_space_transfer(member, commit, commit_proof)
        .await;
    let db_after = v5_db_clock(&mut clock).await;
    eprintln!(
        "V5 commit observed={observed} db_before={db_before:.6} db_after={db_after:.6} host_after={} result={result:?}",
        now()
    );
    let outcome = result.unwrap();
    // Exact values from independent source/recipient effects and prior fence.
    type CommitProjection = (
        Uuid,
        String,
        Option<Uuid>,
        Option<Uuid>,
        String,
        i64,
        Option<i64>,
        Option<i64>,
        Option<i64>,
        Option<i64>,
        Option<i64>,
        i32,
    );
    let committed: CommitProjection = sqlx::query_as(
        "SELECT last_operation_id,last_operation_kind,last_operation_actor_account_id,last_param_transfer_id,last_operation_outcome,last_operation_resulting_policy_version,last_param_commit_total_bytes::bigint,last_param_commit_used_after_bytes::bigint,last_param_commit_limit_bytes::bigint,last_param_commit_owned_spaces_before,last_param_commit_max_owned_spaces,num_nonnulls(last_param_readiness_available_bytes,last_param_readiness_required_bytes,last_param_within_owned_spaces,last_param_within_max_owned_spaces,last_param_within_used_bytes,last_param_within_limit_bytes) FROM app.space_lifecycles WHERE space_id=$1"
    ).bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    let total = i64::try_from(req.required).unwrap();
    let used_after = total + existing_used;
    let limit = i64::try_from(duovault_domain::cto_policy::FREE_STORAGE_BYTES).unwrap();
    let owned = i64::from(existing_space);
    let max_owned = i64::from(duovault_domain::cto_policy::FREE_OWNED_SPACES);
    let policy = i64::try_from(commit.policy_version.get() + 1).unwrap();
    // With CTO's actual max_owned=1, one fixture cannot simultaneously
    // have recipient-owned storage and owned_before != max_owned. Across
    // the two legal cases every pair is distinct at least once. The PG
    // bind-only probe separately uses 23 pairwise-distinct values.
    let numeric = [policy, total, used_after, limit, owned, max_owned];
    for i in 0..numeric.len() {
        for j in i + 1..numeric.len() {
            assert_eq!(
                numeric[i] == numeric[j],
                (!existing_space && (i, j) == (1, 2)) || (existing_space && (i, j) == (4, 5)),
                "unexpected nondistinct ledger axes {i}/{j}"
            );
        }
    }
    assert_eq!(
        [
            commit.operation.as_uuid(),
            member.expected.account_id.as_uuid(),
            request.transfer.as_uuid()
        ]
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>()
        .len(),
        3
    );
    assert_eq!(
        committed,
        (
            commit.operation.as_uuid(),
            "commit_transfer".into(),
            Some(member.expected.account_id.as_uuid()),
            Some(request.transfer.as_uuid()),
            "applied".into(),
            policy,
            Some(total),
            Some(used_after),
            Some(limit),
            Some(owned),
            Some(max_owned),
            0
        )
    );
    // Publication-first also wins against a stale departure: the former
    // member now owns the Space, and cannot leave as the old member.
    let late_leave = duovault_postgres::FixtureMemberDeparture {
        space,
        owner: owner.expected.account_id,
        member: member.expected.account_id,
        membership_operation: duovault_domain::ids::MembershipOperationId::new(),
        lifecycle_operation: LifecycleOperationId::new(),
        epoch: commit.epoch,
        policy_version: commit.policy_version,
    };
    assert!(
        pg.depart_fake_space_member(member, late_leave, None)
            .await
            .is_err()
    );
    let states: Vec<String> = sqlx::query_scalar(
        "SELECT state FROM app.leases WHERE space_id=$1 AND lease_id=ANY($2) ORDER BY lease_id",
    )
    .bind(space.as_uuid())
    .bind(vec![
        owner_lease.lease_id.as_uuid(),
        member_lease.lease_id.as_uuid(),
    ])
    .fetch_all(&mut admin().await)
    .await
    .unwrap();
    assert_eq!(states, vec!["revoked".to_owned(), "revoked".to_owned()]);
    assert!(
        pg.serve_fake_read_permit(old_permit.permit).await.is_err(),
        "pre-transfer consumed ticket cannot serve after publication"
    );
    assert!(
        pg.permit_fake_read_chunk(old_ticket.ticket_id, 100)
            .await
            .is_err()
    );
    // Two actual commit orders for retired-owner notice authority:
    // normally revoke before source cleanup; the pending-recipient scenario
    // defers former-owner revocation until after that cleanup event.
    if !revoke_source_pending {
        let revoke = duovault_domain::ids::DeviceOperationId::new();
        if clock_probe == TransferProbe::HostAheadAtFormerOwnerRevoke {
            let db = super::fixture_positive_proof_at(None).await;
            let future = UnixSeconds::new(db.get().checked_add(3).unwrap());
            let future_proof = || {
                super::space_fixture::device_reauth_at(
                    owner,
                    revoke,
                    secondary.device_id,
                    false,
                    future,
                )
            };
            v5_assert_future_domain_denial(owner, future_proof(), db);
            assert!(matches!(
                pg.revoke_fake_device(owner, secondary.device_id, revoke, future_proof())
                    .await,
                Err(duovault_postgres::StoreError::InvalidStoredState)
            ));
            let unchanged: (i64, String) = sqlx::query_as("SELECT r.generation,d.status FROM app.account_device_registries r JOIN app.account_devices d USING(account_id) WHERE r.account_id=$1 AND d.device_id=$2").bind(owner.expected.account_id.as_uuid()).bind(secondary.device_id.as_uuid()).fetch_one(&mut clock).await.unwrap();
            assert_eq!(
                unchanged.0,
                i64::try_from(owner.expected.generation).unwrap()
            );
            assert_eq!(unchanged.1, "active");
        }
        let db_before = v5_db_clock(&mut clock).await;
        let revocation_proof = super::space_fixture::device_reauth_at(
            owner,
            revoke,
            secondary.device_id,
            false,
            v5_positive_proof_at(clock_probe == TransferProbe::HostAheadAtFormerOwnerRevoke).await,
        );
        let observed = revocation_proof.observed_at().get();
        let result = pg
            .revoke_fake_device(owner, secondary.device_id, revoke, revocation_proof)
            .await;
        let db_after = v5_db_clock(&mut clock).await;
        eprintln!(
            "V5 revoke observed={observed} db_before={db_before:.6} db_after={db_after:.6} host_after={} result={result:?}",
            now()
        );
        result.unwrap();
    }
    let security:bool=sqlx::query_scalar("SELECT l.security_lock OR EXISTS(SELECT 1 FROM app.space_fixture_security_fences f WHERE f.space_id=l.space_id) FROM app.space_lifecycles l WHERE l.space_id=$1").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert!(!security);

    assert_eq!(outcome.over_limit, existing_space);
    assert!(outcome.source_cleanup_pending);
    assert_eq!(
        pg.commit_fake_space_transfer(
            member,
            commit,
            make_commit_proof(super::fixture_positive_proof_at(None).await)
        )
        .await
        .unwrap(),
        outcome
    );
    let db:(Uuid,Option<Uuid>,bool,Option<i64>)=sqlx::query_as("SELECT s.owner_account_id,m.current_account_id,l.pending_source_transfer_id IS NOT NULL,extract(epoch FROM l.over_limit_resolve_by-l.over_limit_since)::bigint FROM app.spaces s JOIN app.space_lifecycles l USING(space_id) JOIN app.space_memberships m USING(space_id) WHERE s.space_id=$1").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(
        db,
        (
            member.expected.account_id.as_uuid(),
            None,
            true,
            existing_space.then_some(7 * 24 * 60 * 60)
        )
    );
    let quota:(i64,i64)=sqlx::query_as("SELECT COALESCE(sum(bytes) FILTER(WHERE account_id=$2),0)::bigint,COALESCE(sum(bytes) FILTER(WHERE account_id=$3),0)::bigint FROM app.account_quota_ledger_entries WHERE space_id=$1 AND state='used'").bind(space.as_uuid()).bind(owner.expected.account_id.as_uuid()).bind(member.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(quota, (0, req.required as i64));
    assert!(pg.issue_fake_read_lease(owner, space).await.is_err());
    let cancel = FixtureTransferOperation {
        transfer: request.transfer,
        ..intent(space, member).await
    };
    assert!(pg.cancel_fake_space_transfer(owner, cancel).await.is_err());
    if revoke_source_pending {
        let mut recipient = member;
        let target = super::space_fixture::add_secondary(&pg, &mut recipient).await;
        let before:(i64,i64,Uuid)=sqlx::query_as("SELECT s.policy_version,s.upload_state_version,l.pending_source_transfer_id FROM app.spaces s JOIN app.space_lifecycles l USING(space_id) WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
        let event = duovault_domain::ids::DeviceOperationId::new();
        pg.revoke_fake_device(
            recipient,
            target.device_id,
            event,
            super::space_fixture::device_reauth(recipient, event, target.device_id, false),
        )
        .await
        .unwrap();
        let after:(i64,i64,Uuid,bool)=sqlx::query_as("SELECT s.policy_version,s.upload_state_version,l.pending_source_transfer_id,l.security_lock OR EXISTS(SELECT 1 FROM app.space_fixture_security_fences f WHERE f.space_id=l.space_id) FROM app.spaces s JOIN app.space_lifecycles l USING(space_id) WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
        assert_eq!(after, (before.0 + 1, before.1 + 1, before.2, true));
        assert_eq!(before.2, request.transfer.as_uuid());
        assert!(pg.issue_fake_read_lease(target, space).await.is_err());
        assert!(
            pg.permit_fake_read_chunk(old_ticket.ticket_id, 100)
                .await
                .is_err()
        );
        assert!(
            pg.egress_fake_read_permit(old_permit.permit, 100)
                .await
                .is_err()
        );
    }
    for j in 0..started.object_count {
        let p = pg.claim_fake_transfer_purge(worker).await.unwrap().unwrap();
        assert_eq!(p.kind, FixtureTransferPurgeKind::RetiredSource);
        assert_eq!(p.endpoint.owner, owner.expected.account_id.as_uuid());
        let copied = plans
            .iter()
            .find(|x| x.source.object == p.endpoint.object)
            .unwrap();
        assert!(
            pg.complete_fake_transfer_purge(worker, p.claim, p.fence, copied.destination.object)
                .await
                .is_err()
        );
        pg.complete_fake_transfer_purge(worker, p.claim, p.fence, p.endpoint.object)
            .await
            .unwrap();
        let pending:bool=sqlx::query_scalar("SELECT pending_source_transfer_id IS NOT NULL FROM app.space_lifecycles WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
        assert_eq!(pending, j + 1 < started.object_count);
    }
    let state: String = sqlx::query_scalar(
        "SELECT phase FROM app.space_fixture_transfer_runs WHERE transfer_id=$1",
    )
    .bind(request.transfer.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert_eq!(state, "complete");
    // Old-owner contacts are chosen from the registry in whichever
    // committed order wins. No message is sent by this fixture.
    let contacts:(i64,i64)=sqlx::query_as("SELECT count(*) FILTER(WHERE d.recipient_account_id=$2 AND d.notify_target='former_owner' AND d.recipient_device_id=$3),count(*) FILTER(WHERE d.recipient_account_id=$2 AND d.notify_target='former_owner' AND d.recipient_device_id=$4) FROM app.notification_deliveries d JOIN app.space_fixture_transfer_runs r ON r.source_cleanup_operation=d.source_operation_id WHERE r.transfer_id=$1 AND d.subkind='source_deletion_confirmed'").bind(request.transfer.as_uuid()).bind(owner.expected.account_id.as_uuid()).bind(secondary.device_id.as_uuid()).bind(owner.device_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(contacts, (i64::from(revoke_source_pending), 1));
    if revoke_source_pending {
        let stale:Uuid=sqlx::query_scalar("SELECT d.delivery_id FROM app.notification_deliveries d JOIN app.space_fixture_transfer_runs r ON r.source_cleanup_operation=d.source_operation_id WHERE r.transfer_id=$1 AND d.subkind='source_deletion_confirmed' AND d.notify_target='former_owner' AND d.recipient_device_id=$2").bind(request.transfer.as_uuid()).bind(secondary.device_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
        let revoke = duovault_domain::ids::DeviceOperationId::new();
        pg.revoke_fake_device(
            owner,
            secondary.device_id,
            revoke,
            super::space_fixture::device_reauth(owner, revoke, secondary.device_id, false),
        )
        .await
        .unwrap();
        assert!(!pg.dispatch_space_fixture_notice(stale).await.unwrap());
    }
    if !revoke_source_pending {
        let retry = pg
            .commit_fake_space_transfer(
                member,
                commit,
                make_commit_proof(super::fixture_positive_proof_at(None).await),
            )
            .await
            .unwrap();
        assert_eq!(retry.over_limit, existing_space);
        assert!(!retry.source_cleanup_pending);
    } else {
        let cut:bool=sqlx::query_scalar("SELECT l.pending_source_transfer_id IS NULL AND l.last_source_deletion_confirmed_transfer_id=$2 AND (l.security_lock OR EXISTS(SELECT 1 FROM app.space_fixture_security_fences f WHERE f.space_id=l.space_id)) FROM app.space_lifecycles l WHERE space_id=$1").bind(space.as_uuid()).bind(request.transfer.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
        assert!(
            cut,
            "verified retired-source cleanup must not reopen security authority"
        );
    }
    assert!(
        pg.claim_fake_transfer_purge(worker)
            .await
            .unwrap()
            .is_none()
    );
    let destination_count:i64=sqlx::query_scalar("SELECT count(*) FROM app.space_fixture_transfer_objects WHERE transfer_id=$1 AND state='source_purged' AND verified_at IS NOT NULL").bind(request.transfer.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(destination_count, started.object_count as i64);
    let from_join = expiry_start == Some(duovault_domain::space_config::ExpiryStart::FromJoin);
    if expiry_start.is_some()
        || (!existing_space
            && !revoke_first
            && !revoke_overlimit
            && !leave_first
            && !revoke_source_pending)
    {
        let mut conn = admin().await;
        let paused:(bool,Option<i64>)=sqlx::query_as("SELECT known,extract(epoch FROM deadline)::bigint FROM app.space_fixture_expiry_deadline($1)").bind(space.as_uuid()).fetch_one(&mut conn).await.unwrap();
        assert_eq!(
            paused,
            (true, if from_join { None } else { prior_deadline })
        );
        let current = intent(space, member).await;
        let extension = duovault_postgres::FixtureLifecycleOperation {
            space,
            operation: LifecycleOperationId::new(),
            epoch: current.epoch,
            policy_version: current.policy_version,
        };
        let now = UnixSeconds::new(
            sqlx::query_scalar::<_, i64>(
                "SELECT extract(epoch FROM date_trunc('second',clock_timestamp()))::bigint",
            )
            .fetch_one(&mut conn)
            .await
            .unwrap(),
        );
        let later = UnixSeconds::new(now.get() + 600);
        assert!(
            pg.extend_fake_space(
                member,
                extension,
                later,
                Some(
                    duovault_postgres::FixtureLifecycleExtendProof::from_server_verification(
                        member,
                        extension,
                        later,
                        ReauthenticationMethod::VaultPassword,
                        Uuid::new_v4(),
                        now,
                        UnixSeconds::new(now.get() + 30)
                    )
                )
            )
            .await
            .is_err()
        );
        assert!(!expired_after_observing_all_due(&pg, space).await);
        let _lease = pg.issue_fake_read_lease(member, space).await.unwrap();
        let written = reserve_and_fake_verify(&pg, member, space).await;
        let version: i64 =
            sqlx::query_scalar("SELECT manifest_version FROM app.spaces WHERE space_id=$1")
                .bind(space.as_uuid())
                .fetch_one(&mut conn)
                .await
                .unwrap();
        pg.commit_fake_space_upload(
            member,
            FixtureCommitUpload {
                space_id: space,
                upload_id: written.upload_id,
                operation_id: UploadOperationId::new(),
            },
            u64::try_from(version).unwrap(),
        )
        .await
        .unwrap();
        let next = if matches!(
            clock_probe,
            TransferProbe::MemberQuotaAfterTransfer | TransferProbe::MemberOverCapAfterTransfer
        ) {
            // The earlier real secondary revoke advanced the old owner's
            // registry. Respect that exact fence instead of using stale proof.
            assert!(pg.list_fake_devices(owner).await.is_err());
            owner.expected.generation += 1;
            assert!(pg.list_fake_devices(owner).await.is_ok());
            owner
        } else {
            bound_candidate(&pg).await
        };
        let invite = issue(&pg, member, space).await;
        pg.consume_fake_invite(next, invite).await.unwrap();
        let fence = intent(space, next).await;
        confirm(
            &pg,
            member,
            duovault_postgres::FixtureConfirmMember {
                epoch: fence.epoch,
                policy_version: fence.policy_version,
                ..confirm_input(invite, next)
            },
        )
        .await
        .unwrap();
        let (joined,deadline):(i64,Option<i64>)=sqlx::query_as("SELECT extract(epoch FROM m.current_joined_at)::bigint,extract(epoch FROM e.deadline)::bigint FROM app.space_memberships m CROSS JOIN LATERAL app.space_fixture_expiry_deadline(m.space_id) e WHERE m.space_id=$1 AND e.known").bind(space.as_uuid()).fetch_one(&mut conn).await.unwrap();
        assert_eq!(
            deadline,
            if from_join {
                Some(joined + 120)
            } else {
                prior_deadline
            }
        );
        assert!(pg.issue_fake_read_lease(next, space).await.is_ok());
        if matches!(
            clock_probe,
            TransferProbe::MemberQuotaAfterTransfer | TransferProbe::MemberOverCapAfterTransfer
        ) {
            use super::space_upload_fixture::upload as new_upload;
            use duovault_domain::cto_policy::MEMBER_CONTRIBUTION_SUBCAP_BYTES as CAP;
            use duovault_postgres::FixtureReserveUploadOutcome;
            // Old owner's item is attributed to the same actor in the new
            // owner's ledger. New owner's own publication is not charged to it.
            let historical: (i64,i64) = sqlx::query_as("SELECT COALESCE(sum(bytes) FILTER(WHERE actor_account_id=$3),0)::bigint,COALESCE(sum(bytes) FILTER(WHERE actor_account_id=$1),0)::bigint FROM app.account_quota_ledger_entries WHERE account_id=$1 AND space_id=$2 AND entry_kind='item' AND state='used'").bind(member.expected.account_id.as_uuid()).bind(space.as_uuid()).bind(owner.expected.account_id.as_uuid()).fetch_one(&mut conn).await.unwrap();
            assert_eq!(historical, (i64::try_from(old_contribution).unwrap(), 100));
            if old_contribution < CAP {
                assert_eq!(
                    pg.reserve_fake_space_upload(owner, new_upload(space, CAP - old_contribution))
                        .await
                        .unwrap(),
                    FixtureReserveUploadOutcome::Reserved
                );
            } else {
                assert!(
                    old_contribution > CAP,
                    "fixture must carry historical over-cap usage"
                );
            }
            assert!(
                pg.reserve_fake_space_upload(owner, new_upload(space, 1))
                    .await
                    .is_err()
            );
        }
        if from_join {
            let deadline = deadline.unwrap();
            while sqlx::query_scalar::<_, i64>(
                "SELECT extract(epoch FROM date_trunc('second',clock_timestamp()))::bigint",
            )
            .fetch_one(&mut conn)
            .await
            .unwrap()
                < deadline
            {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            assert!(pg.issue_fake_read_lease(next, space).await.is_err());
            assert!(expired_after_observing_all_due(&pg, space).await);
        } else {
            assert!(!expired_after_observing_all_due(&pg, space).await);
        }
    }
    if revoke_overlimit {
        assert!(
            existing_space,
            "test must establish actual over-limit via ownership transfer"
        );
        let destination = plans.first().unwrap().destination.object;
        security_revoke::assert_recipient_revocation_after_overlimit(
            &pg,
            member,
            space,
            upload.objects[0].object_id,
            destination,
        )
        .await;
    }
}
#[tokio::test]
async fn v5_commit_positive_when_host_sample_is_ahead() {
    verified_copy_commit_and_source_cleanup_with_probe(
        false,
        false,
        false,
        false,
        false,
        None,
        TransferProbe::HostAheadAtCommit,
    )
    .await;
}

#[tokio::test]
async fn v5_former_owner_revoke_positive_when_host_sample_is_ahead() {
    verified_copy_commit_and_source_cleanup_with_probe(
        false,
        false,
        false,
        false,
        false,
        None,
        TransferProbe::HostAheadAtFormerOwnerRevoke,
    )
    .await;
}

#[tokio::test]
async fn nonempty_transfer_commit_and_source_cleanup_actual_db() {
    verified_copy_commit_and_source_cleanup(false, false, false, false, false, None).await
}
#[tokio::test]
async fn nonempty_transfer_above_owned_limit_locks_and_retains_destination() {
    verified_copy_commit_and_source_cleanup(true, false, false, false, false, None).await
}

#[tokio::test]
async fn revoke_first_cuts_fully_verified_transfer_without_source_delete() {
    verified_copy_commit_and_source_cleanup(false, true, false, false, false, None).await
}

#[path = "space_transfer_security_fixture.rs"]
mod security_revoke;

#[tokio::test]
async fn member_leave_before_verified_transfer_commit_cancels_destination_only() {
    verified_copy_commit_and_source_cleanup(false, false, false, true, false, None).await
}

#[tokio::test]
async fn waiting_request_cancel_never_revives_old_upload_fence() {
    let pg = store().await;
    let (owner, member, space) = joined(&pg).await;
    let old = reserve_and_fake_verify(&pg, owner, space).await;
    let before: i64 =
        sqlx::query_scalar("SELECT upload_state_version FROM app.spaces WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    let request = intent(space, member).await;
    pg.request_fake_space_transfer(owner, request, proof(owner, request))
        .await
        .unwrap();
    let during: i64 =
        sqlx::query_scalar("SELECT upload_state_version FROM app.spaces WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    assert_eq!(during, before + 1);
    let cancel = FixtureTransferOperation {
        operation: LifecycleOperationId::new(),
        ..request
    };
    pg.cancel_fake_space_transfer(owner, cancel).await.unwrap();
    let after: i64 =
        sqlx::query_scalar("SELECT upload_state_version FROM app.spaces WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    assert_eq!(after, before + 2);
    pg.cancel_fake_space_transfer(owner, cancel).await.unwrap();
    let again: i64 =
        sqlx::query_scalar("SELECT upload_state_version FROM app.spaces WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    assert_eq!(after, again);
    let version: u64 = u64::try_from(
        sqlx::query_scalar::<_, i64>("SELECT manifest_version FROM app.spaces WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        pg.commit_fake_space_upload(
            owner,
            FixtureCommitUpload {
                space_id: space,
                upload_id: old.upload_id,
                operation_id: UploadOperationId::new()
            },
            version
        )
        .await
        .is_err()
    );
    let fresh = reserve_and_fake_verify(&pg, owner, space).await;
    assert!(
        pg.commit_fake_space_upload(
            owner,
            FixtureCommitUpload {
                space_id: space,
                upload_id: fresh.upload_id,
                operation_id: UploadOperationId::new()
            },
            version
        )
        .await
        .is_ok()
    );
}

#[tokio::test]
async fn request_and_cancel_in_one_transaction_require_two_distinct_head_advances() {
    let pg = store().await;
    let (owner, member, space) = joined(&pg).await;
    let old = reserve_and_fake_verify(&pg, owner, space).await;
    let before: (i64, i64) =
        sqlx::query_as("SELECT generation,upload_state_version FROM app.spaces WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    let request = intent(space, member).await;
    let cancel = FixtureTransferOperation {
        operation: LifecycleOperationId::new(),
        ..request
    };
    pg.request_cancel_fake_space_transfer_atomic(owner, request, cancel, proof(owner, request))
        .await
        .unwrap();
    let after: (i64, i64) =
        sqlx::query_as("SELECT generation,upload_state_version FROM app.spaces WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    assert_eq!(after, (before.0 + 2, before.1 + 2));
    let state: String =
        sqlx::query_scalar("SELECT phase_kind FROM app.space_lifecycles WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    assert_eq!(state, "open");
    let version: u64 = u64::try_from(
        sqlx::query_scalar::<_, i64>("SELECT manifest_version FROM app.spaces WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        pg.commit_fake_space_upload(
            owner,
            FixtureCommitUpload {
                space_id: space,
                upload_id: old.upload_id,
                operation_id: UploadOperationId::new()
            },
            version
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn recipient_device_revoke_with_pending_source_preserves_exact_cleanup_and_cuts_content() {
    verified_copy_commit_and_source_cleanup(false, false, false, false, true, None).await;
}

/// The cursor is a bounded scheduling hint shared by clones of one store,
/// not a proof of authority. Five distinct stale runs span the four-run
/// scan budget; the first also has five objects so object-count pagination
/// would starve the healthy run on the second call. No real provider I/O.
#[tokio::test]
async fn bounded_copy_queue_cursor_crosses_batch_and_wraps_distinct_runs() {
    use duovault_postgres::{
        FixtureTransferCapacityProof, FixtureTransferPurgeKind, fixture_transfer_begin_binding,
    };
    use uuid::Uuid;
    let pg = store().await;
    let mut spaces = Vec::new();
    for _ in 0..6 {
        spaces.push(joined(&pg).await);
    }
    spaces.sort_by_key(|(_, _, space)| space.as_uuid());
    let mut runs = Vec::new();
    for (index, (owner, member, space)) in spaces.into_iter().enumerate() {
        let objects = match index {
            0 => 5,
            5 => 2,
            _ => 1,
        };
        for _ in 0..objects {
            let upload = reserve_and_fake_verify(&pg, owner, space).await;
            let manifest: i64 =
                sqlx::query_scalar("SELECT manifest_version FROM app.spaces WHERE space_id=$1")
                    .bind(space.as_uuid())
                    .fetch_one(&mut admin().await)
                    .await
                    .unwrap();
            pg.commit_fake_space_upload(
                owner,
                FixtureCommitUpload {
                    space_id: space,
                    upload_id: upload.upload_id,
                    operation_id: UploadOperationId::new(),
                },
                u64::try_from(manifest).unwrap(),
            )
            .await
            .unwrap();
        }
        let request = intent(space, member).await;
        pg.request_fake_space_transfer(owner, request, proof(owner, request))
            .await
            .unwrap();
        let begin = FixtureTransferOperation {
            operation: LifecycleOperationId::new(),
            ..request
        };
        let req = pg
            .observe_fake_transfer_requirements(member, begin)
            .await
            .unwrap();
        let at = UnixSeconds::new(now());
        let capacity = FixtureTransferCapacityProof::from_server_verification(
            member,
            begin,
            req.destination_cloud,
            req.destination_storage,
            req.required,
            req.required,
            at,
            UnixSeconds::new(at.get() + 60),
        );
        let reauth = VerifiedReauthentication::from_server_verification_with_binding_and_session(
            member.expected.account_id,
            Some(member.device_id),
            SensitiveOperationId::from_uuid(begin.operation.as_uuid()).unwrap(),
            SensitiveAction::TransferOwnership {
                space,
                recipient: member.expected.account_id,
            },
            ReauthenticationMethod::VaultPassword,
            at,
            UnixSeconds::new(at.get() + 60),
            fixture_transfer_begin_binding(member, begin, capacity),
            GrantSessionBinding::from_server_session(member.session_id).unwrap(),
        );
        assert_eq!(
            pg.begin_fake_space_transfer_copy(member, begin, reauth, capacity)
                .await
                .unwrap()
                .object_count,
            objects
        );
        if index < 5 {
            let (tag,key):(Vec<u8>,i32)=sqlx::query_as("SELECT token_tag,tag_key_version FROM app.account_auth_sessions WHERE session_id=$1 AND account_id=$2 AND revoked_at IS NULL").bind(member.session_id).bind(member.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
            pg.logout_otp_session(tag.try_into().unwrap(), key)
                .await
                .unwrap();
        }
        runs.push((owner, begin, objects));
    }
    let healthy = runs.last().unwrap().1.transfer.as_uuid();
    // A real fresh PgStore reconstructs its cursors, unlike changing worker
    // UUID within one live app. Repeated reconstruction before a second poll
    // can starve the same prefix; this is a fixture residual, not durability.
    for _ in 0..2 {
        let restarted = store().await;
        assert!(
            restarted
                .claim_fake_transfer_copy(Uuid::new_v4())
                .await
                .unwrap()
                .is_none()
        );
        drop(restarted);
    }
    let worker = Uuid::new_v4();
    assert!(pg.claim_fake_transfer_copy(worker).await.unwrap().is_none());
    let next = pg.clone();
    let replacement_worker = Uuid::new_v4();
    let first = next
        .claim_fake_transfer_copy(replacement_worker)
        .await
        .unwrap()
        .expect("second poll crosses bounded scan despite worker identity restart");
    assert_eq!(first.transfer, healthy);
    assert_eq!(first.fence, 1);
    // First valid object remains exclusively leased, not verified or
    // repaired. The next valid object in this Space can progress separately.
    let later_worker = Uuid::new_v4();
    assert!(
        next.claim_fake_transfer_copy(later_worker)
            .await
            .unwrap()
            .is_none()
    );
    let second = pg
        .claim_fake_transfer_copy(later_worker)
        .await
        .unwrap()
        .expect("cursor wraps and continues past the held lease");
    assert_eq!(second.transfer, healthy);
    assert_ne!(second.source.object, first.source.object);
    assert_eq!(second.fence, 1);
    assert_eq!(
        pg.resolve_fake_transfer_copy(replacement_worker, first.claim, first.fence)
            .await
            .unwrap(),
        first
    );
    assert!(
        pg.resolve_fake_transfer_copy(later_worker, first.claim, first.fence)
            .await
            .is_err()
    );
    pg.mark_fake_transfer_object_verified(
        later_worker,
        second.claim,
        second.fence,
        second.size,
        second.digest,
    )
    .await
    .unwrap();
    pg.mark_fake_transfer_object_verified(
        replacement_worker,
        first.claim,
        first.fence,
        first.size,
        first.digest,
    )
    .await
    .unwrap();
    for (_, run, objects) in &runs[..5] {
        let rows:(i64,i64)=sqlx::query_as("SELECT count(*),count(*) FILTER(WHERE state='reserved' AND generation=1 AND claim_id IS NULL AND worker_id IS NULL AND lease_until IS NULL AND verified_at IS NULL) FROM app.space_fixture_transfer_objects WHERE transfer_id=$1").bind(run.transfer.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
        assert_eq!(
            rows,
            (
                i64::try_from(*objects).unwrap(),
                i64::try_from(*objects).unwrap()
            )
        );
    }
    // Cancel via current owner even for logged-out recipient. Existing
    // scoped synthetic verifier cleanup (no provider byte claim) closes all
    // destination obligations so this shared native lane stays isolated.
    let total: u64 = runs.iter().map(|(_, _, objects)| *objects).sum();
    for (owner, run, _) in &runs {
        let (epoch, policy): (i64, i64) =
            sqlx::query_as("SELECT epoch,policy_version FROM app.spaces WHERE space_id=$1")
                .bind(run.space.as_uuid())
                .fetch_one(&mut admin().await)
                .await
                .unwrap();
        let cancel = FixtureTransferOperation {
            operation: LifecycleOperationId::new(),
            epoch: Epoch::from_raw(u32::try_from(epoch).unwrap()).unwrap(),
            policy_version: PolicyVersion::new(u64::try_from(policy).unwrap()),
            ..*run
        };
        pg.cancel_fake_space_transfer(*owner, cancel).await.unwrap();
    }
    for _ in 0..total {
        let purge = pg
            .claim_fake_transfer_purge(worker)
            .await
            .unwrap()
            .expect("lawful cancelled destination cleanup");
        assert!(
            runs.iter()
                .any(|(_, run, _)| run.transfer.as_uuid() == purge.transfer)
        );
        assert_eq!(purge.kind, FixtureTransferPurgeKind::CancelledDestination);
        pg.complete_fake_transfer_purge(worker, purge.claim, purge.fence, purge.endpoint.object)
            .await
            .unwrap();
    }
    for (_, run, objects) in runs {
        let rows:(i64,i64)=sqlx::query_as("SELECT count(*),count(*) FILTER(WHERE state='destination_purged') FROM app.space_fixture_transfer_objects WHERE transfer_id=$1").bind(run.transfer.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
        assert_eq!(
            rows,
            (
                i64::try_from(objects).unwrap(),
                i64::try_from(objects).unwrap()
            )
        );
    }
}

/// The immutable copy-start fence is not revived by clearing the cloud
/// policy. This is native synthetic capacity evidence; the independent
/// actual fake-provider capacity TCP test is elsewhere. No provider I/O.
#[tokio::test]
async fn copying_cloud_lock_clear_never_revives_old_claim_and_owner_can_cancel() {
    use duovault_postgres::{
        FixtureCloudPolicyCapacityProof, FixtureTransferCapacityProof, FixtureTransferCopyPlan,
        FixtureTransferPurgeKind, fixture_transfer_begin_binding,
    };
    use uuid::Uuid;
    async fn start(
        pg: &PgStore,
        owner: FixtureVerifiedDevice,
        member: FixtureVerifiedDevice,
        space: SpaceId,
    ) -> FixtureTransferOperation {
        let request = intent(space, member).await;
        pg.request_fake_space_transfer(owner, request, proof(owner, request))
            .await
            .unwrap();
        let (epoch, policy): (i64, i64) =
            sqlx::query_as("SELECT epoch,policy_version FROM app.spaces WHERE space_id=$1")
                .bind(space.as_uuid())
                .fetch_one(&mut admin().await)
                .await
                .unwrap();
        let begin = FixtureTransferOperation {
            operation: LifecycleOperationId::new(),
            epoch: Epoch::from_raw(u32::try_from(epoch).unwrap()).unwrap(),
            policy_version: PolicyVersion::new(u64::try_from(policy).unwrap()),
            ..request
        };
        let req = pg
            .observe_fake_transfer_requirements(member, begin)
            .await
            .unwrap();
        let at = UnixSeconds::new(now());
        let capacity = FixtureTransferCapacityProof::from_server_verification(
            member,
            begin,
            req.destination_cloud,
            req.destination_storage,
            req.required,
            req.required,
            at,
            UnixSeconds::new(at.get() + 60),
        );
        let auth = VerifiedReauthentication::from_server_verification_with_binding_and_session(
            member.expected.account_id,
            Some(member.device_id),
            SensitiveOperationId::from_uuid(begin.operation.as_uuid()).unwrap(),
            SensitiveAction::TransferOwnership {
                space,
                recipient: member.expected.account_id,
            },
            ReauthenticationMethod::VaultPassword,
            at,
            UnixSeconds::new(at.get() + 60),
            fixture_transfer_begin_binding(member, begin, capacity),
            GrantSessionBinding::from_server_session(member.session_id).unwrap(),
        );
        assert_eq!(
            pg.begin_fake_space_transfer_copy(member, begin, auth, capacity)
                .await
                .unwrap()
                .object_count,
            1
        );
        begin
    }
    async fn capacity(pg: &PgStore, space: SpaceId, available: u64) {
        let scope = pg.fake_cloud_policy_scope(space).await.unwrap();
        let at = UnixSeconds::new(now());
        pg.apply_fake_cloud_policy_capacity(
            FixtureCloudPolicyCapacityProof::from_server_verification(
                scope,
                LifecycleOperationId::new(),
                available,
                at,
                UnixSeconds::new(at.get() + 60),
            ),
        )
        .await
        .unwrap();
    }
    async fn deny(pg: &PgStore, worker: Uuid, old: FixtureTransferCopyPlan) {
        assert!(
            pg.resolve_fake_transfer_copy(worker, old.claim, old.fence)
                .await
                .is_err()
        );
        assert!(
            pg.mark_fake_transfer_object_verified(
                worker, old.claim, old.fence, old.size, old.digest
            )
            .await
            .is_err()
        );
        assert!(
            pg.claim_fake_transfer_copy(Uuid::new_v4())
                .await
                .unwrap()
                .is_none()
        );
    }
    async fn cancel(pg: &PgStore, owner: FixtureVerifiedDevice, run: FixtureTransferOperation) {
        let was_cloud_locked: bool = sqlx::query_scalar(
            "SELECT cloud_quota_policy_lock FROM app.space_lifecycles WHERE space_id=$1",
        )
        .bind(run.space.as_uuid())
        .fetch_one(&mut admin().await)
        .await
        .unwrap();
        let (epoch, policy): (i64, i64) =
            sqlx::query_as("SELECT epoch,policy_version FROM app.spaces WHERE space_id=$1")
                .bind(run.space.as_uuid())
                .fetch_one(&mut admin().await)
                .await
                .unwrap();
        let cancel = FixtureTransferOperation {
            operation: LifecycleOperationId::new(),
            epoch: Epoch::from_raw(u32::try_from(epoch).unwrap()).unwrap(),
            policy_version: PolicyVersion::new(u64::try_from(policy).unwrap()),
            ..run
        };
        assert_eq!(
            pg.cancel_fake_space_transfer(owner, cancel).await.unwrap(),
            FixtureTransferMutation::Cancelled
        );
        let state: (String, bool, bool) = sqlx::query_as("SELECT phase_kind,cloud_quota_policy_lock,last_param_cloud_policy_state IS NULL FROM app.space_lifecycles WHERE space_id=$1").bind(run.space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
        assert_eq!(state, ("open".into(), was_cloud_locked, true));
    }
    async fn purge(pg: &PgStore, worker: Uuid, expected: FixtureTransferCopyPlan) {
        let plan = pg.claim_fake_transfer_purge(worker).await.unwrap().unwrap();
        assert_eq!(plan.transfer, expected.transfer);
        assert_eq!(plan.endpoint.object, expected.destination.object);
        assert_eq!(plan.kind, FixtureTransferPurgeKind::CancelledDestination);
        assert_eq!(
            pg.resolve_fake_transfer_purge(worker, plan.claim, plan.fence)
                .await
                .unwrap(),
            plan
        );
        pg.complete_fake_transfer_purge(worker, plan.claim, plan.fence, plan.endpoint.object)
            .await
            .unwrap();
    }
    let pg = store().await;
    for cancel_while_locked in [true, false] {
        let (owner, member, space) = joined(&pg).await;
        let upload = reserve_and_fake_verify(&pg, owner, space).await;
        let manifest: i64 =
            sqlx::query_scalar("SELECT manifest_version FROM app.spaces WHERE space_id=$1")
                .bind(space.as_uuid())
                .fetch_one(&mut admin().await)
                .await
                .unwrap();
        pg.commit_fake_space_upload(
            owner,
            FixtureCommitUpload {
                space_id: space,
                upload_id: upload.upload_id,
                operation_id: UploadOperationId::new(),
            },
            u64::try_from(manifest).unwrap(),
        )
        .await
        .unwrap();
        let run = start(&pg, owner, member, space).await;
        let worker = Uuid::new_v4();
        let old = pg.claim_fake_transfer_copy(worker).await.unwrap().unwrap();
        assert_eq!(old.transfer, run.transfer.as_uuid());
        let source_before:(String,i64,Uuid)=sqlx::query_as("SELECT o.state,q.bytes::bigint,s.owner_account_id FROM app.space_upload_object_registry o JOIN app.space_item_uploads u USING(upload_id) JOIN app.account_quota_ledger_entries q ON q.space_id=u.space_id AND q.entry_id=u.item_id JOIN app.spaces s ON s.space_id=u.space_id WHERE o.object_id=$1 AND q.state='used'").bind(old.source.object).fetch_one(&mut admin().await).await.unwrap();
        assert_eq!(source_before.0, "committed");
        capacity(&pg, space, 0).await;
        deny(&pg, worker, old).await;
        if cancel_while_locked {
            cancel(&pg, owner, run).await;
            purge(&pg, worker, old).await;
        }
        capacity(&pg, space, 1024).await;
        deny(&pg, worker, old).await;
        let (stale,locked):(bool,bool)=sqlx::query_as("SELECT (r.copy_policy,r.state_version)<>(s.policy_version,s.generation),l.cloud_quota_policy_lock FROM app.space_fixture_transfer_runs r JOIN app.spaces s USING(space_id) JOIN app.space_lifecycles l USING(space_id) WHERE r.transfer_id=$1").bind(run.transfer.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
        assert_eq!((stale, locked), (true, false));
        if !cancel_while_locked {
            let old_state:(String,i64,Uuid)=sqlx::query_as("SELECT state,generation,claim_id FROM app.space_fixture_transfer_objects WHERE transfer_id=$1").bind(run.transfer.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
            assert_eq!(old_state, ("copy_claimed".into(), 2, old.claim));
            cancel(&pg, owner, run).await;
            purge(&pg, worker, old).await;
        }
        let fresh = start(&pg, owner, member, space).await;
        let new = pg.claim_fake_transfer_copy(worker).await.unwrap().unwrap();
        assert_eq!(new.transfer, fresh.transfer.as_uuid());
        assert_ne!(new.transfer, old.transfer);
        assert_ne!(new.destination.object, old.destination.object);
        assert_eq!(new.source, old.source);
        assert!(
            pg.resolve_fake_transfer_copy(worker, old.claim, old.fence)
                .await
                .is_err()
        );
        cancel(&pg, owner, fresh).await;
        purge(&pg, worker, new).await;
        let source_after:(String,i64,Uuid)=sqlx::query_as("SELECT o.state,q.bytes::bigint,s.owner_account_id FROM app.space_upload_object_registry o JOIN app.space_item_uploads u USING(upload_id) JOIN app.account_quota_ledger_entries q ON q.space_id=u.space_id AND q.entry_id=u.item_id JOIN app.spaces s ON s.space_id=u.space_id WHERE o.object_id=$1 AND q.state='used'").bind(old.source.object).fetch_one(&mut admin().await).await.unwrap();
        assert_eq!(source_before, source_after);
    }
}

#[path = "space_transfer_clock_repair_fixture.rs"]
mod clock_repair;

#[tokio::test]
async fn w_from_join_transfer_new_owner_writes_and_rejoins() {
    verified_copy_commit_and_source_cleanup(
        false,
        false,
        false,
        false,
        false,
        Some(duovault_domain::space_config::ExpiryStart::FromJoin),
    )
    .await;
}

#[tokio::test]
async fn w_from_creation_transfer_keeps_original_deadline() {
    verified_copy_commit_and_source_cleanup(
        false,
        false,
        false,
        false,
        false,
        Some(duovault_domain::space_config::ExpiryStart::FromCreation),
    )
    .await;
}

/// The observer takes any due Space, lowest ID first. Spaces left by earlier
/// tests in the same database may become due while a test waits, so observe
/// every due Space and report only whether this one expired.
async fn expired_after_observing_all_due(pg: &PgStore, space: SpaceId) -> bool {
    super::observe_every_due_space(pg).await;
    sqlx::query_scalar(
        "SELECT expired_awaiting_extension FROM app.space_lifecycles WHERE space_id=$1",
    )
    .bind(space.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap()
}

#[tokio::test]
async fn y3_member_cap_after_real_owner_transfer_and_rejoin() {
    verified_copy_commit_and_source_cleanup_with_probe(
        false,
        false,
        false,
        false,
        false,
        Some(duovault_domain::space_config::ExpiryStart::FromCreation),
        TransferProbe::MemberQuotaAfterTransfer,
    )
    .await;
}

#[tokio::test]
async fn y3_member_cap_transfer_preserves_historical_over_cap() {
    verified_copy_commit_and_source_cleanup_with_probe(
        false,
        false,
        false,
        false,
        false,
        Some(duovault_domain::space_config::ExpiryStart::FromCreation),
        TransferProbe::MemberOverCapAfterTransfer,
    )
    .await;
}
