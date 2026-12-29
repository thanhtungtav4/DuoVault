//! Disposable PG17 lifecycle adapter. Native domain owns state transitions,
//! caller only supplies server-verified fixture reauthentication evidence.
use crate::{
    PgStore, StoreError,
    device_registry_fixture::{
        FixtureVerifiedDevice, account_snapshot, current_bound_session, db_now,
    },
    space_fixture_invite::{SpaceRow, load_invite, lock_space, update_slot},
    space_fixture_ledger::space_ledger,
    space_fixture_lifecycle_notice::enqueue_space_fixture_notice,
    space_fixture_membership_read::{MembershipStateRows, lifecycle_label, load},
};
use duovault_domain::{
    ids::{AccountId, LifecycleOperationId, SpaceId},
    invite::{CancelOutcome, UnixSeconds},
    lease::{DeviceState, MembershipState, PolicyVersion},
    lifecycle::{
        DeleteCause, DeleteRequester, LifecycleEffect, LifecyclePhase, LifecycleSnapshot,
        NotifyTarget, SensitiveOperationEvidence, SensitiveOperationKind, TransitionOutcome,
    },
    operation_ledger::OperationIntentFingerprint,
    permission::{DeviceContext, MemberPermissions},
    pg17_space_fixture::record_fixture_lifecycle,
    sensitive_action::{
        DeviceTrustState, ReauthenticationMethod, SensitiveAction, SensitiveActionContext,
        SensitiveActionPolicy, SensitiveGrantBinding, SessionAuthentication,
        VerifiedReauthentication, authorize_sensitive_action,
    },
    space::{Epoch, Role},
    space_operation_ledger::{LifecycleSpaceOperationKind, SpaceOperationLedger},
};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Row};
use uuid::Uuid;
const INVALID: StoreError = StoreError::InvalidStoredState;
#[derive(Clone, Copy)]
pub struct FixtureLifecycleOperation {
    pub space: SpaceId,
    pub operation: LifecycleOperationId,
    pub epoch: Epoch,
    pub policy_version: PolicyVersion,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixtureLifecycleMutation {
    pub phase: &'static str,
    pub recovery_deadline: Option<i64>,
    pub epoch: u32,
    pub policy_version: u64,
}
#[must_use]
pub fn fixture_lifecycle_binding(
    actor: FixtureVerifiedDevice,
    input: FixtureLifecycleOperation,
    recover: bool,
) -> SensitiveGrantBinding {
    let mut params = Sha256::new();
    params.update(b"dev-space-lifecycle-params-v1\0");
    params.update([u8::from(recover)]);
    for id in [
        actor.expected.account_id.as_uuid(),
        actor.device_id.as_uuid(),
        input.space.as_uuid(),
        input.operation.as_uuid(),
    ] {
        params.update(id.as_bytes());
    }
    let mut fence = Sha256::new();
    fence.update(b"dev-space-lifecycle-fence-v1\0");
    fence.update(input.epoch.get().to_be_bytes());
    fence.update(input.policy_version.get().to_be_bytes());
    fence.update(actor.expected.generation.to_be_bytes());
    let mut audience = Sha256::new();
    audience.update(b"dev-space-lifecycle-audience-v1\0");
    audience.update(actor.session_id.as_bytes());
    SensitiveGrantBinding {
        param_digest: params.finalize().into(),
        fence_digest: fence.finalize().into(),
        audience_digest: audience.finalize().into(),
        digest_version: SensitiveGrantBinding::SUPPORTED_DIGEST_VERSION,
    }
}
/// Recover is not yet a SensitiveAction variant. This separate fixture proof
/// never substitutes a DeleteSpace grant or request-supplied method.
#[derive(Clone, Copy)]
pub struct FixtureLifecycleRestoreProof {
    binding: SensitiveGrantBinding,
    method: ReauthenticationMethod,
    observed: UnixSeconds,
    valid_until: UnixSeconds,
}
impl FixtureLifecycleRestoreProof {
    /// Test-only server verification boundary. No normal executable route.
    #[must_use]
    pub fn from_server_verification(
        actor: FixtureVerifiedDevice,
        input: FixtureLifecycleOperation,
        method: ReauthenticationMethod,
        observed: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            binding: fixture_lifecycle_binding(actor, input, true),
            method,
            observed,
            valid_until,
        }
    }
}
/// One-use, server-verified synthetic reauthentication for the existing
/// ExtendSpace operation (not a generic SensitiveAction grant). Only the
/// disposable fixture build exposes this type. No client proof DTO.
pub struct FixtureLifecycleExtendProof {
    proof_id: Uuid,
    binding: SensitiveGrantBinding,
    method: ReauthenticationMethod,
    observed: UnixSeconds,
    valid_until: UnixSeconds,
}
fn extension_binding(
    actor: FixtureVerifiedDevice,
    input: FixtureLifecycleOperation,
    new_deadline: UnixSeconds,
) -> SensitiveGrantBinding {
    let mut binding = fixture_lifecycle_binding(actor, input, true);
    let mut h = Sha256::new();
    h.update(b"dev-space-extend-proof-v1\0");
    h.update(binding.param_digest);
    h.update(new_deadline.get().to_be_bytes());
    binding.param_digest = h.finalize().into();
    binding
}
impl FixtureLifecycleExtendProof {
    /// Injected server verification fixture; not a production verifier.
    #[must_use]
    pub fn from_server_verification(
        actor: FixtureVerifiedDevice,
        input: FixtureLifecycleOperation,
        new_deadline: UnixSeconds,
        method: ReauthenticationMethod,
        proof_id: Uuid,
        observed: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            proof_id,
            binding: extension_binding(actor, input, new_deadline),
            method,
            observed,
            valid_until,
        }
    }
}
enum Proof {
    Delete(VerifiedReauthentication),
    Recover(FixtureLifecycleRestoreProof),
}
fn phase_name(p: LifecyclePhase) -> &'static str {
    match p {
        LifecyclePhase::Open => "open",
        LifecyclePhase::RecoveryHold { .. } => "recovery_hold",
        LifecyclePhase::DeletePendingProvider { .. } => "delete_pending_provider",
        LifecyclePhase::Deleted { .. } => "deleted",
        LifecyclePhase::TransferWaiting { .. } => "transfer_waiting",
        LifecyclePhase::TransferCopying {
            origin: duovault_domain::lifecycle::TransferOrigin::Voluntary,
            ..
        } => "transfer_copying",
        _ => "unsupported",
    }
}
pub(crate) fn facts(l: &duovault_domain::lifecycle::SpaceLifecycle) -> FixtureLifecycleMutation {
    FixtureLifecycleMutation {
        phase: phase_name(l.phase()),
        recovery_deadline: match l.phase() {
            LifecyclePhase::RecoveryHold { deadline, .. } => Some(deadline.get()),
            _ => None,
        },
        epoch: l.epoch().get(),
        policy_version: l.policy_version().get(),
    }
}
fn i(v: u64) -> Result<i64, StoreError> {
    i64::try_from(v).map_err(|_| INVALID)
}
fn cause(c: DeleteCause) -> &'static str {
    match c {
        DeleteCause::Requested => "requested",
        DeleteCause::SpaceExpiry => "space_expiry",
        DeleteCause::AccountClosureDelete => "account_closure_delete",
        DeleteCause::TransferTimeout => "transfer_timeout",
    }
}
fn requester(r: DeleteRequester) -> &'static str {
    match r {
        DeleteRequester::Owner => "owner",
        DeleteRequester::Member => "member",
        DeleteRequester::System => "system",
    }
}
async fn find_owner(conn: &mut PgConnection, space: SpaceId) -> Result<AccountId, StoreError> {
    let owner: Uuid =
        sqlx::query_scalar("SELECT owner_account_id FROM app.spaces WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_optional(conn)
            .await?
            .ok_or(INVALID)?;
    AccountId::from_uuid(owner).ok_or(INVALID)
}
pub(crate) async fn lock_lifecycle_participants(
    conn: &mut PgConnection,
    space: SpaceId,
) -> Result<SpaceRow, StoreError> {
    try_lock_lifecycle_participants_for_queue(conn, space, None, 1)
        .await?
        .ok_or(INVALID)
}
/// Queue caller may retry only a typed participant topology change in a
/// fresh transaction; malformed rows or database failure still propagate.
pub(crate) async fn try_lock_lifecycle_participants_for_queue(
    conn: &mut PgConnection,
    space: SpaceId,
    probe: Option<&mut crate::FixtureTopologyProbe>,
    attempt: u8,
) -> Result<Option<SpaceRow>, StoreError> {
    // Include already pending invite participant; deterministic lock order
    // and recheck prevents new participants appearing while waiting.
    let owner = find_owner(conn, space).await?;
    if matches!(
        crate::space_fixture_security::lock_revocation_participants(conn, owner, probe, attempt)
            .await?,
        crate::space_fixture_security::ParticipantLock::TopologyChanged
    ) {
        return Ok(None);
    }
    crate::space_fixture_invite::lock_quota(conn, owner).await?;
    let row = lock_space(conn, space).await?;
    if row.owner != owner {
        return Ok(None);
    }
    Ok(Some(row))
}

async fn mutate(
    conn: &mut PgConnection,
    actor: FixtureVerifiedDevice,
    input: FixtureLifecycleOperation,
    proof: Proof,
) -> Result<FixtureLifecycleMutation, StoreError> {
    let row = lock_lifecycle_participants(conn, input.space).await?;
    let role = if row.owner == actor.expected.account_id {
        Role::Owner
    } else if row.member == Some(actor.expected.account_id) {
        Role::Member
    } else {
        return Err(INVALID);
    };
    let at = db_now(conn).await?;
    let registry = crate::device_registry_read::load_locked(conn, &actor.expected, at).await?;
    let (authority, identity) = account_snapshot(conn, &actor.expected).await?;
    let (session, now) = current_bound_session(conn, &registry, actor, identity).await?;
    if registry.trust_state(Some(actor.device_id)) != DeviceTrustState::TrustedPrimary {
        return Err(INVALID);
    }
    let mut rows = load(conn, input.space, row.owner, now).await?;
    if rows.lifecycle.epoch() != input.epoch
        || rows.lifecycle.policy_version() != input.policy_version
    {
        return Err(INVALID);
    }
    let p=sqlx::query("SELECT member_can_view,member_can_add,member_can_delete_own_items,member_can_delete_space FROM app.space_configurations WHERE space_id=$1").bind(input.space.as_uuid()).fetch_one(&mut *conn).await?;
    let snap = LifecycleSnapshot {
        space_id: input.space,
        actor: actor.expected.account_id,
        device_id: actor.device_id,
        account: authority.account_state,
        membership: MembershipState::Active(role),
        member_permissions: MemberPermissions {
            can_view: p.try_get("member_can_view")?,
            can_add: p.try_get("member_can_add")?,
            can_delete_own_items: p.try_get("member_can_delete_own_items")?,
            can_delete_space: p.try_get("member_can_delete_space")?,
        },
        device: DeviceState::Active(DeviceContext::Primary),
        expected_owner: row.owner,
        expected_member: row.member,
        epoch: input.epoch,
        policy_version: input.policy_version,
        restriction: authority.restriction,
    };
    let mut ledger = space_ledger(conn, input.space, row.owner).await?;
    let mut staged = None;
    let (kind, transition, fp) = match proof {
        Proof::Delete(reauth) => {
            let binding = fixture_lifecycle_binding(actor, input, false);
            if reauth.binding() != binding
                || reauth.operation_id().as_uuid() != input.operation.as_uuid()
            {
                return Err(INVALID);
            }
            let grant = authorize_sensitive_action(
                SensitiveActionContext {
                    account_id: actor.expected.account_id,
                    account_state: authority.account_state,
                    device_id: Some(actor.device_id),
                    device_trust: registry.trust_state(Some(actor.device_id)),
                    session_authentication: SessionAuthentication::TrustedDevice,
                    restriction: authority.restriction,
                },
                SensitiveAction::DeleteSpace { space: input.space },
                Some(reauth),
                SensitiveActionPolicy::cto(),
                now,
            )
            .map_err(|_| INVALID)?;
            if !grant.is_bound_to_session(session) || !grant.obligations().is_empty() {
                return Err(INVALID);
            }
            let evidence = grant
                .into_lifecycle_evidence(SensitiveOperationKind::DeleteSpace, input.space, now)
                .map_err(|_| INVALID)?;
            let transition = rows
                .lifecycle
                .request_delete(&snap, input.operation, &evidence, now)
                .map_err(|_| INVALID)?;
            (
                LifecycleSpaceOperationKind::RequestDelete,
                transition,
                OperationIntentFingerprint::from_bytes(binding.param_digest),
            )
        }
        Proof::Recover(proof) => {
            let binding = fixture_lifecycle_binding(actor, input, true);
            if proof.binding != binding
                || !matches!(
                    proof.method,
                    ReauthenticationMethod::VaultPassword
                        | ReauthenticationMethod::BiometricCurrentSet
                )
                || proof.observed > now
                || now >= proof.valid_until
                || proof
                    .valid_until
                    .get()
                    .checked_sub(proof.observed.get())
                    .is_none_or(|d| d > duovault_domain::cto_policy::SYSTEM_EVIDENCE_WINDOW_SECS)
            {
                return Err(INVALID);
            }
            let original = OperationIntentFingerprint::from_bytes(binding.param_digest);
            let fp = if matches!(
                rows.lifecycle.phase(),
                LifecyclePhase::RecoveryHold {
                    requested_by: DeleteRequester::Member | DeleteRequester::System,
                    ..
                }
            ) {
                staged = crate::space_fixture_system_departure::prepare_system_departure(
                    conn,
                    &mut rows,
                    &mut ledger,
                    duovault_domain::membership::SystemDepartureCause::SpaceRecoveredAfterDeletion,
                    input.operation,
                    now,
                )
                .await?;
                staged
                    .as_ref()
                    .map(|stage| stage.paired_lifecycle_fingerprint(original))
                    .transpose()?
                    .unwrap_or(original)
            } else {
                crate::space_fixture_system_departure::existing_system_departure_fingerprint(
                    conn,
                    input.space,
                    input.operation,
                    original,
                )
                .await?
            };
            let evidence = SensitiveOperationEvidence {
                actor: actor.expected.account_id,
                device_id: actor.device_id,
                space_id: input.space,
                operation_id: input.operation,
                kind: SensitiveOperationKind::Recover,
                observed_at: proof.observed,
                valid_until: proof.valid_until,
            };
            let transition = rows
                .lifecycle
                .recover(&snap, input.operation, &evidence, now)
                .map_err(|_| INVALID)?;
            (LifecycleSpaceOperationKind::Recover, transition, fp)
        }
    };
    if matches!(transition, TransitionOutcome::AlreadyApplied) {
        let e = ledger
            .to_record()
            .entries
            .into_iter()
            .find(|e| e.operation_uuid == input.operation.as_uuid())
            .ok_or(INVALID)?;
        if e.fingerprint != fp {
            return Err(INVALID);
        }
        return Ok(facts(&rows.lifecycle));
    }
    persist_transition(
        conn,
        &row,
        &mut rows,
        &mut ledger,
        input.operation,
        kind,
        fp,
        &transition,
        now,
    )
    .await?;
    if let Some(stage) = staged {
        crate::space_fixture_system_departure::persist_system_departure(
            conn,
            &rows.membership,
            &stage,
            now,
        )
        .await?;
    }
    Ok(facts(&rows.lifecycle))
}
async fn extend_space_in_tx(
    conn: &mut PgConnection,
    actor: FixtureVerifiedDevice,
    input: FixtureLifecycleOperation,
    new_deadline: UnixSeconds,
    proof: FixtureLifecycleExtendProof,
) -> Result<FixtureLifecycleMutation, StoreError> {
    let row = lock_lifecycle_participants(conn, input.space).await?;
    if row.owner != actor.expected.account_id {
        return Err(INVALID);
    }
    let at = db_now(conn).await?;
    let registry = crate::device_registry_read::load_locked(conn, &actor.expected, at).await?;
    let (authority, identity) = account_snapshot(conn, &actor.expected).await?;
    let (_session, now) = current_bound_session(conn, &registry, actor, identity).await?;
    if registry.trust_state(Some(actor.device_id)) != DeviceTrustState::TrustedPrimary {
        return Err(INVALID);
    }
    let mut rows = load(conn, input.space, row.owner, now).await?;
    if rows.lifecycle.epoch() != input.epoch
        || rows.lifecycle.policy_version() != input.policy_version
    {
        return Err(INVALID);
    }
    let binding = extension_binding(actor, input, new_deadline);
    let method = match proof.method {
        ReauthenticationMethod::VaultPassword => "vault_password",
        ReauthenticationMethod::BiometricCurrentSet => "biometric_current_set",
        _ => return Err(INVALID),
    };
    if proof.proof_id.is_nil()
        || proof.binding != binding
        || proof.observed < rows.lifecycle.last_event_at()
        || proof.observed > now
        || now >= proof.valid_until
        || proof
            .valid_until
            .get()
            .checked_sub(proof.observed.get())
            .is_none_or(|d| d > duovault_domain::cto_policy::SENSITIVE_GRANT_WINDOW_SECS)
    {
        return Err(INVALID);
    }
    let used: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM app.space_fixture_extension_proof_uses WHERE proof_id=$1)",
    )
    .bind(proof.proof_id)
    .fetch_one(&mut *conn)
    .await?;
    if used {
        return Err(INVALID);
    }
    let s = input.space.as_uuid();
    let op = input.operation.as_uuid();
    let p=sqlx::query("SELECT member_can_view,member_can_add,member_can_delete_own_items,member_can_delete_space FROM app.space_configurations WHERE space_id=$1").bind(s).fetch_one(&mut *conn).await?;
    let snap = LifecycleSnapshot {
        space_id: input.space,
        actor: row.owner,
        device_id: actor.device_id,
        account: authority.account_state,
        membership: MembershipState::Active(Role::Owner),
        member_permissions: MemberPermissions {
            can_view: p.try_get("member_can_view")?,
            can_add: p.try_get("member_can_add")?,
            can_delete_own_items: p.try_get("member_can_delete_own_items")?,
            can_delete_space: p.try_get("member_can_delete_space")?,
        },
        device: DeviceState::Active(DeviceContext::Primary),
        expected_owner: row.owner,
        expected_member: row.member,
        epoch: input.epoch,
        policy_version: input.policy_version,
        restriction: authority.restriction,
    };
    let last = rows.lifecycle.to_record().last_operation();
    let retry = last.is_some_and(|x| {
        x.id == input.operation
            && x.kind == duovault_domain::lifecycle::LifecycleOperationKind::ExtendSpace
    });
    let Some((deadline, behavior)) = fixture_expiry_deadline(conn, input.space).await? else {
        return Err(INVALID);
    };
    if behavior != duovault_domain::lifecycle::ExpiryBehavior::CeaseAccess
        || if retry {
            deadline != new_deadline
        } else {
            deadline > now
        }
    {
        return Err(INVALID);
    }
    let mut ledger = space_ledger(conn, input.space, row.owner).await?;
    let evidence = SensitiveOperationEvidence {
        actor: row.owner,
        device_id: actor.device_id,
        space_id: input.space,
        operation_id: input.operation,
        kind: SensitiveOperationKind::ExtendSpace,
        observed_at: proof.observed,
        valid_until: proof.valid_until,
    };
    let transition = rows
        .lifecycle
        .extend_space(&snap, input.operation, &evidence, new_deadline, now)
        .map_err(|_| INVALID)?;
    let fp = OperationIntentFingerprint::from_bytes(binding.param_digest);
    let source_kind = match &transition {
        TransitionOutcome::AlreadyApplied => {
            let e = ledger
                .to_record()
                .entries
                .into_iter()
                .find(|e| e.operation_uuid == op)
                .ok_or(INVALID)?;
            if e.fingerprint != fp {
                return Err(INVALID);
            }
            "exact_retry"
        }
        TransitionOutcome::Applied { effects } => {
            // Domain already verified the full native phase/lock matrix.
            // Persist only the actual changed axes, preserving transfer,
            // security/quota lock and current membership exactly.
            record_fixture_lifecycle(
                &rows.lifecycle,
                &mut ledger,
                &mut rows.audit,
                input.operation,
                LifecycleSpaceOperationKind::ExtendSpace,
                fp,
                &transition,
                now,
            )
            .map_err(|_| INVALID)?;
            let l = rows.lifecycle.to_record();
            let generation = i(l.generation())?;
            let policy = i(l.policy_version().get())?;
            let at = now.get();
            let changed=sqlx::query("UPDATE app.spaces SET generation=generation+1,policy_version=$2,updated_at=to_timestamp($3) WHERE space_id=$1 AND policy_version=$4").bind(s).bind(policy).bind(at).bind(i(input.policy_version.get())?).execute(&mut *conn).await?.rows_affected();
            if changed != 1 {
                return Err(INVALID);
            }
            let changed=sqlx::query("UPDATE app.space_lifecycles SET expired_awaiting_extension=false,policy_version=$2,generation=$3,last_event_at=to_timestamp($4),last_operation_id=$5,last_operation_kind='extend_space',last_operation_actor_account_id=$6,last_operation_outcome='applied',last_operation_resulting_policy_version=$2,last_param_new_deadline=to_timestamp($7),last_param_member_account_id=NULL,last_param_transfer_id=NULL,last_param_delete_mode=NULL,last_param_expiry_deadline=NULL,last_param_expiry_behavior=NULL,last_param_cloud_policy_state=NULL,last_param_readiness_available_bytes=NULL,last_param_readiness_required_bytes=NULL,last_param_commit_total_bytes=NULL,last_param_commit_used_after_bytes=NULL,last_param_commit_limit_bytes=NULL,last_param_commit_owned_spaces_before=NULL,last_param_commit_max_owned_spaces=NULL,last_param_within_owned_spaces=NULL,last_param_within_max_owned_spaces=NULL,last_param_within_used_bytes=NULL,last_param_within_limit_bytes=NULL WHERE space_id=$1 AND generation=$3-1 AND expired_awaiting_extension").bind(s).bind(policy).bind(generation).bind(at).bind(op).bind(row.owner.as_uuid()).bind(new_deadline.get()).execute(&mut *conn).await?.rows_affected();
            if changed != 1 {
                return Err(INVALID);
            }
            let e = ledger.to_record().entries.pop().ok_or(INVALID)?;
            sqlx::query("INSERT INTO app.space_operation_ledger_entries(space_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,'lifecycle','extend_space','applied',$5,to_timestamp($6))").bind(s).bind(op).bind(i(e.sequence)?).bind(e.fingerprint.as_bytes().as_slice()).bind(generation).bind(at).execute(&mut *conn).await?;
            sqlx::query("UPDATE app.space_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE space_id=$1").bind(s).bind(at).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO app.space_fixture_lifecycle_refs(space_id,operation_id,actor_account_id,kind) VALUES($1,$2,$3,'extend_space')").bind(s).bind(op).bind(row.owner.as_uuid()).execute(&mut *conn).await?;
            let a = rows.audit.to_record();
            let mut entries=a.entries().iter().filter(|x|matches!(x.source,duovault_domain::space_audit_log::SpaceAuditSource::Lifecycle(id) if id==input.operation));
            let entry = entries.next().ok_or(INVALID)?;
            if entries.next().is_some()
                || entry.kind
                    != duovault_domain::space_audit_log::SpaceAuditKind::Lifecycle(
                        duovault_domain::lifecycle::LifecycleEventKind::SpaceExtended,
                    )
                || entry.actor
                    != duovault_domain::space_audit_log::SpaceAuditActor::Account(row.owner)
            {
                return Err(INVALID);
            }
            let seq = i(entry.sequence)?;
            sqlx::query("UPDATE app.space_audit_logs SET generation=generation+1,last_sequence=$2,last_occurred_at=to_timestamp($3),last_operation_id=$4,last_operation_recorded_at=to_timestamp($3),last_operation_kind='append',last_operation_source_kind='lifecycle',last_operation_entry_kind='space_extended',last_operation_item_id=NULL,last_operation_actor_kind='account',last_operation_actor_account_id=$5,last_operation_recovery_deadline=NULL,last_operation_sequence=$2,last_operation_changed_fields_bits=NULL,last_operation_migration_mode=NULL,last_operation_aborter=NULL,last_operation_cleanup_kind=NULL,last_operation_failure_cause=NULL,last_operation_authorization_lost_side=NULL,last_operation_purged_count=NULL,last_operation_through_sequence=NULL,last_operation_entry_count=NULL WHERE space_id=$1").bind(s).bind(seq).bind(at).bind(op).bind(row.owner.as_uuid()).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO app.space_audit_log_entries(space_id,sequence,source_kind,source_operation_id,kind,actor_kind,actor_account_id,occurred_at) VALUES($1,$2,'lifecycle',$3,'space_extended','account',$4,to_timestamp($5))").bind(s).bind(seq).bind(op).bind(row.owner.as_uuid()).bind(at).execute(&mut *conn).await?;
            for effect in effects {
                match effect {
                    LifecycleEffect::Audit(
                        duovault_domain::lifecycle::LifecycleEventKind::SpaceExtended,
                    ) => {}
                    LifecycleEffect::Notify {
                        target: NotifyTarget::Member,
                        kind: duovault_domain::lifecycle::LifecycleEventKind::SpaceExtended,
                    } => {
                        enqueue_space_fixture_notice(
                            conn,
                            input.space,
                            op,
                            "lifecycle",
                            "member",
                            "space_extended",
                            row.member.ok_or(INVALID)?,
                            now,
                        )
                        .await?
                    }
                    _ => return Err(INVALID),
                }
            }
            "applied"
        }
        _ => return Err(INVALID),
    };
    // One-use evidence per successful apply/ack. A pre-existing proof ID is
    // always denied, including exact retry; a fresh proof can ack without
    // any deadline/head/audit/operation mutation.
    sqlx::query("INSERT INTO app.space_fixture_extension_proof_uses(proof_id,space_id,operation_id,actor_account_id,device_id,session_id,new_deadline,method,observed_at,valid_until,recorded_at,source_kind,expected_epoch,expected_policy_version) VALUES($1,$2,$3,$4,$5,$6,to_timestamp($7),$8,to_timestamp($9),to_timestamp($10),to_timestamp($11),$12,$13,$14)").bind(proof.proof_id).bind(s).bind(op).bind(row.owner.as_uuid()).bind(actor.device_id.as_uuid()).bind(actor.session_id).bind(new_deadline.get()).bind(method).bind(proof.observed.get()).bind(proof.valid_until.get()).bind(now.get()).bind(source_kind).bind(i64::from(input.epoch.get())).bind(i(input.policy_version.get())?).execute(conn).await?;
    Ok(facts(&rows.lifecycle))
}
impl PgStore {
    /// Native ExtendSpace only, after independently verified actual owner
    /// primary session and one-use fixture reauthentication.
    /// # Errors
    /// Missing/stale/replayed evidence, native denial or database refusal.
    pub async fn extend_fake_space(
        &self,
        actor: FixtureVerifiedDevice,
        input: FixtureLifecycleOperation,
        new_deadline: UnixSeconds,
        proof: Option<FixtureLifecycleExtendProof>,
    ) -> Result<FixtureLifecycleMutation, StoreError> {
        let proof = proof.ok_or(INVALID)?;
        let mut tx = self.begin().await?;
        let out = tx
            .run(async |conn| extend_space_in_tx(conn, actor, input, new_deadline, proof).await)
            .await?;
        tx.commit().await?;
        Ok(out)
    }
    /// Request a fixture Space deletion with actual device/session/reauth grant.
    /// # Errors
    /// Invalid or stale authority, domain denial, or DB refusal.
    pub async fn request_fake_space_delete(
        &self,
        actor: FixtureVerifiedDevice,
        input: FixtureLifecycleOperation,
        reauth: VerifiedReauthentication,
    ) -> Result<FixtureLifecycleMutation, StoreError> {
        let mut tx = self.begin().await?;
        let result = tx
            .run(async |conn| mutate(conn, actor, input, Proof::Delete(reauth)).await)
            .await?;
        tx.commit().await?;
        Ok(result)
    }
    /// Restore a supported fixture held Space before half-open DB deadline.
    /// # Errors
    /// Invalid/stale proof, deadline, domain denial or database refusal.
    pub async fn recover_fake_space(
        &self,
        actor: FixtureVerifiedDevice,
        input: FixtureLifecycleOperation,
        proof: FixtureLifecycleRestoreProof,
    ) -> Result<FixtureLifecycleMutation, StoreError> {
        let mut tx = self.begin().await?;
        let result = tx
            .run(async |conn| mutate(conn, actor, input, Proof::Recover(proof)).await)
            .await?;
        tx.commit().await?;
        Ok(result)
    }
}
#[allow(clippy::too_many_arguments)]
pub(crate) async fn persist_transition(
    conn: &mut PgConnection,
    row: &SpaceRow,
    rows: &mut MembershipStateRows,
    ledger: &mut SpaceOperationLedger,
    op: LifecycleOperationId,
    kind: LifecycleSpaceOperationKind,
    fp: OperationIntentFingerprint,
    transition: &TransitionOutcome,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let TransitionOutcome::Applied { effects } = transition else {
        return Err(INVALID);
    };
    record_fixture_lifecycle(
        &rows.lifecycle,
        ledger,
        &mut rows.audit,
        op,
        kind,
        fp,
        transition,
        now,
    )
    .map_err(|_| INVALID)?;
    let l = rows.lifecycle.to_record();
    let s = l.space_id().as_uuid();
    let (dc, dr, requested, deadline, member_present, total, deleted, failure, deleted_at) =
        match l.phase() {
            LifecyclePhase::Open
            | LifecyclePhase::TransferWaiting { .. }
            | LifecyclePhase::TransferCopying {
                origin: duovault_domain::lifecycle::TransferOrigin::Voluntary,
                ..
            } => (None, None, None, None, None, None, None, None, None::<i64>),
            LifecyclePhase::RecoveryHold {
                cause: c,
                requested_by,
                requested_at,
                deadline,
                member_present_at_request,
            } => (
                Some(cause(c)),
                Some(requester(requested_by)),
                Some(requested_at.get()),
                Some(deadline.get()),
                Some(member_present_at_request),
                None,
                None,
                None,
                None,
            ),
            LifecyclePhase::DeletePendingProvider {
                cause: c,
                requested_by,
                provider_progress,
                definitive_failure,
            } => (
                Some(cause(c)),
                Some(requester(requested_by)),
                None,
                None,
                None,
                provider_progress.map(|p| i(p.total.get())).transpose()?,
                provider_progress.map(|p| i(p.deleted.get())).transpose()?,
                Some(definitive_failure),
                None,
            ),
            LifecyclePhase::Deleted {
                cause: c,
                deleted_at,
            } => (
                Some(cause(c)),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(deleted_at.get()),
            ),
            _ => return Err(INVALID),
        };
    let (epoch, policy, generation) = (
        i64::from(l.epoch().get()),
        i(l.policy_version().get())?,
        i(l.generation())?,
    );
    let at = now.get();
    let (previous_member,previous_phase,previous_lock,previous_expired,previous_cloud):(Option<Uuid>,String,bool,bool,bool)=sqlx::query_as("SELECT member_account_id,phase_kind,security_lock,expired_awaiting_extension,cloud_quota_policy_lock FROM app.space_lifecycles WHERE space_id=$1").bind(s).fetch_one(&mut *conn).await?;
    let member_changed = previous_member != l.member().map(AccountId::as_uuid);
    let rights_changed = previous_phase != phase_name(l.phase())
        || previous_lock != l.security_lock()
        || previous_expired != l.expired_awaiting_extension()
        || previous_cloud != l.cloud_quota_policy_lock();
    let bumped=sqlx::query("UPDATE app.spaces SET generation=generation+1,epoch=$2,policy_version=$3,membership_version=membership_version+$5,updated_at=to_timestamp($4) WHERE space_id=$1 AND (epoch<>$2 OR policy_version<>$3 OR $5>0 OR $6)").bind(s).bind(epoch).bind(policy).bind(at).bind(i64::from(member_changed)).bind(rights_changed).execute(&mut *conn).await?.rows_affected();
    if rights_changed && bumped != 1 {
        return Err(INVALID);
    }
    let (waiting, copy_started, copy_total) = match l.phase() {
        LifecyclePhase::TransferWaiting { transfer } => (Some(transfer), None, None),
        LifecyclePhase::TransferCopying {
            transfer,
            origin: duovault_domain::lifecycle::TransferOrigin::Voluntary,
            copy_started_at,
            closure_deadline: None,
            required_copy_total,
        } => (
            Some(transfer),
            Some(copy_started_at.get()),
            Some(i(required_copy_total.get())?),
        ),
        _ => (None, None, None),
    };
    let last = l.last_operation();
    let expiry_param = last.and_then(|x| match x.parameters {
        duovault_domain::lifecycle::OperationParameters::Expiry { deadline, behavior } => {
            Some((deadline, behavior))
        }
        _ => None,
    });
    let last_kind = last.map(|x| match x.kind {
        duovault_domain::lifecycle::LifecycleOperationKind::RequestDelete => "request_delete",
        duovault_domain::lifecycle::LifecycleOperationKind::Recover => "recover",
        duovault_domain::lifecycle::LifecycleOperationKind::MemberDeparted => "member_departed",
        duovault_domain::lifecycle::LifecycleOperationKind::MemberJoined => "member_joined",
        duovault_domain::lifecycle::LifecycleOperationKind::SetSecurityLock => "set_security_lock",
        duovault_domain::lifecycle::LifecycleOperationKind::ObserveSpaceExpiry => {
            "observe_space_expiry"
        }
        duovault_domain::lifecycle::LifecycleOperationKind::SetCloudLock => "set_cloud_lock",
        duovault_domain::lifecycle::LifecycleOperationKind::ClearCloudLock => "clear_cloud_lock",
        _ => "unsupported",
    });
    sqlx::query("UPDATE app.space_lifecycles SET phase_kind=$2,delete_cause=$3,delete_requester=$4,recovery_requested_at=to_timestamp($5),recovery_deadline=to_timestamp($6),recovery_member_present=$7,provider_progress_total_bytes=$8,provider_progress_deleted_bytes=$9,provider_definitive_failure=$10,provider_failure_kind=$35,deleted_at=to_timestamp($11),epoch=$12,policy_version=$13,generation=$14,last_event_at=to_timestamp($15),last_operation_id=$16,last_operation_kind=$17,last_operation_actor_account_id=$18,last_operation_outcome=$19,last_operation_resulting_policy_version=$20,last_param_member_account_id=$22,security_lock=$21,member_account_id=$23,transfer_id=$24,transfer_to_member_account_id=$25,transfer_requested_at=to_timestamp($26),transfer_origin=$27,copy_started_at=to_timestamp($31),closure_deadline=NULL,required_copy_total_bytes=$32,cloud_quota_policy_lock=$33,last_param_cloud_policy_state=$34,last_param_delete_mode=NULL,last_param_new_deadline=NULL,last_param_commit_total_bytes=CASE WHEN $34::text IS NOT NULL THEN NULL ELSE last_param_commit_total_bytes END,last_param_commit_used_after_bytes=CASE WHEN $34::text IS NOT NULL THEN NULL ELSE last_param_commit_used_after_bytes END,last_param_commit_limit_bytes=CASE WHEN $34::text IS NOT NULL THEN NULL ELSE last_param_commit_limit_bytes END,last_param_commit_owned_spaces_before=CASE WHEN $34::text IS NOT NULL THEN NULL ELSE last_param_commit_owned_spaces_before END,last_param_commit_max_owned_spaces=CASE WHEN $34::text IS NOT NULL THEN NULL ELSE last_param_commit_max_owned_spaces END,last_param_within_owned_spaces=CASE WHEN $34::text IS NOT NULL THEN NULL ELSE last_param_within_owned_spaces END,last_param_within_max_owned_spaces=CASE WHEN $34::text IS NOT NULL THEN NULL ELSE last_param_within_max_owned_spaces END,last_param_within_used_bytes=CASE WHEN $34::text IS NOT NULL THEN NULL ELSE last_param_within_used_bytes END,last_param_within_limit_bytes=CASE WHEN $34::text IS NOT NULL THEN NULL ELSE last_param_within_limit_bytes END,last_param_transfer_id=NULL,last_param_readiness_available_bytes=NULL,last_param_readiness_required_bytes=NULL,expired_awaiting_extension=$28,last_param_expiry_deadline=to_timestamp($29),last_param_expiry_behavior=$30 WHERE space_id=$1")
        .bind(s).bind(phase_name(l.phase())).bind(dc).bind(dr).bind(requested).bind(deadline).bind(member_present).bind(total).bind(deleted).bind(failure).bind(deleted_at).bind(epoch).bind(policy).bind(generation).bind(at).bind(last.map(|x|x.id.as_uuid())).bind(last_kind).bind(last.and_then(|x|x.actor.map(AccountId::as_uuid))).bind(last.map(|_|"applied")).bind(last.map(|x|i(x.resulting_policy_version.get())).transpose()?).bind(l.security_lock()).bind(last.and_then(|x|match (x.kind,x.parameters){(duovault_domain::lifecycle::LifecycleOperationKind::MemberDeparted|duovault_domain::lifecycle::LifecycleOperationKind::MemberJoined,duovault_domain::lifecycle::OperationParameters::Member{member})=>Some(member.as_uuid()),_=>None})).bind(l.member().map(AccountId::as_uuid))
        .bind(waiting.map(|t|t.id.as_uuid())).bind(waiting.map(|t|t.to_member.as_uuid())).bind(waiting.map(|t|t.requested_at.get())).bind(waiting.map(|_|"voluntary"))
        .bind(l.expired_awaiting_extension()).bind(expiry_param.map(|(d,_)|d.get())).bind(expiry_param.map(|(_,b)|expiry_behavior_label(b))).bind(copy_started).bind(copy_total).bind(l.cloud_quota_policy_lock()).bind(last.and_then(|x|match x.parameters{duovault_domain::lifecycle::OperationParameters::CloudPolicy{state:duovault_domain::lifecycle::CloudPolicyState::Locked}=>Some("locked"),duovault_domain::lifecycle::OperationParameters::CloudPolicy{state:duovault_domain::lifecycle::CloudPolicyState::Restored}=>Some("restored"),_=>None})).bind(match l.provider_failure(){Some(duovault_domain::lifecycle::ProviderDeletionOutcome::DefinitiveFailure)=>Some("definitive_failure"),Some(duovault_domain::lifecycle::ProviderDeletionOutcome::TemporaryFailure)=>Some("temporary_failure"),None=>None,_=>return Err(INVALID)}).execute(&mut *conn).await?;
    let e = ledger.to_record().entries.pop().ok_or(INVALID)?;
    let op_kind = match kind {
        LifecycleSpaceOperationKind::RequestDelete => "request_delete",
        LifecycleSpaceOperationKind::Recover => "recover",
        LifecycleSpaceOperationKind::ObserveTime => "observe_time",
        LifecycleSpaceOperationKind::ObserveSpaceExpiry => "observe_space_expiry",
        LifecycleSpaceOperationKind::SetCloudLock => "set_cloud_lock",
        LifecycleSpaceOperationKind::ClearCloudLock => "clear_cloud_lock",
        LifecycleSpaceOperationKind::ConfirmProviderDeletion => "confirm_provider_deletion",
        _ => return Err(INVALID),
    };
    sqlx::query("INSERT INTO app.space_operation_ledger_entries(space_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,'lifecycle',$5,'applied',$6,to_timestamp($7))").bind(s).bind(op.as_uuid()).bind(i(e.sequence)?).bind(e.fingerprint.as_bytes().as_slice()).bind(op_kind).bind(generation).bind(at).execute(&mut *conn).await?;
    sqlx::query("UPDATE app.space_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE space_id=$1").bind(s).bind(at).execute(&mut *conn).await?;
    sqlx::query("INSERT INTO app.space_fixture_lifecycle_refs(space_id,operation_id,actor_account_id,kind) VALUES($1,$2,$3,$4)").bind(s).bind(op.as_uuid()).bind(e.actor.map(AccountId::as_uuid)).bind(op_kind).execute(&mut *conn).await?;
    let a = rows.audit.to_record();
    for entry in a.entries().iter().filter(|x|matches!(x.source,duovault_domain::space_audit_log::SpaceAuditSource::Lifecycle(id) if id==op)){
        let duovault_domain::space_audit_log::SpaceAuditKind::Lifecycle(event)=entry.kind else{return Err(INVALID)};
        let name=lifecycle_label(event);let (actor_kind,actor_id)=match entry.actor{duovault_domain::space_audit_log::SpaceAuditActor::System=>("system",None),duovault_domain::space_audit_log::SpaceAuditActor::Account(a)=>("account",Some(a.as_uuid()))};
        let seq=i(entry.sequence)?;
        sqlx::query("UPDATE app.space_audit_logs SET generation=generation+1,last_sequence=$2,last_occurred_at=to_timestamp($3),last_operation_id=$4,last_operation_recorded_at=to_timestamp($3),last_operation_source_kind='lifecycle',last_operation_entry_kind=$5,last_operation_item_id=NULL,last_operation_actor_kind=$6,last_operation_actor_account_id=$7,last_operation_recovery_deadline=NULL,last_operation_sequence=$2,last_operation_migration_mode=NULL,last_operation_aborter=NULL,last_operation_cleanup_kind=NULL,last_operation_failure_cause=NULL,last_operation_authorization_lost_side=NULL WHERE space_id=$1").bind(s).bind(seq).bind(at).bind(op.as_uuid()).bind(name).bind(actor_kind).bind(actor_id).execute(&mut *conn).await?;
        sqlx::query("INSERT INTO app.space_audit_log_entries(space_id,sequence,source_kind,source_operation_id,kind,actor_kind,actor_account_id,occurred_at) VALUES($1,$2,'lifecycle',$3,$4,$5,$6,to_timestamp($7))").bind(s).bind(seq).bind(op.as_uuid()).bind(name).bind(actor_kind).bind(actor_id).bind(at).execute(&mut *conn).await?;
    }
    if matches!(
        kind,
        LifecycleSpaceOperationKind::RequestDelete
            | LifecycleSpaceOperationKind::ObserveSpaceExpiry
    ) {
        let episode_cause = match l.phase() {
            LifecyclePhase::RecoveryHold {
                cause: DeleteCause::Requested,
                ..
            }
            | LifecyclePhase::DeletePendingProvider {
                cause: DeleteCause::Requested,
                ..
            } if kind == LifecycleSpaceOperationKind::RequestDelete => Some("requested"),
            LifecyclePhase::RecoveryHold {
                cause: DeleteCause::SpaceExpiry,
                ..
            }
            | LifecyclePhase::DeletePendingProvider {
                cause: DeleteCause::SpaceExpiry,
                ..
            } if kind == LifecycleSpaceOperationKind::ObserveSpaceExpiry => Some("space_expiry"),
            _ => None,
        };
        if let Some(cause) = episode_cause {
            sqlx::query("INSERT INTO app.space_fixture_deletion_episodes(space_id,episode_operation_id,episode_started_at,cause) VALUES($1,$2,to_timestamp($3),$4)").bind(s).bind(op.as_uuid()).bind(at).bind(cause).execute(&mut *conn).await?;
        }
    }
    for effect in effects {
        match effect {
            LifecycleEffect::DeleteAuditLog => {
                let seq = i(a.last_sequence())?;
                sqlx::query("UPDATE app.space_audit_logs SET phase='deleted',generation=generation+1,first_sequence=$2+1,last_sequence=$2,last_occurred_at=to_timestamp($3),last_operation_kind='close',last_operation_id=$4,last_operation_recorded_at=to_timestamp($3),last_operation_source_kind='lifecycle',last_operation_entry_kind='space_deleted',last_operation_item_id=NULL,last_operation_actor_kind='system',last_operation_actor_account_id=NULL,last_operation_recovery_deadline=NULL,last_operation_sequence=$2,last_operation_entry_count=$2-purged_count,last_operation_migration_mode=NULL,last_operation_aborter=NULL,last_operation_cleanup_kind=NULL,last_operation_failure_cause=NULL,last_operation_authorization_lost_side=NULL WHERE space_id=$1").bind(s).bind(seq).bind(at).bind(op.as_uuid()).execute(&mut *conn).await?;
                sqlx::query("DELETE FROM app.space_audit_log_entries WHERE space_id=$1")
                    .bind(s)
                    .execute(&mut *conn)
                    .await?;
            }
            LifecycleEffect::ReleaseQuota => {
                release_space_quota(conn, l.space_id(), l.owner(), now).await?
            }
            LifecycleEffect::Audit(_)
            | LifecycleEffect::BeginProviderDeletion
            | LifecycleEffect::ClearDeviceCacheOnNextConnect
            | LifecycleEffect::RotateEpoch(_) => {}
            LifecycleEffect::RevokeLeases => {
                sqlx::query("UPDATE app.leases SET state='revoked',generation=generation+1,end_reason_code='authorization_withdrawn',updated_at=to_timestamp($2) WHERE space_id=$1 AND state='active'").bind(s).bind(at).execute(&mut *conn).await?;
            }
            LifecycleEffect::RevokeMemberLeases => {
                if let Some(member) = row.member {
                    sqlx::query("UPDATE app.leases SET state='revoked',generation=generation+1,end_reason_code='authorization_withdrawn',updated_at=to_timestamp($3) WHERE space_id=$1 AND account_id=$2 AND state='active'").bind(s).bind(member.as_uuid()).bind(at).execute(&mut *conn).await?;
                }
            }
            LifecycleEffect::CancelInvites => {
                if let Some(active) = row.active {
                    let mut invite =
                        load_invite(conn, l.space_id(), row.owner, Some(active)).await?;
                    let term = match invite
                        .slot
                        .cancel_current(row.owner, now)
                        .map_err(|_| INVALID)?
                    {
                        CancelOutcome::Cancelled => "cancelled",
                        CancelOutcome::AlreadyExpired => "expired",
                        _ => return Err(INVALID),
                    };
                    sqlx::query("UPDATE app.space_invites SET generation=generation+1,state=$3,code_digest=NULL,updated_at=to_timestamp($4) WHERE invite_id=$1 AND generation=$2 AND state='active'").bind(active.as_uuid()).bind(invite.generation).bind(term).bind(at).execute(&mut *conn).await?;
                    update_slot(conn, l.space_id(), row, None, now).await?;
                }
                // A consumed pending invite must not become live after recovery.
                if let Some((invite, _)) =
                    crate::space_fixture_invite::pending(conn, l.space_id()).await?
                {
                    let current = load_invite(conn, l.space_id(), row.owner, Some(invite)).await?;
                    crate::space_fixture_invite::terminal(
                        conn,
                        invite,
                        current.generation,
                        "rejected",
                        now,
                    )
                    .await?;
                }
            }
            LifecycleEffect::CancelCopyAndCleanupDestination { transfer_id } => {
                crate::space_fixture_transfer_copy::cancel_copy_rows(conn, *transfer_id, now)
                    .await?;
            }
            LifecycleEffect::Notify {
                target,
                kind: event,
            } => {
                let (target, recipient) = match target {
                    NotifyTarget::Owner => ("owner", row.owner),
                    NotifyTarget::Member => ("member", row.member.ok_or(INVALID)?),
                    _ => return Err(INVALID),
                };
                enqueue_space_fixture_notice(
                    conn,
                    l.space_id(),
                    op.as_uuid(),
                    "lifecycle",
                    target,
                    lifecycle_label(*event),
                    recipient,
                    now,
                )
                .await?;
            }
            _ => return Err(INVALID),
        }
    }
    Ok(())
}
/// Observe a due fixture Space hold under already locked participant/space.
pub(crate) async fn observe_due_space(
    conn: &mut PgConnection,
    space: SpaceId,
    row: &SpaceRow,
    now: UnixSeconds,
) -> Result<bool, StoreError> {
    let mut rows = load(conn, space, row.owner, now).await?;
    match rows.lifecycle.phase() {
        LifecyclePhase::DeletePendingProvider { .. } => return Ok(true),
        LifecyclePhase::RecoveryHold { deadline, .. } if now >= deadline => {}
        _ => return Ok(false),
    }
    let mut ledger = space_ledger(conn, space, row.owner).await?;
    let transition = rows.lifecycle.observe_time(now).map_err(|_| INVALID)?;
    let op = LifecycleOperationId::new();
    let fp = OperationIntentFingerprint::from_bytes(Sha256::digest(op.as_uuid().as_bytes()).into());
    persist_transition(
        conn,
        row,
        &mut rows,
        &mut ledger,
        op,
        LifecycleSpaceOperationKind::ObserveTime,
        fp,
        &transition,
        now,
    )
    .await?;
    Ok(true)
}

/// Exact SQL quota release bundle: the existing guarded quota ledger owns
/// release-space marker and counter invariants. No Reserved entry is released
/// here. Caller must already have verified provider removal for all objects.
async fn release_space_quota(
    conn: &mut PgConnection,
    space: SpaceId,
    owner: AccountId,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let a = owner.as_uuid();
    let s = space.as_uuid();
    let at = now.get();
    crate::space_fixture_invite::lock_quota(conn, owner).await?;
    let (count,bytes):(i64,i64)=sqlx::query_as("SELECT count(*),COALESCE(sum(bytes),0)::bigint FROM app.account_quota_ledger_entries WHERE account_id=$1 AND space_id=$2 AND state='used' AND entry_kind='item'").bind(a).bind(s).fetch_one(&mut *conn).await?;
    sqlx::query("UPDATE app.account_quota_ledgers SET generation=generation+1,space_release_writes=space_release_writes+1,last_occurred_at=to_timestamp($2),last_operation_at=to_timestamp($2),last_operation_kind='release_space',last_operation_id=$3,last_operation_occurred_at=to_timestamp($2),last_operation_space_id=$4,last_operation_item_id=NULL,last_operation_owner_account_id=$1,last_operation_bytes=$5,last_operation_release_cause=NULL,last_operation_migration_id=NULL,last_operation_added_by_account_id=NULL,last_operation_entry_count=$6,last_operation_purged_count=NULL,last_operation_entries_purged=NULL,last_operation_markers_purged=NULL,last_operation_from_owner_account_id=NULL,last_operation_to_owner_account_id=NULL,last_operation_transfer_id=NULL,last_operation_from_connection_id=NULL,last_operation_to_connection_id=NULL,last_operation_upload_id=NULL,last_operation_reserve_operation_id=NULL,last_operation_actor_account_id=NULL,last_operation_device_id=NULL,last_operation_owner_at_reserve_account_id=NULL,last_operation_destination_connection_id=NULL,last_operation_epoch=NULL,last_operation_policy_version=NULL,last_operation_bundle_original_bytes=NULL,last_operation_bundle_optimized_bytes=NULL,last_operation_bundle_preview_bytes=NULL,last_operation_provider_reserved=NULL,last_operation_deadline_at=NULL,last_operation_max_evidence_window_secs=NULL,last_operation_limit_bytes=NULL,last_operation_provider_available_bytes=NULL WHERE account_id=$1")
        .bind(a).bind(at).bind(Uuid::new_v4()).bind(s).bind(bytes).bind(count).execute(&mut *conn).await?;
    let n=sqlx::query("UPDATE app.account_quota_ledger_entries SET state='released',released_at=to_timestamp($3),release_cause='space_deleted' WHERE account_id=$1 AND space_id=$2 AND state='used' AND entry_kind='item'").bind(a).bind(s).bind(at).execute(&mut *conn).await?.rows_affected();
    if i(n)? != count {
        return Err(INVALID);
    }
    sqlx::query("INSERT INTO app.account_quota_ledger_markers(account_id,space_id,marker_kind,entry_count,bytes,at) VALUES($1,$2,'space_release',$3,$4,to_timestamp($5))").bind(a).bind(s).bind(count).bind(bytes).bind(at).execute(conn).await?;
    Ok(())
}
/// Record an authenticated, independently verified exact-object failure
/// ONLY after the app's claimed job/episode checks. No delete, quota or
/// slot effects can originate from this native failure transition.
pub(crate) async fn record_definitive_lifecycle_failure(
    conn: &mut PgConnection,
    space: SpaceId,
    row: &SpaceRow,
    receipt_id: Uuid,
    claim: Uuid,
    now: UnixSeconds,
) -> Result<(Option<LifecycleOperationId>, i64, i64), StoreError> {
    use duovault_domain::{
        lifecycle::{ProviderDeletionEvidence, ProviderDeletionOutcome},
        quota::ByteCount,
    };
    let mut rows = load(conn, space, row.owner, now).await?;
    if !matches!(
        rows.lifecycle.phase(),
        LifecyclePhase::DeletePendingProvider { .. }
    ) {
        return Err(INVALID);
    }
    let (total,verified):(i64,i64)=sqlx::query_as("SELECT COALESCE(sum(o.ciphertext_size) FILTER(WHERE o.state='committed'),0)::bigint,COALESCE(sum(o.ciphertext_size) FILTER(WHERE o.state='committed' AND j.state='verified'),0)::bigint FROM app.space_upload_object_registry o LEFT JOIN app.space_fixture_deletion_jobs j USING(object_id) WHERE o.space_id=$1").bind(space.as_uuid()).fetch_one(&mut *conn).await?;
    if total <= verified {
        return Err(INVALID);
    }
    let evidence = ProviderDeletionEvidence {
        space_id: space,
        total: ByteCount::new(u64::try_from(total).map_err(|_| INVALID)?),
        deleted: ByteCount::new(u64::try_from(verified).map_err(|_| INVALID)?),
        outcome: ProviderDeletionOutcome::DefinitiveFailure,
        observed_at: now,
        valid_until: UnixSeconds::new(now.get().checked_add(1).ok_or(INVALID)?),
    };
    let transition = rows
        .lifecycle
        .confirm_provider_deletion(&evidence, now)
        .map_err(|_| INVALID)?;
    match &transition {
        TransitionOutcome::NoChange => Ok((None, total, verified)),
        TransitionOutcome::Applied { effects } => {
            if effects.iter().any(|e| {
                matches!(
                    e,
                    LifecycleEffect::ReleaseQuota
                        | LifecycleEffect::DeleteAuditLog
                        | LifecycleEffect::CancelInvites
                )
            }) {
                return Err(INVALID);
            }
            let mut ledger = space_ledger(conn, space, row.owner).await?;
            let op = LifecycleOperationId::new();
            let mut hash = Sha256::new();
            hash.update(b"dev-provider-definitive-failure-v1\0");
            hash.update(space.as_uuid().as_bytes());
            hash.update(receipt_id.as_bytes());
            hash.update(claim.as_bytes());
            let fp = OperationIntentFingerprint::from_bytes(hash.finalize().into());
            persist_transition(
                conn,
                row,
                &mut rows,
                &mut ledger,
                op,
                LifecycleSpaceOperationKind::ConfirmProviderDeletion,
                fp,
                &transition,
                now,
            )
            .await?;
            Ok((Some(op), total, verified))
        }
        _ => Err(INVALID),
    }
}

/// Derive provider progress exclusively from durable verified jobs. All
/// historical committed objects stay registry-bound; unfinished uploads/orphans
/// prevent terminalization even when all committed objects were deleted.
pub(crate) async fn finish_pending_space(
    conn: &mut PgConnection,
    space: SpaceId,
    row: &SpaceRow,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    use duovault_domain::{
        lifecycle::{ProviderDeletionEvidence, ProviderDeletionOutcome},
        quota::ByteCount,
    };
    let mut rows = load(conn, space, row.owner, now).await?;
    if !matches!(
        rows.lifecycle.phase(),
        LifecyclePhase::DeletePendingProvider { .. }
    ) {
        return Err(INVALID);
    }
    let (total,verified,remaining):(i64,i64,i64)=sqlx::query_as("SELECT COALESCE(sum(o.ciphertext_size) FILTER(WHERE o.state='committed'),0)::bigint,COALESCE(sum(o.ciphertext_size) FILTER(WHERE o.state='committed' AND j.state='verified'),0)::bigint,count(*) FILTER(WHERE o.state NOT IN('committed','purged') OR (o.state='committed' AND j.state IS DISTINCT FROM 'verified')) FROM app.space_upload_object_registry o LEFT JOIN app.space_fixture_deletion_jobs j USING(object_id) WHERE o.space_id=$1").bind(space.as_uuid()).fetch_one(&mut *conn).await?;
    let reservations:i64=sqlx::query_scalar("SELECT count(*) FROM app.account_quota_ledger_entries WHERE space_id=$1 AND state='reserved'").bind(space.as_uuid()).fetch_one(&mut *conn).await?;
    let complete = remaining == 0 && reservations == 0;
    let evidence = ProviderDeletionEvidence {
        space_id: space,
        total: ByteCount::new(u64::try_from(total).map_err(|_| INVALID)?),
        deleted: ByteCount::new(u64::try_from(verified).map_err(|_| INVALID)?),
        outcome: if complete {
            ProviderDeletionOutcome::Complete
        } else {
            ProviderDeletionOutcome::Progress
        },
        observed_at: now,
        valid_until: UnixSeconds::new(now.get().checked_add(1).ok_or(INVALID)?),
    };
    let mut ledger = space_ledger(conn, space, row.owner).await?;
    if complete && rows.lifecycle.member().is_some() {
        crate::space_fixture_system_departure::depart_member_before_space_delete(
            conn,
            &mut rows,
            &mut ledger,
            now,
        )
        .await?;
    }
    let transition = rows
        .lifecycle
        .confirm_provider_deletion(&evidence, now)
        .map_err(|_| INVALID)?;
    if !matches!(transition, TransitionOutcome::Applied { .. }) {
        return Ok(());
    }
    let op = LifecycleOperationId::new();
    let fp = OperationIntentFingerprint::from_bytes(Sha256::digest(op.as_uuid().as_bytes()).into());
    persist_transition(
        conn,
        row,
        &mut rows,
        &mut ledger,
        op,
        LifecycleSpaceOperationKind::ConfirmProviderDeletion,
        fp,
        &transition,
        now,
    )
    .await
}

fn expiry_behavior_label(b: duovault_domain::lifecycle::ExpiryBehavior) -> &'static str {
    match b {
        duovault_domain::lifecycle::ExpiryBehavior::CeaseAccess => "cease_access",
        duovault_domain::lifecycle::ExpiryBehavior::DeleteSpace => "delete_space",
    }
}
/// Durable immutable creation or first-join anchor. No guessed deadline
/// after rejoin; unknown anchor fails closed for content authority.
pub(crate) async fn fixture_expiry_deadline(
    conn: &mut PgConnection,
    space: SpaceId,
) -> Result<Option<(UnixSeconds, duovault_domain::lifecycle::ExpiryBehavior)>, StoreError> {
    use duovault_domain::lifecycle::ExpiryBehavior;
    let r=sqlx::query("SELECT known,extract(epoch FROM deadline)::bigint AS deadline,behavior FROM app.space_fixture_expiry_deadline($1)").bind(space.as_uuid()).fetch_one(conn).await?;
    if !r.try_get::<bool, _>("known")? {
        return Err(INVALID);
    }
    let Some(deadline) = r.try_get::<Option<i64>, _>("deadline")? else {
        return Ok(None);
    };
    let behavior = match r.try_get::<String, _>("behavior")?.as_str() {
        "cease_access" => ExpiryBehavior::CeaseAccess,
        "delete_space" => ExpiryBehavior::DeleteSpace,
        _ => return Err(INVALID),
    };
    Ok(Some((UnixSeconds::new(deadline), behavior)))
}
pub(crate) async fn require_unexpired_space(
    conn: &mut PgConnection,
    space: SpaceId,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    if fixture_expiry_deadline(conn, space)
        .await?
        .is_some_and(|(deadline, _)| now >= deadline)
    {
        return Err(INVALID);
    }
    Ok(())
}
impl PgStore {
    /// Observe one actually expired fixture Space, independent DB clock/config.
    /// No client-provided deadline, no fabricated presence and no automatic
    /// terminal deletion without verified provider absence.
    /// # Errors
    /// Invalid durable state, unsupported expiry anchor or database refusal.
    pub async fn observe_due_fake_space_expiry(&self) -> Result<bool, StoreError> {
        use duovault_domain::lifecycle::ExpiryEvidence;
        let mut tx = self.begin().await?;
        let done=tx.run(async|conn|{
            let now=db_now(conn).await?;
            let candidate:Option<Uuid>=sqlx::query_scalar("SELECT l.space_id FROM app.space_lifecycles l CROSS JOIN LATERAL app.space_fixture_expiry_deadline(l.space_id) e WHERE (l.phase_kind IN('open','transfer_waiting') OR (l.phase_kind='transfer_copying' AND l.transfer_origin='voluntary')) AND NOT l.expired_awaiting_extension AND e.known AND e.deadline<=to_timestamp($1) ORDER BY l.space_id LIMIT 1").bind(now.get()).fetch_optional(&mut *conn).await?;
            let Some(candidate)=candidate else{return Ok(false)};
            let space=SpaceId::from_uuid(candidate).ok_or(INVALID)?;
            let row=lock_lifecycle_participants(conn,space).await?;
            let now=db_now(conn).await?;
            let Some((deadline,behavior))=fixture_expiry_deadline(conn,space).await? else{return Ok(false)};
            if now<deadline{return Ok(false)}
            let mut rows=load(conn,space,row.owner,now).await?;
            if !matches!(rows.lifecycle.phase(),LifecyclePhase::Open|LifecyclePhase::TransferWaiting{..}|LifecyclePhase::TransferCopying{origin:duovault_domain::lifecycle::TransferOrigin::Voluntary,..})||rows.lifecycle.to_record().expired_awaiting_extension(){return Ok(false)}
            let mut ledger=space_ledger(conn,space,row.owner).await?;
            let op=LifecycleOperationId::new();let evidence=ExpiryEvidence{space_id:space,deadline,behavior,observed_at:now,valid_until:UnixSeconds::new(now.get().checked_add(1).ok_or(INVALID)?)};
            let transition=rows.lifecycle.observe_space_expiry(op,&evidence,now).map_err(|_|INVALID)?;
            if !matches!(transition,TransitionOutcome::Applied{..}){return Ok(false)}
            let mut h=Sha256::new();h.update(b"dev-fixture-expiry-v1\0");h.update(space.as_uuid().as_bytes());h.update(deadline.get().to_be_bytes());h.update(expiry_behavior_label(behavior).as_bytes());let fp=OperationIntentFingerprint::from_bytes(h.finalize().into());
            persist_transition(conn,&row,&mut rows,&mut ledger,op,LifecycleSpaceOperationKind::ObserveSpaceExpiry,fp,&transition,now).await?;
            Ok(true)
        }).await?;
        tx.commit().await?;
        Ok(done)
    }
}
