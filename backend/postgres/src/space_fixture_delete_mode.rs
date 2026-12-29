//! Fixture-only native delete mode change, exact bound grant and paired ledgers.
use crate::{
    PgStore, StoreError,
    device_registry_fixture::{
        FixtureVerifiedDevice, account_snapshot, current_bound_session, db_now,
        lock_operation_heads,
    },
    space_fixture_ledger::{account_ledger, space_ledger},
    space_fixture_lifecycle::{FixtureLifecycleMutation, FixtureLifecycleOperation, facts},
    space_fixture_membership_read::load,
};
use duovault_domain::{
    lease::{DeviceState, MembershipState},
    lifecycle::{
        DeleteMode, LifecycleEffect, LifecycleEventKind, LifecycleSnapshot, NotifyTarget,
        SensitiveOperationKind as LifecycleSensitiveKind, TransitionOutcome,
    },
    operation_ledger::{
        AccountOperationLedgerOutcome, OperationFamily, OperationIntentFingerprint, OperationKind,
        OperationRecordedOutcome, OperationTarget, SensitiveOperationKind,
        SensitiveOperationTarget, SensitiveRecordedOutcome, VerifiedOperationRecordAssertion,
    },
    permission::{DeviceContext, MemberPermissions},
    pg17_space_fixture::record_fixture_lifecycle,
    sensitive_action::{
        DeviceTrustState, GrantSessionBinding, SensitiveAction, SensitiveActionContext,
        SensitiveActionPolicy, SensitiveGrantBinding, SessionAuthentication,
        VerifiedReauthentication, authorize_sensitive_action,
    },
    space::Role,
    space_operation_ledger::LifecycleSpaceOperationKind,
};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Row};
use uuid::Uuid;
const INVALID: StoreError = StoreError::InvalidStoredState;
fn mode_label(mode: DeleteMode) -> &'static str {
    match mode {
        DeleteMode::Immediate => "immediate",
        DeleteMode::Recovery24h => "recovery_24h",
    }
}
fn i(v: u64) -> Result<i64, StoreError> {
    i64::try_from(v).map_err(|_| INVALID)
}
#[must_use]
pub fn fixture_delete_mode_binding(
    actor: FixtureVerifiedDevice,
    input: FixtureLifecycleOperation,
    mode: DeleteMode,
) -> SensitiveGrantBinding {
    let mut p = Sha256::new();
    p.update(b"dev-space-delete-mode-v1\0");
    for id in [
        actor.expected.account_id.as_uuid(),
        actor.device_id.as_uuid(),
        input.space.as_uuid(),
        input.operation.as_uuid(),
    ] {
        p.update(id.as_bytes());
    }
    p.update(mode_label(mode).as_bytes());
    let mut f = Sha256::new();
    f.update(b"dev-space-delete-mode-fence-v1\0");
    f.update(input.epoch.get().to_be_bytes());
    f.update(input.policy_version.get().to_be_bytes());
    f.update(actor.expected.generation.to_be_bytes());
    let mut a = Sha256::new();
    a.update(b"dev-space-delete-mode-audience-v1\0");
    a.update(actor.session_id.as_bytes());
    SensitiveGrantBinding {
        param_digest: p.finalize().into(),
        fence_digest: f.finalize().into(),
        audience_digest: a.finalize().into(),
        digest_version: SensitiveGrantBinding::SUPPORTED_DIGEST_VERSION,
    }
}
async fn mutate(
    conn: &mut PgConnection,
    actor: FixtureVerifiedDevice,
    input: FixtureLifecycleOperation,
    mode: DeleteMode,
    reauth: VerifiedReauthentication,
) -> Result<FixtureLifecycleMutation, StoreError> {
    let owner = actor.expected.account_id;
    let s = input.space.as_uuid();
    let op = input.operation.as_uuid();
    let actual: Option<Uuid> =
        sqlx::query_scalar("SELECT owner_account_id FROM app.spaces WHERE space_id=$1")
            .bind(s)
            .fetch_optional(&mut *conn)
            .await?;
    if actual != Some(owner.as_uuid()) {
        return Err(INVALID);
    }
    if !matches!(
        crate::space_fixture_security::lock_revocation_participants(conn, owner, None, 1).await?,
        crate::space_fixture_security::ParticipantLock::Stable
    ) {
        return Err(INVALID);
    }
    lock_operation_heads(conn, owner).await?;
    crate::space_fixture_invite::lock_quota(conn, owner).await?;
    let row = crate::space_fixture_invite::lock_space(conn, input.space).await?;
    if row.owner != owner {
        return Err(INVALID);
    }
    let at = db_now(conn).await?;
    let registry = crate::device_registry_read::load_locked(conn, &actor.expected, at).await?;
    let (authority, identity) = account_snapshot(conn, &actor.expected).await?;
    let (session, now) = current_bound_session(conn, &registry, actor, identity).await?;
    if registry.trust_state(Some(actor.device_id)) != DeviceTrustState::TrustedPrimary {
        return Err(INVALID);
    }
    let mut rows = load(conn, input.space, owner, now).await?;
    if rows.lifecycle.epoch() != input.epoch
        || rows.lifecycle.policy_version() != input.policy_version
    {
        return Err(INVALID);
    }
    let binding = fixture_delete_mode_binding(actor, input, mode);
    let action = SensitiveAction::ChangeSpaceConfiguration { space: input.space };
    if reauth.binding() != binding
        || reauth.action() != action
        || reauth.operation_id().as_uuid() != op
        || !reauth.is_bound_to_session(session)
    {
        return Err(INVALID);
    }
    // Same-mode new operations are outside the scoped fixture (native NoChange
    // is a durable operation); do not claim success or consume an ID. Exact
    // retry of the latest actual change still goes through the native grant.
    if rows.lifecycle.delete_mode() == mode
        && rows
            .lifecycle
            .to_record()
            .last_operation()
            .is_none_or(|x| x.id != input.operation)
    {
        return Err(INVALID);
    }
    let grant = authorize_sensitive_action(
        SensitiveActionContext {
            account_id: owner,
            account_state: authority.account_state,
            device_id: Some(actor.device_id),
            device_trust: registry.trust_state(Some(actor.device_id)),
            session_authentication: SessionAuthentication::TrustedDevice,
            restriction: authority.restriction,
        },
        action,
        Some(reauth),
        SensitiveActionPolicy::cto(),
        now,
    )
    .map_err(|_| INVALID)?;
    if grant.binding() != binding
        || !grant.is_bound_to_session(
            GrantSessionBinding::from_server_session(actor.session_id).ok_or(INVALID)?,
        )
        || !grant.obligations().is_empty()
    {
        return Err(INVALID);
    }
    let evidence = grant
        .into_lifecycle_evidence(LifecycleSensitiveKind::ChangeDeleteMode, input.space, now)
        .map_err(|_| INVALID)?;
    let p=sqlx::query("SELECT member_can_view,member_can_add,member_can_delete_own_items,member_can_delete_space FROM app.space_configurations WHERE space_id=$1").bind(s).fetch_one(&mut *conn).await?;
    let snap = LifecycleSnapshot {
        space_id: input.space,
        actor: owner,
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
        expected_owner: owner,
        expected_member: row.member,
        epoch: input.epoch,
        policy_version: input.policy_version,
        restriction: authority.restriction,
    };
    let old_mode = rows.lifecycle.delete_mode();
    let mut account = account_ledger(conn, owner).await?;
    let mut ledger = space_ledger(conn, input.space, owner).await?;
    let out = rows
        .lifecycle
        .change_delete_mode(&snap, input.operation, &evidence, mode, now)
        .map_err(|_| INVALID)?;
    let fp = OperationIntentFingerprint::from_bytes(binding.param_digest);
    if matches!(out, TransitionOutcome::AlreadyApplied) {
        let a = account
            .to_record()
            .entries
            .into_iter()
            .find(|e| e.operation_uuid == op)
            .ok_or(INVALID)?;
        let l = ledger
            .to_record()
            .entries
            .into_iter()
            .find(|e| e.operation_uuid == op)
            .ok_or(INVALID)?;
        if a.fingerprint != fp || l.fingerprint != fp {
            return Err(INVALID);
        }
        return Ok(facts(&rows.lifecycle));
    }
    let TransitionOutcome::Applied { effects } = &out else {
        return Err(INVALID);
    };
    let assertion = VerifiedOperationRecordAssertion::from_server_verification(
        owner,
        op,
        OperationFamily::Sensitive,
        OperationKind::Sensitive(SensitiveOperationKind::ChangeSpaceConfiguration),
        OperationTarget::Sensitive(SensitiveOperationTarget::Space(input.space)),
        Some(action),
        fp,
        OperationRecordedOutcome::Sensitive(SensitiveRecordedOutcome::Applied),
        None,
    );
    if !matches!(
        account.record(assertion, now).map_err(|_| INVALID)?,
        AccountOperationLedgerOutcome::Applied { .. }
    ) {
        return Err(INVALID);
    }
    record_fixture_lifecycle(
        &rows.lifecycle,
        &mut ledger,
        &mut rows.audit,
        input.operation,
        LifecycleSpaceOperationKind::ChangeDeleteMode,
        fp,
        &out,
        now,
    )
    .map_err(|_| INVALID)?;
    let l = rows.lifecycle.to_record();
    let generation = i(l.generation())?;
    let policy = i(l.policy_version().get())?;
    let at = now.get();
    let n=sqlx::query("UPDATE app.spaces SET generation=generation+1,policy_version=$2,updated_at=to_timestamp($3) WHERE space_id=$1 AND policy_version=$4").bind(s).bind(policy).bind(at).bind(i(input.policy_version.get())?).execute(&mut *conn).await?.rows_affected();
    if n != 1 {
        return Err(INVALID);
    }
    let n=sqlx::query("UPDATE app.space_lifecycles SET delete_mode=$2,policy_version=$3,generation=$4,last_event_at=to_timestamp($5),last_operation_id=$6,last_operation_kind='change_delete_mode',last_operation_actor_account_id=$7,last_operation_outcome='applied',last_operation_resulting_policy_version=$3,last_param_delete_mode=$2,last_param_transfer_id=NULL,last_param_member_account_id=NULL,last_param_new_deadline=NULL,last_param_expiry_deadline=NULL,last_param_expiry_behavior=NULL,last_param_cloud_policy_state=NULL,last_param_readiness_available_bytes=NULL,last_param_readiness_required_bytes=NULL,last_param_commit_total_bytes=NULL,last_param_commit_used_after_bytes=NULL,last_param_commit_limit_bytes=NULL,last_param_commit_owned_spaces_before=NULL,last_param_commit_max_owned_spaces=NULL,last_param_within_owned_spaces=NULL,last_param_within_max_owned_spaces=NULL,last_param_within_used_bytes=NULL,last_param_within_limit_bytes=NULL WHERE space_id=$1 AND generation=$4-1 AND delete_mode=$8").bind(s).bind(mode_label(mode)).bind(policy).bind(generation).bind(at).bind(op).bind(owner.as_uuid()).bind(mode_label(old_mode)).execute(&mut *conn).await?.rows_affected();
    if n != 1 {
        return Err(INVALID);
    }
    let ae = account.to_record().entries.pop().ok_or(INVALID)?;
    sqlx::query("INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,'sensitive','change_space_configuration','applied',NULL,to_timestamp($5))").bind(owner.as_uuid()).bind(op).bind(i(ae.sequence)?).bind(ae.fingerprint.as_bytes().as_slice()).bind(at).execute(&mut *conn).await?;
    sqlx::query("UPDATE app.account_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE account_id=$1").bind(owner.as_uuid()).bind(at).execute(&mut *conn).await?;
    let e = ledger.to_record().entries.pop().ok_or(INVALID)?;
    sqlx::query("INSERT INTO app.space_operation_ledger_entries(space_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,'lifecycle','change_delete_mode','applied',$5,to_timestamp($6))").bind(s).bind(op).bind(i(e.sequence)?).bind(e.fingerprint.as_bytes().as_slice()).bind(generation).bind(at).execute(&mut *conn).await?;
    sqlx::query("UPDATE app.space_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE space_id=$1").bind(s).bind(at).execute(&mut *conn).await?;
    sqlx::query("INSERT INTO app.space_fixture_lifecycle_refs(space_id,operation_id,actor_account_id,kind) VALUES($1,$2,$3,'change_delete_mode')").bind(s).bind(op).bind(owner.as_uuid()).execute(&mut *conn).await?;

    let a = rows.audit.to_record();
    let mut events=a.entries().iter().filter(|x|matches!(x.source,duovault_domain::space_audit_log::SpaceAuditSource::Lifecycle(id) if id==input.operation));
    let entry = events.next().ok_or(INVALID)?;
    if events.next().is_some()
        || entry.kind
            != duovault_domain::space_audit_log::SpaceAuditKind::Lifecycle(
                LifecycleEventKind::DeleteModeChanged,
            )
        || entry.actor != duovault_domain::space_audit_log::SpaceAuditActor::Account(owner)
    {
        return Err(INVALID);
    }
    let seq = i(entry.sequence)?;
    sqlx::query("UPDATE app.space_audit_logs SET generation=generation+1,last_sequence=$2,last_occurred_at=to_timestamp($3),last_operation_id=$4,last_operation_recorded_at=to_timestamp($3),last_operation_source_kind='lifecycle',last_operation_entry_kind='delete_mode_changed',last_operation_item_id=NULL,last_operation_actor_kind='account',last_operation_actor_account_id=$5,last_operation_recovery_deadline=NULL,last_operation_sequence=$2,last_operation_kind='append',last_operation_changed_fields_bits=NULL,last_operation_migration_mode=NULL,last_operation_failure_cause=NULL,last_operation_authorization_lost_side=NULL,last_operation_aborter=NULL,last_operation_cleanup_kind=NULL,last_operation_purged_count=NULL,last_operation_through_sequence=NULL,last_operation_entry_count=NULL WHERE space_id=$1").bind(s).bind(seq).bind(at).bind(op).bind(owner.as_uuid()).execute(&mut *conn).await?;
    sqlx::query("INSERT INTO app.space_audit_log_entries(space_id,sequence,source_kind,source_operation_id,kind,actor_kind,actor_account_id,occurred_at) VALUES($1,$2,'lifecycle',$3,'delete_mode_changed','account',$4,to_timestamp($5))").bind(s).bind(seq).bind(op).bind(owner.as_uuid()).bind(at).execute(&mut *conn).await?;
    for effect in effects {
        match effect {
            LifecycleEffect::Audit(_) => {}
            LifecycleEffect::Notify {
                target: NotifyTarget::Member,
                kind: LifecycleEventKind::DeleteModeChanged,
            } => {
                crate::space_fixture_lifecycle_notice::enqueue_space_fixture_notice(
                    conn,
                    input.space,
                    op,
                    "lifecycle",
                    "member",
                    "delete_mode_changed",
                    row.member.ok_or(INVALID)?,
                    now,
                )
                .await?
            }
            _ => return Err(INVALID),
        }
    }
    Ok(facts(&rows.lifecycle))
}
impl PgStore {
    /// Genuine fixture change; no same-mode NoChange or production route.
    /// # Errors
    /// Stale/mismatched proof, unsupported state, or DB refusal.
    pub async fn change_fake_space_delete_mode(
        &self,
        actor: FixtureVerifiedDevice,
        input: FixtureLifecycleOperation,
        mode: DeleteMode,
        reauth: VerifiedReauthentication,
    ) -> Result<FixtureLifecycleMutation, StoreError> {
        let mut tx = self.begin().await?;
        let out = tx
            .run(async |conn| mutate(conn, actor, input, mode, reauth).await)
            .await?;
        tx.commit().await?;
        Ok(out)
    }
}
