//! Disposable PG17 trusted-device lock adapter. No unlock/closure route.
use crate::device_registry_fixture::{
    account_snapshot, current_bound_session, db_now, lock_operation_heads,
};
use crate::{FixtureVerifiedDevice, PgStore, StoreError};
use duovault_domain::{
    access_ticket::AccountCutFence,
    account_lock::{
        AccountAccountLockRecord, AccountLockAuditKind, AccountLockAuthority,
        AccountLockAuthorityKind, AccountLockEffect, AccountLockEffectActor,
        AccountLockLastOperation, AccountLockNotificationPhase, AccountLockNotificationRecipient,
        AccountLockOperationFingerprint, AccountLockOutcome, AccountLockPasskeyState,
        AccountLockReason, AccountLockSnapshot, AccountLockState,
        account_lock_notification_recipients,
    },
    device_registry::{AccountDeviceRegistry, DeviceStatus},
    ids::{AccountId, AccountLockId, AccountLockOperationId, EmailIdentityId},
    invite::UnixSeconds,
    sensitive_action::{
        GrantSessionBinding, SensitiveAction, SensitiveActionContext, SensitiveActionPolicy,
        SensitiveGrantBinding, SessionAuthentication, VerifiedReauthentication,
        authorize_sensitive_action,
    },
};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Row};
use uuid::Uuid;
const INVALID: StoreError = StoreError::InvalidStoredState;

#[derive(Clone, Copy)]
pub struct FixtureAccountLockIntent {
    pub operation_id: AccountLockOperationId,
    pub lock_id: AccountLockId,
    pub reason: AccountLockReason,
    pub expected_generation: u64,
    pub expected_epoch: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixtureAccountLockOutcome {
    Marked,
    Deferred,
    Quarantined,
    AlreadyApplied,
}

/// Deterministic fault boundaries for transaction rollback probes;
/// available only in the disposable PG17 fixture build.
#[derive(Clone, Copy)]
pub enum FixtureLockRollbackProbe {
    AfterAudit,
    AfterNotification,
    AfterPending,
}

const fn reason(r: AccountLockReason) -> &'static str {
    match r {
        AccountLockReason::SuspectedCompromise => "suspected_compromise",
        AccountLockReason::LostOrStolenDevice => "lost_or_stolen_device",
        AccountLockReason::Precautionary => "precautionary",
    }
}

/// Fixture verifier and persistence independently bind intent and authority
/// fences; neither the user's OTP nor an operation UUID is a grant.
#[must_use]
pub fn fixture_lock_grant_binding(
    actor: FixtureVerifiedDevice,
    intent: FixtureAccountLockIntent,
) -> SensitiveGrantBinding {
    let mut p = Sha256::new();
    p.update(b"dev-account-lock-intent-v1");
    for id in [
        actor.expected.account_id.as_uuid(),
        actor.device_id.as_uuid(),
        actor.session_id,
        intent.operation_id.as_uuid(),
        intent.lock_id.as_uuid(),
    ] {
        p.update(id.as_bytes());
    }
    p.update(reason(intent.reason).as_bytes());
    let mut f = Sha256::new();
    f.update(b"dev-account-lock-fence-v1");
    f.update(actor.expected.primary_device_id.as_uuid().as_bytes());
    f.update(actor.expected.generation.to_be_bytes());
    f.update(intent.expected_generation.to_be_bytes());
    f.update(intent.expected_epoch.to_be_bytes());
    SensitiveGrantBinding {
        param_digest: p.finalize().into(),
        fence_digest: f.finalize().into(),
        audience_digest: Sha256::digest(b"disposable-pg17-account-lock").into(),
        digest_version: 1,
    }
}

async fn audit(
    conn: &mut PgConnection,
    a: AccountId,
    intent: FixtureAccountLockIntent,
    actor: FixtureVerifiedDevice,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let sequence: Option<i64> = sqlx::query_scalar("UPDATE app.account_audit_logs SET generation=generation+1,last_sequence=last_sequence+1,last_occurred_at=to_timestamp($3),last_operation_kind='append',last_operation_id=$2,last_operation_recorded_at=to_timestamp($3),last_operation_source_kind='account_lock',last_operation_entry_kind='account_locked',last_operation_sequence=last_sequence+1,last_operation_actor_kind='account',last_operation_actor_device_id=$4,last_operation_subject_kind='none',last_operation_subject_id=NULL,last_operation_otp_purpose=NULL,last_operation_otp_suppressed_burns=NULL,last_operation_otp_attempt_expired=NULL,last_operation_otp_previous_failed_attempts=NULL,last_operation_enrollment_method=NULL,last_operation_was_primary=NULL,last_operation_transfer_path=NULL,last_operation_cancellation_channel=NULL,last_operation_transfer_channel=NULL,last_operation_failure_cause=NULL,last_operation_purged_count=NULL,last_operation_through_sequence=NULL,last_operation_recovery_purpose=NULL,last_operation_recovery_consecutive_failures=NULL,last_operation_recovery_attempt_expired=NULL,last_operation_recovery_previous_consecutive_failures=NULL,last_operation_recovery_key_version=NULL,last_operation_account_lock_reason=$5,last_operation_account_lock_authority='trusted_device' WHERE account_id=$1 AND phase='open' AND last_sequence-purged_count<max_tracked_entries AND generation<1000000000 AND last_sequence<1000000000 RETURNING last_sequence")
        .bind(a.as_uuid()).bind(intent.operation_id.as_uuid()).bind(now.get()).bind(actor.device_id.as_uuid()).bind(reason(intent.reason)).fetch_optional(&mut *conn).await?;
    sqlx::query("INSERT INTO app.account_audit_log_entries(account_id,sequence,source_kind,source_operation_id,kind,actor_kind,actor_device_id,subject_kind,account_lock_reason,account_lock_authority,occurred_at) VALUES($1,$2,'account_lock',$3,'account_locked','account',$4,'none',$5,'trusted_device',to_timestamp($6))")
        .bind(a.as_uuid()).bind(sequence.ok_or(INVALID)?).bind(intent.operation_id.as_uuid()).bind(actor.device_id.as_uuid()).bind(reason(intent.reason)).bind(now.get()).execute(conn).await?;
    Ok(())
}

async fn notify(
    conn: &mut PgConnection,
    registry: &AccountDeviceRegistry,
    actor: FixtureVerifiedDevice,
    identity: Uuid,
    op: AccountLockOperationId,
    at: UnixSeconds,
) -> Result<(), StoreError> {
    let devices: Vec<_> = registry
        .devices()
        .iter()
        .filter(|e| e.status == DeviceStatus::Active)
        .map(|e| e.device_id)
        .collect();
    let recipients = account_lock_notification_recipients(&devices, Some(actor.device_id))
        .map_err(|_| INVALID)?;
    let a = registry.account_id().as_uuid();
    let p = duovault_domain::notification_delivery::NotificationDeliveryPolicy::cto();
    for recipient in recipients {
        let (kind, device, email) = match recipient {
            AccountLockNotificationRecipient::PushDevice { device_id } => {
                ("push_device", Some(device_id.as_uuid()), None)
            }
            AccountLockNotificationRecipient::CurrentEmailIdentity => {
                ("email_identity", None, Some(identity))
            }
        };
        sqlx::query("INSERT INTO app.notification_deliveries(delivery_id,source_kind,source_operation_id,kind_account_lock_phase,recipient_kind,recipient_account_id,recipient_device_id,recipient_identity_id,context_kind,context_account_id,policy_max_attempts,policy_initial_backoff_seconds,policy_max_backoff_seconds,policy_jitter_percent,policy_claim_ttl_seconds,policy_max_delivery_age_seconds,policy_terminal_retention_seconds,occurred_at,created_at,state_kind,attempt_count,next_attempt_at,generation) VALUES($1,'account_lock',$2,'locked',$3,$4,$5,$6,'account',$4,$7,$8,$9,$10,$11,$12,$13,to_timestamp($14),to_timestamp($14),'pending',0,to_timestamp($14),1)")
            .bind(Uuid::new_v4()).bind(op.as_uuid()).bind(kind).bind(a).bind(device).bind(email).bind(i64::from(p.max_attempts)).bind(p.initial_backoff_seconds).bind(p.max_backoff_seconds).bind(i64::from(p.jitter_percent)).bind(p.claim_ttl_seconds).bind(p.max_delivery_age_seconds).bind(p.terminal_retention_seconds).bind(at.get()).execute(&mut *conn).await?;
    }
    Ok(())
}

async fn apply(
    conn: &mut PgConnection,
    actor: FixtureVerifiedDevice,
    intent: FixtureAccountLockIntent,
    reauth: VerifiedReauthentication,
    probe: Option<FixtureLockRollbackProbe>,
) -> Result<FixtureAccountLockOutcome, StoreError> {
    let a = actor.expected.account_id;
    let session_binding =
        GrantSessionBinding::from_server_session(actor.session_id).ok_or(INVALID)?;
    if reauth.account_id() != a
        || reauth.device_id() != Some(actor.device_id)
        || reauth.operation_id().as_uuid() != intent.operation_id.as_uuid()
        || reauth.action() != SensitiveAction::LockAccount
        || reauth.binding() != fixture_lock_grant_binding(actor, intent)
        || !matches!(
            reauth.method(),
            duovault_domain::sensitive_action::ReauthenticationMethod::VaultPassword
                | duovault_domain::sensitive_action::ReauthenticationMethod::BiometricCurrentSet
        )
        || !reauth.is_bound_to_session(session_binding)
    {
        return Err(INVALID);
    }
    let _: Uuid = sqlx::query_scalar(
        "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
    )
    .bind(a.as_uuid())
    .fetch_one(&mut *conn)
    .await?;
    lock_operation_heads(conn, a).await?;
    let h=sqlx::query("SELECT *,extract(epoch FROM created_at)::bigint AS created_s,extract(epoch FROM last_event_at)::bigint AS event_s FROM app.account_locks WHERE account_id=$1 FOR UPDATE").bind(a.as_uuid()).fetch_one(&mut *conn).await?;
    let (snapshot, identity) = account_snapshot(conn, &actor.expected).await?;
    // Exact immutable operation dedup. A lost response may follow session
    // revocation; acknowledge only a fresh independently verified exact
    // proof with an actual session/device binding and the operation's
    // original revocation instant; never grant new session authority.
    let prior=sqlx::query("SELECT operation_kind,lock_id,reason,authority,actor_device_id,occurred_at,resulting_generation,resulting_lock_epoch FROM app.account_lock_operations WHERE account_id=$1 AND operation_id=$2").bind(a.as_uuid()).bind(intent.operation_id.as_uuid()).fetch_optional(&mut *conn).await?;
    if let Some(prior) = prior {
        let valid:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.account_auth_sessions s JOIN app.account_auth_session_device_bindings b USING(account_id,session_id) JOIN app.account_lock_operations o ON o.account_id=s.account_id WHERE s.account_id=$1 AND s.session_id=$2 AND b.device_id=$3 AND o.operation_id=$4 AND s.revoke_reason='account_locked' AND s.revoked_at=o.occurred_at)")
            .bind(a.as_uuid()).bind(actor.session_id).bind(actor.device_id.as_uuid()).bind(intent.operation_id.as_uuid()).fetch_one(&mut *conn).await?;
        let now = db_now(conn).await?;
        if valid
            && reauth.observed_at() <= now
            && now < reauth.valid_until()
            && reauth
                .valid_until()
                .get()
                .checked_sub(reauth.observed_at().get())
                .is_some_and(|n| (1..=300).contains(&n))
            && prior.try_get::<String, _>("operation_kind")? == "locked"
            && prior.try_get::<Uuid, _>("lock_id")? == intent.lock_id.as_uuid()
            && prior.try_get::<Option<String>, _>("reason")?.as_deref()
                == Some(reason(intent.reason))
            && prior.try_get::<Option<String>, _>("authority")?.as_deref() == Some("trusted_device")
            && prior.try_get::<Option<Uuid>, _>("actor_device_id")?
                == Some(actor.device_id.as_uuid())
            && u64::try_from(prior.try_get::<i64, _>("resulting_generation")?).ok()
                == intent.expected_generation.checked_add(1)
            && u64::try_from(prior.try_get::<i64, _>("resulting_lock_epoch")?).ok()
                == intent.expected_epoch.checked_add(1)
        {
            return Ok(FixtureAccountLockOutcome::AlreadyApplied);
        }
        return Err(INVALID);
    }
    // No native unlock, closure, or cancel-unlock. A historical unlocked
    // aggregate may be rehydrated, but only a new lock operation can run.
    let generation: i64 = h.try_get("generation")?;
    let epoch: i64 = h.try_get("lock_epoch")?;
    if h.try_get::<String, _>("state_kind")? != "unlocked"
        || u64::try_from(generation).ok() != Some(intent.expected_generation)
        || u64::try_from(epoch).ok() != Some(intent.expected_epoch)
    {
        return Err(INVALID);
    }
    let last_op = match h.try_get::<Option<Uuid>, _>("last_operation_id")? {
        None => None,
        Some(id)
            if h.try_get::<Option<String>, _>("last_operation_kind")?
                .as_deref()
                == Some("unlock_effectuated") =>
        {
            Some(AccountLockLastOperation {
                operation_id: AccountLockOperationId::from_uuid(id).ok_or(INVALID)?,
                fingerprint: AccountLockOperationFingerprint::UnlockEffectuated {
                    lock_id: AccountLockId::from_uuid(h.try_get("last_operation_lock_id")?)
                        .ok_or(INVALID)?,
                },
            })
        }
        _ => return Err(INVALID),
    };
    let history:Vec<i64>=sqlx::query_scalar("SELECT extract(epoch FROM initiated_at)::bigint FROM app.account_unlock_initiate_history WHERE account_id=$1 ORDER BY initiated_at,operation_id LIMIT 4").bind(a.as_uuid()).fetch_all(&mut *conn).await?;
    let mut lock = duovault_domain::pg17_space_fixture::rehydrate_fixture_account_lock(
        AccountAccountLockRecord {
            account_id: a,
            state: AccountLockState::Unlocked,
            unlock_initiate_history: history.into_iter().map(UnixSeconds::new).collect(),
            lock_epoch: intent.expected_epoch,
            last_operation: last_op,
            created_at: UnixSeconds::new(h.try_get("created_s")?),
            last_event_at: UnixSeconds::new(h.try_get("event_s")?),
            generation: intent.expected_generation,
        },
        a,
    )
    .map_err(|_| INVALID)?;
    let registry_now = db_now(conn).await?;
    let mut registry =
        crate::device_registry_read::load_locked(conn, &actor.expected, registry_now).await?;
    // Read the optional recovery axis before the final bound-session clock.
    let key_version:Option<i64>=sqlx::query_scalar("SELECT recovery_key_version FROM app.account_recovery_key_attempts WHERE account_id=$1 FOR SHARE").bind(a.as_uuid()).fetch_optional(&mut *conn).await?;
    // Lock all actual session rows before the cut trigger takes ticket head.
    let _:Vec<Uuid>=sqlx::query_scalar("SELECT session_id FROM app.account_auth_sessions WHERE account_id=$1 AND revoked_at IS NULL ORDER BY session_id FOR UPDATE").bind(a.as_uuid()).fetch_all(&mut *conn).await?;
    let (session, now) = current_bound_session(conn, &registry, actor, identity).await?;
    if session != GrantSessionBinding::from_server_session(actor.session_id).ok_or(INVALID)? {
        return Err(INVALID);
    }
    let grant = authorize_sensitive_action(
        SensitiveActionContext {
            account_id: a,
            account_state: snapshot.account_state,
            device_id: Some(actor.device_id),
            device_trust: registry.trust_state(Some(actor.device_id)),
            session_authentication: SessionAuthentication::TrustedDevice,
            restriction: snapshot.restriction,
        },
        SensitiveAction::LockAccount,
        Some(reauth),
        SensitiveActionPolicy {
            max_reauthentication_window_secs: 300,
        },
        now,
    )
    .map_err(|_| INVALID)?;
    let lock_snapshot = AccountLockSnapshot {
        account_id: a,
        account_state: snapshot.account_state,
        device_id: Some(actor.device_id),
        device_trust: registry.trust_state(Some(actor.device_id)),
        restriction: snapshot.restriction,
        current_email_identity: EmailIdentityId::from_uuid(identity).ok_or(INVALID)?,
        current_recovery_key_version: key_version
            .map(u64::try_from)
            .transpose()
            .map_err(|_| INVALID)?
            .unwrap_or(0),
        defensive_passkey_state: AccountLockPasskeyState::Unknown,
    };
    let AccountLockOutcome::Applied { effects } = lock
        .lock_account(
            intent.operation_id,
            intent.lock_id,
            intent.reason,
            AccountLockAuthority::TrustedDevice(grant),
            &lock_snapshot,
            now,
        )
        .map_err(|_| INVALID)?
    else {
        return Err(INVALID);
    };
    let next_generation = i64::try_from(lock.generation()).map_err(|_| INVALID)?;
    let next_epoch = i64::try_from(lock.lock_epoch()).map_err(|_| INVALID)?;
    let changed=sqlx::query("UPDATE app.account_locks SET state_kind='locked',lock_id=$2,locked_at=to_timestamp($3),lock_reason=$4,lock_authority='trusted_device',lock_actor_device_id=$5,unlock_initiated_at=NULL,unlock_deadline=NULL,unlock_initiator_kind=NULL,unlock_initiator_device_id=NULL,lock_epoch=$6,generation=$7,last_event_at=to_timestamp($3),last_operation_id=$8,last_operation_kind='locked',last_operation_lock_id=$2,last_operation_reason=$4,last_operation_authority='trusted_device',last_operation_actor_device_id=$5 WHERE account_id=$1 AND generation=$9")
        .bind(a.as_uuid()).bind(intent.lock_id.as_uuid()).bind(now.get()).bind(reason(intent.reason)).bind(actor.device_id.as_uuid()).bind(next_epoch).bind(next_generation).bind(intent.operation_id.as_uuid()).bind(generation).execute(&mut *conn).await?.rows_affected();
    if changed != 1 {
        return Err(INVALID);
    }
    sqlx::query("INSERT INTO app.account_lock_operations(account_id,operation_id,operation_kind,lock_id,reason,authority,actor_device_id,occurred_at,resulting_state_kind,resulting_lock_epoch,resulting_generation) VALUES($1,$2,'locked',$3,$4,'trusted_device',$5,to_timestamp($6),'locked',$7,$8)")
        .bind(a.as_uuid()).bind(intent.operation_id.as_uuid()).bind(intent.lock_id.as_uuid()).bind(reason(intent.reason)).bind(actor.device_id.as_uuid()).bind(now.get()).bind(next_epoch).bind(next_generation).execute(&mut *conn).await?;
    // Strict effect inventory and exact order — no ignored variants.
    let [
        AccountLockEffect::RecordAudit {
            operation_id,
            kind:
                AccountLockAuditKind::Locked {
                    reason: actual_reason,
                    authority: AccountLockAuthorityKind::TrustedDevice,
                },
            actor:
                AccountLockEffectActor::Account {
                    device_id: Some(actual_actor),
                },
        },
        AccountLockEffect::Notify {
            operation_id: notify_op,
            phase: AccountLockNotificationPhase::Locked,
        },
        AccountLockEffect::MarkTicketAccountLock {
            lock_id,
            lock_epoch,
        },
        AccountLockEffect::RevokeAllSessions,
        AccountLockEffect::CancelPendingDeviceEnrollments,
        AccountLockEffect::FreezePendingEmailChange,
    ] = effects.as_slice()
    else {
        return Err(INVALID);
    };
    if *operation_id != intent.operation_id
        || *notify_op != intent.operation_id
        || *actual_reason != intent.reason
        || *actual_actor != actor.device_id
        || *lock_id != intent.lock_id
        || *lock_epoch != lock.lock_epoch()
    {
        return Err(INVALID);
    }
    audit(conn, a, intent, actor, now).await?;
    if matches!(probe, Some(FixtureLockRollbackProbe::AfterAudit)) {
        return Err(INVALID);
    }
    notify(conn, &registry, actor, identity, intent.operation_id, now).await?;
    if matches!(probe, Some(FixtureLockRollbackProbe::AfterNotification)) {
        return Err(INVALID);
    }
    let cutoff:i64=sqlx::query_scalar("SELECT cutoff_sequence FROM app.account_ticket_cut_obligations WHERE account_id=$1 AND source_kind='lock' AND source_operation_id=$2 AND source_generation=$3 AND lock_epoch=$4").bind(a.as_uuid()).bind(intent.operation_id.as_uuid()).bind(next_generation).bind(next_epoch).fetch_one(&mut *conn).await?;
    let fence = AccountCutFence::Lock {
        source: intent.operation_id,
        generation: lock.generation(),
        epoch: lock.lock_epoch(),
        cutoff_sequence: u64::try_from(cutoff).map_err(|_| INVALID)?,
    };
    let disposition =
        crate::account_cut_journal::mark_account_cut_or_alert(conn, a, fence, now).await?;
    sqlx::query("UPDATE app.account_auth_sessions SET revoked_at=to_timestamp($2),revoke_reason='account_locked' WHERE account_id=$1 AND revoked_at IS NULL")
        .bind(a.as_uuid()).bind(now.get()).execute(&mut *conn).await?;
    if duovault_domain::pg17_space_fixture::fixture_cancel_pending_for_lock(
        &mut registry,
        &lock,
        intent.operation_id,
        now,
    )
    .map_err(|_| INVALID)?
    {
        let slot = registry.pending_device().ok_or(INVALID)?;
        let count=sqlx::query("UPDATE app.account_device_registries SET generation=$2,last_event_at=to_timestamp($3),pending_status='cancelled',pending_terminal_at=to_timestamp($3),pending_cancelled_by_device_id=NULL,pending_cancelled_by_account_lock_operation_id=$4 WHERE account_id=$1 AND generation=$2-1 AND pending_id=$5 AND pending_status='pending'")
            .bind(a.as_uuid()).bind(i64::try_from(registry.generation()).map_err(|_| INVALID)?).bind(now.get()).bind(intent.operation_id.as_uuid()).bind(slot.pending_id.as_uuid()).execute(&mut *conn).await?.rows_affected();
        if count != 1 {
            return Err(INVALID);
        }
    }
    if matches!(probe, Some(FixtureLockRollbackProbe::AfterPending)) {
        return Err(INVALID);
    }
    // Freeze is derived from the committed lock restriction, not an email
    // identity rewrite. Re-read the locked compound snapshot under the
    // same locks and preserve the exact pending email initiator.
    let (after, after_identity) = account_snapshot(conn, &actor.expected).await?;
    let pending=match snapshot.restriction { duovault_domain::sensitive_action::AccountRestriction::None=>None,duovault_domain::sensitive_action::AccountRestriction::PendingEmailChangeWithoutOldEmail{initiator}=>Some(initiator),_=>return Err(INVALID) };
    if after_identity != identity
        || after.restriction
            != (duovault_domain::sensitive_action::AccountRestriction::Locked {
                pending_email_change_initiator: pending,
            })
    {
        return Err(INVALID);
    }
    match disposition {
        crate::account_cut_journal::AccountCutJournalDisposition::Marked => {
            Ok(FixtureAccountLockOutcome::Marked)
        }
        crate::account_cut_journal::AccountCutJournalDisposition::Deferred => {
            Ok(FixtureAccountLockOutcome::Deferred)
        }
        crate::account_cut_journal::AccountCutJournalDisposition::Quarantined => {
            Ok(FixtureAccountLockOutcome::Quarantined)
        }
    }
}

impl PgStore {
    /// Native trusted-device lock using only fixture-verified authority.
    /// # Errors
    /// Invalid/stale proof, source or mandatory effect failure. All effects
    /// roll back together except a classified, durable ticket alert.
    pub async fn fixture_lock_account(
        &self,
        actor: FixtureVerifiedDevice,
        intent: FixtureAccountLockIntent,
        reauth: VerifiedReauthentication,
    ) -> Result<FixtureAccountLockOutcome, StoreError> {
        let mut tx = self.begin().await?;
        let result = tx
            .run(async |conn| apply(conn, actor, intent, reauth, None).await)
            .await?;
        tx.commit().await?;
        Ok(result)
    }

    /// Exercise the same transaction and effects with an explicit local
    /// application failure after one boundary. No bypass of DB guards.
    /// # Errors
    /// Any real error, or the requested injected application failure.
    pub async fn fixture_lock_account_rollback_probe(
        &self,
        actor: FixtureVerifiedDevice,
        intent: FixtureAccountLockIntent,
        reauth: VerifiedReauthentication,
        probe: FixtureLockRollbackProbe,
    ) -> Result<FixtureAccountLockOutcome, StoreError> {
        let mut tx = self.begin().await?;
        let result = tx
            .run(async |conn| apply(conn, actor, intent, reauth, Some(probe)).await)
            .await?;
        tx.commit().await?;
        Ok(result)
    }
}
