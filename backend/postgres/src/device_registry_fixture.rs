//! Device registry dev fixture: real PostgreSQL and domain, no real PoP.
//! All methods are compiled only in the official disposable PG17 fixture.
//! A server-verified pending assertion and a real, current OTP session are
//! distinct requirements; an OTP UUID never becomes trusted authority alone.
use crate::{PgStore, StoreError};
use duovault_domain::{
    device_registry::{
        AccountDeviceRegistry, DeviceEntry, DeviceNotificationRecipient, DeviceRegistryEffect,
        DeviceRegistryOutcome, DeviceRegistryPolicy, DeviceRegistrySnapshot, EnrollmentEvidence,
        ExpectedDeviceBinding, PendingDeviceOutcome, VerifiedPendingDeviceRequestAssertion,
        VerifiedPrimaryDeviceApprovalAssertion,
    },
    ids::{AccountId, DeviceId, DeviceOperationId},
    invite::UnixSeconds,
    lease::AccountState,
    sensitive_action::{
        AccountRestriction, DeviceTrustState, GrantSessionBinding, RestrictionInitiator,
        SensitiveAction, SensitiveActionContext, SensitiveActionPolicy, SensitiveGrantBinding,
        SessionAuthentication, VerifiedReauthentication, authorize_sensitive_action,
    },
};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use uuid::Uuid;
const INVALID: StoreError = StoreError::InvalidStoredState;

pub(crate) async fn db_now(conn: &mut PgConnection) -> Result<UnixSeconds, StoreError> {
    Ok(UnixSeconds::new(
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(conn)
            .await?,
    ))
}

/// Registry already locked. Scope restrictions come from independent current
/// account heads, not from caller. Primary/generation expectation originates
/// from the private verified fixture context, not copying the registry record.
pub(crate) async fn account_snapshot(
    conn: &mut PgConnection,
    expected: &ExpectedDeviceBinding,
) -> Result<(DeviceRegistrySnapshot, Uuid), StoreError> {
    let a = expected.account_id.as_uuid();
    let lock: String = sqlx::query_scalar(
        "SELECT state_kind FROM app.account_locks WHERE account_id=$1 FOR SHARE",
    )
    .bind(a)
    .fetch_one(&mut *conn)
    .await?;
    let closure: String = sqlx::query_scalar(
        "SELECT state_kind FROM app.account_closures WHERE account_id=$1 FOR SHARE",
    )
    .bind(a)
    .fetch_one(&mut *conn)
    .await?;
    let (email,initiator,identity):(String,Option<Uuid>,Uuid)=sqlx::query_as("SELECT state_kind,pending_initiated_by_device_id,current_identity_id FROM app.account_email_changes WHERE account_id=$1 FOR SHARE").bind(a).fetch_one(&mut *conn).await?;
    let pending = match email.as_str() {
        "idle" => None,
        "pending_safety_wait" => Some(RestrictionInitiator::Known(
            initiator
                .map(|d| DeviceId::from_uuid(d).ok_or(INVALID))
                .transpose()?,
        )),
        _ => return Err(INVALID),
    };
    let restriction = match lock.as_str() {
        "unlocked" => pending.map_or(AccountRestriction::None, |initiator| {
            AccountRestriction::PendingEmailChangeWithoutOldEmail { initiator }
        }),
        "locked" | "unlock_pending" => AccountRestriction::Locked {
            pending_email_change_initiator: pending,
        },
        _ => return Err(INVALID),
    };
    let account_state = match closure.as_str() {
        "active" => AccountState::Active,
        "closed" => AccountState::Inactive,
        _ => AccountState::Unknown,
    };
    Ok((
        DeviceRegistrySnapshot {
            account_id: expected.account_id,
            account_state,
            restriction,
            primary_device_id: expected.primary_device_id,
        },
        identity,
    ))
}

async fn current_candidate_session(
    conn: &mut PgConnection,
    account: AccountId,
    session: Uuid,
    identity: Uuid,
) -> Result<(GrantSessionBinding, UnixSeconds), StoreError> {
    // Acquire the session row before sampling the authoritative clock. A
    // session can expire while waiting on a concurrent logout or mutation.
    let window: Option<(i64,i64)>=sqlx::query_as("SELECT floor(extract(epoch FROM issued_at))::bigint,floor(extract(epoch FROM expires_at))::bigint FROM app.account_auth_sessions WHERE session_id=$1 AND account_id=$2 AND email_identity_id=$3 AND level='otp_only' AND revoked_at IS NULL FOR UPDATE").bind(session).bind(account.as_uuid()).bind(identity).fetch_optional(&mut *conn).await?;
    let (issued, expires) = window.ok_or(INVALID)?;
    let now = db_now(conn).await?;
    if !(issued <= now.get() && now.get() < expires) {
        return Err(INVALID);
    }
    Ok((
        GrantSessionBinding::from_server_session(session).ok_or(INVALID)?,
        now,
    ))
}

async fn require_pending_binding(
    conn: &mut PgConnection,
    account: AccountId,
    pending: Uuid,
    session: Uuid,
    candidate: DeviceId,
) -> Result<(), StoreError> {
    let matched:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.account_pending_device_session_bindings WHERE account_id=$1 AND pending_id=$2 AND session_id=$3 AND candidate_device_id=$4)").bind(account.as_uuid()).bind(pending).bind(session).bind(candidate.as_uuid()).fetch_one(conn).await?;
    if matched { Ok(()) } else { Err(INVALID) }
}

/// This context can only be constructed in the disposable fixture build. It
/// represents a separate successful device proof, never the OTP token alone.
#[derive(Clone, Copy)]
pub struct FixtureVerifiedDevice {
    pub expected: ExpectedDeviceBinding,
    pub session_id: Uuid,
    pub device_id: DeviceId,
}

/// Test-only intent/fence digest, not a production crypto choice. Both the
/// fixture reauthentication provider and the DB adapter derive it from their
/// independently held operation/registry expectations, not request bytes.
#[must_use]
pub fn fixture_device_grant_binding(
    actor: FixtureVerifiedDevice,
    op: DeviceOperationId,
    target: DeviceId,
    enroll: bool,
) -> SensitiveGrantBinding {
    let mut p = Sha256::new();
    p.update(b"dev-device-fixture-params-v1");
    p.update([u8::from(enroll)]);
    p.update(actor.expected.account_id.as_uuid().as_bytes());
    p.update(actor.device_id.as_uuid().as_bytes());
    p.update(target.as_uuid().as_bytes());
    p.update(op.as_uuid().as_bytes());
    let mut f = Sha256::new();
    f.update(b"dev-device-fixture-fence-v1");
    f.update(actor.expected.generation.to_be_bytes());
    f.update(actor.expected.primary_device_id.as_uuid().as_bytes());
    SensitiveGrantBinding {
        param_digest: p.finalize().into(),
        fence_digest: f.finalize().into(),
        audience_digest: Sha256::digest(b"disposable-pg17-device-registry").into(),
        digest_version: 1,
    }
}

pub(crate) async fn lock_operation_heads(
    conn: &mut PgConnection,
    a: AccountId,
) -> Result<(), StoreError> {
    for query in [
        "SELECT generation FROM app.account_operation_ledgers WHERE account_id=$1 FOR UPDATE",
        "SELECT generation FROM app.account_audit_logs WHERE account_id=$1 FOR UPDATE",
    ] {
        let _: i64 = sqlx::query_scalar(query)
            .bind(a.as_uuid())
            .fetch_one(&mut *conn)
            .await?;
    }
    Ok(())
}
async fn current_session(
    conn: &mut PgConnection,
    actor: FixtureVerifiedDevice,
    identity: Uuid,
) -> Result<(GrantSessionBinding, UnixSeconds), StoreError> {
    let window:Option<(i64,i64)>=sqlx::query_as("SELECT extract(epoch FROM issued_at)::bigint,extract(epoch FROM expires_at)::bigint FROM app.account_auth_sessions WHERE session_id=$1 AND account_id=$2 AND email_identity_id=$3 AND level='otp_only' AND revoked_at IS NULL FOR UPDATE").bind(actor.session_id).bind(actor.expected.account_id.as_uuid()).bind(identity).fetch_optional(&mut *conn).await?;
    let (issued, expires) = window.ok_or(INVALID)?;
    let now = db_now(conn).await?;
    if !(issued <= now.get() && now.get() < expires) {
        return Err(INVALID);
    }
    Ok((
        GrantSessionBinding::from_server_session(actor.session_id).ok_or(INVALID)?,
        now,
    ))
}
pub(crate) async fn current_bound_session(
    conn: &mut PgConnection,
    registry: &AccountDeviceRegistry,
    actor: FixtureVerifiedDevice,
    identity: Uuid,
) -> Result<(GrantSessionBinding, UnixSeconds), StoreError> {
    if !matches!(
        registry.trust_state(Some(actor.device_id)),
        DeviceTrustState::TrustedPrimary | DeviceTrustState::TrustedSecondary
    ) {
        return Err(INVALID);
    }
    let actual:Option<Uuid>=sqlx::query_scalar("SELECT device_id FROM app.account_auth_session_device_bindings WHERE account_id=$1 AND session_id=$2").bind(actor.expected.account_id.as_uuid()).bind(actor.session_id).fetch_optional(&mut *conn).await?;
    if actual != Some(actor.device_id.as_uuid()) {
        return Err(INVALID);
    }
    current_session(conn, actor, identity).await
}
async fn associate(
    conn: &mut PgConnection,
    actor: FixtureVerifiedDevice,
    kind: &str,
) -> Result<(), StoreError> {
    let actual:Option<Uuid>=sqlx::query_scalar("SELECT device_id FROM app.account_auth_session_device_bindings WHERE account_id=$1 AND session_id=$2").bind(actor.expected.account_id.as_uuid()).bind(actor.session_id).fetch_optional(&mut *conn).await?;
    if let Some(actual) = actual {
        return if actual == actor.device_id.as_uuid() {
            Ok(())
        } else {
            Err(INVALID)
        };
    }
    sqlx::query("INSERT INTO app.account_auth_session_device_bindings(session_id,account_id,device_id,bound_at,source_kind) VALUES($1,$2,$3,clock_timestamp(),$4)").bind(actor.session_id).bind(actor.expected.account_id.as_uuid()).bind(actor.device_id.as_uuid()).bind(kind).execute(conn).await?;
    Ok(())
}
struct FixtureMutationIntent {
    op: DeviceOperationId,
    target: DeviceId,
    enroll: bool,
}
fn authorize(
    registry: &AccountDeviceRegistry,
    snapshot: DeviceRegistrySnapshot,
    actor: FixtureVerifiedDevice,
    intent: FixtureMutationIntent,
    reauth: VerifiedReauthentication,
    now: UnixSeconds,
) -> Result<duovault_domain::sensitive_action::SensitiveActionGrant, StoreError> {
    let FixtureMutationIntent { op, target, enroll } = intent;
    if reauth.binding() != fixture_device_grant_binding(actor, op, target, enroll) {
        return Err(INVALID);
    }
    let action = if enroll {
        SensitiveAction::AddDevice { new_device: target }
    } else {
        SensitiveAction::RevokeDevice {
            target_device: target,
        }
    };
    authorize_sensitive_action(
        SensitiveActionContext {
            account_id: actor.expected.account_id,
            account_state: snapshot.account_state,
            device_id: Some(actor.device_id),
            device_trust: registry.trust_state(Some(actor.device_id)),
            session_authentication: SessionAuthentication::TrustedDevice,
            restriction: snapshot.restriction,
        },
        action,
        Some(reauth),
        SensitiveActionPolicy {
            max_reauthentication_window_secs: 300,
        },
        now,
    )
    .map_err(|_| INVALID)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FixtureDeviceMutation {
    Applied,
    AlreadyApplied,
}

async fn notification(
    conn: &mut PgConnection,
    registry: &AccountDeviceRegistry,
    identity: Uuid,
    source: Uuid,
    subject: DeviceId,
    variant: &str,
    at: UnixSeconds,
) -> Result<(), StoreError> {
    let (source_kind, primary, recipients) = match variant {
        "pending_begun" => (
            "pending_device",
            None,
            registry.device_enrollment_notification_recipients(subject),
        ),
        "enrolled" => (
            "device_registry",
            None,
            registry.device_enrollment_notification_recipients(subject),
        ),
        "revoked" => (
            "device_registry",
            None,
            registry.device_revoked_notification_recipients(subject),
        ),
        "enrollment_rate_limit_warning" => {
            let primary = registry.primary_device_id();
            let mut r = vec![DeviceNotificationRecipient::CurrentEmailIdentity];
            if registry.trust_state(Some(primary)) == DeviceTrustState::TrustedPrimary {
                r.push(DeviceNotificationRecipient::PushDevice { device_id: primary });
            }
            ("device_registry", Some(primary.as_uuid()), r)
        }
        _ => return Err(INVALID),
    };
    let a = registry.account_id().as_uuid();
    let p = duovault_domain::notification_delivery::NotificationDeliveryPolicy::cto();
    for recipient in recipients {
        let (kind, device, email) = match recipient {
            DeviceNotificationRecipient::PushDevice { device_id } => {
                ("push_device", Some(device_id.as_uuid()), None)
            }
            DeviceNotificationRecipient::CurrentEmailIdentity => {
                ("email_identity", None, Some(identity))
            }
        };
        sqlx::query("INSERT INTO app.notification_deliveries(delivery_id,source_kind,source_operation_id,variant_kind,kind_subject_device_id,kind_primary_device_id,recipient_kind,recipient_account_id,recipient_device_id,recipient_identity_id,context_kind,context_account_id,policy_max_attempts,policy_initial_backoff_seconds,policy_max_backoff_seconds,policy_jitter_percent,policy_claim_ttl_seconds,policy_max_delivery_age_seconds,policy_terminal_retention_seconds,occurred_at,created_at,state_kind,attempt_count,next_attempt_at,generation) VALUES($1,$17,$2,$3,$4,$18,$5,$6,$7,$8,'account',$6,$9,$10,$11,$12,$13,$14,$15,to_timestamp($16),to_timestamp($16),'pending',0,to_timestamp($16),1)").bind(Uuid::new_v4()).bind(source).bind(variant).bind(subject.as_uuid()).bind(kind).bind(a).bind(device).bind(email).bind(i64::from(p.max_attempts)).bind(p.initial_backoff_seconds).bind(p.max_backoff_seconds).bind(i64::from(p.jitter_percent)).bind(p.claim_ttl_seconds).bind(p.max_delivery_age_seconds).bind(p.terminal_retention_seconds).bind(at.get()).bind(source_kind).bind(primary).execute(&mut *conn).await?;
    }
    Ok(())
}

/// The result does not convey trust or a device key; the pending slot is
/// still pending. No new OTP/session privilege is issued here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FixturePendingResult {
    Created,
    AlreadyPending,
}

/// Candidate status is scoped to the current session's own candidate slot.
/// Neither an arbitrary account ID nor an OTP token yields the device list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FixtureCandidateStatus {
    Absent,
    Pending,
    Expired,
    Consumed,
    Cancelled,
}

async fn wipe_primary(
    conn: &mut PgConnection,
    a: AccountId,
    device: DeviceId,
    op: DeviceOperationId,
    at: UnixSeconds,
) -> Result<(), StoreError> {
    let directive = Uuid::new_v4();
    let seq:Option<i64>=sqlx::query_scalar("UPDATE app.account_device_directive_ledgers SET generation=generation+1,last_event_at=to_timestamp($2),last_sequence=last_sequence+1,last_operation_kind='record',last_operation_recorded_at=to_timestamp($2),last_operation_device_id=$3,last_operation_directive_id=$4,last_operation_purged_count=NULL,last_operation_delivered_total=NULL WHERE account_id=$1 AND generation<1000000000 AND last_sequence<1000000000 RETURNING last_sequence").bind(a.as_uuid()).bind(at.get()).bind(device.as_uuid()).bind(directive).fetch_optional(&mut *conn).await?;
    sqlx::query("INSERT INTO app.account_device_directive_entries(account_id,sequence,directive_id,device_id,kind,source,source_operation_uuid,cause_code,enqueued_at,state,delivered_count) VALUES($1,$2,$3,$4,'wipe_vault','device_registry',$5,'primary_revoked',to_timestamp($6),'pending',0)").bind(a.as_uuid()).bind(seq.ok_or(INVALID)?).bind(directive).bind(device.as_uuid()).bind(op.as_uuid()).bind(at.get()).execute(conn).await?;
    Ok(())
}

impl PgStore {
    /// Associate after separate fixture-only verified device proof. No OTP
    /// level change. # Errors: stale session, untrusted device or DB refusal.
    pub async fn bind_fake_verified_device(
        &self,
        actor: FixtureVerifiedDevice,
    ) -> Result<(), StoreError> {
        let mut tx = self.begin().await?;
        tx.run(async |conn| {
            let now = db_now(conn).await?;
            let registry =
                crate::device_registry_read::load_locked(conn, &actor.expected, now).await?;
            let (snapshot, identity) = account_snapshot(conn, &actor.expected).await?;
            if snapshot.account_state != AccountState::Active
                || snapshot.restriction != AccountRestriction::None
                || !matches!(
                    registry.trust_state(Some(actor.device_id)),
                    DeviceTrustState::TrustedPrimary | DeviceTrustState::TrustedSecondary
                )
            {
                return Err(INVALID);
            }
            current_session(conn, actor, identity).await?;
            associate(conn, actor, "verified_device_proof").await
        })
        .await?;
        tx.commit().await
    }
    /// Real registry read under a separate current bound device proof.
    /// # Errors: session, trust, snapshot or DB refusal.
    pub async fn list_fake_devices(
        &self,
        actor: FixtureVerifiedDevice,
    ) -> Result<Vec<DeviceEntry>, StoreError> {
        let mut tx = self.begin().await?;
        let list = tx
            .run(async |conn| {
                let now = db_now(conn).await?;
                let registry =
                    crate::device_registry_read::load_locked(conn, &actor.expected, now).await?;
                let (snapshot, identity) = account_snapshot(conn, &actor.expected).await?;
                if snapshot.account_state != AccountState::Active
                    || snapshot.restriction != AccountRestriction::None
                {
                    return Err(INVALID);
                }
                let (_, now) = current_bound_session(conn, &registry, actor, identity).await?;
                if now < registry.last_event_at() {
                    return Err(INVALID);
                }
                Ok(registry.devices().to_vec())
            })
            .await?;
        tx.commit().await?;
        Ok(list)
    }
    /// Domain approval with separately verified reauthentication and pending
    /// assertion; provision is represented ONLY by fixture registration/binding.
    /// # Errors: stale/invalid authority, domain refusal, any failed effect.
    #[allow(clippy::too_many_arguments)]
    pub async fn approve_fake_device(
        &self,
        actor: FixtureVerifiedDevice,
        candidate_session: Uuid,
        candidate: DeviceId,
        op: DeviceOperationId,
        assertion: VerifiedPrimaryDeviceApprovalAssertion,
        reauth: VerifiedReauthentication,
    ) -> Result<FixtureDeviceMutation, StoreError> {
        let mut tx = self.begin().await?;
        let result = tx
            .run(async |conn| {
                let now = db_now(conn).await?;
                let mut registry =
                    crate::device_registry_read::load_locked(conn, &actor.expected, now).await?;
                lock_operation_heads(conn, actor.expected.account_id).await?;
                let (snapshot, identity) = account_snapshot(conn, &actor.expected).await?;
                let (binding, _) = current_bound_session(conn, &registry, actor, identity).await?;
                let (_, now) = current_candidate_session(
                    conn,
                    actor.expected.account_id,
                    candidate_session,
                    identity,
                )
                .await?;
                require_pending_binding(
                    conn,
                    actor.expected.account_id,
                    assertion.pending_id().as_uuid(),
                    candidate_session,
                    candidate,
                )
                .await?;
                let grant = authorize(
                    &registry,
                    snapshot,
                    actor,
                    FixtureMutationIntent {
                        op,
                        target: candidate,
                        enroll: true,
                    },
                    reauth,
                    now,
                )?;
                let outcome = registry
                    .enroll_device(
                        op,
                        candidate,
                        &snapshot,
                        EnrollmentEvidence::PrimaryDeviceApproval { assertion, grant },
                        binding,
                        DeviceRegistryPolicy::cto(),
                        now,
                    )
                    .map_err(|_| INVALID)?;
                if matches!(outcome, DeviceRegistryOutcome::AlreadyApplied) {
                    return Ok(FixtureDeviceMutation::AlreadyApplied);
                }
                let DeviceRegistryOutcome::Enrolled { effects } = outcome else {
                    return Err(INVALID);
                };
                crate::device_registry_write::persist_head_and_ledger(conn, &registry).await?;
                for effect in effects {
                    match effect {
                        DeviceRegistryEffect::RecordAudit { .. } => {
                            crate::device_registry_write::persist_audit(conn, &registry).await?
                        }
                        DeviceRegistryEffect::ProvisionDeviceKeys { device_id }
                            if device_id == candidate =>
                        {
                            associate(
                                conn,
                                FixtureVerifiedDevice {
                                    expected: actor.expected,
                                    session_id: candidate_session,
                                    device_id: candidate,
                                },
                                "approved_pending",
                            )
                            .await?
                        }
                        DeviceRegistryEffect::NotifyDeviceEnrolled { device_id }
                            if device_id == candidate =>
                        {
                            notification(
                                conn,
                                &registry,
                                identity,
                                op.as_uuid(),
                                device_id,
                                "enrolled",
                                now,
                            )
                            .await?
                        }
                        DeviceRegistryEffect::NotifyDeviceEnrollmentRateLimitWarning {
                            device_id,
                            primary_device_id,
                        } if device_id == candidate
                            && primary_device_id == registry.primary_device_id() =>
                        {
                            notification(
                                conn,
                                &registry,
                                identity,
                                op.as_uuid(),
                                device_id,
                                "enrollment_rate_limit_warning",
                                now,
                            )
                            .await?
                        }
                        _ => return Err(INVALID),
                    }
                }
                Ok(FixtureDeviceMutation::Applied)
            })
            .await?;
        tx.commit().await?;
        Ok(result)
    }
    /// Domain revoke, ledger and required effects in one transaction.
    /// # Errors: stale authority, domain refusal, pending space effect or DB failure.
    pub async fn revoke_fake_device(
        &self,
        actor: FixtureVerifiedDevice,
        target: DeviceId,
        op: DeviceOperationId,
        reauth: VerifiedReauthentication,
    ) -> Result<FixtureDeviceMutation, StoreError> {
        self.revoke_fake_device_impl(actor, target, op, reauth, None)
            .await
    }
    /// Disposable PG fixture seam only, no authority or routes added.
    /// # Errors
    /// Same as `revoke_fake_device`; a disconnected fixture probe also fails.
    pub async fn revoke_fake_device_with_topology_probe(
        &self,
        actor: FixtureVerifiedDevice,
        target: DeviceId,
        op: DeviceOperationId,
        reauth: VerifiedReauthentication,
        probe: crate::space_fixture_security::FixtureTopologyProbe,
    ) -> Result<FixtureDeviceMutation, StoreError> {
        self.revoke_fake_device_impl(actor, target, op, reauth, Some(probe))
            .await
    }
    async fn revoke_fake_device_impl(
        &self,
        actor: FixtureVerifiedDevice,
        target: DeviceId,
        op: DeviceOperationId,
        reauth: VerifiedReauthentication,
        mut probe: Option<crate::space_fixture_security::FixtureTopologyProbe>,
    ) -> Result<FixtureDeviceMutation, StoreError> {
        use crate::space_fixture_security::ParticipantLock;
        // Retry only discovery drift, before consuming the non-clone
        // reauthentication proof. Never retry ambiguous commit or DB error.
        let mut attempt = 0;
        let mut tx = loop {
            attempt += 1;
            let mut tx = self.begin().await?;
            let outcome = tx
                .run(async |conn| {
                    crate::space_fixture_security::lock_revocation_participants(
                        conn,
                        actor.expected.account_id,
                        probe.as_mut(),
                        attempt,
                    )
                    .await
                })
                .await?;
            match outcome {
                ParticipantLock::Stable => break tx,
                ParticipantLock::TopologyChanged => {
                    tx.rollback().await?;
                    if attempt >= 3 {
                        return Err(INVALID);
                    }
                }
            }
        };
        let result=tx.run(async |conn|{
            let now=db_now(conn).await?;let mut registry=crate::device_registry_read::load_locked(conn,&actor.expected,now).await?;
            lock_operation_heads(conn,actor.expected.account_id).await?;
            let (snapshot,identity)=account_snapshot(conn,&actor.expected).await?;
            let (binding,now)=current_bound_session(conn,&registry,actor,identity).await?;
            let grant=authorize(&registry,snapshot,actor,FixtureMutationIntent{op,target,enroll:false},reauth,now)?;
            let outcome=registry.revoke_device(op,target,&snapshot,grant,binding,DeviceRegistryPolicy::cto(),now).map_err(|_|INVALID)?;
            if matches!(outcome,DeviceRegistryOutcome::AlreadyApplied){return Ok(FixtureDeviceMutation::AlreadyApplied);}
            let DeviceRegistryOutcome::Revoked{effects}=outcome else{return Err(INVALID);};
            crate::space_fixture_security::lock_spaces_for_device_revocation(conn,actor.expected.account_id,target,op,now).await?;
            crate::device_registry_write::persist_head_and_ledger(conn,&registry).await?;
            for effect in effects {match effect{
                DeviceRegistryEffect::RecordAudit{..}=>crate::device_registry_write::persist_audit(conn,&registry).await?,
                DeviceRegistryEffect::InvalidateDeviceSessions{device_id} if device_id==target=>{
                    sqlx::query("UPDATE app.account_auth_sessions s SET revoked_at=to_timestamp($3),revoke_reason='device_revoked' FROM app.account_auth_session_device_bindings b WHERE b.account_id=$1 AND b.device_id=$2 AND s.account_id=b.account_id AND s.session_id=b.session_id AND s.revoked_at IS NULL").bind(actor.expected.account_id.as_uuid()).bind(target.as_uuid()).bind(now.get()).execute(&mut *conn).await?;
                }
                DeviceRegistryEffect::InvalidateDeviceLeasesAndCache{device_id} if device_id==target=>{}, // leases revoked by lock bundle; fixture has no client cache
                DeviceRegistryEffect::RotateEpochsOfMemberSpaces=>{}, // all current spaces locked/fenced; trusted client rotation still required
                DeviceRegistryEffect::InvalidatePendingVaultTransfersToDevice{device_id} if device_id==target=>crate::relay_lifecycle::invalidate_destination_revoked_in_tx(conn,actor.expected.account_id,target).await?,
                DeviceRegistryEffect::RequireVaultWipeOnNextConnect{device_id} if device_id==target=>wipe_primary(conn,actor.expected.account_id,device_id,op,now).await?,
                DeviceRegistryEffect::NotifyDeviceRevoked{device_id} if device_id==target=>notification(conn,&registry,identity,op.as_uuid(),device_id,"revoked",now).await?,
                _=>return Err(INVALID),
            }}
            Ok(FixtureDeviceMutation::Applied)
        }).await?;
        tx.commit().await?;
        Ok(result)
    }
    /// Read only the caller's own pending state under current registry/session locks.
    /// # Errors
    /// Expired/revoked session, invalid binding, account restriction or DB error.
    pub async fn fake_candidate_status(
        &self,
        expected: ExpectedDeviceBinding,
        session_id: Uuid,
        candidate: DeviceId,
    ) -> Result<FixtureCandidateStatus, StoreError> {
        use duovault_domain::device_registry::PendingDeviceStatus;
        let mut tx = self.begin().await?;
        let status = tx
            .run(async |conn| {
                let now = db_now(conn).await?;
                let registry =
                    crate::device_registry_read::load_locked(conn, &expected, now).await?;
                let (snapshot, identity) = account_snapshot(conn, &expected).await?;
                if snapshot.account_state != AccountState::Active
                    || matches!(snapshot.restriction, AccountRestriction::Locked { .. })
                {
                    return Err(INVALID);
                }
                let (_, now) =
                    current_candidate_session(conn, expected.account_id, session_id, identity)
                        .await?;
                if now < registry.last_event_at() {
                    return Err(INVALID);
                }
                let Some(pending) = registry.pending_device() else {
                    return Ok(FixtureCandidateStatus::Absent);
                };
                require_pending_binding(
                    conn,
                    expected.account_id,
                    pending.pending_id.as_uuid(),
                    session_id,
                    candidate,
                )
                .await?;
                if pending.candidate_device_id != candidate {
                    return Err(INVALID);
                }
                Ok(match pending.status {
                    PendingDeviceStatus::Pending if now >= pending.expires_at => {
                        FixtureCandidateStatus::Expired
                    }
                    PendingDeviceStatus::Pending => FixtureCandidateStatus::Pending,
                    PendingDeviceStatus::Consumed => FixtureCandidateStatus::Consumed,
                    PendingDeviceStatus::Cancelled => FixtureCandidateStatus::Cancelled,
                })
            })
            .await?;
        tx.commit().await?;
        Ok(status)
    }

    /// Pending registration after real OTP session and separately verified
    /// fixture request assertion, CAS and domain begin/ref/outbox in one tx.
    /// # Errors
    /// Stale session/binding/guard/authority, domain refusal, or DB failure.
    pub async fn begin_fake_device_pending(
        &self,
        expected: ExpectedDeviceBinding,
        session_id: Uuid,
        assertion: VerifiedPendingDeviceRequestAssertion,
    ) -> Result<FixturePendingResult, StoreError> {
        let mut tx = self.begin().await?;
        let outcome=tx.run(async |conn|{
            let now=db_now(conn).await?;
            let mut registry=crate::device_registry_read::load_locked(conn,&expected,now).await?;
            let (snapshot,identity)=account_snapshot(conn,&expected).await?;
            if snapshot.account_state!=AccountState::Active || matches!(snapshot.restriction,AccountRestriction::Locked{..}){return Err(INVALID);}
            let (binding,now)=current_candidate_session(conn,expected.account_id,session_id,identity).await?;
            let already_bound:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.account_auth_session_device_bindings WHERE account_id=$1 AND session_id=$2)").bind(expected.account_id.as_uuid()).bind(session_id).fetch_one(&mut *conn).await?;
            if already_bound {return Err(INVALID);}
            let pending_id=assertion.pending_id();let candidate=assertion.candidate_device_id();
            let result=registry.begin_pending_device(&snapshot,assertion,binding,DeviceRegistryPolicy::cto(),now).map_err(|_|INVALID)?;
            let PendingDeviceOutcome::PendingCreated{effects}=result else{ return if matches!(result,PendingDeviceOutcome::AlreadyPending){require_pending_binding(conn,expected.account_id,pending_id.as_uuid(),session_id,candidate).await?;Ok(FixturePendingResult::AlreadyPending)}else{Err(INVALID)}; };
            let pending=registry.pending_device().ok_or(INVALID)?;
            let a=expected.account_id.as_uuid();let generation=i64::try_from(registry.generation()).map_err(|_|INVALID)?;
            let changed=sqlx::query("UPDATE app.account_device_registries SET generation=$2,last_event_at=to_timestamp($3),pending_id=$4,pending_candidate_device_id=$5,pending_fingerprint_digest=$6,pending_platform_digest=$7,pending_digest_version=$8,pending_status='pending',pending_created_at=to_timestamp($9),pending_expires_at=to_timestamp($10),pending_terminal_at=NULL,pending_cancelled_by_device_id=NULL,pending_cancelled_by_account_lock_operation_id=NULL WHERE account_id=$1 AND generation=$11").bind(a).bind(generation).bind(registry.last_event_at().get()).bind(pending.pending_id.as_uuid()).bind(pending.candidate_device_id.as_uuid()).bind(pending.binding.fingerprint_digest.as_slice()).bind(pending.binding.platform_digest.as_slice()).bind(i64::from(pending.binding.digest_version)).bind(pending.created_at.get()).bind(pending.expires_at.get()).bind(generation-1).execute(&mut *conn).await?.rows_affected();if changed!=1{return Err(INVALID);}
            sqlx::query("INSERT INTO app.account_pending_device_begin_refs(account_id,pending_id,begun_at,resulting_generation) VALUES($1,$2,to_timestamp($3),$4)").bind(a).bind(pending.pending_id.as_uuid()).bind(pending.created_at.get()).bind(generation).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO app.account_pending_device_session_bindings(account_id,pending_id,session_id,candidate_device_id) VALUES($1,$2,$3,$4)").bind(a).bind(pending.pending_id.as_uuid()).bind(session_id).bind(pending.candidate_device_id.as_uuid()).execute(&mut *conn).await?;
            for effect in effects{
                match effect{DeviceRegistryEffect::NotifyPendingDeviceBegun{pending_id,candidate_device_id} if pending_id==pending.pending_id&&candidate_device_id==pending.candidate_device_id=>notification(conn,&registry,identity,pending_id.as_uuid(),candidate_device_id,"pending_begun",now).await?,_=>return Err(INVALID)}
            }
            Ok(FixturePendingResult::Created)
        }).await?;
        tx.commit().await?;
        Ok(outcome)
    }
}
