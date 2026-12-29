//! Fixture-only relay aggregate persistence. Decode authoritative PG rows,
//! run the domain transition, and atomically append the reference, effects
//! and operation ledger. Never use a request-provided phase or progress.
use crate::{PgStore, StoreError};
use duovault_domain::{
    ids::{AccountId, DeviceId, VaultSnapshotId, VaultTransferId, VaultTransferOperationId},
    invite::UnixSeconds,
    sensitive_action::{GrantSessionBinding, ReauthenticationMethod},
    vault_transfer::{
        ExpectedVaultTransferBinding, RelayCleanupState, VaultTransfer, VaultTransferAuditKind,
        VaultTransferCancelReason, VaultTransferChannel, VaultTransferEffect,
        VaultTransferFingerprintKind as K, VaultTransferLastOperation,
        VaultTransferNotificationKind, VaultTransferOperationFingerprint, VaultTransferOutcome,
        VaultTransferPhase, VaultTransferPolicy, VaultTransferRecord,
        VerifiedRelayCleanupAssertion, VerifiedRelayStoredAssertion,
        VerifiedVaultReceiptIntegrityAssertion,
    },
};
use duovault_relay::{
    disk_store::{DiskPartStore, OpaquePartStore},
    object_integrity::verify_completed_object,
};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Row};
use uuid::Uuid;
const INVALID: StoreError = StoreError::InvalidStoredState;
const CHANNEL: VaultTransferChannel = VaultTransferChannel::StoreAndForward;
fn uint(n: i64) -> Result<u64, StoreError> {
    u64::try_from(n).map_err(|_| INVALID)
}
fn signed(n: u64) -> Result<i64, StoreError> {
    i64::try_from(n).map_err(|_| INVALID)
}
fn method(s: &str) -> Result<ReauthenticationMethod, StoreError> {
    match s {
        "vault_password" => Ok(ReauthenticationMethod::VaultPassword),
        "biometric_current_set" => Ok(ReauthenticationMethod::BiometricCurrentSet),
        _ => Err(INVALID),
    }
}
fn phase(s: &str) -> Result<VaultTransferPhase, StoreError> {
    use VaultTransferPhase::*;
    match s {
        "paired" => Ok(Paired),
        "transferring" => Ok(Transferring),
        "stored_on_relay" => Ok(StoredOnRelay),
        "receiving" => Ok(Receiving),
        "received_verified" => Ok(ReceivedVerified),
        "promote_pending" => Ok(PromotePending),
        "completed" => Ok(Completed),
        "cancelled" => Ok(Cancelled),
        "invalidated" => Ok(Invalidated),
        "expired" => Ok(Expired),
        "failed" => Ok(Failed),
        _ => Err(INVALID),
    }
}
fn phase_label(p: VaultTransferPhase) -> Result<&'static str, StoreError> {
    use VaultTransferPhase::*;
    match p {
        Paired => Ok("paired"),
        Transferring => Ok("transferring"),
        StoredOnRelay => Ok("stored_on_relay"),
        Receiving => Ok("receiving"),
        ReceivedVerified => Ok("received_verified"),
        PromotePending => Ok("promote_pending"),
        Completed => Ok("completed"),
        Cancelled => Ok("cancelled"),
        Invalidated => Ok("invalidated"),
        Expired => Ok("expired"),
        Failed => Ok("failed"),
    }
}
fn cleanup(s: &str) -> Result<RelayCleanupState, StoreError> {
    match s {
        "not_required" => Ok(RelayCleanupState::NotRequired),
        "pending" => Ok(RelayCleanupState::Pending),
        "confirmed" => Ok(RelayCleanupState::Confirmed),
        _ => Err(INVALID),
    }
}
fn cleanup_label(s: RelayCleanupState) -> &'static str {
    match s {
        RelayCleanupState::NotRequired => "not_required",
        RelayCleanupState::Pending => "pending",
        RelayCleanupState::Confirmed => "confirmed",
    }
}

async fn db_now(conn: &mut PgConnection) -> Result<UnixSeconds, StoreError> {
    Ok(UnixSeconds::new(
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(conn)
            .await?,
    ))
}
async fn load(
    conn: &mut PgConnection,
    account: AccountId,
    transfer: VaultTransferId,
    now: UnixSeconds,
) -> Result<VaultTransfer, StoreError> {
    // Already locked exclusively by the canonical authority snapshot.
    let r=sqlx::query("SELECT *,total_bytes::bigint AS total,declared_vault_ciphertext_bytes::bigint AS declared,sent_bytes::bigint AS sent,received_bytes::bigint AS received,extract(epoch FROM created_at)::bigint AS created,extract(epoch FROM pairing_deadline)::bigint AS pairing,extract(epoch FROM relay_deadline)::bigint AS relay,extract(epoch FROM stored_at)::bigint AS stored,extract(epoch FROM retention_deadline)::bigint AS retention,extract(epoch FROM received_verified_at)::bigint AS verified,extract(epoch FROM received_deadline)::bigint AS receive_deadline,extract(epoch FROM promote_initiated_at)::bigint AS promote_start,extract(epoch FROM promote_effective_at)::bigint AS promote_effect,extract(epoch FROM promote_effectuated_at)::bigint AS promote_done,extract(epoch FROM last_event_at)::bigint AS event FROM app.account_vault_transfers WHERE account_id=$1 AND transfer_id=$2 AND channel='store_and_forward'").bind(account.as_uuid()).bind(transfer.as_uuid()).fetch_one(&mut *conn).await?;
    let source = DeviceId::from_uuid(r.try_get("source_device_id")?).ok_or(INVALID)?;
    let destination = DeviceId::from_uuid(r.try_get("destination_device_id")?).ok_or(INVALID)?;
    let snapshot = VaultSnapshotId::from_uuid(r.try_get("vault_snapshot_id")?).ok_or(INVALID)?;
    let total = uint(r.try_get("total")?)?;
    let declared = uint(r.try_get("declared")?)?;
    let manifest: [u8; 32] = r
        .try_get::<Vec<u8>, _>("manifest_digest")?
        .try_into()
        .map_err(|_| INVALID)?;
    let generation = uint(r.try_get("generation")?)?;
    let current = phase(r.try_get("phase")?)?;
    let relay_cleanup = cleanup(r.try_get("relay_cleanup")?)?;
    let sent = uint(r.try_get("sent")?)?;
    let received = uint(r.try_get("received")?)?;
    let reauth = method(r.try_get("method")?)?;
    let consent = r.try_get("relay_consent")?;
    let cellular = r.try_get("cellular_allowed")?;
    let pairing_ttl = r.try_get("pairing_ttl_secs")?;
    let relay_ttl = r.try_get("relay_session_ttl_secs")?;
    let retention_ttl = r.try_get("store_forward_retention_secs")?;
    let receive_ttl = r.try_get("received_verified_ttl_secs")?;
    let promote_ttl = r.try_get("promote_cancellation_window_secs")?;
    let at = UnixSeconds::new(r.try_get("event")?);
    let created = UnixSeconds::new(r.try_get("created")?);
    let pairing = UnixSeconds::new(r.try_get("pairing")?);
    let time = |n: &str| -> Result<Option<UnixSeconds>, StoreError> {
        Ok(r.try_get::<Option<i64>, _>(n)?.map(UnixSeconds::new))
    };
    let relay = time("relay")?;
    let stored = time("stored")?;
    let retention = time("retention")?;
    let verified = time("verified")?;
    let receive_deadline = time("receive_deadline")?;
    let promote_start = time("promote_start")?;
    let promote_effect = time("promote_effect")?;
    let promote_done = time("promote_done")?;
    let legacy = r.try_get("legacy_upload_expiry")?;
    let op = VaultTransferOperationId::from_uuid(r.try_get("last_operation_id")?).ok_or(INVALID)?;
    let label: String = r.try_get("last_operation_kind")?;
    let actor = r
        .try_get::<Option<Uuid>, _>("last_operation_actor_device_id")?
        .map(|id| DeviceId::from_uuid(id).ok_or(INVALID))
        .transpose()?;
    let require_actor = || actor.ok_or(INVALID);
    let kind = match label.as_str() {
        "create" => K::Create {
            channel: CHANNEL,
            source_device_id: source,
            destination_device_id: destination,
            vault_snapshot_id: snapshot,
            total_bytes: total,
            declared_vault_ciphertext_bytes: declared,
            manifest_digest: manifest,
            relay_consent: consent,
            cellular_allowed: cellular,
            method: reauth,
            actor_device_id: require_actor()?,
            pairing_ttl_secs: pairing_ttl,
            relay_session_ttl_secs: relay_ttl,
            store_forward_retention_secs: retention_ttl,
            received_verified_ttl_secs: receive_ttl,
            promote_cancellation_window_secs: promote_ttl,
        },
        "begin_transfer" => K::BeginTransfer {
            actor_device_id: require_actor()?,
        },
        "report_progress" => K::ReportProgress {
            actor_device_id: require_actor()?,
            sent_bytes: sent,
            received_bytes: received,
        },
        "mark_stored" => K::MarkStored {
            actor_device_id: require_actor()?,
        },
        "begin_receipt" => K::BeginReceipt {
            actor_device_id: require_actor()?,
        },
        "confirm_receipt" => K::ConfirmReceipt {
            actor_device_id: require_actor()?,
        },
        "initiate_promotion" => K::InitiatePromotion {
            actor_device_id: require_actor()?,
            method: method(
                r.try_get::<Option<String>, _>("last_operation_method")?
                    .as_deref()
                    .ok_or(INVALID)?,
            )?,
        },
        "effectuate_promotion" => K::EffectuatePromotion {
            actor_device_id: actor,
        },
        "complete_promotion" => K::CompletePromotion {
            actor_device_id: actor,
        },
        "cancel"
            if r.try_get::<Option<String>, _>("last_operation_reason")?
                .as_deref()
                == Some("user_cancelled") =>
        {
            K::Cancel {
                actor_device_id: require_actor()?,
                reason: VaultTransferCancelReason::UserCancelled,
            }
        }
        "invalidate_destination_revoked" => K::InvalidateDestinationRevoked {
            actor_device_id: actor,
        },
        "observe_time" => K::ObserveTime {
            actor_device_id: actor,
        },
        "confirm_relay_cleanup" => K::ConfirmRelayCleanup {
            actor_device_id: actor,
            channel: CHANNEL,
        },
        _ => return Err(INVALID),
    };
    let reference:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.account_vault_transfer_operations o JOIN app.account_operation_ledger_entries e USING(account_id,operation_id) WHERE o.account_id=$1 AND o.transfer_id=$2 AND o.operation_id=$3 AND o.kind=$4 AND o.resulting_generation=$5 AND o.recorded_at=to_timestamp($6) AND e.family='vault_transfer' AND e.kind=o.kind AND e.resulting_generation=o.resulting_generation AND e.recorded_at=o.recorded_at)").bind(account.as_uuid()).bind(transfer.as_uuid()).bind(op.as_uuid()).bind(&label).bind(signed(generation)?).bind(at.get()).fetch_one(&mut *conn).await?;
    if !reference {
        return Err(INVALID);
    }
    let last = VaultTransferLastOperation {
        id: op,
        fingerprint: VaultTransferOperationFingerprint {
            kind,
            base_generation: generation.checked_sub(1).ok_or(INVALID)?,
            resulting_generation: generation,
            resulting_phase: current,
            resulting_relay_cleanup: relay_cleanup,
            resulting_sent_bytes: sent,
            resulting_received_bytes: received,
        },
        recorded_at: at,
    };
    let record = VaultTransferRecord::from_storage(
        account,
        transfer,
        source,
        destination,
        CHANNEL,
        current,
        relay_cleanup,
        snapshot,
        total,
        declared,
        manifest,
        sent,
        received,
        consent,
        cellular,
        reauth,
        pairing_ttl,
        relay_ttl,
        retention_ttl,
        receive_ttl,
        promote_ttl,
        created,
        pairing,
        relay,
        legacy,
        stored,
        retention,
        verified,
        receive_deadline,
        promote_start,
        promote_effect,
        promote_done,
        generation,
        at,
        Some(last),
    );
    let expected = ExpectedVaultTransferBinding {
        account_id: account,
        transfer_id: transfer,
        generation,
        source_device_id: source,
        destination_device_id: destination,
        channel: CHANNEL,
        total_bytes: total,
        declared_vault_ciphertext_bytes: declared,
        manifest_digest: manifest,
        pairing_deadline: pairing,
        relay_deadline: relay,
        legacy_upload_expiry: legacy,
        retention_deadline: retention,
        received_deadline: receive_deadline,
        promote_effective_at: promote_effect,
    };
    VaultTransfer::rehydrate(record, &expected, VaultTransferPolicy::cto(), now)
        .map_err(|_| INVALID)
}

/// Derive ledger metadata from the actual domain fingerprint, not arbitrary
/// client claims. Permanent operation-ID uniqueness remains a DB constraint.
async fn persist(
    conn: &mut PgConnection,
    v: &VaultTransfer,
    outcome: VaultTransferOutcome,
) -> Result<(), StoreError> {
    let (effects, outcome_label) = match outcome {
        VaultTransferOutcome::Applied { effects } => (effects, "applied"),
        VaultTransferOutcome::ReceiptVerified { effects } => (effects, "receipt_verified"),
        VaultTransferOutcome::AlreadyApplied | VaultTransferOutcome::NoChange => return Ok(()),
        _ => return Err(INVALID),
    };
    let last = v.last_operation();
    let (kind, actor, reason) = match &last.fingerprint.kind {
        K::BeginTransfer { actor_device_id } => ("begin_transfer", Some(*actor_device_id), None),
        K::ReportProgress {
            actor_device_id, ..
        } => ("report_progress", Some(*actor_device_id), None),
        K::MarkStored { actor_device_id } => ("mark_stored", Some(*actor_device_id), None),
        K::BeginReceipt { actor_device_id } => ("begin_receipt", Some(*actor_device_id), None),
        K::ConfirmReceipt { actor_device_id } => ("confirm_receipt", Some(*actor_device_id), None),
        K::Cancel {
            actor_device_id, ..
        } => ("cancel", Some(*actor_device_id), Some("user_cancelled")),
        K::ConfirmRelayCleanup {
            actor_device_id, ..
        } => ("confirm_relay_cleanup", *actor_device_id, None),
        K::InvalidateDestinationRevoked { actor_device_id } => {
            ("invalidate_destination_revoked", *actor_device_id, None)
        }
        K::ObserveTime { actor_device_id } => ("observe_time", *actor_device_id, None),
        _ => return Err(INVALID),
    };
    let a = v.account_id().as_uuid();
    let t = v.transfer_id().as_uuid();
    let op = last.id.as_uuid();
    let at = last.recorded_at.get();
    let generation = signed(v.generation())?;
    let actor = actor.map(|d| d.as_uuid());
    let time = |v: Option<UnixSeconds>| v.map(UnixSeconds::get);
    let changed=sqlx::query("UPDATE app.account_vault_transfers SET phase=$3,relay_cleanup=$4,sent_bytes=$5,received_bytes=$6,stored_at=to_timestamp($7),retention_deadline=to_timestamp($8),received_verified_at=to_timestamp($9),received_deadline=to_timestamp($10),generation=$11,last_event_at=to_timestamp($12),last_operation_id=$13,last_operation_kind=$14,last_operation_actor_device_id=$15,last_operation_reason=$16,last_operation_method=NULL,last_operation_cause=NULL WHERE account_id=$1 AND transfer_id=$2 AND generation=$17").bind(a).bind(t).bind(phase_label(v.phase())?).bind(cleanup_label(v.relay_cleanup_state())).bind(signed(v.sent_bytes())?).bind(signed(v.received_bytes())?).bind(time(v.stored_at())).bind(time(v.retention_deadline())).bind(time(v.received_verified_at())).bind(time(v.received_deadline())).bind(generation).bind(at).bind(op).bind(kind).bind(actor).bind(reason).bind(generation-1).execute(&mut *conn).await?.rows_affected();
    if changed != 1 {
        return Err(INVALID);
    }
    sqlx::query(
        "INSERT INTO app.account_vault_transfer_operations VALUES($1,$2,$3,$4,$5,to_timestamp($6))",
    )
    .bind(a)
    .bind(op)
    .bind(t)
    .bind(kind)
    .bind(generation)
    .bind(at)
    .execute(&mut *conn)
    .await?;
    // Domain effects must be fully handled or the transaction rolls back.
    for effect in effects {
        apply_effect(conn, v, op, actor, at, effect).await?;
    }
    let seq: i64 = sqlx::query_scalar(
        "SELECT next_sequence FROM app.account_operation_ledgers WHERE account_id=$1",
    )
    .bind(a)
    .fetch_one(&mut *conn)
    .await?;
    let mut hash = Sha256::new();
    hash.update(b"dev-relay-operation-v1\0");
    hash.update(a.as_bytes());
    hash.update(t.as_bytes());
    hash.update(op.as_bytes());
    hash.update(kind.as_bytes());
    hash.update(generation.to_be_bytes());
    hash.update(v.sent_bytes().to_be_bytes());
    hash.update(v.received_bytes().to_be_bytes());
    if let Some(actor) = actor {
        hash.update(actor.as_bytes());
    }
    let fingerprint: [u8; 32] = hash.finalize().into();
    sqlx::query("INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,'vault_transfer',$5,$6,$7,to_timestamp($8))").bind(a).bind(op).bind(seq).bind(fingerprint.as_slice()).bind(kind).bind(outcome_label).bind(generation).bind(at).execute(&mut *conn).await?;
    let changed=sqlx::query("UPDATE app.account_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE account_id=$1 AND next_sequence=$3 AND entry_count<max_tracked_entries").bind(a).bind(at).bind(seq).execute(conn).await?.rows_affected();
    if changed != 1 {
        return Err(INVALID);
    }
    Ok(())
}

async fn apply_effect(
    conn: &mut PgConnection,
    v: &VaultTransfer,
    op: Uuid,
    actor: Option<Uuid>,
    at: i64,
    effect: VaultTransferEffect,
) -> Result<(), StoreError> {
    let a = v.account_id().as_uuid();
    let t = v.transfer_id().as_uuid();
    match effect {
        VaultTransferEffect::RecordAudit { kind } => {
            let (label, system) = match kind {
                VaultTransferAuditKind::StoredOnRelay => ("transfer_stored_on_relay", false),
                VaultTransferAuditKind::ReceiptVerified => ("transfer_receipt_verified", false),
                VaultTransferAuditKind::Cancelled => ("transfer_cancelled", false),
                VaultTransferAuditKind::Expired => ("transfer_expired", true),
                VaultTransferAuditKind::InvalidatedDestinationRevoked => {
                    ("transfer_invalidated_destination_revoked", true)
                }
                VaultTransferAuditKind::RelayCleanupConfirmed => {
                    ("transfer_relay_cleanup_confirmed", true)
                }
                _ => return Err(INVALID),
            };
            let actor_kind = if system { "system" } else { "account" };
            let actor = if system {
                None
            } else {
                Some(actor.ok_or(INVALID)?)
            };
            let seq:Option<i64>=sqlx::query_scalar("UPDATE app.account_audit_logs SET generation=generation+1,last_sequence=last_sequence+1,last_occurred_at=to_timestamp($3),last_operation_kind='append',last_operation_id=$2,last_operation_recorded_at=to_timestamp($3),last_operation_source_kind='vault_transfer',last_operation_entry_kind=$4,last_operation_sequence=last_sequence+1,last_operation_actor_kind=$5,last_operation_actor_device_id=$6,last_operation_subject_kind='vault_transfer',last_operation_subject_id=$7,last_operation_otp_purpose=NULL,last_operation_otp_suppressed_burns=NULL,last_operation_otp_attempt_expired=NULL,last_operation_otp_previous_failed_attempts=NULL,last_operation_enrollment_method=NULL,last_operation_was_primary=NULL,last_operation_transfer_path=NULL,last_operation_cancellation_channel=NULL,last_operation_transfer_channel=NULL,last_operation_failure_cause=NULL,last_operation_purged_count=NULL,last_operation_through_sequence=NULL,last_operation_recovery_purpose=NULL,last_operation_recovery_consecutive_failures=NULL,last_operation_recovery_attempt_expired=NULL,last_operation_recovery_previous_consecutive_failures=NULL,last_operation_recovery_key_version=NULL,last_operation_account_lock_reason=NULL,last_operation_account_lock_authority=NULL WHERE account_id=$1 AND phase='open' AND last_sequence-purged_count<max_tracked_entries AND generation<1000000000 AND last_sequence<1000000000 RETURNING last_sequence").bind(a).bind(op).bind(at).bind(label).bind(actor_kind).bind(actor).bind(t).fetch_optional(&mut *conn).await?;
            sqlx::query("INSERT INTO app.account_audit_log_entries(account_id,sequence,source_kind,source_operation_id,kind,actor_kind,actor_device_id,subject_kind,subject_id,occurred_at) VALUES($1,$2,'vault_transfer',$3,$4,$5,$6,'vault_transfer',$7,to_timestamp($8))").bind(a).bind(seq.ok_or(INVALID)?).bind(op).bind(label).bind(actor_kind).bind(actor).bind(t).bind(at).execute(conn).await?;
        }
        VaultTransferEffect::NotifyTransferEvent {
            kind,
            source_device_id,
            destination_device_id,
        } => {
            // Durable recipient snapshot (all currently active devices + current
            // identity). No eligibility projection/sender until approved resolver.
            let label = match kind {
                VaultTransferNotificationKind::StoredOnRelay => "stored_on_relay",
                VaultTransferNotificationKind::ReceiptVerified => "receipt_verified",
                VaultTransferNotificationKind::Cancelled => "cancelled",
                VaultTransferNotificationKind::Expired => "expired",
                VaultTransferNotificationKind::InvalidatedDestinationRevoked => {
                    "invalidated_destination_revoked"
                }
                _ => return Err(INVALID),
            };
            let devices:Vec<Uuid>=sqlx::query_scalar("SELECT device_id FROM app.account_devices WHERE account_id=$1 AND status='active' ORDER BY device_id LIMIT $2").bind(a).bind(i64::from(duovault_domain::cto_policy::MAX_TRUSTED_DEVICES)+1).fetch_all(&mut *conn).await?;
            if devices.len() > duovault_domain::cto_policy::MAX_TRUSTED_DEVICES as usize {
                return Err(INVALID);
            }
            let email: Uuid = sqlx::query_scalar(
                "SELECT current_identity_id FROM app.account_email_changes WHERE account_id=$1",
            )
            .bind(a)
            .fetch_one(&mut *conn)
            .await?;
            let p = duovault_domain::notification_delivery::NotificationDeliveryPolicy::cto();
            for (recipient, device, identity) in devices
                .into_iter()
                .map(|d| ("push_device", Some(d), None))
                .chain(std::iter::once(("email_identity", None, Some(email))))
            {
                sqlx::query("INSERT INTO app.notification_deliveries(delivery_id,source_kind,source_operation_id,subkind,kind_from_device_id,kind_to_device_id,recipient_kind,recipient_account_id,recipient_device_id,recipient_identity_id,context_kind,context_account_id,policy_max_attempts,policy_initial_backoff_seconds,policy_max_backoff_seconds,policy_jitter_percent,policy_claim_ttl_seconds,policy_max_delivery_age_seconds,policy_terminal_retention_seconds,occurred_at,created_at,state_kind,attempt_count,next_attempt_at,generation) VALUES($1,'vault_transfer',$2,$3,$4,$5,$6,$7,$8,$9,'account',$7,$10,$11,$12,$13,$14,$15,$16,to_timestamp($17),to_timestamp($17),'pending',0,to_timestamp($17),1)").bind(Uuid::new_v4()).bind(op).bind(label).bind(source_device_id.as_uuid()).bind(destination_device_id.as_uuid()).bind(recipient).bind(a).bind(device).bind(identity).bind(i64::from(p.max_attempts)).bind(p.initial_backoff_seconds).bind(p.max_backoff_seconds).bind(i64::from(p.jitter_percent)).bind(p.claim_ttl_seconds).bind(p.max_delivery_age_seconds).bind(p.terminal_retention_seconds).bind(at).execute(&mut *conn).await?;
            }
        }
        VaultTransferEffect::InvalidateRelaySession { transfer_id }
        | VaultTransferEffect::DeleteRelayCiphertext { transfer_id }
            if transfer_id == v.transfer_id()
                && v.relay_cleanup_state() == RelayCleanupState::Pending =>
        {
            // The committed Pending state is itself the durable cleanup work
            // marker and denies all new data-plane calls. Physical erase and
            // confirmed state are a separate fenced step; never claim it here.
        }
        VaultTransferEffect::RequireVaultWipeOnDevice { device_id } => {
            if device_id != v.destination_device_id()
                || device_id == v.source_device_id()
                || v.received_verified_at().is_none()
            {
                return Err(INVALID);
            }
            let cause = match v.phase() {
                VaultTransferPhase::Cancelled => "received_vault_transfer_cancelled",
                VaultTransferPhase::Expired => "received_vault_transfer_expired",
                VaultTransferPhase::Invalidated => "received_vault_destination_revoked",
                _ => return Err(INVALID),
            };
            let directive = Uuid::new_v4();
            // Registry+transfer already locked. DB additionally fences exact
            // destination/phase/transaction, and requires one entry at commit.
            let seq:Option<i64>=sqlx::query_scalar("UPDATE app.account_device_directive_ledgers SET generation=generation+1,last_event_at=to_timestamp($2),last_sequence=last_sequence+1,last_operation_kind='record',last_operation_recorded_at=to_timestamp($2),last_operation_device_id=$3,last_operation_directive_id=$4,last_operation_purged_count=NULL,last_operation_delivered_total=NULL WHERE account_id=$1 AND generation<1000000000 AND last_sequence<1000000000 RETURNING last_sequence").bind(a).bind(at).bind(device_id.as_uuid()).bind(directive).fetch_optional(&mut *conn).await?;
            sqlx::query("INSERT INTO app.account_device_directive_entries(account_id,sequence,directive_id,device_id,kind,source,source_operation_uuid,cause_code,enqueued_at,state,delivered_count) VALUES($1,$2,$3,$4,'wipe_vault','vault_transfer',$5,$6,to_timestamp($7),'pending',0)").bind(a).bind(seq.ok_or(INVALID)?).bind(directive).bind(device_id.as_uuid()).bind(op).bind(cause).bind(at).execute(conn).await?;
        }
        _ => return Err(INVALID),
    }
    Ok(())
}

impl PgStore {
    /// Existing verified/pairing fixture only; initialize the real transfer
    /// aggregate before admitting any upload bytes. No external authority.
    /// # Errors
    /// Scope, DB or domain transition refused.
    pub async fn begin_fake_relay_transfer(
        &self,
        account: AccountId,
        transfer: VaultTransferId,
        actor: DeviceId,
        op: VaultTransferOperationId,
    ) -> Result<(), StoreError> {
        let mut tx = self.begin().await?;
        tx.run(async |conn|{
            let (snapshot,_,_)=crate::relay_authority::load_relay_snapshot(conn,account,transfer,Some(actor),true).await?;let now=db_now(conn).await?;let mut v=load(conn,account,transfer,now).await?;
            let outcome=v.begin_transfer(op,&snapshot,VaultTransferPolicy::cto(),now).map_err(|_|INVALID)?;
            let applied=matches!(&outcome,VaultTransferOutcome::Applied{..});
            persist(conn,&v,outcome).await?;
            if applied {sqlx::query("INSERT INTO app.relay_upload_progress(account_id,transfer_id,object_id,committed_bytes,generation,last_part_id) SELECT account_id,transfer_id,object_id,0,1,NULL FROM app.relay_upload_objects WHERE account_id=$1 AND transfer_id=$2 ON CONFLICT DO NOTHING").bind(account.as_uuid()).bind(transfer.as_uuid()) .execute(conn).await?;}
            Ok(())
        }).await?;
        tx.commit().await
    }
}

/// The physical verifier is only called while the exclusive disk owner and
/// the authoritative transfer/journal locks are held.
async fn verify_package(
    conn: &mut PgConnection,
    v: &VaultTransfer,
    disk: &mut DiskPartStore,
) -> Result<(), StoreError> {
    let package = crate::relay_upload_read::completed_package(
        conn,
        v.account_id().as_uuid(),
        v.transfer_id().as_uuid(),
        v.phase() != VaultTransferPhase::Transferring,
    )
    .await?;
    for object in &package.objects {
        verify_completed_object(
            disk,
            v.account_id(),
            v.transfer_id(),
            &object.declaration,
            object.expected_sha256,
            package.limits,
            &object.parts,
        )
        .map_err(|_| StoreError::Unavailable)?;
    }
    Ok(())
}

impl PgStore {
    /// Record the actual committed journal, never a caller byte count.
    /// # Errors
    /// Invalid authority, deadline, journal or database state.
    pub async fn reconcile_fake_upload_progress(
        &self,
        account: AccountId,
        transfer: VaultTransferId,
        actor: DeviceId,
    ) -> Result<(), StoreError> {
        let mut tx = self.begin().await?;
        tx.run(async |conn|{
            let (snapshot,_,_)=crate::relay_authority::load_relay_snapshot(conn,account,transfer,Some(actor),true).await?;let now=db_now(conn).await?;let mut v=load(conn,account,transfer,now).await?;
            if matches!(v.phase(),VaultTransferPhase::StoredOnRelay|VaultTransferPhase::Receiving){
                let (source,dest)= (v.source_device_id(),v.destination_device_id());
                duovault_domain::vault_transfer::authorize_store_forward_io(&snapshot,account,source,dest,duovault_domain::vault_transfer::StoreForwardIo::Upload).map_err(|_|INVALID)?;
                if v.sent_bytes()!=v.total_bytes(){return Err(INVALID);}return Ok(());
            }
            let sum:i64=sqlx::query_scalar("SELECT COALESCE(sum(committed_bytes),0)::bigint FROM app.relay_upload_progress WHERE account_id=$1 AND transfer_id=$2").bind(account.as_uuid()).bind(transfer.as_uuid()).fetch_one(&mut *conn).await?;
            let outcome=v.report_progress(VaultTransferOperationId::new(),&snapshot,uint(sum)?,VaultTransferPolicy::cto(),now).map_err(|_|INVALID)?;persist(conn,&v,outcome).await
        }).await?;
        tx.commit().await
    }

    /// Test-only stored transition, independently verified against the real
    /// disk and journal. Both bindings are supplied by the private verifier.
    /// # Errors
    /// Missing verified body, stale proof/authority, or failed DB effects.
    #[allow(clippy::too_many_arguments)]
    pub async fn mark_fake_relay_stored(
        &self,
        account: AccountId,
        transfer: VaultTransferId,
        actor: DeviceId,
        op: VaultTransferOperationId,
        expected: GrantSessionBinding,
        assertion_binding: GrantSessionBinding,
        disk: &mut DiskPartStore,
    ) -> Result<(), StoreError> {
        let mut tx = self.begin().await?;
        tx.run(async |conn| {
            let (snapshot, _, _) = crate::relay_authority::load_relay_snapshot(
                conn,
                account,
                transfer,
                Some(actor),
                true,
            )
            .await?;
            let now = db_now(conn).await?;
            let mut v = load(conn, account, transfer, now).await?;
            verify_package(conn, &v, disk).await?;
            let now = db_now(conn).await?;
            if v.phase() == VaultTransferPhase::Transferring {
                let progress = v
                    .report_progress(
                        VaultTransferOperationId::new(),
                        &snapshot,
                        v.total_bytes(),
                        VaultTransferPolicy::cto(),
                        now,
                    )
                    .map_err(|_| INVALID)?;
                persist(conn, &v, progress).await?;
            }
            let valid = UnixSeconds::new(now.get().checked_add(1).ok_or(INVALID)?);
            let assertion = VerifiedRelayStoredAssertion::from_server_verification_with_session(
                account,
                transfer,
                op,
                v.vault_snapshot_id(),
                v.total_bytes(),
                now,
                valid,
                assertion_binding,
            );
            let result = v
                .mark_stored(
                    op,
                    assertion,
                    &snapshot,
                    expected,
                    VaultTransferPolicy::cto(),
                    now,
                )
                .map_err(|_| INVALID)?;
            persist(conn, &v, result).await
        })
        .await?;
        tx.commit().await
    }

    /// Start destination receiving only from authoritative stored state; a
    /// repeated call in Receiving is allowed only with current destination proof.
    /// # Errors
    /// Invalid authority, retention or database state.
    pub async fn begin_fake_relay_receipt(
        &self,
        account: AccountId,
        transfer: VaultTransferId,
        actor: DeviceId,
    ) -> Result<(), StoreError> {
        let mut tx = self.begin().await?;
        tx.run(async |conn| {
            let (snapshot, source, destination) = crate::relay_authority::load_relay_snapshot(
                conn,
                account,
                transfer,
                Some(actor),
                true,
            )
            .await?;
            let now = db_now(conn).await?;
            let mut v = load(conn, account, transfer, now).await?;
            if v.phase() == VaultTransferPhase::Receiving {
                return duovault_domain::vault_transfer::authorize_store_forward_io(
                    &snapshot,
                    account,
                    source,
                    destination,
                    duovault_domain::vault_transfer::StoreForwardIo::Download,
                )
                .map_err(|_| INVALID);
            }
            let result = v
                .begin_receipt(
                    VaultTransferOperationId::new(),
                    &snapshot,
                    VaultTransferPolicy::cto(),
                    now,
                )
                .map_err(|_| INVALID)?;
            persist(conn, &v, result).await?;
            let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.relay_egress_meters WHERE account_id=$1 AND transfer_id=$2)").bind(account.as_uuid()).bind(transfer.as_uuid()).fetch_one(&mut *conn).await?;
            if !exists {sqlx::query("INSERT INTO app.relay_egress_meters VALUES($1,$2,0,1)").bind(account.as_uuid()).bind(transfer.as_uuid()).execute(conn).await?;}
            Ok(())
        })
        .await?;
        tx.commit().await
    }

    /// Fixture verifier has authenticated a synthetic destination receipt;
    /// require the complete distinct committed egress grid, and disk evidence.
    /// A real-device integrity verifier remains external and default-deny.
    /// # Errors
    /// Incomplete delivery, proof mismatch, expired authority or failed effects.
    #[allow(clippy::too_many_arguments)]
    pub async fn confirm_fake_relay_receipt(
        &self,
        account: AccountId,
        transfer: VaultTransferId,
        actor: DeviceId,
        op: VaultTransferOperationId,
        expected: GrantSessionBinding,
        assertion_binding: GrantSessionBinding,
        disk: &mut DiskPartStore,
    ) -> Result<(), StoreError> {
        let mut tx = self.begin().await?;
        tx.run(async |conn|{
            let (snapshot,_,destination)=crate::relay_authority::load_relay_snapshot(conn,account,transfer,Some(actor),true).await?;let now=db_now(conn).await?;let mut v=load(conn,account,transfer,now).await?;
            if v.phase()==VaultTransferPhase::Receiving {
                verify_package(conn,&v,disk).await?;
                let (count,bytes,expected_parts):(i64,i64,i64)=sqlx::query_as("SELECT count(*)::bigint,COALESCE(sum(range_bytes),0)::bigint,(SELECT part_count FROM app.relay_upload_packages WHERE account_id=$1 AND transfer_id=$2) FROM (SELECT DISTINCT object_id,offset_bytes,range_bytes FROM app.relay_egress_readers WHERE account_id=$1 AND transfer_id=$2 AND state='completed') AS done").bind(account.as_uuid()).bind(transfer.as_uuid()).fetch_one(&mut *conn).await?;
                if count!=expected_parts||uint(bytes)?!=v.total_bytes(){return Err(INVALID);}
                let now=db_now(conn).await?;let progress=v.report_progress(VaultTransferOperationId::new(),&snapshot,uint(bytes)?,VaultTransferPolicy::cto(),now).map_err(|_|INVALID)?;persist(conn,&v,progress).await?;
            }
            let now=db_now(conn).await?;let valid=UnixSeconds::new(now.get().checked_add(1).ok_or(INVALID)?);
            let assertion=VerifiedVaultReceiptIntegrityAssertion::from_server_verification_with_session(account,transfer,op,destination,v.vault_snapshot_id(),v.total_bytes(),now,valid,assertion_binding);
            let result=v.confirm_receipt(op,assertion,&snapshot,expected,VaultTransferPolicy::cto(),now).map_err(|_|INVALID)?;persist(conn,&v,result).await
        }).await?;
        tx.commit().await
    }

    /// Domain cancellation. Keep physical reservation until fenced erase.
    /// # Errors
    /// Invalid actor/phase or failed transactional effects.
    pub async fn cancel_fake_relay_transfer(
        &self,
        account: AccountId,
        transfer: VaultTransferId,
        actor: DeviceId,
        op: VaultTransferOperationId,
    ) -> Result<(), StoreError> {
        let mut tx = self.begin().await?;
        tx.run(async |conn| {
            let (snapshot, _, _) = crate::relay_authority::load_relay_snapshot(
                conn,
                account,
                transfer,
                Some(actor),
                true,
            )
            .await?;
            let now = db_now(conn).await?;
            let mut v = load(conn, account, transfer, now).await?;
            let result = v
                .cancel(
                    op,
                    VaultTransferCancelReason::UserCancelled,
                    &snapshot,
                    VaultTransferPolicy::cto(),
                    now,
                )
                .map_err(|_| INVALID)?;
            persist(conn, &v, result).await?;
            release_terminal_slot(conn, &v).await
        })
        .await?;
        tx.commit().await
    }

    /// Cleanup requires actual exclusive owner and drained/expired readers.
    /// Erase precedes the assertion, audit and capacity release. DB failure
    /// after erase leaves Pending; retry proves durable absence again.
    /// # Errors
    /// Nonterminal/unverified state, active reader, disk error or DB error.
    pub async fn cleanup_fake_relay_transfer(
        &self,
        account: AccountId,
        transfer: VaultTransferId,
        actor: DeviceId,
        op: VaultTransferOperationId,
        disk: &mut DiskPartStore,
    ) -> Result<(), StoreError> {
        // Commit the terminal/revocation/expiry decision first. A disk failure
        // must never roll back the authoritative cancellation or wipe.
        let mut tx = self.begin().await?;
        tx.run(async |conn| {
            let (snapshot, _, _) = crate::relay_authority::load_relay_snapshot(
                conn,
                account,
                transfer,
                Some(actor),
                true,
            )
            .await?;
            let now = db_now(conn).await?;
            let mut v = load(conn, account, transfer, now).await?;
            if !matches!(
                snapshot.actor_trust(),
                duovault_domain::sensitive_action::DeviceTrustState::TrustedPrimary
                    | duovault_domain::sensitive_action::DeviceTrustState::TrustedSecondary
            ) {
                return Err(INVALID);
            }
            if matches!(
                v.phase(),
                VaultTransferPhase::Paired
                    | VaultTransferPhase::Transferring
                    | VaultTransferPhase::StoredOnRelay
                    | VaultTransferPhase::Receiving
                    | VaultTransferPhase::ReceivedVerified
                    | VaultTransferPhase::PromotePending
            ) {
                let result = if snapshot.destination_trust()
                    == duovault_domain::sensitive_action::DeviceTrustState::Revoked
                {
                    v.invalidate_destination_revoked(
                        VaultTransferOperationId::new(),
                        &snapshot,
                        VaultTransferPolicy::cto(),
                        now,
                    )
                } else {
                    v.observe_time(
                        VaultTransferOperationId::new(),
                        &snapshot,
                        VaultTransferPolicy::cto(),
                        now,
                    )
                }
                .map_err(|_| INVALID)?;
                persist(conn, &v, result).await?;
                release_terminal_slot(conn, &v).await?;
            }
            Ok(())
        })
        .await?;
        tx.commit().await?;
        let mut tx = self.begin().await?;
        tx.run(async |conn|{
            let (snapshot,_,_)=crate::relay_authority::load_relay_snapshot(conn,account,transfer,Some(actor),true).await?;let now=db_now(conn).await?;let mut v=load(conn,account,transfer,now).await?;
            if !matches!(snapshot.actor_trust(),duovault_domain::sensitive_action::DeviceTrustState::TrustedPrimary|duovault_domain::sensitive_action::DeviceTrustState::TrustedSecondary){return Err(INVALID);}
            if !matches!(v.phase(),VaultTransferPhase::ReceivedVerified|VaultTransferPhase::PromotePending|VaultTransferPhase::Completed|VaultTransferPhase::Cancelled|VaultTransferPhase::Invalidated|VaultTransferPhase::Expired|VaultTransferPhase::Failed){return Err(INVALID);}
            let a=account.as_uuid();let t=transfer.as_uuid();
            // No current writer or reader can coexist with this actual local
            // owner; a prior process' reader is reclaimed only at its TTL.
            let _:i64=sqlx::query_scalar("SELECT generation FROM app.account_relay_admission_meters WHERE account_id=$1 AND transfer_id=$2 FOR UPDATE").bind(a).bind(t).fetch_one(&mut *conn).await?;
            let active:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.relay_egress_readers WHERE account_id=$1 AND transfer_id=$2 AND state='reserved' AND lease_until>clock_timestamp())").bind(a).bind(t).fetch_one(&mut *conn).await?;
            if active{return Err(INVALID);}
            sqlx::query("UPDATE app.relay_egress_readers SET state='aborted',generation=2 WHERE account_id=$1 AND transfer_id=$2 AND state='reserved' AND generation=1 AND lease_until<=clock_timestamp()").bind(a).bind(t).execute(&mut *conn).await?;
            disk.erase_session(account,transfer).map_err(|_|StoreError::Unavailable)?;
            fake_relay_crash_checkpoint("erased");
            sqlx::query("UPDATE app.relay_upload_attempts SET state='aborted',generation=2 WHERE account_id=$1 AND transfer_id=$2 AND state='reserved' AND generation=1").bind(a).bind(t).execute(&mut *conn).await?;
            if v.relay_cleanup_state()!=RelayCleanupState::NotRequired {
                let now=db_now(conn).await?;let valid=UnixSeconds::new(now.get().checked_add(1).ok_or(INVALID)?);
                let assertion=VerifiedRelayCleanupAssertion::from_server_verification(account,transfer,op,CHANNEL,now,valid);
                let result=v.confirm_relay_cleanup(op,assertion,&snapshot,VaultTransferPolicy::cto(),now).map_err(|_|INVALID)?;persist(conn,&v,result).await?;
            }
            release_terminal_slot(conn,&v).await?;
            let (allocation,state):(i64,String)=sqlx::query_as("SELECT allocation_bytes,state FROM app.relay_storage_reservations WHERE account_id=$1 AND transfer_id=$2 FOR UPDATE").bind(a).bind(t).fetch_one(&mut *conn).await?;
            if state=="reserved" {
                let _ :i64=sqlx::query_scalar("SELECT reserved_bytes FROM app.relay_storage_budget WHERE singleton FOR UPDATE").fetch_one(&mut *conn).await?;
                sqlx::query("UPDATE app.relay_storage_reservations SET state='released',generation=2 WHERE account_id=$1 AND transfer_id=$2 AND state='reserved'").bind(a).bind(t).execute(&mut *conn).await?;
                let n=sqlx::query("UPDATE app.relay_storage_budget SET reserved_bytes=reserved_bytes-$1,generation=generation+1 WHERE singleton AND reserved_bytes>=$1").bind(allocation).execute(&mut *conn).await?.rows_affected();if n!=1{return Err(INVALID);}
            }else if state!="released"{return Err(INVALID);}
            Ok(())
        }).await?;
        tx.commit().await
    }
}
/// Work4 revocation composition: caller holds registry UPDATE, ledger and
/// audit heads, and has persisted the domain-approved revoked device inside
/// this same transaction. Do not erase bytes here: the terminal phase itself
/// cuts all subsequent reads/writes; cleanup remains separately fenced.
/// The function is wired only once the full device effects bundle is ready.
pub(crate) async fn invalidate_destination_revoked_in_tx(
    conn: &mut PgConnection,
    account: AccountId,
    target: DeviceId,
) -> Result<(), StoreError> {
    // Other channels are not part of this fixture adapter. Refuse rather
    // than commit a revocation while leaving an active transfer in them.
    let rows: Vec<(Uuid,String)>=sqlx::query_as("SELECT transfer_id,channel FROM app.account_vault_transfers WHERE account_id=$1 AND destination_device_id=$2 AND phase IN ('paired','transferring','stored_on_relay','receiving','received_verified','promote_pending') ORDER BY transfer_id FOR UPDATE").bind(account.as_uuid()).bind(target.as_uuid()).fetch_all(&mut *conn).await?;
    for (id, channel) in rows {
        if channel != "store_and_forward" {
            return Err(INVALID);
        }
        let transfer = VaultTransferId::from_uuid(id).ok_or(INVALID)?;
        let (snapshot, _, destination) =
            crate::relay_authority::load_relay_snapshot(conn, account, transfer, None, true)
                .await?;
        if destination != target {
            return Err(INVALID);
        }
        let now = db_now(conn).await?;
        let mut v = load(conn, account, transfer, now).await?;
        let result = v
            .invalidate_destination_revoked(
                VaultTransferOperationId::new(),
                &snapshot,
                VaultTransferPolicy::cto(),
                now,
            )
            .map_err(|_| INVALID)?;
        persist(conn, &v, result).await?;
        release_terminal_slot(conn, &v).await?;
    }
    Ok(())
}

async fn release_terminal_slot(
    conn: &mut PgConnection,
    v: &VaultTransfer,
) -> Result<(), StoreError> {
    if matches!(
        v.phase(),
        VaultTransferPhase::Completed
            | VaultTransferPhase::Cancelled
            | VaultTransferPhase::Invalidated
            | VaultTransferPhase::Expired
            | VaultTransferPhase::Failed
    ) {
        sqlx::query("UPDATE app.account_relay_admission_ledgers SET active_store_forward_transfer_id=NULL,generation=generation+1 WHERE account_id=$1 AND active_store_forward_transfer_id=$2").bind(v.account_id().as_uuid()).bind(v.transfer_id().as_uuid()).execute(conn).await?;
    }
    Ok(())
}

/// Disposable PG17 subprocess checkpoint. Compiled only when the official
/// test runner enables fixtures; normal executable cannot reach it. Never
/// writes outside an explicitly created unique temporary fixture directory.
pub fn fake_relay_crash_checkpoint(stage: &str) {
    if std::env::var("DOT_RELAY_HTTP_CRASH_STAGE").ok().as_deref() != Some(stage) {
        return;
    }
    let root = std::env::var_os("DOT_RELAY_HTTP_CRASH_ROOT").expect("fixture root");
    let root = std::path::PathBuf::from(root);
    assert!(
        root.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("relay-http-crash-"))
    );
    assert_eq!(
        root.parent().and_then(|p| p.canonicalize().ok()),
        std::env::temp_dir().canonicalize().ok()
    );
    assert!(root.is_dir());
    std::fs::write(root.join("checkpoint"), stage.as_bytes()).expect("fixture checkpoint");
    // Parent waits for this actual point then SIGKILLs this process.
    loop {
        std::thread::park_timeout(std::time::Duration::from_secs(1));
    }
}
