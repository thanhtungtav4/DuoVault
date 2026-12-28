//! Fixture-only persistence of a domain-approved ordinary device operation.
//! Caller must already hold registry, ledger and audit heads in canonical
//! order and resolve current actor/session proof independently. No route may
//! call this until all domain effects are closed in the *same* transaction.
use crate::StoreError;
use duovault_domain::{
    device_registry::{AccountDeviceRegistry, DeviceOperationFingerprint, EnrollmentMethod},
    sensitive_action::ReauthenticationMethod,
};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
const INVALID: StoreError = StoreError::InvalidStoredState;
fn signed(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| INVALID)
}
fn reauth(value: ReauthenticationMethod) -> Result<&'static str, StoreError> {
    match value {
        ReauthenticationMethod::VaultPassword => Ok("vault_password"),
        ReauthenticationMethod::BiometricCurrentSet => Ok("biometric_current_set"),
        _ => Err(INVALID),
    }
}
/// Persist head, entry and immutable account operation ledger. The caller must
/// also persist audit and every effect before committing. Recovery/promotion
/// are deliberately not implemented by this ordinary-primary fixture.
pub(crate) async fn persist_head_and_ledger(
    conn: &mut PgConnection,
    registry: &AccountDeviceRegistry,
) -> Result<(), StoreError> {
    let last = registry.last_operation().ok_or(INVALID)?;
    let a = registry.account_id().as_uuid();
    let op = last.id.as_uuid();
    let at = last.recorded_at.get();
    let generation = signed(registry.generation())?;
    let primary = last.resulting_primary_device_id.as_uuid();
    let mut fingerprint = Sha256::new();
    fingerprint.update(b"device-fixture-operation-v1\0");
    fingerprint.update(a.as_bytes());
    fingerprint.update(op.as_bytes());
    let (kind, outcome) = match last.fingerprint {
        DeviceOperationFingerprint::Enroll {
            candidate_device_id,
            pending_id,
            binding,
            method: EnrollmentMethod::PrimaryDeviceApproval,
            approver_device_id: Some(actor),
            reauth_method: Some(method),
        } => {
            let target = candidate_device_id.as_uuid();
            let actor = actor.as_uuid();
            let method = reauth(method)?;
            fingerprint.update(b"enroll\0");
            fingerprint.update(target.as_bytes());
            fingerprint.update(actor.as_bytes());
            fingerprint.update(pending_id.as_uuid().as_bytes());
            fingerprint.update(binding.fingerprint_digest);
            fingerprint.update(binding.platform_digest);
            fingerprint.update(binding.digest_version.to_be_bytes());
            fingerprint.update(method.as_bytes());
            let n=sqlx::query("UPDATE app.account_device_registries SET generation=$2,last_event_at=to_timestamp($3),last_operation_id=$4,last_operation_kind='enroll',last_operation_recorded_at=to_timestamp($3),last_operation_resulting_primary_device_id=$5,last_operation_target_device_id=$6,last_operation_from_device_id=NULL,last_operation_actor_device_id=$7,last_operation_enrollment_method='trusted_device_approval',last_operation_reauth_method=$8,last_operation_transfer_path=NULL,last_operation_was_primary=NULL,last_operation_vault_snapshot_id=NULL,last_operation_pending_id=$9,last_operation_pending_fingerprint_digest=$10,last_operation_pending_platform_digest=$11,last_operation_pending_digest_version=$12,last_operation_snapshot_sequence=NULL,last_operation_begin_operation_id=NULL,last_operation_complete_operation_id=NULL,last_operation_manifest_digest=NULL,last_operation_restore_completed_at=NULL,last_operation_latest_complete_sequence=NULL,last_operation_writing_present=NULL,last_operation_newer_complete_all_unusable=NULL,pending_status='consumed',pending_terminal_at=to_timestamp($3) WHERE account_id=$1 AND generation=$13 AND pending_status='pending' AND pending_id=$9").bind(a).bind(generation).bind(at).bind(op).bind(primary).bind(target).bind(actor).bind(method).bind(pending_id.as_uuid()).bind(binding.fingerprint_digest.as_slice()).bind(binding.platform_digest.as_slice()).bind(i64::from(binding.digest_version)).bind(generation-1).execute(&mut *conn).await?.rows_affected();
            if n != 1 {
                return Err(INVALID);
            }
            sqlx::query("INSERT INTO app.account_devices(account_id,device_id,status,enrolled_at) VALUES($1,$2,'active',to_timestamp($3))").bind(a).bind(target).bind(at).execute(&mut *conn).await?;
            ("enroll", "enrolled")
        }
        DeviceOperationFingerprint::Revoke {
            target_device_id,
            actor_device_id: Some(actor),
            method,
            was_primary,
        } => {
            let target = target_device_id.as_uuid();
            let actor = actor.as_uuid();
            let method = reauth(method)?;
            fingerprint.update(b"revoke\0");
            fingerprint.update(target.as_bytes());
            fingerprint.update(actor.as_bytes());
            fingerprint.update(method.as_bytes());
            fingerprint.update([u8::from(was_primary)]);
            let n=sqlx::query("UPDATE app.account_device_registries SET generation=$2,last_event_at=to_timestamp($3),last_operation_id=$4,last_operation_kind='revoke',last_operation_recorded_at=to_timestamp($3),last_operation_resulting_primary_device_id=$5,last_operation_target_device_id=$6,last_operation_from_device_id=NULL,last_operation_actor_device_id=$7,last_operation_enrollment_method=NULL,last_operation_reauth_method=$8,last_operation_transfer_path=NULL,last_operation_was_primary=$9,last_operation_vault_snapshot_id=NULL,last_operation_pending_id=NULL,last_operation_pending_fingerprint_digest=NULL,last_operation_pending_platform_digest=NULL,last_operation_pending_digest_version=NULL,last_operation_snapshot_sequence=NULL,last_operation_begin_operation_id=NULL,last_operation_complete_operation_id=NULL,last_operation_manifest_digest=NULL,last_operation_restore_completed_at=NULL,last_operation_latest_complete_sequence=NULL,last_operation_writing_present=NULL,last_operation_newer_complete_all_unusable=NULL WHERE account_id=$1 AND generation=$10").bind(a).bind(generation).bind(at).bind(op).bind(primary).bind(target).bind(actor).bind(method).bind(was_primary).bind(generation-1).execute(&mut *conn).await?.rows_affected();
            if n != 1 {
                return Err(INVALID);
            }
            let n=sqlx::query("UPDATE app.account_devices SET status='revoked',revoked_at=to_timestamp($3) WHERE account_id=$1 AND device_id=$2 AND status='active'").bind(a).bind(target).bind(at).execute(&mut *conn).await?.rows_affected();
            if n != 1 {
                return Err(INVALID);
            }
            ("revoke", "revoked")
        }
        _ => return Err(INVALID),
    };
    let fingerprint: [u8; 32] = fingerprint.finalize().into();
    let seq: i64 = sqlx::query_scalar(
        "SELECT next_sequence FROM app.account_operation_ledgers WHERE account_id=$1",
    )
    .bind(a)
    .fetch_one(&mut *conn)
    .await?;
    sqlx::query("INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,'device',$5,$6,$7,to_timestamp($8))").bind(a).bind(op).bind(seq).bind(fingerprint.as_slice()).bind(kind).bind(outcome).bind(generation).bind(at).execute(&mut *conn).await?;
    let n=sqlx::query("UPDATE app.account_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE account_id=$1 AND next_sequence=$3 AND entry_count<max_tracked_entries").bind(a).bind(at).bind(seq).execute(conn).await?.rows_affected();
    if n != 1 {
        return Err(INVALID);
    }
    Ok(())
}

/// Record the domain audit effect against the same immutable op. SQL axes
/// for the other audit families are cleared, not retained from the old head.
pub(crate) async fn persist_audit(
    conn: &mut PgConnection,
    registry: &AccountDeviceRegistry,
) -> Result<(), StoreError> {
    let last = registry.last_operation().ok_or(INVALID)?;
    let (kind, actor, target, enrollment, was_primary) = match last.fingerprint {
        DeviceOperationFingerprint::Enroll {
            candidate_device_id,
            method: EnrollmentMethod::PrimaryDeviceApproval,
            approver_device_id: Some(actor),
            ..
        } => (
            "device_enrolled",
            actor.as_uuid(),
            candidate_device_id.as_uuid(),
            Some("trusted_device_approval"),
            None,
        ),
        DeviceOperationFingerprint::Revoke {
            target_device_id,
            actor_device_id: Some(actor),
            was_primary,
            ..
        } => (
            "device_revoked",
            actor.as_uuid(),
            target_device_id.as_uuid(),
            None,
            Some(was_primary),
        ),
        _ => return Err(INVALID),
    };
    let a = registry.account_id().as_uuid();
    let op = last.id.as_uuid();
    let at = last.recorded_at.get();
    let seq:Option<i64>=sqlx::query_scalar("UPDATE app.account_audit_logs SET generation=generation+1,last_sequence=last_sequence+1,last_occurred_at=to_timestamp($3),last_operation_kind='append',last_operation_id=$2,last_operation_recorded_at=to_timestamp($3),last_operation_source_kind='device',last_operation_entry_kind=$4,last_operation_sequence=last_sequence+1,last_operation_actor_kind='account',last_operation_actor_device_id=$5,last_operation_subject_kind='device',last_operation_subject_id=$6,last_operation_otp_purpose=NULL,last_operation_otp_suppressed_burns=NULL,last_operation_otp_attempt_expired=NULL,last_operation_otp_previous_failed_attempts=NULL,last_operation_enrollment_method=$7,last_operation_was_primary=$8,last_operation_transfer_path=NULL,last_operation_cancellation_channel=NULL,last_operation_transfer_channel=NULL,last_operation_failure_cause=NULL,last_operation_purged_count=NULL,last_operation_through_sequence=NULL,last_operation_recovery_purpose=NULL,last_operation_recovery_consecutive_failures=NULL,last_operation_recovery_attempt_expired=NULL,last_operation_recovery_previous_consecutive_failures=NULL,last_operation_recovery_key_version=NULL,last_operation_account_lock_reason=NULL,last_operation_account_lock_authority=NULL WHERE account_id=$1 AND phase='open' AND last_sequence-purged_count<max_tracked_entries AND generation<1000000000 AND last_sequence<1000000000 RETURNING last_sequence").bind(a).bind(op).bind(at).bind(kind).bind(actor).bind(target).bind(enrollment).bind(was_primary).fetch_optional(&mut *conn).await?;
    sqlx::query("INSERT INTO app.account_audit_log_entries(account_id,sequence,source_kind,source_operation_id,kind,actor_kind,actor_device_id,subject_kind,subject_id,enrollment_method,was_primary,occurred_at) VALUES($1,$2,'device',$3,$4,'account',$5,'device',$6,$7,$8,to_timestamp($9))").bind(a).bind(seq.ok_or(INVALID)?).bind(op).bind(kind).bind(actor).bind(target).bind(enrollment).bind(was_primary).bind(at).execute(conn).await?;
    Ok(())
}
