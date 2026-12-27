//! Persist only effects emitted by the locked OTP aggregate call. No public
//! mint or generic audit append; 0025 closed mapping and one transaction.
use duovault_domain::cto_policy::MAX_TRUSTED_DEVICES;
use duovault_domain::ids::{AccountId, DeviceId, EmailIdentityId, OtpVerificationAttemptId};
use duovault_domain::invite::UnixSeconds;
use duovault_domain::notification_delivery::NotificationDeliveryPolicy;
use duovault_domain::otp_passkey_defence::{
    AccountOtpDefence, OtpAuditKind, OtpDefenceEffect, OtpPurpose, OtpRecordedOutcome,
};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::StoreError;
use crate::otp_read::purpose_label;

const INVALID: StoreError = StoreError::InvalidStoredState;

/// Device registry (layer 4), audit head (4b), OTP/closure/email locks (5)
/// have already been acquired. Registry share pins active-device set;
/// current email is resolved from its locked row, not the request. Effects must be in
/// domain order: burn audit immediately followed by matching notification.
pub(crate) async fn write_effects(
    conn: &mut PgConnection,
    defence: &AccountOtpDefence,
    at: UnixSeconds,
    effects: &[OtpDefenceEffect],
) -> Result<(), StoreError> {
    let account = defence.account_id();
    let mut witness = None;
    for effect in effects {
        match effect {
            OtpDefenceEffect::RecordAudit { attempt_id, kind } => {
                if witness.is_some() {
                    return Err(INVALID);
                }
                append_audit(conn, account, *attempt_id, *kind, at).await?;
                if let OtpAuditKind::ChallengeBurned {
                    purpose,
                    suppressed_burns_since_last_witness,
                    ..
                } = *kind
                {
                    witness = Some((*attempt_id, purpose, suppressed_burns_since_last_witness));
                }
            }
            OtpDefenceEffect::NotifyOtpChallengeBurned {
                attempt_id,
                purpose,
                suppressed_burns_since_last_witness,
            } => {
                if witness.take()
                    != Some((*attempt_id, *purpose, *suppressed_burns_since_last_witness))
                {
                    return Err(INVALID);
                }
                enqueue_witness(
                    conn,
                    defence,
                    *attempt_id,
                    *purpose,
                    *suppressed_burns_since_last_witness,
                    at,
                )
                .await?;
            }
        }
    }
    if witness.is_some() {
        return Err(INVALID);
    }
    Ok(())
}

async fn append_audit(
    conn: &mut PgConnection,
    account: AccountId,
    attempt: OtpVerificationAttemptId,
    kind: OtpAuditKind,
    at: UnixSeconds,
) -> Result<(), StoreError> {
    let (label, purpose, suppressed, expired, previous, actor) = match kind {
        OtpAuditKind::ChallengeBurned {
            purpose,
            suppressed_burns_since_last_witness,
            attempt_expired,
        } => (
            "otp_challenge_burned",
            purpose,
            Some(i64::from(suppressed_burns_since_last_witness)),
            Some(attempt_expired),
            None,
            if attempt_expired { "system" } else { "account" },
        ),
        OtpAuditKind::VerifiedAfterFailures {
            purpose,
            previous_failed_attempts,
        } => (
            "otp_verified_after_failures",
            purpose,
            None,
            None,
            Some(i64::from(previous_failed_attempts)),
            "account",
        ),
    };
    // Clear every unrelated previous fingerprint axis, including 0025 additions.
    // Head generation/sequence advances exactly one; schema then validates
    // the appended row against this fingerprint at commit.
    let sequence:Option<i64>=sqlx::query_scalar("UPDATE app.account_audit_logs SET
       generation=generation+1,last_sequence=last_sequence+1,last_occurred_at=to_timestamp($3),
       last_operation_kind='append',last_operation_id=$2,last_operation_recorded_at=to_timestamp($3),
       last_operation_source_kind='otp_attempt',last_operation_entry_kind=$4,last_operation_sequence=last_sequence+1,
       last_operation_actor_kind=$5,last_operation_actor_device_id=NULL,last_operation_subject_kind='none',last_operation_subject_id=NULL,
       last_operation_otp_purpose=$6,last_operation_otp_suppressed_burns=$7,last_operation_otp_attempt_expired=$8,last_operation_otp_previous_failed_attempts=$9,
       last_operation_enrollment_method=NULL,last_operation_was_primary=NULL,last_operation_transfer_path=NULL,last_operation_cancellation_channel=NULL,
       last_operation_transfer_channel=NULL,last_operation_failure_cause=NULL,last_operation_purged_count=NULL,last_operation_through_sequence=NULL,
       last_operation_recovery_purpose=NULL,last_operation_recovery_consecutive_failures=NULL,last_operation_recovery_attempt_expired=NULL,
       last_operation_recovery_previous_consecutive_failures=NULL,last_operation_recovery_key_version=NULL,
       last_operation_account_lock_reason=NULL,last_operation_account_lock_authority=NULL
       WHERE account_id=$1 AND phase='open' AND last_sequence-purged_count<max_tracked_entries
         AND generation<1000000000 AND last_sequence<1000000000 RETURNING last_sequence")
        .bind(account.as_uuid()).bind(attempt.as_uuid()).bind(at.get()).bind(label).bind(actor).bind(purpose_label(purpose)).bind(suppressed).bind(expired).bind(previous)
        .fetch_optional(&mut *conn).await?;
    let sequence = sequence.ok_or(INVALID)?;
    sqlx::query("INSERT INTO app.account_audit_log_entries(account_id,sequence,source_kind,source_operation_id,kind,actor_kind,subject_kind,occurred_at,otp_purpose,otp_suppressed_burns,otp_attempt_expired,otp_previous_failed_attempts)
       VALUES($1,$2,'otp_attempt',$3,$4,$5,'none',to_timestamp($6),$7,$8,$9,$10)")
       .bind(account.as_uuid()).bind(sequence).bind(attempt.as_uuid()).bind(label).bind(actor).bind(at.get()).bind(purpose_label(purpose)).bind(suppressed).bind(expired).bind(previous)
       .execute(conn).await?;
    Ok(())
}

/// Snapshot resolved only from the source account under the canonical locks.
/// This is a closed OTP resolver, not a generic recipient assertion or a
/// resolver for owner/member/former or old/new email roles. In particular,
/// no recipient identity is accepted from an OTP request or from a caller.
struct OtpRecipientSnapshot {
    account: AccountId,
    devices: Vec<DeviceId>,
    current_email: EmailIdentityId,
}

impl OtpRecipientSnapshot {
    // lock_account already holds the registry and email-change share locks.
    // The same transaction owns the source burn and its audit witness.
    async fn resolve(conn: &mut PgConnection, account: AccountId) -> Result<Self, StoreError> {
        let devices: Vec<Uuid> = sqlx::query_scalar(
            "SELECT device_id FROM app.account_devices WHERE account_id=$1 AND status='active' ORDER BY device_id LIMIT $2",
        )
        .bind(account.as_uuid())
        .bind(i64::from(MAX_TRUSTED_DEVICES) + 1)
        .fetch_all(&mut *conn)
        .await?;
        if devices.len() > MAX_TRUSTED_DEVICES as usize {
            return Err(INVALID);
        }
        let devices = devices
            .into_iter()
            .map(|id| DeviceId::from_uuid(id).ok_or(INVALID))
            .collect::<Result<Vec<_>, _>>()?;
        let email: Uuid = sqlx::query_scalar(
            "SELECT current_identity_id FROM app.account_email_changes WHERE account_id=$1",
        )
        .bind(account.as_uuid())
        .fetch_one(conn)
        .await?;
        let current_email = EmailIdentityId::from_uuid(email).ok_or(INVALID)?;
        Ok(Self {
            account,
            devices,
            current_email,
        })
    }
}

async fn enqueue_witness(
    conn: &mut PgConnection,
    defence: &AccountOtpDefence,
    attempt: OtpVerificationAttemptId,
    purpose: OtpPurpose,
    suppressed: u32,
    at: UnixSeconds,
) -> Result<(), StoreError> {
    let snapshot = OtpRecipientSnapshot::resolve(conn, defence.account_id()).await?;
    // Only the currently wired sign-in witness with an exact failed attempt
    // head can produce an eligibility projection. Other source families and
    // overlapping unsupported witness shapes keep their durable audit/queue
    // rows but have no eligibility (fail closed for any future dispatcher).
    let record = defence.to_record();
    let project_email = purpose == OtpPurpose::SignIn
        && record.last_attempt_id == Some(attempt)
        && record.last_attempt_outcome == Some(OtpRecordedOutcome::Failed)
        && record.last_burn_witness_at == Some(at);
    let policy = NotificationDeliveryPolicy::cto();
    for (kind, device, email) in snapshot
        .devices
        .into_iter()
        .map(|d| ("push_device", Some(d.as_uuid()), None))
        .chain(std::iter::once((
            "email_identity",
            None,
            Some(snapshot.current_email.as_uuid()),
        )))
    {
        // Priority/security and recipient eligibility class derive from kind
        // at claim; 0025 genesis carries pending state, exact recipient/context.
        let delivery_id = Uuid::new_v4();
        sqlx::query("INSERT INTO app.notification_deliveries(delivery_id,source_kind,source_operation_id,kind_otp_purpose,kind_otp_suppressed_burns,
          recipient_kind,recipient_account_id,recipient_device_id,recipient_identity_id,context_kind,context_account_id,
          policy_max_attempts,policy_initial_backoff_seconds,policy_max_backoff_seconds,policy_jitter_percent,policy_claim_ttl_seconds,policy_max_delivery_age_seconds,policy_terminal_retention_seconds,
          occurred_at,created_at,state_kind,attempt_count,next_attempt_at,generation)
          VALUES($1,'otp_attempt',$2,$3,$4,$5,$6,$7,$8,'account',$6,$9,$10,$11,$12,$13,$14,$15,to_timestamp($16),to_timestamp($16),'pending',0,to_timestamp($16),1)")
          .bind(delivery_id).bind(attempt.as_uuid()).bind(purpose_label(purpose)).bind(i64::from(suppressed)).bind(kind).bind(snapshot.account.as_uuid()).bind(device).bind(email)
          .bind(i64::from(policy.max_attempts)).bind(policy.initial_backoff_seconds).bind(policy.max_backoff_seconds).bind(i64::from(policy.jitter_percent)).bind(policy.claim_ttl_seconds).bind(policy.max_delivery_age_seconds).bind(policy.terminal_retention_seconds).bind(at.get())
          .execute(&mut *conn).await?;
        if project_email && email.is_some() {
            // The SQL guard independently checks same-transaction parent,
            // burn head, immutable attempt ref, audit and current source.
            sqlx::query("INSERT INTO app.notification_eligibility(delivery_id,eligible,version) VALUES($1,true,1)")
                .bind(delivery_id)
                .execute(&mut *conn)
                .await?;
        }
    }
    Ok(())
}
