//! Ghi đầu sổ OTP và ref trong thứ tự 0022, trước hàng yêu cầu 0033.
//! Chưa có đường so mã. 7b từ chối mọi mutation có hiệu ứng audit/thông
//! báo cho tới khi 7c nối chúng cùng giao dịch; không mở route.
use duovault_domain::ids::{AccountId, EmailIdentityId, OtpChallengeId, OtpVerificationAttemptId};
use duovault_domain::invite::UnixSeconds;
use duovault_domain::otp_passkey_defence::{
    AccountOtpDefence, OtpDefenceEffect, OtpIssueOutcome, OtpPurpose, OtpRecordedOutcome,
};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::otp_read::{self, purpose_label};
use crate::{OtpLoginBinding, StoreError, StoreTransaction};

const INVALID: StoreError = StoreError::InvalidStoredState;

/// Hai thẻ đã tính ở tầng gọi, không chứa mã/email rõ, không Debug.
pub struct OtpRequestTags<'a> {
    request: &'a [u8; 32],
    code: &'a [u8; 32],
    key_version: i32,
}
impl<'a> OtpRequestTags<'a> {
    #[must_use]
    pub const fn new(request: &'a [u8; 32], code: &'a [u8; 32], key_version: i32) -> Self {
        Self {
            request,
            code,
            key_version,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OtpIssueWriteOutcome {
    Issued,
    NotIssued,
}
struct LockedAccount {
    defence: Option<AccountOtpDefence>,
    now: UnixSeconds,
}

// Combined canonical order: prior audit head, account lock, OTP head,
// closure head, email change row (0022 + 0015). Same-account exclusive
// account_locks lock serializes all sign-in writers, including lazy genesis.
async fn lock_account(
    conn: &mut PgConnection,
    account: AccountId,
    identity: EmailIdentityId,
) -> Result<Option<LockedAccount>, StoreError> {
    let _audit: Option<Uuid> = sqlx::query_scalar(
        "SELECT account_id FROM app.account_audit_logs WHERE account_id=$1 FOR UPDATE",
    )
    .bind(account.as_uuid())
    .fetch_optional(&mut *conn)
    .await?;
    let lock: Option<String> = sqlx::query_scalar(
        "SELECT state_kind FROM app.account_locks WHERE account_id=$1 FOR UPDATE",
    )
    .bind(account.as_uuid())
    .fetch_optional(&mut *conn)
    .await?;
    if lock.as_deref() != Some("unlocked") {
        return Ok(None);
    }
    let defence = otp_read::read_locked_defence(conn, account).await?;
    let closure: Option<String> = sqlx::query_scalar(
        "SELECT state_kind FROM app.account_closures WHERE account_id=$1 FOR SHARE",
    )
    .bind(account.as_uuid())
    .fetch_optional(&mut *conn)
    .await?;
    if closure.as_deref() != Some("active") {
        return Ok(None);
    }
    let current: Option<Uuid> = sqlx::query_scalar(
        "SELECT current_identity_id FROM app.account_email_changes WHERE account_id=$1 FOR SHARE",
    )
    .bind(account.as_uuid())
    .fetch_optional(&mut *conn)
    .await?;
    if current != Some(identity.as_uuid()) {
        return Ok(None);
    }
    let now = db_now(conn).await?;
    Ok(Some(LockedAccount { defence, now }))
}

async fn db_now(conn: &mut PgConnection) -> Result<UnixSeconds, StoreError> {
    Ok(UnixSeconds::new(
        sqlx::query_scalar(
            "SELECT extract(epoch FROM date_trunc('second',clock_timestamp()))::bigint",
        )
        .fetch_one(conn)
        .await?,
    ))
}

async fn create_defence(
    conn: &mut PgConnection,
    account: AccountId,
    now: UnixSeconds,
) -> Result<AccountOtpDefence, StoreError> {
    sqlx::query("INSERT INTO app.account_otp_defences(account_id,suppressed_burns,last_event_at,generation) VALUES ($1,0,to_timestamp($2),1)")
        .bind(account.as_uuid()).bind(now.get()).execute(conn).await?;
    Ok(AccountOtpDefence::genesis(account, now))
}

fn reject_effects(effects: &[OtpDefenceEffect]) -> Result<(), StoreError> {
    if effects.is_empty() {
        Ok(())
    } else {
        Err(StoreError::OtpEffectsPending)
    }
}

#[derive(Clone, Copy)]
enum Mutation {
    Observe,
    Issue {
        challenge: OtpChallengeId,
        identity: EmailIdentityId,
    },
}
impl Mutation {
    fn label_and_id(self) -> (&'static str, Option<Uuid>) {
        match self {
            Self::Observe => ("time_observed", None),
            Self::Issue { challenge, .. } => ("challenge_issued", Some(challenge.as_uuid())),
        }
    }
}

async fn persist_transition(
    conn: &mut PgConnection,
    previous: u64,
    defence: &AccountOtpDefence,
    mutation: Mutation,
) -> Result<(), StoreError> {
    let mut record = defence.to_record();
    if record.generation == previous {
        return Ok(());
    }
    if previous.checked_add(1) != Some(record.generation) {
        return Err(INVALID);
    }
    let mut challenge_ids = [None; 5];
    let mut identities = [None; 5];
    let mut issued = [None; 5];
    let mut expires = [None; 5];
    let mut failures = [None; 5];
    let mut attempts = [None; 5];
    let mut begun = [None; 5];
    for challenge in &record.challenges {
        let i = OtpPurpose::ALL
            .iter()
            .position(|p| *p == challenge.purpose)
            .ok_or(INVALID)?;
        if challenge_ids[i].is_some() {
            return Err(INVALID);
        }
        challenge_ids[i] = Some(challenge.challenge_id.as_uuid());
        identities[i] = Some(challenge.email_identity.as_uuid());
        issued[i] = Some(challenge.issued_at.get());
        expires[i] = Some(challenge.expires_at.get());
        failures[i] = Some(i64::from(challenge.failed_attempts));
        attempts[i] = challenge
            .in_flight_attempt_id
            .map(OtpVerificationAttemptId::as_uuid);
        begun[i] = challenge.in_flight_begun_at.map(UnixSeconds::get);
    }
    if record.issues.len() > 5 {
        return Err(INVALID);
    }
    // 0022 canonical storage tie-breaks same-second issues by purpose/id.
    record.issues.sort_by_key(|issue| {
        (
            issue.issued_at.get(),
            OtpPurpose::ALL.iter().position(|p| *p == issue.purpose),
            issue.email_identity.as_uuid(),
        )
    });
    let mut issue_purposes = [None; 5];
    let mut issue_ids = [None; 5];
    let mut issue_times = [None; 5];
    for (i, issue) in record.issues.iter().enumerate() {
        issue_purposes[i] = Some(purpose_label(issue.purpose));
        issue_ids[i] = Some(issue.email_identity.as_uuid());
        issue_times[i] = Some(issue.issued_at.get());
    }
    let outcome = record.last_attempt_outcome.map(|outcome| match outcome {
        OtpRecordedOutcome::Verified => "verified",
        OtpRecordedOutcome::Failed => "failed",
    });
    let (kind, id) = mutation.label_and_id();
    let generation = i64::try_from(record.generation).map_err(|_| INVALID)?;
    let affected = sqlx::query(include_str!("otp_write.sql"))
        .bind(record.account_id.as_uuid())
        .bind(i64::try_from(previous).map_err(|_| INVALID)?)
        .bind(&challenge_ids[..])
        .bind(&identities[..])
        .bind(&issued[..])
        .bind(&expires[..])
        .bind(&failures[..])
        .bind(&attempts[..])
        .bind(&begun[..])
        .bind(&issue_purposes[..])
        .bind(&issue_ids[..])
        .bind(&issue_times[..])
        .bind(
            record
                .last_terminal_challenge_id
                .map(OtpChallengeId::as_uuid),
        )
        .bind(
            record
                .last_attempt_id
                .map(OtpVerificationAttemptId::as_uuid),
        )
        .bind(
            record
                .last_attempt_challenge_id
                .map(OtpChallengeId::as_uuid),
        )
        .bind(outcome)
        .bind(record.last_burn_witness_at.map(UnixSeconds::get))
        .bind(i64::from(record.suppressed_burns))
        .bind(record.last_event_at.get())
        .bind(generation)
        .bind(kind)
        .bind(id)
        .execute(&mut *conn)
        .await?
        .rows_affected();
    if affected != 1 {
        return Err(INVALID);
    }
    // Reference immediately follows its own CAS, never after the next CAS.
    if let Mutation::Issue {
        challenge,
        identity,
    } = mutation
    {
        sqlx::query("INSERT INTO app.account_otp_defence_refs(account_id,identifier,identifier_kind,purpose,email_identity_id,recorded_at,resulting_generation) VALUES($1,$2,'challenge','sign_in',$3,to_timestamp($4),$5)")
            .bind(record.account_id.as_uuid()).bind(challenge.as_uuid()).bind(identity.as_uuid()).bind(record.last_event_at.get()).bind(generation).execute(conn).await?;
    }
    Ok(())
}

async fn insert_request(
    conn: &mut PgConnection,
    tags: OtpRequestTags<'_>,
    binding: Option<OtpLoginBinding>,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    sqlx::query("INSERT INTO app.otp_login_requests(request_tag,account_id,challenge_id,email_identity_id,code_tag,tag_key_version,created_at,expires_at) VALUES($1,$2,$3,$4,$5,$6,to_timestamp($7::bigint),to_timestamp($7::bigint+600))")
        .bind(tags.request.as_slice()).bind(binding.map(|b|b.account_id.as_uuid())).bind(binding.map(|b|b.challenge_id.as_uuid())).bind(binding.map(|b|b.email_identity_id.as_uuid())).bind(tags.code.as_slice()).bind(tags.key_version).bind(now.get()).execute(conn).await?;
    Ok(())
}

impl StoreTransaction {
    /// Ghi yêu cầu giả, không có binding/authority. Caller chỉ gọi sau
    /// giao dịch đếm tần suất đã commit (L1), chưa có route.
    /// # Errors
    /// Lỗi PG poison giao dịch.
    pub async fn insert_decoy_otp_request(
        &mut self,
        tags: OtpRequestTags<'_>,
    ) -> Result<(), StoreError> {
        self.run(async |conn| {
            let now = db_now(conn).await?;
            insert_request(conn, tags, None, now).await
        })
        .await
    }

    /// Ghi đúng một phát hành SignIn, head/ref trước yêu cầu thật.
    /// Caller chỉ gọi sau rate-limit commit và lookup; quyền đọc lại dưới khóa.
    /// Không gửi mail và chưa có route. Hiệu ứng chưa nối sẽ poison giao dịch.
    /// # Errors
    /// Lỗi PG/record hoặc hiệu ứng pending; không commit một phần.
    pub async fn issue_sign_in_otp(
        &mut self,
        account: AccountId,
        identity: EmailIdentityId,
        challenge: OtpChallengeId,
        tags: OtpRequestTags<'_>,
    ) -> Result<OtpIssueWriteOutcome, StoreError> {
        self.run(async |conn| {
            let Some(locked) = lock_account(conn, account, identity).await? else {
                return Ok(OtpIssueWriteOutcome::NotIssued);
            };
            let now = locked.now;
            let mut defence = match locked.defence {
                Some(d) => d,
                None => create_defence(conn, account, now).await?,
            };
            let previous = defence.generation();
            let outcome = defence.issue(challenge, OtpPurpose::SignIn, identity, now);
            reject_effects(outcome.effects())?;
            let issued = matches!(outcome, OtpIssueOutcome::Issued { .. });
            persist_transition(
                conn,
                previous,
                &defence,
                if issued {
                    Mutation::Issue {
                        challenge,
                        identity,
                    }
                } else {
                    Mutation::Observe
                },
            )
            .await?;
            if issued {
                insert_request(
                    conn,
                    tags,
                    Some(OtpLoginBinding {
                        account_id: account,
                        challenge_id: challenge,
                        email_identity_id: identity,
                    }),
                    now,
                )
                .await?;
            }
            Ok(if issued {
                OtpIssueWriteOutcome::Issued
            } else {
                OtpIssueWriteOutcome::NotIssued
            })
        })
        .await
    }
}
