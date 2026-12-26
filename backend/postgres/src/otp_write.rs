//! Ghi đầu sổ OTP và ref trong thứ tự 0022, trước hàng yêu cầu 0033.
//! Tx1 commit admission trước khi Tx2 so mã; hiệu ứng ghi cùng giao dịch.
//! Không cấp phiên hoặc mở route (caller L6 ghi phiên trong Tx2).
use duovault_domain::ids::{AccountId, EmailIdentityId, OtpChallengeId, OtpVerificationAttemptId};
use duovault_domain::invite::UnixSeconds;
use duovault_domain::otp_passkey_defence::{
    AccountOtpDefence, OtpBeginOutcome, OtpIssueOutcome, OtpPurpose, OtpRecordOutcome,
    OtpRecordedOutcome, OtpVerificationOutcome, VerifiedOtpAssertion,
};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::otp_effects::write_effects;
use crate::otp_read::{self, purpose_label};
use crate::{OtpLoginBinding, PgStore, StoreError, StoreTransaction};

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
#[must_use]
pub enum OtpVerificationWriteOutcome {
    Verified { assertion: VerifiedOtpAssertion },
    Failed,
    NotAvailable,
}

/// Ticket non-Clone từ Tx1 đã commit; không chứa mã/thẻ mã và
/// không tự cấp quyền/phiên. Tx2 vẫn phải đọc lại binding và admission.
pub struct OtpAdmissionTicket {
    request_tag: [u8; 32],
    binding: OtpLoginBinding,
    attempt: OtpVerificationAttemptId,
    admission_expires_at: UnixSeconds,
}
impl OtpAdmissionTicket {
    #[must_use]
    pub const fn attempt_id(&self) -> OtpVerificationAttemptId {
        self.attempt
    }
    #[must_use]
    pub const fn expires_at(&self) -> UnixSeconds {
        self.admission_expires_at
    }
}

struct LockedAccount {
    audit_available: bool,
    defence: Option<AccountOtpDefence>,
    now: UnixSeconds,
}

// Combined canonical order: device registry, audit head, account lock, OTP head,
// closure head, email change row (0022 + 0015). Same-account exclusive
// account_locks lock serializes all sign-in writers, including lazy genesis.
async fn lock_account(
    conn: &mut PgConnection,
    account: AccountId,
    identity: EmailIdentityId,
) -> Result<Option<LockedAccount>, StoreError> {
    // Bound for exact admitted sign-in over both calls before TTL 30s:
    // at most one burn witness per account/24h, plus one success-after-failure
    // entry. Reserve two slots conservatively, including other purpose slots.
    // A later concurrent append can still exhaust headroom: Tx2 rolls back,
    // leaving durable in-flight; never compare before confirmed Tx1 commit.
    let registry: Option<Uuid> = sqlx::query_scalar(
        "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR SHARE",
    )
    .bind(account.as_uuid())
    .fetch_optional(&mut *conn)
    .await?;
    if registry.is_none() {
        return Ok(None);
    }
    let audit: Option<bool> = sqlx::query_scalar(
        "SELECT phase='open' AND max_tracked_entries-(last_sequence-purged_count)>=2
        AND generation<=999999998 AND last_sequence<=999999998
        AND last_occurred_at<=date_trunc('second',clock_timestamp())
        AND last_operation_recorded_at<=date_trunc('second',clock_timestamp())
        FROM app.account_audit_logs WHERE account_id=$1 FOR UPDATE",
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
    Ok(Some(LockedAccount {
        audit_available: audit == Some(true),
        defence,
        now,
    }))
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

#[derive(Clone, Copy)]
enum Mutation {
    Observe,
    Issue {
        challenge: OtpChallengeId,
        identity: EmailIdentityId,
    },
    Begin {
        challenge: OtpChallengeId,
        identity: EmailIdentityId,
        attempt: OtpVerificationAttemptId,
    },
    Failed(OtpVerificationAttemptId),
    Verified(OtpVerificationAttemptId),
}
impl Mutation {
    fn label_and_id(self) -> (&'static str, Option<Uuid>) {
        match self {
            Self::Observe => ("time_observed", None),
            Self::Issue { challenge, .. } => ("challenge_issued", Some(challenge.as_uuid())),
            Self::Begin { attempt, .. } => ("verification_begun", Some(attempt.as_uuid())),
            Self::Failed(attempt) => ("outcome_failed", Some(attempt.as_uuid())),
            Self::Verified(attempt) => ("outcome_verified", Some(attempt.as_uuid())),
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
    let reference = match mutation {
        Mutation::Issue {
            challenge,
            identity,
        } => Some((challenge.as_uuid(), "challenge", identity, None)),
        Mutation::Begin {
            challenge,
            identity,
            attempt,
        } => Some((
            attempt.as_uuid(),
            "attempt",
            identity,
            Some(challenge.as_uuid()),
        )),
        Mutation::Observe | Mutation::Failed(_) | Mutation::Verified(_) => None,
    };
    if let Some((identifier, kind, identity, challenge)) = reference {
        sqlx::query("INSERT INTO app.account_otp_defence_refs(account_id,identifier,identifier_kind,purpose,email_identity_id,challenge_id,recorded_at,resulting_generation) VALUES($1,$2,$3,'sign_in',$4,$5,to_timestamp($6),$7)")
            .bind(record.account_id.as_uuid()).bind(identifier).bind(kind).bind(identity.as_uuid()).bind(challenge).bind(record.last_event_at.get()).bind(generation).execute(conn).await?;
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
            write_effects(
                conn,
                account,
                identity,
                defence.to_record().last_event_at,
                outcome.effects(),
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

    /// Tx2 must be committed by caller with session insertion (L6) only for
    /// `Verified`. Comparator receives opaque stored tag/version once, under
    /// locks, after confirmed Tx1 commit. Any error poisons Tx2; admission
    /// remains durable and expires as a failed attempt. No secrets logged.
    /// # Errors
    /// Lỗi PG/record/comparator/effect; transaction is poisoned.
    pub async fn complete_otp_login(
        &mut self,
        ticket: OtpAdmissionTicket,
        compare: impl FnOnce(&[u8; 32], i32) -> Result<bool, StoreError> + Send,
    ) -> Result<OtpVerificationWriteOutcome, StoreError> {
        self.run(async |conn| {
            let Some(request) = otp_read::read_request(conn, &ticket.request_tag).await? else {
                return Ok(OtpVerificationWriteOutcome::NotAvailable);
            };
            let binding = ticket.binding;
            let attempt = ticket.attempt;
            if request.binding() != Some(binding) {
                return Ok(OtpVerificationWriteOutcome::NotAvailable);
            }
            let Some(locked) =
                lock_account(conn, binding.account_id, binding.email_identity_id).await?
            else {
                return Ok(OtpVerificationWriteOutcome::NotAvailable);
            };
            if !locked.audit_available {
                return Err(StoreError::OtpAuditUnavailable);
            }
            let now = locked.now;
            let Some(mut defence) = locked.defence else {
                return Err(INVALID);
            };
            let record = defence.to_record();
            let Some(challenge) = record
                .challenges
                .iter()
                .find(|c| c.challenge_id == binding.challenge_id)
            else {
                return Ok(OtpVerificationWriteOutcome::NotAvailable);
            };
            if challenge.purpose != OtpPurpose::SignIn
                || challenge.email_identity != binding.email_identity_id
                || challenge.issued_at != request.created_at()
                || challenge.expires_at != request.expires_at()
                || challenge.in_flight_attempt_id != Some(attempt)
            {
                return Ok(OtpVerificationWriteOutcome::NotAvailable);
            }
            let begun = challenge.in_flight_begun_at.ok_or(INVALID)?;
            let expected_expiry = begun
                .get()
                .checked_add(duovault_domain::cto_policy::OTP_VERIFICATION_ADMISSION_TTL_SECS)
                .ok_or(INVALID)?
                .min(challenge.expires_at.get());
            if expected_expiry != ticket.admission_expires_at.get()
                || now < record.last_event_at
                || now < begun
            {
                return Ok(OtpVerificationWriteOutcome::NotAvailable);
            }
            let stale = now >= ticket.admission_expires_at;
            // Expired admissions are observed fail-closed, never compared.
            let matched = if stale {
                false
            } else {
                compare(request.code_tag(), request.tag_key_version())?
            };
            let previous = defence.generation();
            let outcome = defence.record_outcome(
                binding.challenge_id,
                attempt,
                if matched {
                    OtpVerificationOutcome::CodeMatched
                } else {
                    OtpVerificationOutcome::CodeRejected
                },
                now,
            );
            persist_transition(
                conn,
                previous,
                &defence,
                match &outcome {
                    OtpRecordOutcome::Failed { .. } => Mutation::Failed(attempt),
                    OtpRecordOutcome::Verified { .. } => Mutation::Verified(attempt),
                    _ => Mutation::Observe,
                },
            )
            .await?;
            write_effects(
                conn,
                binding.account_id,
                binding.email_identity_id,
                defence.to_record().last_event_at,
                outcome.effects(),
            )
            .await?;
            Ok(match outcome {
                OtpRecordOutcome::Verified { assertion, .. } => {
                    OtpVerificationWriteOutcome::Verified { assertion }
                }
                OtpRecordOutcome::Failed { .. } => OtpVerificationWriteOutcome::Failed,
                _ => OtpVerificationWriteOutcome::NotAvailable,
            })
        })
        .await
    }
}
impl PgStore {
    /// Own Tx1. Fresh server attempt, audit preflight and admission commit
    /// before giving caller ticket. Unknown commit returns error, no ticket.
    /// Caller must already have committed rate-limit transaction (L1).
    /// No comparison or route in Tx1.
    /// # Errors
    /// Lỗi PG/record/effect hoặc commit không chắc chắn.
    pub async fn begin_otp_login_attempt(
        &self,
        request_tag: &[u8; 32],
    ) -> Result<Option<OtpAdmissionTicket>, StoreError> {
        let mut tx = self.begin().await?;
        let outcome = tx
            .run(async |conn| {
                let Some(request) = otp_read::read_request(conn, request_tag).await? else {
                    return Ok(None);
                };
                let Some(binding) = request.binding() else {
                    return Ok(None);
                };
                let Some(locked) =
                    lock_account(conn, binding.account_id, binding.email_identity_id).await?
                else {
                    return Ok(None);
                };
                if !locked.audit_available {
                    return Ok(None);
                }
                let now = locked.now;
                let Some(mut defence) = locked.defence else {
                    return Err(INVALID);
                };
                // 0033 FK alone does not prove request timestamps/purpose equal
                // the live challenge; reject malformed binding before admission.
                if let Some(challenge) = defence
                    .to_record()
                    .challenges
                    .iter()
                    .find(|c| c.challenge_id == binding.challenge_id)
                    && (challenge.purpose != OtpPurpose::SignIn
                        || challenge.email_identity != binding.email_identity_id
                        || challenge.issued_at != request.created_at()
                        || challenge.expires_at != request.expires_at())
                {
                    return Err(INVALID);
                }
                let attempt = OtpVerificationAttemptId::new();
                let previous = defence.generation();
                let began = defence.begin_verification(
                    binding.challenge_id,
                    attempt,
                    OtpPurpose::SignIn,
                    binding.email_identity_id,
                    now,
                );
                let admission_expires_at = match &began {
                    OtpBeginOutcome::Admitted { admission, .. } => {
                        Some(admission.admission_expires_at())
                    }
                    _ => None,
                };
                persist_transition(
                    conn,
                    previous,
                    &defence,
                    if admission_expires_at.is_some() {
                        Mutation::Begin {
                            challenge: binding.challenge_id,
                            identity: binding.email_identity_id,
                            attempt,
                        }
                    } else {
                        Mutation::Observe
                    },
                )
                .await?;
                write_effects(
                    conn,
                    binding.account_id,
                    binding.email_identity_id,
                    defence.to_record().last_event_at,
                    began.effects(),
                )
                .await?;
                Ok(
                    admission_expires_at.map(|admission_expires_at| OtpAdmissionTicket {
                        request_tag: *request_tag,
                        binding,
                        attempt,
                        admission_expires_at,
                    }),
                )
            })
            .await?;
        tx.commit().await?;
        Ok(outcome)
    }
}
