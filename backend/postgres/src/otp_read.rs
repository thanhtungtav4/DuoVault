//! Đọc kho OTP (0022/0033) dưới giao dịch caller, không mint mã/thẻ.
use std::fmt;

use duovault_domain::ids::{AccountId, EmailIdentityId, OtpChallengeId, OtpVerificationAttemptId};
use duovault_domain::invite::UnixSeconds;
use duovault_domain::otp_passkey_defence::{
    AccountOtpDefence, AccountOtpDefenceRecord, OtpChallengeRecord, OtpIssueRecord, OtpPurpose,
    OtpRecordedOutcome,
};
use sqlx::{PgConnection, Row, postgres::PgRow};
use uuid::Uuid;

use crate::{StoreError, StoreTransaction};

/// Binding bất biến của yêu cầu thật; hàng giả không có binding.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OtpLoginBinding {
    pub account_id: AccountId,
    pub challenge_id: OtpChallengeId,
    pub email_identity_id: EmailIdentityId,
}

/// Candidate from the current email identity join, NOT an authenticated
/// assertion. Never use it to mint a scope/session; issuance must recheck
/// the same pair under account locks. No Debug or caller constructor.
pub struct LoginEmailCandidate {
    account_id: AccountId,
    email_identity_id: EmailIdentityId,
}

impl LoginEmailCandidate {
    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn email_identity_id(&self) -> EmailIdentityId {
        self.email_identity_id
    }
}

/// Chỉ có thẻ opaque của mã; không có email/mã rõ.
pub struct StoredOtpLoginRequest {
    binding: Option<OtpLoginBinding>,
    code_tag: [u8; 32],
    tag_key_version: i32,
    created_at: UnixSeconds,
    expires_at: UnixSeconds,
}

impl fmt::Debug for StoredOtpLoginRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StoredOtpLoginRequest(..)")
    }
}

impl StoredOtpLoginRequest {
    #[must_use]
    pub const fn binding(&self) -> Option<OtpLoginBinding> {
        self.binding
    }
    #[must_use]
    pub const fn code_tag(&self) -> &[u8; 32] {
        &self.code_tag
    }
    #[must_use]
    pub const fn tag_key_version(&self) -> i32 {
        self.tag_key_version
    }
    #[must_use]
    pub const fn created_at(&self) -> UnixSeconds {
        self.created_at
    }
    #[must_use]
    pub const fn expires_at(&self) -> UnixSeconds {
        self.expires_at
    }
}

const INVALID: StoreError = StoreError::InvalidStoredState;

pub(crate) const fn purpose_label(purpose: OtpPurpose) -> &'static str {
    match purpose {
        OtpPurpose::SignIn => "sign_in",
        OtpPurpose::AccountCreation => "account_creation",
        OtpPurpose::OldEmailForChange => "old_email_for_change",
        OtpPurpose::NewEmailForChange => "new_email_for_change",
        OtpPurpose::DefensiveOldEmail => "defensive_old_email",
    }
}

fn purpose_from_label(value: &str) -> Result<OtpPurpose, StoreError> {
    OtpPurpose::ALL
        .into_iter()
        .find(|purpose| purpose_label(*purpose) == value)
        .ok_or(INVALID)
}

fn optional_id<T>(
    raw: Option<Uuid>,
    convert: impl FnOnce(Uuid) -> Option<T>,
) -> Result<Option<T>, StoreError> {
    raw.map(|value| convert(value).ok_or(INVALID)).transpose()
}

fn required_id<T>(raw: Uuid, convert: impl FnOnce(Uuid) -> Option<T>) -> Result<T, StoreError> {
    convert(raw).ok_or(INVALID)
}

fn optional_time(raw: Option<i64>) -> Option<UnixSeconds> {
    raw.map(UnixSeconds::new)
}

fn fixed<T>(values: Vec<Option<T>>) -> Result<[Option<T>; 5], StoreError> {
    values.try_into().map_err(|_| INVALID)
}

fn decode_defence(row: &PgRow, account_id: AccountId) -> Result<AccountOtpDefence, StoreError> {
    let challenges: [Option<Uuid>; 5] = fixed(row.try_get("challenges")?)?;
    let identities: [Option<Uuid>; 5] = fixed(row.try_get("identities")?)?;
    let issued: [Option<i64>; 5] = fixed(row.try_get("issued")?)?;
    let expires: [Option<i64>; 5] = fixed(row.try_get("expires")?)?;
    let failures: [Option<i64>; 5] = fixed(row.try_get("failures")?)?;
    let attempts: [Option<Uuid>; 5] = fixed(row.try_get("attempts")?)?;
    let begun: [Option<i64>; 5] = fixed(row.try_get("begun")?)?;
    let mut slots = Vec::new();
    for (i, purpose) in OtpPurpose::ALL.into_iter().enumerate() {
        match (
            challenges[i],
            identities[i],
            issued[i],
            expires[i],
            failures[i],
        ) {
            (None, None, None, None, None) if attempts[i].is_none() && begun[i].is_none() => {}
            (Some(challenge), Some(identity), Some(issued), Some(expires), Some(failures)) => {
                slots.push(OtpChallengeRecord {
                    challenge_id: required_id(challenge, OtpChallengeId::from_uuid)?,
                    purpose,
                    email_identity: required_id(identity, EmailIdentityId::from_uuid)?,
                    issued_at: UnixSeconds::new(issued),
                    expires_at: UnixSeconds::new(expires),
                    failed_attempts: u32::try_from(failures).map_err(|_| INVALID)?,
                    in_flight_attempt_id: optional_id(
                        attempts[i],
                        OtpVerificationAttemptId::from_uuid,
                    )?,
                    in_flight_begun_at: optional_time(begun[i]),
                });
            }
            _ => return Err(INVALID),
        }
    }
    let purposes: [Option<String>; 5] = fixed(row.try_get("issue_purposes")?)?;
    let identities: [Option<Uuid>; 5] = fixed(row.try_get("issue_identities")?)?;
    let times: [Option<i64>; 5] = fixed(row.try_get("issue_times")?)?;
    let mut issues = Vec::new();
    let mut ended = false;
    for ((purpose, identity), time) in purposes.into_iter().zip(identities).zip(times) {
        match (purpose, identity, time) {
            (None, None, None) => ended = true,
            (Some(purpose), Some(identity), Some(time)) if !ended => issues.push(OtpIssueRecord {
                purpose: purpose_from_label(&purpose)?,
                email_identity: required_id(identity, EmailIdentityId::from_uuid)?,
                issued_at: UnixSeconds::new(time),
            }),
            _ => return Err(INVALID),
        }
    }
    let last_outcome: Option<String> = row.try_get("last_attempt_outcome")?;
    let record = AccountOtpDefenceRecord {
        account_id: required_id(row.try_get("account_id")?, AccountId::from_uuid)?,
        challenges: slots,
        issues,
        last_terminal_challenge_id: optional_id(
            row.try_get("last_terminal_challenge_id")?,
            OtpChallengeId::from_uuid,
        )?,
        last_attempt_id: optional_id(
            row.try_get("last_attempt_id")?,
            OtpVerificationAttemptId::from_uuid,
        )?,
        last_attempt_challenge_id: optional_id(
            row.try_get("last_attempt_challenge_id")?,
            OtpChallengeId::from_uuid,
        )?,
        last_attempt_outcome: match last_outcome.as_deref() {
            None => None,
            Some("verified") => Some(OtpRecordedOutcome::Verified),
            Some("failed") => Some(OtpRecordedOutcome::Failed),
            Some(_) => return Err(INVALID),
        },
        last_burn_witness_at: optional_time(row.try_get("witness")?),
        suppressed_burns: u32::try_from(row.try_get::<i64, _>("suppressed_burns")?)
            .map_err(|_| INVALID)?,
        last_event_at: UnixSeconds::new(row.try_get("event")?),
        generation: u64::try_from(row.try_get::<i64, _>("generation")?).map_err(|_| INVALID)?,
    };
    AccountOtpDefence::rehydrate(record, account_id).map_err(|_| INVALID)
}

pub(crate) async fn read_locked_defence(
    conn: &mut PgConnection,
    account_id: AccountId,
) -> Result<Option<AccountOtpDefence>, StoreError> {
    let row = sqlx::query(include_str!("otp_read.sql"))
        .bind(account_id.as_uuid())
        .fetch_optional(conn)
        .await?;
    row.as_ref()
        .map(|row| decode_defence(row, account_id))
        .transpose()
}

impl StoreTransaction {
    /// Resolve a version-1 email lookup tag to the account's current identity
    /// (0033 + 0012), after the caller's rate admission has committed.
    /// An orphan or former identity cannot match. No plaintext email, and no
    /// row locks here: issue_sign_in_otp must check current authority under
    /// its canonical account-lock sequence, including lock/closure state.
    /// # Errors
    /// Invalid stored identity or DB error poisons this transaction.
    pub async fn lookup_login_email(
        &mut self,
        lookup_tag: &[u8; 32],
    ) -> Result<Option<LoginEmailCandidate>, StoreError> {
        self.run(async |conn| {
            let row = sqlx::query_as::<_, (Uuid, Uuid)>(
                "SELECT a.account_id,e.identity_id FROM app.email_identities e
                 JOIN app.account_email_changes a ON a.current_identity_id=e.identity_id
                 WHERE e.tag_key_version=1 AND e.lookup_tag=$1",
            )
            .bind(lookup_tag.as_slice())
            .fetch_optional(conn)
            .await?;
            row.map(|(account, identity)| {
                Ok(LoginEmailCandidate {
                    account_id: required_id(account, AccountId::from_uuid)?,
                    email_identity_id: required_id(identity, EmailIdentityId::from_uuid)?,
                })
            })
            .transpose()
        })
        .await
    }

    /// Đọc và khóa đầu sổ OTP hiện có. Caller bundle lấy khóa tầng
    /// trước/đầu sổ khóa tài khoản **trước** thao tác này (0022).
    /// `None` là thiếu hàng, không tự dựng trạng thái rỗng.
    /// # Errors
    /// Lỗi kho hoặc bản ghi không hợp lệ; giao dịch bị poison.
    pub async fn lock_otp_defence(
        &mut self,
        account_id: AccountId,
    ) -> Result<Option<AccountOtpDefence>, StoreError> {
        self.run(async |conn| read_locked_defence(conn, account_id).await)
            .await
    }

    /// Đọc yêu cầu bất biến; cố ý không khóa hàng vì app không có
    /// UPDATE trên bảng này. Caller kiểm binding/độ tươi cùng đầu sổ
    /// OTP trong giao dịch; tồn tại hàng không phải quyền xác thực.
    /// # Errors
    /// Lỗi kho hoặc bản ghi không hợp lệ; giao dịch bị poison.
    pub async fn read_otp_login_request(
        &mut self,
        request_tag: &[u8; 32],
    ) -> Result<Option<StoredOtpLoginRequest>, StoreError> {
        self.run(async |conn| read_request(conn, request_tag).await)
            .await
    }
}

pub(crate) async fn read_request(
    conn: &mut sqlx::PgConnection,
    request_tag: &[u8; 32],
) -> Result<Option<StoredOtpLoginRequest>, StoreError> {
    let row = sqlx::query("SELECT account_id, challenge_id, email_identity_id, code_tag, tag_key_version,
                 extract(epoch FROM created_at)::bigint AS created, extract(epoch FROM expires_at)::bigint AS expires
                 FROM app.otp_login_requests WHERE request_tag=$1")
                .bind(request_tag.as_slice()).fetch_optional(conn).await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let binding = match (
        row.try_get("account_id")?,
        row.try_get("challenge_id")?,
        row.try_get("email_identity_id")?,
    ) {
        (None, None, None) => None,
        (Some(account), Some(challenge), Some(identity)) => Some(OtpLoginBinding {
            account_id: required_id(account, AccountId::from_uuid)?,
            challenge_id: required_id(challenge, OtpChallengeId::from_uuid)?,
            email_identity_id: required_id(identity, EmailIdentityId::from_uuid)?,
        }),
        _ => return Err(INVALID),
    };
    let created: i64 = row.try_get("created")?;
    let expires: i64 = row.try_get("expires")?;
    let tag_key_version: i32 = row.try_get("tag_key_version")?;
    if tag_key_version < 1 || expires.checked_sub(created) != Some(600) {
        return Err(INVALID);
    }
    Ok(Some(StoredOtpLoginRequest {
        binding,
        code_tag: row
            .try_get::<Vec<u8>, _>("code_tag")?
            .try_into()
            .map_err(|_| INVALID)?,
        tag_key_version,
        created_at: UnixSeconds::new(created),
        expires_at: UnixSeconds::new(expires),
    }))
}
