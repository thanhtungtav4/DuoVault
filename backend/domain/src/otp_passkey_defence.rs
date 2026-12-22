//! Phòng thủ OTP + passkey ở domain (CTO-AUTH-01, CTO bổ sung
//! 22/12/2026; spec §4.4, FR-01/FR-02b, AC-02; spike S11 logic
//! thuần là tiền lệ, không phải bằng chứng framework).
//!
//! # OTP: challenge gắn mục đích + danh tính, đoán bị chặn hai lớp
//!
//! [`AccountOtpDefence`] là aggregate cấp tài khoản (genesis
//! lười, duy nhất mỗi tài khoản ở CSDL). Mỗi challenge gắn bất
//! biến `(account_id, purpose, email_identity)` với
//! [`OtpPurpose`] đóng: khẳng định sinh ra từ challenge mục
//! đích này không trình được cho mục đích/danh tính khác. Mã
//! OTP và thẻ HMAC của mã **không chạm domain**: tầng gọi sinh
//! mã bằng CSPRNG, lưu thẻ HMAC pepper ngoài CSDL (B-S3, chốt
//! G2), gửi email và kiểm mã; domain chỉ giữ vòng đời
//! challenge và đếm lần thử.
//!
//! Số đã chốt ở [`crate::cto_policy`]: TTL 600 giây nửa mở,
//! tối đa 5 lần sai/challenge (lần sai thứ 5 đốt challenge),
//! cooldown gửi lại 60 giây cùng mục đích bất kể danh tính,
//! trần **5 challenge/giờ/tài khoản** dùng chung mọi mục
//! đích/danh tính (xin mã mới không reset ngân sách đoán: bền
//! vững tối đa 25 lần đoán/giờ/tài khoản qua mọi mục đích,
//! burst biên cửa sổ trượt tối đa 50 lần trong một khoảng
//! `(t, t + 3_600]`). Challenge
//! mới cùng mục đích hủy challenge cũ của mục đích đó ngay
//! (kể cả khác danh tính đích): không song song hai mã cùng
//! mục đích. Trần theo email đích/thiết bị/IP là chiều độc
//! lập ở tầng gọi, chưa có ở domain (residual G1).
//!
//! # Một lần kiểm mã = một admission
//!
//! Tối đa một lần kiểm đang bay trên một challenge, TTL
//! admission 30 giây nửa mở. Tầng gọi chỉ được kiểm **đúng
//! một** mã trình bày dưới một admission, trên đúng
//! challenge/mục đích/danh tính của admission, rồi ghi kết cục
//! ngay trong giao dịch ghi bản ghi. Hết TTL admission chưa
//! ghi kết cục tính đúng một lần sai fail-closed tại mốc hết
//! TTL (kết cục trình muộn khai đúng cũng không cứu), quan sát
//! lặp không đếm đôi. Mã đúng tiêu thụ challenge đúng một
//! lần và sinh [`VerifiedOtpAssertion`] tiêu hao theo giá
//! trị; trình lại challenge đã tiêu thụ/đốt/hết hạn/bị thay
//! thế đều nhận cùng lỗi generic.
//!
//! # Passkey: tươi + user-verified, không thay máy chính
//!
//! [`VerifiedPasskeyAssertion`] là khẳng định server đã xác
//! minh WebAuthn (parse CBOR/chữ ký/UV thật ở tầng gọi, thư
//! viện chốt G2): gắn `(account_id, passkey_id, purpose)`,
//! cửa sổ ≤ 300 giây, `user_verified` bắt buộc đúng, tiêu hao
//! theo giá trị. [`authentication_decision`] là ma trận chống
//! downgrade đóng: OTP đơn thuần chỉ đủ đăng nhập mức thấp;
//! passkey đơn thuần không đủ cho thao tác nhạy cảm, thêm/gỡ
//! passkey hay thay máy chính; OTP thay passkey ở mục tiêu
//! phòng thủ bị từ chối — phòng thủ hủy đổi email/khóa tài
//! khoản cần OTP email cũ **cộng** passkey tươi
//! ([`verify_defensive_otp_passkey_pair`]) hoặc thiết bị tin
//! cậy + reauth. **Nhánh phòng thủ OTP+passkey trong
//! [`crate::sensitive_action`] vẫn đóng** theo siết khối B
//! (CTO mục 4): primitive ở đây không tự mở lại nhánh đó, chỉ
//! mở khi ma trận G1/quyết định riêng cho phép.
//!
//! # Bất biến phía tầng gọi
//!
//! - **Nguyên tử một giao dịch/CAS `generation`:** dựng lại
//!   bằng [`AccountOtpDefence::rehydrate`] đối chiếu
//!   `account_id` kỳ vọng, gọi đúng một đường
//!   `issue`/`begin_verification`/`record_outcome`, ghi
//!   [`AccountOtpDefence::to_record`] với CAS trên
//!   `generation` trong cùng giao dịch với hiệu ứng (gửi
//!   email, cấp phiên, audit/outbox). Kể cả khi kết cục là
//!   lỗi: lần gọi quan sát challenge hết hạn/admission hết
//!   TTL đã mutate fail-closed, rollback mất mutation đó là
//!   mở đường đoán thêm — luôn ghi bản ghi sau mỗi lần gọi.
//! - **Không kiểm mã ngoài admission:** cấm kiểm nhiều ứng
//!   viên dưới một admission, cấm dùng admission trả lại
//!   (retry exact) để kiểm mã khác, không rõ kết cục lần
//!   kiểm duy nhất thì để admission hết TTL tính sai.
//! - **Khử trùng lặp vĩnh viễn ở CSDL** `(account_id,
//!   challenge UUID)` và `(account_id, attempt UUID)` (A-B-A);
//!   domain chỉ giữ challenge đang hoạt động + challenge
//!   terminal cuối. ID do server sinh bằng CSPRNG, không nhận
//!   từ client.
//! - **Generic hóa lỗi ra ngoài:** chỉ trả
//!   [`OtpDefenceError::public_code`]; không lộ challenge tồn
//!   tại/hết hạn/đã đốt/sai mục đích qua mã lỗi, nội dung hay
//!   thời gian phản hồi (§13). `retry_after` chỉ hiển thị cho
//!   phiên đã xác thực của chính tài khoản.
//! - Aggregate/bản ghi/khẳng định/kết cục không
//!   `Clone`/`Copy`/`Default`/`Serialize`, không cache qua
//!   request, `Debug` che. Không tick gate, không nâng AC,
//!   không khóa crypto: pepper/HMAC/WebAuthn thật là G1/G2.

use std::fmt;

use thiserror::Error;

use crate::cto_policy::{
    OTP_ASSERTION_WINDOW_SECS, OTP_CHALLENGE_TTL_SECS, OTP_ISSUE_WINDOW_SECS,
    OTP_MAX_CHALLENGES_PER_ACCOUNT_PER_HOUR, OTP_MAX_FAILED_ATTEMPTS_PER_CHALLENGE,
    OTP_RESEND_COOLDOWN_SECS, OTP_VERIFICATION_ADMISSION_TTL_SECS, PASSKEY_ASSERTION_WINDOW_SECS,
};
use crate::ids::{
    AccountId, EmailChangeId, EmailIdentityId, OtpChallengeId, OtpVerificationAttemptId, PasskeyId,
};
use crate::invite::UnixSeconds;

macro_rules! redacted_debug {
    ($($name:ident),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    )+};
}

/// Mục đích duy nhất của một challenge OTP email. Challenge và
/// khẳng định sinh ra chỉ dùng được cho đúng mục đích này.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OtpPurpose {
    /// Đăng nhập mức thấp bằng OTP email (FR-01, AC-02: không
    /// cấp khóa, không thao tác nhạy cảm).
    SignIn,
    /// Xác nhận email khi tạo tài khoản (FR-01).
    AccountCreation,
    /// OTP email cũ cho đổi email còn truy cập email cũ
    /// (FR-02b/AC-46).
    OldEmailForChange,
    /// OTP email mới cho đổi email cả hai biến thể
    /// (FR-02b/AC-46/AC-47).
    NewEmailForChange,
    /// OTP email cũ cho phòng thủ hủy đổi email/khóa tài khoản,
    /// chỉ đủ khi cộng passkey tươi (CTO mục 4; nhánh trong
    /// `sensitive_action` vẫn đóng tới ma trận G1).
    DefensiveOldEmail,
}

impl OtpPurpose {
    /// Mọi mục đích, để kiểm exhaustive và trần một challenge
    /// hoạt động/mục đích.
    pub const ALL: [Self; 5] = [
        Self::SignIn,
        Self::AccountCreation,
        Self::OldEmailForChange,
        Self::NewEmailForChange,
        Self::DefensiveOldEmail,
    ];
}

/// Mục đích duy nhất của một khẳng định passkey đã xác minh.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PasskeyProofPurpose {
    /// Đăng nhập mức thấp bằng passkey.
    SignIn,
    /// Phòng thủ hủy đổi email/khóa tài khoản, chỉ đủ khi cộng
    /// OTP email cũ đúng danh tính hiện tại.
    DefensiveAccountAction,
    /// Step-up khi đăng ký thêm credential: bằng chứng này
    /// một mình **không** đủ thêm/gỡ passkey (chỉ máy chính +
    /// reauth, F6).
    CredentialEnrollment,
}

/// Mục tiêu xác thực xét chống downgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthenticationGoal {
    /// Đăng nhập/dùng tài khoản mức thấp, không cấp khóa.
    LowAssuranceSignIn,
    /// Hủy đổi email đang chờ hoặc khóa tài khoản phòng thủ.
    DefensiveCancelOrLock,
    /// Thêm passkey mới.
    EnrollPasskey,
    /// Gỡ passkey hiện có.
    RemovePasskey,
    /// Thao tác nhạy cảm §4.4 (ma trận exact ở
    /// [`crate::sensitive_action`]).
    SensitiveAction,
    /// Thay máy chính (chuyển két/promote máy đích): passkey/
    /// OTP/thiết bị phụ không thay được máy chính; đường khôi
    /// phục khóa riêng không xét ở ma trận này.
    ReplacePrimaryDevice,
}

/// Phương thức xác thực trình ra, do server suy từ phiên/bằng
/// chứng đã xác minh, không lấy từ request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PresentedAuthentication {
    /// Chỉ OTP email.
    OtpOnly,
    /// Chỉ passkey.
    PasskeyOnly,
    /// OTP email cũ cộng passkey tươi user-verified.
    OtpAndFreshPasskey,
    /// Thiết bị phụ tin cậy + reauth tươi.
    TrustedSecondaryDeviceReauth,
    /// Máy chính + reauth tươi.
    PrimaryDeviceReauth,
    /// Máy chính + mật khẩu két tươi.
    PrimaryDeviceVaultPassword,
    /// Không khẳng định được. Fail-closed.
    Unknown,
}

/// Kết luận chống downgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthenticationDecision {
    /// Phương thức đủ cho mục tiêu ở mức sàn này (điều kiện
    /// exact của aggregate đích vẫn phải qua).
    Allowed,
    /// Downgrade bị từ chối.
    Denied,
    /// Sàn chống downgrade không kết luận: ma trận exact của
    /// [`crate::sensitive_action`] quyết (ví dụ thiết bị phụ
    /// cho `RevokeDevice`).
    DeferToSensitiveMatrix,
}

/// Ma trận chống downgrade đóng (CTO-AUTH-01 bổ sung
/// 22/12/2026). `account_has_active_passkey` do server suy từ
/// sổ passkey trong cùng giao dịch: trình OTP+passkey khi tài
/// khoản không có passkey hoạt động là bất nhất, fail-closed.
#[must_use]
pub fn authentication_decision(
    goal: AuthenticationGoal,
    presented: PresentedAuthentication,
    account_has_active_passkey: bool,
) -> AuthenticationDecision {
    use AuthenticationDecision::{Allowed, DeferToSensitiveMatrix, Denied};
    use AuthenticationGoal::{
        DefensiveCancelOrLock, EnrollPasskey, LowAssuranceSignIn, RemovePasskey,
        ReplacePrimaryDevice, SensitiveAction,
    };
    use PresentedAuthentication::{
        OtpAndFreshPasskey, OtpOnly, PasskeyOnly, PrimaryDeviceReauth, PrimaryDeviceVaultPassword,
        TrustedSecondaryDeviceReauth, Unknown,
    };
    match (goal, presented) {
        (_, Unknown) => Denied,
        (LowAssuranceSignIn, OtpOnly) => Allowed,
        (LowAssuranceSignIn, PasskeyOnly) => {
            if account_has_active_passkey {
                Allowed
            } else {
                Denied
            }
        }
        (LowAssuranceSignIn, OtpAndFreshPasskey) => {
            if account_has_active_passkey {
                Allowed
            } else {
                Denied
            }
        }
        (
            LowAssuranceSignIn,
            TrustedSecondaryDeviceReauth | PrimaryDeviceReauth | PrimaryDeviceVaultPassword,
        ) => Allowed,
        (DefensiveCancelOrLock, OtpAndFreshPasskey) => {
            if account_has_active_passkey {
                Allowed
            } else {
                Denied
            }
        }
        (
            DefensiveCancelOrLock,
            TrustedSecondaryDeviceReauth | PrimaryDeviceReauth | PrimaryDeviceVaultPassword,
        ) => Allowed,
        (DefensiveCancelOrLock, OtpOnly | PasskeyOnly) => Denied,
        (EnrollPasskey | RemovePasskey, PrimaryDeviceReauth | PrimaryDeviceVaultPassword) => {
            Allowed
        }
        (EnrollPasskey | RemovePasskey, _) => Denied,
        (SensitiveAction, OtpOnly | PasskeyOnly | OtpAndFreshPasskey) => Denied,
        (SensitiveAction, TrustedSecondaryDeviceReauth) => DeferToSensitiveMatrix,
        (SensitiveAction, PrimaryDeviceReauth | PrimaryDeviceVaultPassword) => {
            DeferToSensitiveMatrix
        }
        (ReplacePrimaryDevice, PrimaryDeviceReauth | PrimaryDeviceVaultPassword) => Allowed,
        (ReplacePrimaryDevice, _) => Denied,
    }
}

/// Khẳng định OTP đã xác minh, sinh duy nhất từ
/// [`AccountOtpDefence::record_outcome`] khi mã đúng: gắn
/// tài khoản/mục đích/danh tính/challenge, cửa sổ
/// `observed_at <= now < valid_until` dài đúng
/// [`OTP_ASSERTION_WINDOW_SECS`]. Không `Clone`/`Copy`, tiêu
/// hao theo giá trị khi trình, kể cả khi bị từ chối.
pub struct VerifiedOtpAssertion {
    account_id: AccountId,
    purpose: OtpPurpose,
    email_identity: EmailIdentityId,
    challenge_id: OtpChallengeId,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedOtpAssertion {
    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn purpose(&self) -> OtpPurpose {
        self.purpose
    }

    #[must_use]
    pub const fn email_identity(&self) -> EmailIdentityId {
        self.email_identity
    }

    #[must_use]
    pub const fn challenge_id(&self) -> OtpChallengeId {
        self.challenge_id
    }

    #[must_use]
    pub const fn observed_at(&self) -> UnixSeconds {
        self.observed_at
    }

    #[must_use]
    pub const fn valid_until(&self) -> UnixSeconds {
        self.valid_until
    }

    fn is_fresh_at(&self, now: UnixSeconds) -> bool {
        self.observed_at <= now
            && now < self.valid_until
            && self
                .valid_until
                .get()
                .checked_sub(self.observed_at.get())
                .is_some_and(|window| (0..=OTP_ASSERTION_WINDOW_SECS).contains(&window))
    }
}

/// Khẳng định passkey server đã xác minh WebAuthn thật (parse
/// CBOR/attestation/chữ ký/flags ở tầng gọi, thư viện chốt
/// G2). Trường riêng tư, không `Clone`/`Copy`, đường dựng duy
/// nhất [`VerifiedPasskeyAssertion::from_server_verification`]:
/// cấm dựng từ cờ máy khách hay ceremony chưa xác minh.
pub struct VerifiedPasskeyAssertion {
    account_id: AccountId,
    passkey_id: PasskeyId,
    purpose: PasskeyProofPurpose,
    user_verified: bool,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedPasskeyAssertion {
    /// Dựng từ kết quả server đã xác minh assertion WebAuthn
    /// đúng ceremony/mục đích. Aggregate đích vẫn kiểm gắn kết
    /// và cửa sổ; `user_verified = false` không bao giờ đủ cho
    /// phòng thủ.
    #[must_use]
    pub const fn from_server_verification(
        account_id: AccountId,
        passkey_id: PasskeyId,
        purpose: PasskeyProofPurpose,
        user_verified: bool,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            passkey_id,
            purpose,
            user_verified,
            observed_at,
            valid_until,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn passkey_id(&self) -> PasskeyId {
        self.passkey_id
    }

    #[must_use]
    pub const fn purpose(&self) -> PasskeyProofPurpose {
        self.purpose
    }

    #[must_use]
    pub const fn user_verified(&self) -> bool {
        self.user_verified
    }

    #[must_use]
    pub const fn observed_at(&self) -> UnixSeconds {
        self.observed_at
    }

    #[must_use]
    pub const fn valid_until(&self) -> UnixSeconds {
        self.valid_until
    }

    fn is_fresh_at(&self, now: UnixSeconds) -> bool {
        self.observed_at <= now
            && now < self.valid_until
            && self
                .valid_until
                .get()
                .checked_sub(self.observed_at.get())
                .is_some_and(|window| (0..=PASSKEY_ASSERTION_WINDOW_SECS).contains(&window))
    }
}

/// Đích phòng thủ của cặp OTP+passkey: hủy đúng lần đổi email
/// đang chờ, hoặc khóa tài khoản. Cặp gắn một đích duy nhất,
/// không transplant qua đích kia.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DefensiveGoal {
    /// Hủy lần đổi email đang chờ `change_id`.
    CancelEmailChange { change_id: EmailChangeId },
    /// Khóa tài khoản phòng thủ.
    LockAccount,
}

/// Bằng chứng cặp phòng thủ đã qua kiểm: OTP email cũ đúng
/// danh tính hiện tại cộng passkey tươi user-verified, cùng
/// tài khoản. Tiêu hao theo giá trị; aggregate đích
/// (`sensitive_action`/email-change) vẫn quyết điều kiện exact
/// và nhánh OTP+passkey ở đó vẫn đóng tới ma trận G1.
pub struct VerifiedDefensivePair {
    account_id: AccountId,
    email_identity: EmailIdentityId,
    passkey_id: PasskeyId,
    goal: DefensiveGoal,
    verified_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedDefensivePair {
    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn email_identity(&self) -> EmailIdentityId {
        self.email_identity
    }

    #[must_use]
    pub const fn passkey_id(&self) -> PasskeyId {
        self.passkey_id
    }

    #[must_use]
    pub const fn goal(&self) -> DefensiveGoal {
        self.goal
    }

    /// Mốc hết tươi của cặp: nhỏ hơn trong hai hạn khẳng định.
    /// Aggregate đích phải kiểm
    /// [`VerifiedDefensivePair::is_fresh_at`] tại commit, không
    /// giữ cặp qua mốc này.
    #[must_use]
    pub const fn valid_until(&self) -> UnixSeconds {
        self.valid_until
    }

    #[must_use]
    pub fn is_fresh_at(&self, now: UnixSeconds) -> bool {
        self.verified_at <= now && now < self.valid_until
    }
}

/// Kiểm cặp phòng thủ OTP+passkey, tiêu hao cả hai khẳng định
/// kể cả khi bị từ chối (thử lại phải xác minh tươi cả hai).
/// `expected_account_id`/`current_email_identity` do server
/// suy từ CSDL trong cùng giao dịch.
///
/// # Errors
///
/// [`OtpDefenceError::NotAvailable`] generic cho mọi lệch:
/// sai tài khoản/mục đích/danh tính, thiếu user-verified, cửa
/// sổ hết hạn/quá dài/tương lai.
pub fn verify_defensive_otp_passkey_pair(
    otp: VerifiedOtpAssertion,
    passkey: VerifiedPasskeyAssertion,
    expected_account_id: AccountId,
    current_email_identity: EmailIdentityId,
    goal: DefensiveGoal,
    now: UnixSeconds,
) -> Result<VerifiedDefensivePair, OtpDefenceError> {
    let valid = otp.account_id == expected_account_id
        && otp.purpose == OtpPurpose::DefensiveOldEmail
        && otp.email_identity == current_email_identity
        && otp.is_fresh_at(now)
        && passkey.account_id == expected_account_id
        && passkey.purpose == PasskeyProofPurpose::DefensiveAccountAction
        && passkey.user_verified
        && passkey.is_fresh_at(now);
    if !valid {
        return Err(OtpDefenceError::NotAvailable);
    }
    Ok(VerifiedDefensivePair {
        account_id: expected_account_id,
        email_identity: current_email_identity,
        passkey_id: passkey.passkey_id,
        goal,
        verified_at: now,
        valid_until: otp.valid_until.min(passkey.valid_until),
    })
}

/// Lỗi domain phòng thủ OTP/passkey. Ra ngoài chỉ
/// [`OtpDefenceError::public_code`] generic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum OtpDefenceError {
    /// Challenge/khẳng định không dùng được: không tồn tại, đã
    /// tiêu thụ/đốt/hết hạn/bị thay thế, sai mục đích/danh
    /// tính, admission không khớp. Không phân biệt được từ
    /// ngoài.
    #[error("otp challenge not available")]
    NotAvailable,
    /// Cooldown gửi lại cùng mục đích chưa qua.
    #[error("otp resend cooldown")]
    ResendCooldown,
    /// Trần 5 challenge/giờ/tài khoản đã chạm.
    #[error("otp issue limit reached")]
    IssueLimitReached,
    /// Đang có lần kiểm khác đang bay trên challenge này.
    #[error("otp verification in flight")]
    VerificationInFlight,
    /// Định danh tái dùng khác fingerprint, hoặc xung đột
    /// trạng thái nội bộ.
    #[error("otp defence conflict")]
    Conflict,
    /// Đồng hồ server lùi so với sự kiện cuối đã ghi.
    #[error("otp defence clock rollback")]
    ClockRollback,
    /// Bản ghi dựng lại vi phạm bất biến.
    #[error("invalid otp defence record")]
    InvalidRecord,
    /// Bản ghi không thuộc tài khoản kỳ vọng.
    #[error("otp defence snapshot mismatch")]
    SnapshotMismatch,
    /// Tràn số học/generation.
    #[error("otp defence overflow")]
    Overflow,
}

impl OtpDefenceError {
    /// Mã công khai generic duy nhất cho mọi lỗi (§13: không
    /// lộ tồn tại/trạng thái challenge hay tài khoản).
    #[must_use]
    pub const fn public_code(&self) -> &'static str {
        "otp.not_available"
    }
}

/// Một challenge đang hoạt động trong bản ghi.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OtpChallengeRecord {
    pub challenge_id: OtpChallengeId,
    pub purpose: OtpPurpose,
    pub email_identity: EmailIdentityId,
    pub issued_at: UnixSeconds,
    pub expires_at: UnixSeconds,
    pub failed_attempts: u32,
    pub in_flight_attempt_id: Option<OtpVerificationAttemptId>,
    pub in_flight_begun_at: Option<UnixSeconds>,
}

/// Một lần phát hành trong cửa sổ trượt trần/giờ + cooldown.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OtpIssueRecord {
    pub purpose: OtpPurpose,
    pub email_identity: EmailIdentityId,
    pub issued_at: UnixSeconds,
}

/// Kết cục lần kiểm mã cuối đã ghi, cho retry exact
/// `record_outcome` nhận `AlreadyRecorded` không đếm đôi.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OtpRecordedOutcome {
    /// Mã đúng, challenge đã tiêu thụ.
    Verified,
    /// Mã sai (kể cả admission hết TTL), đã đếm một lần sai.
    Failed,
}

/// Bản ghi aggregate để tầng gọi lưu/CAS. Không chứa mã OTP,
/// thẻ HMAC, địa chỉ email hay bí mật nào.
#[derive(Clone, PartialEq, Eq)]
pub struct AccountOtpDefenceRecord {
    pub account_id: AccountId,
    pub challenges: Vec<OtpChallengeRecord>,
    pub issues: Vec<OtpIssueRecord>,
    pub last_terminal_challenge_id: Option<OtpChallengeId>,
    pub last_attempt_id: Option<OtpVerificationAttemptId>,
    pub last_attempt_challenge_id: Option<OtpChallengeId>,
    pub last_attempt_outcome: Option<OtpRecordedOutcome>,
    pub last_event_at: UnixSeconds,
    pub generation: u64,
}

/// Kết cục phát hành challenge.
pub enum OtpIssueOutcome {
    /// Challenge mới đã phát hành; challenge cũ cùng mục đích
    /// (nếu có) đã bị hủy. Tầng gọi gửi mã của đúng challenge
    /// này trong cùng giao dịch/outbox.
    Issued {
        challenge_id: OtpChallengeId,
        expires_at: UnixSeconds,
        superseded_challenge_id: Option<OtpChallengeId>,
    },
    /// Thử lại exact cùng định danh/mục đích/danh tính khi
    /// challenge còn hoạt động: không phát hành mới, không gia
    /// hạn, không gửi lại mã.
    AlreadyIssued {
        challenge_id: OtpChallengeId,
        expires_at: UnixSeconds,
    },
}

/// Admission một lần kiểm mã: gắn đúng challenge/mục
/// đích/danh tính, hết hạn nửa mở tại `admission_expires_at`.
/// Không `Clone`/`Copy`.
pub struct OtpVerificationAdmission {
    challenge_id: OtpChallengeId,
    attempt_id: OtpVerificationAttemptId,
    purpose: OtpPurpose,
    email_identity: EmailIdentityId,
    admission_expires_at: UnixSeconds,
}

impl OtpVerificationAdmission {
    #[must_use]
    pub const fn challenge_id(&self) -> OtpChallengeId {
        self.challenge_id
    }

    #[must_use]
    pub const fn attempt_id(&self) -> OtpVerificationAttemptId {
        self.attempt_id
    }

    #[must_use]
    pub const fn purpose(&self) -> OtpPurpose {
        self.purpose
    }

    #[must_use]
    pub const fn email_identity(&self) -> EmailIdentityId {
        self.email_identity
    }

    #[must_use]
    pub const fn admission_expires_at(&self) -> UnixSeconds {
        self.admission_expires_at
    }
}

/// Kết cục kiểm mã do tầng gọi báo sau đúng một lần kiểm dưới
/// admission (so thẻ HMAC hằng thời gian ở tầng gọi/G2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OtpVerificationOutcome {
    /// Mã trình bày đúng challenge/mục đích/danh tính.
    CodeMatched,
    /// Mã sai hoặc không kiểm được: tính một lần sai.
    CodeRejected,
}

/// Kết cục ghi kết quả kiểm mã.
pub enum OtpRecordOutcome {
    /// Mã đúng: challenge đã tiêu thụ đúng một lần, khẳng định
    /// gắn mục đích/danh tính.
    Verified(VerifiedOtpAssertion),
    /// Thử lại exact lần ghi kết cục cuối: kết cục đã ghi
    /// trước đó, không đếm/tiêu thụ lại, không khẳng định mới.
    AlreadyRecorded(OtpRecordedOutcome),
    /// Mã sai: đã đếm một lần sai; `burned` khi chạm trần 5
    /// và challenge đã bị đốt.
    Failed {
        failed_attempts: u32,
        attempts_remaining: u32,
        burned: bool,
    },
}

struct Challenge {
    challenge_id: OtpChallengeId,
    purpose: OtpPurpose,
    email_identity: EmailIdentityId,
    issued_at: UnixSeconds,
    expires_at: UnixSeconds,
    failed_attempts: u32,
    in_flight: Option<(OtpVerificationAttemptId, UnixSeconds)>,
}

struct State {
    account_id: AccountId,
    challenges: Vec<Challenge>,
    issues: Vec<OtpIssueRecord>,
    last_terminal_challenge_id: Option<OtpChallengeId>,
    last_attempt: Option<(OtpVerificationAttemptId, OtpChallengeId, OtpRecordedOutcome)>,
    last_event_at: UnixSeconds,
    generation: u64,
}

/// Aggregate phòng thủ OTP cấp tài khoản. Không
/// `Clone`/`Copy`/`Default`/`Serialize`, không cache qua
/// request.
pub struct AccountOtpDefence {
    state: State,
}

redacted_debug!(
    VerifiedOtpAssertion,
    VerifiedPasskeyAssertion,
    VerifiedDefensivePair,
    OtpChallengeRecord,
    OtpIssueRecord,
    AccountOtpDefenceRecord,
    OtpIssueOutcome,
    OtpVerificationAdmission,
    OtpRecordOutcome,
    AccountOtpDefence
);

impl AccountOtpDefence {
    /// Genesis lười: tầng gọi tạo khi tài khoản lần đầu xin
    /// OTP, duy nhất mỗi tài khoản ở CSDL.
    #[must_use]
    pub fn genesis(account_id: AccountId, now: UnixSeconds) -> Self {
        Self {
            state: State {
                account_id,
                challenges: Vec::new(),
                issues: Vec::new(),
                last_terminal_challenge_id: None,
                last_attempt: None,
                last_event_at: now,
                generation: 1,
            },
        }
    }

    /// Dựng lại từ bản ghi, đối chiếu tài khoản kỳ vọng và mọi
    /// bất biến, fail-closed.
    ///
    /// # Errors
    ///
    /// [`OtpDefenceError::SnapshotMismatch`] khi sai tài
    /// khoản, [`OtpDefenceError::InvalidRecord`] khi bất biến
    /// nào lệch.
    pub fn rehydrate(
        record: AccountOtpDefenceRecord,
        expected_account_id: AccountId,
    ) -> Result<Self, OtpDefenceError> {
        if record.account_id != expected_account_id {
            return Err(OtpDefenceError::SnapshotMismatch);
        }
        let invalid = OtpDefenceError::InvalidRecord;
        if record.generation == 0
            || record.generation == u64::MAX
            || record.challenges.len() > OtpPurpose::ALL.len()
            || record.issues.len() > OTP_MAX_CHALLENGES_PER_ACCOUNT_PER_HOUR as usize
            || (record.generation == 1
                && (!record.challenges.is_empty()
                    || !record.issues.is_empty()
                    || record.last_terminal_challenge_id.is_some()
                    || record.last_attempt_id.is_some()))
        {
            return Err(invalid);
        }
        let last_attempt = match (
            record.last_attempt_id,
            record.last_attempt_challenge_id,
            record.last_attempt_outcome,
        ) {
            (None, None, None) => None,
            (Some(attempt_id), Some(challenge_id), Some(outcome)) => {
                if attempt_id.as_uuid() == challenge_id.as_uuid()
                    || record
                        .last_terminal_challenge_id
                        .is_some_and(|terminal| terminal.as_uuid() == attempt_id.as_uuid())
                {
                    return Err(invalid);
                }
                Some((attempt_id, challenge_id, outcome))
            }
            _ => return Err(invalid),
        };
        for (index, challenge) in record.challenges.iter().enumerate() {
            if challenge
                .expires_at
                .get()
                .checked_sub(challenge.issued_at.get())
                != Some(OTP_CHALLENGE_TTL_SECS)
                || challenge.issued_at > record.last_event_at
                || challenge.expires_at <= record.last_event_at
                || challenge.failed_attempts >= OTP_MAX_FAILED_ATTEMPTS_PER_CHALLENGE
                || record.last_terminal_challenge_id == Some(challenge.challenge_id)
            {
                return Err(invalid);
            }
            if let Some((_, last_challenge, last_outcome)) = last_attempt
                && last_challenge == challenge.challenge_id
                && (last_outcome == OtpRecordedOutcome::Verified || challenge.failed_attempts == 0)
            {
                return Err(invalid);
            }
            // Challenge còn sống tại sự kiện cuối phải có bản
            // ghi phát hành exact: thiếu là cooldown/trần giờ
            // bị bypass âm thầm.
            if challenge.expires_at > record.last_event_at
                && !record.issues.iter().any(|issue| {
                    issue.purpose == challenge.purpose
                        && issue.email_identity == challenge.email_identity
                        && issue.issued_at == challenge.issued_at
                })
            {
                return Err(invalid);
            }
            match (challenge.in_flight_attempt_id, challenge.in_flight_begun_at) {
                (None, None) => {}
                (Some(attempt_id), Some(begun_at)) => {
                    if attempt_id.as_uuid() == challenge.challenge_id.as_uuid()
                        || begun_at < challenge.issued_at
                        || begun_at >= challenge.expires_at
                        || begun_at > record.last_event_at
                        || last_attempt.is_some_and(|(last, _, _)| last == attempt_id)
                        || record
                            .last_terminal_challenge_id
                            .is_some_and(|terminal| terminal.as_uuid() == attempt_id.as_uuid())
                        || record
                            .last_attempt_challenge_id
                            .is_some_and(|last| last.as_uuid() == attempt_id.as_uuid())
                    {
                        return Err(invalid);
                    }
                }
                _ => return Err(invalid),
            }
            for other in &record.challenges[index + 1..] {
                if other.purpose == challenge.purpose
                    || other.challenge_id == challenge.challenge_id
                    || (challenge.in_flight_attempt_id.is_some()
                        && other.in_flight_attempt_id == challenge.in_flight_attempt_id)
                    || challenge.in_flight_attempt_id.is_some_and(|attempt_id| {
                        attempt_id.as_uuid() == other.challenge_id.as_uuid()
                    })
                {
                    return Err(invalid);
                }
            }
        }
        if record
            .issues
            .iter()
            .any(|issue| issue.issued_at > record.last_event_at)
            || record
                .issues
                .windows(2)
                .any(|pair| pair[0].issued_at > pair[1].issued_at)
        {
            return Err(invalid);
        }
        // Cooldown cùng mục đích + trần/giờ trong lịch sử phát
        // hành còn giữ (tối đa 5 mục, vòng lặp hữu hạn).
        for (index, issue) in record.issues.iter().enumerate() {
            let mut in_window = 0_usize;
            for earlier in &record.issues[..=index] {
                let gap = issue.issued_at.get().checked_sub(earlier.issued_at.get());
                if gap.is_some_and(|gap| gap < OTP_ISSUE_WINDOW_SECS) {
                    in_window += 1;
                }
                if earlier.purpose == issue.purpose
                    && earlier.issued_at != issue.issued_at
                    && gap.is_some_and(|gap| gap < OTP_RESEND_COOLDOWN_SECS)
                {
                    return Err(invalid);
                }
            }
            if in_window > OTP_MAX_CHALLENGES_PER_ACCOUNT_PER_HOUR as usize {
                return Err(invalid);
            }
        }
        Ok(Self {
            state: State {
                account_id: record.account_id,
                challenges: record
                    .challenges
                    .into_iter()
                    .map(|challenge| Challenge {
                        challenge_id: challenge.challenge_id,
                        purpose: challenge.purpose,
                        email_identity: challenge.email_identity,
                        issued_at: challenge.issued_at,
                        expires_at: challenge.expires_at,
                        failed_attempts: challenge.failed_attempts,
                        in_flight: match (
                            challenge.in_flight_attempt_id,
                            challenge.in_flight_begun_at,
                        ) {
                            (Some(attempt_id), Some(begun_at)) => Some((attempt_id, begun_at)),
                            _ => None,
                        },
                    })
                    .collect(),
                issues: record.issues,
                last_terminal_challenge_id: record.last_terminal_challenge_id,
                last_attempt,
                last_event_at: record.last_event_at,
                generation: record.generation,
            },
        })
    }

    /// Bản ghi hiện tại để tầng gọi ghi CAS `generation`.
    #[must_use]
    pub fn to_record(&self) -> AccountOtpDefenceRecord {
        AccountOtpDefenceRecord {
            account_id: self.state.account_id,
            challenges: self
                .state
                .challenges
                .iter()
                .map(|challenge| OtpChallengeRecord {
                    challenge_id: challenge.challenge_id,
                    purpose: challenge.purpose,
                    email_identity: challenge.email_identity,
                    issued_at: challenge.issued_at,
                    expires_at: challenge.expires_at,
                    failed_attempts: challenge.failed_attempts,
                    in_flight_attempt_id: challenge.in_flight.map(|(attempt_id, _)| attempt_id),
                    in_flight_begun_at: challenge.in_flight.map(|(_, begun_at)| begun_at),
                })
                .collect(),
            issues: self.state.issues.clone(),
            last_terminal_challenge_id: self.state.last_terminal_challenge_id,
            last_attempt_id: self.state.last_attempt.map(|(attempt_id, _, _)| attempt_id),
            last_attempt_challenge_id: self
                .state
                .last_attempt
                .map(|(_, challenge_id, _)| challenge_id),
            last_attempt_outcome: self.state.last_attempt.map(|(_, _, outcome)| outcome),
            last_event_at: self.state.last_event_at,
            generation: self.state.generation,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.state.account_id
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.state.generation
    }

    /// Tăng generation đúng một lần cho một lần gọi có mutate.
    /// Mọi đường mutate kiểm headroom trước khi sửa trạng
    /// thái ([`AccountOtpDefence::check_entry`]) nên bump ở
    /// đây không lỗi sau mutate.
    fn bump(&mut self, now: UnixSeconds) {
        self.state.generation += 1;
        self.state.last_event_at = now;
    }

    fn check_entry(&self, now: UnixSeconds) -> Result<(), OtpDefenceError> {
        if now < self.state.last_event_at {
            return Err(OtpDefenceError::ClockRollback);
        }
        if self.state.generation == u64::MAX {
            return Err(OtpDefenceError::Overflow);
        }
        Ok(())
    }

    /// Quan sát thời gian tại `now`: admission hết TTL tính
    /// đúng một sai fail-closed (đốt challenge khi chạm trần),
    /// challenge hết hạn bị gỡ. Trả về có mutate hay không;
    /// caller bump đúng một lần cho cả lần gọi.
    fn observe_time(&mut self, now: UnixSeconds) -> bool {
        let mut mutated = false;
        let mut index = 0;
        while index < self.state.challenges.len() {
            let stale_attempt = match self.state.challenges[index].in_flight {
                Some((attempt_id, begun_at))
                    if now
                        .get()
                        .checked_sub(begun_at.get())
                        .is_none_or(|gap| gap >= OTP_VERIFICATION_ADMISSION_TTL_SECS) =>
                {
                    Some(attempt_id)
                }
                _ => None,
            };
            if let Some(attempt_id) = stale_attempt {
                mutated = true;
                let challenge = &mut self.state.challenges[index];
                challenge.in_flight = None;
                challenge.failed_attempts += 1;
                self.state.last_attempt = Some((
                    attempt_id,
                    challenge.challenge_id,
                    OtpRecordedOutcome::Failed,
                ));
                if challenge.failed_attempts >= OTP_MAX_FAILED_ATTEMPTS_PER_CHALLENGE {
                    let burned = self.state.challenges.remove(index);
                    self.state.last_terminal_challenge_id = Some(burned.challenge_id);
                    continue;
                }
            }
            if now >= self.state.challenges[index].expires_at {
                mutated = true;
                let expired = self.state.challenges.remove(index);
                self.state.last_terminal_challenge_id = Some(expired.challenge_id);
                continue;
            }
            index += 1;
        }
        mutated
    }

    /// Phát hành challenge mới: hủy challenge cũ cùng mục
    /// đích, xét cooldown 60 giây cùng mục đích và trần 5
    /// challenge/giờ/tài khoản. Thử lại exact cùng định
    /// danh/mục đích/danh tính khi còn hoạt động trả
    /// `AlreadyIssued` không mutate.
    ///
    /// # Errors
    ///
    /// Cooldown/trần/xung đột định danh/đồng hồ lùi/tràn.
    /// Kể cả khi lỗi, bản ghi có thể đã mutate fail-closed
    /// (admission/challenge hết hạn) và tầng gọi vẫn phải ghi
    /// CAS; generation tăng đúng một khi có mutate.
    pub fn issue(
        &mut self,
        challenge_id: OtpChallengeId,
        purpose: OtpPurpose,
        email_identity: EmailIdentityId,
        now: UnixSeconds,
    ) -> Result<OtpIssueOutcome, OtpDefenceError> {
        self.check_entry(now)?;
        let expires_at = UnixSeconds::new(
            now.get()
                .checked_add(OTP_CHALLENGE_TTL_SECS)
                .ok_or(OtpDefenceError::Overflow)?,
        );
        let mut mutated = self.observe_time(now);
        let result = self.issue_inner(challenge_id, purpose, email_identity, now, expires_at);
        if result.is_ok() && matches!(result, Ok(OtpIssueOutcome::Issued { .. })) {
            mutated = true;
        }
        if mutated {
            self.bump(now);
        }
        result
    }

    fn issue_inner(
        &mut self,
        challenge_id: OtpChallengeId,
        purpose: OtpPurpose,
        email_identity: EmailIdentityId,
        now: UnixSeconds,
        expires_at: UnixSeconds,
    ) -> Result<OtpIssueOutcome, OtpDefenceError> {
        if let Some(existing) = self
            .state
            .challenges
            .iter()
            .find(|challenge| challenge.challenge_id == challenge_id)
        {
            if existing.purpose == purpose && existing.email_identity == email_identity {
                return Ok(OtpIssueOutcome::AlreadyIssued {
                    challenge_id,
                    expires_at: existing.expires_at,
                });
            }
            return Err(OtpDefenceError::Conflict);
        }
        if self.state.last_terminal_challenge_id == Some(challenge_id)
            || self.state.challenges.iter().any(|challenge| {
                challenge
                    .in_flight
                    .is_some_and(|(attempt_id, _)| attempt_id.as_uuid() == challenge_id.as_uuid())
            })
            || self
                .state
                .last_attempt
                .is_some_and(|(attempt_id, _, _)| attempt_id.as_uuid() == challenge_id.as_uuid())
        {
            return Err(OtpDefenceError::Conflict);
        }
        // Cooldown cùng mục đích bất kể danh tính đích.
        if self.state.issues.iter().any(|issue| {
            issue.purpose == purpose
                && now
                    .get()
                    .checked_sub(issue.issued_at.get())
                    .is_some_and(|gap| gap < OTP_RESEND_COOLDOWN_SECS)
        }) {
            return Err(OtpDefenceError::ResendCooldown);
        }
        // Trần tài khoản/giờ dùng chung mọi mục đích/danh tính.
        let in_window = self
            .state
            .issues
            .iter()
            .filter(|issue| {
                now.get()
                    .checked_sub(issue.issued_at.get())
                    .is_some_and(|gap| gap < OTP_ISSUE_WINDOW_SECS)
            })
            .count();
        if in_window >= OTP_MAX_CHALLENGES_PER_ACCOUNT_PER_HOUR as usize {
            return Err(OtpDefenceError::IssueLimitReached);
        }
        let superseded = self
            .state
            .challenges
            .iter()
            .position(|challenge| challenge.purpose == purpose)
            .map(|position| self.state.challenges.remove(position).challenge_id);
        if let Some(superseded_id) = superseded {
            self.state.last_terminal_challenge_id = Some(superseded_id);
        }
        self.state.challenges.push(Challenge {
            challenge_id,
            purpose,
            email_identity,
            issued_at: now,
            expires_at,
            failed_attempts: 0,
            in_flight: None,
        });
        self.state.issues.retain(|issue| {
            now.get()
                .checked_sub(issue.issued_at.get())
                .is_some_and(|gap| gap < OTP_ISSUE_WINDOW_SECS)
        });
        self.state.issues.push(OtpIssueRecord {
            purpose,
            email_identity,
            issued_at: now,
        });
        Ok(OtpIssueOutcome::Issued {
            challenge_id,
            expires_at,
            superseded_challenge_id: superseded,
        })
    }

    /// Bắt đầu đúng một lần kiểm mã trên challenge: gắn exact
    /// mục đích/danh tính, một admission đang bay/challenge,
    /// `attempt_id` không tái dùng (đang bay ở challenge khác
    /// hoặc là lần kiểm cuối đã ghi đều xung đột). Thử lại
    /// exact cùng `attempt_id` khi admission còn hạn trả lại
    /// admission cũ, không gia hạn và **không** được dùng để
    /// kiểm mã khác.
    ///
    /// # Errors
    ///
    /// Generic `NotAvailable` cho challenge không dùng được/
    /// sai gắn kết/hết hạn; `VerificationInFlight` khi lần
    /// kiểm khác đang bay; `Conflict` khi tái dùng attempt.
    /// Kể cả khi lỗi, bản ghi có thể đã mutate fail-closed và
    /// tầng gọi vẫn phải ghi CAS.
    pub fn begin_verification(
        &mut self,
        challenge_id: OtpChallengeId,
        attempt_id: OtpVerificationAttemptId,
        purpose: OtpPurpose,
        email_identity: EmailIdentityId,
        now: UnixSeconds,
    ) -> Result<OtpVerificationAdmission, OtpDefenceError> {
        self.check_entry(now)?;
        let mut mutated = self.observe_time(now);
        let (result, begin_mutated) =
            self.begin_inner(challenge_id, attempt_id, purpose, email_identity, now);
        mutated |= begin_mutated;
        if mutated {
            self.bump(now);
        }
        result
    }

    fn begin_inner(
        &mut self,
        challenge_id: OtpChallengeId,
        attempt_id: OtpVerificationAttemptId,
        purpose: OtpPurpose,
        email_identity: EmailIdentityId,
        now: UnixSeconds,
    ) -> (Result<OtpVerificationAdmission, OtpDefenceError>, bool) {
        let Some(position) = self
            .state
            .challenges
            .iter()
            .position(|challenge| challenge.challenge_id == challenge_id)
        else {
            return (Err(OtpDefenceError::NotAvailable), false);
        };
        let challenge = &self.state.challenges[position];
        if challenge.purpose != purpose || challenge.email_identity != email_identity {
            return (Err(OtpDefenceError::NotAvailable), false);
        }
        if let Some((in_flight_attempt, begun_at)) = challenge.in_flight {
            if in_flight_attempt == attempt_id {
                return (
                    Ok(OtpVerificationAdmission {
                        challenge_id,
                        attempt_id,
                        purpose,
                        email_identity,
                        admission_expires_at: admission_expiry(begun_at, challenge.expires_at),
                    }),
                    false,
                );
            }
            return (Err(OtpDefenceError::VerificationInFlight), false);
        }
        if self
            .state
            .challenges
            .iter()
            .any(|other| other.challenge_id.as_uuid() == attempt_id.as_uuid())
            || self
                .state
                .last_attempt
                .is_some_and(|(last, _, _)| last == attempt_id)
            || self
                .state
                .last_terminal_challenge_id
                .is_some_and(|terminal| terminal.as_uuid() == attempt_id.as_uuid())
            || self
                .state
                .last_attempt
                .is_some_and(|(_, last_challenge, _)| {
                    last_challenge.as_uuid() == attempt_id.as_uuid()
                })
            || self.state.challenges.iter().any(|other| {
                other
                    .in_flight
                    .is_some_and(|(in_flight, _)| in_flight == attempt_id)
            })
        {
            return (Err(OtpDefenceError::Conflict), false);
        }
        let expires_at = challenge.expires_at;
        self.state.challenges[position].in_flight = Some((attempt_id, now));
        (
            Ok(OtpVerificationAdmission {
                challenge_id,
                attempt_id,
                purpose,
                email_identity,
                admission_expires_at: admission_expiry(now, expires_at),
            }),
            true,
        )
    }

    /// Ghi kết cục của đúng một lần kiểm dưới admission còn
    /// hạn. Mã đúng tiêu thụ challenge một lần; mã sai đếm một
    /// lần sai và đốt challenge ở lần sai thứ 5. Thử lại exact
    /// lần ghi cuối nhận `AlreadyRecorded`, khác kết cục là
    /// xung đột.
    ///
    /// # Errors
    ///
    /// Generic `NotAvailable` cho admission/challenge không
    /// khớp, admission hết TTL (đã tính sai fail-closed) hay
    /// challenge hết hạn. Kể cả khi lỗi, bản ghi có thể đã
    /// mutate và tầng gọi vẫn phải ghi CAS; generation tăng
    /// đúng một khi có mutate.
    pub fn record_outcome(
        &mut self,
        challenge_id: OtpChallengeId,
        attempt_id: OtpVerificationAttemptId,
        outcome: OtpVerificationOutcome,
        now: UnixSeconds,
    ) -> Result<OtpRecordOutcome, OtpDefenceError> {
        self.check_entry(now)?;
        let assertion_valid_until = match outcome {
            OtpVerificationOutcome::CodeMatched => Some(UnixSeconds::new(
                now.get()
                    .checked_add(OTP_ASSERTION_WINDOW_SECS)
                    .ok_or(OtpDefenceError::Overflow)?,
            )),
            OtpVerificationOutcome::CodeRejected => None,
        };
        let mut mutated = self.observe_time(now);
        let result = self.record_inner(
            challenge_id,
            attempt_id,
            outcome,
            now,
            assertion_valid_until,
        );
        if matches!(
            result,
            Ok(OtpRecordOutcome::Verified(_) | OtpRecordOutcome::Failed { .. })
        ) {
            mutated = true;
        }
        if mutated {
            self.bump(now);
        }
        result
    }

    fn record_inner(
        &mut self,
        challenge_id: OtpChallengeId,
        attempt_id: OtpVerificationAttemptId,
        outcome: OtpVerificationOutcome,
        now: UnixSeconds,
        assertion_valid_until: Option<UnixSeconds>,
    ) -> Result<OtpRecordOutcome, OtpDefenceError> {
        if let Some((last_attempt, last_challenge, last_outcome)) = self.state.last_attempt
            && last_attempt == attempt_id
            && last_challenge == challenge_id
        {
            let recorded = match outcome {
                OtpVerificationOutcome::CodeMatched => OtpRecordedOutcome::Verified,
                OtpVerificationOutcome::CodeRejected => OtpRecordedOutcome::Failed,
            };
            if recorded == last_outcome {
                return Ok(OtpRecordOutcome::AlreadyRecorded(last_outcome));
            }
            return Err(OtpDefenceError::Conflict);
        }
        let Some(position) = self
            .state
            .challenges
            .iter()
            .position(|challenge| challenge.challenge_id == challenge_id)
        else {
            return Err(OtpDefenceError::NotAvailable);
        };
        if self.state.challenges[position]
            .in_flight
            .map(|(attempt, _)| attempt)
            != Some(attempt_id)
        {
            return Err(OtpDefenceError::NotAvailable);
        }
        match outcome {
            OtpVerificationOutcome::CodeMatched => {
                let consumed = self.state.challenges.remove(position);
                self.state.last_terminal_challenge_id = Some(consumed.challenge_id);
                self.state.last_attempt = Some((
                    attempt_id,
                    consumed.challenge_id,
                    OtpRecordedOutcome::Verified,
                ));
                Ok(OtpRecordOutcome::Verified(VerifiedOtpAssertion {
                    account_id: self.state.account_id,
                    purpose: consumed.purpose,
                    email_identity: consumed.email_identity,
                    challenge_id: consumed.challenge_id,
                    observed_at: now,
                    valid_until: assertion_valid_until.expect("checked in record_outcome"),
                }))
            }
            OtpVerificationOutcome::CodeRejected => {
                let challenge = &mut self.state.challenges[position];
                challenge.in_flight = None;
                challenge.failed_attempts += 1;
                let failed_attempts = challenge.failed_attempts;
                self.state.last_attempt =
                    Some((attempt_id, challenge_id, OtpRecordedOutcome::Failed));
                let burned = failed_attempts >= OTP_MAX_FAILED_ATTEMPTS_PER_CHALLENGE;
                if burned {
                    let burned_challenge = self.state.challenges.remove(position);
                    self.state.last_terminal_challenge_id = Some(burned_challenge.challenge_id);
                }
                Ok(OtpRecordOutcome::Failed {
                    failed_attempts,
                    attempts_remaining: OTP_MAX_FAILED_ATTEMPTS_PER_CHALLENGE
                        .saturating_sub(failed_attempts),
                    burned,
                })
            }
        }
    }
}

/// Hạn admission: `begun_at + 30` nhưng không vượt hạn
/// challenge, kiểm tràn fail-closed về hạn challenge.
fn admission_expiry(begun_at: UnixSeconds, challenge_expires_at: UnixSeconds) -> UnixSeconds {
    begun_at
        .get()
        .checked_add(OTP_VERIFICATION_ADMISSION_TTL_SECS)
        .map_or(challenge_expires_at, |expiry| {
            UnixSeconds::new(expiry).min(challenge_expires_at)
        })
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    fn account() -> AccountId {
        AccountId::from_uuid(Uuid::from_u128(1)).unwrap()
    }

    fn identity(raw: u128) -> EmailIdentityId {
        EmailIdentityId::from_uuid(Uuid::from_u128(raw)).unwrap()
    }

    fn challenge_id(raw: u128) -> OtpChallengeId {
        OtpChallengeId::from_uuid(Uuid::from_u128(raw)).unwrap()
    }

    fn attempt_id(raw: u128) -> OtpVerificationAttemptId {
        OtpVerificationAttemptId::from_uuid(Uuid::from_u128(raw)).unwrap()
    }

    fn at(secs: i64) -> UnixSeconds {
        UnixSeconds::new(secs)
    }

    fn issued(defence: &mut AccountOtpDefence, raw: u128, purpose: OtpPurpose, now: i64) {
        let outcome = defence
            .issue(challenge_id(raw), purpose, identity(10), at(now))
            .unwrap();
        assert!(matches!(outcome, OtpIssueOutcome::Issued { .. }));
    }

    fn fail_once(
        defence: &mut AccountOtpDefence,
        challenge: u128,
        attempt: u128,
        purpose: OtpPurpose,
        now: i64,
    ) -> OtpRecordOutcome {
        defence
            .begin_verification(
                challenge_id(challenge),
                attempt_id(attempt),
                purpose,
                identity(10),
                at(now),
            )
            .unwrap();
        defence
            .record_outcome(
                challenge_id(challenge),
                attempt_id(attempt),
                OtpVerificationOutcome::CodeRejected,
                at(now),
            )
            .unwrap()
    }

    #[test]
    fn correct_code_consumes_challenge_once_and_binds_assertion() {
        let mut defence = AccountOtpDefence::genesis(account(), at(1_000));
        issued(&mut defence, 100, OtpPurpose::SignIn, 1_000);
        defence
            .begin_verification(
                challenge_id(100),
                attempt_id(200),
                OtpPurpose::SignIn,
                identity(10),
                at(1_010),
            )
            .unwrap();
        let outcome = defence
            .record_outcome(
                challenge_id(100),
                attempt_id(200),
                OtpVerificationOutcome::CodeMatched,
                at(1_011),
            )
            .unwrap();
        let OtpRecordOutcome::Verified(assertion) = outcome else {
            panic!("expected verified");
        };
        assert_eq!(assertion.account_id(), account());
        assert_eq!(assertion.purpose(), OtpPurpose::SignIn);
        assert_eq!(assertion.email_identity(), identity(10));
        assert_eq!(assertion.valid_until(), at(1_011 + 600));
        // Replay challenge đã tiêu thụ: generic, không cấp lại.
        assert_eq!(
            defence
                .begin_verification(
                    challenge_id(100),
                    attempt_id(201),
                    OtpPurpose::SignIn,
                    identity(10),
                    at(1_012),
                )
                .unwrap_err(),
            OtpDefenceError::NotAvailable
        );
    }

    #[test]
    fn fifth_failure_burns_and_reissue_does_not_reset_account_budget() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        for attempt in 0..5_u128 {
            let outcome = fail_once(
                &mut defence,
                100,
                200 + attempt,
                OtpPurpose::SignIn,
                10 + attempt as i64,
            );
            let OtpRecordOutcome::Failed { burned, .. } = outcome else {
                panic!("expected failed");
            };
            assert_eq!(burned, attempt == 4);
        }
        assert_eq!(
            defence
                .begin_verification(
                    challenge_id(100),
                    attempt_id(300),
                    OtpPurpose::SignIn,
                    identity(10),
                    at(20),
                )
                .unwrap_err(),
            OtpDefenceError::NotAvailable
        );
        // Cooldown 60s cùng mục đích chặn xin mã mới ngay.
        assert_eq!(
            defence
                .issue(challenge_id(101), OtpPurpose::SignIn, identity(10), at(59))
                .unwrap_err(),
            OtpDefenceError::ResendCooldown
        );
        issued(&mut defence, 101, OtpPurpose::SignIn, 60);
    }

    #[test]
    fn account_hourly_cap_shared_across_purposes_and_identities() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        // 5 challenge trong một giờ qua các mục đích khác nhau.
        for (index, purpose) in OtpPurpose::ALL.into_iter().enumerate() {
            defence
                .issue(
                    challenge_id(100 + index as u128),
                    purpose,
                    identity(10 + index as u128),
                    at(index as i64),
                )
                .unwrap();
        }
        // Challenge thứ 6 trong giờ bị chặn dù mục đích/danh
        // tính khác và đã qua cooldown của mục đích đó.
        assert_eq!(
            defence
                .issue(challenge_id(200), OtpPurpose::SignIn, identity(99), at(61))
                .unwrap_err(),
            OtpDefenceError::IssueLimitReached
        );
        // Đúng mốc cửa sổ trượt nửa mở: lần phát hành đầu rời
        // cửa sổ tại 3600.
        defence
            .issue(
                challenge_id(200),
                OtpPurpose::SignIn,
                identity(99),
                at(3_600),
            )
            .unwrap();
    }

    #[test]
    fn new_challenge_supersedes_old_same_purpose_other_identity() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::NewEmailForChange, 0);
        let outcome = defence
            .issue(
                challenge_id(101),
                OtpPurpose::NewEmailForChange,
                identity(11),
                at(60),
            )
            .unwrap();
        let OtpIssueOutcome::Issued {
            superseded_challenge_id,
            ..
        } = outcome
        else {
            panic!("expected issued");
        };
        assert_eq!(superseded_challenge_id, Some(challenge_id(100)));
        // Mã cũ chết ngay, kể cả trình đúng danh tính cũ.
        assert_eq!(
            defence
                .begin_verification(
                    challenge_id(100),
                    attempt_id(200),
                    OtpPurpose::NewEmailForChange,
                    identity(10),
                    at(61),
                )
                .unwrap_err(),
            OtpDefenceError::NotAvailable
        );
    }

    #[test]
    fn purpose_and_identity_transplant_rejected_without_burning_attempt() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::OldEmailForChange, 0);
        for (purpose, identity_raw) in [
            (OtpPurpose::NewEmailForChange, 10),
            (OtpPurpose::OldEmailForChange, 11),
            (OtpPurpose::DefensiveOldEmail, 10),
        ] {
            assert_eq!(
                defence
                    .begin_verification(
                        challenge_id(100),
                        attempt_id(200),
                        purpose,
                        identity(identity_raw),
                        at(10),
                    )
                    .unwrap_err(),
                OtpDefenceError::NotAvailable
            );
        }
        // Không lần thử nào bị đốt bởi trình sai gắn kết.
        let outcome = fail_once(&mut defence, 100, 201, OtpPurpose::OldEmailForChange, 11);
        let OtpRecordOutcome::Failed {
            failed_attempts, ..
        } = outcome
        else {
            panic!("expected failed");
        };
        assert_eq!(failed_attempts, 1);
    }

    #[test]
    fn one_in_flight_admission_and_stale_admission_counts_one_failure() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        defence
            .begin_verification(
                challenge_id(100),
                attempt_id(200),
                OtpPurpose::SignIn,
                identity(10),
                at(10),
            )
            .unwrap();
        // Lần kiểm song song khác bị chặn; retry exact trả lại
        // admission cũ không gia hạn.
        assert_eq!(
            defence
                .begin_verification(
                    challenge_id(100),
                    attempt_id(201),
                    OtpPurpose::SignIn,
                    identity(10),
                    at(11),
                )
                .unwrap_err(),
            OtpDefenceError::VerificationInFlight
        );
        let retry = defence
            .begin_verification(
                challenge_id(100),
                attempt_id(200),
                OtpPurpose::SignIn,
                identity(10),
                at(39),
            )
            .unwrap();
        assert_eq!(retry.admission_expires_at(), at(40));
        // Kết cục muộn khai đúng tại mốc hết TTL không cứu:
        // tính một sai fail-closed, khai khác kết cục đã ghi là
        // xung đột.
        assert_eq!(
            defence
                .record_outcome(
                    challenge_id(100),
                    attempt_id(200),
                    OtpVerificationOutcome::CodeMatched,
                    at(40),
                )
                .unwrap_err(),
            OtpDefenceError::Conflict
        );
        let outcome = fail_once(&mut defence, 100, 202, OtpPurpose::SignIn, 41);
        let OtpRecordOutcome::Failed {
            failed_attempts, ..
        } = outcome
        else {
            panic!("expected failed");
        };
        assert_eq!(failed_attempts, 2);
    }

    #[test]
    fn expired_challenge_rejected_at_exact_expiry() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        assert_eq!(
            defence
                .begin_verification(
                    challenge_id(100),
                    attempt_id(200),
                    OtpPurpose::SignIn,
                    identity(10),
                    at(600),
                )
                .unwrap_err(),
            OtpDefenceError::NotAvailable
        );
    }

    #[test]
    fn exact_issue_retry_idempotent_conflicting_reuse_rejected() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        let generation = defence.generation();
        let outcome = defence
            .issue(challenge_id(100), OtpPurpose::SignIn, identity(10), at(10))
            .unwrap();
        assert!(matches!(outcome, OtpIssueOutcome::AlreadyIssued { .. }));
        assert_eq!(defence.generation(), generation);
        assert_eq!(
            defence
                .issue(
                    challenge_id(100),
                    OtpPurpose::AccountCreation,
                    identity(10),
                    at(11),
                )
                .unwrap_err(),
            OtpDefenceError::Conflict
        );
    }

    #[test]
    fn clock_rollback_rejected() {
        let mut defence = AccountOtpDefence::genesis(account(), at(100));
        assert_eq!(
            defence
                .issue(challenge_id(100), OtpPurpose::SignIn, identity(10), at(99))
                .unwrap_err(),
            OtpDefenceError::ClockRollback
        );
    }

    #[test]
    fn rehydrate_round_trip_and_invariants_fail_closed() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        let record = defence.to_record();
        let rebuilt = AccountOtpDefence::rehydrate(record.clone(), account()).unwrap();
        assert_eq!(rebuilt.to_record(), record);
        let other = AccountId::from_uuid(Uuid::from_u128(2)).unwrap();
        assert_eq!(
            AccountOtpDefence::rehydrate(record.clone(), other).unwrap_err(),
            OtpDefenceError::SnapshotMismatch
        );
        let mut broken = record.clone();
        broken.challenges[0].failed_attempts = OTP_MAX_FAILED_ATTEMPTS_PER_CHALLENGE;
        assert_eq!(
            AccountOtpDefence::rehydrate(broken, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
        let mut broken = record.clone();
        broken.challenges[0].expires_at = at(601);
        assert_eq!(
            AccountOtpDefence::rehydrate(broken, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
        let mut broken = record;
        broken.generation = 0;
        assert_eq!(
            AccountOtpDefence::rehydrate(broken, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
    }

    #[test]
    fn downgrade_matrix_otp_and_passkey_never_replace_primary() {
        use AuthenticationDecision::{Allowed, DeferToSensitiveMatrix, Denied};
        use AuthenticationGoal::*;
        use PresentedAuthentication::*;
        // OTP chỉ đủ mức thấp.
        assert_eq!(
            authentication_decision(LowAssuranceSignIn, OtpOnly, true),
            Allowed
        );
        for goal in [
            DefensiveCancelOrLock,
            EnrollPasskey,
            RemovePasskey,
            SensitiveAction,
        ] {
            assert_eq!(authentication_decision(goal, OtpOnly, true), Denied);
        }
        // Passkey không thay máy chính.
        assert_eq!(
            authentication_decision(LowAssuranceSignIn, PasskeyOnly, true),
            Allowed
        );
        for goal in [
            DefensiveCancelOrLock,
            EnrollPasskey,
            RemovePasskey,
            SensitiveAction,
        ] {
            assert_eq!(authentication_decision(goal, PasskeyOnly, true), Denied);
        }
        // OTP thay passkey ở phòng thủ bị từ chối; cặp đủ khi
        // tài khoản thật có passkey hoạt động.
        assert_eq!(
            authentication_decision(DefensiveCancelOrLock, OtpAndFreshPasskey, true),
            Allowed
        );
        assert_eq!(
            authentication_decision(DefensiveCancelOrLock, OtpAndFreshPasskey, false),
            Denied
        );
        assert_eq!(
            authentication_decision(SensitiveAction, OtpAndFreshPasskey, true),
            Denied
        );
        assert_eq!(
            authentication_decision(EnrollPasskey, PrimaryDeviceReauth, false),
            Allowed
        );
        assert_eq!(
            authentication_decision(SensitiveAction, TrustedSecondaryDeviceReauth, true),
            DeferToSensitiveMatrix
        );
        for goal in [
            LowAssuranceSignIn,
            DefensiveCancelOrLock,
            EnrollPasskey,
            RemovePasskey,
            SensitiveAction,
        ] {
            assert_eq!(authentication_decision(goal, Unknown, true), Denied);
        }
    }

    fn defensive_otp_assertion(defence: &mut AccountOtpDefence, now: i64) -> VerifiedOtpAssertion {
        issued(defence, 100, OtpPurpose::DefensiveOldEmail, now);
        defence
            .begin_verification(
                challenge_id(100),
                attempt_id(200),
                OtpPurpose::DefensiveOldEmail,
                identity(10),
                at(now + 1),
            )
            .unwrap();
        let outcome = defence
            .record_outcome(
                challenge_id(100),
                attempt_id(200),
                OtpVerificationOutcome::CodeMatched,
                at(now + 2),
            )
            .unwrap();
        let OtpRecordOutcome::Verified(assertion) = outcome else {
            panic!("expected verified");
        };
        assertion
    }

    fn passkey_assertion(
        purpose: PasskeyProofPurpose,
        user_verified: bool,
        observed_at: i64,
        valid_until: i64,
    ) -> VerifiedPasskeyAssertion {
        VerifiedPasskeyAssertion::from_server_verification(
            account(),
            PasskeyId::from_uuid(Uuid::from_u128(50)).unwrap(),
            purpose,
            user_verified,
            at(observed_at),
            at(valid_until),
        )
    }

    #[test]
    fn defensive_pair_requires_both_fresh_uv_and_exact_binding() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        let otp = defensive_otp_assertion(&mut defence, 0);
        let pair = verify_defensive_otp_passkey_pair(
            otp,
            passkey_assertion(PasskeyProofPurpose::DefensiveAccountAction, true, 2, 302),
            account(),
            identity(10),
            DefensiveGoal::LockAccount,
            at(10),
        )
        .unwrap();
        assert_eq!(pair.account_id(), account());
        assert_eq!(pair.email_identity(), identity(10));

        // Thiếu user-verified: từ chối generic.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        let otp = defensive_otp_assertion(&mut defence, 0);
        assert_eq!(
            verify_defensive_otp_passkey_pair(
                otp,
                passkey_assertion(PasskeyProofPurpose::DefensiveAccountAction, false, 2, 302),
                account(),
                identity(10),
                DefensiveGoal::LockAccount,
                at(10),
            )
            .unwrap_err(),
            OtpDefenceError::NotAvailable
        );
        // Passkey mục đích đăng nhập không thay phòng thủ.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        let otp = defensive_otp_assertion(&mut defence, 0);
        assert_eq!(
            verify_defensive_otp_passkey_pair(
                otp,
                passkey_assertion(PasskeyProofPurpose::SignIn, true, 2, 302),
                account(),
                identity(10),
                DefensiveGoal::LockAccount,
                at(10),
            )
            .unwrap_err(),
            OtpDefenceError::NotAvailable
        );
        // Cửa sổ passkey quá 300 giây: từ chối dù chưa hết hạn.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        let otp = defensive_otp_assertion(&mut defence, 0);
        assert_eq!(
            verify_defensive_otp_passkey_pair(
                otp,
                passkey_assertion(PasskeyProofPurpose::DefensiveAccountAction, true, 2, 303),
                account(),
                identity(10),
                DefensiveGoal::LockAccount,
                at(10),
            )
            .unwrap_err(),
            OtpDefenceError::NotAvailable
        );
        // Sai danh tính email hiện tại: từ chối.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        let otp = defensive_otp_assertion(&mut defence, 0);
        assert_eq!(
            verify_defensive_otp_passkey_pair(
                otp,
                passkey_assertion(PasskeyProofPurpose::DefensiveAccountAction, true, 2, 302),
                account(),
                identity(11),
                DefensiveGoal::LockAccount,
                at(10),
            )
            .unwrap_err(),
            OtpDefenceError::NotAvailable
        );
    }

    #[test]
    fn public_code_is_generic_for_every_error() {
        for error in [
            OtpDefenceError::NotAvailable,
            OtpDefenceError::ResendCooldown,
            OtpDefenceError::IssueLimitReached,
            OtpDefenceError::VerificationInFlight,
            OtpDefenceError::Conflict,
            OtpDefenceError::ClockRollback,
            OtpDefenceError::InvalidRecord,
            OtpDefenceError::SnapshotMismatch,
            OtpDefenceError::Overflow,
        ] {
            assert_eq!(error.public_code(), "otp.not_available");
        }
    }
    #[test]
    fn qa_attempt_reuse_and_record_retry_exact() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        issued(&mut defence, 101, OtpPurpose::AccountCreation, 1);
        defence
            .begin_verification(
                challenge_id(100),
                attempt_id(200),
                OtpPurpose::SignIn,
                identity(10),
                at(2),
            )
            .unwrap();
        // Cùng attempt đang bay ở challenge khác: xung đột.
        assert_eq!(
            defence
                .begin_verification(
                    challenge_id(101),
                    attempt_id(200),
                    OtpPurpose::AccountCreation,
                    identity(10),
                    at(3),
                )
                .unwrap_err(),
            OtpDefenceError::Conflict
        );
        defence
            .record_outcome(
                challenge_id(100),
                attempt_id(200),
                OtpVerificationOutcome::CodeRejected,
                at(4),
            )
            .unwrap();
        // Retry exact ghi kết cục: AlreadyRecorded, không đếm đôi.
        let generation = defence.generation();
        let outcome = defence
            .record_outcome(
                challenge_id(100),
                attempt_id(200),
                OtpVerificationOutcome::CodeRejected,
                at(5),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            OtpRecordOutcome::AlreadyRecorded(OtpRecordedOutcome::Failed)
        ));
        assert_eq!(defence.generation(), generation);
        // Attempt đã ghi không mở lần kiểm thứ hai.
        assert_eq!(
            defence
                .begin_verification(
                    challenge_id(100),
                    attempt_id(200),
                    OtpPurpose::SignIn,
                    identity(10),
                    at(6),
                )
                .unwrap_err(),
            OtpDefenceError::Conflict
        );
    }

    #[test]
    fn qa_generation_increments_exactly_once_with_stale_observation() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        issued(&mut defence, 101, OtpPurpose::AccountCreation, 1);
        defence
            .begin_verification(
                challenge_id(100),
                attempt_id(200),
                OtpPurpose::SignIn,
                identity(10),
                at(2),
            )
            .unwrap();
        defence
            .begin_verification(
                challenge_id(101),
                attempt_id(201),
                OtpPurpose::AccountCreation,
                identity(10),
                at(3),
            )
            .unwrap();
        let generation = defence.generation();
        // Admission thứ nhất hết TTL tại 32; ghi đúng challenge
        // thứ hai tại 32: stale + verified trong một lần gọi,
        // generation tăng đúng một.
        defence
            .record_outcome(
                challenge_id(101),
                attempt_id(201),
                OtpVerificationOutcome::CodeMatched,
                at(32),
            )
            .unwrap();
        assert_eq!(defence.generation(), generation + 1);
    }

    #[test]
    fn qa_extreme_time_and_generation_fail_closed_without_mutation() {
        // Khẳng định cửa sổ cực trị không qua kiểm tươi.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        let otp = defensive_otp_assertion(&mut defence, 0);
        let extreme = VerifiedPasskeyAssertion::from_server_verification(
            account(),
            PasskeyId::from_uuid(Uuid::from_u128(50)).unwrap(),
            PasskeyProofPurpose::DefensiveAccountAction,
            true,
            at(i64::MIN),
            at(i64::MAX),
        );
        assert_eq!(
            verify_defensive_otp_passkey_pair(
                otp,
                extreme,
                account(),
                identity(10),
                DefensiveGoal::LockAccount,
                at(10),
            )
            .unwrap_err(),
            OtpDefenceError::NotAvailable
        );
        // Issue gần i64::MAX: tràn hạn, không mutate.
        let mut defence = AccountOtpDefence::genesis(account(), at(i64::MAX - 599));
        let before = defence.to_record();
        assert_eq!(
            defence
                .issue(
                    challenge_id(100),
                    OtpPurpose::SignIn,
                    identity(10),
                    at(i64::MAX - 599),
                )
                .unwrap_err(),
            OtpDefenceError::Overflow
        );
        assert_eq!(defence.to_record(), before);
        // Generation MAX trong bản ghi: rehydrate từ chối.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        let mut record = defence.to_record();
        record.generation = u64::MAX;
        assert_eq!(
            AccountOtpDefence::rehydrate(record, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
    }

    #[test]
    fn qa_rehydrate_rejects_unreachable_states() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        let record = defence.to_record();
        // Challenge sống thiếu bản ghi phát hành.
        let mut broken = record.clone();
        broken.issues.clear();
        assert_eq!(
            AccountOtpDefence::rehydrate(broken, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
        // Issues vượt trần trạng thái thật.
        let mut broken = record.clone();
        broken.issues = (0..6)
            .map(|index| OtpIssueRecord {
                purpose: OtpPurpose::SignIn,
                email_identity: identity(10),
                issued_at: at(index * 3_600),
            })
            .collect();
        broken.last_event_at = at(5 * 3_600);
        assert_eq!(
            AccountOtpDefence::rehydrate(broken, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
        // Hai issue cùng mục đích trong cooldown.
        let mut broken = record;
        broken.issues.push(OtpIssueRecord {
            purpose: OtpPurpose::SignIn,
            email_identity: identity(11),
            issued_at: at(30),
        });
        broken.last_event_at = at(30);
        assert_eq!(
            AccountOtpDefence::rehydrate(broken, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
    }

    #[test]
    fn qa_admission_expiry_capped_at_challenge_expiry() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        let admission = defence
            .begin_verification(
                challenge_id(100),
                attempt_id(200),
                OtpPurpose::SignIn,
                identity(10),
                at(590),
            )
            .unwrap();
        assert_eq!(admission.admission_expires_at(), at(600));
    }

    #[test]
    fn qa_defensive_pair_carries_goal_and_expiry() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        let otp = defensive_otp_assertion(&mut defence, 0);
        let change_id = EmailChangeId::from_uuid(Uuid::from_u128(60)).unwrap();
        let pair = verify_defensive_otp_passkey_pair(
            otp,
            passkey_assertion(PasskeyProofPurpose::DefensiveAccountAction, true, 2, 302),
            account(),
            identity(10),
            DefensiveGoal::CancelEmailChange { change_id },
            at(10),
        )
        .unwrap();
        assert_eq!(pair.goal(), DefensiveGoal::CancelEmailChange { change_id });
        assert_eq!(pair.valid_until(), at(302));
        assert!(pair.is_fresh_at(at(301)));
        assert!(!pair.is_fresh_at(at(302)));
    }

    #[test]
    fn qa_matrix_without_active_passkey_and_replace_primary() {
        use AuthenticationDecision::{Allowed, Denied};
        use AuthenticationGoal::*;
        use PresentedAuthentication::*;
        assert_eq!(
            authentication_decision(LowAssuranceSignIn, PasskeyOnly, false),
            Denied
        );
        for presented in [
            OtpOnly,
            PasskeyOnly,
            OtpAndFreshPasskey,
            TrustedSecondaryDeviceReauth,
        ] {
            assert_eq!(
                authentication_decision(ReplacePrimaryDevice, presented, true),
                Denied
            );
        }
        assert_eq!(
            authentication_decision(ReplacePrimaryDevice, PrimaryDeviceReauth, true),
            Allowed
        );
    }
    #[test]
    fn qa_rehydrate_rejects_replayed_verified_and_reset_failures() {
        // Challenge đã tiêu thụ bị chèn lại vào bản ghi.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        defence
            .begin_verification(
                challenge_id(100),
                attempt_id(200),
                OtpPurpose::SignIn,
                identity(10),
                at(1),
            )
            .unwrap();
        defence
            .record_outcome(
                challenge_id(100),
                attempt_id(200),
                OtpVerificationOutcome::CodeMatched,
                at(2),
            )
            .unwrap();
        let mut record = defence.to_record();
        record.last_terminal_challenge_id = None;
        record.challenges.push(OtpChallengeRecord {
            challenge_id: challenge_id(100),
            purpose: OtpPurpose::SignIn,
            email_identity: identity(10),
            issued_at: at(0),
            expires_at: at(600),
            failed_attempts: 0,
            in_flight_attempt_id: None,
            in_flight_begun_at: None,
        });
        assert_eq!(
            AccountOtpDefence::rehydrate(record, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
        // failed_attempts bị reset về 0 sau lần sai đã ghi.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        fail_once(&mut defence, 100, 200, OtpPurpose::SignIn, 1);
        let mut record = defence.to_record();
        record.challenges[0].failed_attempts = 0;
        assert_eq!(
            AccountOtpDefence::rehydrate(record, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
    }

    #[test]
    fn qa_cross_namespace_uuid_rejected_and_record_round_trips() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        issued(&mut defence, 101, OtpPurpose::AccountCreation, 1);
        // Attempt UUID trùng challenge đang hoạt động khác.
        assert_eq!(
            defence
                .begin_verification(
                    challenge_id(100),
                    attempt_id(101),
                    OtpPurpose::SignIn,
                    identity(10),
                    at(2),
                )
                .unwrap_err(),
            OtpDefenceError::Conflict
        );
        defence
            .begin_verification(
                challenge_id(100),
                attempt_id(200),
                OtpPurpose::SignIn,
                identity(10),
                at(2),
            )
            .unwrap();
        // Challenge UUID trùng attempt đang bay.
        assert_eq!(
            defence
                .issue(
                    challenge_id(200),
                    OtpPurpose::DefensiveOldEmail,
                    identity(10),
                    at(3),
                )
                .unwrap_err(),
            OtpDefenceError::Conflict
        );
        let record = defence.to_record();
        let rebuilt = AccountOtpDefence::rehydrate(record.clone(), account()).unwrap();
        assert_eq!(rebuilt.to_record(), record);
    }

    #[test]
    fn qa_defensive_pair_not_fresh_before_verified_at() {
        let mut defence = AccountOtpDefence::genesis(account(), at(1_000));
        let otp = defensive_otp_assertion(&mut defence, 1_000);
        let pair = verify_defensive_otp_passkey_pair(
            otp,
            passkey_assertion(
                PasskeyProofPurpose::DefensiveAccountAction,
                true,
                1_002,
                1_302,
            ),
            account(),
            identity(10),
            DefensiveGoal::LockAccount,
            at(1_010),
        )
        .unwrap();
        assert!(!pair.is_fresh_at(at(0)));
        assert!(!pair.is_fresh_at(at(1_009)));
        assert!(pair.is_fresh_at(at(1_010)));
    }
    #[test]
    fn qa_rehydrate_rejects_expired_challenge_without_issues() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        let mut record = defence.to_record();
        record.issues.clear();
        record.last_event_at = at(600);
        record.generation = 10;
        assert_eq!(
            AccountOtpDefence::rehydrate(record, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
    }

    #[test]
    fn qa_attempt_uuid_against_terminal_tombstone_conflicts() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        issued(&mut defence, 101, OtpPurpose::AccountCreation, 1);
        // Phát hành tại 600 gỡ challenge 100 hết hạn: tombstone.
        issued(&mut defence, 102, OtpPurpose::DefensiveOldEmail, 600);
        assert_eq!(
            defence
                .begin_verification(
                    challenge_id(102),
                    attempt_id(100),
                    OtpPurpose::DefensiveOldEmail,
                    identity(10),
                    at(600),
                )
                .unwrap_err(),
            OtpDefenceError::Conflict
        );
    }
}
