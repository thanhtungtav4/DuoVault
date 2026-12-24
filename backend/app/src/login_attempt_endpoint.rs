//! Composite login attempt fake: nối rate-limit tiền-xác-thực
//! ([`LoginAttemptRateLimiter`]) đứng trước seam xác thực và
//! register phiên hậu-xác-thực ([`LoginSessionEndpoint`]) vào
//! đúng một call-site. Chưa router/`main`/HTTP/DTO, chưa xác
//! thực thật (passkey/OTP/credential), chưa suy digest khóa
//! thật; **BLOCK expose HTTP login vẫn nguyên** tới khi có xác
//! thực thật + chống lạm dụng tầng HTTP + persistence limiter.
//! Cấm diễn đạt composite này là "đã xác thực" hay "chống dò":
//! nó chỉ đóng thứ tự admission → verify-seam → register trong
//! fake/in-memory.
//!
//! # Hợp đồng (thứ tự đóng cứng)
//!
//! - [`LoginAttemptEndpoint`] mượn **bắt buộc**
//!   `&LoginAttemptRateLimiter` (cấm `Option`/`Default`/limiter
//!   tươi mỗi request — limiter tươi là reset/chia quota như đa
//!   instance; một limiter dùng chung cho mọi attempt của tiến
//!   trình là kỷ luật wiring) và tái dùng
//!   [`LoginSessionEndpoint`] trên bundle store + tuổi phiên do
//!   cấu hình server gắn lúc dựng. Constructor
//!   [`LoginAttemptEndpoint::new`] chối tuổi phiên 0 generic
//!   qua chính [`LoginSessionEndpoint::new`], không hằng TTL
//!   bịa, không `Default`.
//! - Một thao tác duy nhất
//!   [`LoginAttemptEndpoint::attempt_login`], thứ tự cố định,
//!   không pre-check nào trước admission (không lookup tài
//!   khoản/bundle resolve/kiểm credential/HMAC/trục email —
//!   lookup trước admission là oracle liệt kê + tải không gác;
//!   không trục email/tài khoản có chủ đích, xem doc
//!   [`crate::login_attempt_rate_limiter`]):
//!   (1) `admit_login_attempt(device_key, ip_key, server_now)`
//!   đúng một lần, việc đầu tiên; (2) limiter chối là dừng ngay
//!   — không gọi `verify`, không chạm store, lỗi generic;
//!   (3) admission cấp thì quota **đã tiêu hao, không hoàn,
//!   không reset khi thành công, không bypass** ở mọi kết cục
//!   phía sau, kể cả `verify` trả `None`, register thất bại và
//!   `verify` panic (không `catch_unwind`: panic lan ra caller,
//!   quota vẫn tiêu, không phiên nào được tạo, limiter không
//!   poison vì khóa limiter đã nhả trước khi `verify` chạy);
//!   (4) `verify(server_now)` đúng một lần, không giữ khóa
//!   limiter/store nào trong lúc chạy; (5) `None` (credential
//!   sai/unknown/không xác thực được — không phân biệt) là lỗi
//!   generic, không register; (6) `Some(assertion)` thì
//!   `register_login_session(assertion, server_now)` đúng một
//!   lần, ngữ nghĩa cửa sổ khẳng định/máy `Revoked`/chưa
//!   genesis/trùng phiên/đầy trần giữ nguyên của facade register
//!   (xem doc [`crate::login_session_endpoint`]). Cùng một
//!   `server_now` phía server cho cả ba bước, không bao giờ từ
//!   request; known/unknown tiêu quota như nhau vì admission
//!   đứng trước mọi phân biệt. Không idempotent, cấm retry mù:
//!   thử lại là attempt mới, qua admission mới và đếm thêm.
//! - Mọi lỗi — limiter chối, `verify` `None`, register thất bại,
//!   tuổi phiên 0 — là một [`LoginSessionEndpointError`] duy
//!   nhất sẵn có, `public_code` generic `auth.not_available`,
//!   không error type/mã/literal mới, không `source()`, không
//!   `retry_after`, không phân biệt trục/lý do từ ngoài.
//! - Khóa trục là hai newtype digest mờ riêng
//!   ([`LoginAttemptDeviceKey`]/[`LoginAttemptIpKey`], mint
//!   `pub(crate)` sealed ngoài crate) do caller suy ra trước
//!   khi gọi; composite không nhận ID/IP/digest trần, không tự
//!   suy digest, không mint khẳng định/phiên.
//!
//! # Giới hạn trung thực / residual G1
//!
//! - `verify` là **closure seam fake**, không phải xác thực
//!   thật: composite chỉ chứng minh thứ tự gọi trong một lần
//!   `attempt_login`, không chứng minh caller không xác thực
//!   eager/mint khẳng định sẵn trước khi gọi rồi trả khẳng định
//!   có sẵn từ closure (khi đó credential đã bị kiểm ngoài
//!   admission và quota chỉ đếm hình thức), không chứng minh
//!   khẳng định trong `Some` đến từ kiểm credential thật —
//!   mint khẳng định vẫn là kỷ luật call-site trong crate.
//!   Quota đếm lần gọi closure, không đếm số lần kiểm bên
//!   trong closure. Wiring thật phải kiểm credential **bên
//!   trong** bước sau admission, trong lib crate này, với
//!   **một admission = đúng một lần kiểm credential** (một
//!   ứng viên credential duy nhất): cấm batch/vòng lặp kiểm
//!   nhiều ứng viên trong một closure dưới một quota; mỗi
//!   ứng viên thêm là một `attempt_login` mới qua admission
//!   mới. Cấm diễn đạt "thiết bị/tài khoản đã xác thực".
//! - Khóa thiết bị **không đối chiếu** `device_id` trong khẳng
//!   định: composite không biết digest khóa ứng với máy nào,
//!   nên trình định danh nạn nhân đốt quota thiết bị nạn nhân
//!   được, xoay định danh thiết bị giả mạo chỉ còn trục IP là
//!   trục cứng, và khẳng định của máy này vẫn qua được dưới
//!   quota khóa của máy khác. Đối chiếu khóa↔máy (attestation/
//!   suy digest bind máy) chưa chốt G1. IP dùng chung NAT/CGNAT
//!   chạm trần chặn người thật cùng IP; IP thật chỉ sau proxy
//!   tin cậy + gộp biểu diễn tương đương là kỷ luật call-site.
//! - Register trực tiếp vẫn bypass: mã trong crate gọi thẳng
//!   [`LoginSessionEndpoint::register_login_session`] (facade
//!   hậu-xác-thực không tự gác rate-limit) là bỏ qua admission
//!   hoàn toàn — chỉ composite này gác. Ngoài crate không mint
//!   khẳng định trực tiếp được hôm nay, nhưng kỷ luật call-site
//!   trong crate không được chứng minh bởi composite.
//! - Timing/activity oracle còn nguyên: chối-limiter nhanh hơn
//!   kiểm credential, quét toàn trục lúc đầy trần khóa là oracle
//!   mạnh hơn, trạng thái chạm trần/timing dò được mức hoạt
//!   động đăng nhập của một khóa thiết bị/IP (xem doc limiter).
//!   Fake/in-memory một tiến trình: restart mất bộ đếm, đa
//!   instance chia quota, chưa persistence limiter/phiên, chưa
//!   lockout tài khoản (chạm trần không phải lockout), chưa
//!   kiểm `account_state`/restriction, chưa thu hồi phiên cũ
//!   khi login. Không tick gate/nâng AC/khóa crypto, không
//!   phải bằng chứng G1/production.
//!
//! Tripwire `compile_fail` dưới đây: hoán đổi hai khóa, truyền
//! `[u8; 32]` trần thay khóa (từng trục một block riêng) và
//! `Default` đều không biên dịch được từ crate ngoài.
//! Disclaimer blindness: block xanh chỉ chứng minh chữ ký hôm
//! nay không nhận khóa hoán đổi/digest trần và không có
//! `Default`; không chứng minh caller không verify eager/mint
//! sẵn, không chứng minh khóa ứng đúng máy trong khẳng định,
//! một limiter dùng chung, hay không bypass qua register trực
//! tiếp trong crate/endpoint/store `pub` khác. Wiring tương
//! lai (router/resolver/suy digest HMAC/kiểm credential thật)
//! phải nằm trong lib crate này, `main.rs` chỉ `build_router`;
//! cấm nới mint khóa/khẳng định lại `pub`, cấm shim/wrapper/
//! `pub use` lách, cấm facade `pub` nhận ID/digest trần rồi
//! mint hộ.
//!
//! ```compile_fail
//! use duovault_app::login_attempt_endpoint::LoginAttemptEndpoint;
//! use duovault_app::login_attempt_rate_limiter::{
//!     LoginAttemptDeviceKey, LoginAttemptIpKey,
//! };
//! use duovault_domain::invite::UnixSeconds;
//! fn swapped(
//!     endpoint: &LoginAttemptEndpoint<'_>,
//!     device: LoginAttemptDeviceKey,
//!     ip: LoginAttemptIpKey,
//! ) {
//!     let _ = endpoint.attempt_login(ip, device, UnixSeconds::new(0), |_| None);
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::login_attempt_endpoint::LoginAttemptEndpoint;
//! use duovault_app::login_attempt_rate_limiter::LoginAttemptIpKey;
//! use duovault_domain::invite::UnixSeconds;
//! fn raw_device_digest(
//!     endpoint: &LoginAttemptEndpoint<'_>,
//!     ip: LoginAttemptIpKey,
//! ) {
//!     let _ = endpoint.attempt_login([0u8; 32], ip, UnixSeconds::new(0), |_| None);
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::login_attempt_endpoint::LoginAttemptEndpoint;
//! use duovault_app::login_attempt_rate_limiter::LoginAttemptDeviceKey;
//! use duovault_domain::invite::UnixSeconds;
//! fn raw_ip_digest(
//!     endpoint: &LoginAttemptEndpoint<'_>,
//!     device: LoginAttemptDeviceKey,
//! ) {
//!     let _ = endpoint.attempt_login(device, [0u8; 32], UnixSeconds::new(0), |_| None);
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::login_attempt_endpoint::LoginAttemptEndpoint;
//! fn defaults<'a>() -> LoginAttemptEndpoint<'a> {
//!     LoginAttemptEndpoint::default()
//! }
//! ```

use std::fmt;

use duovault_domain::invite::UnixSeconds;

use crate::auth_scope::AuthenticatedScope;
use crate::device_registry_bundle::DeviceRegistryBundleStore;
use crate::login_attempt_rate_limiter::{
    LoginAttemptDeviceKey, LoginAttemptIpKey, LoginAttemptRateLimiter,
};
use crate::login_session_endpoint::{
    LoginSessionEndpoint, LoginSessionEndpointError, VerifiedLoginAssertion,
};

/// Composite login attempt fake: admission rate-limit
/// tiền-xác-thực → seam `verify` → register phiên
/// hậu-xác-thực (hợp đồng + residual ở doc module). Mượn
/// limiter bắt buộc và tái dùng facade register; không
/// `Default`, không limiter tươi tự dựng.
pub struct LoginAttemptEndpoint<'a> {
    rate_limiter: &'a LoginAttemptRateLimiter,
    login_session: LoginSessionEndpoint<'a>,
}

impl fmt::Debug for LoginAttemptEndpoint<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LoginAttemptEndpoint(..)")
    }
}

impl<'a> LoginAttemptEndpoint<'a> {
    /// Dựng composite từ limiter dùng chung bắt buộc, bundle
    /// store và tuổi phiên đăng nhập (giây) do cấu hình server
    /// chốt.
    ///
    /// # Errors
    /// [`LoginSessionEndpointError`] generic khi tuổi phiên
    /// bằng 0, qua chính [`LoginSessionEndpoint::new`].
    pub fn new(
        rate_limiter: &'a LoginAttemptRateLimiter,
        bundle_store: &'a DeviceRegistryBundleStore,
        session_ttl_secs: u64,
    ) -> Result<Self, LoginSessionEndpointError> {
        Ok(Self {
            rate_limiter,
            login_session: LoginSessionEndpoint::new(bundle_store, session_ttl_secs)?,
        })
    }

    /// Một attempt đăng nhập: admission rate-limit đúng một
    /// lần việc đầu tiên, cấp rồi mới gọi `verify(server_now)`
    /// đúng một lần không giữ khóa, `Some` mới register phiên
    /// đúng một lần (thứ tự đóng cứng + quota tiêu hao không
    /// hoàn/reset/bypass mọi kết cục kể cả `verify` panic: doc
    /// module). Wiring thật: một admission = đúng một lần
    /// kiểm credential, cấm batch nhiều ứng viên trong một
    /// closure (doc module). Thử lại là attempt mới.
    ///
    /// # Errors
    /// [`LoginSessionEndpointError`] generic duy nhất cho mọi
    /// nguyên nhân: limiter chối, `verify` trả `None`,
    /// register thất bại.
    pub fn attempt_login<F>(
        &self,
        device_key: LoginAttemptDeviceKey,
        ip_key: LoginAttemptIpKey,
        server_now: UnixSeconds,
        verify: F,
    ) -> Result<AuthenticatedScope, LoginSessionEndpointError>
    where
        F: FnOnce(UnixSeconds) -> Option<VerifiedLoginAssertion>,
    {
        // (1) Admission đầu tiên, đúng một lần, không pre-check:
        // chối là không gọi verify, không chạm store.
        self.rate_limiter
            .admit_login_attempt(device_key, ip_key, server_now)
            .map_err(|_| LoginSessionEndpointError)?;
        // (2) Quota đã tiêu hao từ đây, không hoàn/reset/bypass
        // mọi kết cục gồm panic (không catch_unwind). Khóa
        // limiter đã nhả trong admit; verify chạy không giữ khóa.
        let assertion = verify(server_now).ok_or(LoginSessionEndpointError)?;
        // (3) Đúng một lần register hậu-xác-thực qua facade sẵn
        // có; mọi lỗi của nó đã là generic duy nhất.
        self.login_session
            .register_login_session(assertion, server_now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::atomic_grant::ServerExpectedGrantBinding;
    use crate::auth_scope::AuthSessionId;
    use crate::device_registry_bundle::DeviceRegistryBundleStoreLimits;
    use crate::device_registry_endpoint::DeviceRegistryEndpoint;
    use crate::login_attempt_rate_limiter::LoginAttemptRateLimiterLimits;
    use crate::session_registry::SessionLedger;
    use duovault_domain::account_audit_log::AccountAuditLogPolicy;
    use duovault_domain::account_creation::{
        AccountCreationPolicy, AccountCreationRequest, RecoverySetup,
        VerifiedAccountEmailOtpAssertion, VerifiedVaultGenesisAssertion,
    };
    use duovault_domain::device_directive::DeviceDirectivePolicy;
    use duovault_domain::device_registry::{
        DeviceRegistrySnapshot, EnrollmentEvidence, PendingDeviceBinding,
        VerifiedPendingDeviceRequestAssertion, VerifiedRecoveryKeyEnrollmentAssertion,
    };
    use duovault_domain::email_change::EmailIdentityAvailability;
    use duovault_domain::ids::{
        AccountCreationOperationId, AccountId, DeviceId, DeviceOperationId, EmailIdentityId,
        PendingDeviceEnrollmentId, SensitiveOperationId, VaultBackupOperationId,
    };
    use duovault_domain::lease::AccountState;
    use duovault_domain::operation_ledger::{
        AccountOperationLedgerPolicy, OperationIntentFingerprint,
    };
    use duovault_domain::quota_ledger::AccountQuotaLedgerPolicy;
    use duovault_domain::sensitive_action::{
        AccountRestriction, DeviceTrustState, ReauthenticationMethod, SensitiveAction,
        SensitiveActionContext, SensitiveActionPolicy, SensitiveGrantBinding,
        SessionAuthentication, VerifiedReauthentication, authorize_sensitive_action,
    };
    use duovault_domain::vault_backup::VaultBackupPolicy;
    use std::cell::Cell;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use uuid::Uuid;

    const T0: i64 = 1_700_000_000;
    const TTL: u64 = 3_600;
    // Trần CTO-AUTH-01 bổ sung 24/12/2026, pin literal như test
    // limiter: đổi hằng là test này phải xem lại có chủ đích.
    const DEVICE_CAP: usize = 20;
    const IP_CAP: usize = 60;

    fn at(offset: i64) -> UnixSeconds {
        UnixSeconds::new(T0 + offset)
    }

    fn new_session() -> AuthSessionId {
        AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap()
    }

    fn digest(seed: u32) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&seed.to_be_bytes());
        bytes[31] = 0xA5;
        bytes
    }

    fn device_key(seed: u32) -> LoginAttemptDeviceKey {
        LoginAttemptDeviceKey::from_server_derived_digest(digest(seed))
    }

    fn ip_key(seed: u32) -> LoginAttemptIpKey {
        LoginAttemptIpKey::from_server_derived_digest(digest(1_000_000 + seed))
    }

    fn big_limiter() -> LoginAttemptRateLimiter {
        LoginAttemptRateLimiter::new(LoginAttemptRateLimiterLimits::new(4096, 4096).unwrap())
    }

    fn make_bundle(max_sessions: usize) -> DeviceRegistryBundleStore {
        DeviceRegistryBundleStore::new(
            DeviceRegistryBundleStoreLimits {
                max_bundles: 8,
                max_entries_per_bundle: 32,
                max_refs_per_bundle: 64,
                max_operation_refs_per_bundle: 64,
            },
            SessionLedger::new(max_sessions).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
        )
        .unwrap()
    }

    fn genesis_bundle(bundle: &DeviceRegistryBundleStore, account: AccountId, primary: DeviceId) {
        let operation = AccountCreationOperationId::new();
        let email = EmailIdentityId::new();
        let request = AccountCreationRequest {
            operation_id: operation,
            account_id: account,
            email_identity: email,
            device_id: primary,
            backup_operation_id: VaultBackupOperationId::new(),
            availability: EmailIdentityAvailability::Available,
            policy: AccountCreationPolicy {
                max_assertion_window_seconds: 600,
            },
            backup_policy: VaultBackupPolicy {
                max_assertion_window_seconds: 300,
                min_retained_complete: 2,
                max_tracked_snapshots: 6,
                restore_pin_ttl_seconds: 3600,
            },
            audit_policy: AccountAuditLogPolicy {
                max_tracked_entries: 100,
                retention_seconds: 90 * 24 * 60 * 60,
            },
            quota_policy: AccountQuotaLedgerPolicy {
                max_tracked_entries: 1000,
                terminal_retention_seconds: 90 * 24 * 60 * 60,
            },
            operation_ledger_policy: AccountOperationLedgerPolicy {
                max_tracked_entries: 10_000,
            },
            operation_ledger_fingerprint: OperationIntentFingerprint::from_bytes([0x5A; 32]),
            directive_policy: DeviceDirectivePolicy {
                max_tracked_entries: 100,
                terminal_retention_seconds: 90 * 24 * 60 * 60,
                max_assertion_window_seconds: 600,
            },
            now: at(0),
        };
        let otp = VerifiedAccountEmailOtpAssertion::from_server_verification(
            account,
            operation,
            email,
            at(-60),
            at(240),
        );
        let vault = VerifiedVaultGenesisAssertion::from_server_verification(
            account,
            operation,
            primary,
            RecoverySetup::File,
            at(-60),
            at(240),
        );
        assert_eq!(
            bundle
                .create_genesis_registry(request, otp, vault)
                .unwrap()
                .generation(),
            1
        );
    }

    /// Khẳng định chuẩn cho attempt tại `now`: quan sát 10 giây
    /// trước, cửa sổ 110 giây.
    fn assertion(
        account: AccountId,
        device: DeviceId,
        session: AuthSessionId,
        now: i64,
    ) -> VerifiedLoginAssertion {
        VerifiedLoginAssertion::from_server_verification(
            account,
            device,
            session,
            at(now - 10),
            at(now + 100),
        )
    }

    fn session_live(
        bundle: &DeviceRegistryBundleStore,
        account: AccountId,
        device: DeviceId,
        session: AuthSessionId,
        now: i64,
    ) -> bool {
        bundle.generation(account, device, session, at(now)).is_ok()
    }

    fn assert_generic(error: LoginSessionEndpointError) {
        assert_eq!(error, LoginSessionEndpointError);
        assert_eq!(error.public_code(), "auth.not_available");
        assert_eq!(error.public_code(), duovault_contracts::AUTH_NOT_AVAILABLE);
        assert_eq!(format!("{error:?}"), "LoginSessionEndpointError");
        assert_eq!(format!("{error}"), "auth not available");
        assert!(std::error::Error::source(&error).is_none());
    }

    /// Attempt `verify` trả `None`, đếm số lần closure được gọi.
    fn attempt_none(
        endpoint: &LoginAttemptEndpoint<'_>,
        device: u32,
        ip: u32,
        now: i64,
        verify_calls: &Cell<usize>,
    ) -> Result<AuthenticatedScope, LoginSessionEndpointError> {
        endpoint.attempt_login(device_key(device), ip_key(ip), at(now), |_| {
            verify_calls.set(verify_calls.get() + 1);
            None
        })
    }

    /// Sau đúng một quota đã tiêu trên khóa thiết bị `device`
    /// (IP xoay), còn đúng `DEVICE_CAP - 1` admission rồi chối
    /// và `verify` không được gọi ở lần chối.
    fn assert_one_device_quota_consumed(
        endpoint: &LoginAttemptEndpoint<'_>,
        device: u32,
        now: i64,
    ) {
        let calls = Cell::new(0);
        for i in 0..(DEVICE_CAP - 1) as u32 {
            assert_generic(attempt_none(endpoint, device, 500 + i, now, &calls).unwrap_err());
        }
        assert_eq!(calls.get(), DEVICE_CAP - 1);
        assert_generic(attempt_none(endpoint, device, 999, now, &calls).unwrap_err());
        assert_eq!(
            calls.get(),
            DEVICE_CAP - 1,
            "limiter chối thì verify không gọi"
        );
    }

    fn snapshot(account: AccountId, primary: DeviceId) -> DeviceRegistrySnapshot {
        DeviceRegistrySnapshot {
            account_id: account,
            account_state: AccountState::Active,
            restriction: AccountRestriction::None,
            primary_device_id: primary,
        }
    }

    fn binding() -> PendingDeviceBinding {
        PendingDeviceBinding {
            fingerprint_digest: [7; 32],
            platform_digest: [9; 32],
            digest_version: 1,
        }
    }

    fn expected_grant_binding() -> ServerExpectedGrantBinding {
        ServerExpectedGrantBinding::from_server_computation(SensitiveGrantBinding {
            param_digest: [1; 32],
            fence_digest: [2; 32],
            audience_digest: [3; 32],
            digest_version: 1,
        })
    }

    /// Enroll máy phụ qua register trực tiếp (bypass composite,
    /// residual doc module) + endpoint sổ thiết bị thật.
    fn enroll_secondary(
        bundle: &DeviceRegistryBundleStore,
        account: AccountId,
        primary: DeviceId,
        secondary: DeviceId,
    ) -> AuthSessionId {
        let session = new_session();
        LoginSessionEndpoint::new(bundle, TTL)
            .unwrap()
            .register_login_session(assertion(account, secondary, session, 50), at(50))
            .unwrap();
        let endpoint = DeviceRegistryEndpoint::new(bundle, 600);
        let scope =
            AuthenticatedScope::from_server_verification(account, secondary, session, at(50));
        let pending_id = PendingDeviceEnrollmentId::new();
        endpoint
            .begin_pending_device(
                &scope,
                1,
                &snapshot(account, primary),
                VerifiedPendingDeviceRequestAssertion::from_server_verification_with_session(
                    account,
                    pending_id,
                    secondary,
                    binding(),
                    at(90),
                    at(200),
                    session.session_binding(),
                ),
                at(100),
            )
            .unwrap();
        let operation = DeviceOperationId::new();
        endpoint
            .enroll_device(
                &scope,
                2,
                operation,
                secondary,
                &snapshot(account, primary),
                EnrollmentEvidence::RecoveryKey(
                    VerifiedRecoveryKeyEnrollmentAssertion::from_server_verification_with_session(
                        account,
                        operation,
                        secondary,
                        pending_id,
                        binding(),
                        at(140),
                        at(250),
                        session.session_binding(),
                    ),
                ),
                at(150),
                None,
            )
            .unwrap();
        session
    }

    fn revoke_primary(
        bundle: &DeviceRegistryBundleStore,
        account: AccountId,
        primary: DeviceId,
        secondary: DeviceId,
        secondary_session: AuthSessionId,
    ) {
        let operation = DeviceOperationId::new();
        let grant = authorize_sensitive_action(
            SensitiveActionContext {
                account_id: account,
                account_state: AccountState::Active,
                device_id: Some(secondary),
                device_trust: DeviceTrustState::TrustedSecondary,
                session_authentication: SessionAuthentication::TrustedDevice,
                restriction: AccountRestriction::None,
            },
            SensitiveAction::RevokeDevice {
                target_device: primary,
            },
            Some(
                VerifiedReauthentication::from_server_verification_with_binding_and_session(
                    account,
                    Some(secondary),
                    SensitiveOperationId::from_uuid(operation.as_uuid()).unwrap(),
                    SensitiveAction::RevokeDevice {
                        target_device: primary,
                    },
                    ReauthenticationMethod::RecoveryKey,
                    at(290),
                    at(400),
                    SensitiveGrantBinding {
                        param_digest: [1; 32],
                        fence_digest: [2; 32],
                        audience_digest: [3; 32],
                        digest_version: 1,
                    },
                    secondary_session.session_binding(),
                ),
            ),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            at(300),
        )
        .unwrap();
        let actor_scope = AuthenticatedScope::from_server_verification(
            account,
            secondary,
            secondary_session,
            at(200),
        );
        DeviceRegistryEndpoint::new(bundle, 600)
            .revoke_device(
                &actor_scope,
                3,
                operation,
                primary,
                &snapshot(account, primary),
                grant,
                at(300),
                expected_grant_binding(),
            )
            .unwrap();
    }

    /// Bundle đã genesis + máy chính `Revoked` bởi máy phụ.
    fn revoked_setup() -> (DeviceRegistryBundleStore, AccountId, DeviceId, DeviceId) {
        let bundle = make_bundle(16);
        let (account, primary, secondary) = (AccountId::new(), DeviceId::new(), DeviceId::new());
        genesis_bundle(&bundle, account, primary);
        let secondary_session = enroll_secondary(&bundle, account, primary, secondary);
        revoke_primary(&bundle, account, primary, secondary, secondary_session);
        (bundle, account, primary, secondary)
    }

    #[test]
    fn happy_path_scope_exact_verified_at_closure_now_session_live() {
        let limiter = big_limiter();
        let bundle = make_bundle(16);
        let (account, primary) = (AccountId::new(), DeviceId::new());
        genesis_bundle(&bundle, account, primary);
        let endpoint = LoginAttemptEndpoint::new(&limiter, &bundle, TTL).unwrap();

        let session = new_session();
        let calls = Cell::new(0);
        let closure_now = Cell::new(None);
        let scope = endpoint
            .attempt_login(device_key(1), ip_key(1), at(100), |server_now| {
                calls.set(calls.get() + 1);
                closure_now.set(Some(server_now));
                Some(assertion(account, primary, session, 100))
            })
            .unwrap();
        assert_eq!(calls.get(), 1);
        assert_eq!(
            closure_now.get(),
            Some(at(100)),
            "closure nhận exact server_now"
        );
        assert_eq!(scope.account_id(), account);
        assert_eq!(scope.device_id(), primary);
        assert_eq!(scope.session_id(), session);
        assert_eq!(scope.verified_at(), at(90), "verified_at = observed_at");
        assert!(session_live(&bundle, account, primary, session, 110));
    }

    #[test]
    fn device_cap_twenty_none_then_verify_not_called() {
        let limiter = big_limiter();
        let bundle = make_bundle(16);
        let endpoint = LoginAttemptEndpoint::new(&limiter, &bundle, TTL).unwrap();
        let calls = Cell::new(0);
        for i in 0..DEVICE_CAP as u32 {
            assert_generic(attempt_none(&endpoint, 1, 100 + i, 0, &calls).unwrap_err());
        }
        assert_eq!(calls.get(), DEVICE_CAP);
        // Lần 21 cùng thiết bị: limiter chối, verify không gọi.
        assert_generic(attempt_none(&endpoint, 1, 999, 0, &calls).unwrap_err());
        assert_eq!(calls.get(), DEVICE_CAP);
    }

    #[test]
    fn ip_cap_sixty_rotating_devices_then_verify_not_called() {
        let limiter = big_limiter();
        let bundle = make_bundle(16);
        let endpoint = LoginAttemptEndpoint::new(&limiter, &bundle, TTL).unwrap();
        let calls = Cell::new(0);
        for i in 0..IP_CAP as u32 {
            assert_generic(attempt_none(&endpoint, 100 + i, 7, 0, &calls).unwrap_err());
        }
        assert_eq!(calls.get(), IP_CAP);
        assert_generic(attempt_none(&endpoint, 999, 7, 0, &calls).unwrap_err());
        assert_eq!(calls.get(), IP_CAP);
    }

    #[test]
    fn success_does_not_reset_device_quota() {
        let limiter = big_limiter();
        let bundle = make_bundle(16);
        let (account, primary) = (AccountId::new(), DeviceId::new());
        genesis_bundle(&bundle, account, primary);
        let endpoint = LoginAttemptEndpoint::new(&limiter, &bundle, TTL).unwrap();

        let calls = Cell::new(0);
        for i in 0..(DEVICE_CAP - 1) as u32 {
            assert_generic(attempt_none(&endpoint, 1, 100 + i, 100, &calls).unwrap_err());
        }
        // Attempt thứ 20 thành công: quota không reset/hoàn.
        let session = new_session();
        endpoint
            .attempt_login(device_key(1), ip_key(200), at(100), |_| {
                calls.set(calls.get() + 1);
                Some(assertion(account, primary, session, 100))
            })
            .unwrap();
        assert_eq!(calls.get(), DEVICE_CAP);
        assert!(session_live(&bundle, account, primary, session, 110));
        // Attempt 21 vẫn bị limiter chối, verify không gọi.
        assert_generic(attempt_none(&endpoint, 1, 201, 100, &calls).unwrap_err());
        assert_eq!(calls.get(), DEVICE_CAP);
    }

    #[test]
    fn register_fail_not_genesis_consumes_quota_no_session_id_reusable_direct() {
        let limiter = big_limiter();
        let bundle = make_bundle(16);
        let (account, primary) = (AccountId::new(), DeviceId::new());
        // Chưa genesis: verify Some nhưng register chối generic.
        let endpoint = LoginAttemptEndpoint::new(&limiter, &bundle, TTL).unwrap();
        let session = new_session();
        let calls = Cell::new(0);
        assert_generic(
            endpoint
                .attempt_login(device_key(1), ip_key(1), at(100), |_| {
                    calls.set(calls.get() + 1);
                    Some(assertion(account, primary, session, 100))
                })
                .unwrap_err(),
        );
        assert_eq!(calls.get(), 1, "verify đúng một lần");
        // Quota đã tiêu dù register thất bại.
        assert_one_device_quota_consumed(&endpoint, 1, 100);
        // Không phiên, session_id chưa cháy: genesis xong cùng
        // ID register trực tiếp (bypass composite) được.
        genesis_bundle(&bundle, account, primary);
        assert!(!session_live(&bundle, account, primary, session, 110));
        LoginSessionEndpoint::new(&bundle, TTL)
            .unwrap()
            .register_login_session(assertion(account, primary, session, 120), at(120))
            .unwrap();
        assert!(session_live(&bundle, account, primary, session, 130));
    }

    #[test]
    fn register_fail_revoked_consumes_quota_no_session_id_reusable_direct() {
        let (bundle, account, primary, secondary) = revoked_setup();
        let limiter = big_limiter();
        let endpoint = LoginAttemptEndpoint::new(&limiter, &bundle, TTL).unwrap();
        let session = new_session();
        let calls = Cell::new(0);
        assert_generic(
            endpoint
                .attempt_login(device_key(1), ip_key(1), at(320), |_| {
                    calls.set(calls.get() + 1);
                    Some(assertion(account, primary, session, 320))
                })
                .unwrap_err(),
        );
        assert_eq!(calls.get(), 1, "verify đúng một lần");
        assert!(!session_live(&bundle, account, primary, session, 330));
        // Quota đã tiêu dù máy Revoked.
        assert_one_device_quota_consumed(&endpoint, 1, 320);
        // session_id chưa cháy: register trực tiếp cho máy phụ
        // cùng ID qua (bypass composite, residual).
        LoginSessionEndpoint::new(&bundle, TTL)
            .unwrap()
            .register_login_session(assertion(account, secondary, session, 340), at(340))
            .unwrap();
        assert!(session_live(&bundle, account, secondary, session, 350));
    }

    #[test]
    fn limiter_reject_verify_not_called_store_untouched() {
        let limiter = big_limiter();
        let bundle = make_bundle(16);
        let (account, primary) = (AccountId::new(), DeviceId::new());
        genesis_bundle(&bundle, account, primary);
        let endpoint = LoginAttemptEndpoint::new(&limiter, &bundle, TTL).unwrap();

        let calls = Cell::new(0);
        for i in 0..DEVICE_CAP as u32 {
            assert_generic(attempt_none(&endpoint, 1, 100 + i, 100, &calls).unwrap_err());
        }
        // Limiter chối: closure Some không hề được gọi, store
        // không bị chạm nên session_id trong closure chưa cháy.
        let session = new_session();
        let rejected_calls = Cell::new(0);
        assert_generic(
            endpoint
                .attempt_login(device_key(1), ip_key(999), at(100), |_| {
                    rejected_calls.set(rejected_calls.get() + 1);
                    Some(assertion(account, primary, session, 100))
                })
                .unwrap_err(),
        );
        assert_eq!(rejected_calls.get(), 0);
        assert!(!session_live(&bundle, account, primary, session, 110));
        LoginSessionEndpoint::new(&bundle, TTL)
            .unwrap()
            .register_login_session(assertion(account, primary, session, 120), at(120))
            .unwrap();
        assert!(session_live(&bundle, account, primary, session, 130));
    }

    #[test]
    fn limiter_none_revoked_errors_indistinguishable() {
        // Lỗi verify None.
        let limiter = big_limiter();
        let bundle = make_bundle(16);
        let endpoint = LoginAttemptEndpoint::new(&limiter, &bundle, TTL).unwrap();
        let calls = Cell::new(0);
        let none_error = attempt_none(&endpoint, 1, 1, 0, &calls).unwrap_err();
        // Lỗi limiter chối (đầy trần thiết bị).
        for i in 0..DEVICE_CAP as u32 {
            let _ = attempt_none(&endpoint, 2, 100 + i, 0, &calls);
        }
        let limiter_error = attempt_none(&endpoint, 2, 999, 0, &calls).unwrap_err();
        // Lỗi register máy Revoked.
        let (revoked_bundle, account, primary, _secondary) = revoked_setup();
        let revoked_limiter = big_limiter();
        let revoked_endpoint =
            LoginAttemptEndpoint::new(&revoked_limiter, &revoked_bundle, TTL).unwrap();
        let revoked_error = revoked_endpoint
            .attempt_login(device_key(1), ip_key(1), at(320), |_| {
                Some(assertion(account, primary, new_session(), 320))
            })
            .unwrap_err();

        for error in [none_error, limiter_error, revoked_error] {
            assert_generic(error);
        }
        assert_eq!(none_error, limiter_error);
        assert_eq!(none_error, revoked_error);
        assert_eq!(none_error.public_code(), limiter_error.public_code());
        assert_eq!(none_error.public_code(), revoked_error.public_code());
        assert_eq!(format!("{none_error:?}"), format!("{limiter_error:?}"));
        assert_eq!(format!("{none_error:?}"), format!("{revoked_error:?}"));
        assert_eq!(format!("{none_error}"), format!("{limiter_error}"));
        assert_eq!(format!("{none_error}"), format!("{revoked_error}"));
        assert!(std::error::Error::source(&none_error).is_none());
        assert!(std::error::Error::source(&limiter_error).is_none());
        assert!(std::error::Error::source(&revoked_error).is_none());
    }

    #[test]
    fn concurrency_forty_threads_same_device_exactly_twenty_verify() {
        let limiter = big_limiter();
        let bundle = make_bundle(16);
        let endpoint = LoginAttemptEndpoint::new(&limiter, &bundle, TTL).unwrap();
        let verify_calls = AtomicUsize::new(0);
        let errors = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for i in 0..40u32 {
                let endpoint = &endpoint;
                let verify_calls = &verify_calls;
                let errors = &errors;
                scope.spawn(move || {
                    let result =
                        endpoint.attempt_login(device_key(1), ip_key(100 + i), at(0), |_| {
                            verify_calls.fetch_add(1, Ordering::SeqCst);
                            None
                        });
                    assert_generic(result.unwrap_err());
                    errors.fetch_add(1, Ordering::SeqCst);
                });
            }
        });
        assert_eq!(errors.load(Ordering::SeqCst), 40);
        assert_eq!(
            verify_calls.load(Ordering::SeqCst),
            DEVICE_CAP,
            "đúng trần thiết bị được admission tới verify"
        );
    }

    #[test]
    fn panic_in_verify_consumes_quota_no_session_limiter_not_poisoned() {
        let limiter = big_limiter();
        let bundle = make_bundle(16);
        let (account, primary) = (AccountId::new(), DeviceId::new());
        genesis_bundle(&bundle, account, primary);
        let endpoint = LoginAttemptEndpoint::new(&limiter, &bundle, TTL).unwrap();

        let session = new_session();
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            endpoint.attempt_login(device_key(1), ip_key(1), at(100), |_| {
                let _assertion = assertion(account, primary, session, 100);
                panic!("verify panic fixture");
            })
        }));
        assert!(panicked.is_err(), "panic lan ra caller, không catch_unwind");
        assert!(!session_live(&bundle, account, primary, session, 110));
        // Quota đã tiêu và limiter không poison: còn đúng
        // DEVICE_CAP - 1 admission qua verify rồi mới chối.
        assert_one_device_quota_consumed(&endpoint, 1, 100);
    }

    #[test]
    fn ttl_zero_rejected_generic() {
        let limiter = big_limiter();
        let bundle = make_bundle(16);
        assert_generic(LoginAttemptEndpoint::new(&limiter, &bundle, 0).unwrap_err());
        assert!(LoginAttemptEndpoint::new(&limiter, &bundle, 1).is_ok());
    }

    #[test]
    fn debug_redacted() {
        let limiter = big_limiter();
        let bundle = make_bundle(16);
        let endpoint = LoginAttemptEndpoint::new(&limiter, &bundle, TTL).unwrap();
        assert_eq!(format!("{endpoint:?}"), "LoginAttemptEndpoint(..)");
        assert_eq!(format!("{endpoint:#?}"), "LoginAttemptEndpoint(..)");
    }
}
