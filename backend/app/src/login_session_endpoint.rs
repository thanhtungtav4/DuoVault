//! Facade login fake: register phiên đăng nhập qua bundle thiết
//! bị (kiểm máy `Revoked`) vào **một sổ phiên duy nhất** dùng
//! chung với kho dev, rồi mới mint [`AuthenticatedScope`].
//!
//! # Hợp đồng
//!
//! - [`LoginSessionEndpoint`] mượn
//!   [`DeviceRegistryBundleStore`] và tuổi phiên đăng nhập
//!   (`session_ttl_secs`) do cấu hình server gắn lúc dựng
//!   (constructor tường minh chối 0, không `Default`, không hằng
//!   TTL bịa: chưa có policy CTO cho tuổi phiên đăng nhập, và cấm
//!   mượn trần phiên xem lease của domain — hai vòng đời khác
//!   nhau). Một thao tác duy nhất
//!   [`LoginSessionEndpoint::register_login_session`]: nó chỉ
//!   register phiên sau một khẳng định server-asserted, **không**
//!   tự xác thực ai — tên không giả vờ hơn việc nó làm. Không
//!   HTTP/DTO/credential/token/cookie thật, không nối
//!   router/`main`/binary.
//! - Đầu vào duy nhất là [`VerifiedLoginAssertion`] theo giá trị
//!   (cháy trên mọi đường kể cả bị chối; thử lại cần khẳng định
//!   tươi mới): bind exact `account_id` + `device_id` +
//!   `session_id` + `observed_at`/`valid_until`, không tham số ID
//!   trần trong chữ ký, không ghép chéo verify của máy này với
//!   phiên của máy khác. Thứ tự mint phía server: xác thực thật
//!   (tương lai) → cấp `session_id` tươi → mint khẳng định bind
//!   cả bộ → gọi facade ngay trong cửa sổ. Facade không tự sinh
//!   `session_id`.
//! - `issued_at` facade suy bằng `server_now`, `expires_at` bằng
//!   `server_now + session_ttl_secs` (checked): caller không cấp
//!   hai mốc này nên không backdate được phiên, không cấp phiên
//!   sống tùy ý theo từng request. `server_now` chỉ từ đồng hồ
//!   server (kỷ luật call-site như hai endpoint fake kia), không
//!   bao giờ từ request. Cửa sổ khẳng định là policy nội bộ
//!   [`AUTH_ASSERTION_WINDOW_SECS`] (300 giây, CTO-AUTH-01),
//!   không nhận từ caller (nhận là cho phép nới cửa sổ).
//! - Thứ tự kiểm cố định, đúng một lần gọi store: (1) khẳng định
//!   cháy theo giá trị; (2) kiểm tiền-store, mọi lệch generic và
//!   không chạm store — `0 < valid_until - observed_at <= 300`
//!   (checked, tràn là lỗi), `observed_at <= server_now <
//!   valid_until`, `expires_at` checked-add không tràn; (3) đúng
//!   một lần register phía **bundle** (facade không tự kiểm tồn
//!   tại/`Revoked` trước — kiểm riêng là TOCTOU + oracle + khóa
//!   hai lần; không gọi kho dev, không retry, không sinh
//!   `session_id` mới khi trùng); (4) chỉ khi register thành
//!   công mới mint scope. Ngữ nghĩa máy giữ nguyên của bundle,
//!   không siết không nới: tài khoản chưa genesis và máy
//!   `Revoked` bị chối; máy `Active`/ứng viên pending/chưa có
//!   trong sổ đều register được (phiên tiền-enroll cho
//!   begin/enroll-recovery). Siết `Active`-only là phá flow
//!   tiền-enroll.
//! - Scope trả ra exact tài khoản/thiết bị/phiên của khẳng định,
//!   `verified_at = observed_at` (không phải `server_now` —
//!   dùng `server_now` là thổi phồng độ tươi cho kiểm tươi ở
//!   endpoint sau; khẳng định quan sát sớm trong cửa sổ có thể
//!   cho scope đã quá trần tuổi của thao tác nhạy cảm, đó là
//!   trung thực). Đóng cặp register↔mint scope vào một
//!   call-site duy nhất: hai bước rời cho phép mint scope lệch
//!   bản ghi. Scope tự nó không cấp quyền; mọi thao tác vẫn đối
//!   chiếu sổ phiên như hiện nay. Mọi lỗi: không scope, không
//!   bản ghi phiên mới (register đã tới sổ vẫn có thể đã prune
//!   bản ghi hết hạn khác, bullet dưới).
//! - Tuyến tính hóa với revoke-device có sẵn ở bundle và facade
//!   không phá: register giữ mutex bundle suốt kiểm `Revoked`
//!   rồi khóa sổ phiên (thứ tự khóa bundle → sổ phiên → sổ
//!   grant); revoke-device giữ cùng thứ tự và thu hồi phiên máy
//!   đích tại điểm commit trong cùng critical section. Login
//!   trước commit revoke thì phiên bị giết cùng swap; login sau
//!   thì bị chối generic. Không tồn tại cửa sổ máy đã `Revoked`
//!   mà phiên login còn sống sót. Mint scope sau register nằm
//!   ngoài khóa là an toàn: revoke chen vào trước lần dùng đầu
//!   tiên thì kiểm phiên ở thao tác đó chối generic. Facade
//!   không thêm khóa/closure.
//! - Hai cái cháy khác nhau: khẳng định cháy mọi đường;
//!   `session_id` chỉ cháy khi register thành công (hoặc còn
//!   bản ghi chưa hết hạn từ trước — trùng bị chối tới
//!   `expires_at` của bản ghi cũ, kể cả đã thu hồi; register
//!   tại mốc >= `expires_at` đó prune bản ghi cũ nên cấp lại
//!   được nếu caller mint lại, hàng rào là mint UUID tươi
//!   phía server và facade không tự sinh `session_id`, rủi ro
//!   mint lỗi cấp lại đúng UUID + thiết bị thì credential cũ
//!   sống trong cửa sổ mới). Lỗi cửa sổ khẳng định/chưa
//!   genesis/máy `Revoked` không chạm sổ nên không prune; đầy
//!   trần/trùng không tạo bản ghi mới nhưng register đã prune
//!   bản ghi hết hạn khác. Mọi lỗi trên thử lại cùng
//!   `session_id` với khẳng định tươi được phép (vẫn có thể
//!   chối trùng/đầy trần tới khi bản ghi cũ hết hạn).
//! - Mọi lỗi ánh xạ vào một [`LoginSessionEndpointError`] duy
//!   nhất, `public_code` generic `auth.not_available` (khớp hằng
//!   contracts, 404 chống oracle): cửa sổ khẳng định
//!   sai/hết hạn/tương lai/quá dài/tràn, TTL tràn, chưa genesis,
//!   máy `Revoked`, trùng `session_id`, đầy trần, poison —
//!   không phân biệt được từ ngoài. Không `source()` lộ lỗi
//!   trong, `Debug`/`Display` một nhãn che, không ID/mốc.
//! - Đường login duy nhất ra ngoài crate là facade này: register
//!   phía bundle và phía kho dev giữ `pub(crate)`, facade không
//!   chạm kho dev. Bất đối xứng register phía kho dev không kiểm
//!   `Revoked` vẫn là residual trong crate (xem
//!   [`crate::session_registry`]).
//! - Facade này là register **hậu-xác-thực, không tự gác**
//!   rate-limit login attempt: chỉ composite fake
//!   [`crate::login_attempt_endpoint`] gác admission
//!   tiền-xác-thực trước seam xác thực rồi mới gọi register ở
//!   đây. Mã trong crate gọi thẳng
//!   [`LoginSessionEndpoint::register_login_session`] là bypass
//!   admission hoàn toàn — residual kỷ luật call-site trong
//!   crate, composite không đóng được đường direct này.
//!
//! ```compile_fail
//! use duovault_app::login_session_endpoint::LoginSessionEndpoint;
//! use duovault_domain::ids::{AccountId, DeviceId};
//! fn raw_ids(endpoint: &LoginSessionEndpoint<'_>, account: AccountId, device: DeviceId) {
//!     let _ = endpoint.register_login_session(account, device, todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::VerifiedLoginAssertion;
//! fn clone_assertion(assertion: VerifiedLoginAssertion) {
//!     let _ = assertion.clone();
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::VerifiedLoginAssertion;
//! let _assertion = VerifiedLoginAssertion::default();
//! ```
//!
//! Tripwire mint `compile_fail` dưới đây: mỗi type một block
//! riêng gọi đúng constructor mint với đối số hợp lệ về kiểu
//! (`todo!()` cho kiểu phức tạp) từ crate ngoài, để chỉ
//! privacy chặn — không gộp mint với clone. Disclaimer
//! blindness: block xanh chỉ chứng minh ngoài crate không
//! mint **trực tiếp** được hôm nay; không chứng minh kỷ luật
//! call-site trong crate, facade tương lai không mint hộ từ
//! ID/digest trần, không remint qua getter, và không chặn
//! bypass qua endpoint/store/bundle-field `pub` hay
//! constructor mint domain `pub`. `todo!()` cũng mù kiểu đối
//! số: đổi kiểu tham số mà vẫn `pub(crate)` thì block vẫn
//! xanh, chỉ pin tên + arity + privacy hôm nay. Wiring tương
//! lai (router/facade/resolver/worker/suy digest HMAC/cấp
//! phiên) phải nằm trong lib crate này, `main.rs` chỉ
//! `build_router`; cấm nới lại `pub`, cấm shim/wrapper/
//! `pub use` lách, cấm facade `pub` nhận ID/digest trần rồi
//! mint hộ.
//!
//! ```compile_fail
//! use duovault_app::login_session_endpoint::VerifiedLoginAssertion;
//! let _minted = VerifiedLoginAssertion::from_server_verification(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(),
//! );
//! ```
//!
//! # Giới hạn trung thực / residual G1
//!
//! - Fake/in-memory: chưa xác thực thật (passkey/OTP/token
//!   issuance/transport), mint khẳng định và cấp phiên vẫn là
//!   kỷ luật call-site trong crate — constructor `pub(crate)`
//!   sealed ngoài crate nên ngoài crate không mint trực tiếp
//!   được, nhưng mã trong crate mint sai vẫn qua, cấm diễn
//!   đạt "thiết bị/tài khoản đã xác thực". Chưa
//!   kiểm `account_state`/`restriction`/đóng tài khoản, chưa
//!   method/trust trong scope, facade này không tự rate-limit/
//!   lockout (composite fake đã gác admission trước seam xác
//!   thực nhưng direct register trong crate bypass, chưa HTTP/
//!   xác thực thật nên cấm claim chống dò); máy chưa enroll vẫn
//!   có phiên nếu khẳng định được mint (hàng rào là kỷ luật
//!   mint). Đã có logout presenter fake; chưa revoke-all
//!   wiring, chưa thu hồi phiên cũ khi login (đa phiên theo sổ
//!   hiện tại), chưa persistence/worker dọn nền; brick vĩnh
//!   viễn do bản ghi hết hạn đã gỡ nhờ prune kèm register
//!   (mốc prune là `server_now`), residual là bản ghi sống/đã
//!   thu hồi chưa hết hạn chiếm trần tới `expires_at` nên
//!   churn login/logout trong TTL vẫn brick tới `expires_at`
//!   xa nhất (bound theo `session_ttl_secs` cấu hình,
//!   retention theo `revoked_at` hoãn tường minh), rollback
//!   bản ghi hết hạn chưa prune vẫn hồi sinh (đã prune thì
//!   không), timing quét tuyến tính (prune `retain` O(trần)
//!   trước quét trùng dừng sớm) chưa xử lý, một tiến trình. G1 thật: kiểm tài khoản + `Revoked` + insert phiên
//!   trong cùng transaction PostgreSQL. Không tick gate/nâng
//!   AC/khóa crypto, không phải bằng chứng G1/production.

use std::fmt;

use duovault_domain::cto_policy::AUTH_ASSERTION_WINDOW_SECS;
use duovault_domain::ids::{AccountId, DeviceId};
use duovault_domain::invite::UnixSeconds;

use crate::auth_scope::{AuthSessionId, AuthenticatedScope};
use crate::device_registry_bundle::DeviceRegistryBundleStore;

/// Khẳng định phía server rằng một lần xác thực đăng nhập đã
/// được quan sát cho đúng bộ tài khoản/thiết bị/phiên trong cửa
/// sổ `[observed_at, valid_until)`. Trường private, không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che toàn bộ,
/// tiêu hao theo giá trị kể cả khi bị chối; đường dựng duy nhất
/// constructor `from_server_verification` `pub(crate)`.
///
/// Khẳng định tự thân **không phải bằng chứng mật mã**:
/// constructor `pub(crate)` sealed ngoài crate, nhưng mã trong
/// crate mint sai vẫn qua (kỷ luật call-site). Chỉ mint sau xác
/// thực thật ở facade/endpoint tương lai trong lib crate
/// này, không mint từ ID/mốc máy khách tự khai;
/// hôm nay là fake, cấm diễn đạt "thiết bị/tài khoản đã xác
/// thực". Không trường method/trust (passkey/OTP/recovery) trong
/// slice này và không bind `GrantSessionBinding`/phiên cũ: nó
/// bind exact `session_id` tươi sắp tạo, không bind phiên trình
/// diện nào trước đó.
pub struct VerifiedLoginAssertion {
    account_id: AccountId,
    device_id: DeviceId,
    session_id: AuthSessionId,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedLoginAssertion {
    /// Mint khẳng định sau khi tầng gọi đã xác thực đăng nhập
    /// phía server và cấp `session_id` tươi cho đúng
    /// tài khoản/thiết bị đó.
    #[must_use]
    // Chỉ fixture test mint hôm nay; facade login/xác thực tương lai mint
    // trong lib crate (`main.rs` chỉ `build_router`).
    // Allow scoped đúng constructor này, không module/crate.
    #[allow(dead_code)]
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        device_id: DeviceId,
        session_id: AuthSessionId,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            device_id,
            session_id,
            observed_at,
            valid_until,
        }
    }
}

impl fmt::Debug for VerifiedLoginAssertion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifiedLoginAssertion(..)")
    }
}

/// Lỗi facade login duy nhất: mọi nguyên nhân (cửa sổ khẳng
/// định, chưa genesis, máy `Revoked`, trùng phiên, đầy trần,
/// poison) gộp vào một biến thể không chứa chi tiết nào. Ra
/// ngoài chỉ [`Self::public_code`] generic; `Debug`/`Display`
/// một nhãn che.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LoginSessionEndpointError;

impl LoginSessionEndpointError {
    /// Mã công khai generic duy nhất, khớp hằng contracts
    /// `AUTH_NOT_AVAILABLE`. Literal ở đây để test drift registry
    /// quét được mã production phía app.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        "auth.not_available"
    }
}

impl fmt::Debug for LoginSessionEndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LoginSessionEndpointError")
    }
}

impl fmt::Display for LoginSessionEndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("auth not available")
    }
}

impl std::error::Error for LoginSessionEndpointError {}

/// Facade login fake qua bundle thiết bị (hợp đồng ở doc
/// module). Mượn store, tuổi phiên là cấu hình server.
pub struct LoginSessionEndpoint<'a> {
    store: &'a DeviceRegistryBundleStore,
    session_ttl_secs: u64,
}

impl fmt::Debug for LoginSessionEndpoint<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LoginSessionEndpoint(..)")
    }
}

impl<'a> LoginSessionEndpoint<'a> {
    /// Dựng facade với tuổi phiên đăng nhập (giây) do cấu hình
    /// server chốt; không `Default`, không hằng trong module.
    ///
    /// # Errors
    /// [`LoginSessionEndpointError`] generic khi tuổi phiên bằng
    /// 0 (cửa sổ phiên rỗng không bao giờ hợp lệ).
    pub fn new(
        store: &'a DeviceRegistryBundleStore,
        session_ttl_secs: u64,
    ) -> Result<Self, LoginSessionEndpointError> {
        if session_ttl_secs == 0 {
            return Err(LoginSessionEndpointError);
        }
        Ok(Self {
            store,
            session_ttl_secs,
        })
    }

    /// Register phiên đăng nhập của khẳng định vào sổ phiên duy
    /// nhất qua bundle (kiểm máy `Revoked` trong cùng critical
    /// section với register), thành công mới mint scope exact
    /// khẳng định với `verified_at = observed_at`. Khẳng định
    /// cháy theo giá trị trên mọi đường.
    ///
    /// # Errors
    /// [`LoginSessionEndpointError`] generic duy nhất cho mọi
    /// nguyên nhân (doc module).
    pub fn register_login_session(
        &self,
        assertion: VerifiedLoginAssertion,
        server_now: UnixSeconds,
    ) -> Result<AuthenticatedScope, LoginSessionEndpointError> {
        // Kiểm tiền-store: cửa sổ khẳng định đúng policy nội bộ
        // và chứa server_now, expires_at không tràn. Mọi lệch
        // generic, không chạm store, session_id chưa cháy.
        let window = assertion
            .valid_until
            .get()
            .checked_sub(assertion.observed_at.get())
            .ok_or(LoginSessionEndpointError)?;
        if window <= 0 || window > AUTH_ASSERTION_WINDOW_SECS {
            return Err(LoginSessionEndpointError);
        }
        if server_now < assertion.observed_at || server_now >= assertion.valid_until {
            return Err(LoginSessionEndpointError);
        }
        let ttl = i64::try_from(self.session_ttl_secs).map_err(|_| LoginSessionEndpointError)?;
        let expires_at = server_now
            .get()
            .checked_add(ttl)
            .map(UnixSeconds::new)
            .ok_or(LoginSessionEndpointError)?;
        // Đúng một lần gọi store phía bundle: kiểm Revoked +
        // register nguyên tử dưới thứ tự khóa bundle → sổ phiên.
        self.store
            .register_session(
                assertion.account_id,
                assertion.device_id,
                assertion.session_id,
                server_now,
                expires_at,
            )
            .map_err(|_| LoginSessionEndpointError)?;
        Ok(AuthenticatedScope::from_server_verification(
            assertion.account_id,
            assertion.device_id,
            assertion.session_id,
            assertion.observed_at,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::atomic_grant::ServerExpectedGrantBinding;
    use crate::device_registry_bundle::{
        DeviceRegistryBundleStore, DeviceRegistryBundleStoreLimits,
    };
    use crate::device_registry_endpoint::DeviceRegistryEndpoint;
    use crate::in_memory_dev_store::{DevStoreLimits, InMemoryDevStore};
    use crate::session_registry::SessionLedger;
    use duovault_domain::account_audit_log::AccountAuditLogPolicy;
    use duovault_domain::account_creation::{
        AccountCreationPolicy, AccountCreationRequest, RecoverySetup,
        VerifiedAccountEmailOtpAssertion, VerifiedVaultGenesisAssertion,
    };
    use duovault_domain::device_directive::DeviceDirectivePolicy;
    use duovault_domain::device_registry::{
        DeviceRegistrySnapshot, EnrollmentEvidence, PendingDeviceBinding,
        VerifiedPendingDeviceCancellationAssertion, VerifiedPendingDeviceRequestAssertion,
        VerifiedRecoveryKeyEnrollmentAssertion,
    };
    use duovault_domain::email_change::EmailIdentityAvailability;
    use duovault_domain::ids::{
        AccountCreationOperationId, DeviceOperationId, EmailIdentityId, PendingDeviceEnrollmentId,
        SensitiveOperationId, VaultBackupOperationId,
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
    use std::sync::{Arc, Barrier};
    use uuid::Uuid;

    const T0: i64 = 1_700_000_000;
    const TTL: u64 = 3_600;

    fn at(offset: i64) -> UnixSeconds {
        UnixSeconds::new(T0 + offset)
    }

    fn new_session() -> AuthSessionId {
        AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap()
    }

    struct Pair {
        bundle: DeviceRegistryBundleStore,
        dev: InMemoryDevStore,
    }

    fn make_pair(max_sessions: usize) -> Pair {
        let sessions = SessionLedger::new(max_sessions).unwrap();
        let grant_ledger = crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap();
        let bundle = DeviceRegistryBundleStore::new(
            DeviceRegistryBundleStoreLimits {
                max_bundles: 8,
                max_entries_per_bundle: 32,
                max_refs_per_bundle: 64,
                max_operation_refs_per_bundle: 64,
            },
            sessions.clone(),
            grant_ledger.clone(),
        )
        .unwrap();
        let dev = InMemoryDevStore::new(
            DevStoreLimits::new(8, 8, 8).unwrap(),
            sessions,
            grant_ledger,
        );
        Pair { bundle, dev }
    }

    fn genesis_bundle(pair: &Pair, account: AccountId, primary: DeviceId) {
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
            pair.bundle
                .create_genesis_registry(request, otp, vault)
                .unwrap()
                .generation(),
            1
        );
    }

    fn genesis_dev(pair: &Pair, account: AccountId, device: DeviceId) {
        let scope =
            AuthenticatedScope::from_server_verification(account, device, new_session(), at(0));
        pair.dev
            .insert_account_operation_ledger_genesis(
                &scope,
                AccountOperationLedgerPolicy {
                    max_tracked_entries: 10,
                },
                Uuid::new_v4(),
                OperationIntentFingerprint::from_bytes([0x11; 32]),
                at(0),
            )
            .unwrap();
    }

    fn assertion(
        account: AccountId,
        device: DeviceId,
        session: AuthSessionId,
        observed: i64,
        valid: i64,
    ) -> VerifiedLoginAssertion {
        VerifiedLoginAssertion::from_server_verification(
            account,
            device,
            session,
            at(observed),
            at(valid),
        )
    }

    /// Login chuẩn: quan sát 10 giây trước `now`, cửa sổ 110 giây.
    fn login(
        pair: &Pair,
        account: AccountId,
        device: DeviceId,
        session: AuthSessionId,
        now: i64,
    ) -> Result<AuthenticatedScope, LoginSessionEndpointError> {
        LoginSessionEndpoint::new(&pair.bundle, TTL)
            .unwrap()
            .register_login_session(
                assertion(account, device, session, now - 10, now + 100),
                at(now),
            )
    }

    fn bundle_live(
        pair: &Pair,
        account: AccountId,
        device: DeviceId,
        session: AuthSessionId,
        now: i64,
    ) -> bool {
        pair.bundle
            .generation(account, device, session, at(now))
            .is_ok()
    }

    fn dev_live(
        pair: &Pair,
        account: AccountId,
        device: DeviceId,
        session: AuthSessionId,
        now: i64,
    ) -> bool {
        let scope = AuthenticatedScope::from_server_verification(account, device, session, at(now));
        pair.dev
            .account_operation_ledger_generation(&scope, at(now))
            .is_ok()
    }

    fn assert_generic(error: LoginSessionEndpointError) {
        assert_eq!(error, LoginSessionEndpointError);
        assert_eq!(error.public_code(), "auth.not_available");
        assert_eq!(error.public_code(), duovault_contracts::AUTH_NOT_AVAILABLE);
        assert_eq!(format!("{error:?}"), "LoginSessionEndpointError");
        assert_eq!(format!("{error}"), "auth not available");
        assert!(std::error::Error::source(&error).is_none());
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

    /// Enroll máy phụ qua endpoint thật (phiên tiền-enroll từ
    /// facade login), trả phiên máy phụ. Generation 1 → 3.
    fn enroll_secondary(
        pair: &Pair,
        account: AccountId,
        primary: DeviceId,
        secondary: DeviceId,
    ) -> AuthSessionId {
        let session = new_session();
        login(pair, account, secondary, session, 50).unwrap();
        let endpoint = DeviceRegistryEndpoint::new(&pair.bundle, 600);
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

    fn revoke_grant(
        account: AccountId,
        actor: DeviceId,
        actor_session: AuthSessionId,
        target: DeviceId,
        operation: DeviceOperationId,
        now: i64,
    ) -> duovault_domain::sensitive_action::SensitiveActionGrant {
        authorize_sensitive_action(
            SensitiveActionContext {
                account_id: account,
                account_state: AccountState::Active,
                device_id: Some(actor),
                device_trust: DeviceTrustState::TrustedSecondary,
                session_authentication: SessionAuthentication::TrustedDevice,
                restriction: AccountRestriction::None,
            },
            SensitiveAction::RevokeDevice {
                target_device: target,
            },
            Some(
                VerifiedReauthentication::from_server_verification_with_binding_and_session(
                    account,
                    Some(actor),
                    SensitiveOperationId::from_uuid(operation.as_uuid()).unwrap(),
                    SensitiveAction::RevokeDevice {
                        target_device: target,
                    },
                    ReauthenticationMethod::RecoveryKey,
                    at(now - 10),
                    at(now + 100),
                    SensitiveGrantBinding {
                        param_digest: [1; 32],
                        fence_digest: [2; 32],
                        audience_digest: [3; 32],
                        digest_version: 1,
                    },
                    actor_session.session_binding(),
                ),
            ),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            at(now),
        )
        .unwrap()
    }

    #[test]
    fn happy_path_scope_exact_and_one_ledger_both_sides() {
        let pair = make_pair(16);
        let (account, primary) = (AccountId::new(), DeviceId::new());
        genesis_bundle(&pair, account, primary);
        genesis_dev(&pair, account, primary);

        let session = new_session();
        let scope = login(&pair, account, primary, session, 100).unwrap();
        // Scope exact khẳng định, verified_at = observed_at (90),
        // không thổi phồng thành server_now (100).
        assert_eq!(scope.account_id(), account);
        assert_eq!(scope.device_id(), primary);
        assert_eq!(scope.session_id(), session);
        assert_eq!(scope.verified_at(), at(90));
        assert_eq!(format!("{scope:?}"), "AuthenticatedScope(..)");

        // Một sổ: sống cả bundle lẫn kho dev; thu hồi phía dev
        // chết cả phía bundle.
        assert!(bundle_live(&pair, account, primary, session, 110));
        assert!(dev_live(&pair, account, primary, session, 110));
        pair.dev.revoke_session(account, session).unwrap();
        assert!(!bundle_live(&pair, account, primary, session, 110));
        assert!(!dev_live(&pair, account, primary, session, 110));
    }

    #[test]
    fn revoked_device_login_generic_no_record_and_revoke_kills_login_session() {
        let pair = make_pair(16);
        let (account, primary, secondary) = (AccountId::new(), DeviceId::new(), DeviceId::new());
        genesis_bundle(&pair, account, primary);
        genesis_dev(&pair, account, primary);
        let primary_session = new_session();
        login(&pair, account, primary, primary_session, 10).unwrap();
        let secondary_session = enroll_secondary(&pair, account, primary, secondary);

        // Revoke máy chính bởi máy phụ: phiên login máy chính
        // chết cả hai phía, phiên actor sống.
        let endpoint = DeviceRegistryEndpoint::new(&pair.bundle, 600);
        let actor_scope = AuthenticatedScope::from_server_verification(
            account,
            secondary,
            secondary_session,
            at(200),
        );
        let operation = DeviceOperationId::new();
        endpoint
            .revoke_device(
                &actor_scope,
                3,
                operation,
                primary,
                &snapshot(account, primary),
                revoke_grant(
                    account,
                    secondary,
                    secondary_session,
                    primary,
                    operation,
                    300,
                ),
                at(300),
                expected_grant_binding(),
            )
            .unwrap();
        assert!(!bundle_live(&pair, account, primary, primary_session, 310));
        assert!(!dev_live(&pair, account, primary, primary_session, 310));
        assert!(bundle_live(
            &pair,
            account,
            secondary,
            secondary_session,
            310
        ));
        assert!(dev_live(&pair, account, secondary, secondary_session, 310));

        // Login máy đã Revoked: generic, không bản ghi — cùng
        // session_id register cho máy khác qua đường in-crate qua.
        let attempt = new_session();
        assert_generic(login(&pair, account, primary, attempt, 320).unwrap_err());
        pair.bundle
            .register_session(account, secondary, attempt, at(320), at(1_000))
            .unwrap();
        assert!(bundle_live(&pair, account, secondary, attempt, 330));
    }

    #[test]
    fn login_racing_revoke_never_leaves_live_session() {
        let pair = Arc::new(make_pair(16));
        let (account, primary, secondary) = (AccountId::new(), DeviceId::new(), DeviceId::new());
        genesis_bundle(&pair, account, primary);
        genesis_dev(&pair, account, primary);
        let secondary_session = enroll_secondary(&pair, account, primary, secondary);

        let login_session = new_session();
        let operation = DeviceOperationId::new();
        let grant = revoke_grant(
            account,
            secondary,
            secondary_session,
            primary,
            operation,
            300,
        );
        let barrier = Arc::new(Barrier::new(2));

        let login_pair = Arc::clone(&pair);
        let login_barrier = Arc::clone(&barrier);
        let login_thread = std::thread::spawn(move || {
            login_barrier.wait();
            login(&login_pair, account, primary, login_session, 300).map(|scope| scope.session_id())
        });
        let revoke_pair = Arc::clone(&pair);
        let revoke_thread = std::thread::spawn(move || {
            barrier.wait();
            let endpoint = DeviceRegistryEndpoint::new(&revoke_pair.bundle, 600);
            let actor_scope = AuthenticatedScope::from_server_verification(
                account,
                secondary,
                secondary_session,
                at(200),
            );
            endpoint.revoke_device(
                &actor_scope,
                3,
                operation,
                primary,
                &snapshot(account, primary),
                grant,
                at(300),
                expected_grant_binding(),
            )
        });
        let login_result = login_thread.join().unwrap();
        revoke_thread.join().unwrap().unwrap();

        // Chỉ hai kết cục: login lỗi generic, hoặc login Ok nhưng
        // phiên đã chết sau revoke commit cả hai phía.
        if let Err(error) = login_result {
            assert_generic(error);
        }
        assert!(!bundle_live(&pair, account, primary, login_session, 310));
        assert!(!dev_live(&pair, account, primary, login_session, 310));
        assert!(bundle_live(
            &pair,
            account,
            secondary,
            secondary_session,
            310
        ));
    }

    #[test]
    fn not_genesis_capacity_duplicate_generic_and_session_id_burn_rules() {
        let pair = make_pair(2);
        let (account, primary, other_device) = (AccountId::new(), DeviceId::new(), DeviceId::new());

        // Chưa genesis: generic, session_id chưa cháy — genesis
        // xong cùng ID login được.
        let session = new_session();
        assert_generic(login(&pair, account, primary, session, 10).unwrap_err());
        genesis_bundle(&pair, account, primary);
        genesis_dev(&pair, account, primary);
        login(&pair, account, primary, session, 20).unwrap();

        // Trùng ID máy khác: generic, phiên gốc nguyên vẹn; thu
        // hồi xong trùng vẫn chối trong cửa sổ còn lại (tới
        // expires_at).
        assert_generic(login(&pair, account, other_device, session, 30).unwrap_err());
        assert!(bundle_live(&pair, account, primary, session, 40));
        pair.bundle.revoke_session(account, session).unwrap();
        assert_generic(login(&pair, account, primary, session, 50).unwrap_err());

        // Cùng session_id dưới tài khoản khác độc lập.
        let (account2, primary2) = (AccountId::new(), DeviceId::new());
        genesis_bundle(&pair, account2, primary2);
        login(&pair, account2, primary2, session, 60).unwrap();
        assert!(bundle_live(&pair, account2, primary2, session, 70));

        // Đầy trần (2 bản ghi chưa hết hạn kể cả đã thu hồi):
        // generic. ID chưa
        // cháy theo nghĩa không bản ghi nào được tạo: fixture trần
        // lớn hơn cùng ID login được.
        let second = new_session();
        login(&pair, account, primary, second, 80).unwrap();
        let third = new_session();
        assert_generic(login(&pair, account, primary, third, 90).unwrap_err());
        let bigger = make_pair(16);
        genesis_bundle(&bigger, account, primary);
        login(&bigger, account, primary, third, 90).unwrap();
    }

    #[test]
    fn cap_one_login_again_after_ttl_expires_generic_before() {
        // Trần 1: login thứ hai trước khi phiên đầu hết TTL bị
        // chối generic (bản ghi chưa hết hạn chiếm trần); login
        // lại tại mốc == expires_at thành công nhờ prune kèm
        // register, sống cả hai phía.
        let pair = make_pair(1);
        let (account, primary) = (AccountId::new(), DeviceId::new());
        genesis_bundle(&pair, account, primary);
        genesis_dev(&pair, account, primary);
        let first = new_session();
        login(&pair, account, primary, first, 100).unwrap();
        let second = new_session();
        assert_generic(login(&pair, account, primary, second, 200).unwrap_err());
        assert!(bundle_live(&pair, account, primary, first, 210));
        let expires = 100 + i64::try_from(TTL).unwrap();
        let scope = login(&pair, account, primary, second, expires).unwrap();
        assert_eq!(scope.session_id(), second);
        assert!(bundle_live(&pair, account, primary, second, expires + 10));
        assert!(dev_live(&pair, account, primary, second, expires + 10));
        assert!(!bundle_live(&pair, account, primary, first, expires + 10));
    }

    #[test]
    fn assertion_window_rejections_generic_store_untouched() {
        let pair = make_pair(16);
        let (account, primary) = (AccountId::new(), DeviceId::new());
        genesis_bundle(&pair, account, primary);
        let endpoint = LoginSessionEndpoint::new(&pair.bundle, TTL).unwrap();

        // observed tương lai, now == valid_until, valid <=
        // observed, cửa sổ 301 giây, cực trị tràn cửa sổ.
        let cases: [(i64, i64, i64); 5] = [
            (200, 300, 100),
            (0, 100, 100),
            (100, 100, 100),
            (0, 301, 100),
            (100, 0, 50),
        ];
        for (observed, valid, now) in cases {
            let session = new_session();
            assert_generic(
                endpoint
                    .register_login_session(
                        assertion(account, primary, session, observed, valid),
                        at(now),
                    )
                    .unwrap_err(),
            );
            // Store không bị chạm: cùng session_id + khẳng định
            // tươi login được ngay.
            login(&pair, account, primary, session, 400).unwrap();
        }

        // Cực trị i64: cửa sổ tràn và expires tràn đều generic,
        // không panic, session_id chưa cháy.
        let session = new_session();
        assert_generic(
            endpoint
                .register_login_session(
                    VerifiedLoginAssertion::from_server_verification(
                        account,
                        primary,
                        session,
                        UnixSeconds::new(i64::MIN),
                        UnixSeconds::new(i64::MAX),
                    ),
                    UnixSeconds::new(0),
                )
                .unwrap_err(),
        );
        assert_generic(
            endpoint
                .register_login_session(
                    VerifiedLoginAssertion::from_server_verification(
                        account,
                        primary,
                        session,
                        UnixSeconds::new(i64::MAX - 400),
                        UnixSeconds::new(i64::MAX - 100),
                    ),
                    UnixSeconds::new(i64::MAX - 200),
                )
                .unwrap_err(),
        );
        login(&pair, account, primary, session, 500).unwrap();

        // Biên cửa sổ đúng 300 giây và now == observed_at qua.
        let edge = new_session();
        endpoint
            .register_login_session(assertion(account, primary, edge, 600, 900), at(600))
            .unwrap();
        assert!(bundle_live(&pair, account, primary, edge, 600));
    }

    #[test]
    fn ttl_constructor_overflow_and_session_boundary() {
        let pair = make_pair(16);
        let (account, primary) = (AccountId::new(), DeviceId::new());
        genesis_bundle(&pair, account, primary);
        genesis_dev(&pair, account, primary);

        // Constructor chối TTL 0 generic.
        assert_generic(LoginSessionEndpoint::new(&pair.bundle, 0).unwrap_err());

        // TTL khổng lồ tràn expires_at: generic, ID chưa cháy.
        let session = new_session();
        assert_generic(
            LoginSessionEndpoint::new(&pair.bundle, u64::MAX)
                .unwrap()
                .register_login_session(assertion(account, primary, session, 90, 200), at(100))
                .unwrap_err(),
        );
        login(&pair, account, primary, session, 100).unwrap();

        // Biên phiên [server_now, server_now + ttl): sống tại
        // issued và expires-1, chết tại expires, cả hai phía.
        assert!(bundle_live(&pair, account, primary, session, 100));
        assert!(bundle_live(
            &pair,
            account,
            primary,
            session,
            100 + i64::try_from(TTL).unwrap() - 1
        ));
        assert!(!bundle_live(
            &pair,
            account,
            primary,
            session,
            100 + i64::try_from(TTL).unwrap()
        ));
        assert!(!dev_live(
            &pair,
            account,
            primary,
            session,
            100 + i64::try_from(TTL).unwrap()
        ));
    }

    #[test]
    fn pre_enroll_candidate_login_then_cancel_kills_session() {
        let pair = make_pair(16);
        let (account, primary, candidate) = (AccountId::new(), DeviceId::new(), DeviceId::new());
        genesis_bundle(&pair, account, primary);
        genesis_dev(&pair, account, primary);

        // Máy chưa có trong sổ login được (tiền-enroll).
        let session = new_session();
        login(&pair, account, candidate, session, 50).unwrap();
        assert!(bundle_live(&pair, account, candidate, session, 60));
        assert!(dev_live(&pair, account, candidate, session, 60));

        // Begin rồi tự hủy pending: phiên ứng viên chết cả hai
        // phía như hiện nay.
        let endpoint = DeviceRegistryEndpoint::new(&pair.bundle, 600);
        let scope =
            AuthenticatedScope::from_server_verification(account, candidate, session, at(50));
        let pending_id = PendingDeviceEnrollmentId::new();
        endpoint
            .begin_pending_device(
                &scope,
                1,
                &snapshot(account, primary),
                VerifiedPendingDeviceRequestAssertion::from_server_verification_with_session(
                    account,
                    pending_id,
                    candidate,
                    binding(),
                    at(90),
                    at(200),
                    session.session_binding(),
                ),
                at(100),
            )
            .unwrap();
        // Login mới trong lúc pending cũng qua (chỉ Revoked bị
        // chặn), phiên thứ hai sống độc lập.
        let pending_session = new_session();
        login(&pair, account, candidate, pending_session, 120).unwrap();
        assert!(bundle_live(&pair, account, candidate, pending_session, 130));
        endpoint
            .cancel_pending_device(
                &scope,
                2,
                &snapshot(account, primary),
                VerifiedPendingDeviceCancellationAssertion::from_server_verification_with_session(
                    account,
                    pending_id,
                    candidate,
                    at(140),
                    at(250),
                    session.session_binding(),
                ),
                at(150),
            )
            .unwrap();
        assert!(!bundle_live(&pair, account, candidate, session, 160));
        assert!(!dev_live(&pair, account, candidate, session, 160));
        assert!(!bundle_live(
            &pair,
            account,
            candidate,
            pending_session,
            160
        ));
    }

    #[test]
    fn error_and_assertion_surface_redacted() {
        let assertion = assertion(AccountId::new(), DeviceId::new(), new_session(), 0, 100);
        assert_eq!(format!("{assertion:?}"), "VerifiedLoginAssertion(..)");
        assert_eq!(format!("{assertion:#?}"), "VerifiedLoginAssertion(..)");
        assert_generic(LoginSessionEndpointError);
    }
}
