//! Endpoint logout fake: thu hồi đúng phiên presenter trên
//! **một sổ phiên duy nhất** dùng chung bundle thiết bị + kho
//! dev, generic/idempotent.
//!
//! # Hợp đồng
//!
//! - [`LogoutSessionEndpoint`] mượn
//!   [`DeviceRegistryBundleStore`] (không giữ sổ phiên trần:
//!   inject nhầm ledger khác là logout no-op fail-open lặng lẽ;
//!   bundle bảo đảm cùng sổ với facade login). Một thao tác
//!   [`LogoutSessionEndpoint::logout_presenter_session`]: scope
//!   theo giá trị, không tham số đích tài khoản/thiết bị/phiên,
//!   không assertion, không `server_now`, không freshness —
//!   logout chỉ hủy chính phiên presenter (kẻ cầm phiên gây
//!   hại tối đa self-DoS), đòi verify tươi là chặn kill-switch
//!   lúc cần nhất. Scope stale/tương lai vẫn giết được phiên;
//!   đây là carve-out tường minh khỏi `require_fresh` của thao
//!   tác đặc quyền. Không HTTP/DTO/credential/token/cookie
//!   thật, không nối router/`main`/binary. Scope không
//!   `Clone`/`Copy`, tiêu hao theo giá trị; remint trong crate qua
//!   getter + constructor `pub(crate)` trước khi move vẫn là
//!   residual mint-discipline cũ (ngoài crate chặn trực tiếp).
//! - Chỉ mức legacy; OTP-only không dùng sổ fake. Logout OTP-only thật
//!   sẽ dùng duy nhất kho PostgreSQL của phiên đó.
//! - Đúng một lần gọi store, một critical section chỉ khóa sổ
//!   phiên (sổ serialize mọi đường chạm bản ghi phiên; khóa
//!   bundle thừa và bundle poison không được giết kill-switch
//!   trong khi phiên sống phía kho dev), bind bộ ba của scope:
//!   chỉ bản ghi bind đúng thiết bị presenter mới bị thu hồi.
//!   Không cổng genesis, không kiểm live/`Revoked`/freshness
//!   trước revoke (kiểm trước là ngược fail-safe: phiên chưa
//!   tới `issued_at` sẽ tự sống dậy, phiên máy `Revoked` lọt
//!   qua kho dev vẫn sống phía kho dev). Không revoke-all/
//!   for-device (thao tác nhạy cảm, slice riêng cần grant).
//! - `Ok(())` idempotent không receipt phân biệt cho mọi trạng
//!   thái: giết thành công, đã thu hồi, hết hạn, chưa tới
//!   `issued_at`, không tồn tại, sai thiết bị (bản ghi gốc
//!   **không** bị giết nhưng vẫn `Ok` — lỗi riêng là oracle),
//!   sai tài khoản, chưa genesis, máy `Revoked`, scope stale.
//!   `Ok` nghĩa là bộ ba presenter không còn sống/không có gì
//!   để giết, không chứng minh bản ghi từng tồn tại; client
//!   vẫn phải vứt credential. Không tombstone: logout phiên
//!   chưa register là no-op, login cùng `session_id` sau điểm
//!   tuyến tính hóa là login mới. Bản ghi đã thu hồi vẫn chiếm
//!   trần và `session_id` không tái dùng tới `expires_at` của
//!   bản ghi; register tại mốc >= `expires_at` prune bản ghi
//!   nên cấp lại được nếu caller mint lại (hàng rào mint UUID
//!   tươi phía server, hợp đồng ở
//!   [`crate::session_registry`]).
//! - Lỗi generic: mức không legacy hoặc poison sổ phiên →
//!   [`LogoutSessionEndpointError`] generic, `public_code`
//!   `auth.not_available` (khớp hằng contracts, không mã mới),
//!   không `source()`/ID/mốc, `Debug`/`Display` một nhãn che.
//!   Không trả `Ok` dối khi revoke có thể chưa xảy ra.
//!
//! ```compile_fail
//! use duovault_app::logout_session_endpoint::LogoutSessionEndpoint;
//! use duovault_domain::ids::{AccountId, DeviceId};
//! fn raw_ids(endpoint: &LogoutSessionEndpoint<'_>, account: AccountId, device: DeviceId) {
//!     let _ = endpoint.logout_presenter_session(account, device, todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::AuthenticatedScope;
//! fn clone_scope(scope: AuthenticatedScope) {
//!     let _ = scope.clone();
//! }
//! ```
//!
//! # Giới hạn trung thực / residual G1
//!
//! - Fake/in-memory: mint scope vẫn kỷ luật call-site (ai mint
//!   được bộ ba của nạn nhân thì logout hộ được — DoS only,
//!   không đọc dữ liệu), chưa xác thực thật, chưa audit/
//!   persistence/HTTP/CSRF/rate-limit, timing quét tuyến tính
//!   inherited, một tiến trình. Bản ghi đã logout là tombstone
//!   chiếm trần tới `expires_at` (churn login/logout trong
//!   TTL vẫn brick tới `expires_at` xa nhất, bound theo cấu
//!   hình TTL; retention theo `revoked_at` hoãn tường minh),
//!   prune chỉ kèm register sau đó, chưa worker dọn nền. G1 thật: scope suy từ
//!   credential trình diện, revoke trong cùng transaction
//!   PostgreSQL. Không tick gate/nâng AC/khóa crypto, không
//!   phải bằng chứng G1/production.

use std::fmt;

use crate::auth_scope::AuthenticatedScope;
use crate::device_registry_bundle::DeviceRegistryBundleStore;

/// Lỗi logout duy nhất (poison), generic không chi tiết.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LogoutSessionEndpointError;

impl LogoutSessionEndpointError {
    /// Mã công khai generic duy nhất, khớp hằng contracts
    /// `AUTH_NOT_AVAILABLE`.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        "auth.not_available"
    }
}

impl fmt::Debug for LogoutSessionEndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LogoutSessionEndpointError")
    }
}

impl fmt::Display for LogoutSessionEndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("auth not available")
    }
}

impl std::error::Error for LogoutSessionEndpointError {}

/// Endpoint logout fake qua bundle (hợp đồng ở doc module).
pub struct LogoutSessionEndpoint<'a> {
    store: &'a DeviceRegistryBundleStore,
}

impl fmt::Debug for LogoutSessionEndpoint<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LogoutSessionEndpoint(..)")
    }
}

impl<'a> LogoutSessionEndpoint<'a> {
    /// Dựng endpoint mượn bundle; không `Default`, không config.
    #[must_use]
    pub const fn new(store: &'a DeviceRegistryBundleStore) -> Self {
        Self { store }
    }

    /// Thu hồi đúng phiên presenter của `scope` trên sổ duy
    /// nhất, idempotent `Ok` mọi trạng thái (doc module).
    ///
    /// # Errors
    /// [`LogoutSessionEndpointError`] generic khi mức phiên không legacy hoặc poison.
    /// OTP-only đăng xuất bằng kho PostgreSQL của chính nó, không qua facade fake.
    pub fn logout_presenter_session(
        &self,
        scope: AuthenticatedScope,
    ) -> Result<(), LogoutSessionEndpointError> {
        scope
            .require_legacy_level()
            .map_err(|_| LogoutSessionEndpointError)?;
        self.store
            .revoke_presenter_session(scope.account_id(), scope.device_id(), scope.session_id())
            .map_err(|_| LogoutSessionEndpointError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth_scope::AuthSessionId;
    use crate::device_registry_bundle::{
        DeviceRegistryBundleStore, DeviceRegistryBundleStoreLimits,
    };
    use crate::in_memory_dev_store::{DevStoreLimits, InMemoryDevStore};
    use crate::login_session_endpoint::{LoginSessionEndpoint, VerifiedLoginAssertion};
    use crate::session_registry::SessionLedger;
    use duovault_domain::account_audit_log::AccountAuditLogPolicy;
    use duovault_domain::account_creation::{
        AccountCreationPolicy, AccountCreationRequest, RecoverySetup,
        VerifiedAccountEmailOtpAssertion, VerifiedVaultGenesisAssertion,
    };
    use duovault_domain::device_directive::DeviceDirectivePolicy;
    use duovault_domain::email_change::EmailIdentityAvailability;
    use duovault_domain::ids::{
        AccountCreationOperationId, AccountId, DeviceId, EmailIdentityId, VaultBackupOperationId,
    };
    use duovault_domain::invite::UnixSeconds;
    use duovault_domain::operation_ledger::{
        AccountOperationLedgerPolicy, OperationIntentFingerprint,
    };
    use duovault_domain::quota_ledger::AccountQuotaLedgerPolicy;
    use duovault_domain::vault_backup::VaultBackupPolicy;
    use std::sync::{Arc, Barrier};
    use uuid::Uuid;

    const T0: i64 = 1_700_000_000;

    fn at(offset: i64) -> UnixSeconds {
        UnixSeconds::new(T0 + offset)
    }

    fn new_session() -> AuthSessionId {
        AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap()
    }

    fn scope_at(
        account: AccountId,
        device: DeviceId,
        session: AuthSessionId,
        verified: i64,
    ) -> AuthenticatedScope {
        AuthenticatedScope::from_server_verification(account, device, session, at(verified))
    }

    struct Pair {
        bundle: DeviceRegistryBundleStore,
        dev: InMemoryDevStore,
        sessions: SessionLedger,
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
            sessions.clone(),
            grant_ledger,
        );
        Pair {
            bundle,
            dev,
            sessions,
        }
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
        pair.bundle
            .create_genesis_registry(request, otp, vault)
            .unwrap();
    }

    fn genesis_dev(pair: &Pair, account: AccountId, device: DeviceId) {
        pair.dev
            .insert_account_operation_ledger_genesis(
                &scope_at(account, device, new_session(), 0),
                AccountOperationLedgerPolicy {
                    max_tracked_entries: 10,
                },
                Uuid::new_v4(),
                OperationIntentFingerprint::from_bytes([0x11; 32]),
                at(0),
            )
            .unwrap();
    }

    fn login(
        pair: &Pair,
        account: AccountId,
        device: DeviceId,
        session: AuthSessionId,
        now: i64,
    ) -> AuthenticatedScope {
        LoginSessionEndpoint::new(&pair.bundle, 3_600)
            .unwrap()
            .register_login_session(
                VerifiedLoginAssertion::from_server_verification(
                    account,
                    device,
                    session,
                    at(now - 10),
                    at(now + 100),
                ),
                at(now),
            )
            .unwrap()
    }

    fn logout(pair: &Pair, scope: AuthenticatedScope) -> Result<(), LogoutSessionEndpointError> {
        LogoutSessionEndpoint::new(&pair.bundle).logout_presenter_session(scope)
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
        pair.dev
            .account_operation_ledger_generation(&scope_at(account, device, session, now), at(now))
            .is_ok()
    }

    fn assert_generic(error: LogoutSessionEndpointError) {
        assert_eq!(error.public_code(), "auth.not_available");
        assert_eq!(error.public_code(), duovault_contracts::AUTH_NOT_AVAILABLE);
        assert_eq!(format!("{error:?}"), "LogoutSessionEndpointError");
        assert_eq!(format!("{error}"), "auth not available");
        assert!(std::error::Error::source(&error).is_none());
    }

    #[test]
    fn happy_path_one_ledger_others_live_and_id_not_reusable() {
        let pair = make_pair(16);
        let (account, primary, other) = (AccountId::new(), DeviceId::new(), DeviceId::new());
        genesis_bundle(&pair, account, primary);
        genesis_dev(&pair, account, primary);
        let session = new_session();
        let scope = login(&pair, account, primary, session, 100);
        let same_device = new_session();
        login(&pair, account, primary, same_device, 100);
        let other_device = new_session();
        login(&pair, account, other, other_device, 100);
        // Cùng session_id tài khoản khác độc lập.
        let (account2, primary2) = (AccountId::new(), DeviceId::new());
        genesis_bundle(&pair, account2, primary2);
        login(&pair, account2, primary2, session, 100);

        assert!(
            logout(&pair, scope.otp_only_for_test()).is_err(),
            "otp_only fake logout_presenter_session"
        );
        assert!(bundle_live(&pair, account, primary, session, 110));
        logout(&pair, scope).unwrap();
        assert!(!bundle_live(&pair, account, primary, session, 110));
        assert!(!dev_live(&pair, account, primary, session, 110));
        assert!(bundle_live(&pair, account, primary, same_device, 110));
        assert!(bundle_live(&pair, account, other, other_device, 110));
        assert!(bundle_live(&pair, account2, primary2, session, 110));
        // session_id đã logout không tái dùng login trong cửa
        // sổ còn lại (tới expires_at).
        assert!(
            LoginSessionEndpoint::new(&pair.bundle, 3_600)
                .unwrap()
                .register_login_session(
                    VerifiedLoginAssertion::from_server_verification(
                        account,
                        primary,
                        session,
                        at(110),
                        at(220),
                    ),
                    at(120),
                )
                .is_err()
        );
    }

    #[test]
    fn idempotent_matrix_all_ok_no_oracle() {
        let pair = make_pair(16);
        let (account, primary, other) = (AccountId::new(), DeviceId::new(), DeviceId::new());
        genesis_bundle(&pair, account, primary);
        genesis_dev(&pair, account, primary);
        let session = new_session();
        let _scope = login(&pair, account, primary, session, 100);

        // Sai thiết bị/tài khoản: Ok nhưng bản ghi gốc vẫn sống.
        logout(&pair, scope_at(account, other, session, 100)).unwrap();
        logout(&pair, scope_at(AccountId::new(), primary, session, 100)).unwrap();
        assert!(bundle_live(&pair, account, primary, session, 110));
        // Không tồn tại, chưa genesis: Ok.
        logout(&pair, scope_at(account, primary, new_session(), 100)).unwrap();
        logout(
            &pair,
            scope_at(AccountId::new(), primary, new_session(), 100),
        )
        .unwrap();
        // Scope stale cổ/tương lai vẫn giết.
        logout(&pair, scope_at(account, primary, session, -1_000_000)).unwrap();
        assert!(!bundle_live(&pair, account, primary, session, 110));
        // Lặp lại + scope tương lai: Ok.
        logout(&pair, scope_at(account, primary, session, 1_000_000)).unwrap();

        // Chưa tới issued_at: logout giết, tới mốc vẫn chết.
        let future = new_session();
        pair.bundle
            .register_session(account, primary, future, at(1_000), at(2_000))
            .unwrap();
        logout(&pair, scope_at(account, primary, future, 100)).unwrap();
        assert!(!bundle_live(&pair, account, primary, future, 1_500));
        // Hết hạn: Ok.
        let expired = new_session();
        pair.bundle
            .register_session(account, primary, expired, at(0), at(50))
            .unwrap();
        logout(&pair, scope_at(account, primary, expired, 100)).unwrap();
    }

    #[test]
    fn not_genesis_bundle_dev_registered_session_killed() {
        let pair = make_pair(16);
        let (account, primary) = (AccountId::new(), DeviceId::new());
        genesis_dev(&pair, account, primary);
        let session = new_session();
        pair.dev
            .register_session(account, primary, session, at(0), at(1_000))
            .unwrap();
        assert!(dev_live(&pair, account, primary, session, 10));
        logout(&pair, scope_at(account, primary, session, 10)).unwrap();
        assert!(!dev_live(&pair, account, primary, session, 10));
    }

    #[test]
    fn poison_generic_error() {
        let pair = make_pair(16);
        let (account, primary) = (AccountId::new(), DeviceId::new());
        genesis_bundle(&pair, account, primary);
        let session = new_session();
        login(&pair, account, primary, session, 100);
        let sessions = pair.sessions.clone();
        assert!(
            std::thread::spawn(move || {
                let _guard = sessions.lock().unwrap();
                panic!("poison session ledger for test");
            })
            .join()
            .is_err()
        );
        assert_generic(logout(&pair, scope_at(account, primary, session, 100)).unwrap_err());
    }

    #[test]
    fn logout_racing_live_presenter_never_interleaves() {
        let pair = Arc::new(make_pair(16));
        let (account, primary) = (AccountId::new(), DeviceId::new());
        genesis_bundle(&pair, account, primary);
        genesis_dev(&pair, account, primary);
        let session = new_session();
        login(&pair, account, primary, session, 100);
        let barrier = Arc::new(Barrier::new(2));
        let logout_pair = Arc::clone(&pair);
        let logout_barrier = Arc::clone(&barrier);
        let logout_thread = std::thread::spawn(move || {
            logout_barrier.wait();
            logout(&logout_pair, scope_at(account, primary, session, 100))
        });
        let live_pair = Arc::clone(&pair);
        let live_thread = std::thread::spawn(move || {
            barrier.wait();
            live_pair.bundle.with_live_presenter_session(
                account,
                primary,
                session,
                at(110),
                |_, _| (),
            )
        });
        logout_thread.join().unwrap().unwrap();
        let _ = live_thread.join().unwrap();
        assert!(!bundle_live(&pair, account, primary, session, 110));
        assert!(!dev_live(&pair, account, primary, session, 110));
    }

    #[test]
    fn no_tombstone_future_scope_kills_live_and_record_keeps_capacity() {
        // Trần 1: logout trước register là no-op không tombstone,
        // login cùng session_id sau đó thành công; scope tương
        // lai giết phiên đang sống; bản ghi đã logout chưa hết
        // hạn vẫn chiếm trần tới expires_at (login phiên mới
        // bị chối đầy).
        let pair = make_pair(1);
        let (account, primary) = (AccountId::new(), DeviceId::new());
        genesis_bundle(&pair, account, primary);
        let session = new_session();
        logout(&pair, scope_at(account, primary, session, 0)).unwrap();
        login(&pair, account, primary, session, 100);
        assert!(bundle_live(&pair, account, primary, session, 110));
        logout(&pair, scope_at(account, primary, session, 1_000_000)).unwrap();
        assert!(!bundle_live(&pair, account, primary, session, 110));
        assert!(
            LoginSessionEndpoint::new(&pair.bundle, 3_600)
                .unwrap()
                .register_login_session(
                    VerifiedLoginAssertion::from_server_verification(
                        account,
                        primary,
                        new_session(),
                        at(110),
                        at(220),
                    ),
                    at(120),
                )
                .is_err()
        );
    }

    #[test]
    fn error_and_endpoint_surface_redacted() {
        let pair = make_pair(4);
        assert_eq!(
            format!("{:?}", LogoutSessionEndpoint::new(&pair.bundle)),
            "LogoutSessionEndpoint(..)"
        );
        assert_generic(LogoutSessionEndpointError);
    }
}
