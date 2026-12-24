//! Facade genesis fake: đường expose duy nhất ngoài crate để
//! tạo tài khoản trên hai store fake (bundle sổ thiết bị + kho
//! dev slot sổ khử trùng lặp), chỉ
//! [`plan_account_creation`] mint bundle genesis.
//!
//! # Hợp đồng
//!
//! - [`AccountCreationEndpoint`] mượn cả hai store, không cấu
//!   hình/policy/TTL riêng, không tham số `now`/scope/ID trần:
//!   `now`/policy/availability nằm trong
//!   [`AccountCreationRequest`] do server caller cấp (kỷ luật
//!   call-site, residual dưới). Một method duy nhất
//!   [`AccountCreationEndpoint::create_account`]: request + hai
//!   khẳng định genesis theo giá trị, cháy trên mọi đường kể cả
//!   lỗi/poison; facade không tự retry, không tự mint khẳng
//!   định/scope/phiên, không login sau genesis. Không
//!   HTTP/DTO/credential thật, không nối router/`main`/binary.
//! - Nguyên tử hai store bằng prepare/commit hai pha, không
//!   wrapper tuần tự: (1) khóa bundle →
//!   [`plan_account_creation`] trong critical section → effects
//!   exact → `AlreadySeeded` → capacity → dựng bundle +
//!   self-check, chưa insert; (2) tách `operation_ledger`
//!   (sealed wrapper đã plan) khỏi remainder, đối chiếu cả
//!   `account_id` lẫn `operation_id` của wrapper với
//!   fingerprint, khóa dev inner → kiểm hình genesis/slot
//!   tồn tại/poison/capacity, chưa insert; (3) cả hai prepared
//!   xong mới insert cả hai — insert là bước infallible duy
//!   nhất còn lại, không bước fallible chen giữa. Mọi lỗi
//!   trước bước 3 drop prepared = rollback sạch, không phía
//!   nào bị chạm, remainder/effects drop theo; retry sau lỗi
//!   chưa commit được phép với khẳng định tươi + cùng ý định.
//!   Cấm pre-check tồn tại/capacity trước plan (oracle + TOCTOU
//!   cho khẳng định rác).
//! - Thứ tự khóa toàn cục: bundle → dev inner, genesis không
//!   chạm sổ phiên/sổ grant. Đây là đường duy nhất giữ cả hai
//!   store; mọi thao tác khác giữ tối đa một store rồi tới sổ
//!   phiên, nên không vòng khóa. Hai store phải dùng chung một
//!   sổ phiên inject lúc dựng (miswiring hai sổ riêng facade
//!   không phát hiện được, residual).
//! - `operation_ledger` là sealed wrapper
//!   `PlannedOperationLedgerGenesis` (trường private, chỉ
//!   dựng ở bước lắp `Ok` cuối của prepare bundle, mang
//!   `operation_id` chép từ fingerprint) move vào kho dev —
//!   prepare phía dev chỉ nhận wrapper, unwrap infallible vào
//!   sink private giam trong module kho dev — không trả bản
//!   sao cho caller (tránh hai nguồn sự thật/transplant, kể
//!   cả cùng tài khoản khác operation). Outcome trả
//!   `generation = 1` + sáu aggregate còn lại + fingerprint,
//!   `#[must_use]`, không `Clone`, `Debug` che. Effects đã
//!   tiêu thụ trong plan, facade/kho dev cấm phát lại.
//! - Bề mặt production không còn đường mint genesis nào khác:
//!   prepare/commit hai phía là `pub(crate)`, chữ ký minting cũ
//!   của kho dev và seed một phía của bundle chỉ tồn tại trong
//!   build test của crate. Tuyên bố "chỉ `plan_account_creation`
//!   mint" đúng ở production build phía app; sealed wrapper
//!   khóa đường ledger vào kho dev theo kiểu (ledger trần
//!   không vào được prepare phía dev, sink trần private giam
//!   một module kho dev, construction giam module bundle).
//!   Residual trung thực: wrapper là bằng chứng kiểu qua lắp
//!   ráp prepare bundle, không phải provenance mật mã —
//!   module bundle vẫn trusted; domain
//!   `AccountOperationLedger::create_genesis` và mint khẳng
//!   định `from_server_verification` vẫn là kỷ luật call-site
//!   phía server, ngoài phạm vi.
//!
//! ```compile_fail
//! use duovault_app::InMemoryDevStore;
//! fn old_signature(store: &InMemoryDevStore) {
//!     let _ = store.insert_account_operation_ledger_genesis(
//!         todo!(), todo!(), todo!(), todo!(), todo!(),
//!     );
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::DeviceRegistryBundleStore;
//! fn bundle_only(store: &DeviceRegistryBundleStore) {
//!     let _ = store.create_genesis_registry(todo!(), todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::device_registry_bundle::PlannedOperationLedgerGenesis;
//! use duovault_domain::ids::AccountCreationOperationId;
//! use duovault_domain::operation_ledger::AccountOperationLedger;
//! fn forge_wrapper(
//!     ledger: AccountOperationLedger,
//!     operation_id: AccountCreationOperationId,
//! ) -> PlannedOperationLedgerGenesis {
//!     // Crate ngoài không dựng được sealed wrapper: kiểu và
//!     // trường đều không public.
//!     PlannedOperationLedgerGenesis { ledger, operation_id }
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::InMemoryDevStore;
//! use duovault_domain::operation_ledger::AccountOperationLedger;
//! fn raw_prepare(store: &InMemoryDevStore, ledger: AccountOperationLedger) {
//!     // Prepare phía dev chỉ nhận sealed wrapper, không nhận
//!     // ledger trần.
//!     let _ = store.prepare_account_operation_ledger_genesis(ledger);
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::account_creation_endpoint::AccountCreationEndpoint;
//! use duovault_domain::ids::AccountId;
//! fn raw_id(endpoint: &AccountCreationEndpoint<'_>, account: AccountId) {
//!     let _ = endpoint.create_account(account, todo!(), todo!());
//! }
//! ```
//!
//! - Mọi lỗi ánh xạ vào một [`AccountCreationEndpointError`]
//!   duy nhất, `public_code` generic
//!   `account.creation_not_available` (khớp hằng contracts, 404
//!   chống oracle): plan reject mọi biến thể, đã genesis, slot
//!   đã tồn tại, capacity hai phía, poison hai phía, effects
//!   lệch/self-check — không phân biệt được từ ngoài, không
//!   `AlreadyApplied`/exact-retry, không `source()` lộ lỗi
//!   trong, `Debug`/`Display` một nhãn che. Oracle tồn
//!   tại/trần/poison của genesis kho dev cũ đóng ở facade này.
//!
//! # Giới hạn trung thực / residual G1
//!
//! - Nguyên tử chỉ ở **hai store**, không phải tám aggregate:
//!   caller drop sáu aggregate outcome là genesis nửa vời cấp
//!   tài khoản (sổ thiết bị + sổ khử trùng lặp đã persist).
//!   Cấm diễn đạt "tạo tài khoản nguyên tử". G1 thật ghi tám
//!   bản ghi + đặt chỗ email trong một transaction PostgreSQL.
//! - Không duy nhất toàn cục `email_identity`/`device_id`/
//!   `operation_id` (hai store khóa theo `account_id`,
//!   availability là snapshot caller đưa): cùng email, hai
//!   `account_id` khác nhau vẫn genesis cả hai được.
//! - Exact-retry sau commit không trong phạm vi: response thất
//!   lạc rồi retry qua facade chỉ nhận generic, không đường
//!   khôi phục — cần bind phiên nghi thức genesis + tra sổ
//!   trước plan ở phần riêng. Nửa vời có sẵn từ trước facade
//!   (chỉ một phía tồn tại) không được chữa lành, vẫn brick
//!   generic.
//! - Panic/OOM giữa hai insert vẫn để lại nửa vời + poison
//!   fail-closed; timing (thời gian plan, tranh khóa) không
//!   constant-time dù mã generic; capacity toàn cục vẫn là
//!   điểm DoS khi chưa rate-limit. **BLOCK expose HTTP genesis
//!   vẫn nguyên** tới khi có luồng xác thực thật + rate-limit
//!   đứng trước facade này.
//! - Fake/in-memory một tiến trình, khẳng định là kỷ luật
//!   call-site chứ không phải OTP/két thật; không tick gate,
//!   không nâng AC, không khóa crypto, không phải bằng chứng
//!   G1/production.

use std::fmt;

use duovault_domain::account_audit_log::AccountAuditLog;
use duovault_domain::account_closure::AccountClosure;
use duovault_domain::account_creation::{
    AccountCreationFingerprint, AccountCreationRequest, VerifiedAccountEmailOtpAssertion,
    VerifiedVaultGenesisAssertion,
};
use duovault_domain::device_directive::DeviceDirectiveLedger;
use duovault_domain::email_change::AccountEmailChange;
use duovault_domain::quota_ledger::AccountQuotaLedger;
use duovault_domain::vault_backup::AccountVaultBackup;

use crate::device_registry_bundle::DeviceRegistryBundleStore;
use crate::in_memory_dev_store::InMemoryDevStore;

/// Lỗi facade genesis duy nhất: mọi nguyên nhân (plan reject,
/// đã genesis, capacity, poison hai phía) gộp vào một biến thể
/// không chứa chi tiết nào. Ra ngoài chỉ [`Self::public_code`]
/// generic; `Debug`/`Display` một nhãn che.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AccountCreationEndpointError;

impl AccountCreationEndpointError {
    /// Mã công khai generic duy nhất, khớp hằng contracts
    /// `ACCOUNT_CREATION_NOT_AVAILABLE`. Literal ở đây để test
    /// drift registry quét được mã production phía app.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        "account.creation_not_available"
    }
}

impl fmt::Debug for AccountCreationEndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountCreationEndpointError")
    }
}

impl fmt::Display for AccountCreationEndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("account creation not available")
    }
}

impl std::error::Error for AccountCreationEndpointError {}

/// Kết quả genesis thành công qua facade: `generation` sổ
/// thiết bị đã insert (luôn 1) + sáu aggregate caller phải
/// persist + fingerprint. Không chứa `operation_ledger` (đã
/// move vào kho dev) và không effects (đã tiêu thụ trong
/// plan). Trường private, getter tham chiếu, không `Clone`,
/// `Debug` che.
#[must_use]
pub struct AccountCreationOutcome {
    generation: i64,
    email_change: AccountEmailChange,
    account_closure: AccountClosure,
    vault_backup: AccountVaultBackup,
    audit_log: AccountAuditLog,
    quota_ledger: AccountQuotaLedger,
    device_directive_ledger: DeviceDirectiveLedger,
    fingerprint: AccountCreationFingerprint,
}

impl fmt::Debug for AccountCreationOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountCreationOutcome(..)")
    }
}

macro_rules! outcome_getters {
    ($($field:ident: $ty:ty),+ $(,)?) => {$(
        #[must_use]
        pub const fn $field(&self) -> &$ty {
            &self.$field
        }
    )+};
}

impl AccountCreationOutcome {
    #[must_use]
    pub const fn generation(&self) -> i64 {
        self.generation
    }

    outcome_getters!(
        email_change: AccountEmailChange,
        account_closure: AccountClosure,
        vault_backup: AccountVaultBackup,
        audit_log: AccountAuditLog,
        quota_ledger: AccountQuotaLedger,
        device_directive_ledger: DeviceDirectiveLedger,
        fingerprint: AccountCreationFingerprint
    );
}

/// Facade genesis fake qua hai store (hợp đồng ở doc module).
/// Mượn cả hai store, không cấu hình riêng.
pub struct AccountCreationEndpoint<'a> {
    bundle_store: &'a DeviceRegistryBundleStore,
    dev_store: &'a InMemoryDevStore,
}

impl fmt::Debug for AccountCreationEndpoint<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountCreationEndpoint(..)")
    }
}

impl<'a> AccountCreationEndpoint<'a> {
    #[must_use]
    pub const fn new(
        bundle_store: &'a DeviceRegistryBundleStore,
        dev_store: &'a InMemoryDevStore,
    ) -> Self {
        Self {
            bundle_store,
            dev_store,
        }
    }

    /// Tạo tài khoản genesis nguyên tử trên hai store fake:
    /// prepare phía bundle (plan trong critical section) →
    /// prepare phía kho dev (ledger đã plan move vào) → insert
    /// cả hai infallible. Request + hai khẳng định cháy theo
    /// giá trị trên mọi đường; mọi lỗi rollback sạch cả hai
    /// phía và gộp generic. Không mint scope/phiên.
    ///
    /// # Errors
    /// [`AccountCreationEndpointError`] generic duy nhất cho
    /// mọi nguyên nhân (doc module).
    pub fn create_account(
        &self,
        request: AccountCreationRequest,
        otp: VerifiedAccountEmailOtpAssertion,
        vault: VerifiedVaultGenesisAssertion,
    ) -> Result<AccountCreationOutcome, AccountCreationEndpointError> {
        // Pha 1: khóa bundle + plan + mọi kiểm fallible phía
        // bundle, chưa insert. Lỗi ở đây chưa chạm kho dev.
        let (mut prepared_bundle, parts) = self
            .bundle_store
            .prepare_genesis_registry(request, otp, vault)
            .map_err(|_| AccountCreationEndpointError)?;
        // Pha 2: khóa dev inner (thứ tự bundle → dev) + kiểm
        // slot/capacity/hình genesis, chưa insert. Lỗi ở đây
        // drop cả hai prepared: bundle không insert, ledger và
        // sáu aggregate còn lại drop theo.
        // Đối chiếu rẻ tiền cả hai trục: sealed wrapper phải
        // cùng tài khoản và cùng operation với fingerprint
        // bundle (plan + construction bind bảo đảm; lệch là
        // bất khả thi nội bộ/transplant cùng tài khoản khác
        // operation, generic, rollback cả hai prepared).
        if parts.operation_ledger.account_id() != parts.fingerprint.account_id()
            || parts.operation_ledger.operation_id() != parts.fingerprint.operation_id()
        {
            return Err(AccountCreationEndpointError);
        }
        let mut prepared_dev = self
            .dev_store
            .prepare_account_operation_ledger_genesis(parts.operation_ledger)
            .map_err(|_| AccountCreationEndpointError)?;
        // Pha 3: hai insert infallible, không bước fallible
        // chen giữa; cả hai guard còn giữ trong prepared tới
        // khi outcome dựng xong rồi mới drop cùng lúc, nên
        // không observer nào thấy genesis một phía giữa hai
        // insert lúc chạy bình thường.
        let generation = prepared_bundle.commit();
        let _fence = prepared_dev.commit();
        Ok(AccountCreationOutcome {
            generation,
            email_change: parts.email_change,
            account_closure: parts.account_closure,
            vault_backup: parts.vault_backup,
            audit_log: parts.audit_log,
            quota_ledger: parts.quota_ledger,
            device_directive_ledger: parts.device_directive_ledger,
            fingerprint: parts.fingerprint,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth_scope::{AuthSessionId, AuthenticatedScope};
    use crate::device_registry_bundle::DeviceRegistryBundleStoreLimits;
    use crate::in_memory_dev_store::DevStoreLimits;
    use crate::login_session_endpoint::{LoginSessionEndpoint, VerifiedLoginAssertion};
    use crate::session_registry::SessionLedger;
    use duovault_domain::account_audit_log::AccountAuditLogPolicy;
    use duovault_domain::account_creation::{AccountCreationPolicy, RecoverySetup};
    use duovault_domain::device_directive::DeviceDirectivePolicy;
    use duovault_domain::email_change::EmailIdentityAvailability;
    use duovault_domain::ids::{
        AccountCreationOperationId, AccountId, DeviceId, EmailIdentityId, VaultBackupOperationId,
    };
    use duovault_domain::invite::UnixSeconds;
    use duovault_domain::operation_ledger::{
        AccountOperationLedgerPolicy, OperationFamily, OperationIntentFingerprint, OperationKind,
        OperationLookupOutcome, OperationTarget,
    };
    use duovault_domain::quota_ledger::AccountQuotaLedgerPolicy;
    use duovault_domain::vault_backup::VaultBackupPolicy;
    use std::sync::Arc;

    fn at(secs: i64) -> UnixSeconds {
        UnixSeconds::new(1_700_000_000 + secs)
    }

    struct Fx {
        account: AccountId,
        device: DeviceId,
        operation: AccountCreationOperationId,
        email: EmailIdentityId,
    }

    fn fx() -> Fx {
        Fx {
            account: AccountId::new(),
            device: DeviceId::new(),
            operation: AccountCreationOperationId::new(),
            email: EmailIdentityId::new(),
        }
    }

    fn stores(
        max_bundles: usize,
        max_ledgers: usize,
    ) -> (DeviceRegistryBundleStore, InMemoryDevStore) {
        let sessions = SessionLedger::new(4096).unwrap();
        let bundle = DeviceRegistryBundleStore::new(
            DeviceRegistryBundleStoreLimits {
                max_bundles,
                max_entries_per_bundle: 32,
                max_refs_per_bundle: 64,
                max_operation_refs_per_bundle: 64,
                max_grant_consumption_records: 4096,
            },
            sessions.clone(),
        )
        .unwrap();
        let dev = InMemoryDevStore::new(DevStoreLimits::new(max_ledgers, 8, 8).unwrap(), sessions);
        (bundle, dev)
    }

    fn request(f: &Fx) -> AccountCreationRequest {
        AccountCreationRequest {
            operation_id: f.operation,
            account_id: f.account,
            email_identity: f.email,
            device_id: f.device,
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
        }
    }

    fn otp(f: &Fx) -> VerifiedAccountEmailOtpAssertion {
        VerifiedAccountEmailOtpAssertion::from_server_verification(
            f.account,
            f.operation,
            f.email,
            at(-60),
            at(240),
        )
    }

    fn vault(f: &Fx) -> VerifiedVaultGenesisAssertion {
        VerifiedVaultGenesisAssertion::from_server_verification(
            f.account,
            f.operation,
            f.device,
            RecoverySetup::File,
            at(-60),
            at(240),
        )
    }

    fn create(
        bundle: &DeviceRegistryBundleStore,
        dev: &InMemoryDevStore,
        f: &Fx,
    ) -> Result<AccountCreationOutcome, AccountCreationEndpointError> {
        AccountCreationEndpoint::new(bundle, dev).create_account(request(f), otp(f), vault(f))
    }

    #[test]
    fn happy_genesis_both_stores_then_login_lookup_exact_retry() {
        let (bundle, dev) = stores(8, 8);
        let f = fx();
        let outcome = create(&bundle, &dev, &f).unwrap();
        assert_eq!(outcome.generation(), 1);
        assert_eq!(outcome.fingerprint().account_id(), f.account);
        assert_eq!(outcome.audit_log().account_id(), f.account);
        assert_eq!(outcome.quota_ledger().account_id(), f.account);
        assert_eq!(outcome.device_directive_ledger().account_id(), f.account);

        // Chưa login: không phiên/scope nào được mint, thao tác
        // bind phiên phía dev vẫn mismatch.
        let dead_scope = AuthenticatedScope::from_server_verification(
            f.account,
            f.device,
            AuthSessionId::from_server_issued(uuid::Uuid::new_v4()).unwrap(),
            at(0),
        );
        assert!(
            dev.account_operation_ledger_generation(&dead_scope, at(10))
                .is_err()
        );

        // Login qua facade rồi dev fence 1 + lookup genesis
        // exact-retry trên chính ledger đã plan.
        let session = AuthSessionId::from_server_issued(uuid::Uuid::new_v4()).unwrap();
        let scope = LoginSessionEndpoint::new(&bundle, 3600)
            .unwrap()
            .register_login_session(
                VerifiedLoginAssertion::from_server_verification(
                    f.account,
                    f.device,
                    session,
                    at(0),
                    at(300),
                ),
                at(10),
            )
            .unwrap();
        assert_eq!(
            dev.account_operation_ledger_generation(&scope, at(10))
                .unwrap(),
            1
        );
        let (fence, lookup) = dev
            .lookup_account_operation(
                &scope,
                f.operation.as_uuid(),
                OperationFamily::AccountCreation,
                OperationKind::AccountCreation(
                    duovault_domain::operation_ledger::AccountCreationOperationKind::Create,
                ),
                OperationTarget::Account(f.account),
                OperationIntentFingerprint::from_bytes([0x5A; 32]),
                None,
                at(10),
            )
            .unwrap();
        assert_eq!(fence, 1);
        assert!(matches!(lookup, OperationLookupOutcome::ExactRetry(_)));
    }

    #[test]
    fn plan_reject_touches_neither_store_retry_succeeds() {
        let (bundle, dev) = stores(1, 1);
        let f = fx();
        // Khẳng định lệch binding: plan reject generic.
        let other = fx();
        let err = AccountCreationEndpoint::new(&bundle, &dev)
            .create_account(request(&f), otp(&other), vault(&f))
            .unwrap_err();
        assert_eq!(err.public_code(), "account.creation_not_available");
        // Capacity không bị tiêu, cùng tài khoản genesis sau đó
        // thành công ở cả hai phía (trần 1/1).
        assert_eq!(create(&bundle, &dev, &f).unwrap().generation(), 1);
    }

    #[test]
    fn dev_side_failure_rolls_back_bundle() {
        // Dev trần 1 đã đầy bởi tài khoản khác, bundle trần 2:
        // genesis thứ hai fail phía dev, bundle không insert.
        let (bundle, dev) = stores(2, 1);
        let first = fx();
        let _outcome = create(&bundle, &dev, &first).unwrap();
        let second = fx();
        assert!(create(&bundle, &dev, &second).is_err());
        // Bundle của second không tồn tại: login second generic
        // (chưa genesis phía bundle).
        let login = LoginSessionEndpoint::new(&bundle, 3600).unwrap();
        assert!(
            login
                .register_login_session(
                    VerifiedLoginAssertion::from_server_verification(
                        second.account,
                        second.device,
                        AuthSessionId::from_server_issued(uuid::Uuid::new_v4()).unwrap(),
                        at(0),
                        at(300),
                    ),
                    at(10),
                )
                .is_err()
        );
    }

    #[test]
    fn bundle_side_failure_rolls_back_dev() {
        // Bundle trần 1 đầy, dev trần 2: genesis thứ hai fail
        // phía bundle, dev không insert slot thứ hai.
        let (bundle, dev) = stores(1, 2);
        let first = fx();
        let _outcome = create(&bundle, &dev, &first).unwrap();
        let second = fx();
        assert!(create(&bundle, &dev, &second).is_err());
        // Slot dev của second không tồn tại: scope chết nhận
        // lỗi (NotFound trước kiểm phiên) — phân biệt nội bộ
        // chỉ để test, facade vẫn generic.
        let scope = AuthenticatedScope::from_server_verification(
            second.account,
            second.device,
            AuthSessionId::from_server_issued(uuid::Uuid::new_v4()).unwrap(),
            at(0),
        );
        assert_eq!(
            dev.account_operation_ledger_generation(&scope, at(10)),
            Err(crate::StoreError::NotFound)
        );
    }

    #[test]
    fn duplicate_and_junk_assertion_indistinguishable() {
        let (bundle, dev) = stores(8, 8);
        let f = fx();
        let _outcome = create(&bundle, &dev, &f).unwrap();
        let duplicate = create(&bundle, &dev, &f).unwrap_err();
        let other = fx();
        let junk = AccountCreationEndpoint::new(&bundle, &dev)
            .create_account(request(&f), otp(&other), vault(&f))
            .unwrap_err();
        assert_eq!(duplicate, junk);
        assert_eq!(format!("{duplicate:?}"), format!("{junk:?}"));
        assert_eq!(duplicate.to_string(), junk.to_string());
        assert_eq!(duplicate.public_code(), junk.public_code());
    }

    #[test]
    fn preexisting_half_genesis_not_healed_either_side() {
        // Nửa vời có sẵn phía bundle (seed test một phía):
        // facade generic, slot dev vẫn không được tạo.
        let (bundle, dev) = stores(8, 8);
        let f = fx();
        let _seed = bundle
            .create_genesis_registry(request(&f), otp(&f), vault(&f))
            .unwrap();
        assert!(create(&bundle, &dev, &f).is_err());
        let scope = AuthenticatedScope::from_server_verification(
            f.account,
            f.device,
            AuthSessionId::from_server_issued(uuid::Uuid::new_v4()).unwrap(),
            at(0),
        );
        assert_eq!(
            dev.account_operation_ledger_generation(&scope, at(10)),
            Err(crate::StoreError::NotFound)
        );

        // Nửa vời có sẵn phía dev: facade generic, bundle vẫn
        // không được tạo (login generic).
        let (bundle, dev) = stores(8, 8);
        let f = fx();
        dev.insert_account_operation_ledger_genesis(
            &scope_for(&f),
            AccountOperationLedgerPolicy {
                max_tracked_entries: 10,
            },
            uuid::Uuid::new_v4(),
            OperationIntentFingerprint::from_bytes([0x33; 32]),
            at(0),
        )
        .unwrap();
        assert!(create(&bundle, &dev, &f).is_err());
        assert!(
            LoginSessionEndpoint::new(&bundle, 3600)
                .unwrap()
                .register_login_session(
                    VerifiedLoginAssertion::from_server_verification(
                        f.account,
                        f.device,
                        AuthSessionId::from_server_issued(uuid::Uuid::new_v4()).unwrap(),
                        at(0),
                        at(300),
                    ),
                    at(10),
                )
                .is_err()
        );
    }

    fn scope_for(f: &Fx) -> AuthenticatedScope {
        AuthenticatedScope::from_server_verification(
            f.account,
            f.device,
            AuthSessionId::from_server_issued(uuid::Uuid::new_v4()).unwrap(),
            at(0),
        )
    }

    #[test]
    fn concurrent_same_account_exactly_one_wins() {
        let (bundle, dev) = stores(8, 8);
        let bundle = Arc::new(bundle);
        let dev = Arc::new(dev);
        let f = Arc::new(fx());
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let bundle = Arc::clone(&bundle);
                let dev = Arc::clone(&dev);
                let f = Arc::clone(&f);
                std::thread::spawn(move || create(&bundle, &dev, &f).is_ok())
            })
            .collect();
        let wins = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|ok| *ok)
            .count();
        assert_eq!(wins, 1);
    }

    #[test]
    fn concurrent_capacity_no_half_genesis() {
        // Trần 3 cả hai phía, 8 tài khoản đua: đúng 3 thành
        // công, và mỗi tài khoản thắng login được (bundle có)
        // + dev fence đọc được (slot có) — không nửa vời.
        let (bundle, dev) = stores(3, 3);
        let bundle = Arc::new(bundle);
        let dev = Arc::new(dev);
        let fixtures: Vec<Arc<Fx>> = (0..8).map(|_| Arc::new(fx())).collect();
        let handles: Vec<_> = fixtures
            .iter()
            .map(|f| {
                let bundle = Arc::clone(&bundle);
                let dev = Arc::clone(&dev);
                let f = Arc::clone(f);
                std::thread::spawn(move || create(&bundle, &dev, &f).is_ok())
            })
            .collect();
        let results: Vec<bool> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|ok| **ok).count(), 3);
        for (f, ok) in fixtures.iter().zip(&results) {
            let login = LoginSessionEndpoint::new(&bundle, 3600)
                .unwrap()
                .register_login_session(
                    VerifiedLoginAssertion::from_server_verification(
                        f.account,
                        f.device,
                        AuthSessionId::from_server_issued(uuid::Uuid::new_v4()).unwrap(),
                        at(0),
                        at(300),
                    ),
                    at(10),
                );
            assert_eq!(login.is_ok(), *ok, "bundle half-genesis mismatch");
            if let Ok(scope) = login {
                assert_eq!(
                    dev.account_operation_ledger_generation(&scope, at(10))
                        .unwrap(),
                    1,
                    "dev half-genesis mismatch"
                );
            }
        }
    }
}
