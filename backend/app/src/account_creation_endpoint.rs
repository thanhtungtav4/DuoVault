//! Facade genesis fake: đường expose duy nhất ngoài crate để
//! tạo tài khoản trên hai store fake (bundle sổ thiết bị + kho
//! dev slot sổ khử trùng lặp), chỉ
//! [`plan_account_creation`] mint bundle genesis.
//!
//! # Hợp đồng
//!
//! - [`AccountCreationEndpoint`] mượn cả hai store + rate-limiter
//!   genesis ([`AccountCreationRateLimiter`], hai trục thiết
//!   bị/IP), không cấu hình/policy/TTL riêng, không tham số
//!   `now`/scope/ID trần:
//!   `now`/policy/availability nằm trong
//!   [`AccountCreationRequest`] do server caller cấp (kỷ luật
//!   call-site, residual dưới). Hai method:
//!   [`AccountCreationEndpoint::create_account`] (request + hai
//!   khẳng định genesis theo giá trị, cháy trên mọi đường kể cả
//!   lỗi/poison, + hai khóa digest rate-limit thiết bị/IP) và
//!   tra exact-retry sau commit ở dưới; facade
//!   không tự retry, không tự mint khẳng định/scope/phiên,
//!   không login sau genesis. Không
//!   HTTP/DTO/credential thật, không nối router/`main`/binary.
//! - Rate-limit đứng trước facade: admission là việc **đầu
//!   tiên** trong `create_account` (giờ `request.now`), trước
//!   prepare/plan/mọi khóa store, không pre-check nào trước
//!   limiter; khóa limiter nhả trước khóa bundle (thứ tự:
//!   limiter đứng riêng → bundle → dev). Admission tiêu hao
//!   không hoàn kể cả plan reject/capacity/poison phía sau,
//!   thành công không reset; limiter chối thì hai store không
//!   bị chạm, khẳng định vẫn cháy. Exact-retry không qua
//!   limiter. Hợp đồng trục/số/residual:
//!   [`crate::account_creation_rate_limiter`].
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
//!   chạm sổ phiên/sổ grant. Đây là một trong hai đường giữ cả
//!   hai store — đường còn lại là `complete_join` của endpoint
//!   lời mời ([`crate::invite_endpoint`], guard probe `bundles`
//!   giữ qua composite kho dev) — cùng chiều
//!   `bundles` → dev `inner` → sổ phiên; mọi thao tác khác giữ
//!   tối đa một store rồi tới sổ phiên, nên không vòng khóa,
//!   cấm đường ngược dev → bundle. Hai store phải dùng chung một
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
//!   `generation = 1` + bảy aggregate còn lại + fingerprint
//!   (gồm `account_lock` genesis `Unlocked`/`lock_epoch = 0` —
//!   nguồn trục Locked cho restriction hai trục ở wiring
//!   `change_configuration` — consumer derivation phía
//!   endpoint/limiter cấu hình đã nối fake, aggregate khóa
//!   vẫn caller giữ trình từng lần gọi, residual swap/drop ở
//!   doc endpoint cấu hình),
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
//!   `AccountOperationLedger::create_genesis` vẫn `pub`/kỷ luật
//!   call-site phía server (domain giữ nguyên), còn mint khẳng
//!   định ceremony của app `from_server_verification` nay
//!   `pub(crate)` sealed ngoài crate, trong crate vẫn kỷ luật
//!   call-site.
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
//!     let _ = endpoint.create_account(account, todo!(), todo!(), todo!(), todo!());
//! }
//! ```
//!
//! - Exact-retry sau commit qua
//!   [`AccountCreationEndpoint::lookup_account_creation_exact_retry`]:
//!   response thất lạc sau khi caller đã persist, retry trong
//!   cùng phiên nghi thức genesis đã xác thực
//!   ([`VerifiedGenesisCeremonyAssertion`] bind
//!   account/operation/device + cửa sổ, cháy theo giá trị,
//!   kiểm trước mọi khóa/store) trình đúng
//!   account/operation/intent fingerprint + `now`. Không
//!   plan lại (availability/policy/cửa sổ khẳng định gốc đổi
//!   hay hết hạn không chặn retry), không đòi OTP/vault tươi,
//!   không mint phiên/scope, không mutation, không capacity
//!   check. Ack [`AccountCreationExactRetryReceipt`] chỉ khi
//!   **cả hai phía** cùng exact dưới hai khóa bundle → dev:
//!   bundle tồn tại, bind đúng operation genesis đã plan
//!   (provenance phía adapter ngoài hàng bundle; seed/
//!   grandfather không provenance và transplant khác
//!   operation không ack) + entry thiết bị ceremony (bất kỳ
//!   trạng thái) và mục sổ sequence 1 exact mọi trục + outcome
//!   `Created`. Receipt chỉ account/operation/sequence 1/
//!   `recorded_at` — không bảy aggregate (không lưu ở store
//!   nào, không bịa lại), không generation/fence hiện tại.
//!   Nửa vời mọi chiều vẫn generic, không chữa lành.
//!
//! ```compile_fail
//! use duovault_app::account_creation_endpoint::AccountCreationExactRetryReceipt;
//! fn forge_receipt() -> AccountCreationExactRetryReceipt {
//!     AccountCreationExactRetryReceipt {
//!         account_id: todo!(),
//!         operation_id: todo!(),
//!         sequence: 1,
//!         recorded_at: todo!(),
//!     }
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::account_creation_endpoint::VerifiedGenesisCeremonyAssertion;
//! fn forge_ceremony() -> VerifiedGenesisCeremonyAssertion {
//!     VerifiedGenesisCeremonyAssertion {
//!         account_id: todo!(),
//!         operation_id: todo!(),
//!         device_id: todo!(),
//!         observed_at: todo!(),
//!         valid_until: todo!(),
//!     }
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::account_creation_endpoint::AccountCreationEndpoint;
//! fn retry_without_ceremony(endpoint: &AccountCreationEndpoint<'_>) {
//!     let _ = endpoint.lookup_account_creation_exact_retry(todo!());
//! }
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
//! use duovault_app::account_creation_endpoint::VerifiedGenesisCeremonyAssertion;
//! let _minted = VerifiedGenesisCeremonyAssertion::from_server_verification(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(),
//! );
//! ```
//!
//! - Mọi lỗi ánh xạ vào một [`AccountCreationEndpointError`]
//!   duy nhất, `public_code` generic
//!   `account.creation_not_available` (khớp hằng contracts, 404
//!   chống oracle): limiter chối mọi trục/lý do, plan reject
//!   mọi biến thể, đã genesis, slot
//!   đã tồn tại, capacity hai phía, poison hai phía, effects
//!   lệch/self-check — không phân biệt được từ ngoài, không
//!   biến thể `AlreadyApplied`, không `source()` lộ lỗi
//!   trong, `Debug`/`Display` một nhãn che. Oracle tồn
//!   tại/trần/poison của genesis kho dev cũ đóng ở facade này.
//!   Exact-retry conflict/nửa vời/chưa genesis cũng cùng một
//!   lỗi generic đó, không mã riêng; ack thành công lộ tồn
//!   tại là mục đích và đã gated bằng ceremony bind.
//!
//! # Giới hạn trung thực / residual G1
//!
//! - Nguyên tử chỉ ở **hai store**, không phải chín aggregate:
//!   caller drop bảy aggregate outcome là genesis nửa vời cấp
//!   tài khoản (sổ thiết bị + sổ khử trùng lặp đã persist).
//!   Cấm diễn đạt "tạo tài khoản nguyên tử". G1 thật ghi chín
//!   bản ghi + đặt chỗ email trong một transaction PostgreSQL.
//! - Không duy nhất toàn cục `email_identity`/`device_id`/
//!   `operation_id` (hai store khóa theo `account_id`,
//!   availability là snapshot caller đưa): cùng email, hai
//!   `account_id` khác nhau vẫn genesis cả hai được.
//! - Exact-retry chỉ là biên nhận đã commit: caller mất bảy
//!   aggregate thì ack không chữa lành, tài khoản vẫn brick;
//!   ack đủ cho trường hợp caller đã persist mà response thất
//!   lạc. Ack chứng minh bundle genesis cùng operation với
//!   mục sổ sequence 1 + thiết bị ceremony là entry trong
//!   sổ, không chứng minh thiết bị ceremony là thiết bị
//!   genesis; transplant cùng operation nhưng khác intent
//!   vẫn là residual của nửa vời có sẵn. G1 phải persist
//!   bind operation cùng transaction genesis, hàng cũ
//!   `NULL` không ack và cấm backfill từ operation trình
//!   lên/ledger lúc retry. Email/backup/recovery chỉ ràng
//!   buộc qua intent
//!   fingerprint mờ caller tính (facade không tính lại được,
//!   không canonical hash trong domain); ceremony mint
//!   `pub(crate)` sealed ngoài crate, trong crate vẫn kỷ luật
//!   call-site. Nửa vời có sẵn từ trước facade (chỉ
//!   một phía tồn tại) không được chữa lành, vẫn brick
//!   generic. G1 transaction PostgreSQL mới giải quyết gốc.
//! - Panic/OOM giữa hai insert vẫn để lại nửa vời + poison
//!   fail-closed; timing (thời gian plan, tranh khóa) không
//!   constant-time dù mã generic (limiter-chặn nhanh hơn
//!   plan-reject cũng là oracle thời gian). Rate-limit hai
//!   trục thiết bị/IP nay đứng trước facade ở tầng fake, nhưng
//!   **BLOCK expose HTTP genesis vẫn nguyên** tới khi có luồng
//!   xác thực thật + chống lạm dụng tầng HTTP + persistence
//!   limiter (một tiến trình, restart mất bộ đếm).
//! - Fake/in-memory một tiến trình, khẳng định sealed ngoài
//!   crate (`pub(crate)`) nhưng trong crate vẫn kỷ luật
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
use duovault_domain::account_lock::AccountAccountLock;
use duovault_domain::device_directive::DeviceDirectiveLedger;
use duovault_domain::email_change::AccountEmailChange;
use duovault_domain::ids::{AccountCreationOperationId, AccountId, DeviceId};
use duovault_domain::invite::UnixSeconds;
use duovault_domain::operation_ledger::OperationIntentFingerprint;
use duovault_domain::quota_ledger::AccountQuotaLedger;
use duovault_domain::vault_backup::AccountVaultBackup;

use crate::account_creation_rate_limiter::{
    AccountCreationDeviceKey, AccountCreationIpKey, AccountCreationRateLimiter,
};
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
/// thiết bị đã insert (luôn 1) + bảy aggregate caller phải
/// persist + fingerprint. Không chứa `operation_ledger` (đã
/// move vào kho dev) và không effects (đã tiêu thụ trong
/// plan). Trường private, getter tham chiếu, không `Clone`,
/// `Debug` che.
#[must_use]
pub struct AccountCreationOutcome {
    generation: i64,
    email_change: AccountEmailChange,
    account_closure: AccountClosure,
    account_lock: AccountAccountLock,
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
        account_lock: AccountAccountLock,
        vault_backup: AccountVaultBackup,
        audit_log: AccountAuditLog,
        quota_ledger: AccountQuotaLedger,
        device_directive_ledger: DeviceDirectiveLedger,
        fingerprint: AccountCreationFingerprint
    );
}

/// Khẳng định phiên nghi thức genesis đã xác thực phía
/// server: bind account/operation/device + cửa sổ
/// `observed_at <= now < valid_until`, cháy theo giá trị khi
/// tra exact-retry. Server mint tươi mỗi lần retry từ trạng
/// thái phiên nghi thức còn sống — không chạy lại OTP/két,
/// không mint lại khẳng định đã cháy. Constructor mint
/// `pub(crate)` sealed ngoài crate; trong crate mint vẫn là
/// kỷ luật call-site như mọi khẳng định hiện có. Trường private,
/// không `Clone`/`Copy`/`Serialize`, `Debug` che.
pub struct VerifiedGenesisCeremonyAssertion {
    account_id: AccountId,
    operation_id: AccountCreationOperationId,
    device_id: DeviceId,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedGenesisCeremonyAssertion {
    /// Mint sau khi tầng gọi xác thực phiên nghi thức genesis
    /// còn sống cho đúng account/operation/device đó.
    #[must_use]
    // Chỉ fixture test mint hôm nay; facade genesis/ceremony tương lai mint
    // trong lib crate (`main.rs` chỉ `build_router`).
    // Allow scoped đúng constructor này, không module/crate.
    #[allow(dead_code)]
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        operation_id: AccountCreationOperationId,
        device_id: DeviceId,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            operation_id,
            device_id,
            observed_at,
            valid_until,
        }
    }
}

impl fmt::Debug for VerifiedGenesisCeremonyAssertion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifiedGenesisCeremonyAssertion(..)")
    }
}

/// Trục trình lại khi tra exact-retry: chỉ
/// account/operation/intent fingerprint/`now`. Không
/// email/backup/recovery/availability/policy — các trục đó
/// chỉ nằm trong intent fingerprint mờ caller giữ trong
/// phiên nghi thức; trình thêm chỉ tạo bề mặt echo trục
/// chưa kiểm chứng thành sự thật đã lưu.
#[derive(Clone, Copy)]
pub struct AccountCreationRetryRequest {
    pub account_id: AccountId,
    pub operation_id: AccountCreationOperationId,
    pub operation_ledger_fingerprint: OperationIntentFingerprint,
    pub now: UnixSeconds,
}

impl fmt::Debug for AccountCreationRetryRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountCreationRetryRequest(..)")
    }
}

/// Biên nhận exact-retry: genesis đã commit cả hai phía với
/// đúng ý định trình lại. Chỉ account/operation/sequence 1/
/// `recorded_at` từ mục sổ — không bảy aggregate (không lưu
/// ở store nào), không generation/fence hiện tại, không
/// phiên/scope. Trường private, chỉ facade dựng, không
/// `Clone`/`Copy`/`Serialize`, `Debug` che.
#[must_use]
pub struct AccountCreationExactRetryReceipt {
    account_id: AccountId,
    operation_id: AccountCreationOperationId,
    sequence: u64,
    recorded_at: UnixSeconds,
}

impl fmt::Debug for AccountCreationExactRetryReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountCreationExactRetryReceipt(..)")
    }
}

impl AccountCreationExactRetryReceipt {
    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn operation_id(&self) -> AccountCreationOperationId {
        self.operation_id
    }

    /// Sequence mục genesis trong sổ khử trùng lặp, luôn 1.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    #[must_use]
    pub const fn recorded_at(&self) -> UnixSeconds {
        self.recorded_at
    }
}

/// Facade genesis fake qua hai store + rate-limiter genesis
/// (hợp đồng ở doc module). Mượn cả ba, không cấu hình riêng.
pub struct AccountCreationEndpoint<'a> {
    bundle_store: &'a DeviceRegistryBundleStore,
    dev_store: &'a InMemoryDevStore,
    rate_limiter: &'a AccountCreationRateLimiter,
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
        rate_limiter: &'a AccountCreationRateLimiter,
    ) -> Self {
        Self {
            bundle_store,
            dev_store,
            rate_limiter,
        }
    }

    /// Tạo tài khoản genesis nguyên tử trên hai store fake:
    /// admission rate-limit hai trục thiết bị/IP đầu tiên
    /// (tiêu hao không hoàn, lỗi generic, hai store không bị
    /// chạm khi chối) → prepare phía bundle (plan trong
    /// critical section) → prepare phía kho dev (ledger đã
    /// plan move vào) → insert cả hai infallible. Request +
    /// hai khẳng định cháy theo giá trị trên mọi đường; mọi
    /// lỗi rollback sạch cả hai phía và gộp generic. Không
    /// mint scope/phiên.
    ///
    /// # Errors
    /// [`AccountCreationEndpointError`] generic duy nhất cho
    /// mọi nguyên nhân (doc module).
    pub fn create_account(
        &self,
        request: AccountCreationRequest,
        otp: VerifiedAccountEmailOtpAssertion,
        vault: VerifiedVaultGenesisAssertion,
        device_key: AccountCreationDeviceKey,
        ip_key: AccountCreationIpKey,
    ) -> Result<AccountCreationOutcome, AccountCreationEndpointError> {
        // Pha 0: rate-limit genesis hai trục, việc đầu tiên,
        // trước mọi khóa store/pre-check; khóa limiter nhả
        // ngay khi admission xong (không giữ qua pha sau).
        // Admission tiêu hao không hoàn kể cả lỗi phía sau.
        self.rate_limiter
            .admit_account_creation(device_key, ip_key, request.now)
            .map_err(|_| AccountCreationEndpointError)?;
        // Pha 1: khóa bundle + plan + mọi kiểm fallible phía
        // bundle, chưa insert. Lỗi ở đây chưa chạm kho dev.
        let (mut prepared_bundle, parts) = self
            .bundle_store
            .prepare_genesis_registry(request, otp, vault)
            .map_err(|_| AccountCreationEndpointError)?;
        // Pha 2: khóa dev inner (thứ tự bundle → dev) + kiểm
        // slot/capacity/hình genesis, chưa insert. Lỗi ở đây
        // drop cả hai prepared: bundle không insert, ledger và
        // bảy aggregate còn lại drop theo.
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
            account_lock: parts.account_lock,
            vault_backup: parts.vault_backup,
            audit_log: parts.audit_log,
            quota_ledger: parts.quota_ledger,
            device_directive_ledger: parts.device_directive_ledger,
            fingerprint: parts.fingerprint,
        })
    }

    /// Tra exact-retry sau commit (hợp đồng ở doc module):
    /// không qua rate-limiter genesis; ceremony kiểm trước
    /// mọi khóa/store, rồi khóa bundle →
    /// dev inner giữ cả hai guard suốt kiểm hai phía. Ack
    /// chỉ khi bundle bind đúng operation genesis + entry
    /// thiết bị ceremony tồn tại và mục sổ sequence 1 exact;
    /// mọi lệch/nửa vời/poison gộp
    /// generic, không mutation, không chữa lành.
    ///
    /// # Errors
    /// [`AccountCreationEndpointError`] generic duy nhất cho
    /// mọi nguyên nhân (doc module).
    pub fn lookup_account_creation_exact_retry(
        &self,
        presented: AccountCreationRetryRequest,
        ceremony: VerifiedGenesisCeremonyAssertion,
    ) -> Result<AccountCreationExactRetryReceipt, AccountCreationEndpointError> {
        // Ceremony trước store: kết quả khẳng định rác không
        // phụ thuộc trạng thái store (không oracle tồn tại).
        if ceremony.account_id != presented.account_id
            || ceremony.operation_id != presented.operation_id
            || presented.now < ceremony.observed_at
            || presented.now >= ceremony.valid_until
        {
            return Err(AccountCreationEndpointError);
        }
        let probe = self
            .bundle_store
            .probe_genesis_bundle(
                presented.account_id,
                presented.operation_id,
                ceremony.device_id,
            )
            .map_err(|_| AccountCreationEndpointError)?;
        if !probe.present() {
            return Err(AccountCreationEndpointError);
        }
        // Guard bundle còn giữ trong probe suốt tra phía dev.
        let summary = self
            .dev_store
            .lookup_genesis_exact_retry(
                presented.account_id,
                presented.operation_id.as_uuid(),
                presented.operation_ledger_fingerprint,
            )
            .map_err(|_| AccountCreationEndpointError)?
            .ok_or(AccountCreationEndpointError)?;
        Ok(AccountCreationExactRetryReceipt {
            account_id: presented.account_id,
            operation_id: presented.operation_id,
            sequence: summary.sequence(),
            recorded_at: summary.recorded_at(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_creation_rate_limiter::{
        AccountCreationDeviceKey, AccountCreationIpKey, AccountCreationRateLimiter,
        AccountCreationRateLimiterLimits,
    };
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
    ) -> (
        DeviceRegistryBundleStore,
        InMemoryDevStore,
        AccountCreationRateLimiter,
    ) {
        let sessions = SessionLedger::new(4096).unwrap();
        let grant_ledger = crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap();
        let bundle = DeviceRegistryBundleStore::new(
            DeviceRegistryBundleStoreLimits {
                max_bundles,
                max_entries_per_bundle: 32,
                max_refs_per_bundle: 64,
                max_operation_refs_per_bundle: 64,
            },
            sessions.clone(),
            grant_ledger.clone(),
        )
        .unwrap();
        let dev = InMemoryDevStore::new(
            DevStoreLimits::new(max_ledgers, 8, 8).unwrap(),
            sessions,
            grant_ledger,
        );
        let limiter = AccountCreationRateLimiter::new(
            AccountCreationRateLimiterLimits::new(4096, 4096).unwrap(),
        );
        (bundle, dev, limiter)
    }

    fn device_key(seed: u32) -> AccountCreationDeviceKey {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&seed.to_be_bytes());
        bytes[31] = 0xC3;
        AccountCreationDeviceKey::from_server_derived_digest(bytes)
    }

    fn ip_key(seed: u32) -> AccountCreationIpKey {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&(2_000_000 + seed).to_be_bytes());
        bytes[31] = 0xC3;
        AccountCreationIpKey::from_server_derived_digest(bytes)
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
        limiter: &AccountCreationRateLimiter,
        f: &Fx,
    ) -> Result<AccountCreationOutcome, AccountCreationEndpointError> {
        AccountCreationEndpoint::new(bundle, dev, limiter).create_account(
            request(f),
            otp(f),
            vault(f),
            device_key(1),
            ip_key(1),
        )
    }

    fn create_keys(
        bundle: &DeviceRegistryBundleStore,
        dev: &InMemoryDevStore,
        limiter: &AccountCreationRateLimiter,
        f: &Fx,
        device: u32,
        ip: u32,
    ) -> Result<AccountCreationOutcome, AccountCreationEndpointError> {
        AccountCreationEndpoint::new(bundle, dev, limiter).create_account(
            request(f),
            otp(f),
            vault(f),
            device_key(device),
            ip_key(ip),
        )
    }

    fn junk_keys(
        bundle: &DeviceRegistryBundleStore,
        dev: &InMemoryDevStore,
        limiter: &AccountCreationRateLimiter,
        f: &Fx,
        device: u32,
        ip: u32,
    ) -> Result<AccountCreationOutcome, AccountCreationEndpointError> {
        let other = fx();
        AccountCreationEndpoint::new(bundle, dev, limiter).create_account(
            request(f),
            otp(&other),
            vault(f),
            device_key(device),
            ip_key(ip),
        )
    }

    #[test]
    fn happy_genesis_both_stores_then_login_lookup_exact_retry() {
        let (bundle, dev, limiter) = stores(8, 8);
        let f = fx();
        let outcome = create(&bundle, &dev, &limiter, &f).unwrap();
        assert_eq!(outcome.generation(), 1);
        assert_eq!(outcome.fingerprint().account_id(), f.account);
        assert_eq!(outcome.audit_log().account_id(), f.account);
        assert_eq!(outcome.quota_ledger().account_id(), f.account);
        assert_eq!(outcome.device_directive_ledger().account_id(), f.account);
        // Outcome mang đúng aggregate khóa genesis: Unlocked,
        // epoch 0, generation 1, đúng tài khoản.
        assert_eq!(outcome.account_lock().account_id(), f.account);
        assert_eq!(
            outcome.account_lock().state(),
            duovault_domain::account_lock::AccountLockState::Unlocked
        );
        assert_eq!(outcome.account_lock().lock_epoch(), 0);
        assert_eq!(outcome.account_lock().generation(), 1);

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
        let (bundle, dev, limiter) = stores(1, 1);
        let f = fx();
        // Khẳng định lệch binding: plan reject generic.
        let other = fx();
        let err = AccountCreationEndpoint::new(&bundle, &dev, &limiter)
            .create_account(
                request(&f),
                otp(&other),
                vault(&f),
                device_key(1),
                ip_key(1),
            )
            .unwrap_err();
        assert_eq!(err.public_code(), "account.creation_not_available");
        // Capacity không bị tiêu, cùng tài khoản genesis sau đó
        // thành công ở cả hai phía (trần 1/1).
        assert_eq!(create(&bundle, &dev, &limiter, &f).unwrap().generation(), 1);
    }

    #[test]
    fn dev_side_failure_rolls_back_bundle() {
        // Dev trần 1 đã đầy bởi tài khoản khác, bundle trần 2:
        // genesis thứ hai fail phía dev, bundle không insert.
        let (bundle, dev, limiter) = stores(2, 1);
        let first = fx();
        let _outcome = create(&bundle, &dev, &limiter, &first).unwrap();
        let second = fx();
        assert!(create(&bundle, &dev, &limiter, &second).is_err());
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
        let (bundle, dev, limiter) = stores(1, 2);
        let first = fx();
        let _outcome = create(&bundle, &dev, &limiter, &first).unwrap();
        let second = fx();
        assert!(create(&bundle, &dev, &limiter, &second).is_err());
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
        let (bundle, dev, limiter) = stores(8, 8);
        let f = fx();
        let _outcome = create(&bundle, &dev, &limiter, &f).unwrap();
        let duplicate = create(&bundle, &dev, &limiter, &f).unwrap_err();
        let other = fx();
        let junk = AccountCreationEndpoint::new(&bundle, &dev, &limiter)
            .create_account(
                request(&f),
                otp(&other),
                vault(&f),
                device_key(1),
                ip_key(1),
            )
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
        let (bundle, dev, limiter) = stores(8, 8);
        let f = fx();
        let _seed = bundle
            .create_genesis_registry(request(&f), otp(&f), vault(&f))
            .unwrap();
        assert!(create(&bundle, &dev, &limiter, &f).is_err());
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
        let (bundle, dev, limiter) = stores(8, 8);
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
        assert!(create(&bundle, &dev, &limiter, &f).is_err());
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

    fn ceremony(f: &Fx) -> VerifiedGenesisCeremonyAssertion {
        VerifiedGenesisCeremonyAssertion::from_server_verification(
            f.account,
            f.operation,
            f.device,
            at(0),
            at(3600),
        )
    }

    fn retry_request(f: &Fx) -> AccountCreationRetryRequest {
        AccountCreationRetryRequest {
            account_id: f.account,
            operation_id: f.operation,
            operation_ledger_fingerprint: OperationIntentFingerprint::from_bytes([0x5A; 32]),
            now: at(600),
        }
    }

    fn lookup_retry(
        bundle: &DeviceRegistryBundleStore,
        dev: &InMemoryDevStore,
        limiter: &AccountCreationRateLimiter,
        f: &Fx,
    ) -> Result<AccountCreationExactRetryReceipt, AccountCreationEndpointError> {
        AccountCreationEndpoint::new(bundle, dev, limiter)
            .lookup_account_creation_exact_retry(retry_request(f), ceremony(f))
    }

    #[test]
    fn exact_retry_ack_after_commit_repeatable_at_full_capacity() {
        // Trần 1/1: ack vẫn qua khi cả hai store đầy, không
        // plan lại nên availability/cửa sổ khẳng định gốc hết
        // hạn không chặn; tra lặp lại không mutation.
        let (bundle, dev, limiter) = stores(1, 1);
        let f = fx();
        let _outcome = create(&bundle, &dev, &limiter, &f).unwrap();
        for _ in 0..2 {
            let receipt = lookup_retry(&bundle, &dev, &limiter, &f).unwrap();
            assert_eq!(receipt.account_id(), f.account);
            assert_eq!(receipt.operation_id(), f.operation);
            assert_eq!(receipt.sequence(), 1);
            assert_eq!(receipt.recorded_at(), at(0));
        }
        // Login + lookup genesis vẫn exact sau hai lần tra.
        let scope = LoginSessionEndpoint::new(&bundle, 3600)
            .unwrap()
            .register_login_session(
                VerifiedLoginAssertion::from_server_verification(
                    f.account,
                    f.device,
                    AuthSessionId::from_server_issued(uuid::Uuid::new_v4()).unwrap(),
                    at(700),
                    at(1000),
                ),
                at(710),
            )
            .unwrap();
        assert_eq!(
            dev.account_operation_ledger_generation(&scope, at(710))
                .unwrap(),
            1
        );
    }

    #[test]
    fn exact_retry_mismatch_and_junk_ceremony_indistinguishable() {
        let (bundle, dev, limiter) = stores(8, 8);
        let f = fx();
        let _outcome = create(&bundle, &dev, &limiter, &f).unwrap();
        let endpoint = AccountCreationEndpoint::new(&bundle, &dev, &limiter);
        // Fingerprint lệch, fingerprint 0, operation lệch.
        let mut bad_fp = retry_request(&f);
        bad_fp.operation_ledger_fingerprint = OperationIntentFingerprint::from_bytes([0x5B; 32]);
        let e1 = endpoint
            .lookup_account_creation_exact_retry(bad_fp, ceremony(&f))
            .unwrap_err();
        let mut zero_fp = retry_request(&f);
        zero_fp.operation_ledger_fingerprint = OperationIntentFingerprint::from_bytes([0; 32]);
        let e2 = endpoint
            .lookup_account_creation_exact_retry(zero_fp, ceremony(&f))
            .unwrap_err();
        let other = fx();
        let mut bad_op = retry_request(&f);
        bad_op.operation_id = other.operation;
        let e3 = endpoint
            .lookup_account_creation_exact_retry(
                bad_op,
                VerifiedGenesisCeremonyAssertion::from_server_verification(
                    f.account,
                    other.operation,
                    f.device,
                    at(0),
                    at(3600),
                ),
            )
            .unwrap_err();
        // Ceremony lệch account/device, hết hạn, chưa tới mốc.
        let e4 = endpoint
            .lookup_account_creation_exact_retry(retry_request(&f), ceremony(&other))
            .unwrap_err();
        let e5 = endpoint
            .lookup_account_creation_exact_retry(
                retry_request(&f),
                VerifiedGenesisCeremonyAssertion::from_server_verification(
                    f.account,
                    f.operation,
                    other.device,
                    at(0),
                    at(3600),
                ),
            )
            .unwrap_err();
        let mut expired = retry_request(&f);
        expired.now = at(3600);
        let e6 = endpoint
            .lookup_account_creation_exact_retry(expired, ceremony(&f))
            .unwrap_err();
        let mut early = retry_request(&f);
        early.now = at(-1);
        let e7 = endpoint
            .lookup_account_creation_exact_retry(early, ceremony(&f))
            .unwrap_err();
        // Chưa genesis cũng đúng lỗi đó.
        let fresh = fx();
        let e8 = lookup_retry(&bundle, &dev, &limiter, &fresh).unwrap_err();
        for e in [e2, e3, e4, e5, e6, e7, e8] {
            assert_eq!(e, e1);
            assert_eq!(format!("{e:?}"), format!("{e1:?}"));
            assert_eq!(e.public_code(), "account.creation_not_available");
        }
    }

    #[test]
    fn exact_retry_half_genesis_never_acks_or_heals() {
        // Bundle-only: generic, slot dev vẫn không được tạo.
        let (bundle, dev, limiter) = stores(8, 8);
        let f = fx();
        let _seed = bundle
            .create_genesis_registry(request(&f), otp(&f), vault(&f))
            .unwrap();
        assert!(lookup_retry(&bundle, &dev, &limiter, &f).is_err());
        assert_eq!(
            dev.account_operation_ledger_generation(&scope_for(&f), at(10)),
            Err(crate::StoreError::NotFound)
        );
        // Dev-only với đúng operation + fingerprint exact:
        // vẫn generic, bundle vẫn không được tạo.
        let (bundle, dev, limiter) = stores(8, 8);
        let f = fx();
        dev.insert_account_operation_ledger_genesis(
            &scope_for(&f),
            AccountOperationLedgerPolicy {
                max_tracked_entries: 10,
            },
            f.operation.as_uuid(),
            OperationIntentFingerprint::from_bytes([0x5A; 32]),
            at(0),
        )
        .unwrap();
        assert!(lookup_retry(&bundle, &dev, &limiter, &f).is_err());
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

    #[test]
    fn exact_retry_transplant_bundle_operation_never_acks_or_heals() {
        // Bundle genesis operation A một phía + ledger dev
        // operation B exact fingerprint: trình B (ceremony B)
        // không ack vì bundle bind A; trình A cũng không ack
        // vì ledger là B. Không chữa lành: tra lại vẫn generic
        // và create_account vẫn generic.
        let (bundle, dev, limiter) = stores(8, 8);
        let f = fx();
        let _seed = bundle
            .create_genesis_registry(request(&f), otp(&f), vault(&f))
            .unwrap();
        let other_operation = AccountCreationOperationId::new();
        dev.insert_account_operation_ledger_genesis(
            &scope_for(&f),
            AccountOperationLedgerPolicy {
                max_tracked_entries: 10,
            },
            other_operation.as_uuid(),
            OperationIntentFingerprint::from_bytes([0x5A; 32]),
            at(0),
        )
        .unwrap();
        let endpoint = AccountCreationEndpoint::new(&bundle, &dev, &limiter);
        let mut presented_b = retry_request(&f);
        presented_b.operation_id = other_operation;
        let err_b = endpoint
            .lookup_account_creation_exact_retry(
                presented_b,
                VerifiedGenesisCeremonyAssertion::from_server_verification(
                    f.account,
                    other_operation,
                    f.device,
                    at(0),
                    at(3600),
                ),
            )
            .unwrap_err();
        let err_a = lookup_retry(&bundle, &dev, &limiter, &f).unwrap_err();
        assert_eq!(err_a, err_b);
        assert_eq!(err_b.public_code(), "account.creation_not_available");
        // Không chữa lành/backfill: tra B lần nữa vẫn generic,
        // genesis mới qua facade vẫn generic.
        assert!(
            endpoint
                .lookup_account_creation_exact_retry(
                    presented_b,
                    VerifiedGenesisCeremonyAssertion::from_server_verification(
                        f.account,
                        other_operation,
                        f.device,
                        at(0),
                        at(3600),
                    ),
                )
                .is_err()
        );
        assert!(create(&bundle, &dev, &limiter, &f).is_err());
    }

    #[test]
    fn exact_retry_before_genesis_generic_then_create_succeeds() {
        let (bundle, dev, limiter) = stores(1, 1);
        let f = fx();
        assert!(lookup_retry(&bundle, &dev, &limiter, &f).is_err());
        // Tra cứu không tiêu capacity/không ghi gì.
        assert_eq!(create(&bundle, &dev, &limiter, &f).unwrap().generation(), 1);
        assert!(lookup_retry(&bundle, &dev, &limiter, &f).is_ok());
    }

    #[test]
    fn concurrent_exact_retry_all_ack_after_commit() {
        let (bundle, dev, limiter) = stores(8, 8);
        let f = fx();
        let _outcome = create(&bundle, &dev, &limiter, &f).unwrap();
        let bundle = Arc::new(bundle);
        let dev = Arc::new(dev);
        let limiter = Arc::new(limiter);
        let f = Arc::new(f);
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let bundle = Arc::clone(&bundle);
                let dev = Arc::clone(&dev);
                let limiter = Arc::clone(&limiter);
                let f = Arc::clone(&f);
                std::thread::spawn(move || lookup_retry(&bundle, &dev, &limiter, &f).is_ok())
            })
            .collect();
        assert!(handles.into_iter().all(|h| h.join().unwrap()));
    }

    #[test]
    fn concurrent_same_account_exactly_one_wins() {
        let (bundle, dev, limiter) = stores(8, 8);
        let bundle = Arc::new(bundle);
        let dev = Arc::new(dev);
        let limiter = Arc::new(limiter);
        let f = Arc::new(fx());
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let bundle = Arc::clone(&bundle);
                let dev = Arc::clone(&dev);
                let limiter = Arc::clone(&limiter);
                let f = Arc::clone(&f);
                std::thread::spawn(move || create(&bundle, &dev, &limiter, &f).is_ok())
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
        let (bundle, dev, limiter) = stores(3, 3);
        let bundle = Arc::new(bundle);
        let dev = Arc::new(dev);
        let limiter = Arc::new(limiter);
        let fixtures: Vec<Arc<Fx>> = (0..8).map(|_| Arc::new(fx())).collect();
        let handles: Vec<_> = fixtures
            .iter()
            .map(|f| {
                let bundle = Arc::clone(&bundle);
                let dev = Arc::clone(&dev);
                let limiter = Arc::clone(&limiter);
                let f = Arc::clone(f);
                std::thread::spawn(move || create(&bundle, &dev, &limiter, &f).is_ok())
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
    #[test]
    fn rate_limit_blocked_touches_neither_store() {
        // Trần store 1/1: đốt hết quota thiết bị 1 trực tiếp
        // ở limiter, genesis bị chặn generic, capacity hai
        // store không bị tiêu — khóa thiết bị tươi genesis
        // thành công ngay sau đó.
        let (bundle, dev, limiter) = stores(1, 1);
        for i in 0..5 {
            limiter
                .admit_account_creation(device_key(1), ip_key(100 + i), at(0))
                .unwrap();
        }
        let f = fx();
        let err = create_keys(&bundle, &dev, &limiter, &f, 1, 200).unwrap_err();
        assert_eq!(err.public_code(), "account.creation_not_available");
        assert_eq!(
            create_keys(&bundle, &dev, &limiter, &f, 2, 200)
                .unwrap()
                .generation(),
            1
        );
    }

    #[test]
    fn rate_limit_admission_consumed_on_plan_reject_no_refund() {
        // 5 lần rác plan-reject cùng thiết bị đốt hết quota:
        // lần thật thứ 6 cùng thiết bị bị chặn (không hoàn),
        // thiết bị tươi qua được.
        let (bundle, dev, limiter) = stores(8, 8);
        let f = fx();
        for i in 0..5 {
            assert!(junk_keys(&bundle, &dev, &limiter, &f, 1, 100 + i).is_err());
        }
        assert!(create_keys(&bundle, &dev, &limiter, &f, 1, 200).is_err());
        assert_eq!(
            create_keys(&bundle, &dev, &limiter, &f, 2, 200)
                .unwrap()
                .generation(),
            1
        );
    }

    #[test]
    fn rate_limit_success_does_not_reset_quota() {
        let (bundle, dev, limiter) = stores(8, 8);
        let first = fx();
        let _outcome = create_keys(&bundle, &dev, &limiter, &first, 1, 1).unwrap();
        for i in 0..4 {
            assert!(junk_keys(&bundle, &dev, &limiter, &first, 1, 100 + i).is_err());
        }
        let second = fx();
        assert!(create_keys(&bundle, &dev, &limiter, &second, 1, 200).is_err());
        assert!(create_keys(&bundle, &dev, &limiter, &second, 2, 200).is_ok());
    }

    #[test]
    fn exact_retry_bypasses_full_limiter_and_burns_no_quota() {
        // Tra exact-retry trước genesis không đốt quota.
        let (bundle, dev, limiter) = stores(8, 8);
        let f = fx();
        for _ in 0..5 {
            assert!(lookup_retry(&bundle, &dev, &limiter, &f).is_err());
        }
        let _outcome = create_keys(&bundle, &dev, &limiter, &f, 1, 1).unwrap();
        // Đốt nốt quota thiết bị 1: ack exact-retry vẫn qua
        // lặp lại, và quota không bị reset bởi ack.
        for i in 0..4 {
            limiter
                .admit_account_creation(device_key(1), ip_key(100 + i), at(0))
                .unwrap();
        }
        for _ in 0..3 {
            assert!(lookup_retry(&bundle, &dev, &limiter, &f).is_ok());
        }
        let second = fx();
        assert!(create_keys(&bundle, &dev, &limiter, &second, 1, 200).is_err());
    }

    #[test]
    fn rate_limit_error_indistinguishable_from_plan_reject_and_duplicate() {
        let (bundle, dev, limiter) = stores(8, 8);
        let f = fx();
        let _outcome = create_keys(&bundle, &dev, &limiter, &f, 1, 1).unwrap();
        let duplicate = create_keys(&bundle, &dev, &limiter, &f, 2, 2).unwrap_err();
        let junk = junk_keys(&bundle, &dev, &limiter, &f, 3, 3).unwrap_err();
        for i in 0..5 {
            limiter
                .admit_account_creation(device_key(9), ip_key(100 + i), at(0))
                .unwrap();
        }
        let limited = create_keys(&bundle, &dev, &limiter, &fx(), 9, 200).unwrap_err();
        assert_eq!(limited, duplicate);
        assert_eq!(limited, junk);
        assert_eq!(format!("{limited:?}"), format!("{duplicate:?}"));
        assert_eq!(limited.to_string(), duplicate.to_string());
        assert_eq!(limited.public_code(), "account.creation_not_available");
    }
}
