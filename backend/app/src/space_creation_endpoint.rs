//! Facade genesis space fake: đường expose duy nhất ngoài crate
//! để tạo space qua [`plan_space_creation`] trên kho dev (bundle
//! sáu aggregate + sổ khử trùng lặp cấp tài khoản, một critical
//! section). Seed `insert_space_slot` của kho chỉ còn `cfg(test)`.
//!
//! The future real persistence adapter must use the domain production space
//! genesis planner after exact retry lookup; this facade intentionally remains
//! fake and supports the existing small-policy fixtures.
//!
//! # Hợp đồng
//!
//! - [`SpaceCreationEndpoint`] mượn kho dev và bundle tài khoản,
//!   [`crate::space_creation_rate_limiter::SpaceCreationRateLimiter`]
//!   và `max_scope_age_secs` tường minh (không
//!   `Default`/`Option` limiter/hằng bịa: thiếu limiter là
//!   không dựng được endpoint), đúng một thao tác
//!   [`SpaceCreationEndpoint::create_space`]: scope +
//!   [`ServerResolvedSpaceCreationAssertion`] tiêu hao theo giá
//!   trị trên mọi đường + một `server_now` duy nhất. Thứ tự
//!   cố định: cổng `require_fresh(server_now)` trước mọi lần
//!   chạm kho/limiter (stale không đốt quota) → canonical bundle
//!   guard (định danh/generation, primary, Active, restriction None)
//!   → probe
//!   exact-retry read-only trong kho (phiên presenter →
//!   lookup exact → slot đúng chủ → bất biến chéo → fence;
//!   tóm tắt lookup không phải ack, probe không ghi
//!   fence/mục/slot) → exact-retry đã commit ack
//!   `AlreadyCreated` **không admission, không đốt quota**
//!   kể cả quota đầy/limiter poison → mọi đường còn lại
//!   (unseen/conflict/phiên chết/poison) admission
//!   rate-limit đúng một lần, khóa suy từ
//!   `scope.account_id()` (một trục account-chủ
//!   `SPACE_CREATION_MAX_PER_ACCOUNT_PER_HOUR`/`SPACE_CREATION_WINDOW_SECS`
//!   CTO-AUTH-01 bổ sung 24/12/2026, chi tiết + residual ở
//!   [`crate::space_creation_rate_limiter`]; khóa limiter
//!   nhả trước khóa kho) → đúng một lần gọi create bound,
//!   không auto-retry. Admission ghi mốc không hoàn/reset
//!   kể cả conflict/vượt hạn mức/plan reject/phiên chết/
//!   poison phía sau; chối admission không ghi mốc, không
//!   gọi create, `operation_id` không cháy (trình lại
//!   nguyên intent sau cửa sổ được). Không HTTP/DTO/router/
//!   `main` — **BLOCK expose HTTP** vẫn nguyên tới khi xác
//!   thực thật + DTO + residual dưới đóng, dù rate-limit
//!   tạo space fake đã đứng trước facade.
//! - Assertion mang mọi trục ý định tường minh
//!   (`operation_id`/`space_id`/cấu hình/`delete_mode`/hạn mức sở
//!   hữu/policy nhật ký/hai operation genesis/policy sổ space/
//!   hai fingerprint genesis/fingerprint sổ tài khoản), generation
//!   registry kỳ vọng và tham chiếu kết nối cloud (residual G1).
//!   Sổ thiết bị/đóng tài khoản/đổi email/khóa suy từ bundle thật
//!   dưới guard; không nhận aggregate thẩm quyền qua assertion.
//!   Không nhận `owner`/`device_id`/
//!   `owned_spaces`/`now`/outcome/family/kind/target/fence trần:
//!   chủ + thiết bị suy từ scope, số space sở hữu kho đếm trong
//!   khóa (mọi slot của chủ, mọi trạng thái kể cả poison/mọi
//!   pha — định nghĩa fake fail-closed, định nghĩa theo trạng
//!   thái chờ Smith), `now = server_now`, trục sổ hard-code
//!   trong kho. Resolver mint CSPRNG **một lần** cho mọi ID +
//!   fingerprint và trình lại nguyên vẹn ở exact-retry;
//!   endpoint/kho cấm tự mint ID/fingerprint mỗi lần gọi (mint
//!   tươi là exact-retry không bao giờ khớp, tạo space thứ hai).
//! - Thứ tự trong kho ở create bound (chi tiết doc
//!   `InMemoryDevStore::create_space_genesis_bound`; probe
//!   trước admission dùng chung helper phân loại exact-retry
//!   với create, cấm nhân đôi logic ack): phiên
//!   presenter → lookup khử trùng lặp trước plan (conflict
//!   generic không plan; exact-retry chỉ ack `AlreadyCreated`
//!   khi mục sổ exact + slot đúng chủ + bất biến chéo đạt, không
//!   xét lại thẩm quyền/hạn mức/trần/đồng hồ, không heal slot
//!   vắng, không remainder/fingerprint chế lại/effects) → đếm
//!   owned → plan trong khóa → effects exact → tồn tại/trần sau
//!   plan → pre-validate đuôi sổ → mint khẳng định ghi sổ chỉ
//!   tại điểm commit trong kho → ghi sổ → insert slot fence 0
//!   cuối cùng. Lỗi plan (trừ hạn mức) không đốt `operation_id`:
//!   sửa thẩm quyền/cloud/cấu hình rồi trình lại cùng intent
//!   được (nhưng admission đã đốt quota, trên).
//! - Lỗi đúng hai biến thể: generic
//!   `space.creation_not_available` cho mọi nguyên nhân gồm
//!   chối admission rate-limit, riêng vượt hạn mức sở hữu
//!   của plan **sau admission** phân biệt
//!   `space.owned_limit_reached` (thông tin hạn mức của chính
//!   chủ, tiền lệ domain/`JoinLimitReached`; quota cạn che
//!   mã hạn mức; capacity kho/sổ đầy/phiên/conflict/tồn tại
//!   đều generic). Không pass-through lỗi kho/domain/
//!   limiter, `Debug`/`Display` che, không `source()`,
//!   không `retry_after`.
//!
//! Tripwire dưới chỉ đỏ khi đúng dạng đã xét tái xuất hiện
//! (mù arity/đổi tên, không chứng minh mọi đường forge đóng).
//!
//! ```compile_fail
//! use duovault_app::space_creation_endpoint::ServerResolvedSpaceCreationAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<ServerResolvedSpaceCreationAssertion<'static>>();
//! ```
//!
//! ```compile_fail
//! use duovault_app::space_creation_endpoint::ServerResolvedSpaceCreationAssertion;
//! let _assertion = ServerResolvedSpaceCreationAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_app::space_creation_endpoint::SpaceCreationEndpoint;
//! use duovault_domain::ids::{AccountId, SpaceId};
//! fn raw_ids(endpoint: &SpaceCreationEndpoint<'_>, owner: AccountId, space: SpaceId) {
//!     let _ = endpoint.create_space(owner, space, todo!());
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
//! use duovault_app::space_creation_endpoint::ServerResolvedSpaceCreationAssertion;
//! let _minted = ServerResolvedSpaceCreationAssertion::from_server_resolved_space_creation(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(),
//! );
//! ```
//!
//! # Giới hạn trung thực / residual G1
//!
//! - Cloud connection còn là aggregate caller giữ vì chưa có store.
//!   G1 phải đọc cloud, authority, quota/fence và ghi space + sổ
//!   trong cùng transaction, không claim TOCTOU toàn hệ thống đã đóng.
//!   Bundle scope giữ guard xuyên probe/admission/create theo thứ tự
//!   bundles → dev inner → phiên → grant; không khóa ngược. Invalid
//!   authority không ack, đi admission đúng một lần như reject cũ.
//!   Constructor `pub(crate)` vẫn sealed; resolver G1 không được mint
//!   hint authority thay cho dữ liệu thật.
//! - `ledger_fingerprint` mờ 32 byte phải ràng buộc đúng mọi
//!   trục `SpaceCreationFingerprint` (operation/space/chủ +
//!   thiết bị scope/cấu hình/`delete_mode`/cặp kết nối cloud/
//!   trần nhật ký/hai operation genesis): kho không kiểm chứng
//!   được fingerprint mờ (domain không băm, cấm bịa thuật toán
//!   ở phần này) — kỷ luật resolver, fingerprint trình lệch
//!   trục mà vẫn khớp sổ thì ack sai là lỗi mint. Policy sổ
//!   space + hai fingerprint genesis không nằm trong
//!   fingerprint ý định theo domain: retry lệch hai trục đó
//!   vẫn ack.
//! - Kho giữ sáu aggregate bundle (gồm nhật ký audit + sổ thao
//!   tác phía space) + mục sổ tài khoản; caller
//!   drop remainder (cloud storage + fingerprint) là
//!   mất vĩnh viễn, exact-retry không khôi phục, mất phản hồi
//!   sau commit cũng vậy. Không tuyên bố genesis bảy aggregate
//!   nguyên tử/persistence; wiring tương lai persist remainder
//!   trước khi ack client. `record_account_operation` của kho
//!   đã thu `#[cfg(test)] pub(crate)` (không caller production)
//!   và vẫn chặn family `SpaceCreation` vô điều kiện trước mutex
//!   (`Ledger(InvalidMatrix)`, không mutation/đốt
//!   `operation_id`, kể cả exact-retry mục genesis thật — ack
//!   duy nhất là `AlreadyCreated` của facade này), nên mã server
//!   không còn ghi được mục `SpaceCreation` không kèm bundle qua
//!   đường ghi sổ trần.
//!   `lookup_account_operation` đã thu `#[cfg(test)] pub(crate)`
//!   read-only (không caller production) kể cả trục
//!   `SpaceCreation`: tóm tắt `ExactRetry` của mục đó không
//!   phải ack tạo space (facade còn kiểm slot đúng chủ + bất
//!   biến chéo), cấm dùng summary lookup thay `AlreadyCreated`
//!   — ack duy nhất là `AlreadyCreated` của facade này.
//! - Probe exact-retry đứng trước admission nên không bị
//!   quota gác (Security F1, chi tiết doc limiter): mọi
//!   request scope tươi, kể cả ack exact-retry lặp lại hay
//!   request sắp chối vì quota đầy, đều tốn CPU + giữ
//!   mutex toàn kho quét phiên, phiên sống còn
//!   take/rehydrate sổ + phân loại slot/bất biến — dội
//!   probe là DoS/tranh chấp toàn kho ngoài trần 10/giờ.
//!   Nối HTTP bắt buộc có meter/rate-limit tầng HTTP bao
//!   cả đường probe trước facade trước đã; chưa có thì
//!   BLOCK HTTP nguyên. Cùng điều kiện nối dây (Security
//!   F2): **cấm mint scope trước xác thực phiên thật** —
//!   mint từ `account_id` chưa xác thực thì phiên chết đốt
//!   quota nạn nhân, account ma xoay ID lấp trần khóa
//!   limiter chối người thật; chỉ mint sau xác thực phiên
//!   bind đúng account. Limiter phải là một instance dùng
//!   chung suốt đời tiến trình: dựng tươi mỗi request là
//!   reset/chia quota như đa instance, trần mất tác dụng.
//! - Spam/Sybil lấp trần slot toàn cục theo thời gian
//!   (rate-limit một trục account-chủ chỉ giảm tốc, residual
//!   ở doc limiter), timing probe quét phiên/sổ/slot trước
//!   admission + đếm slot/plan chỉ chạy ở lần tạo mới, race
//!   cùng intent hai lần trình đều probe trượt đều đốt quota
//!   (biên quota lần thua chối generic, trình lại ack qua
//!   probe), `space_id` chiếm trước chặn genesis nạn nhân
//!   vĩnh viễn (server-mint CSPRNG là hàng rào duy nhất) đều
//!   là residual; BLOCK HTTP nguyên. Fake/in-memory một tiến
//!   trình, không tick gate/nâng AC/khóa crypto, không phải
//!   bằng chứng G1/production.

use std::fmt;

use duovault_domain::cloud_connection::AccountCloudConnection;
use duovault_domain::ids::{
    SpaceCloudMigrationOperationId, SpaceConfigOperationId, SpaceCreationOperationId, SpaceId,
};
use duovault_domain::invite::UnixSeconds;
use duovault_domain::lifecycle::DeleteMode;
use duovault_domain::operation_ledger::OperationIntentFingerprint;
use duovault_domain::space_audit_log::SpaceAuditLogPolicy;
use duovault_domain::space_cloud_migration::SpaceCloudStorage;
use duovault_domain::space_config::SpaceConfig;
use duovault_domain::space_creation::SpaceCreationFingerprint;
use duovault_domain::space_operation_ledger::SpaceOperationLedgerPolicy;

use crate::auth_scope::AuthenticatedScope;
use crate::device_registry_bundle::{DeviceRegistryBundleStore, ResolvedSpaceCreationAuthority};
use crate::in_memory_dev_store::{
    InMemoryDevStore, SpaceCreationGenesisError, SpaceCreationGenesisInput,
    SpaceCreationGenesisOutcome,
};
use crate::space_creation_rate_limiter::SpaceCreationRateLimiter;

/// Assertion tạo space đã resolve phía server: mọi trục ý định
/// tường minh, generation kỳ vọng và cloud tham chiếu; tiêu hao theo giá
/// trị trên mọi đường kể cả bị từ chối. Trường private, không
/// `Clone`/`Copy`/`Default`/`Serialize`, không getter, `Debug`
/// che; đường dựng duy nhất
/// constructor `from_server_resolved_space_creation`
/// `pub(crate)`, chỉ mint sau
/// khi resolver phía server đã resolve identity/fence + mint
/// CSPRNG một lần mọi ID/fingerprint cho intent này. Assertion
/// tự thân không chứng minh thẩm quyền còn tươi: kỷ luật
/// call-site (doc module).
pub struct ServerResolvedSpaceCreationAssertion<'a> {
    operation_id: SpaceCreationOperationId,
    space_id: SpaceId,
    config: SpaceConfig,
    delete_mode: DeleteMode,
    max_owned_spaces: u32,
    audit_policy: SpaceAuditLogPolicy,
    storage_operation_id: SpaceCloudMigrationOperationId,
    config_operation_id: SpaceConfigOperationId,
    space_operation_ledger_policy: SpaceOperationLedgerPolicy,
    config_genesis_fingerprint: OperationIntentFingerprint,
    storage_genesis_fingerprint: OperationIntentFingerprint,
    ledger_fingerprint: OperationIntentFingerprint,
    expected_registry_generation: u64,
    cloud_connection: &'a AccountCloudConnection,
}

impl fmt::Debug for ServerResolvedSpaceCreationAssertion<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServerResolvedSpaceCreationAssertion(..)")
    }
}

impl<'a> ServerResolvedSpaceCreationAssertion<'a> {
    /// Mint assertion sau khi resolver phía server đã resolve
    /// thẩm quyền hiện hành của chủ scope + đích cloud và mint
    /// một lần mọi ID/fingerprint của intent (trình lại nguyên
    /// vẹn ở exact-retry). `max_owned_spaces`/policy do cấu hình
    /// server/gói cấp tường minh, không từ client.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    // Chỉ fixture test mint hôm nay; resolver tạo space tương lai mint
    // trong lib crate (`main.rs` chỉ `build_router`).
    // Allow scoped đúng constructor này, không module/crate.
    #[allow(dead_code)]
    pub(crate) const fn from_server_resolved_space_creation(
        operation_id: SpaceCreationOperationId,
        space_id: SpaceId,
        config: SpaceConfig,
        delete_mode: DeleteMode,
        max_owned_spaces: u32,
        audit_policy: SpaceAuditLogPolicy,
        storage_operation_id: SpaceCloudMigrationOperationId,
        config_operation_id: SpaceConfigOperationId,
        space_operation_ledger_policy: SpaceOperationLedgerPolicy,
        config_genesis_fingerprint: OperationIntentFingerprint,
        storage_genesis_fingerprint: OperationIntentFingerprint,
        ledger_fingerprint: OperationIntentFingerprint,
        expected_registry_generation: u64,
        cloud_connection: &'a AccountCloudConnection,
    ) -> Self {
        Self {
            operation_id,
            space_id,
            config,
            delete_mode,
            max_owned_spaces,
            audit_policy,
            storage_operation_id,
            config_operation_id,
            space_operation_ledger_policy,
            config_genesis_fingerprint,
            storage_genesis_fingerprint,
            ledger_fingerprint,
            expected_registry_generation,
            cloud_connection,
        }
    }
}

/// Lỗi facade genesis space: generic duy nhất cho mọi nguyên
/// nhân, riêng vượt hạn mức sở hữu của plan được phân biệt.
/// `Debug`/`Display` che, không `source()` lộ lỗi trong.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SpaceCreationEndpointError {
    /// Mọi nguyên nhân còn lại: scope stale, phiên chết,
    /// conflict, plan từ chối, tồn tại, trần kho, sổ đầy, poison.
    NotAvailable,
    /// Chủ đã chạm hạn mức số space sở hữu khi tự tạo.
    OwnedLimitReached,
}

impl SpaceCreationEndpointError {
    /// Mã công khai khớp hằng contracts
    /// `SPACE_CREATION_NOT_AVAILABLE`/`SPACE_OWNED_LIMIT_REACHED`.
    /// Literal ở đây để test drift registry quét được mã
    /// production phía app.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        match self {
            Self::NotAvailable => "space.creation_not_available",
            Self::OwnedLimitReached => "space.owned_limit_reached",
        }
    }
}

impl fmt::Debug for SpaceCreationEndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotAvailable => "SpaceCreationEndpointError::NotAvailable",
            Self::OwnedLimitReached => "SpaceCreationEndpointError::OwnedLimitReached",
        })
    }
}

impl fmt::Display for SpaceCreationEndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotAvailable => "space creation not available",
            Self::OwnedLimitReached => "owned space limit reached",
        })
    }
}

impl std::error::Error for SpaceCreationEndpointError {}

/// Kết cục tạo space qua facade: `Created` ghi thật lần này
/// (fence slot 0 + cloud storage remainder caller phải persist +
/// fingerprint; nhật ký audit + sổ thao tác phía space nằm
/// trong bundle của kho, không còn ở outcome), `AlreadyCreated`
/// exact-retry đã commit (fence
/// hiện tại, không remainder/fingerprint/effects). Variant
/// field công khai để caller match lấy remainder persist (caller
/// dựng được outcome giả nếu có aggregate — outcome không phải
/// bằng chứng, chỉ là kết cục trả về), getter theo giá trị,
/// không `Clone`/`Serialize`, `Debug` che.
#[must_use]
pub enum SpaceCreationOutcome {
    /// Vừa tạo space lần này.
    Created {
        space_id: SpaceId,
        fence: u64,
        cloud_storage: Box<SpaceCloudStorage>,
        fingerprint: Box<SpaceCreationFingerprint>,
    },
    /// Intent exact này đã tạo trước đó; không mutation.
    AlreadyCreated { space_id: SpaceId, fence: u64 },
}

impl fmt::Debug for SpaceCreationOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Created { .. } => "SpaceCreationOutcome::Created(..)",
            Self::AlreadyCreated { .. } => "SpaceCreationOutcome::AlreadyCreated(..)",
        })
    }
}

impl SpaceCreationOutcome {
    #[must_use]
    pub const fn space_id(&self) -> SpaceId {
        match self {
            Self::Created { space_id, .. } | Self::AlreadyCreated { space_id, .. } => *space_id,
        }
    }

    /// Fence slot space: 0 khi vừa tạo, fence hiện tại khi
    /// exact-retry.
    #[must_use]
    pub const fn fence(&self) -> u64 {
        match self {
            Self::Created { fence, .. } | Self::AlreadyCreated { fence, .. } => *fence,
        }
    }

    #[must_use]
    pub const fn is_already_created(&self) -> bool {
        matches!(self, Self::AlreadyCreated { .. })
    }
}

/// Facade genesis space fake trên kho dev: xem hợp đồng +
/// residual ở doc module.
pub struct SpaceCreationEndpoint<'a> {
    store: &'a InMemoryDevStore,
    bundle_store: &'a DeviceRegistryBundleStore,
    limiter: &'a SpaceCreationRateLimiter,
    max_scope_age_secs: u64,
}

impl fmt::Debug for SpaceCreationEndpoint<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SpaceCreationEndpoint(..)")
    }
}

impl<'a> SpaceCreationEndpoint<'a> {
    /// Dựng facade với limiter tạo space + trần tuổi scope
    /// (giây) do cấu hình server chốt, cả hai tường minh;
    /// không `Default`/`Option` limiter, không hằng trong
    /// module.
    #[must_use]
    pub const fn new(
        store: &'a InMemoryDevStore,
        bundle_store: &'a DeviceRegistryBundleStore,
        limiter: &'a SpaceCreationRateLimiter,
        max_scope_age_secs: u64,
    ) -> Self {
        Self {
            store,
            bundle_store,
            limiter,
            max_scope_age_secs,
        }
    }

    /// Tạo space cho chủ/thiết bị của `scope`: cổng tươi theo
    /// `server_now` trước mọi lần chạm kho/limiter (stale
    /// không đốt quota) → probe exact-retry read-only trong
    /// kho (ack `AlreadyCreated` không admission) → admission
    /// rate-limit một trục account-chủ đúng một lần (khóa suy
    /// từ `scope.account_id()`, khóa limiter nhả trước khóa
    /// kho, ghi mốc không hoàn/reset) → đúng một lần gọi kho
    /// nguyên tử (phiên presenter → phân loại exact-retry
    /// dùng chung helper với probe → đếm owned → plan → ghi
    /// sổ + insert bundle). Assertion cháy trên mọi đường;
    /// không auto-retry, exact-retry trình lại nguyên intent
    /// + assertion tươi.
    ///
    /// # Errors
    /// [`SpaceCreationEndpointError::OwnedLimitReached`] chỉ
    /// khi plan sau admission chạm hạn mức sở hữu (quota cạn
    /// che mã này); còn lại
    /// [`SpaceCreationEndpointError::NotAvailable`] generic
    /// gồm chối admission.
    pub fn create_space(
        &self,
        scope: &AuthenticatedScope,
        assertion: ServerResolvedSpaceCreationAssertion<'_>,
        server_now: UnixSeconds,
    ) -> Result<SpaceCreationOutcome, SpaceCreationEndpointError> {
        scope
            .require_fresh(server_now, self.max_scope_age_secs)
            .map_err(|_| SpaceCreationEndpointError::NotAvailable)?;
        let expected = assertion.expected_registry_generation;
        match self.bundle_store.with_space_creation_authority(
            scope.account_id(),
            scope.device_id(),
            expected,
            server_now,
            |authority| self.create_with_authority(scope, assertion, authority, server_now),
        ) {
            Ok(result) => result,
            Err(_) => {
                // Invalid authority cannot acknowledge a retry. Keep existing
                // failed-admission quota semantics: one stamp, generic error.
                self.limiter
                    .admit_space_creation(scope.account_id(), server_now)?;
                Err(SpaceCreationEndpointError::NotAvailable)
            }
        }
    }

    fn create_with_authority(
        &self,
        scope: &AuthenticatedScope,
        assertion: ServerResolvedSpaceCreationAssertion<'_>,
        authority: ResolvedSpaceCreationAuthority<'_>,
        server_now: UnixSeconds,
    ) -> Result<SpaceCreationOutcome, SpaceCreationEndpointError> {
        let space_id = assertion.space_id;
        // Probe exact-retry read-only trước admission: ack
        // thật (phiên presenter → lookup exact → slot đúng
        // chủ → bất biến chéo → fence, helper dùng chung với
        // create bound) không đốt quota kể cả quota đầy/
        // limiter poison. Mọi đường còn lại đi admission.
        if let Some(fence) = self.store.probe_space_creation_exact_retry(
            scope,
            assertion.operation_id,
            assertion.space_id,
            assertion.ledger_fingerprint,
            server_now,
        ) {
            return Ok(SpaceCreationOutcome::AlreadyCreated { space_id, fence });
        }
        // Admission đúng một lần, khóa suy từ scope; khóa
        // limiter nhả khi admission trả về, trước create.
        // Chối generic không gọi create, operation không cháy.
        self.limiter
            .admit_space_creation(scope.account_id(), server_now)?;
        let input = SpaceCreationGenesisInput {
            operation_id: assertion.operation_id,
            space_id: assertion.space_id,
            config: assertion.config,
            delete_mode: assertion.delete_mode,
            max_owned_spaces: assertion.max_owned_spaces,
            audit_policy: assertion.audit_policy,
            storage_operation_id: assertion.storage_operation_id,
            config_operation_id: assertion.config_operation_id,
            space_operation_ledger_policy: assertion.space_operation_ledger_policy,
            config_genesis_fingerprint: assertion.config_genesis_fingerprint,
            storage_genesis_fingerprint: assertion.storage_genesis_fingerprint,
            ledger_fingerprint: assertion.ledger_fingerprint,
            authority,
            cloud_connection: assertion.cloud_connection,
        };
        match self
            .store
            .create_space_genesis_bound(scope, input, server_now)
        {
            Ok(SpaceCreationGenesisOutcome::Created { fence, remainder }) => {
                Ok(SpaceCreationOutcome::Created {
                    space_id,
                    fence,
                    cloud_storage: Box::new(remainder.cloud_storage),
                    fingerprint: Box::new(remainder.fingerprint),
                })
            }
            Ok(SpaceCreationGenesisOutcome::AlreadyCreated { fence }) => {
                Ok(SpaceCreationOutcome::AlreadyCreated { space_id, fence })
            }
            Err(SpaceCreationGenesisError::OwnedLimitReached) => {
                Err(SpaceCreationEndpointError::OwnedLimitReached)
            }
            Err(SpaceCreationGenesisError::Generic) => {
                Err(SpaceCreationEndpointError::NotAvailable)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth_scope::AuthSessionId;
    use crate::device_registry_bundle::{
        DeviceEntryRow, DeviceRegistryBundle, DeviceRegistryBundleStoreLimits,
        DeviceRegistryHeadRow, DeviceStatusRow, LastOperationRow, PendingSlotRow,
    };
    use crate::in_memory_dev_store::{DevStoreLimits, StoreError, fake_space_config_for_test};
    use crate::invite_endpoint::{InviteEndpoint, ServerResolvedInviteSpace};
    use crate::invite_generation_rate_limiter::{
        InviteGenerationRateLimiter, InviteGenerationRateLimiterLimits,
    };
    use crate::invite_issue_rate_limiter::{InviteIssueRateLimiter, InviteIssueRateLimiterLimits};
    use crate::session_registry::SessionLedger;
    use crate::space_creation_rate_limiter::SpaceCreationRateLimiterLimits;
    use duovault_domain::cloud_connection::{
        CloudConnectionPolicy, CloudConnectionSnapshot, CloudProvider,
        VerifiedCloudConnectAssertion,
    };
    use duovault_domain::ids::{
        AccountId, CloudConnectionId, CloudConnectionOperationId, DeviceId, OAuthScopeBindingId,
        ProviderAccountRefId, StorageConnectionId,
    };
    use duovault_domain::invite::{InviteDeadlineMode, SpaceJoinContext};
    use duovault_domain::lease::AccountState;
    use duovault_domain::operation_ledger::{
        AccountOperationLedgerError, AccountOperationLedgerPolicy, OperationFamily,
        OperationIntentFingerprint, OperationKind, OperationRecordedOutcome, OperationTarget,
        SpaceCreationOperationKind, SpaceCreationRecordedOutcome, VerifiedOperationRecordAssertion,
    };
    use duovault_domain::sensitive_action::AccountRestriction;
    use duovault_domain::sensitive_action::DeviceTrustState;
    use duovault_domain::status::SpaceStatus;
    use uuid::Uuid;

    const NOW: i64 = 1_700_000_000;

    fn at(offset: i64) -> UnixSeconds {
        UnixSeconds::new(NOW + offset)
    }

    struct Fx {
        owner: AccountId,
        device: DeviceId,
        session: AuthSessionId,
        cloud: AccountCloudConnection,
    }

    fn cloud_for(owner: AccountId, device: DeviceId) -> AccountCloudConnection {
        let operation = CloudConnectionOperationId::new();
        AccountCloudConnection::create(
            operation,
            &CloudConnectionSnapshot::new(
                owner,
                AccountState::Active,
                Some(device),
                DeviceTrustState::TrustedPrimary,
                AccountRestriction::None,
            ),
            VerifiedCloudConnectAssertion::from_server_verification(
                owner,
                device,
                CloudConnectionId::new(),
                StorageConnectionId::new(),
                CloudProvider::GoogleDrive,
                ProviderAccountRefId::new(),
                OAuthScopeBindingId::new(),
                operation,
                0,
                at(-1_000),
                at(-700),
            ),
            CloudConnectionPolicy {
                max_assertion_window_secs: 300,
            },
            at(-1_000),
        )
        .unwrap()
    }

    fn fx() -> Fx {
        let owner = AccountId::new();
        let device = DeviceId::new();
        Fx {
            owner,
            device,
            session: AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap(),
            cloud: cloud_for(owner, device),
        }
    }

    fn store() -> (InMemoryDevStore, DeviceRegistryBundleStore) {
        store_with_limits(32, 32, 32)
    }

    fn store_with_limits(
        ledgers: usize,
        spaces: usize,
        per_owner: usize,
    ) -> (InMemoryDevStore, DeviceRegistryBundleStore) {
        let sessions = SessionLedger::new(16).unwrap();
        let grant_ledger = crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap();
        let bundle_store = DeviceRegistryBundleStore::new(
            DeviceRegistryBundleStoreLimits {
                max_bundles: 32,
                max_entries_per_bundle: 32,
                max_refs_per_bundle: 64,
                max_operation_refs_per_bundle: 64,
            },
            sessions.clone(),
            grant_ledger.clone(),
        )
        .unwrap();
        let store = InMemoryDevStore::new(
            DevStoreLimits::new(ledgers, spaces, per_owner).unwrap(),
            sessions,
            grant_ledger,
        );
        (store, bundle_store)
    }

    fn stores() -> (InMemoryDevStore, DeviceRegistryBundleStore) {
        store()
    }

    /// Seed bundle genesis một máy `Active` cho chủ fixture:
    /// probe presenter của endpoint lời mời qua.
    fn seed_owner_bundle(bundle_store: &DeviceRegistryBundleStore, f: &Fx) {
        bundle_store
            .seed_bundle_for_test(DeviceRegistryBundle {
                head: DeviceRegistryHeadRow {
                    account_id: f.owner,
                    primary_device_id: f.device,
                    generation: 1,
                    created_at: at(-1_000),
                    last_event_at: at(-1_000),
                    last_operation: LastOperationRow::empty(),
                    pending_slot: PendingSlotRow::empty(),
                },
                entries: vec![DeviceEntryRow {
                    account_id: f.owner,
                    device_id: f.device,
                    status: DeviceStatusRow::Active,
                    enrolled_at: at(-1_000),
                    revoked_at: None,
                }],
                refs: Vec::new(),
            })
            .unwrap();
    }

    fn scope(f: &Fx) -> AuthenticatedScope {
        scope_at(f, 0)
    }

    fn scope_at(f: &Fx, verified_offset: i64) -> AuthenticatedScope {
        AuthenticatedScope::from_server_verification(
            f.owner,
            f.device,
            f.session,
            at(verified_offset),
        )
    }

    /// Genesis sổ + register phiên: fixture đóng vai tài khoản đã
    /// tạo + login phía server.
    fn ensure_presenter(store: &InMemoryDevStore, bundle: &DeviceRegistryBundleStore, f: &Fx) {
        ensure_presenter_with_policy(store, bundle, f, 100);
    }

    fn ensure_presenter_with_policy(
        store: &InMemoryDevStore,
        bundle: &DeviceRegistryBundleStore,
        f: &Fx,
        max_tracked: u64,
    ) {
        seed_owner_bundle(bundle, f);
        ensure_dev_presenter_with_policy(store, f, max_tracked);
    }

    fn ensure_dev_presenter_with_policy(store: &InMemoryDevStore, f: &Fx, max_tracked: u64) {
        store
            .insert_account_operation_ledger_genesis(
                &scope(f),
                AccountOperationLedgerPolicy {
                    max_tracked_entries: max_tracked,
                },
                Uuid::new_v4(),
                OperationIntentFingerprint::from_bytes([0x11; 32]),
                at(-500),
            )
            .unwrap();
        store
            .register_session(f.owner, f.device, f.session, at(-1_000), at(1_000_000))
            .unwrap();
    }

    struct Intent {
        operation_id: SpaceCreationOperationId,
        space_id: SpaceId,
        storage_operation_id: SpaceCloudMigrationOperationId,
        config_operation_id: SpaceConfigOperationId,
        ledger_fingerprint: OperationIntentFingerprint,
    }

    fn intent() -> Intent {
        Intent {
            operation_id: SpaceCreationOperationId::new(),
            space_id: SpaceId::new(),
            storage_operation_id: SpaceCloudMigrationOperationId::new(),
            config_operation_id: SpaceConfigOperationId::new(),
            ledger_fingerprint: OperationIntentFingerprint::from_bytes([0x42; 32]),
        }
    }

    fn assertion<'a>(
        f: &'a Fx,
        intent: &Intent,
        max_owned_spaces: u32,
    ) -> ServerResolvedSpaceCreationAssertion<'a> {
        ServerResolvedSpaceCreationAssertion::from_server_resolved_space_creation(
            intent.operation_id,
            intent.space_id,
            fake_space_config_for_test(),
            DeleteMode::Recovery24h,
            max_owned_spaces,
            SpaceAuditLogPolicy {
                max_tracked_entries: 100,
            },
            intent.storage_operation_id,
            intent.config_operation_id,
            SpaceOperationLedgerPolicy {
                max_tracked_entries: 100,
            },
            OperationIntentFingerprint::from_bytes([41; 32]),
            OperationIntentFingerprint::from_bytes([42; 32]),
            intent.ledger_fingerprint,
            1,
            &f.cloud,
        )
    }

    fn space_limiter() -> SpaceCreationRateLimiter {
        SpaceCreationRateLimiter::new(SpaceCreationRateLimiterLimits::new(4096).unwrap())
    }

    fn endpoint<'a>(
        store: &'a InMemoryDevStore,
        bundle_store: &'a DeviceRegistryBundleStore,
        limiter: &'a SpaceCreationRateLimiter,
    ) -> SpaceCreationEndpoint<'a> {
        SpaceCreationEndpoint::new(store, bundle_store, limiter, 300)
    }

    /// Đốt `count` mốc quota bằng plan-reject (`max_owned = 0`,
    /// generic, operation không cháy nhưng admission không
    /// hoàn) ở `at(0)` với scope tươi của `f`.
    fn burn_quota(ep: &SpaceCreationEndpoint<'_>, f: &Fx, count: usize) {
        for _ in 0..count {
            let rejected = intent();
            assert_generic(
                ep.create_space(&scope(f), assertion(f, &rejected, 0), at(0))
                    .unwrap_err(),
            );
        }
    }

    fn assert_generic(error: SpaceCreationEndpointError) {
        assert_eq!(error, SpaceCreationEndpointError::NotAvailable);
        assert_eq!(error.public_code(), "space.creation_not_available");
        assert_eq!(
            error.public_code(),
            duovault_contracts::SPACE_CREATION_NOT_AVAILABLE
        );
        assert!(std::error::Error::source(&error).is_none());
    }

    #[test]
    fn create_success_bundle_usable_and_second_hits_owned_limit() {
        let (store, bundle_store) = stores();
        let f = fx();
        ensure_presenter(&store, &bundle_store, &f);
        let limiter = space_limiter();
        let ep = endpoint(&store, &bundle_store, &limiter);
        let first = intent();
        let outcome = ep
            .create_space(&scope(&f), assertion(&f, &first, 1), at(0))
            .unwrap();
        assert_eq!(outcome.space_id(), first.space_id);
        assert_eq!(outcome.fence(), 0);
        assert!(!outcome.is_already_created());
        // Match exhaustive không `..`: outcome `Created` chỉ còn
        // cloud storage + fingerprint, hết audit/sổ space.
        match &outcome {
            SpaceCreationOutcome::Created {
                space_id,
                fence,
                cloud_storage,
                fingerprint,
            } => {
                assert_eq!(*space_id, first.space_id);
                assert_eq!(*fence, 0);
                assert_eq!(cloud_storage.space_id(), first.space_id);
                assert_eq!(cloud_storage.owner(), f.owner);
                assert_eq!(fingerprint.operation_id(), first.operation_id);
                assert_eq!(fingerprint.space_id(), first.space_id);
                assert_eq!(fingerprint.owner(), f.owner);
                assert_eq!(fingerprint.device_id(), f.device);
                assert_eq!(fingerprint.config(), fake_space_config_for_test());
                assert_eq!(fingerprint.delete_mode(), DeleteMode::Recovery24h);
                assert_eq!(
                    store.inspect_space_audit_cap_for_test(first.space_id),
                    Some(100)
                );
                assert_eq!(
                    fingerprint.storage_operation_id(),
                    first.storage_operation_id
                );
                assert_eq!(fingerprint.config_operation_id(), first.config_operation_id);
            }
            SpaceCreationOutcome::AlreadyCreated { .. } => panic!("expected Created"),
        }
        // Genesis thật: audit sequence 1 + sổ space generation
        // 3/last sequence 2 nằm trong bundle nội bộ của kho, đúng
        // `space_id` khóa slot (không còn ở remainder/outcome).
        assert_eq!(
            store.inspect_space_audit_ledger_for_test(first.space_id),
            Some((first.space_id, 1, first.space_id, 3, 2))
        );
        // Bundle dùng được qua endpoint lời mời: fence 0, phát hành được.
        let limiter = InviteIssueRateLimiter::new(InviteIssueRateLimiterLimits::new(4096).unwrap());
        let generation_limiter =
            InviteGenerationRateLimiter::new(InviteGenerationRateLimiterLimits::new(4096).unwrap());
        let invite_ep =
            InviteEndpoint::new(&store, &bundle_store, &limiter, &generation_limiter, 300);
        let bundle = ServerResolvedInviteSpace::from_server_resolved_space(
            first.space_id,
            f.owner,
            SpaceJoinContext {
                status: SpaceStatus::DraftOrInvited,
                participant_count: 1,
            },
            InviteDeadlineMode::FromJoin,
        );
        assert_eq!(invite_ep.generation(&scope(&f), bundle, at(10)).unwrap(), 0);
        // Genesis bound khởi tạo journal hiệu ứng tham gia fake rỗng.
        assert_eq!(
            store.inspect_join_effect_journal_for_test(first.space_id),
            Some(Vec::new())
        );
        // Lần hai intent mới ở max=1: chạm hạn mức phân biệt.
        let second = intent();
        let error = ep
            .create_space(&scope(&f), assertion(&f, &second, 1), at(20))
            .unwrap_err();
        assert_eq!(error, SpaceCreationEndpointError::OwnedLimitReached);
        assert_eq!(error.public_code(), "space.owned_limit_reached");
        assert_eq!(
            error.public_code(),
            duovault_contracts::SPACE_OWNED_LIMIT_REACHED
        );
    }

    #[test]
    fn exact_retry_acks_without_mutation_even_at_limit() {
        let (store, bundle_store) = store();
        let f = fx();
        ensure_presenter(&store, &bundle_store, &f);
        let limiter = space_limiter();
        let ep = endpoint(&store, &bundle_store, &limiter);
        let intent = intent();
        let _ = ep
            .create_space(&scope(&f), assertion(&f, &intent, 1), at(0))
            .unwrap();
        // Retry exact ở hạn mức đã chạm + đồng hồ lùi dưới mốc ghi:
        // vẫn ack, fence nguyên, không remainder.
        let retry = ep
            .create_space(&scope_at(&f, -100), assertion(&f, &intent, 1), at(-50))
            .unwrap();
        assert!(retry.is_already_created());
        assert_eq!(retry.fence(), 0);
        assert_eq!(retry.space_id(), intent.space_id);
    }

    #[test]
    fn exact_retry_after_server_audit_policy_change_preserves_committed_cap() {
        let (store, bundle_store) = store();
        let f = fx();
        ensure_presenter(&store, &bundle_store, &f);
        let limiter = space_limiter();
        let ep = endpoint(&store, &bundle_store, &limiter);
        let intent = intent();
        let first = ep
            .create_space(&scope(&f), assertion(&f, &intent, 1), at(0))
            .unwrap();
        assert!(!first.is_already_created());
        let before = store
            .inspect_space_audit_ledger_for_test(intent.space_id)
            .unwrap();
        assert_eq!(
            store.inspect_space_audit_cap_for_test(intent.space_id),
            Some(100)
        );
        let mut changed = assertion(&f, &intent, 1);
        changed.audit_policy = SpaceAuditLogPolicy {
            max_tracked_entries: 200,
        };
        let retry = ep.create_space(&scope(&f), changed, at(10)).unwrap();
        assert!(retry.is_already_created());
        assert_eq!(retry.space_id(), intent.space_id);
        assert_eq!(
            store.inspect_space_audit_cap_for_test(intent.space_id),
            Some(100)
        );
        assert_eq!(
            store.inspect_space_audit_ledger_for_test(intent.space_id),
            Some(before)
        );
    }

    #[test]
    fn exact_retry_via_record_account_operation_blocked_facade_still_acks() {
        // Mục genesis thật qua facade: ghi lại exact qua ghi sổ trần
        // không ack AlreadyApplied mà bị cổng family chặn
        // InvalidMatrix, fence sổ nguyên; ack duy nhất vẫn là
        // AlreadyCreated của facade.
        let (store, bundle_store) = store();
        let f = fx();
        ensure_presenter(&store, &bundle_store, &f);
        let limiter = space_limiter();
        let ep = endpoint(&store, &bundle_store, &limiter);
        let intent = intent();
        // OTP-only cannot use this legacy facade even with otherwise-valid axes.
        assert!(
            ep.create_space(
                &scope(&f).otp_only_for_test(),
                assertion(&f, &intent, 1),
                at(0)
            )
            .is_err(),
            "otp_only create_space"
        );
        let created = ep
            .create_space(&scope(&f), assertion(&f, &intent, 1), at(0))
            .unwrap();
        assert!(!created.is_already_created());
        let ledger_fence = store
            .account_operation_ledger_generation(&scope(&f), at(10))
            .unwrap();
        assert_eq!(ledger_fence, 2);

        let exact_assertion = VerifiedOperationRecordAssertion::from_server_verification(
            f.owner,
            intent.operation_id.as_uuid(),
            OperationFamily::SpaceCreation,
            OperationKind::SpaceCreation(SpaceCreationOperationKind::Create),
            OperationTarget::Space(intent.space_id),
            None,
            intent.ledger_fingerprint,
            OperationRecordedOutcome::SpaceCreation(SpaceCreationRecordedOutcome::Created),
            None,
        );
        let blocked = store
            .record_account_operation(&scope(&f), ledger_fence, exact_assertion, at(10))
            .unwrap_err();
        assert_eq!(
            blocked,
            StoreError::Ledger(AccountOperationLedgerError::InvalidMatrix)
        );
        assert_eq!(
            blocked.public_code(),
            Some("operation.ledger_not_available")
        );
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(&f), at(10))
                .unwrap(),
            ledger_fence
        );

        let retry = ep
            .create_space(&scope(&f), assertion(&f, &intent, 1), at(20))
            .unwrap();
        assert!(retry.is_already_created());
        assert_eq!(retry.fence(), 0);
        assert_eq!(retry.space_id(), intent.space_id);
    }

    #[test]
    fn conflict_same_operation_different_space_generic() {
        let (store, bundle_store) = store();
        let f = fx();
        ensure_presenter(&store, &bundle_store, &f);
        let limiter = space_limiter();
        let ep = endpoint(&store, &bundle_store, &limiter);
        let first = intent();
        let _ = ep
            .create_space(&scope(&f), assertion(&f, &first, 2), at(0))
            .unwrap();
        let mut conflict = intent();
        conflict.operation_id = first.operation_id;
        conflict.ledger_fingerprint = first.ledger_fingerprint;
        assert_generic(
            ep.create_space(&scope(&f), assertion(&f, &conflict, 2), at(10))
                .unwrap_err(),
        );
    }

    #[test]
    fn stale_scope_and_dead_session_generic_without_burning_operation() {
        let (store, bundle_store) = store();
        let f = fx();
        ensure_presenter(&store, &bundle_store, &f);
        let limiter = space_limiter();
        let ep = endpoint(&store, &bundle_store, &limiter);
        let intent = intent();
        // Scope stale: không chạm kho, operation chưa cháy.
        assert_generic(
            ep.create_space(&scope_at(&f, -10_000), assertion(&f, &intent, 1), at(0))
                .unwrap_err(),
        );
        // Phiên sai thiết bị: generic che hạn mức/tồn tại.
        let wrong_device = AuthenticatedScope::from_server_verification(
            f.owner,
            DeviceId::new(),
            f.session,
            at(0),
        );
        assert_generic(
            ep.create_space(&wrong_device, assertion(&f, &intent, 1), at(0))
                .unwrap_err(),
        );
        // Trình lại đúng: thành công, authority dùng lại được.
        let outcome = ep
            .create_space(&scope(&f), assertion(&f, &intent, 1), at(0))
            .unwrap();
        assert!(!outcome.is_already_created());
    }

    #[test]
    fn plan_reject_does_not_burn_operation() {
        let (store, bundle_store) = store();
        let f = fx();
        ensure_presenter(&store, &bundle_store, &f);
        let limiter = space_limiter();
        let ep = endpoint(&store, &bundle_store, &limiter);
        let intent = intent();
        // max_owned_spaces = 0: plan từ chối cấu trúc, generic.
        assert_generic(
            ep.create_space(&scope(&f), assertion(&f, &intent, 0), at(0))
                .unwrap_err(),
        );
        let outcome = ep
            .create_space(&scope(&f), assertion(&f, &intent, 1), at(0))
            .unwrap();
        assert!(!outcome.is_already_created());
    }

    fn lock_real_bundle(bundle: &DeviceRegistryBundleStore, f: &Fx, now: i64) {
        use duovault_domain::account_lock::{
            AccountLockAuthority, AccountLockPasskeyState, AccountLockReason, AccountLockSnapshot,
        };
        use duovault_domain::ids::{AccountLockId, AccountLockOperationId, SensitiveOperationId};
        use duovault_domain::sensitive_action::{
            ReauthenticationMethod, SensitiveAction, SensitiveActionContext, SensitiveActionPolicy,
            SensitiveGrantBinding, SessionAuthentication, VerifiedReauthentication,
            authorize_sensitive_action,
        };
        let operation = AccountLockOperationId::new();
        let action = SensitiveAction::LockAccount;
        let grant = authorize_sensitive_action(
            SensitiveActionContext {
                account_id: f.owner,
                account_state: AccountState::Active,
                device_id: Some(f.device),
                device_trust: DeviceTrustState::TrustedPrimary,
                session_authentication: SessionAuthentication::TrustedDevice,
                restriction: AccountRestriction::None,
            },
            action,
            Some(
                VerifiedReauthentication::from_server_verification_with_binding_and_session(
                    f.owner,
                    Some(f.device),
                    SensitiveOperationId::from_uuid(operation.as_uuid()).unwrap(),
                    action,
                    ReauthenticationMethod::VaultPassword,
                    at(now),
                    at(now + 100),
                    SensitiveGrantBinding {
                        param_digest: [1; 32],
                        fence_digest: [2; 32],
                        audience_digest: [3; 32],
                        digest_version: 1,
                    },
                    f.session.session_binding(),
                ),
            ),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            at(now),
        )
        .unwrap();
        bundle.mutate_account_lock_for_test(f.owner, |lock, email| {
            lock.lock_account(
                operation,
                AccountLockId::new(),
                AccountLockReason::Precautionary,
                AccountLockAuthority::TrustedDevice(grant),
                &AccountLockSnapshot {
                    account_id: f.owner,
                    account_state: AccountState::Active,
                    device_id: Some(f.device),
                    device_trust: DeviceTrustState::TrustedPrimary,
                    restriction: AccountRestriction::None,
                    current_email_identity: email.current_email_identity(),
                    current_recovery_key_version: 1,
                    defensive_passkey_state: AccountLockPasskeyState::Active,
                },
                at(now),
            )
            .unwrap();
            assert!(matches!(
                lock.restriction(None),
                AccountRestriction::Locked { .. }
            ));
        });
    }

    #[test]
    fn join4_pending_email_owner_cannot_create_then_same_intent_succeeds() {
        use duovault_domain::sensitive_action::RestrictionInitiator;
        let (store, bundle_store) = stores();
        let f = fx();
        ensure_presenter(&store, &bundle_store, &f);
        let limiter = space_limiter();
        let next = intent();
        let ep = endpoint(&store, &bundle_store, &limiter);
        let ledger = || {
            (
                store.inspect_account_ledger_for_test(f.owner),
                store.inspect_account_ledger_entries_for_test(f.owner),
                store.grant_ledger_for_test().export_snapshot().unwrap(),
            )
        };
        let space = || {
            (
                store.inspect_space_bundle_for_test(next.space_id, at(10)),
                store.inspect_space_configuration_for_test(next.space_id, at(10)),
                store.inspect_space_audit_entries_for_test(next.space_id),
                store.inspect_space_audit_ledger_for_test(next.space_id),
                store.inspect_join_effect_journal_for_test(next.space_id),
            )
        };
        let before = (ledger(), space());
        assert!(before.0.0.is_some());
        assert!(before.1.0.is_none());
        bundle_store.set_pending_email_test_seam(
            f.owner,
            Some(RestrictionInitiator::Known(Some(f.device))),
        );
        assert!(matches!(
            ep.create_space(&scope(&f), assertion(&f, &next, 3), at(10)),
            Err(SpaceCreationEndpointError::NotAvailable)
        ));
        assert_eq!((ledger(), space()), before);
        bundle_store.set_pending_email_test_seam(f.owner, None);
        let created = ep
            .create_space(&scope(&f), assertion(&f, &next, 3), at(10))
            .unwrap();
        assert!(!created.is_already_created());
        assert!(space().0.is_some());
        assert_eq!(
            store.inspect_account_ledger_for_test(f.owner).unwrap().2,
            before.0.0.unwrap().2 + 1
        );
        assert_eq!(
            store.grant_ledger_for_test().export_snapshot().unwrap(),
            before.0.2
        );
    }

    #[test]
    fn d4d_create_space_real_locked_bundle_denied() {
        let (store, bundle_store) = stores();
        let f = fx();
        ensure_presenter(&store, &bundle_store, &f);
        lock_real_bundle(&bundle_store, &f, 0);
        let limiter = space_limiter();
        let next = intent();
        let result = endpoint(&store, &bundle_store, &limiter).create_space(
            &scope(&f),
            assertion(&f, &next, 3),
            at(10),
        );
        assert!(result.is_err());
        assert!(
            store
                .inspect_space_bundle_for_test(next.space_id, at(10))
                .is_none()
        );
    }

    #[test]
    fn d4d_create_space_stale_primary_claim_denied() {
        let (store, bundle_store) = stores();
        let f = fx();
        ensure_dev_presenter_with_policy(&store, &f, 100);
        let actual_primary = DeviceId::new();
        bundle_store
            .seed_bundle_for_test(DeviceRegistryBundle {
                head: DeviceRegistryHeadRow {
                    account_id: f.owner,
                    primary_device_id: actual_primary,
                    generation: 1,
                    created_at: at(-1000),
                    last_event_at: at(-1000),
                    last_operation: LastOperationRow::empty(),
                    pending_slot: PendingSlotRow::empty(),
                },
                entries: vec![DeviceEntryRow {
                    account_id: f.owner,
                    device_id: actual_primary,
                    status: DeviceStatusRow::Active,
                    enrolled_at: at(-1000),
                    revoked_at: None,
                }],
                refs: Vec::new(),
            })
            .unwrap();
        assert!(
            bundle_store
                .probe_owner_primary_device(f.owner, f.device, at(10))
                .is_err()
        );
        let limiter = space_limiter();
        let next = intent();
        let result = endpoint(&store, &bundle_store, &limiter).create_space(
            &scope(&f),
            assertion(&f, &next, 3),
            at(10),
        );
        assert!(result.is_err());
        assert!(
            store
                .inspect_space_bundle_for_test(next.space_id, at(10))
                .is_none()
        );
    }

    #[test]
    fn authority_mismatch_generic_even_at_owned_limit() {
        let (store, bundle_store) = store();
        let f = fx();
        ensure_presenter(&store, &bundle_store, &f);
        let limiter = space_limiter();
        let ep = endpoint(&store, &bundle_store, &limiter);
        let first = intent();
        let _ = ep
            .create_space(&scope(&f), assertion(&f, &first, 1), at(0))
            .unwrap();
        // Expected registry generation lệch + đã chạm hạn mức:
        // generic thắng mã phân biệt, không nhận aggregate khác.
        let second = intent();
        let bad = ServerResolvedSpaceCreationAssertion::from_server_resolved_space_creation(
            second.operation_id,
            second.space_id,
            fake_space_config_for_test(),
            DeleteMode::Recovery24h,
            1,
            SpaceAuditLogPolicy {
                max_tracked_entries: 100,
            },
            second.storage_operation_id,
            second.config_operation_id,
            SpaceOperationLedgerPolicy {
                max_tracked_entries: 100,
            },
            OperationIntentFingerprint::from_bytes([41; 32]),
            OperationIntentFingerprint::from_bytes([42; 32]),
            second.ledger_fingerprint,
            2,
            &f.cloud,
        );
        assert_generic(ep.create_space(&scope(&f), bad, at(10)).unwrap_err());
    }

    #[test]
    fn capacity_generic_not_owned_limit_and_operation_unburned() {
        // Trần slot per-owner = 1 nhưng hạn mức plan = 2: capacity
        // generic che, không phải mã hạn mức.
        let (store, bundle_store) = store_with_limits(32, 32, 1);
        let f = fx();
        ensure_presenter(&store, &bundle_store, &f);
        let limiter = space_limiter();
        let ep = endpoint(&store, &bundle_store, &limiter);
        let first = intent();
        let _ = ep
            .create_space(&scope(&f), assertion(&f, &first, 2), at(0))
            .unwrap();
        let second = intent();
        assert_generic(
            ep.create_space(&scope(&f), assertion(&f, &second, 2), at(10))
                .unwrap_err(),
        );
        // Operation chưa cháy: lookup sổ vẫn Unseen.
        use duovault_domain::operation_ledger::{
            OperationFamily, OperationKind, OperationLookupOutcome, OperationTarget,
            SpaceCreationOperationKind,
        };
        let (_, lookup) = store
            .lookup_account_operation(
                &scope(&f),
                second.operation_id.as_uuid(),
                OperationFamily::SpaceCreation,
                OperationKind::SpaceCreation(SpaceCreationOperationKind::Create),
                OperationTarget::Space(second.space_id),
                second.ledger_fingerprint,
                None,
                at(20),
            )
            .unwrap();
        assert_eq!(lookup, OperationLookupOutcome::Unseen);
    }

    #[test]
    fn ledger_full_generic() {
        // Cap 1: genesis đã 1 mục, reserve 0, làn thường đầy ngay.
        let (store, bundle_store) = store();
        let f = fx();
        ensure_presenter_with_policy(&store, &bundle_store, &f, 1);
        let limiter = space_limiter();
        let ep = endpoint(&store, &bundle_store, &limiter);
        let intent = intent();
        assert_generic(
            ep.create_space(&scope(&f), assertion(&f, &intent, 1), at(0))
                .unwrap_err(),
        );
    }

    #[test]
    fn concurrent_same_operation_one_created_one_already() {
        let (store, bundle_store) = store();
        let store = std::sync::Arc::new(store);
        let bundle_store = std::sync::Arc::new(bundle_store);
        let f = std::sync::Arc::new(fx());
        ensure_presenter(&store, &bundle_store, &f);
        let limiter = std::sync::Arc::new(space_limiter());
        let intent = std::sync::Arc::new(intent());
        let mut handles = Vec::new();
        for _ in 0..2 {
            let store = std::sync::Arc::clone(&store);
            let bundle_store = std::sync::Arc::clone(&bundle_store);
            let limiter = std::sync::Arc::clone(&limiter);
            let f = std::sync::Arc::clone(&f);
            let intent = std::sync::Arc::clone(&intent);
            handles.push(std::thread::spawn(move || {
                let ep = SpaceCreationEndpoint::new(&store, &bundle_store, &limiter, 300);
                ep.create_space(&scope(&f), assertion(&f, &intent, 1), at(0))
                    .map(|outcome| outcome.is_already_created())
            }));
        }
        let results: Vec<bool> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap().unwrap())
            .collect();
        assert_eq!(results.iter().filter(|already| !**already).count(), 1);
        assert_eq!(results.iter().filter(|already| **already).count(), 1);
    }

    #[test]
    fn concurrent_two_operations_race_owned_limit_one_wins() {
        let (store, bundle_store) = store();
        let store = std::sync::Arc::new(store);
        let bundle_store = std::sync::Arc::new(bundle_store);
        let f = std::sync::Arc::new(fx());
        ensure_presenter(&store, &bundle_store, &f);
        let limiter = std::sync::Arc::new(space_limiter());
        let mut handles = Vec::new();
        for _ in 0..2 {
            let store = std::sync::Arc::clone(&store);
            let bundle_store = std::sync::Arc::clone(&bundle_store);
            let limiter = std::sync::Arc::clone(&limiter);
            let f = std::sync::Arc::clone(&f);
            handles.push(std::thread::spawn(move || {
                let ep = SpaceCreationEndpoint::new(&store, &bundle_store, &limiter, 300);
                let intent = intent();
                ep.create_space(&scope(&f), assertion(&f, &intent, 1), at(0))
                    .map(|_| ())
            }));
        }
        let results: Vec<Result<(), SpaceCreationEndpointError>> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| **result == Err(SpaceCreationEndpointError::OwnedLimitReached))
                .count(),
            1
        );
    }

    #[test]
    fn exact_retry_poisoned_slot_generic_ledger_survives() {
        let (store, bundle_store) = store();
        let f = fx();
        ensure_presenter(&store, &bundle_store, &f);
        let limiter = space_limiter();
        let ep = endpoint(&store, &bundle_store, &limiter);
        let first = intent();
        let _ = ep
            .create_space(&scope(&f), assertion(&f, &first, 2), at(0))
            .unwrap();
        // Poison slot space qua tamper binding: exact-retry generic
        // nhưng sổ tài khoản không brick theo.
        store.tamper_invite_slot_binding_for_test(first.space_id);
        assert_generic(
            ep.create_space(&scope(&f), assertion(&f, &first, 2), at(10))
                .unwrap_err(),
        );
        // Sổ còn sống: tạo space thứ hai ở limit 2 thành công
        // (slot poison vẫn tính owned nên đúng trần).
        let second = intent();
        let outcome = ep
            .create_space(&scope(&f), assertion(&f, &second, 2), at(20))
            .unwrap();
        assert!(!outcome.is_already_created());
    }

    #[test]
    fn exact_retry_transplanted_audit_generic_without_heal() {
        // Bundle genesis bị transplant audit của space khác:
        // exact-retry không ack (bất biến chéo lệch ở probe +
        // create) và không heal bundle về audit đúng — inspect
        // sau retry vẫn thấy audit của space kia.
        let (store, bundle_store) = store();
        let f = fx();
        ensure_presenter(&store, &bundle_store, &f);
        let limiter = space_limiter();
        let ep = endpoint(&store, &bundle_store, &limiter);
        let first = intent();
        let _ = ep
            .create_space(&scope(&f), assertion(&f, &first, 2), at(0))
            .unwrap();
        let second = intent();
        let _ = ep
            .create_space(&scope(&f), assertion(&f, &second, 2), at(10))
            .unwrap();
        store.swap_space_audit_log_for_test(first.space_id, second.space_id);
        assert_generic(
            ep.create_space(&scope(&f), assertion(&f, &first, 2), at(20))
                .unwrap_err(),
        );
        assert_eq!(
            store.inspect_space_audit_ledger_for_test(first.space_id),
            Some((second.space_id, 1, first.space_id, 3, 2))
        );
    }

    #[test]
    fn stale_scope_at_owned_limit_generic_not_limit_code() {
        let (store, bundle_store) = store();
        let f = fx();
        ensure_presenter(&store, &bundle_store, &f);
        let limiter = space_limiter();
        let ep = endpoint(&store, &bundle_store, &limiter);
        let first = intent();
        let _ = ep
            .create_space(&scope(&f), assertion(&f, &first, 1), at(0))
            .unwrap();
        // Đã chạm hạn mức nhưng scope stale: generic, không lộ mã
        // hạn mức (chứng minh cổng tươi trước kho).
        let second = intent();
        assert_generic(
            ep.create_space(&scope_at(&f, -10_000), assertion(&f, &second, 1), at(0))
                .unwrap_err(),
        );
    }

    #[test]
    fn exact_retry_returns_current_fence_after_mutation() {
        let (store, bundle_store) = stores();
        let f = fx();
        ensure_presenter(&store, &bundle_store, &f);
        let limiter = space_limiter();
        let ep = endpoint(&store, &bundle_store, &limiter);
        let intent = intent();
        let _ = ep
            .create_space(&scope(&f), assertion(&f, &intent, 1), at(0))
            .unwrap();
        // Phát hành lời mời tăng fence slot lên 1.
        let limiter = InviteIssueRateLimiter::new(InviteIssueRateLimiterLimits::new(4096).unwrap());
        let generation_limiter =
            InviteGenerationRateLimiter::new(InviteGenerationRateLimiterLimits::new(4096).unwrap());
        let invite_ep =
            InviteEndpoint::new(&store, &bundle_store, &limiter, &generation_limiter, 300);
        let bundle = ServerResolvedInviteSpace::from_server_resolved_space(
            intent.space_id,
            f.owner,
            SpaceJoinContext {
                status: SpaceStatus::DraftOrInvited,
                participant_count: 1,
            },
            InviteDeadlineMode::FromJoin,
        );
        let issued = invite_ep
            .issue_invite(&scope(&f), bundle, 0, at(10))
            .unwrap();
        assert_eq!(issued.generation(), 1);
        let retry = ep
            .create_space(&scope(&f), assertion(&f, &intent, 1), at(20))
            .unwrap();
        assert!(retry.is_already_created());
        assert_eq!(retry.fence(), 1);
    }

    #[test]
    fn exact_retry_at_full_quota_acks_without_burning() {
        let (store, bundle_store) = store();
        let f = fx();
        ensure_presenter(&store, &bundle_store, &f);
        let limiter = space_limiter();
        let ep = endpoint(&store, &bundle_store, &limiter);
        let first = intent();
        let _ = ep
            .create_space(&scope(&f), assertion(&f, &first, 10), at(0))
            .unwrap();
        burn_quota(&ep, &f, 8);
        // 9/10 mốc: exact-retry ack không đốt, mốc thứ 10
        // vẫn còn cho intent mới.
        let retry = ep
            .create_space(&scope(&f), assertion(&f, &first, 10), at(0))
            .unwrap();
        assert!(retry.is_already_created());
        let second = intent();
        let _ = ep
            .create_space(&scope(&f), assertion(&f, &second, 10), at(0))
            .unwrap();
        // Quota đầy 10/10: intent mới chối generic, cả hai
        // exact-retry vẫn ack qua probe không admission.
        let third = intent();
        assert_generic(
            ep.create_space(&scope(&f), assertion(&f, &third, 10), at(0))
                .unwrap_err(),
        );
        for committed in [&first, &second] {
            let retry = ep
                .create_space(&scope(&f), assertion(&f, committed, 10), at(0))
                .unwrap();
            assert!(retry.is_already_created());
            assert_eq!(retry.fence(), 0);
        }
        assert_generic(
            ep.create_space(&scope(&f), assertion(&f, &third, 10), at(0))
                .unwrap_err(),
        );
    }

    #[test]
    fn stale_scope_never_burns_quota() {
        let (store, bundle_store) = store();
        let f = fx();
        ensure_presenter(&store, &bundle_store, &f);
        let limiter = space_limiter();
        let ep = endpoint(&store, &bundle_store, &limiter);
        burn_quota(&ep, &f, 9);
        // Stale chặn trước probe/admission: lặp lại không
        // đốt mốc thứ 10.
        for _ in 0..3 {
            let stale = intent();
            assert_generic(
                ep.create_space(&scope_at(&f, -10_000), assertion(&f, &stale, 10), at(0))
                    .unwrap_err(),
            );
        }
        let fresh = intent();
        let outcome = ep
            .create_space(&scope(&f), assertion(&f, &fresh, 10), at(0))
            .unwrap();
        assert!(!outcome.is_already_created());
        let denied = intent();
        assert_generic(
            ep.create_space(&scope(&f), assertion(&f, &denied, 10), at(0))
                .unwrap_err(),
        );
    }

    #[test]
    fn conflict_burns_quota() {
        let (store, bundle_store) = store();
        let f = fx();
        ensure_presenter(&store, &bundle_store, &f);
        let limiter = space_limiter();
        let ep = endpoint(&store, &bundle_store, &limiter);
        let first = intent();
        let _ = ep
            .create_space(&scope(&f), assertion(&f, &first, 10), at(0))
            .unwrap();
        burn_quota(&ep, &f, 8);
        // Conflict là mốc thứ 10: admission không hoàn.
        let mut conflict = intent();
        conflict.operation_id = first.operation_id;
        conflict.ledger_fingerprint = first.ledger_fingerprint;
        assert_generic(
            ep.create_space(&scope(&f), assertion(&f, &conflict, 10), at(0))
                .unwrap_err(),
        );
        let denied = intent();
        assert_generic(
            ep.create_space(&scope(&f), assertion(&f, &denied, 10), at(0))
                .unwrap_err(),
        );
    }

    #[test]
    fn owned_limit_burns_quota_and_quota_masks_owned_until_boundary() {
        let (store, bundle_store) = store();
        let f = fx();
        ensure_presenter(&store, &bundle_store, &f);
        let limiter = space_limiter();
        let ep = endpoint(&store, &bundle_store, &limiter);
        let first = intent();
        let _ = ep
            .create_space(&scope(&f), assertion(&f, &first, 1), at(0))
            .unwrap();
        burn_quota(&ep, &f, 8);
        // Vượt hạn mức là mốc thứ 10, mã phân biệt từ plan
        // sau admission.
        let owned = intent();
        let error = ep
            .create_space(&scope(&f), assertion(&f, &owned, 1), at(0))
            .unwrap_err();
        assert_eq!(error, SpaceCreationEndpointError::OwnedLimitReached);
        assert_eq!(
            error.public_code(),
            duovault_contracts::SPACE_OWNED_LIMIT_REACHED
        );
        // Biên -1 giây: quota cạn che mã hạn mức, generic.
        assert_generic(
            ep.create_space(&scope_at(&f, 3_599), assertion(&f, &owned, 1), at(3_599))
                .unwrap_err(),
        );
        // Đúng biên nửa mở: mốc cũ hết đếm, admission qua,
        // plan lại phân biệt hạn mức.
        let error = ep
            .create_space(&scope_at(&f, 3_600), assertion(&f, &owned, 1), at(3_600))
            .unwrap_err();
        assert_eq!(error, SpaceCreationEndpointError::OwnedLimitReached);
    }

    #[test]
    fn plan_reject_burns_quota() {
        let (store, bundle_store) = store();
        let f = fx();
        ensure_presenter(&store, &bundle_store, &f);
        let limiter = space_limiter();
        let ep = endpoint(&store, &bundle_store, &limiter);
        burn_quota(&ep, &f, 9);
        // Plan-reject thứ 10 đốt nốt quota (operation không
        // cháy ở sổ, nhưng mốc admission không hoàn).
        let rejected = intent();
        assert_generic(
            ep.create_space(&scope(&f), assertion(&f, &rejected, 0), at(0))
                .unwrap_err(),
        );
        let denied = intent();
        assert_generic(
            ep.create_space(&scope(&f), assertion(&f, &denied, 10), at(0))
                .unwrap_err(),
        );
    }

    #[test]
    fn dead_session_burns_quota() {
        let (store, bundle_store) = store();
        let f = fx();
        ensure_presenter(&store, &bundle_store, &f);
        let limiter = space_limiter();
        let ep = endpoint(&store, &bundle_store, &limiter);
        burn_quota(&ep, &f, 9);
        // Phiên chết: probe không ack → admission mốc thứ 10
        // → create generic, không hoàn.
        let wrong_device = AuthenticatedScope::from_server_verification(
            f.owner,
            DeviceId::new(),
            f.session,
            at(0),
        );
        let dead = intent();
        assert_generic(
            ep.create_space(&wrong_device, assertion(&f, &dead, 10), at(0))
                .unwrap_err(),
        );
        let denied = intent();
        assert_generic(
            ep.create_space(&scope(&f), assertion(&f, &denied, 10), at(0))
                .unwrap_err(),
        );
    }

    #[test]
    fn denied_operation_representable_after_window() {
        let (store, bundle_store) = store();
        let f = fx();
        ensure_presenter(&store, &bundle_store, &f);
        let limiter = space_limiter();
        let ep = endpoint(&store, &bundle_store, &limiter);
        burn_quota(&ep, &f, 10);
        // Chối admission: không gọi create, operation chưa
        // cháy ở sổ.
        let denied = intent();
        assert_generic(
            ep.create_space(&scope(&f), assertion(&f, &denied, 10), at(0))
                .unwrap_err(),
        );
        use duovault_domain::operation_ledger::OperationLookupOutcome;
        let (_, lookup) = store
            .lookup_account_operation(
                &scope(&f),
                denied.operation_id.as_uuid(),
                OperationFamily::SpaceCreation,
                OperationKind::SpaceCreation(SpaceCreationOperationKind::Create),
                OperationTarget::Space(denied.space_id),
                denied.ledger_fingerprint,
                None,
                at(0),
            )
            .unwrap();
        assert_eq!(lookup, OperationLookupOutcome::Unseen);
        // Sau cửa sổ trình lại nguyên intent: tạo thật.
        let outcome = ep
            .create_space(&scope_at(&f, 3_600), assertion(&f, &denied, 10), at(3_600))
            .unwrap();
        assert!(!outcome.is_already_created());
        assert_eq!(outcome.space_id(), denied.space_id);
    }

    #[test]
    fn session_device_rotation_shares_account_quota_other_account_separate() {
        let (store, bundle_store) = store();
        let f = fx();
        ensure_presenter(&store, &bundle_store, &f);
        let limiter = space_limiter();
        let ep = endpoint(&store, &bundle_store, &limiter);
        burn_quota(&ep, &f, 9);
        // Xoay session + device cùng tài khoản: vẫn chung
        // quota account-chủ, mốc thứ 10 qua phiên mới.
        let device2 = DeviceId::new();
        let session2 = AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap();
        store
            .register_session(f.owner, device2, session2, at(-1_000), at(1_000_000))
            .unwrap();
        let rotated =
            AuthenticatedScope::from_server_verification(f.owner, device2, session2, at(0));
        let rejected = intent();
        assert_generic(
            ep.create_space(&rotated, assertion(&f, &rejected, 0), at(0))
                .unwrap_err(),
        );
        let denied = intent();
        assert_generic(
            ep.create_space(&scope(&f), assertion(&f, &denied, 10), at(0))
                .unwrap_err(),
        );
        // Tài khoản khác quota riêng trên cùng limiter.
        let other = fx();
        ensure_presenter(&store, &bundle_store, &other);
        let other_intent = intent();
        let outcome = ep
            .create_space(&scope(&other), assertion(&other, &other_intent, 10), at(0))
            .unwrap();
        assert!(!outcome.is_already_created());
    }

    #[test]
    fn concurrent_distinct_intents_exactly_cap_created() {
        let (store, bundle_store) = store();
        let store = std::sync::Arc::new(store);
        let bundle_store = std::sync::Arc::new(bundle_store);
        let f = std::sync::Arc::new(fx());
        ensure_presenter(&store, &bundle_store, &f);
        let limiter = std::sync::Arc::new(space_limiter());
        let mut handles = Vec::new();
        for _ in 0..20 {
            let store = std::sync::Arc::clone(&store);
            let bundle_store = std::sync::Arc::clone(&bundle_store);
            let limiter = std::sync::Arc::clone(&limiter);
            let f = std::sync::Arc::clone(&f);
            handles.push(std::thread::spawn(move || {
                let ep = SpaceCreationEndpoint::new(&store, &bundle_store, &limiter, 300);
                let intent = intent();
                ep.create_space(&scope(&f), assertion(&f, &intent, 100), at(0))
                    .map(|outcome| outcome.is_already_created())
            }));
        }
        let results: Vec<Result<bool, SpaceCreationEndpointError>> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();
        // Trần cứng dưới tranh chấp: đúng 10 Created, 10
        // chối generic, không AlreadyCreated nào.
        assert_eq!(
            results
                .iter()
                .filter(|result| **result == Ok(false))
                .count(),
            10
        );
        assert_eq!(
            results
                .iter()
                .filter(|result| **result == Err(SpaceCreationEndpointError::NotAvailable))
                .count(),
            10
        );
    }

    #[test]
    fn poisoned_limiter_generic_exact_retry_acks_operation_unburned() {
        let (store, bundle_store) = store();
        let f = fx();
        ensure_presenter(&store, &bundle_store, &f);
        let limiter = std::sync::Arc::new(space_limiter());
        let ep = endpoint(&store, &bundle_store, &limiter);
        let first = intent();
        let _ = ep
            .create_space(&scope(&f), assertion(&f, &first, 10), at(0))
            .unwrap();
        let poisoner = std::sync::Arc::clone(&limiter);
        assert!(
            std::thread::spawn(move || poisoner.poison_mutex_for_test())
                .join()
                .is_err()
        );
        // Limiter poison: intent mới generic không gọi
        // create; exact-retry vẫn ack qua probe trước
        // admission.
        let denied = intent();
        assert_generic(
            ep.create_space(&scope(&f), assertion(&f, &denied, 10), at(0))
                .unwrap_err(),
        );
        let retry = ep
            .create_space(&scope(&f), assertion(&f, &first, 10), at(0))
            .unwrap();
        assert!(retry.is_already_created());
        // Operation của lần chối chưa cháy: limiter tươi
        // trình lại nguyên intent tạo thật.
        let fresh_limiter = space_limiter();
        let fresh_ep = endpoint(&store, &bundle_store, &fresh_limiter);
        let outcome = fresh_ep
            .create_space(&scope(&f), assertion(&f, &denied, 10), at(0))
            .unwrap();
        assert!(!outcome.is_already_created());
    }

    #[test]
    fn probe_read_only_no_mutation_and_summary_not_ack() {
        let (store, bundle_store) = store();
        let f = fx();
        ensure_presenter(&store, &bundle_store, &f);
        let limiter = space_limiter();
        let ep = endpoint(&store, &bundle_store, &limiter);
        let first = intent();
        let _ = ep
            .create_space(&scope(&f), assertion(&f, &first, 10), at(0))
            .unwrap();
        let ledger_fence = store
            .account_operation_ledger_generation(&scope(&f), at(10))
            .unwrap();
        // Probe exact/unseen/conflict/phiên chết: chỉ exact
        // ack, còn lại `None`, không ghi fence/mục/slot.
        assert_eq!(
            store.probe_space_creation_exact_retry(
                &scope(&f),
                first.operation_id,
                first.space_id,
                first.ledger_fingerprint,
                at(10),
            ),
            Some(0)
        );
        let unseen = intent();
        assert_eq!(
            store.probe_space_creation_exact_retry(
                &scope(&f),
                unseen.operation_id,
                unseen.space_id,
                unseen.ledger_fingerprint,
                at(10),
            ),
            None
        );
        assert_eq!(
            store.probe_space_creation_exact_retry(
                &scope(&f),
                first.operation_id,
                SpaceId::new(),
                first.ledger_fingerprint,
                at(10),
            ),
            None
        );
        let wrong_device = AuthenticatedScope::from_server_verification(
            f.owner,
            DeviceId::new(),
            f.session,
            at(10),
        );
        assert_eq!(
            store.probe_space_creation_exact_retry(
                &wrong_device,
                first.operation_id,
                first.space_id,
                first.ledger_fingerprint,
                at(10),
            ),
            None
        );
        assert_eq!(
            store
                .account_operation_ledger_generation(&scope(&f), at(10))
                .unwrap(),
            ledger_fence
        );
        // Slot lệch bất biến: tóm tắt lookup vẫn ExactRetry
        // nhưng không phải ack — probe `None`, facade generic.
        store.tamper_invite_slot_binding_for_test(first.space_id);
        use duovault_domain::operation_ledger::OperationLookupOutcome;
        let (_, lookup) = store
            .lookup_account_operation(
                &scope(&f),
                first.operation_id.as_uuid(),
                OperationFamily::SpaceCreation,
                OperationKind::SpaceCreation(SpaceCreationOperationKind::Create),
                OperationTarget::Space(first.space_id),
                first.ledger_fingerprint,
                None,
                at(20),
            )
            .unwrap();
        assert!(matches!(lookup, OperationLookupOutcome::ExactRetry(_)));
        assert_eq!(
            store.probe_space_creation_exact_retry(
                &scope(&f),
                first.operation_id,
                first.space_id,
                first.ledger_fingerprint,
                at(20),
            ),
            None
        );
        assert_generic(
            ep.create_space(&scope(&f), assertion(&f, &first, 10), at(20))
                .unwrap_err(),
        );
    }
}
