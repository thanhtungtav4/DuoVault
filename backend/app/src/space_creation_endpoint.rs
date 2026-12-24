//! Facade genesis space fake: đường expose duy nhất ngoài crate
//! để tạo space qua [`plan_space_creation`] trên kho dev (bundle
//! bốn aggregate + sổ khử trùng lặp cấp tài khoản, một critical
//! section). Seed `insert_space_slot` của kho chỉ còn `cfg(test)`.
//!
//! # Hợp đồng
//!
//! - [`SpaceCreationEndpoint`] mượn kho dev +
//!   `max_scope_age_secs` tường minh (không `Default`/`Option`/
//!   hằng bịa), đúng một thao tác
//!   [`SpaceCreationEndpoint::create_space`]: scope +
//!   [`ServerResolvedSpaceCreationAssertion`] tiêu hao theo giá
//!   trị trên mọi đường + một `server_now` duy nhất. Cổng
//!   `require_fresh(server_now)` trước mọi lần chạm kho, rồi đúng
//!   một lần gọi kho, không auto-retry. Không HTTP/DTO/router/
//!   `main`, không rate-limiter trong phần này (không bịa hằng
//!   CTO) — **BLOCK expose HTTP** tới khi xác thực thật +
//!   rate-limit tạo space đứng trước facade.
//! - Assertion mang mọi trục ý định tường minh
//!   (`operation_id`/`space_id`/cấu hình/`delete_mode`/hạn mức sở
//!   hữu/policy nhật ký/hai operation genesis/policy sổ space/
//!   hai fingerprint genesis/fingerprint sổ tài khoản) + thẩm
//!   quyền **theo tham chiếu** (sổ thiết bị, đóng tài khoản, đổi
//!   email, kết nối cloud đích — đúng hình
//!   [`SpaceCreationAuthority`] của domain; theo giá trị bị chặn
//!   vì đốt aggregate sống của caller và ép dựng genesis tươi
//!   thay aggregate thật). Không nhận `owner`/`device_id`/
//!   `owned_spaces`/`now`/outcome/family/kind/target/fence trần:
//!   chủ + thiết bị suy từ scope, số space sở hữu kho đếm trong
//!   khóa (mọi slot của chủ, mọi trạng thái kể cả poison/mọi
//!   pha — định nghĩa fake fail-closed, định nghĩa theo trạng
//!   thái chờ Smith), `now = server_now`, trục sổ hard-code
//!   trong kho. Resolver mint CSPRNG **một lần** cho mọi ID +
//!   fingerprint và trình lại nguyên vẹn ở exact-retry;
//!   endpoint/kho cấm tự mint ID/fingerprint mỗi lần gọi (mint
//!   tươi là exact-retry không bao giờ khớp, tạo space thứ hai).
//! - Thứ tự trong kho (chi tiết doc
//!   `InMemoryDevStore::create_space_genesis_bound`): phiên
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
//!   được.
//! - Lỗi đúng hai biến thể: generic
//!   `space.creation_not_available` cho mọi nguyên nhân, riêng
//!   vượt hạn mức sở hữu của plan phân biệt
//!   `space.owned_limit_reached` (thông tin hạn mức của chính
//!   chủ, tiền lệ domain/`JoinLimitReached`; capacity kho/sổ
//!   đầy/phiên/conflict/tồn tại đều generic). Không pass-through
//!   lỗi kho/domain, `Debug`/`Display` che, không `source()`.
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
//! # Giới hạn trung thực / residual G1
//!
//! - Thẩm quyền là ảnh chụp tham chiếu caller resolve: plan
//!   trong khóa kho dev chỉ nguyên tử với kho này + phiên
//!   presenter. Thu hồi máy chính/đóng tài khoản/ngắt cloud
//!   commit song song ở store khác vẫn tạo được trên snapshot
//!   cũ; mint assertion sát lúc gọi, không cache. Wiring thật
//!   cần composite khóa thứ tự bundle → dev + store cho ba
//!   aggregate còn lại hoặc giao dịch DB — cấm tuyên bố
//!   giao dịch/TOCTOU đã đóng. Scope/assertion/thẩm quyền đều
//!   mint được bởi mã server: kỷ luật call-site, Security kiểm
//!   khi nối thật; client không chạm được facade fake.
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
//! - Kho giữ bốn aggregate bundle + mục sổ tài khoản; caller
//!   drop remainder (cloud/audit/sổ space + fingerprint) là
//!   mất vĩnh viễn, exact-retry không khôi phục, mất phản hồi
//!   sau commit cũng vậy. Không tuyên bố genesis bảy aggregate
//!   nguyên tử/persistence; wiring tương lai persist remainder
//!   trước khi ack client. `record_account_operation` của kho
//!   vẫn `pub` nhưng đã chặn family `SpaceCreation` vô điều
//!   kiện trước mutex (`Ledger(InvalidMatrix)`, không
//!   mutation/đốt `operation_id`, kể cả exact-retry mục genesis
//!   thật — ack duy nhất là `AlreadyCreated` của facade này),
//!   nên mã server không còn ghi được mục `SpaceCreation`
//!   không kèm bundle qua đường ghi sổ trần.
//!   `lookup_account_operation` vẫn `pub` read-only kể cả trục
//!   `SpaceCreation`: tóm tắt `ExactRetry` của mục đó không
//!   phải ack tạo space (facade còn kiểm slot đúng chủ + bất
//!   biến chéo), cấm dùng summary lookup thay `AlreadyCreated`.
//! - Spam/Sybil lấp trần slot toàn cục, timing quét phiên/sổ/
//!   đếm slot/plan chỉ chạy ở lần tạo mới, `space_id` chiếm
//!   trước chặn genesis nạn nhân vĩnh viễn (server-mint CSPRNG
//!   là hàng rào duy nhất) đều là residual; BLOCK HTTP nguyên.
//!   Fake/in-memory một tiến trình, không tick gate/nâng AC/
//!   khóa crypto, không phải bằng chứng G1/production.

use std::fmt;

use duovault_domain::account_closure::AccountClosure;
use duovault_domain::cloud_connection::AccountCloudConnection;
use duovault_domain::device_registry::AccountDeviceRegistry;
use duovault_domain::email_change::AccountEmailChange;
use duovault_domain::ids::{
    SpaceCloudMigrationOperationId, SpaceConfigOperationId, SpaceCreationOperationId, SpaceId,
};
use duovault_domain::invite::UnixSeconds;
use duovault_domain::lifecycle::DeleteMode;
use duovault_domain::operation_ledger::OperationIntentFingerprint;
use duovault_domain::space_audit_log::{SpaceAuditLog, SpaceAuditLogPolicy};
use duovault_domain::space_cloud_migration::SpaceCloudStorage;
use duovault_domain::space_config::SpaceConfig;
use duovault_domain::space_creation::SpaceCreationFingerprint;
use duovault_domain::space_operation_ledger::{SpaceOperationLedger, SpaceOperationLedgerPolicy};

use crate::auth_scope::AuthenticatedScope;
use crate::in_memory_dev_store::{
    InMemoryDevStore, SpaceCreationGenesisError, SpaceCreationGenesisInput,
    SpaceCreationGenesisOutcome,
};

/// Assertion tạo space đã resolve phía server: mọi trục ý định
/// tường minh + thẩm quyền theo tham chiếu, tiêu hao theo giá
/// trị trên mọi đường kể cả bị từ chối. Trường private, không
/// `Clone`/`Copy`/`Default`/`Serialize`, không getter, `Debug`
/// che; đường dựng duy nhất
/// [`Self::from_server_resolved_space_creation`], chỉ mint sau
/// khi resolver phía server đã đọc thẩm quyền hiện hành + mint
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
    device_registry: &'a AccountDeviceRegistry,
    account_closure: &'a AccountClosure,
    email_change: &'a AccountEmailChange,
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
    pub const fn from_server_resolved_space_creation(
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
        device_registry: &'a AccountDeviceRegistry,
        account_closure: &'a AccountClosure,
        email_change: &'a AccountEmailChange,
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
            device_registry,
            account_closure,
            email_change,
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
/// (fence slot 0 + ba aggregate remainder caller phải persist +
/// fingerprint), `AlreadyCreated` exact-retry đã commit (fence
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
        audit_log: Box<SpaceAuditLog>,
        space_operation_ledger: SpaceOperationLedger,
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
    max_scope_age_secs: u64,
}

impl fmt::Debug for SpaceCreationEndpoint<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SpaceCreationEndpoint(..)")
    }
}

impl<'a> SpaceCreationEndpoint<'a> {
    /// Dựng facade với trần tuổi scope (giây) do cấu hình server
    /// chốt; không `Default`, không hằng trong module.
    #[must_use]
    pub const fn new(store: &'a InMemoryDevStore, max_scope_age_secs: u64) -> Self {
        Self {
            store,
            max_scope_age_secs,
        }
    }

    /// Tạo space cho chủ/thiết bị của `scope`: cổng tươi theo
    /// `server_now` trước mọi lần chạm kho, rồi đúng một lần gọi
    /// kho nguyên tử (phiên presenter → lookup khử trùng lặp →
    /// đếm owned → plan → ghi sổ + insert bundle). Assertion
    /// cháy trên mọi đường; không auto-retry, exact-retry trình
    /// lại nguyên intent + assertion tươi.
    ///
    /// # Errors
    /// [`SpaceCreationEndpointError::OwnedLimitReached`] chỉ khi
    /// plan chạm hạn mức sở hữu; còn lại
    /// [`SpaceCreationEndpointError::NotAvailable`] generic.
    pub fn create_space(
        &self,
        scope: &AuthenticatedScope,
        assertion: ServerResolvedSpaceCreationAssertion<'_>,
        server_now: UnixSeconds,
    ) -> Result<SpaceCreationOutcome, SpaceCreationEndpointError> {
        scope
            .require_fresh(server_now, self.max_scope_age_secs)
            .map_err(|_| SpaceCreationEndpointError::NotAvailable)?;
        let space_id = assertion.space_id;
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
            device_registry: assertion.device_registry,
            account_closure: assertion.account_closure,
            email_change: assertion.email_change,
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
                    audit_log: Box::new(remainder.audit_log),
                    space_operation_ledger: remainder.space_operation_ledger,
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
    use crate::in_memory_dev_store::{DevStoreLimits, StoreError, fake_space_config_for_test};
    use crate::invite_endpoint::{InviteEndpoint, ServerResolvedInviteSpace};
    use crate::invite_issue_rate_limiter::{InviteIssueRateLimiter, InviteIssueRateLimiterLimits};
    use crate::session_registry::SessionLedger;
    use duovault_domain::cloud_connection::{
        CloudConnectionPolicy, CloudConnectionSnapshot, CloudProvider,
        VerifiedCloudConnectAssertion,
    };
    use duovault_domain::ids::{
        AccountId, CloudConnectionId, CloudConnectionOperationId, DeviceId, EmailIdentityId,
        OAuthScopeBindingId, ProviderAccountRefId, StorageConnectionId,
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
        registry: AccountDeviceRegistry,
        closure: AccountClosure,
        email_change: AccountEmailChange,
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
            registry: AccountDeviceRegistry::create(owner, device, at(-1_000)),
            closure: AccountClosure::create(owner, at(-1_000)),
            email_change: AccountEmailChange::create(owner, EmailIdentityId::new(), at(-1_000)),
            cloud: cloud_for(owner, device),
        }
    }

    fn store() -> InMemoryDevStore {
        store_with_limits(32, 32, 32)
    }

    fn store_with_limits(ledgers: usize, spaces: usize, per_owner: usize) -> InMemoryDevStore {
        InMemoryDevStore::new(
            DevStoreLimits::new(ledgers, spaces, per_owner).unwrap(),
            SessionLedger::new(16).unwrap(),
        )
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
    fn ensure_presenter(store: &InMemoryDevStore, f: &Fx) {
        ensure_presenter_with_policy(store, f, 100);
    }

    fn ensure_presenter_with_policy(store: &InMemoryDevStore, f: &Fx, max_tracked: u64) {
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
            &f.registry,
            &f.closure,
            &f.email_change,
            &f.cloud,
        )
    }

    fn endpoint(store: &InMemoryDevStore) -> SpaceCreationEndpoint<'_> {
        SpaceCreationEndpoint::new(store, 300)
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
        let store = store();
        let f = fx();
        ensure_presenter(&store, &f);
        let ep = endpoint(&store);
        let first = intent();
        let outcome = ep
            .create_space(&scope(&f), assertion(&f, &first, 1), at(0))
            .unwrap();
        assert_eq!(outcome.space_id(), first.space_id);
        assert_eq!(outcome.fence(), 0);
        assert!(!outcome.is_already_created());
        match &outcome {
            SpaceCreationOutcome::Created {
                cloud_storage,
                audit_log,
                space_operation_ledger,
                fingerprint,
                ..
            } => {
                assert_eq!(cloud_storage.space_id(), first.space_id);
                assert_eq!(cloud_storage.owner(), f.owner);
                assert_eq!(audit_log.last_sequence(), 1);
                assert_eq!(space_operation_ledger.generation(), 3);
                assert_eq!(space_operation_ledger.last_sequence(), 2);
                assert_eq!(fingerprint.operation_id(), first.operation_id);
                assert_eq!(fingerprint.space_id(), first.space_id);
                assert_eq!(fingerprint.owner(), f.owner);
                assert_eq!(fingerprint.device_id(), f.device);
                assert_eq!(fingerprint.config(), fake_space_config_for_test());
                assert_eq!(fingerprint.delete_mode(), DeleteMode::Recovery24h);
                assert_eq!(fingerprint.audit_max_tracked_entries(), 100);
                assert_eq!(
                    fingerprint.storage_operation_id(),
                    first.storage_operation_id
                );
                assert_eq!(fingerprint.config_operation_id(), first.config_operation_id);
                assert_eq!(audit_log.space_id(), first.space_id);
                assert_eq!(space_operation_ledger.space_id(), first.space_id);
            }
            SpaceCreationOutcome::AlreadyCreated { .. } => panic!("expected Created"),
        }
        // Bundle dùng được qua endpoint lời mời: fence 0, phát hành được.
        let limiter = InviteIssueRateLimiter::new(InviteIssueRateLimiterLimits::new(4096).unwrap());
        let invite_ep = InviteEndpoint::new(&store, &limiter, 300);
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
        let store = store();
        let f = fx();
        ensure_presenter(&store, &f);
        let ep = endpoint(&store);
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
    fn exact_retry_via_record_account_operation_blocked_facade_still_acks() {
        // Mục genesis thật qua facade: ghi lại exact qua ghi sổ trần
        // không ack AlreadyApplied mà bị cổng family chặn
        // InvalidMatrix, fence sổ nguyên; ack duy nhất vẫn là
        // AlreadyCreated của facade.
        let store = store();
        let f = fx();
        ensure_presenter(&store, &f);
        let ep = endpoint(&store);
        let intent = intent();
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
        let store = store();
        let f = fx();
        ensure_presenter(&store, &f);
        let ep = endpoint(&store);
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
        let store = store();
        let f = fx();
        ensure_presenter(&store, &f);
        let ep = endpoint(&store);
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
        let store = store();
        let f = fx();
        ensure_presenter(&store, &f);
        let ep = endpoint(&store);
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

    #[test]
    fn authority_mismatch_generic_even_at_owned_limit() {
        let store = store();
        let f = fx();
        ensure_presenter(&store, &f);
        let ep = endpoint(&store);
        let first = intent();
        let _ = ep
            .create_space(&scope(&f), assertion(&f, &first, 1), at(0))
            .unwrap();
        // Thẩm quyền của tài khoản khác + đã chạm hạn mức: generic
        // thắng mã phân biệt (thứ tự domain).
        let other = fx();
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
            &other.registry,
            &f.closure,
            &f.email_change,
            &f.cloud,
        );
        assert_generic(ep.create_space(&scope(&f), bad, at(10)).unwrap_err());
    }

    #[test]
    fn capacity_generic_not_owned_limit_and_operation_unburned() {
        // Trần slot per-owner = 1 nhưng hạn mức plan = 2: capacity
        // generic che, không phải mã hạn mức.
        let store = store_with_limits(32, 32, 1);
        let f = fx();
        ensure_presenter(&store, &f);
        let ep = endpoint(&store);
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
        let store = store();
        let f = fx();
        ensure_presenter_with_policy(&store, &f, 1);
        let ep = endpoint(&store);
        let intent = intent();
        assert_generic(
            ep.create_space(&scope(&f), assertion(&f, &intent, 1), at(0))
                .unwrap_err(),
        );
    }

    #[test]
    fn concurrent_same_operation_one_created_one_already() {
        let store = std::sync::Arc::new(store());
        let f = std::sync::Arc::new(fx());
        ensure_presenter(&store, &f);
        let intent = std::sync::Arc::new(intent());
        let mut handles = Vec::new();
        for _ in 0..2 {
            let store = std::sync::Arc::clone(&store);
            let f = std::sync::Arc::clone(&f);
            let intent = std::sync::Arc::clone(&intent);
            handles.push(std::thread::spawn(move || {
                let ep = SpaceCreationEndpoint::new(&store, 300);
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
        let store = std::sync::Arc::new(store());
        let f = std::sync::Arc::new(fx());
        ensure_presenter(&store, &f);
        let mut handles = Vec::new();
        for _ in 0..2 {
            let store = std::sync::Arc::clone(&store);
            let f = std::sync::Arc::clone(&f);
            handles.push(std::thread::spawn(move || {
                let ep = SpaceCreationEndpoint::new(&store, 300);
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
        let store = store();
        let f = fx();
        ensure_presenter(&store, &f);
        let ep = endpoint(&store);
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
    fn stale_scope_at_owned_limit_generic_not_limit_code() {
        let store = store();
        let f = fx();
        ensure_presenter(&store, &f);
        let ep = endpoint(&store);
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
        let store = store();
        let f = fx();
        ensure_presenter(&store, &f);
        let ep = endpoint(&store);
        let intent = intent();
        let _ = ep
            .create_space(&scope(&f), assertion(&f, &intent, 1), at(0))
            .unwrap();
        // Phát hành lời mời tăng fence slot lên 1.
        let limiter = InviteIssueRateLimiter::new(InviteIssueRateLimiterLimits::new(4096).unwrap());
        let invite_ep = InviteEndpoint::new(&store, &limiter, 300);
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
}
