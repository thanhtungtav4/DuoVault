//! Endpoint layer fake cho sổ thiết bị: bind tài khoản theo phiên
//! [`AuthenticatedScope`], một `public_code` generic duy nhất.
//!
//! # Hợp đồng
//!
//! - [`DeviceRegistryEndpoint`] mượn [`DeviceRegistryBundleStore`]
//!   và trần tuổi scope do cấu hình server gắn lúc dựng (constructor
//!   tường minh, không `Default`, không hằng bịa: chưa có policy CTO
//!   chốt con số này, phân tầng trần theo độ nhạy cảm là quyết định
//!   policy sau). Sáu thao tác: `generation`, `begin_pending_device`,
//!   `cancel_pending_device`, `enroll_device`, `revoke_device`,
//!   `promote_primary`. Không HTTP/DTO/credential thật, không nối
//!   router/`main`/binary.
//! - Tài khoản đích **suy từ scope** (`scope.account_id()`), chữ ký
//!   không có tham số `AccountId` nào. Thứ tự cố định mọi thao tác:
//!   (1) `scope.require_fresh(server_now, max_scope_age_secs)` trước
//!   mọi lần gọi store, kể cả `generation`; (2) kiểm
//!   `server_snapshot.account_id == scope.account_id()`; (3) đúng
//!   một lần gọi store, truyền `scope.device_id()` làm thiết bị
//!   trình diện để store đối chiếu với sổ trong cùng critical
//!   section (sau CAS + derivation, trước kiểm tái dùng/domain):
//!   trình diện phải đúng actor/approver của bằng chứng, hoặc chủ
//!   thể ứng viên/đích khi bằng chứng không có actor — begin là
//!   ứng viên, cancel là actor hủy, enroll phê duyệt là máy chính
//!   phê duyệt (= thiết bị grant, `Active`), enroll khóa khôi
//!   phục là ứng viên, revoke là thiết bị grant (`Active`, khác
//!   đích), promote khôi phục sao lưu/exact-retry là đích
//!   (`Active`), promote chuyển trực tiếp là nguồn hoặc đích
//!   (`Active`). Trình diện là mục `Revoked` bị chối mọi thao
//!   tác kể cả exact-retry (không ack idempotent cho máy đã thu
//!   hồi); `generation` chỉ chối trình diện `Revoked`, máy
//!   `Active`/ứng viên pending/chưa có trong sổ đều đọc được
//!   (ứng viên cần CAS generation trước begin đầu tiên; đánh đổi:
//!   CAS counter đọc được bởi scope đã mint cho tài khoản đó).
//!   Không thao tác nào chấp nhận "bất kỳ máy `Active` nào".
//!   Cấm tự refresh `expected_generation`, cấm
//!   auto-retry khi CAS conflict (retry đốt assertion/grant theo
//!   giá trị và phá ngữ nghĩa `AlreadyApplied` chỉ nhận ở
//!   generation hiện tại sau thao tác).
//!   `expected_generation`/`operation_id`/đích thiết bị truyền qua
//!   vì là concurrency token/khóa idempotency/đích thao tác, không
//!   phải authority; domain kiểm đích thuộc sổ của chính scope.
//! - `server_now` chỉ từ đồng hồ server, không bao giờ từ request
//!   (fake không dựng clock trait: kỷ luật call-site).
//!   `server_snapshot` do tầng server cấp độc lập, cấm dựng từ
//!   `load_registry`/chép `primary_device_id` từ chính sổ (vô hiệu
//!   hóa hàng rào mismatch); lệch tài khoản là lỗi generic, không
//!   chạm store. Policy không nhận từ caller: wrapper dùng nội bộ
//!   trần cửa sổ khẳng định CTO
//!   [`AUTH_ASSERTION_WINDOW_SECS`] (300 giây, CTO-AUTH-01) — cho
//!   caller truyền policy là cho phép nới cửa sổ assertion.
//! - Assertion/evidence/grant truyền theo giá trị như store, cháy
//!   trên mọi đường kể cả scope stale và snapshot mismatch (kiểm
//!   tươi/mismatch xảy ra sau khi caller đã nộp bằng chứng): lỗi
//!   generic không có nghĩa bằng chứng còn dùng lại được, thử lại
//!   cần bằng chứng tươi mới.
//! - Mọi lỗi ánh xạ vào một [`DeviceRegistryEndpointError`] duy
//!   nhất, `public_code` đúng `device_registry.not_available`
//!   (khớp hằng contracts): scope stale, snapshot mismatch, trình diện lệch sổ và toàn
//!   bộ lỗi store (`NotFound`, `CasConflict`, `CapacityFull`,
//!   `UnsupportedLastOperationAxes`, `PendingIdAlreadyUsed`,
//!   `OperationIdAlreadyUsed`, `InvalidBundle`, `Poisoned`, domain
//!   reject) không phân biệt được từ ngoài. Không `source()` lộ
//!   lỗi trong, `Debug`/`Display` một nhãn che duy nhất, không ID/
//!   mốc thời gian. Ánh xạ HTTP/rate-limit thuộc lớp HTTP thật sau
//!   này và chỉ được dựa trên tín hiệu toàn cục, không theo trạng
//!   thái tài khoản; phần fake này không làm.
//! - Outcome trả nguyên của domain, không cắt effects, không tự
//!   thực thi effects trong wrapper. Outcome là nội bộ server:
//!   effects chứa `device_id`/`pending_id` nên không serialize ra
//!   client/DTO/log; caller thực thi đúng một lần sau swap thành
//!   công. `AlreadyApplied`/`AlreadyPending` không effects, không
//!   tăng generation.
//! - Genesis **không** thuộc wrapper này: trước tạo tài khoản
//!   không tồn tại scope hợp lệ, bọc genesis đòi mint scope giả
//!   cho tài khoản chưa có. Genesis giữ đường riêng trên store
//!   (`AccountCreationRequest` + hai khẳng định OTP/vault,
//!   `public_code` riêng `account.creation_not_available`).
//!   `load_registry` cũng loại: chưa có DTO danh sách thiết bị,
//!   trả aggregate qua biên endpoint là lộ toàn bộ sổ.
//! - Store methods `generation`/`load_registry`/begin/cancel/
//!   enroll/revoke/promote là `pub(crate)`: wrapper này là đường
//!   ngoài duy nhất tới chúng, không còn đường `account_id` trần
//!   cho crate ngoài. Genesis trên store vẫn `pub` (lý do trên).
//!
//! ```compile_fail
//! use duovault_app::device_registry_endpoint::DeviceRegistryEndpoint;
//! use duovault_domain::ids::AccountId;
//! fn raw_account(endpoint: &DeviceRegistryEndpoint<'_>, account: AccountId) {
//!     let _ = endpoint.generation(account, todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::device_registry_endpoint::DeviceRegistryEndpoint;
//! use duovault_domain::ids::AccountId;
//! fn raw_account_begin(endpoint: &DeviceRegistryEndpoint<'_>, account: AccountId) {
//!     let _ = endpoint.begin_pending_device(account, 1, todo!(), todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::device_registry_endpoint::DeviceRegistryEndpoint;
//! use duovault_domain::ids::AccountId;
//! fn raw_account_enroll(endpoint: &DeviceRegistryEndpoint<'_>, account: AccountId) {
//!     let _ = endpoint.enroll_device(account, 1, todo!(), todo!(), todo!(), todo!(), todo!());
//! }
//! ```
//!
//! # Giới hạn trung thực / residual G1
//!
//! - Fake/in-memory: mint scope là kỷ luật call-site, chưa xác
//!   thực thật (passkey/token); một thao tác một request, scope
//!   `&` dùng lại nhiều call trong tiến trình không bị kiểu ngăn;
//!   remint scope trong tiến trình qua getter công khai vẫn được.
//! - `session_id` **chưa** được kiểm: chưa có sổ phiên/thu hồi
//!   từng session/logout/hết hạn phiên ngoài trần tuổi scope,
//!   bind session↔account/device ngoài kỷ luật mint. Thu hồi
//!   thiết bị chặn cả sáu thao tác qua đối chiếu trình diện ở
//!   trên (khớp effect `InvalidateDeviceSessions`), nhưng session
//!   bị lộ khi máy còn `Active` thì chưa chặn được. Cấm diễn đạt
//!   "session đã kiểm" hay "thiết bị đã xác thực": mint scope vẫn
//!   là kỷ luật call-site. G1 thật: bản ghi phiên bind
//!   account+device+revoked/expires kiểm trong cùng transaction
//!   với đối chiếu trình diện, gồm lớp phiên tiền-enroll cho
//!   ứng viên (begin/enroll-recovery/cancel-ứng viên).
//! - `account_state`/`restriction`/`primary_device_id` trong
//!   snapshot fake là server-asserted; G1 thật suy từ hàng tài
//!   khoản trong cùng transaction/CAS. Timing side-channel,
//!   rate-limit, DoS trần store chưa xử lý. Không tick gate/nâng
//!   AC/khóa crypto, không phải bằng chứng G1/production.

use std::fmt;

use duovault_contracts::DEVICE_REGISTRY_NOT_AVAILABLE;
use duovault_domain::cto_policy::AUTH_ASSERTION_WINDOW_SECS;
use duovault_domain::device_registry::{
    DeviceRegistryOutcome, DeviceRegistryPolicy, DeviceRegistrySnapshot, EnrollmentEvidence,
    PendingDeviceOutcome, PromotionEvidence, VerifiedPendingDeviceCancellationAssertion,
    VerifiedPendingDeviceRequestAssertion,
};
use duovault_domain::ids::{DeviceId, DeviceOperationId};
use duovault_domain::invite::UnixSeconds;
use duovault_domain::sensitive_action::SensitiveActionGrant;

use crate::auth_scope::AuthenticatedScope;
use crate::device_registry_bundle::DeviceRegistryBundleStore;

/// Lỗi endpoint sổ thiết bị duy nhất: mọi nguyên nhân (scope
/// stale, snapshot mismatch, mọi lỗi store/domain) gộp vào một
/// biến thể không chứa chi tiết nào. Ra ngoài chỉ
/// [`Self::public_code`] generic; `Debug`/`Display` một nhãn che.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DeviceRegistryEndpointError;

impl DeviceRegistryEndpointError {
    /// Mã công khai generic duy nhất, khớp hằng contracts.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        DEVICE_REGISTRY_NOT_AVAILABLE
    }
}

impl fmt::Debug for DeviceRegistryEndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceRegistryEndpointError")
    }
}

impl fmt::Display for DeviceRegistryEndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("device registry not available")
    }
}

impl std::error::Error for DeviceRegistryEndpointError {}

/// Endpoint fake sổ thiết bị bind theo scope (hợp đồng ở doc
/// module). Mượn store, trần tuổi scope là cấu hình server.
pub struct DeviceRegistryEndpoint<'a> {
    store: &'a DeviceRegistryBundleStore,
    max_scope_age_secs: u64,
}

impl fmt::Debug for DeviceRegistryEndpoint<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceRegistryEndpoint(..)")
    }
}

impl<'a> DeviceRegistryEndpoint<'a> {
    /// Dựng endpoint với trần tuổi scope (giây) do cấu hình server
    /// chốt; không `Default`, không hằng trong module.
    #[must_use]
    pub const fn new(store: &'a DeviceRegistryBundleStore, max_scope_age_secs: u64) -> Self {
        Self {
            store,
            max_scope_age_secs,
        }
    }

    /// Policy nội bộ: trần cửa sổ khẳng định CTO, không nhận từ
    /// caller.
    const fn policy() -> DeviceRegistryPolicy {
        DeviceRegistryPolicy {
            max_assertion_window_secs: AUTH_ASSERTION_WINDOW_SECS,
        }
    }

    /// Cổng chung trước mọi lần gọi store: scope tươi rồi snapshot
    /// đúng tài khoản của scope. Mọi lệch là lỗi generic duy nhất.
    fn gate(
        &self,
        scope: &AuthenticatedScope,
        server_snapshot: Option<&DeviceRegistrySnapshot>,
        server_now: UnixSeconds,
    ) -> Result<(), DeviceRegistryEndpointError> {
        scope
            .require_fresh(server_now, self.max_scope_age_secs)
            .map_err(|_| DeviceRegistryEndpointError)?;
        if let Some(snapshot) = server_snapshot
            && snapshot.account_id != scope.account_id()
        {
            return Err(DeviceRegistryEndpointError);
        }
        Ok(())
    }

    /// `generation` sổ của chính tài khoản scope, cho giao thức
    /// CAS. Scope stale và chưa có sổ không phân biệt được.
    ///
    /// # Errors
    /// [`DeviceRegistryEndpointError`] generic duy nhất.
    pub fn generation(
        &self,
        scope: &AuthenticatedScope,
        server_now: UnixSeconds,
    ) -> Result<i64, DeviceRegistryEndpointError> {
        self.gate(scope, None, server_now)?;
        self.store
            .generation(scope.account_id(), scope.device_id())
            .map_err(|_| DeviceRegistryEndpointError)
    }

    /// Begin pending cho tài khoản của scope. Assertion cháy theo
    /// giá trị trên mọi đường kể cả scope stale/snapshot mismatch.
    ///
    /// # Errors
    /// [`DeviceRegistryEndpointError`] generic duy nhất.
    pub fn begin_pending_device(
        &self,
        scope: &AuthenticatedScope,
        expected_generation: i64,
        server_snapshot: &DeviceRegistrySnapshot,
        assertion: VerifiedPendingDeviceRequestAssertion,
        server_now: UnixSeconds,
    ) -> Result<PendingDeviceOutcome, DeviceRegistryEndpointError> {
        self.gate(scope, Some(server_snapshot), server_now)?;
        self.store
            .begin_pending_device(
                scope.account_id(),
                scope.device_id(),
                expected_generation,
                server_snapshot,
                assertion,
                Self::policy(),
                server_now,
            )
            .map_err(|_| DeviceRegistryEndpointError)
    }

    /// Hủy pending của tài khoản scope. Assertion cháy theo giá
    /// trị trên mọi đường.
    ///
    /// # Errors
    /// [`DeviceRegistryEndpointError`] generic duy nhất.
    pub fn cancel_pending_device(
        &self,
        scope: &AuthenticatedScope,
        expected_generation: i64,
        server_snapshot: &DeviceRegistrySnapshot,
        assertion: VerifiedPendingDeviceCancellationAssertion,
        server_now: UnixSeconds,
    ) -> Result<PendingDeviceOutcome, DeviceRegistryEndpointError> {
        self.gate(scope, Some(server_snapshot), server_now)?;
        self.store
            .cancel_pending_device(
                scope.account_id(),
                scope.device_id(),
                expected_generation,
                server_snapshot,
                assertion,
                Self::policy(),
                server_now,
            )
            .map_err(|_| DeviceRegistryEndpointError)
    }

    /// Enroll ứng viên vào sổ của tài khoản scope. Evidence cháy
    /// theo giá trị trên mọi đường.
    ///
    /// # Errors
    /// [`DeviceRegistryEndpointError`] generic duy nhất.
    #[allow(clippy::too_many_arguments)]
    pub fn enroll_device(
        &self,
        scope: &AuthenticatedScope,
        expected_generation: i64,
        operation_id: DeviceOperationId,
        candidate_device_id: DeviceId,
        server_snapshot: &DeviceRegistrySnapshot,
        evidence: EnrollmentEvidence,
        server_now: UnixSeconds,
    ) -> Result<DeviceRegistryOutcome, DeviceRegistryEndpointError> {
        self.gate(scope, Some(server_snapshot), server_now)?;
        self.store
            .enroll_device(
                scope.account_id(),
                scope.device_id(),
                expected_generation,
                operation_id,
                candidate_device_id,
                server_snapshot,
                evidence,
                Self::policy(),
                server_now,
            )
            .map_err(|_| DeviceRegistryEndpointError)
    }

    /// Thu hồi thiết bị trong sổ của tài khoản scope. Grant cháy
    /// theo giá trị trên mọi đường.
    ///
    /// # Errors
    /// [`DeviceRegistryEndpointError`] generic duy nhất.
    #[allow(clippy::too_many_arguments)]
    pub fn revoke_device(
        &self,
        scope: &AuthenticatedScope,
        expected_generation: i64,
        operation_id: DeviceOperationId,
        target_device_id: DeviceId,
        server_snapshot: &DeviceRegistrySnapshot,
        grant: SensitiveActionGrant,
        server_now: UnixSeconds,
    ) -> Result<DeviceRegistryOutcome, DeviceRegistryEndpointError> {
        self.gate(scope, Some(server_snapshot), server_now)?;
        self.store
            .revoke_device(
                scope.account_id(),
                scope.device_id(),
                expected_generation,
                operation_id,
                target_device_id,
                server_snapshot,
                grant,
                Self::policy(),
                server_now,
            )
            .map_err(|_| DeviceRegistryEndpointError)
    }

    /// Promote thiết bị đích trong sổ của tài khoản scope.
    /// Evidence cháy theo giá trị trên mọi đường.
    ///
    /// # Errors
    /// [`DeviceRegistryEndpointError`] generic duy nhất.
    #[allow(clippy::too_many_arguments)]
    pub fn promote_primary(
        &self,
        scope: &AuthenticatedScope,
        expected_generation: i64,
        operation_id: DeviceOperationId,
        destination_device_id: DeviceId,
        server_snapshot: &DeviceRegistrySnapshot,
        evidence: PromotionEvidence,
        server_now: UnixSeconds,
    ) -> Result<DeviceRegistryOutcome, DeviceRegistryEndpointError> {
        self.gate(scope, Some(server_snapshot), server_now)?;
        self.store
            .promote_primary(
                scope.account_id(),
                scope.device_id(),
                expected_generation,
                operation_id,
                destination_device_id,
                server_snapshot,
                evidence,
                Self::policy(),
                server_now,
            )
            .map_err(|_| DeviceRegistryEndpointError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth_scope::AuthSessionId;
    use crate::device_registry_bundle::DeviceRegistryBundleStoreLimits;
    use duovault_domain::account_audit_log::AccountAuditLogPolicy;
    use duovault_domain::account_creation::{
        AccountCreationPolicy, AccountCreationRequest, RecoverySetup,
        VerifiedAccountEmailOtpAssertion, VerifiedVaultGenesisAssertion,
    };
    use duovault_domain::device_directive::DeviceDirectivePolicy;
    use duovault_domain::device_registry::{
        PendingDeviceBinding, PrimaryTransferPath, VerifiedBackupRestorePromotionAssertion,
        VerifiedPendingDeviceCancellationAssertion, VerifiedPendingDeviceRequestAssertion,
        VerifiedPrimaryDeviceApprovalAssertion, VerifiedRecoveryKeyEnrollmentAssertion,
        VerifiedVaultReceiptAssertion,
    };
    use duovault_domain::email_change::EmailIdentityAvailability;
    use duovault_domain::ids::{
        AccountCreationOperationId, AccountId, EmailIdentityId, PendingDeviceEnrollmentId,
        SensitiveOperationId, VaultBackupOperationId, VaultSnapshotId, VaultTransferId,
        VaultTransferOperationId,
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
    use duovault_domain::vault_transfer::{
        OtherActiveVaultTransfer, VaultTransfer, VaultTransferChannel, VaultTransferOutcome,
        VaultTransferPolicy, VaultTransferSnapshot, VerifiedVaultPairingAssertion,
        VerifiedVaultReceiptIntegrityAssertion,
    };
    use uuid::Uuid;

    const T0: i64 = 1_700_000_000;
    const MAX_AGE: u64 = 60;

    fn at(offset: i64) -> UnixSeconds {
        UnixSeconds::new(T0 + offset)
    }

    #[derive(Clone, Copy)]
    struct Fx {
        account: AccountId,
        primary: DeviceId,
        secondary: DeviceId,
    }

    fn fx() -> Fx {
        Fx {
            account: AccountId::new(),
            primary: DeviceId::new(),
            secondary: DeviceId::new(),
        }
    }

    fn store() -> DeviceRegistryBundleStore {
        DeviceRegistryBundleStore::new(DeviceRegistryBundleStoreLimits {
            max_bundles: 8,
            max_entries_per_bundle: 32,
            max_refs_per_bundle: 64,
            max_operation_refs_per_bundle: 64,
        })
        .unwrap()
    }

    fn genesis(store: &DeviceRegistryBundleStore, f: &Fx) {
        let operation = AccountCreationOperationId::new();
        let email = EmailIdentityId::new();
        let request = AccountCreationRequest {
            operation_id: operation,
            account_id: f.account,
            email_identity: email,
            device_id: f.primary,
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
            f.account,
            operation,
            email,
            at(-60),
            at(240),
        );
        let vault = VerifiedVaultGenesisAssertion::from_server_verification(
            f.account,
            operation,
            f.primary,
            RecoverySetup::File,
            at(-60),
            at(240),
        );
        assert_eq!(
            store
                .create_genesis_registry(request, otp, vault)
                .unwrap()
                .generation(),
            1
        );
    }

    fn scope(f: &Fx, verified_offset: i64) -> AuthenticatedScope {
        scope_as(f, f.primary, verified_offset)
    }

    fn scope_as(f: &Fx, device: DeviceId, verified_offset: i64) -> AuthenticatedScope {
        AuthenticatedScope::from_server_verification(
            f.account,
            device,
            AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap(),
            at(verified_offset),
        )
    }

    fn snapshot(f: &Fx) -> DeviceRegistrySnapshot {
        DeviceRegistrySnapshot {
            account_id: f.account,
            account_state: AccountState::Active,
            restriction: AccountRestriction::None,
            primary_device_id: f.primary,
        }
    }

    fn binding() -> PendingDeviceBinding {
        PendingDeviceBinding {
            fingerprint_digest: [7; 32],
            platform_digest: [9; 32],
            digest_version: 1,
        }
    }

    fn begin_assertion(
        f: &Fx,
        pending_id: PendingDeviceEnrollmentId,
        candidate: DeviceId,
        now_offset: i64,
    ) -> VerifiedPendingDeviceRequestAssertion {
        VerifiedPendingDeviceRequestAssertion::from_server_verification(
            f.account,
            pending_id,
            candidate,
            binding(),
            at(now_offset - 10),
            at(now_offset + 100),
        )
    }

    fn recovery_evidence(
        f: &Fx,
        operation: DeviceOperationId,
        candidate: DeviceId,
        pending_id: PendingDeviceEnrollmentId,
        now_offset: i64,
    ) -> EnrollmentEvidence {
        EnrollmentEvidence::RecoveryKey(
            VerifiedRecoveryKeyEnrollmentAssertion::from_server_verification(
                f.account,
                operation,
                candidate,
                pending_id,
                binding(),
                at(now_offset - 10),
                at(now_offset + 100),
            ),
        )
    }

    fn approval_evidence(
        f: &Fx,
        operation: DeviceOperationId,
        candidate: DeviceId,
        pending_id: PendingDeviceEnrollmentId,
        now_offset: i64,
    ) -> EnrollmentEvidence {
        let grant = authorize_sensitive_action(
            SensitiveActionContext {
                account_id: f.account,
                account_state: AccountState::Active,
                device_id: Some(f.primary),
                device_trust: DeviceTrustState::TrustedPrimary,
                session_authentication: SessionAuthentication::TrustedDevice,
                restriction: AccountRestriction::None,
            },
            SensitiveAction::AddDevice {
                new_device: candidate,
            },
            Some(
                VerifiedReauthentication::from_server_verification_with_binding(
                    f.account,
                    Some(f.primary),
                    SensitiveOperationId::from_uuid(operation.as_uuid()).unwrap(),
                    SensitiveAction::AddDevice {
                        new_device: candidate,
                    },
                    ReauthenticationMethod::VaultPassword,
                    at(now_offset - 10),
                    at(now_offset + 100),
                    SensitiveGrantBinding {
                        param_digest: [1; 32],
                        fence_digest: [2; 32],
                        audience_digest: [3; 32],
                        digest_version: 1,
                    },
                ),
            ),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            at(now_offset),
        )
        .unwrap();
        EnrollmentEvidence::PrimaryDeviceApproval {
            assertion: VerifiedPrimaryDeviceApprovalAssertion::from_server_verification(
                f.account,
                operation,
                f.primary,
                candidate,
                pending_id,
                binding(),
                at(now_offset - 10),
                at(now_offset + 100),
            ),
            grant,
        }
    }

    fn backup_promotion_evidence(
        f: &Fx,
        operation: DeviceOperationId,
        now_offset: i64,
    ) -> PromotionEvidence {
        let snapshot_id = VaultSnapshotId::new();
        let begin_op = VaultBackupOperationId::new();
        let complete_op = VaultBackupOperationId::new();
        PromotionEvidence::BackupRestore {
            assertion: VerifiedBackupRestorePromotionAssertion::from_server_verification(
                f.account,
                operation,
                f.secondary,
                snapshot_id,
                1,
                ReauthenticationMethod::RecoveryKey,
                begin_op,
                complete_op,
                [5; 32],
                1,
                false,
                false,
                at(now_offset - 10),
                at(now_offset + 100),
            ),
            receipt: VerifiedVaultReceiptAssertion::from_server_verification(
                f.account,
                operation,
                PrimaryTransferPath::BackupRestore,
                f.primary,
                f.secondary,
                snapshot_id,
                Some(1),
                Some(ReauthenticationMethod::RecoveryKey),
                Some(begin_op),
                Some(complete_op),
                Some([5; 32]),
                Some(at(now_offset - 40)),
                Some(1),
                Some(false),
                Some(false),
                at(now_offset - 10),
                at(now_offset + 100),
            ),
        }
    }

    fn transfer_grant(
        f: &Fx,
        actor: DeviceId,
        action: SensitiveAction,
        operation: VaultTransferOperationId,
        now_offset: i64,
    ) -> SensitiveActionGrant {
        authorize_sensitive_action(
            SensitiveActionContext {
                account_id: f.account,
                account_state: AccountState::Active,
                device_id: Some(actor),
                device_trust: if actor == f.primary {
                    DeviceTrustState::TrustedPrimary
                } else {
                    DeviceTrustState::TrustedSecondary
                },
                session_authentication: SessionAuthentication::TrustedDevice,
                restriction: AccountRestriction::None,
            },
            action,
            Some(
                VerifiedReauthentication::from_server_verification_with_binding(
                    f.account,
                    Some(actor),
                    SensitiveOperationId::from_uuid(operation.as_uuid()).unwrap(),
                    action,
                    ReauthenticationMethod::VaultPassword,
                    at(now_offset),
                    at(now_offset + 300),
                    SensitiveGrantBinding {
                        param_digest: [1; 32],
                        fence_digest: [2; 32],
                        audience_digest: [3; 32],
                        digest_version: 1,
                    },
                ),
            ),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            at(now_offset),
        )
        .unwrap()
    }

    /// Token hoàn tất chuyển trực tiếp primary -> secondary mint
    /// qua aggregate vault_transfer thật (fake), effectuate tại
    /// `now_offset + 60`.
    fn direct_promotion_evidence(f: &Fx, now_offset: i64) -> PromotionEvidence {
        let transfer_id = VaultTransferId::new();
        let create_operation = VaultTransferOperationId::new();
        let vault_snapshot = VaultSnapshotId::new();
        let policy = VaultTransferPolicy {
            max_evidence_window_secs: 300,
            pairing_ttl_secs: 900,
            relay_session_ttl_secs: 900,
            store_forward_retention_secs: 3_600,
            received_verified_ttl_secs: 3_600,
            promote_cancellation_window_secs: 60,
        };
        let snapshot = |actor: Option<DeviceId>, other: OtherActiveVaultTransfer| {
            VaultTransferSnapshot::new(
                f.account,
                AccountState::Active,
                AccountRestriction::None,
                f.primary,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedSecondary,
                actor,
                match actor {
                    Some(device) if device == f.primary => DeviceTrustState::TrustedPrimary,
                    Some(_) => DeviceTrustState::TrustedSecondary,
                    None => DeviceTrustState::Untrusted,
                },
                other,
            )
        };
        let mut transfer = VaultTransfer::create(
            transfer_id,
            create_operation,
            transfer_grant(
                f,
                f.primary,
                SensitiveAction::TransferVault {
                    destination_device: f.secondary,
                },
                create_operation,
                now_offset,
            ),
            VerifiedVaultPairingAssertion::from_server_verification(
                f.account,
                transfer_id,
                create_operation,
                f.primary,
                f.secondary,
                VaultTransferChannel::Local,
                vault_snapshot,
                100,
                100,
                [9; 32],
                false,
                false,
                at(now_offset),
                at(now_offset + 300),
            ),
            &snapshot(Some(f.primary), OtherActiveVaultTransfer::None),
            policy,
            at(now_offset),
        )
        .unwrap()
        .transfer;
        let snap = snapshot(Some(f.primary), OtherActiveVaultTransfer::ThisTransfer);
        transfer
            .begin_transfer(
                VaultTransferOperationId::new(),
                &snap,
                policy,
                at(now_offset),
            )
            .unwrap();
        transfer
            .report_progress(
                VaultTransferOperationId::new(),
                &snap,
                100,
                policy,
                at(now_offset),
            )
            .unwrap();
        let confirm_operation = VaultTransferOperationId::new();
        let snap = snapshot(Some(f.secondary), OtherActiveVaultTransfer::ThisTransfer);
        transfer
            .confirm_receipt(
                confirm_operation,
                VerifiedVaultReceiptIntegrityAssertion::from_server_verification(
                    f.account,
                    transfer_id,
                    confirm_operation,
                    f.secondary,
                    vault_snapshot,
                    100,
                    at(now_offset),
                    at(now_offset + 300),
                ),
                &snap,
                policy,
                at(now_offset),
            )
            .unwrap();
        let initiate_operation = VaultTransferOperationId::new();
        transfer
            .initiate_promotion(
                initiate_operation,
                transfer_grant(
                    f,
                    f.secondary,
                    SensitiveAction::PromoteVaultTransfer {
                        destination_device: f.secondary,
                    },
                    initiate_operation,
                    now_offset,
                ),
                &snap,
                policy,
                at(now_offset),
            )
            .unwrap();
        match transfer
            .effectuate_promotion(
                VaultTransferOperationId::new(),
                &snapshot(None, OtherActiveVaultTransfer::ThisTransfer),
                policy,
                at(now_offset + 60),
            )
            .unwrap_or_else(|e| panic!("effectuate: {e:?}"))
        {
            VaultTransferOutcome::PromoteReady { completion, .. } => {
                PromotionEvidence::CompletedDirectTransfer { completion }
            }
            _ => panic!("effectuate phải mint completion token"),
        }
    }

    fn revoke_grant(
        f: &Fx,
        operation: DeviceOperationId,
        actor: DeviceId,
        target: DeviceId,
        now_offset: i64,
    ) -> SensitiveActionGrant {
        authorize_sensitive_action(
            SensitiveActionContext {
                account_id: f.account,
                account_state: AccountState::Active,
                device_id: Some(actor),
                device_trust: if actor == f.primary {
                    DeviceTrustState::TrustedPrimary
                } else {
                    DeviceTrustState::TrustedSecondary
                },
                session_authentication: SessionAuthentication::TrustedDevice,
                restriction: AccountRestriction::None,
            },
            SensitiveAction::RevokeDevice {
                target_device: target,
            },
            Some(
                VerifiedReauthentication::from_server_verification_with_binding(
                    f.account,
                    Some(actor),
                    SensitiveOperationId::from_uuid(operation.as_uuid()).unwrap(),
                    SensitiveAction::RevokeDevice {
                        target_device: target,
                    },
                    ReauthenticationMethod::RecoveryKey,
                    at(now_offset - 10),
                    at(now_offset + 100),
                    SensitiveGrantBinding {
                        param_digest: [1; 32],
                        fence_digest: [2; 32],
                        audience_digest: [3; 32],
                        digest_version: 1,
                    },
                ),
            ),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            at(now_offset),
        )
        .unwrap()
    }

    fn assert_generic(error: DeviceRegistryEndpointError, f: &Fx) {
        assert_eq!(error, DeviceRegistryEndpointError);
        assert_eq!(error.public_code(), "device_registry.not_available");
        assert_eq!(format!("{error:?}"), "DeviceRegistryEndpointError");
        assert_eq!(error.to_string(), "device registry not available");
        for rendered in [format!("{error:?}"), error.to_string()] {
            assert!(!rendered.contains(&f.account.to_string()));
            assert!(!rendered.contains(&f.primary.to_string()));
            assert!(!rendered.contains(&T0.to_string()));
        }
        assert!(std::error::Error::source(&error).is_none());
    }

    #[test]
    fn happy_path_all_mutations_and_generation_through_wrapper() {
        let f = fx();
        let store = store();
        genesis(&store, &f);
        let endpoint = DeviceRegistryEndpoint::new(&store, MAX_AGE);
        let snap = snapshot(&f);

        assert_eq!(endpoint.generation(&scope(&f, 0), at(0)).unwrap(), 1);

        // begin -> cancel
        let pending_id = PendingDeviceEnrollmentId::new();
        let outcome = endpoint
            .begin_pending_device(
                &scope_as(&f, f.secondary, 100),
                1,
                &snap,
                begin_assertion(&f, pending_id, f.secondary, 100),
                at(100),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            PendingDeviceOutcome::PendingCreated { .. }
        ));
        let outcome = endpoint
            .cancel_pending_device(
                &scope(&f, 150),
                2,
                &snap,
                VerifiedPendingDeviceCancellationAssertion::from_server_verification(
                    f.account,
                    pending_id,
                    f.primary,
                    at(140),
                    at(250),
                ),
                at(150),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            PendingDeviceOutcome::PendingCancelled { .. }
        ));
        assert_eq!(endpoint.generation(&scope(&f, 150), at(150)).unwrap(), 3);

        // begin lại -> enroll recovery
        let pending_id = PendingDeviceEnrollmentId::new();
        endpoint
            .begin_pending_device(
                &scope_as(&f, f.secondary, 200),
                3,
                &snap,
                begin_assertion(&f, pending_id, f.secondary, 200),
                at(200),
            )
            .unwrap();
        let enroll_op = DeviceOperationId::new();
        let outcome = endpoint
            .enroll_device(
                &scope_as(&f, f.secondary, 250),
                4,
                enroll_op,
                f.secondary,
                &snap,
                recovery_evidence(&f, enroll_op, f.secondary, pending_id, 250),
                at(250),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Enrolled { .. }));
        // Exact-retry generation hiện tại: AlreadyApplied, không tăng.
        let outcome = endpoint
            .enroll_device(
                &scope_as(&f, f.secondary, 260),
                5,
                enroll_op,
                f.secondary,
                &snap,
                recovery_evidence(&f, enroll_op, f.secondary, pending_id, 260),
                at(260),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::AlreadyApplied));
        assert_eq!(endpoint.generation(&scope(&f, 260), at(260)).unwrap(), 5);
        // Retry generation cũ: generic, không auto-refresh.
        assert_generic(
            endpoint
                .enroll_device(
                    &scope_as(&f, f.secondary, 270),
                    4,
                    enroll_op,
                    f.secondary,
                    &snap,
                    recovery_evidence(&f, enroll_op, f.secondary, pending_id, 270),
                    at(270),
                )
                .unwrap_err(),
            &f,
        );

        // revoke máy chính bằng máy phụ + khóa khôi phục
        let revoke_op = DeviceOperationId::new();
        let outcome = endpoint
            .revoke_device(
                &scope_as(&f, f.secondary, 300),
                5,
                revoke_op,
                f.primary,
                &snap,
                revoke_grant(&f, revoke_op, f.secondary, f.primary, 300),
                at(300),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Revoked { .. }));

        // promote backup-restore máy phụ
        let promote_op = DeviceOperationId::new();
        let snapshot_id = VaultSnapshotId::new();
        let begin_op = VaultBackupOperationId::new();
        let complete_op = VaultBackupOperationId::new();
        let receipt = VerifiedVaultReceiptAssertion::from_server_verification(
            f.account,
            promote_op,
            PrimaryTransferPath::BackupRestore,
            f.primary,
            f.secondary,
            snapshot_id,
            Some(1),
            Some(ReauthenticationMethod::RecoveryKey),
            Some(begin_op),
            Some(complete_op),
            Some([5; 32]),
            Some(at(310)),
            Some(1),
            Some(false),
            Some(false),
            at(340),
            at(450),
        );
        let assertion = VerifiedBackupRestorePromotionAssertion::from_server_verification(
            f.account,
            promote_op,
            f.secondary,
            snapshot_id,
            1,
            ReauthenticationMethod::RecoveryKey,
            begin_op,
            complete_op,
            [5; 32],
            1,
            false,
            false,
            at(340),
            at(450),
        );
        let outcome = endpoint
            .promote_primary(
                &scope_as(&f, f.secondary, 350),
                6,
                promote_op,
                f.secondary,
                &snap,
                PromotionEvidence::BackupRestore { assertion, receipt },
                at(350),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Promoted { .. }));
        assert_eq!(
            endpoint
                .generation(&scope_as(&f, f.secondary, 350), at(350))
                .unwrap(),
            7
        );
    }

    #[test]
    fn stale_scope_boundary_future_and_snapshot_mismatch_generic_no_touch() {
        let f = fx();
        let store = store();
        genesis(&store, &f);
        let endpoint = DeviceRegistryEndpoint::new(&store, MAX_AGE);
        let snap = snapshot(&f);

        // Đúng biên age == max qua; max + 1 generic.
        assert_eq!(endpoint.generation(&scope(&f, 0), at(60)).unwrap(), 1);
        assert_generic(endpoint.generation(&scope(&f, 0), at(61)).unwrap_err(), &f);
        // verified_at ở tương lai generic.
        assert_generic(
            endpoint.generation(&scope(&f, 100), at(50)).unwrap_err(),
            &f,
        );

        // Stale begin: generic, generation không đổi, assertion cháy
        // (phải mint assertion mới + scope tươi mới qua).
        let pending_id = PendingDeviceEnrollmentId::new();
        assert_generic(
            endpoint
                .begin_pending_device(
                    &scope_as(&f, f.secondary, 0),
                    1,
                    &snap,
                    begin_assertion(&f, pending_id, f.secondary, 100),
                    at(100),
                )
                .unwrap_err(),
            &f,
        );
        assert_eq!(endpoint.generation(&scope(&f, 100), at(100)).unwrap(), 1);
        endpoint
            .begin_pending_device(
                &scope_as(&f, f.secondary, 100),
                1,
                &snap,
                begin_assertion(&f, pending_id, f.secondary, 100),
                at(100),
            )
            .unwrap();
        assert_eq!(endpoint.generation(&scope(&f, 100), at(100)).unwrap(), 2);

        // Snapshot tài khoản khác scope: generic, store không đổi.
        let other = fx();
        let other_snap = snapshot(&other);
        assert_generic(
            endpoint
                .cancel_pending_device(
                    &scope(&f, 150),
                    2,
                    &other_snap,
                    VerifiedPendingDeviceCancellationAssertion::from_server_verification(
                        f.account,
                        pending_id,
                        f.primary,
                        at(140),
                        at(250),
                    ),
                    at(150),
                )
                .unwrap_err(),
            &f,
        );
        assert_eq!(endpoint.generation(&scope(&f, 150), at(150)).unwrap(), 2);

        // Snapshot đúng account nhưng primary lệch sổ: generic.
        let mut wrong_primary = snap;
        wrong_primary.primary_device_id = f.secondary;
        assert_generic(
            endpoint
                .cancel_pending_device(
                    &scope(&f, 150),
                    2,
                    &wrong_primary,
                    VerifiedPendingDeviceCancellationAssertion::from_server_verification(
                        f.account,
                        pending_id,
                        f.primary,
                        at(140),
                        at(250),
                    ),
                    at(150),
                )
                .unwrap_err(),
            &f,
        );
        assert_eq!(endpoint.generation(&scope(&f, 150), at(150)).unwrap(), 2);
    }

    #[test]
    fn cross_account_and_generic_matrix_indistinguishable() {
        let a = fx();
        let b = fx();
        let store = store();
        genesis(&store, &a);
        genesis(&store, &b);
        let endpoint = DeviceRegistryEndpoint::new(&store, MAX_AGE);
        let snap_a = snapshot(&a);

        // Scope A + assertion của B (snapshot A): generic, cả hai sổ
        // không đổi.
        assert_generic(
            endpoint
                .begin_pending_device(
                    &scope(&a, 100),
                    1,
                    &snap_a,
                    begin_assertion(&b, PendingDeviceEnrollmentId::new(), b.secondary, 100),
                    at(100),
                )
                .unwrap_err(),
            &a,
        );
        // Scope A + đích thiết bị của B khi revoke: generic như
        // thiết bị không tồn tại.
        let op = DeviceOperationId::new();
        assert_generic(
            endpoint
                .revoke_device(
                    &scope(&a, 100),
                    1,
                    op,
                    b.primary,
                    &snap_a,
                    revoke_grant(&a, op, a.primary, b.primary, 100),
                    at(100),
                )
                .unwrap_err(),
            &a,
        );
        // NotFound (scope tài khoản chưa genesis) vs CasConflict vs
        // domain reject: cùng một lỗi generic.
        let ghost = fx();
        assert_generic(
            endpoint.generation(&scope(&ghost, 0), at(0)).unwrap_err(),
            &ghost,
        );
        assert_generic(
            endpoint
                .begin_pending_device(
                    &scope_as(&a, a.secondary, 100),
                    99,
                    &snap_a,
                    begin_assertion(&a, PendingDeviceEnrollmentId::new(), a.secondary, 100),
                    at(100),
                )
                .unwrap_err(),
            &a,
        );
        assert_eq!(endpoint.generation(&scope(&a, 100), at(100)).unwrap(), 1);
        assert_eq!(endpoint.generation(&scope(&b, 100), at(100)).unwrap(), 1);
    }

    #[test]
    fn scope_device_mismatch_generic_no_burn_and_revoked_presenter_blocked() {
        let f = fx();
        let store = store();
        genesis(&store, &f);
        let endpoint = DeviceRegistryEndpoint::new(&store, MAX_AGE);
        let snap = snapshot(&f);
        let unknown = DeviceId::new();

        // generation: máy chưa có trong sổ (ứng viên tương lai) và
        // ứng viên pending đọc được; chỉ máy Revoked bị chối (dưới).
        assert_eq!(
            endpoint
                .generation(&scope_as(&f, unknown, 0), at(0))
                .unwrap(),
            1
        );

        // Begin trình diện sai (máy chính thay ứng viên): generic,
        // pending_id không cháy — ứng viên trình đúng cùng id qua.
        let pending_id = PendingDeviceEnrollmentId::new();
        assert_generic(
            endpoint
                .begin_pending_device(
                    &scope(&f, 100),
                    1,
                    &snap,
                    begin_assertion(&f, pending_id, f.secondary, 100),
                    at(100),
                )
                .unwrap_err(),
            &f,
        );
        assert_eq!(endpoint.generation(&scope(&f, 100), at(100)).unwrap(), 1);
        endpoint
            .begin_pending_device(
                &scope_as(&f, f.secondary, 100),
                1,
                &snap,
                begin_assertion(&f, pending_id, f.secondary, 100),
                at(100),
            )
            .unwrap();
        // Exact-retry begin đúng ứng viên: AlreadyPending.
        let outcome = endpoint
            .begin_pending_device(
                &scope_as(&f, f.secondary, 110),
                2,
                &snap,
                begin_assertion(&f, pending_id, f.secondary, 110),
                at(110),
            )
            .unwrap();
        assert!(matches!(outcome, PendingDeviceOutcome::AlreadyPending));

        // Cancel actor máy chính nhưng trình diện ứng viên: generic;
        // trình diện đúng máy chính qua, retry exact cũng vậy.
        let cancel = |offset: i64| {
            VerifiedPendingDeviceCancellationAssertion::from_server_verification(
                f.account,
                pending_id,
                f.primary,
                at(offset - 10),
                at(offset + 100),
            )
        };
        assert_generic(
            endpoint
                .cancel_pending_device(
                    &scope_as(&f, f.secondary, 150),
                    2,
                    &snap,
                    cancel(150),
                    at(150),
                )
                .unwrap_err(),
            &f,
        );
        endpoint
            .cancel_pending_device(&scope(&f, 150), 2, &snap, cancel(150), at(150))
            .unwrap();
        let outcome = endpoint
            .cancel_pending_device(&scope(&f, 160), 3, &snap, cancel(160), at(160))
            .unwrap();
        assert!(matches!(outcome, PendingDeviceOutcome::AlreadyApplied));

        // Begin lại, enroll phê duyệt trình diện ứng viên: generic,
        // operation_id không cháy; trình diện approver qua.
        let pending_id = PendingDeviceEnrollmentId::new();
        endpoint
            .begin_pending_device(
                &scope_as(&f, f.secondary, 200),
                3,
                &snap,
                begin_assertion(&f, pending_id, f.secondary, 200),
                at(200),
            )
            .unwrap();
        let enroll_op = DeviceOperationId::new();
        assert_generic(
            endpoint
                .enroll_device(
                    &scope_as(&f, f.secondary, 250),
                    4,
                    enroll_op,
                    f.secondary,
                    &snap,
                    approval_evidence(&f, enroll_op, f.secondary, pending_id, 250),
                    at(250),
                )
                .unwrap_err(),
            &f,
        );
        endpoint
            .enroll_device(
                &scope(&f, 250),
                4,
                enroll_op,
                f.secondary,
                &snap,
                approval_evidence(&f, enroll_op, f.secondary, pending_id, 250),
                at(250),
            )
            .unwrap();

        // Revoke máy chính: trình diện đích (máy chính) generic,
        // trình diện actor máy phụ qua cùng operation_id.
        let revoke_op = DeviceOperationId::new();
        assert_generic(
            endpoint
                .revoke_device(
                    &scope(&f, 300),
                    5,
                    revoke_op,
                    f.primary,
                    &snap,
                    revoke_grant(&f, revoke_op, f.secondary, f.primary, 300),
                    at(300),
                )
                .unwrap_err(),
            &f,
        );
        endpoint
            .revoke_device(
                &scope_as(&f, f.secondary, 300),
                5,
                revoke_op,
                f.primary,
                &snap,
                revoke_grant(&f, revoke_op, f.secondary, f.primary, 300),
                at(300),
            )
            .unwrap();
        // Máy chính đã Revoked: generation và mọi trình diện của
        // nó generic; actor còn Active retry exact nhận ack.
        assert_generic(
            endpoint.generation(&scope(&f, 310), at(310)).unwrap_err(),
            &f,
        );
        let outcome = endpoint
            .revoke_device(
                &scope_as(&f, f.secondary, 310),
                6,
                revoke_op,
                f.primary,
                &snap,
                revoke_grant(&f, revoke_op, f.secondary, f.primary, 310),
                at(310),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::AlreadyApplied));

        // Promote khôi phục: trình diện nguồn đã Revoked generic,
        // trình diện đích qua cùng operation_id.
        let promote_op = DeviceOperationId::new();
        assert_generic(
            endpoint
                .promote_primary(
                    &scope(&f, 350),
                    6,
                    promote_op,
                    f.secondary,
                    &snap,
                    backup_promotion_evidence(&f, promote_op, 350),
                    at(350),
                )
                .unwrap_err(),
            &f,
        );
        endpoint
            .promote_primary(
                &scope_as(&f, f.secondary, 350),
                6,
                promote_op,
                f.secondary,
                &snap,
                backup_promotion_evidence(&f, promote_op, 350),
                at(350),
            )
            .unwrap();
        assert_eq!(
            endpoint
                .generation(&scope_as(&f, f.secondary, 350), at(350))
                .unwrap(),
            7
        );
    }

    #[test]
    fn candidate_cancel_and_recovery_enroll_presenter_is_candidate() {
        let f = fx();
        let store = store();
        genesis(&store, &f);
        let endpoint = DeviceRegistryEndpoint::new(&store, MAX_AGE);
        let snap = snapshot(&f);

        // Ứng viên tự hủy pending của mình: trình diện ứng viên qua,
        // trình diện máy chính với assertion actor ứng viên generic.
        let pending_id = PendingDeviceEnrollmentId::new();
        endpoint
            .begin_pending_device(
                &scope_as(&f, f.secondary, 100),
                1,
                &snap,
                begin_assertion(&f, pending_id, f.secondary, 100),
                at(100),
            )
            .unwrap();
        let cancel = |offset: i64| {
            VerifiedPendingDeviceCancellationAssertion::from_server_verification(
                f.account,
                pending_id,
                f.secondary,
                at(offset - 10),
                at(offset + 100),
            )
        };
        assert_generic(
            endpoint
                .cancel_pending_device(&scope(&f, 150), 2, &snap, cancel(150), at(150))
                .unwrap_err(),
            &f,
        );
        endpoint
            .cancel_pending_device(
                &scope_as(&f, f.secondary, 150),
                2,
                &snap,
                cancel(150),
                at(150),
            )
            .unwrap();

        // Enroll khóa khôi phục: trình diện máy chính generic,
        // trình diện ứng viên qua cùng operation_id.
        let pending_id = PendingDeviceEnrollmentId::new();
        endpoint
            .begin_pending_device(
                &scope_as(&f, f.secondary, 200),
                3,
                &snap,
                begin_assertion(&f, pending_id, f.secondary, 200),
                at(200),
            )
            .unwrap();
        let enroll_op = DeviceOperationId::new();
        assert_generic(
            endpoint
                .enroll_device(
                    &scope(&f, 250),
                    4,
                    enroll_op,
                    f.secondary,
                    &snap,
                    recovery_evidence(&f, enroll_op, f.secondary, pending_id, 250),
                    at(250),
                )
                .unwrap_err(),
            &f,
        );
        endpoint
            .enroll_device(
                &scope_as(&f, f.secondary, 250),
                4,
                enroll_op,
                f.secondary,
                &snap,
                recovery_evidence(&f, enroll_op, f.secondary, pending_id, 250),
                at(250),
            )
            .unwrap();
    }

    #[test]
    fn direct_promote_presenter_source_or_destination_active_only() {
        for presenter_is_source in [true, false] {
            let f = fx();
            let store = store();
            genesis(&store, &f);
            let endpoint = DeviceRegistryEndpoint::new(&store, MAX_AGE);
            let snap = snapshot(&f);
            let pending_id = PendingDeviceEnrollmentId::new();
            endpoint
                .begin_pending_device(
                    &scope_as(&f, f.secondary, 100),
                    1,
                    &snap,
                    begin_assertion(&f, pending_id, f.secondary, 100),
                    at(100),
                )
                .unwrap();
            let enroll_op = DeviceOperationId::new();
            endpoint
                .enroll_device(
                    &scope_as(&f, f.secondary, 150),
                    2,
                    enroll_op,
                    f.secondary,
                    &snap,
                    recovery_evidence(&f, enroll_op, f.secondary, pending_id, 150),
                    at(150),
                )
                .unwrap();

            // Trình diện máy lạ: generic, operation_id không cháy.
            let promote_op = DeviceOperationId::new();
            assert_generic(
                endpoint
                    .promote_primary(
                        &scope_as(&f, DeviceId::new(), 360),
                        3,
                        promote_op,
                        f.secondary,
                        &snap,
                        direct_promotion_evidence(&f, 300),
                        at(360),
                    )
                    .unwrap_err(),
                &f,
            );
            // Trình diện nguồn hoặc đích đang Active đều qua.
            let presenter = if presenter_is_source {
                f.primary
            } else {
                f.secondary
            };
            let outcome = endpoint
                .promote_primary(
                    &scope_as(&f, presenter, 360),
                    3,
                    promote_op,
                    f.secondary,
                    &snap,
                    direct_promotion_evidence(&f, 300),
                    at(360),
                )
                .unwrap();
            assert!(matches!(outcome, DeviceRegistryOutcome::Promoted { .. }));
        }
    }

    #[test]
    fn revoke_presenter_third_active_device_not_grant_actor_blocked() {
        let f = fx();
        let third = DeviceId::new();
        let store = store();
        genesis(&store, &f);
        let endpoint = DeviceRegistryEndpoint::new(&store, MAX_AGE);
        let snap = snapshot(&f);
        // Enroll máy phụ và máy thứ ba, cả hai Active.
        for (candidate, begin_offset, generation) in [(f.secondary, 100, 1), (third, 200, 3)] {
            let pending_id = PendingDeviceEnrollmentId::new();
            endpoint
                .begin_pending_device(
                    &scope_as(&f, candidate, begin_offset),
                    generation,
                    &snap,
                    begin_assertion(&f, pending_id, candidate, begin_offset),
                    at(begin_offset),
                )
                .unwrap();
            let enroll_op = DeviceOperationId::new();
            endpoint
                .enroll_device(
                    &scope_as(&f, candidate, begin_offset + 50),
                    generation + 1,
                    enroll_op,
                    candidate,
                    &snap,
                    recovery_evidence(&f, enroll_op, candidate, pending_id, begin_offset + 50),
                    at(begin_offset + 50),
                )
                .unwrap();
        }
        // Grant actor là máy phụ, đích máy chính, trình diện máy
        // thứ ba Active: generic, operation_id không cháy.
        let revoke_op = DeviceOperationId::new();
        assert_generic(
            endpoint
                .revoke_device(
                    &scope_as(&f, third, 300),
                    5,
                    revoke_op,
                    f.primary,
                    &snap,
                    revoke_grant(&f, revoke_op, f.secondary, f.primary, 300),
                    at(300),
                )
                .unwrap_err(),
            &f,
        );
        endpoint
            .revoke_device(
                &scope_as(&f, f.secondary, 300),
                5,
                revoke_op,
                f.primary,
                &snap,
                revoke_grant(&f, revoke_op, f.secondary, f.primary, 300),
                at(300),
            )
            .unwrap();
    }

    #[test]
    fn gate_checks_freshness_then_snapshot_account_directly() {
        // Khóa hàng rào wrapper độc lập với hàng rào snapshot của
        // store: bỏ kiểm snapshot trong `gate` phải làm test này
        // đỏ dù store vẫn chặn SnapshotMismatch ở tầng dưới.
        let f = fx();
        let other = fx();
        let store = store();
        let endpoint = DeviceRegistryEndpoint::new(&store, MAX_AGE);
        assert_eq!(
            endpoint.gate(&scope(&f, 100), Some(&snapshot(&f)), at(100)),
            Ok(())
        );
        assert_eq!(
            endpoint.gate(&scope(&f, 100), Some(&snapshot(&other)), at(100)),
            Err(DeviceRegistryEndpointError)
        );
        assert_eq!(
            endpoint.gate(&scope(&f, 0), Some(&snapshot(&f)), at(61)),
            Err(DeviceRegistryEndpointError)
        );
        assert_eq!(endpoint.gate(&scope(&f, 100), None, at(100)), Ok(()));
    }
}
