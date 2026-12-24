//! Endpoint layer fake cho chuyển két: enforce bind phiên
//! presenter cho mọi thao tác presenter người dùng của
//! aggregate (ba thao tác mang grant nhạy cảm, xác nhận nhận
//! két, lưu tạm relay, begin/progress/begin-receipt/effectuate/
//! complete/cancel), một `public_code` generic duy nhất.
//!
//! # Hợp đồng
//!
//! - [`VaultTransferEndpoint`] mượn [`DeviceRegistryBundleStore`]
//!   (sổ phiên fake + sổ thiết bị) và trần tuổi scope do cấu hình
//!   server gắn lúc dựng (constructor tường minh, không
//!   `Default`, không hằng bịa). Mười một thao tác:
//!   `create_transfer`, `retry_create_transfer`,
//!   `begin_transfer`, `report_progress`, `mark_stored`,
//!   `begin_receipt`, `confirm_receipt`, `initiate_promotion`,
//!   `effectuate_promotion`, `complete_promotion`, `cancel`.
//!   Không
//!   HTTP/DTO/credential thật, không
//!   nối router/`main`/binary, không persistence aggregate:
//!   aggregate [`VaultTransfer`] do tầng gọi giữ và truyền
//!   `&mut` (thử lại khởi tạo/initiate), kết cục tạo trả nguyên
//!   aggregate + effects của domain.
//! - Tài khoản đích **suy từ scope** (`scope.account_id()`), chữ
//!   ký không có tham số `AccountId` nào và không có tham số
//!   `expected_session_binding` nào: binding kỳ vọng luôn suy từ
//!   chính phiên của scope trình diện, cấm nhận binding từ
//!   request/tầng gọi; riêng `effectuate_promotion` binding
//!   suy từ scope máy đích là binding mint token hoàn tất, token
//!   chỉ sống trong cùng transaction promote/complete, cấm giữ
//!   qua request, exact-retry không token. Thứ tự cố định mọi
//!   thao tác: (1)
//!   `scope.require_fresh(server_now, max_scope_age_secs)` trước
//!   mọi lần gọi store/domain; (2) ảnh chụp đúng tài khoản của
//!   scope và `actor_device_id` đúng thiết bị trình diện của
//!   scope; (3) presenter đúng vai — khởi tạo/thử lại khởi tạo/
//!   begin/lưu tạm relay là máy nguồn (nguồn trong khẳng định
//!   ghép cặp khi khởi tạo, nguồn của aggregate còn lại),
//!   begin-receipt/confirm/initiate/effectuate/complete promote
//!   là máy đích của aggregate, progress theo trục pha
//!   (`Transferring` nguồn, `Receiving` đích, pha khác generic),
//!   cancel là chính thiết bị của scope (domain quyết vai/
//!   trust/pha); (4) trong cùng
//!   critical section của
//!   store (giữ `Mutex` sổ phiên/thiết bị suốt thao tác domain,
//!   thu hồi phiên/thiết bị không chen ngang được): phiên trình
//!   diện còn sống (bộ ba tài khoản/`session_id`/thiết bị, cửa
//!   sổ `[issued_at, expires_at)` theo bản ghi, chưa thu hồi),
//!   thiết bị trình diện không có mục `Revoked` trong sổ, rồi
//!   mới gọi domain với `expected_session_binding` suy từ scope
//!   và chính sách nội bộ [`VaultTransferPolicy::cto`] (không
//!   nhận policy từ caller: truyền policy là cho phép nới cửa
//!   sổ/TTL). Domain đối chiếu grant + khẳng định ghép cặp/lưu
//!   tạm relay (presenter máy nguồn) và khẳng định toàn vẹn
//!   nhận két (presenter máy đích) bind exact phiên đó: bằng
//!   chứng
//!   không bind, bind phiên khác — kể cả phiên khác của cùng
//!   tài khoản/thiết bị, phiên cũ sau đăng nhập lại, hay phiên
//!   của thiết bị/tài khoản khác — đều lỗi generic duy nhất,
//!   trạng thái aggregate không đổi (kể cả không phát cleanup
//!   lưu tạm ở confirm bị chặn). Exact-retry bind phiên cũ
//!   trình ở phiên mới không ack `AlreadyApplied`; thử lại cần
//!   verify tươi trong phiên hiện tại mint bằng chứng mới bind
//!   phiên hiện tại (cùng định danh thao tác dùng lại được;
//!   điều kiện wiring G1: bằng chứng — gồm khẳng định lưu tạm
//!   relay — phải re-mint được từ verify tươi ở phiên retry,
//!   nếu không bind sẽ brick retry sau đăng nhập lại).
//! - `server_now` chỉ từ đồng hồ server, không bao giờ từ
//!   request (fake không dựng clock trait: kỷ luật call-site).
//!   `server_snapshot` do tầng server cấp độc lập từ hàng tài
//!   khoản/sổ thiết bị cùng giao dịch, cấm chép từ aggregate/
//!   request (vô hiệu hóa hàng rào mismatch); lệch tài khoản/
//!   actor là lỗi generic, không chạm store/domain. Grant/
//!   khẳng định ghép cặp/lưu tạm/toàn vẹn truyền theo giá trị
//!   như domain, cháy
//!   trên mọi đường kể cả scope stale và presenter lệch (kiểm
//!   xảy ra sau khi caller đã nộp bằng chứng): lỗi generic
//!   không có nghĩa bằng chứng còn dùng lại được.
//! - Mọi lỗi ánh xạ vào một [`VaultTransferEndpointError`] duy
//!   nhất, `public_code` đúng `vault.transfer_not_available`
//!   (khớp hằng contracts): scope stale, snapshot/presenter
//!   lệch, phiên chưa register/đã thu hồi/hết hạn/chưa tới
//!   `issued_at`/bind thiết bị khác/tài khoản khác, trình diện
//!   `Revoked`, tài khoản chưa genesis, store poisoned và toàn
//!   bộ lỗi domain (grant/khẳng định không bind/lệch phiên,
//!   pha, cửa sổ, thẩm quyền, xung đột thao tác) không phân
//!   biệt được từ ngoài. Không `source()` lộ lỗi trong, `Debug`/`Display`
//!   một nhãn che duy nhất, không ID/mốc thời gian. Ánh xạ
//!   HTTP/rate-limit thuộc lớp HTTP thật sau này và chỉ được
//!   dựa trên tín hiệu toàn cục, không theo trạng thái tài
//!   khoản; phần fake này không làm.
//! - Outcome/effects trả nguyên của domain, không cắt effects,
//!   không tự thực thi effects trong wrapper. Outcome là nội bộ
//!   server: effects chứa định danh máy/chuyển nên không
//!   serialize ra client/DTO/log; caller thực thi đúng một lần
//!   sau CAS thành công, tiêu hao grant nguyên tử cùng giao
//!   dịch (ngoại lệ exact-retry theo domain).
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_endpoint::VaultTransferEndpoint;
//! use duovault_domain::ids::AccountId;
//! fn raw_account(endpoint: &VaultTransferEndpoint<'_>, account: AccountId) {
//!     let _ = endpoint.create_transfer(account, todo!(), todo!(), todo!(), todo!(), todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_endpoint::VaultTransferEndpoint;
//! use duovault_domain::sensitive_action::GrantSessionBinding;
//! fn raw_binding(endpoint: &VaultTransferEndpoint<'_>, binding: GrantSessionBinding) {
//!     let _ = endpoint.effectuate_promotion(todo!(), todo!(), todo!(), binding, todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_endpoint::VaultTransferEndpoint;
//! use duovault_domain::sensitive_action::GrantSessionBinding;
//! fn raw_binding_6_at_4(endpoint: &VaultTransferEndpoint<'_>, binding: GrantSessionBinding) {
//!     let _ = endpoint.effectuate_promotion(
//!         todo!(), todo!(), todo!(), binding, todo!(), todo!(),
//!     );
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_endpoint::VaultTransferEndpoint;
//! use duovault_domain::sensitive_action::GrantSessionBinding;
//! fn raw_binding_6_at_5(endpoint: &VaultTransferEndpoint<'_>, binding: GrantSessionBinding) {
//!     let _ = endpoint.effectuate_promotion(
//!         todo!(), todo!(), todo!(), todo!(), binding, todo!(),
//!     );
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_endpoint::VaultTransferEndpoint;
//! use duovault_domain::sensitive_action::GrantSessionBinding;
//! fn raw_binding_6_at_6(endpoint: &VaultTransferEndpoint<'_>, binding: GrantSessionBinding) {
//!     let _ = endpoint.effectuate_promotion(
//!         todo!(), todo!(), todo!(), todo!(), todo!(), binding,
//!     );
//! }
//! ```
//!
//! Tripwire raw-binding ở trên là hẹp: chỉ đỏ khi chữ ký
//! `effectuate_promotion` của endpoint này nhận
//! `GrantSessionBinding` trần ở vị trí 4 của 5 tham số, hoặc
//! vị trí 4/5/6 của 6 tham số (không tính `&self`). Nó không
//! chặn tên khác, arity khác, binding ở vị trí khác, hay
//! đường ngoài inherent method trên endpoint này; binding
//! suy từ scope là thiết kế + review, không dựa riêng
//! tripwire.
//!
//! ```compile_fail
//! use duovault_app::AuthenticatedScope;
//! use duovault_app::vault_transfer_endpoint::VaultTransferEndpoint;
//! fn option_scope(endpoint: &VaultTransferEndpoint<'_>, scope: Option<&AuthenticatedScope>) {
//!     let _ = endpoint.effectuate_promotion(scope, todo!(), todo!(), todo!(), todo!());
//! }
//! ```
//!
//! # Giới hạn trung thực / residual G1
//!
//! - Fake/in-memory: mint scope là kỷ luật call-site, chưa xác
//!   thực thật (passkey/token; đã có facade login fake qua
//!   bundle cấp phiên, register giữ `pub(crate)` trên store),
//!   đã có logout presenter fake, chưa persistence phiên/aggregate
//!   (mất khi restart, một tiến trình) hay worker dọn nền; brick
//!   vĩnh viễn do bản ghi hết hạn đã gỡ nhờ prune kèm register,
//!   residual là bản ghi sống/đã thu hồi chưa hết hạn chiếm trần
//!   tới `expires_at` (churn login/logout trong TTL vẫn brick
//!   tới `expires_at` xa nhất, bound theo cấu hình TTL,
//!   retention theo `revoked_at` hoãn tường minh), rollback bản
//!   ghi hết hạn chưa prune vẫn hồi sinh (đã prune thì không),
//!   timing quét tuyến tính chưa xử lý. Aggregate không
//!   nằm trong store: caller giữ aggregate và vẫn gọi thẳng
//!   domain công khai được ngoài endpoint (endpoint là kỷ luật
//!   call-site, không phải hàng rào duy nhất như sổ thiết bị
//!   `pub(crate)`); CAS/audit/outbox/tiêu hao grant nguyên tử
//!   cùng giao dịch là nghĩa vụ caller, fake này không làm.
//!   Giữ `Mutex` store suốt thao tác domain chỉ chống chen
//!   ngang thu hồi phiên/thiết bị trong tiến trình fake; G1
//!   thật kiểm bản ghi phiên + trình diện trong cùng giao dịch
//!   PostgreSQL với CAS aggregate.
//! - Mười một thao tác presenter người dùng được expose (ba
//!   thao tác mang grant + confirm + lưu tạm relay + begin/
//!   progress/begin-receipt/effectuate/complete/cancel không
//!   bằng chứng, hàng rào là phiên sống + presenter đúng vai;
//!   progress presenter theo trục pha, cancel presenter là
//!   thiết bị của scope và domain quyết vai/trust, effectuate
//!   chỉ presenter máy đích trong cùng transaction promote/
//!   complete — token hoàn tất chỉ sống trong transaction đó,
//!   cấm giữ qua request/phiên khác, exact-retry không token,
//!   presenter máy nguồn chưa expose ở tầng app: actor `None`
//!   kèm binding nguồn của domain là đường orchestrator
//!   domain-direct/G1, không phải đường endpoint này). Các
//!   thao tác hệ thống của aggregate (fail/invalidate/observe/
//!   cleanup) cố ý chưa có endpoint phiên người dùng; khẳng
//!   định lưu tạm relay đã bind phiên nguồn và endpoint này
//!   enforce. Khẳng định dọn relay cố ý **không** bind phiên
//!   người dùng: system attestation của worker/scheduler dọn
//!   dẹp sessionless, bind phiên user sẽ brick dọn dẹp khi
//!   phiên đã chết — endpoint hệ thống fake sessionless riêng
//!   [`crate::vault_transfer_system_endpoint`] đã expose
//!   `confirm_relay_cleanup` (hai khẳng định tươi worker + dọn
//!   relay) cùng `observe_time`/`fail`/
//!   `invalidate_destination_revoked` (mỗi thao tác một khẳng
//!   định worker tươi riêng, fail mang `cause` worker khai,
//!   invalidate mang máy đích), bind exact và snapshot actor
//!   `None`, nhưng mint vẫn là kỷ luật call-site: residual xác
//!   thực nội bộ worker/scheduler sessionless thật + xác minh
//!   xóa relay thật vẫn là BLOCK sub-scope riêng, ảnh chụp
//!   `Revoked`/con trỏ máy chính cho invalidate là
//!   server-asserted, caller vẫn gọi thẳng domain được ngoài
//!   endpoint, CAS/audit/outbox/khử trùng lặp là nghĩa vụ
//!   caller, `NoChange`/`AlreadyApplied` chỉ nội bộ cấm phơi
//!   HTTP, và bốn thao tác hệ thống không được expose qua
//!   endpoint phiên người dùng này. Sổ tiêu thụ grant nguyên
//!   tử tầng app đã mang trục phiên presenter nhưng chưa nối
//!   endpoint này. Không có đường scheduler sessionless cho
//!   effectuate theo thiết kế (token mint bind exact phiên
//!   presenter máy đích, dummy binding sẽ mồ côi token): cấm
//!   dummy UUID/`Option` bypass, scheduler chỉ
//!   observe/expire/fail/invalidate/cleanup qua endpoint hệ
//!   thống. Mở rộng enforce sang các đường còn
//!   lại là phần sau, không suy ra từ phần này.
//! - Ảnh chụp thẩm quyền fake là server-asserted; G1 thật suy
//!   từ hàng tài khoản/sổ thiết bị trong cùng transaction/CAS.
//!   Timing side-channel, rate-limit, DoS trần store chưa xử
//!   lý. Không tick gate/nâng AC/khóa crypto, không phải bằng
//!   chứng G1/production.

use std::fmt;

use duovault_contracts::VAULT_TRANSFER_NOT_AVAILABLE;
use duovault_domain::ids::{DeviceId, VaultTransferId, VaultTransferOperationId};
use duovault_domain::invite::UnixSeconds;
use duovault_domain::sensitive_action::{GrantSessionBinding, SensitiveActionGrant};
use duovault_domain::vault_transfer::{
    VaultTransfer, VaultTransferCancelReason, VaultTransferCreateOutcome, VaultTransferError,
    VaultTransferOutcome, VaultTransferPhase, VaultTransferPolicy, VaultTransferSnapshot,
    VerifiedRelayStoredAssertion, VerifiedVaultPairingAssertion,
    VerifiedVaultReceiptIntegrityAssertion,
};

use crate::auth_scope::AuthenticatedScope;
use crate::device_registry_bundle::DeviceRegistryBundleStore;

/// Lỗi endpoint chuyển két duy nhất: mọi nguyên nhân (scope
/// stale, snapshot/presenter/phiên lệch, mọi lỗi store/domain)
/// gộp vào một biến thể không chứa chi tiết nào. Ra ngoài chỉ
/// [`Self::public_code`] generic; `Debug`/`Display` một nhãn
/// che.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VaultTransferEndpointError;

impl VaultTransferEndpointError {
    /// Mã công khai generic duy nhất, khớp hằng contracts.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        VAULT_TRANSFER_NOT_AVAILABLE
    }
}

impl fmt::Debug for VaultTransferEndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultTransferEndpointError")
    }
}

impl fmt::Display for VaultTransferEndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("vault transfer not available")
    }
}

impl std::error::Error for VaultTransferEndpointError {}

/// Endpoint fake chuyển két bind theo scope (hợp đồng ở doc
/// module). Mượn store sổ thiết bị/phiên, trần tuổi scope là
/// cấu hình server.
pub struct VaultTransferEndpoint<'a> {
    store: &'a DeviceRegistryBundleStore,
    max_scope_age_secs: u64,
}

impl fmt::Debug for VaultTransferEndpoint<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultTransferEndpoint(..)")
    }
}

impl<'a> VaultTransferEndpoint<'a> {
    /// Dựng endpoint với trần tuổi scope (giây) do cấu hình
    /// server chốt; không `Default`, không hằng trong module.
    #[must_use]
    pub const fn new(store: &'a DeviceRegistryBundleStore, max_scope_age_secs: u64) -> Self {
        Self {
            store,
            max_scope_age_secs,
        }
    }

    /// Cổng chung trước store/domain: scope tươi, ảnh chụp đúng
    /// tài khoản của scope, actor của ảnh chụp đúng thiết bị
    /// trình diện, presenter đúng vai của thao tác. Mọi lệch là
    /// lỗi generic duy nhất; bằng chứng đã nộp cháy theo giá trị
    /// ở tầng gọi.
    fn gate(
        &self,
        scope: &AuthenticatedScope,
        server_snapshot: &VaultTransferSnapshot,
        presenter: DeviceId,
        server_now: UnixSeconds,
    ) -> Result<(), VaultTransferEndpointError> {
        scope
            .require_fresh(server_now, self.max_scope_age_secs)
            .map_err(|_| VaultTransferEndpointError)?;
        if server_snapshot.account_id() != scope.account_id()
            || server_snapshot.actor_device_id() != Some(scope.device_id())
            || scope.device_id() != presenter
        {
            return Err(VaultTransferEndpointError);
        }
        Ok(())
    }

    /// Chạy thao tác domain trong critical section phiên sống
    /// của store: phiên trình diện còn hợp lệ và thiết bị trình
    /// diện không `Revoked` được kiểm trong cùng lần giữ khóa
    /// với thao tác domain, mọi lỗi gộp generic duy nhất.
    fn run<T>(
        &self,
        scope: &AuthenticatedScope,
        server_now: UnixSeconds,
        operation: impl FnOnce() -> Result<T, duovault_domain::vault_transfer::VaultTransferError>,
    ) -> Result<T, VaultTransferEndpointError> {
        self.store
            .with_live_presenter_session(
                scope.account_id(),
                scope.device_id(),
                scope.session_id(),
                server_now,
                operation,
            )
            .map_err(|_| VaultTransferEndpointError)?
            .map_err(|_| VaultTransferEndpointError)
    }

    /// Khung chung của mười thao tác trên aggregate đã tồn tại
    /// (thử lại khởi tạo/begin/progress/lưu tạm relay/
    /// begin-receipt/xác nhận nhận/initiate/effectuate/complete/
    /// cancel):
    /// cổng presenter, aggregate đúng tài khoản của scope, rồi
    /// chạy thao tác domain trong critical section phiên sống
    /// với binding kỳ vọng suy từ scope. Thứ tự cố định một chỗ
    /// để thao tác mới không lệch invariant; bằng chứng đã nộp
    /// cháy theo giá trị ở tầng gọi trên mọi đường.
    fn run_on_transfer(
        &self,
        scope: &AuthenticatedScope,
        transfer: &mut VaultTransfer,
        server_snapshot: &VaultTransferSnapshot,
        presenter: DeviceId,
        server_now: UnixSeconds,
        operation: impl FnOnce(
            &mut VaultTransfer,
            GrantSessionBinding,
        ) -> Result<VaultTransferOutcome, VaultTransferError>,
    ) -> Result<VaultTransferOutcome, VaultTransferEndpointError> {
        self.gate(scope, server_snapshot, presenter, server_now)?;
        if transfer.account_id() != scope.account_id() {
            return Err(VaultTransferEndpointError);
        }
        let expected = scope.session_id().session_binding();
        self.run(scope, server_now, move || operation(transfer, expected))
    }

    /// Khởi tạo chuyển két bởi máy nguồn trình diện: grant
    /// `TransferVault` + khẳng định ghép cặp bắt buộc bind
    /// exact phiên của scope, phiên còn sống, presenter là
    /// nguồn trong khẳng định ghép cặp. Grant/khẳng định cháy
    /// theo giá trị trên mọi đường.
    ///
    /// # Errors
    /// [`VaultTransferEndpointError`] generic duy nhất.
    #[allow(clippy::too_many_arguments)]
    pub fn create_transfer(
        &self,
        scope: &AuthenticatedScope,
        transfer_id: VaultTransferId,
        operation_id: VaultTransferOperationId,
        grant: SensitiveActionGrant,
        pairing: VerifiedVaultPairingAssertion,
        server_snapshot: &VaultTransferSnapshot,
        server_now: UnixSeconds,
    ) -> Result<VaultTransferCreateOutcome, VaultTransferEndpointError> {
        self.gate(
            scope,
            server_snapshot,
            pairing.source_device_id(),
            server_now,
        )?;
        let expected = scope.session_id().session_binding();
        self.run(scope, server_now, move || {
            VaultTransfer::create(
                transfer_id,
                operation_id,
                grant,
                pairing,
                server_snapshot,
                expected,
                VaultTransferPolicy::cto(),
                server_now,
            )
        })
    }

    /// Thử lại khởi tạo exact bởi máy nguồn trình diện: grant
    /// tươi + khẳng định ghép cặp tươi bắt buộc bind exact
    /// phiên hiện tại của scope (phiên cũ không ack), phiên
    /// còn sống, aggregate đúng tài khoản của scope.
    /// Grant/khẳng định cháy theo giá trị trên mọi đường; lỗi
    /// generic giữ aggregate nguyên vẹn.
    ///
    /// # Errors
    /// [`VaultTransferEndpointError`] generic duy nhất.
    #[allow(clippy::too_many_arguments)]
    pub fn retry_create_transfer(
        &self,
        scope: &AuthenticatedScope,
        transfer: &mut VaultTransfer,
        operation_id: VaultTransferOperationId,
        grant: SensitiveActionGrant,
        pairing: VerifiedVaultPairingAssertion,
        server_snapshot: &VaultTransferSnapshot,
        server_now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferEndpointError> {
        let presenter = transfer.source_device_id();
        self.run_on_transfer(
            scope,
            transfer,
            server_snapshot,
            presenter,
            server_now,
            move |transfer, expected| {
                transfer.retry_create(
                    operation_id,
                    grant,
                    pairing,
                    server_snapshot,
                    expected,
                    VaultTransferPolicy::cto(),
                    server_now,
                )
            },
        )
    }

    /// Đánh dấu ciphertext đã lưu tạm ở relay bởi máy nguồn
    /// trình diện: khẳng định lưu tạm bắt buộc bind exact
    /// phiên của scope, phiên còn sống trong critical section
    /// của store, aggregate đúng tài khoản của scope. Chữ ký
    /// không `AccountId`/`expected_session_binding`/policy:
    /// tài khoản + binding kỳ vọng suy từ scope, chính sách nội
    /// bộ CTO. Khẳng định cháy theo giá trị trên mọi đường;
    /// lỗi generic giữ aggregate nguyên vẹn. Thử lại exact cần
    /// khẳng định tươi bind phiên hiện tại (điều kiện wiring
    /// G1: re-mint từ xác minh relay tươi trong phiên retry),
    /// khẳng định cũ/không bind không ack.
    ///
    /// # Errors
    /// [`VaultTransferEndpointError`] generic duy nhất.
    pub fn mark_stored(
        &self,
        scope: &AuthenticatedScope,
        transfer: &mut VaultTransfer,
        operation_id: VaultTransferOperationId,
        assertion: VerifiedRelayStoredAssertion,
        server_snapshot: &VaultTransferSnapshot,
        server_now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferEndpointError> {
        let presenter = transfer.source_device_id();
        self.run_on_transfer(
            scope,
            transfer,
            server_snapshot,
            presenter,
            server_now,
            move |transfer, expected| {
                transfer.mark_stored(
                    operation_id,
                    assertion,
                    server_snapshot,
                    expected,
                    VaultTransferPolicy::cto(),
                    server_now,
                )
            },
        )
    }

    /// Xác nhận máy đích đã nhận đủ và kiểm toàn vẹn bởi máy
    /// đích trình diện: khẳng định toàn vẹn bắt buộc bind
    /// exact phiên của scope, phiên còn sống trong critical
    /// section của store, aggregate đúng tài khoản của scope.
    /// Chữ ký không `AccountId`/`expected_session_binding`/
    /// policy: tài khoản + binding kỳ vọng suy từ scope, chính
    /// sách nội bộ CTO. Khẳng định cháy theo giá trị trên mọi
    /// đường; lỗi generic giữ aggregate nguyên vẹn, kể cả
    /// không phát cleanup lưu tạm.
    ///
    /// # Errors
    /// [`VaultTransferEndpointError`] generic duy nhất.
    pub fn confirm_receipt(
        &self,
        scope: &AuthenticatedScope,
        transfer: &mut VaultTransfer,
        operation_id: VaultTransferOperationId,
        assertion: VerifiedVaultReceiptIntegrityAssertion,
        server_snapshot: &VaultTransferSnapshot,
        server_now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferEndpointError> {
        let presenter = transfer.destination_device_id();
        self.run_on_transfer(
            scope,
            transfer,
            server_snapshot,
            presenter,
            server_now,
            move |transfer, expected| {
                transfer.confirm_receipt(
                    operation_id,
                    assertion,
                    server_snapshot,
                    expected,
                    VaultTransferPolicy::cto(),
                    server_now,
                )
            },
        )
    }

    /// Khởi tạo promote bởi máy đích trình diện: grant
    /// `PromoteVaultTransfer` bắt buộc bind exact phiên của
    /// scope, phiên còn sống, aggregate đúng tài khoản của
    /// scope. Grant cháy theo giá trị trên mọi đường; lỗi
    /// generic giữ aggregate nguyên vẹn.
    ///
    /// # Errors
    /// [`VaultTransferEndpointError`] generic duy nhất.
    pub fn initiate_promotion(
        &self,
        scope: &AuthenticatedScope,
        transfer: &mut VaultTransfer,
        operation_id: VaultTransferOperationId,
        grant: SensitiveActionGrant,
        server_snapshot: &VaultTransferSnapshot,
        server_now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferEndpointError> {
        let presenter = transfer.destination_device_id();
        self.run_on_transfer(
            scope,
            transfer,
            server_snapshot,
            presenter,
            server_now,
            move |transfer, expected| {
                transfer.initiate_promotion(
                    operation_id,
                    grant,
                    server_snapshot,
                    expected,
                    VaultTransferPolicy::cto(),
                    server_now,
                )
            },
        )
    }

    /// Bắt đầu chuyển bởi máy nguồn trình diện: phiên còn sống
    /// trong critical section của store, aggregate đúng tài
    /// khoản của scope. Thao tác không mang bằng chứng bind
    /// phiên; hàng rào là phiên sống + presenter đúng vai,
    /// exact-retry ở phiên mới của cùng máy nguồn vẫn ack
    /// (không có bằng chứng nào để re-mint).
    ///
    /// # Errors
    /// [`VaultTransferEndpointError`] generic duy nhất.
    pub fn begin_transfer(
        &self,
        scope: &AuthenticatedScope,
        transfer: &mut VaultTransfer,
        operation_id: VaultTransferOperationId,
        server_snapshot: &VaultTransferSnapshot,
        server_now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferEndpointError> {
        let presenter = transfer.source_device_id();
        self.run_on_transfer(
            scope,
            transfer,
            server_snapshot,
            presenter,
            server_now,
            move |transfer, _expected| {
                transfer.begin_transfer(
                    operation_id,
                    server_snapshot,
                    VaultTransferPolicy::cto(),
                    server_now,
                )
            },
        )
    }

    /// Báo tiến trình bởi presenter đúng trục của pha hiện
    /// tại: `Transferring` là máy nguồn (trục gửi),
    /// `Receiving` là máy đích (trục nhận); pha khác không có
    /// presenter hợp lệ nên lỗi generic trước store/domain
    /// (kể cả exact-retry tiến trình sau khi pha đã rời trục:
    /// domain cũng chỉ trả xung đột/pha không hợp lệ, generic
    /// không phân biệt). Phiên còn sống trong critical
    /// section, aggregate đúng tài khoản của scope; không
    /// bằng chứng bind phiên như [`Self::begin_transfer`].
    ///
    /// # Errors
    /// [`VaultTransferEndpointError`] generic duy nhất.
    pub fn report_progress(
        &self,
        scope: &AuthenticatedScope,
        transfer: &mut VaultTransfer,
        operation_id: VaultTransferOperationId,
        progress_bytes: u64,
        server_snapshot: &VaultTransferSnapshot,
        server_now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferEndpointError> {
        // Cổng tươi/tài khoản/actor trước khi đọc pha: scope
        // stale/phiên chết không phân biệt được pha có trục
        // hay không qua thứ tự kiểm (timing hạng pha).
        self.gate(scope, server_snapshot, scope.device_id(), server_now)?;
        let presenter = match transfer.phase() {
            VaultTransferPhase::Transferring => transfer.source_device_id(),
            VaultTransferPhase::Receiving => transfer.destination_device_id(),
            _ => return Err(VaultTransferEndpointError),
        };
        self.run_on_transfer(
            scope,
            transfer,
            server_snapshot,
            presenter,
            server_now,
            move |transfer, _expected| {
                transfer.report_progress(
                    operation_id,
                    server_snapshot,
                    progress_bytes,
                    VaultTransferPolicy::cto(),
                    server_now,
                )
            },
        )
    }

    /// Bắt đầu nhận từ relay bởi máy đích trình diện: phiên
    /// còn sống trong critical section, aggregate đúng tài
    /// khoản của scope; không bằng chứng bind phiên như
    /// [`Self::begin_transfer`].
    ///
    /// # Errors
    /// [`VaultTransferEndpointError`] generic duy nhất.
    pub fn begin_receipt(
        &self,
        scope: &AuthenticatedScope,
        transfer: &mut VaultTransfer,
        operation_id: VaultTransferOperationId,
        server_snapshot: &VaultTransferSnapshot,
        server_now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferEndpointError> {
        let presenter = transfer.destination_device_id();
        self.run_on_transfer(
            scope,
            transfer,
            server_snapshot,
            presenter,
            server_now,
            move |transfer, _expected| {
                transfer.begin_receipt(
                    operation_id,
                    server_snapshot,
                    VaultTransferPolicy::cto(),
                    server_now,
                )
            },
        )
    }

    /// Effectuate promote bởi máy đích trình diện khi cửa sổ
    /// hủy đã kết thúc: scope tươi, ảnh chụp actor đúng máy
    /// đích, phiên còn sống trong critical section, aggregate
    /// đúng tài khoản của scope. Binding phiên presenter suy
    /// từ chính scope (chữ ký không tham số binding/`Option`/
    /// policy, chính sách nội bộ CTO cố định) và token hoàn
    /// tất trong kết cục `PromoteReady` bind exact phiên đó:
    /// token chỉ được tiêu hao trong cùng transaction
    /// effectuate -> promote -> complete, cấm giữ qua
    /// request/phiên khác, cấm re-mint; promote reject thì
    /// caller rollback effectuate (CAS-check trước effectuate,
    /// doc module domain). Exact-retry cùng thao tác/actor đích
    /// nhận `AlreadyApplied` **không token**. Presenter máy
    /// nguồn chưa expose ở tầng app: actor `None` + binding
    /// nguồn mà domain chấp nhận là đường orchestrator
    /// domain-direct/G1, không có đường scheduler sessionless
    /// cho effectuate theo thiết kế (dummy binding sẽ mồ côi
    /// token: cancel bị chặn, observe không hết hạn, không
    /// re-mint được) — scheduler chỉ
    /// observe/expire/fail/invalidate/cleanup. Lỗi generic giữ
    /// aggregate nguyên vẹn, `operation_id` không bị ghi khi
    /// bị chối trước domain/ghi.
    ///
    /// # Errors
    /// [`VaultTransferEndpointError`] generic duy nhất.
    pub fn effectuate_promotion(
        &self,
        scope: &AuthenticatedScope,
        transfer: &mut VaultTransfer,
        operation_id: VaultTransferOperationId,
        server_snapshot: &VaultTransferSnapshot,
        server_now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferEndpointError> {
        let presenter = transfer.destination_device_id();
        self.run_on_transfer(
            scope,
            transfer,
            server_snapshot,
            presenter,
            server_now,
            move |transfer, expected| {
                transfer.effectuate_promotion(
                    operation_id,
                    server_snapshot,
                    expected,
                    VaultTransferPolicy::cto(),
                    server_now,
                )
            },
        )
    }

    /// Hoàn tất promote bởi máy đích trình diện: phiên còn
    /// sống trong critical section, aggregate đúng tài khoản
    /// của scope. Endpoint phiên người dùng này chỉ nhận
    /// presenter máy đích, không có đường actor `None`/dummy
    /// session; actor `None` của domain là đường orchestrator
    /// domain-direct/G1, và không có đường scheduler
    /// sessionless cho effectuate/complete theo thiết kế —
    /// scheduler chỉ observe/expire/fail/invalidate/cleanup.
    ///
    /// # Errors
    /// [`VaultTransferEndpointError`] generic duy nhất.
    pub fn complete_promotion(
        &self,
        scope: &AuthenticatedScope,
        transfer: &mut VaultTransfer,
        operation_id: VaultTransferOperationId,
        server_snapshot: &VaultTransferSnapshot,
        server_now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferEndpointError> {
        let presenter = transfer.destination_device_id();
        self.run_on_transfer(
            scope,
            transfer,
            server_snapshot,
            presenter,
            server_now,
            move |transfer, _expected| {
                transfer.complete_promotion(
                    operation_id,
                    server_snapshot,
                    VaultTransferPolicy::cto(),
                    server_now,
                )
            },
        )
    }

    /// Hủy bởi người dùng trình diện: presenter là chính
    /// thiết bị của scope (máy nguồn, máy đích, hoặc thiết bị
    /// tin cậy thứ ba ở pha domain cho phép), ảnh chụp actor
    /// phải đúng thiết bị đó, phiên còn sống trong critical
    /// section, aggregate đúng tài khoản của scope; domain
    /// quyết vai/trust/pha hủy được. Không bằng chứng bind
    /// phiên như [`Self::begin_transfer`].
    ///
    /// # Errors
    /// [`VaultTransferEndpointError`] generic duy nhất.
    pub fn cancel(
        &self,
        scope: &AuthenticatedScope,
        transfer: &mut VaultTransfer,
        operation_id: VaultTransferOperationId,
        reason: VaultTransferCancelReason,
        server_snapshot: &VaultTransferSnapshot,
        server_now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferEndpointError> {
        let presenter = scope.device_id();
        self.run_on_transfer(
            scope,
            transfer,
            server_snapshot,
            presenter,
            server_now,
            move |transfer, _expected| {
                transfer.cancel(
                    operation_id,
                    reason,
                    server_snapshot,
                    VaultTransferPolicy::cto(),
                    server_now,
                )
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::atomic_grant::ServerExpectedGrantBinding;
    use crate::auth_scope::AuthSessionId;
    use crate::device_registry_bundle::DeviceRegistryBundleStoreLimits;
    use crate::device_registry_endpoint::DeviceRegistryEndpoint;
    use crate::vault_transfer_system_endpoint::{
        VaultTransferSystemEndpoint, VerifiedVaultTransferObserveWorkerAssertion,
    };
    use duovault_domain::account_audit_log::AccountAuditLogPolicy;
    use duovault_domain::account_creation::{
        AccountCreationPolicy, AccountCreationRequest, RecoverySetup,
        VerifiedAccountEmailOtpAssertion, VerifiedVaultGenesisAssertion,
    };
    use duovault_domain::device_directive::DeviceDirectivePolicy;
    use duovault_domain::device_registry::{
        DeviceRegistryOutcome, DeviceRegistrySnapshot, EnrollmentEvidence, PendingDeviceBinding,
        PromotionEvidence, VerifiedPendingDeviceRequestAssertion,
        VerifiedPrimaryDeviceApprovalAssertion,
    };
    use duovault_domain::email_change::EmailIdentityAvailability;
    use duovault_domain::ids::{
        AccountCreationOperationId, AccountId, DeviceOperationId, EmailIdentityId,
        PendingDeviceEnrollmentId, SensitiveOperationId, VaultBackupOperationId, VaultSnapshotId,
    };
    use duovault_domain::lease::AccountState;
    use duovault_domain::operation_ledger::{
        AccountOperationLedgerPolicy, OperationIntentFingerprint,
    };
    use duovault_domain::quota_ledger::AccountQuotaLedgerPolicy;
    use duovault_domain::sensitive_action::{
        AccountRestriction, DeviceTrustState, ReauthenticationMethod, RestrictionInitiator,
        SensitiveAction, SensitiveActionContext, SensitiveActionPolicy, SensitiveGrantBinding,
        SessionAuthentication, VerifiedReauthentication, authorize_sensitive_action,
    };
    use duovault_domain::vault_backup::VaultBackupPolicy;
    use duovault_domain::vault_transfer::{
        OtherActiveVaultTransfer, RelayCleanupState, VaultTransferAuditKind, VaultTransferChannel,
        VaultTransferEffect, VaultTransferNotificationKind, VaultTransferPhase,
    };
    use uuid::Uuid;

    const T0: i64 = 1_700_000_000;
    const MAX_AGE: u64 = 60;

    fn expected_grant_binding() -> ServerExpectedGrantBinding {
        ServerExpectedGrantBinding::from_server_computation(SensitiveGrantBinding {
            param_digest: [1; 32],
            fence_digest: [2; 32],
            audience_digest: [3; 32],
            digest_version: 1,
        })
    }

    fn at(offset: i64) -> UnixSeconds {
        UnixSeconds::new(T0 + offset)
    }

    #[derive(Clone, Copy)]
    struct Fx {
        account: AccountId,
        primary: DeviceId,
        secondary: DeviceId,
        source_session: AuthSessionId,
        destination_session: AuthSessionId,
    }

    fn new_session() -> AuthSessionId {
        AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap()
    }

    /// Store đã genesis máy chính + phiên sống cho nguồn/đích
    /// (đích chưa enroll vẫn register được, phiên tiền-enroll).
    fn setup() -> (DeviceRegistryBundleStore, Fx) {
        let f = Fx {
            account: AccountId::new(),
            primary: DeviceId::new(),
            secondary: DeviceId::new(),
            source_session: new_session(),
            destination_session: new_session(),
        };
        let store = DeviceRegistryBundleStore::new(
            DeviceRegistryBundleStoreLimits {
                max_bundles: 8,
                max_entries_per_bundle: 32,
                max_refs_per_bundle: 64,
                max_operation_refs_per_bundle: 64,
                max_grant_consumption_records: 4096,
            },
            crate::session_registry::SessionLedger::new(64).unwrap(),
        )
        .unwrap();
        let operation = AccountCreationOperationId::new();
        let email = EmailIdentityId::new();
        store
            .create_genesis_registry(
                AccountCreationRequest {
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
                    operation_ledger_fingerprint: OperationIntentFingerprint::from_bytes(
                        [0x5A; 32],
                    ),
                    directive_policy: DeviceDirectivePolicy {
                        max_tracked_entries: 100,
                        terminal_retention_seconds: 90 * 24 * 60 * 60,
                        max_assertion_window_seconds: 600,
                    },
                    now: at(0),
                },
                VerifiedAccountEmailOtpAssertion::from_server_verification(
                    f.account,
                    operation,
                    email,
                    at(-60),
                    at(240),
                ),
                VerifiedVaultGenesisAssertion::from_server_verification(
                    f.account,
                    operation,
                    f.primary,
                    RecoverySetup::File,
                    at(-60),
                    at(240),
                ),
            )
            .unwrap();
        for (device, session) in [
            (f.primary, f.source_session),
            (f.secondary, f.destination_session),
        ] {
            store
                .register_session(f.account, device, session, at(-1_000), at(100_000))
                .unwrap();
        }
        (store, f)
    }

    fn scope(
        f: &Fx,
        device: DeviceId,
        session: AuthSessionId,
        verified: i64,
    ) -> AuthenticatedScope {
        AuthenticatedScope::from_server_verification(f.account, device, session, at(verified))
    }

    fn source_scope(f: &Fx) -> AuthenticatedScope {
        scope(f, f.primary, f.source_session, 0)
    }

    fn destination_scope(f: &Fx) -> AuthenticatedScope {
        scope(f, f.secondary, f.destination_session, 0)
    }

    fn snapshot(f: &Fx, actor: DeviceId, other: OtherActiveVaultTransfer) -> VaultTransferSnapshot {
        VaultTransferSnapshot::new(
            f.account,
            AccountState::Active,
            AccountRestriction::None,
            f.primary,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            Some(actor),
            if actor == f.primary {
                DeviceTrustState::TrustedPrimary
            } else {
                DeviceTrustState::TrustedSecondary
            },
            other,
        )
    }

    /// Grant bind phiên cho trước (`None` = không bind, đường
    /// mint cũ endpoint phải chối).
    fn grant_at(
        f: &Fx,
        actor: DeviceId,
        action: SensitiveAction,
        operation: VaultTransferOperationId,
        session: Option<AuthSessionId>,
        now: i64,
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
                VerifiedReauthentication::from_server_verification_with_binding_and_session(
                    f.account,
                    Some(actor),
                    SensitiveOperationId::from_uuid(operation.as_uuid()).unwrap(),
                    action,
                    ReauthenticationMethod::VaultPassword,
                    at(now),
                    at(now + 300),
                    SensitiveGrantBinding {
                        param_digest: [1; 32],
                        fence_digest: [2; 32],
                        audience_digest: [3; 32],
                        digest_version: 1,
                    },
                    session.map(AuthSessionId::session_binding),
                ),
            ),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            at(now),
        )
        .unwrap()
    }

    fn grant(
        f: &Fx,
        actor: DeviceId,
        action: SensitiveAction,
        operation: VaultTransferOperationId,
        session: Option<AuthSessionId>,
    ) -> SensitiveActionGrant {
        grant_at(f, actor, action, operation, session, 0)
    }

    /// Khẳng định ghép cặp bind phiên cho trước (`None` =
    /// không bind, endpoint/domain phải chối generic); kênh
    /// tường minh cho đường lưu tạm.
    fn pairing_channel_at(
        f: &Fx,
        transfer_id: VaultTransferId,
        operation: VaultTransferOperationId,
        vault_snapshot: VaultSnapshotId,
        channel: VaultTransferChannel,
        session: Option<AuthSessionId>,
        now: i64,
    ) -> VerifiedVaultPairingAssertion {
        match session {
            Some(session) => VerifiedVaultPairingAssertion::from_server_verification_with_session(
                f.account,
                transfer_id,
                operation,
                f.primary,
                f.secondary,
                channel,
                vault_snapshot,
                100,
                100,
                [9; 32],
                channel != VaultTransferChannel::Local,
                false,
                at(now),
                at(now + 300),
                session.session_binding(),
            ),
            None => VerifiedVaultPairingAssertion::from_server_verification(
                f.account,
                transfer_id,
                operation,
                f.primary,
                f.secondary,
                channel,
                vault_snapshot,
                100,
                100,
                [9; 32],
                channel != VaultTransferChannel::Local,
                false,
                at(now),
                at(now + 300),
            ),
        }
    }

    fn pairing_channel(
        f: &Fx,
        transfer_id: VaultTransferId,
        operation: VaultTransferOperationId,
        vault_snapshot: VaultSnapshotId,
        channel: VaultTransferChannel,
        session: Option<AuthSessionId>,
    ) -> VerifiedVaultPairingAssertion {
        pairing_channel_at(
            f,
            transfer_id,
            operation,
            vault_snapshot,
            channel,
            session,
            0,
        )
    }

    fn pairing(
        f: &Fx,
        transfer_id: VaultTransferId,
        operation: VaultTransferOperationId,
        vault_snapshot: VaultSnapshotId,
        session: Option<AuthSessionId>,
    ) -> VerifiedVaultPairingAssertion {
        pairing_channel_at(
            f,
            transfer_id,
            operation,
            vault_snapshot,
            VaultTransferChannel::Local,
            session,
            0,
        )
    }

    fn pairing_at(
        f: &Fx,
        transfer_id: VaultTransferId,
        operation: VaultTransferOperationId,
        vault_snapshot: VaultSnapshotId,
        session: Option<AuthSessionId>,
        now: i64,
    ) -> VerifiedVaultPairingAssertion {
        pairing_channel_at(
            f,
            transfer_id,
            operation,
            vault_snapshot,
            VaultTransferChannel::Local,
            session,
            now,
        )
    }

    /// Khẳng định toàn vẹn nhận két bind phiên cho trước
    /// (`None` = không bind, endpoint/domain phải chối
    /// generic).
    fn receipt_at(
        f: &Fx,
        transfer_id: VaultTransferId,
        operation: VaultTransferOperationId,
        vault_snapshot: VaultSnapshotId,
        session: Option<AuthSessionId>,
        now: i64,
    ) -> VerifiedVaultReceiptIntegrityAssertion {
        match session {
            Some(session) => {
                VerifiedVaultReceiptIntegrityAssertion::from_server_verification_with_session(
                    f.account,
                    transfer_id,
                    operation,
                    f.secondary,
                    vault_snapshot,
                    100,
                    at(now),
                    at(now + 300),
                    session.session_binding(),
                )
            }
            None => VerifiedVaultReceiptIntegrityAssertion::from_server_verification(
                f.account,
                transfer_id,
                operation,
                f.secondary,
                vault_snapshot,
                100,
                at(now),
                at(now + 300),
            ),
        }
    }

    fn receipt(
        f: &Fx,
        transfer_id: VaultTransferId,
        operation: VaultTransferOperationId,
        vault_snapshot: VaultSnapshotId,
        session: Option<AuthSessionId>,
    ) -> VerifiedVaultReceiptIntegrityAssertion {
        receipt_at(f, transfer_id, operation, vault_snapshot, session, 0)
    }

    /// Khẳng định lưu tạm relay bind phiên cho trước (`None` =
    /// không bind, endpoint/domain phải chối generic).
    fn stored(
        f: &Fx,
        transfer_id: VaultTransferId,
        operation: VaultTransferOperationId,
        vault_snapshot: VaultSnapshotId,
        session: Option<AuthSessionId>,
    ) -> VerifiedRelayStoredAssertion {
        match session {
            Some(session) => VerifiedRelayStoredAssertion::from_server_verification_with_session(
                f.account,
                transfer_id,
                operation,
                vault_snapshot,
                100,
                at(0),
                at(300),
                session.session_binding(),
            ),
            None => VerifiedRelayStoredAssertion::from_server_verification(
                f.account,
                transfer_id,
                operation,
                vault_snapshot,
                100,
                at(0),
                at(300),
            ),
        }
    }

    fn create_via_endpoint(
        endpoint: &VaultTransferEndpoint<'_>,
        f: &Fx,
    ) -> (
        VaultTransfer,
        VaultTransferId,
        VaultTransferOperationId,
        VaultSnapshotId,
    ) {
        let transfer_id = VaultTransferId::new();
        let operation = VaultTransferOperationId::new();
        let vault_snapshot = VaultSnapshotId::new();
        let outcome = endpoint
            .create_transfer(
                &source_scope(f),
                transfer_id,
                operation,
                grant(
                    f,
                    f.primary,
                    SensitiveAction::TransferVault {
                        destination_device: f.secondary,
                    },
                    operation,
                    Some(f.source_session),
                ),
                pairing(
                    f,
                    transfer_id,
                    operation,
                    vault_snapshot,
                    Some(f.source_session),
                ),
                &snapshot(f, f.primary, OtherActiveVaultTransfer::None),
                at(0),
            )
            .unwrap();
        (outcome.transfer, transfer_id, operation, vault_snapshot)
    }

    /// Tạo lưu tạm qua endpoint rồi lái tới `Transferring` gửi
    /// đủ qua endpoint begin/progress máy nguồn.
    fn store_forward_transferring(
        endpoint: &VaultTransferEndpoint<'_>,
        f: &Fx,
    ) -> (VaultTransfer, VaultTransferId, VaultSnapshotId) {
        let transfer_id = VaultTransferId::new();
        let operation = VaultTransferOperationId::new();
        let vault_snapshot = VaultSnapshotId::new();
        let mut transfer = endpoint
            .create_transfer(
                &source_scope(f),
                transfer_id,
                operation,
                grant(
                    f,
                    f.primary,
                    SensitiveAction::TransferVault {
                        destination_device: f.secondary,
                    },
                    operation,
                    Some(f.source_session),
                ),
                pairing_channel(
                    f,
                    transfer_id,
                    operation,
                    vault_snapshot,
                    VaultTransferChannel::StoreAndForward,
                    Some(f.source_session),
                ),
                &snapshot(f, f.primary, OtherActiveVaultTransfer::None),
                at(0),
            )
            .unwrap()
            .transfer;
        let snap = snapshot(f, f.primary, OtherActiveVaultTransfer::ThisTransfer);
        endpoint
            .begin_transfer(
                &source_scope(f),
                &mut transfer,
                VaultTransferOperationId::new(),
                &snap,
                at(0),
            )
            .unwrap();
        endpoint
            .report_progress(
                &source_scope(f),
                &mut transfer,
                VaultTransferOperationId::new(),
                100,
                &snap,
                at(0),
            )
            .unwrap();
        (transfer, transfer_id, vault_snapshot)
    }

    fn assert_generic(error: VaultTransferEndpointError, f: &Fx) {
        assert_eq!(error, VaultTransferEndpointError);
        assert_eq!(error.public_code(), "vault.transfer_not_available");
        assert_eq!(format!("{error:?}"), "VaultTransferEndpointError");
        assert_eq!(format!("{error:#?}"), "VaultTransferEndpointError");
        assert_eq!(error.to_string(), "vault transfer not available");
        for rendered in [format!("{error:?}"), error.to_string()] {
            assert!(!rendered.contains(&f.account.to_string()));
            assert!(!rendered.contains(&f.primary.to_string()));
            assert!(!rendered.contains(&T0.to_string()));
        }
        assert!(std::error::Error::source(&error).is_none());
    }

    #[test]
    fn happy_create_retry_confirm_and_initiate_bind_presenter_session() {
        let (store, f) = setup();
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        assert_eq!(format!("{endpoint:?}"), "VaultTransferEndpoint(..)");

        let (mut transfer, transfer_id, operation, vault_snapshot) =
            create_via_endpoint(&endpoint, &f);
        assert_eq!(transfer.phase(), VaultTransferPhase::Paired);
        assert_eq!(transfer.generation(), 1);

        // Exact-retry cùng phiên nguồn: ack, không đổi trạng thái.
        let outcome = endpoint
            .retry_create_transfer(
                &source_scope(&f),
                &mut transfer,
                operation,
                grant(
                    &f,
                    f.primary,
                    SensitiveAction::TransferVault {
                        destination_device: f.secondary,
                    },
                    operation,
                    Some(f.source_session),
                ),
                pairing(
                    &f,
                    transfer_id,
                    operation,
                    vault_snapshot,
                    Some(f.source_session),
                ),
                &snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                at(0),
            )
            .unwrap();
        assert_eq!(outcome, VaultTransferOutcome::AlreadyApplied);
        assert_eq!(transfer.generation(), 1);

        // Lái aggregate tới Transferring qua endpoint
        // begin/progress máy nguồn, confirm qua endpoint bởi
        // máy đích khẳng định bind phiên đích, rồi initiate qua
        // endpoint bởi máy đích bind phiên đích.
        let snap = snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer);
        endpoint
            .begin_transfer(
                &source_scope(&f),
                &mut transfer,
                VaultTransferOperationId::new(),
                &snap,
                at(0),
            )
            .unwrap();
        endpoint
            .report_progress(
                &source_scope(&f),
                &mut transfer,
                VaultTransferOperationId::new(),
                100,
                &snap,
                at(0),
            )
            .unwrap();
        let confirm_operation = VaultTransferOperationId::new();
        let outcome = endpoint
            .confirm_receipt(
                &destination_scope(&f),
                &mut transfer,
                confirm_operation,
                receipt(
                    &f,
                    transfer_id,
                    confirm_operation,
                    vault_snapshot,
                    Some(f.destination_session),
                ),
                &snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
                at(0),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            VaultTransferOutcome::ReceiptVerified { .. }
        ));
        assert_eq!(transfer.phase(), VaultTransferPhase::ReceivedVerified);
        let initiate_operation = VaultTransferOperationId::new();
        let outcome = endpoint
            .initiate_promotion(
                &destination_scope(&f),
                &mut transfer,
                initiate_operation,
                grant(
                    &f,
                    f.secondary,
                    SensitiveAction::PromoteVaultTransfer {
                        destination_device: f.secondary,
                    },
                    initiate_operation,
                    Some(f.destination_session),
                ),
                &snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
                at(0),
            )
            .unwrap();
        assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));
        assert_eq!(transfer.phase(), VaultTransferPhase::PromotePending);
    }

    #[test]
    fn create_generic_matrix_unbound_cross_session_presenter_snapshot_stale() {
        let (store, f) = setup();
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);

        // Grant không bind / bind phiên đích, khẳng định ghép
        // cặp không bind / bind chéo phiên đích / bind phiên lạ
        // (grant đúng), presenter là đích / actor ảnh chụp lệch
        // presenter / scope stale: cùng một lỗi generic, không
        // aggregate nào được tạo.
        let stranger = new_session();
        for (session, pairing_session, presenter_scope, actor, verified) in [
            (None, Some(f.source_session), source_scope(&f), f.primary, 0),
            (
                Some(f.destination_session),
                Some(f.source_session),
                source_scope(&f),
                f.primary,
                0,
            ),
            (Some(f.source_session), None, source_scope(&f), f.primary, 0),
            (
                Some(f.source_session),
                Some(f.destination_session),
                source_scope(&f),
                f.primary,
                0,
            ),
            (
                Some(f.source_session),
                Some(stranger),
                source_scope(&f),
                f.primary,
                0,
            ),
            (
                Some(f.source_session),
                Some(f.source_session),
                destination_scope(&f),
                f.secondary,
                0,
            ),
            (
                Some(f.source_session),
                Some(f.source_session),
                source_scope(&f),
                f.secondary,
                0,
            ),
        ] {
            let transfer_id = VaultTransferId::new();
            let operation = VaultTransferOperationId::new();
            let error = endpoint
                .create_transfer(
                    &presenter_scope,
                    transfer_id,
                    operation,
                    grant(
                        &f,
                        f.primary,
                        SensitiveAction::TransferVault {
                            destination_device: f.secondary,
                        },
                        operation,
                        session,
                    ),
                    pairing(
                        &f,
                        transfer_id,
                        operation,
                        VaultSnapshotId::new(),
                        pairing_session,
                    ),
                    &snapshot(&f, actor, OtherActiveVaultTransfer::None),
                    at(verified),
                )
                .unwrap_err();
            assert_generic(error, &f);
        }
        let transfer_id = VaultTransferId::new();
        let operation = VaultTransferOperationId::new();
        let stale = scope(&f, f.primary, f.source_session, -(MAX_AGE as i64) - 1);
        assert_generic(
            endpoint
                .create_transfer(
                    &stale,
                    transfer_id,
                    operation,
                    grant(
                        &f,
                        f.primary,
                        SensitiveAction::TransferVault {
                            destination_device: f.secondary,
                        },
                        operation,
                        Some(f.source_session),
                    ),
                    pairing(
                        &f,
                        transfer_id,
                        operation,
                        VaultSnapshotId::new(),
                        Some(f.source_session),
                    ),
                    &snapshot(&f, f.primary, OtherActiveVaultTransfer::None),
                    at(0),
                )
                .unwrap_err(),
            &f,
        );

        // Sau ma trận lỗi, đường đúng vẫn tạo được (không đốt
        // trạng thái store/phiên).
        let (transfer, ..) = create_via_endpoint(&endpoint, &f);
        assert_eq!(transfer.phase(), VaultTransferPhase::Paired);
    }

    #[test]
    fn dead_or_unregistered_session_generic_no_state_change() {
        let (store, f) = setup();
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, transfer_id, operation, vault_snapshot) =
            create_via_endpoint(&endpoint, &f);

        // Phiên chưa register trình retry: generic, không ack,
        // aggregate nguyên vẹn.
        let stranger = new_session();
        assert_generic(
            endpoint
                .retry_create_transfer(
                    &scope(&f, f.primary, stranger, 0),
                    &mut transfer,
                    operation,
                    grant(
                        &f,
                        f.primary,
                        SensitiveAction::TransferVault {
                            destination_device: f.secondary,
                        },
                        operation,
                        Some(stranger),
                    ),
                    pairing(&f, transfer_id, operation, vault_snapshot, Some(stranger)),
                    &snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                    at(0),
                )
                .unwrap_err(),
            &f,
        );
        assert_eq!(transfer.generation(), 1);

        // Thu hồi phiên nguồn rồi trình đúng phiên đó: generic
        // kể cả exact-retry (không ack cho phiên đã chết).
        store.revoke_session(f.account, f.source_session).unwrap();
        assert_generic(
            endpoint
                .retry_create_transfer(
                    &source_scope(&f),
                    &mut transfer,
                    operation,
                    grant(
                        &f,
                        f.primary,
                        SensitiveAction::TransferVault {
                            destination_device: f.secondary,
                        },
                        operation,
                        Some(f.source_session),
                    ),
                    pairing(
                        &f,
                        transfer_id,
                        operation,
                        vault_snapshot,
                        Some(f.source_session),
                    ),
                    &snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                    at(0),
                )
                .unwrap_err(),
            &f,
        );
        assert_eq!(transfer.generation(), 1);

        // Đăng nhập lại phiên nguồn mới: grant bind phiên cũ,
        // khẳng định ghép cặp bind phiên cũ/không bind đều
        // không ack; cả hai tươi bind phiên mới ack exact-retry.
        let fresh = new_session();
        store
            .register_session(f.account, f.primary, fresh, at(-10), at(100_000))
            .unwrap();
        for (session, pairing_session, ack) in [
            (Some(f.source_session), Some(fresh), false),
            (Some(fresh), Some(f.source_session), false),
            (Some(fresh), None, false),
            (Some(fresh), Some(fresh), true),
        ] {
            let result = endpoint.retry_create_transfer(
                &scope(&f, f.primary, fresh, 0),
                &mut transfer,
                operation,
                grant(
                    &f,
                    f.primary,
                    SensitiveAction::TransferVault {
                        destination_device: f.secondary,
                    },
                    operation,
                    session,
                ),
                pairing(&f, transfer_id, operation, vault_snapshot, pairing_session),
                &snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                at(0),
            );
            if ack {
                assert_eq!(result.unwrap(), VaultTransferOutcome::AlreadyApplied);
            } else {
                assert_generic(result.unwrap_err(), &f);
            }
        }
        assert_eq!(transfer.generation(), 1);
    }

    #[test]
    fn initiate_presenter_and_binding_generic_no_state_change() {
        let (store, f) = setup();
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, ..) = create_via_endpoint(&endpoint, &f);
        let generation = transfer.generation();

        // Presenter nguồn initiate / grant đích không bind /
        // grant bind phiên nguồn trình ở phiên đích: generic,
        // aggregate nguyên vẹn (pha Paired cũng chưa initiate
        // được, nhưng lỗi không phân biệt nguyên nhân).
        for (presenter_scope, actor, session) in [
            (source_scope(&f), f.primary, Some(f.source_session)),
            (destination_scope(&f), f.secondary, None),
            (destination_scope(&f), f.secondary, Some(f.source_session)),
        ] {
            let operation = VaultTransferOperationId::new();
            assert_generic(
                endpoint
                    .initiate_promotion(
                        &presenter_scope,
                        &mut transfer,
                        operation,
                        grant(
                            &f,
                            f.secondary,
                            SensitiveAction::PromoteVaultTransfer {
                                destination_device: f.secondary,
                            },
                            operation,
                            session,
                        ),
                        &snapshot(&f, actor, OtherActiveVaultTransfer::ThisTransfer),
                        at(0),
                    )
                    .unwrap_err(),
                &f,
            );
            assert_eq!(transfer.generation(), generation);
            assert_eq!(transfer.phase(), VaultTransferPhase::Paired);
        }
    }

    #[test]
    fn qa_presenter_isolation_and_expired_session_generic() {
        let (store, f) = setup();
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, transfer_id, operation, vault_snapshot) =
            create_via_endpoint(&endpoint, &f);

        // Retry bởi máy đích (presenter sai vai, phiên đích sống,
        // grant bind đúng phiên nguồn): generic, không ack.
        assert_generic(
            endpoint
                .retry_create_transfer(
                    &destination_scope(&f),
                    &mut transfer,
                    operation,
                    grant(
                        &f,
                        f.primary,
                        SensitiveAction::TransferVault {
                            destination_device: f.secondary,
                        },
                        operation,
                        Some(f.source_session),
                    ),
                    pairing(
                        &f,
                        transfer_id,
                        operation,
                        vault_snapshot,
                        Some(f.source_session),
                    ),
                    &snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
                    at(0),
                )
                .unwrap_err(),
            &f,
        );
        assert_eq!(transfer.generation(), 1);

        // Phiên nguồn đã hết hạn nhưng scope tươi: generic kể cả
        // exact-retry bind đúng phiên đó, aggregate nguyên vẹn.
        let expired = new_session();
        store
            .register_session(f.account, f.primary, expired, at(-100), at(-10))
            .unwrap();
        assert_generic(
            endpoint
                .retry_create_transfer(
                    &scope(&f, f.primary, expired, 0),
                    &mut transfer,
                    operation,
                    grant(
                        &f,
                        f.primary,
                        SensitiveAction::TransferVault {
                            destination_device: f.secondary,
                        },
                        operation,
                        Some(expired),
                    ),
                    pairing(&f, transfer_id, operation, vault_snapshot, Some(expired)),
                    &snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                    at(0),
                )
                .unwrap_err(),
            &f,
        );
        assert_eq!(transfer.generation(), 1);

        // Initiate ở ReceivedVerified bởi presenter nguồn (pha
        // hợp lệ, grant đích bind đúng phiên đích): chỉ cổng
        // presenter của endpoint chặn, generic, nguyên vẹn.
        let policy = VaultTransferPolicy::cto();
        let snap = snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer);
        transfer
            .begin_transfer(VaultTransferOperationId::new(), &snap, policy, at(0))
            .unwrap();
        transfer
            .report_progress(VaultTransferOperationId::new(), &snap, 100, policy, at(0))
            .unwrap();
        let confirm_operation = VaultTransferOperationId::new();
        endpoint
            .confirm_receipt(
                &destination_scope(&f),
                &mut transfer,
                confirm_operation,
                receipt(
                    &f,
                    transfer_id,
                    confirm_operation,
                    vault_snapshot,
                    Some(f.destination_session),
                ),
                &snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
                at(0),
            )
            .unwrap();
        let generation = transfer.generation();
        let initiate_operation = VaultTransferOperationId::new();
        assert_generic(
            endpoint
                .initiate_promotion(
                    &source_scope(&f),
                    &mut transfer,
                    initiate_operation,
                    grant(
                        &f,
                        f.secondary,
                        SensitiveAction::PromoteVaultTransfer {
                            destination_device: f.secondary,
                        },
                        initiate_operation,
                        Some(f.destination_session),
                    ),
                    &snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                    at(0),
                )
                .unwrap_err(),
            &f,
        );
        assert_eq!(transfer.generation(), generation);
        assert_eq!(transfer.phase(), VaultTransferPhase::ReceivedVerified);
    }

    #[test]
    fn confirm_generic_matrix_unbound_cross_stranger_presenter_stale_dead() {
        let (store, f) = setup();
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, transfer_id, _operation, vault_snapshot) =
            create_via_endpoint(&endpoint, &f);
        let policy = VaultTransferPolicy::cto();
        let snap = snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer);
        transfer
            .begin_transfer(VaultTransferOperationId::new(), &snap, policy, at(0))
            .unwrap();
        transfer
            .report_progress(VaultTransferOperationId::new(), &snap, 100, policy, at(0))
            .unwrap();
        let generation = transfer.generation();
        let operation = VaultTransferOperationId::new();
        let stranger = new_session();

        // Khẳng định không bind / bind chéo phiên nguồn / bind
        // phiên lạ, presenter nguồn, actor ảnh chụp lệch, scope
        // đích stale: cùng một lỗi generic, aggregate nguyên
        // vẹn, định danh thao tác không cháy.
        for (presenter_scope, actor, session) in [
            (destination_scope(&f), f.secondary, None),
            (destination_scope(&f), f.secondary, Some(f.source_session)),
            (destination_scope(&f), f.secondary, Some(stranger)),
            (source_scope(&f), f.primary, Some(f.destination_session)),
            (
                destination_scope(&f),
                f.primary,
                Some(f.destination_session),
            ),
            (
                scope(
                    &f,
                    f.secondary,
                    f.destination_session,
                    -(MAX_AGE as i64) - 1,
                ),
                f.secondary,
                Some(f.destination_session),
            ),
        ] {
            assert_generic(
                endpoint
                    .confirm_receipt(
                        &presenter_scope,
                        &mut transfer,
                        operation,
                        receipt(&f, transfer_id, operation, vault_snapshot, session),
                        &snapshot(&f, actor, OtherActiveVaultTransfer::ThisTransfer),
                        at(0),
                    )
                    .unwrap_err(),
                &f,
            );
            assert_eq!(transfer.phase(), VaultTransferPhase::Transferring);
            assert_eq!(transfer.generation(), generation);
        }

        // Thu hồi phiên đích: khẳng định bind đúng phiên đó
        // vẫn generic (phiên chết không confirm được).
        store
            .revoke_session(f.account, f.destination_session)
            .unwrap();
        assert_generic(
            endpoint
                .confirm_receipt(
                    &destination_scope(&f),
                    &mut transfer,
                    operation,
                    receipt(
                        &f,
                        transfer_id,
                        operation,
                        vault_snapshot,
                        Some(f.destination_session),
                    ),
                    &snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
                    at(0),
                )
                .unwrap_err(),
            &f,
        );
        assert_eq!(transfer.phase(), VaultTransferPhase::Transferring);
        assert_eq!(transfer.generation(), generation);

        // Đăng nhập lại phiên đích mới: khẳng định bind phiên
        // đích cũ không qua, khẳng định tươi bind phiên mới
        // confirm được cùng định danh thao tác.
        let fresh = new_session();
        store
            .register_session(f.account, f.secondary, fresh, at(-10), at(100_000))
            .unwrap();
        assert_generic(
            endpoint
                .confirm_receipt(
                    &scope(&f, f.secondary, fresh, 0),
                    &mut transfer,
                    operation,
                    receipt(
                        &f,
                        transfer_id,
                        operation,
                        vault_snapshot,
                        Some(f.destination_session),
                    ),
                    &snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
                    at(0),
                )
                .unwrap_err(),
            &f,
        );
        let outcome = endpoint
            .confirm_receipt(
                &scope(&f, f.secondary, fresh, 0),
                &mut transfer,
                operation,
                receipt(&f, transfer_id, operation, vault_snapshot, Some(fresh)),
                &snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
                at(0),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            VaultTransferOutcome::ReceiptVerified { .. }
        ));
        assert_eq!(transfer.phase(), VaultTransferPhase::ReceivedVerified);
        let generation = transfer.generation();

        // Thử lại exact confirm: khẳng định không bind/bind
        // phiên đích cũ không ack; khẳng định tươi bind phiên
        // hiện tại ack `AlreadyApplied`, trạng thái nguyên vẹn.
        for session in [None, Some(f.destination_session), Some(f.source_session)] {
            assert_generic(
                endpoint
                    .confirm_receipt(
                        &scope(&f, f.secondary, fresh, 0),
                        &mut transfer,
                        operation,
                        receipt(&f, transfer_id, operation, vault_snapshot, session),
                        &snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
                        at(0),
                    )
                    .unwrap_err(),
                &f,
            );
            assert_eq!(transfer.generation(), generation);
        }
        assert_eq!(
            endpoint
                .confirm_receipt(
                    &scope(&f, f.secondary, fresh, 0),
                    &mut transfer,
                    operation,
                    receipt(&f, transfer_id, operation, vault_snapshot, Some(fresh)),
                    &snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
                    at(0),
                )
                .unwrap(),
            VaultTransferOutcome::AlreadyApplied
        );
        assert_eq!(transfer.generation(), generation);
    }

    #[test]
    fn confirm_store_forward_blocked_no_cleanup_then_happy_deletes() {
        let (store, f) = setup();
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let transfer_id = VaultTransferId::new();
        let operation = VaultTransferOperationId::new();
        let vault_snapshot = VaultSnapshotId::new();
        let mut transfer = endpoint
            .create_transfer(
                &source_scope(&f),
                transfer_id,
                operation,
                grant(
                    &f,
                    f.primary,
                    SensitiveAction::TransferVault {
                        destination_device: f.secondary,
                    },
                    operation,
                    Some(f.source_session),
                ),
                pairing_channel(
                    &f,
                    transfer_id,
                    operation,
                    vault_snapshot,
                    VaultTransferChannel::StoreAndForward,
                    Some(f.source_session),
                ),
                &snapshot(&f, f.primary, OtherActiveVaultTransfer::None),
                at(0),
            )
            .unwrap()
            .transfer;
        // Lái tới Receiving nhận đủ bằng domain trực tiếp
        // (setup; đường endpoint begin/progress/begin-receipt
        // đã phủ ở test remaining_presenter_ops_*).
        let policy = VaultTransferPolicy::cto();
        let snap_source = snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer);
        let snap_destination = snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer);
        transfer
            .begin_transfer(VaultTransferOperationId::new(), &snap_source, policy, at(0))
            .unwrap();
        transfer
            .report_progress(
                VaultTransferOperationId::new(),
                &snap_source,
                100,
                policy,
                at(0),
            )
            .unwrap();
        let stored_operation = VaultTransferOperationId::new();
        transfer
            .mark_stored(
                stored_operation,
                VerifiedRelayStoredAssertion::from_server_verification_with_session(
                    f.account,
                    transfer_id,
                    stored_operation,
                    vault_snapshot,
                    100,
                    at(0),
                    at(300),
                    f.source_session.session_binding(),
                ),
                &snap_source,
                f.source_session.session_binding(),
                policy,
                at(0),
            )
            .unwrap();
        transfer
            .begin_receipt(
                VaultTransferOperationId::new(),
                &snap_destination,
                policy,
                at(0),
            )
            .unwrap();
        transfer
            .report_progress(
                VaultTransferOperationId::new(),
                &snap_destination,
                100,
                policy,
                at(0),
            )
            .unwrap();
        assert_eq!(transfer.phase(), VaultTransferPhase::Receiving);
        let generation = transfer.generation();
        let confirm_operation = VaultTransferOperationId::new();

        // Confirm bị chặn vì binding: generic, cleanup giữ
        // `NotRequired` (không hiệu ứng xóa nào phát ra).
        for session in [None, Some(f.source_session)] {
            assert_generic(
                endpoint
                    .confirm_receipt(
                        &destination_scope(&f),
                        &mut transfer,
                        confirm_operation,
                        receipt(&f, transfer_id, confirm_operation, vault_snapshot, session),
                        &snap_destination,
                        at(0),
                    )
                    .unwrap_err(),
                &f,
            );
            assert_eq!(transfer.phase(), VaultTransferPhase::Receiving);
            assert_eq!(
                transfer.relay_cleanup_state(),
                RelayCleanupState::NotRequired
            );
            assert_eq!(transfer.generation(), generation);
        }

        // Bind đúng phiên đích: ReceiptVerified kèm xóa relay,
        // cleanup vào `Pending`.
        match endpoint
            .confirm_receipt(
                &destination_scope(&f),
                &mut transfer,
                confirm_operation,
                receipt(
                    &f,
                    transfer_id,
                    confirm_operation,
                    vault_snapshot,
                    Some(f.destination_session),
                ),
                &snap_destination,
                at(0),
            )
            .unwrap()
        {
            VaultTransferOutcome::ReceiptVerified { effects } => {
                assert!(
                    effects.contains(&VaultTransferEffect::DeleteRelayCiphertext { transfer_id })
                );
                assert!(
                    effects.contains(&VaultTransferEffect::InvalidateRelaySession { transfer_id })
                );
            }
            _ => panic!("confirm lưu tạm bind đúng phiên đích phải qua"),
        }
        assert_eq!(transfer.phase(), VaultTransferPhase::ReceivedVerified);
        assert_eq!(transfer.relay_cleanup_state(), RelayCleanupState::Pending);
    }
    #[test]
    fn mark_stored_happy_and_retry_bind_source_session() {
        let (store, f) = setup();
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, transfer_id, vault_snapshot) = store_forward_transferring(&endpoint, &f);
        let operation = VaultTransferOperationId::new();

        // Bind đúng phiên nguồn: StoredOnRelay, audit + notify,
        // retention neo mốc lưu theo chính sách CTO nội bộ.
        assert_eq!(
            endpoint
                .mark_stored(
                    &source_scope(&f),
                    &mut transfer,
                    operation,
                    stored(
                        &f,
                        transfer_id,
                        operation,
                        vault_snapshot,
                        Some(f.source_session),
                    ),
                    &snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                    at(0),
                )
                .unwrap(),
            VaultTransferOutcome::Applied {
                effects: vec![
                    VaultTransferEffect::RecordAudit {
                        kind: VaultTransferAuditKind::StoredOnRelay,
                    },
                    VaultTransferEffect::NotifyTransferEvent {
                        kind: VaultTransferNotificationKind::StoredOnRelay,
                        source_device_id: f.primary,
                        destination_device_id: f.secondary,
                    },
                ],
            }
        );
        assert_eq!(transfer.phase(), VaultTransferPhase::StoredOnRelay);
        assert_eq!(transfer.stored_at(), Some(at(0)));
        assert_eq!(transfer.retention_deadline(), Some(at(604_800)));
        let generation = transfer.generation();

        // Thử lại exact cùng phiên, khẳng định tươi bind đúng
        // phiên: ack, retention không đặt lại.
        assert_eq!(
            endpoint
                .mark_stored(
                    &source_scope(&f),
                    &mut transfer,
                    operation,
                    stored(
                        &f,
                        transfer_id,
                        operation,
                        vault_snapshot,
                        Some(f.source_session),
                    ),
                    &snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                    at(10),
                )
                .unwrap(),
            VaultTransferOutcome::AlreadyApplied
        );
        assert_eq!(transfer.generation(), generation);
        assert_eq!(transfer.retention_deadline(), Some(at(604_800)));

        // Đăng nhập lại phiên nguồn mới: khẳng định bind phiên
        // cũ/không bind/bind phiên đích đều không ack generic;
        // khẳng định tươi bind phiên mới ack, retention giữ
        // nguyên.
        let fresh = new_session();
        store
            .register_session(f.account, f.primary, fresh, at(-10), at(100_000))
            .unwrap();
        for session in [Some(f.source_session), None, Some(f.destination_session)] {
            assert_generic(
                endpoint
                    .mark_stored(
                        &scope(&f, f.primary, fresh, 10),
                        &mut transfer,
                        operation,
                        stored(&f, transfer_id, operation, vault_snapshot, session),
                        &snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                        at(10),
                    )
                    .unwrap_err(),
                &f,
            );
            assert_eq!(transfer.generation(), generation);
            assert_eq!(transfer.retention_deadline(), Some(at(604_800)));
        }
        assert_eq!(
            endpoint
                .mark_stored(
                    &scope(&f, f.primary, fresh, 10),
                    &mut transfer,
                    operation,
                    stored(&f, transfer_id, operation, vault_snapshot, Some(fresh),),
                    &snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                    at(10),
                )
                .unwrap(),
            VaultTransferOutcome::AlreadyApplied
        );
        assert_eq!(transfer.generation(), generation);
        assert_eq!(transfer.stored_at(), Some(at(0)));
        assert_eq!(transfer.retention_deadline(), Some(at(604_800)));
    }

    #[test]
    fn mark_stored_generic_matrix_unbound_cross_presenter_snapshot_stale_dead() {
        let (store, f) = setup();
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, transfer_id, vault_snapshot) = store_forward_transferring(&endpoint, &f);
        let generation = transfer.generation();
        let operation = VaultTransferOperationId::new();
        let stranger = new_session();
        let fresh = new_session();
        store
            .register_session(f.account, f.primary, fresh, at(-10), at(100_000))
            .unwrap();
        let other_account = AccountId::new();
        let snapshot_other_account = || {
            VaultTransferSnapshot::new(
                other_account,
                AccountState::Active,
                AccountRestriction::None,
                f.primary,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedSecondary,
                Some(f.primary),
                DeviceTrustState::TrustedPrimary,
                OtherActiveVaultTransfer::ThisTransfer,
            )
        };

        // Không bind / bind chéo phiên đích / bind phiên lạ /
        // bind phiên nguồn cũ trình ở scope phiên mới /
        // presenter đích / actor ảnh chụp lệch / ảnh chụp khác
        // tài khoản scope / aggregate khác tài khoản scope /
        // scope stale / phiên chưa register: cùng một lỗi
        // generic, aggregate nguyên vẹn, thao tác không cháy.
        for (presenter_scope, snap, session) in [
            (
                source_scope(&f),
                snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                None,
            ),
            (
                source_scope(&f),
                snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                Some(f.destination_session),
            ),
            (
                source_scope(&f),
                snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                Some(stranger),
            ),
            (
                scope(&f, f.primary, fresh, 0),
                snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                Some(f.source_session),
            ),
            (
                destination_scope(&f),
                snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
                Some(f.source_session),
            ),
            (
                source_scope(&f),
                snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
                Some(f.source_session),
            ),
            (
                source_scope(&f),
                snapshot_other_account(),
                Some(f.source_session),
            ),
            (
                AuthenticatedScope::from_server_verification(
                    other_account,
                    f.primary,
                    f.source_session,
                    at(0),
                ),
                snapshot_other_account(),
                Some(f.source_session),
            ),
            (
                scope(&f, f.primary, f.source_session, -(MAX_AGE as i64) - 1),
                snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                Some(f.source_session),
            ),
            (
                scope(&f, f.primary, stranger, 0),
                snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                Some(stranger),
            ),
        ] {
            assert_generic(
                endpoint
                    .mark_stored(
                        &presenter_scope,
                        &mut transfer,
                        operation,
                        stored(&f, transfer_id, operation, vault_snapshot, session),
                        &snap,
                        at(0),
                    )
                    .unwrap_err(),
                &f,
            );
            assert_eq!(transfer.phase(), VaultTransferPhase::Transferring);
            assert_eq!(transfer.generation(), generation);
            assert_eq!(transfer.stored_at(), None);
            assert_eq!(transfer.retention_deadline(), None);
        }

        // Thu hồi phiên nguồn: khẳng định bind đúng phiên đó
        // vẫn generic. Phiên đã hết hạn nhưng scope tươi cũng
        // generic kể cả bind đúng phiên đó.
        store.revoke_session(f.account, f.source_session).unwrap();
        assert_generic(
            endpoint
                .mark_stored(
                    &source_scope(&f),
                    &mut transfer,
                    operation,
                    stored(
                        &f,
                        transfer_id,
                        operation,
                        vault_snapshot,
                        Some(f.source_session),
                    ),
                    &snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                    at(0),
                )
                .unwrap_err(),
            &f,
        );
        let expired = new_session();
        store
            .register_session(f.account, f.primary, expired, at(-100), at(-10))
            .unwrap();
        assert_generic(
            endpoint
                .mark_stored(
                    &scope(&f, f.primary, expired, 0),
                    &mut transfer,
                    operation,
                    stored(&f, transfer_id, operation, vault_snapshot, Some(expired)),
                    &snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                    at(0),
                )
                .unwrap_err(),
            &f,
        );
        assert_eq!(transfer.phase(), VaultTransferPhase::Transferring);
        assert_eq!(transfer.generation(), generation);

        // Sau ma trận lỗi, phiên nguồn mới + khẳng định tươi
        // bind phiên mới lưu được cùng định danh thao tác.
        endpoint
            .mark_stored(
                &scope(&f, f.primary, fresh, 0),
                &mut transfer,
                operation,
                stored(&f, transfer_id, operation, vault_snapshot, Some(fresh)),
                &snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                at(0),
            )
            .unwrap();
        assert_eq!(transfer.phase(), VaultTransferPhase::StoredOnRelay);
        assert_eq!(transfer.retention_deadline(), Some(at(604_800)));
    }

    #[test]
    fn mark_stored_revoked_presenter_generic_no_state_change() {
        let (store, f) = setup();
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, transfer_id, vault_snapshot) = store_forward_transferring(&endpoint, &f);
        let generation = transfer.generation();
        // Grant sổ thiết bị cửa sổ ngắn như fixture endpoint sổ
        // thiết bị (helper `grant` cửa sổ 300 vượt trần enroll/
        // revoke).
        let device_grant = |actor: DeviceId,
                            action: SensitiveAction,
                            operation: DeviceOperationId,
                            session: AuthSessionId,
                            now_offset: i64,
                            method: ReauthenticationMethod| {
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
                    VerifiedReauthentication::from_server_verification_with_binding_and_session(
                        f.account,
                        Some(actor),
                        SensitiveOperationId::from_uuid(operation.as_uuid()).unwrap(),
                        action,
                        method,
                        at(now_offset - 10),
                        at(now_offset + 100),
                        SensitiveGrantBinding {
                            param_digest: [1; 32],
                            fence_digest: [2; 32],
                            audience_digest: [3; 32],
                            digest_version: 1,
                        },
                        Some(session.session_binding()),
                    ),
                ),
                SensitiveActionPolicy {
                    max_reauthentication_window_secs: 300,
                },
                at(now_offset),
            )
            .unwrap()
        };

        // Enroll máy phụ rồi thu hồi máy chính (presenter
        // nguồn) qua endpoint sổ thiết bị thật trên cùng store:
        // phiên nguồn còn sống nhưng thiết bị trình diện đã
        // `Revoked` trong sổ.
        let registry = DeviceRegistryEndpoint::new(&store, MAX_AGE);
        let registry_snapshot = DeviceRegistrySnapshot {
            account_id: f.account,
            account_state: AccountState::Active,
            restriction: AccountRestriction::None,
            primary_device_id: f.primary,
        };
        let pending_binding = PendingDeviceBinding {
            fingerprint_digest: [7; 32],
            platform_digest: [9; 32],
            digest_version: 1,
        };
        let pending_id = PendingDeviceEnrollmentId::new();
        registry
            .begin_pending_device(
                &destination_scope(&f),
                1,
                &registry_snapshot,
                VerifiedPendingDeviceRequestAssertion::from_server_verification_with_session(
                    f.account,
                    pending_id,
                    f.secondary,
                    pending_binding,
                    at(0),
                    at(110),
                    f.destination_session.session_binding(),
                ),
                at(10),
            )
            .unwrap();
        let enroll_operation = DeviceOperationId::new();
        registry
            .enroll_device(
                &source_scope(&f),
                2,
                enroll_operation,
                f.secondary,
                &registry_snapshot,
                EnrollmentEvidence::PrimaryDeviceApproval {
                    assertion:
                        VerifiedPrimaryDeviceApprovalAssertion::from_server_verification_with_session(
                            f.account,
                            enroll_operation,
                            f.primary,
                            f.secondary,
                            pending_id,
                            pending_binding,
                            at(10),
                            at(110),
                            f.source_session.session_binding(),
                        ),
                    grant: device_grant(
                        f.primary,
                        SensitiveAction::AddDevice {
                            new_device: f.secondary,
                        },
                        enroll_operation,
                        f.source_session,
                        20,
                        ReauthenticationMethod::VaultPassword,
                    ),
                },
                at(20),
                            Some(expected_grant_binding()),
            )
            .unwrap();
        let revoke_operation = DeviceOperationId::new();
        registry
            .revoke_device(
                &destination_scope(&f),
                3,
                revoke_operation,
                f.primary,
                &registry_snapshot,
                device_grant(
                    f.secondary,
                    SensitiveAction::RevokeDevice {
                        target_device: f.primary,
                    },
                    revoke_operation,
                    f.destination_session,
                    30,
                    ReauthenticationMethod::RecoveryKey,
                ),
                at(30),
                expected_grant_binding(),
            )
            .unwrap();

        // Presenter nguồn đã Revoked: generic dù khẳng định
        // bind đúng phiên nguồn còn sống, aggregate nguyên vẹn.
        let operation = VaultTransferOperationId::new();
        assert_generic(
            endpoint
                .mark_stored(
                    &scope(&f, f.primary, f.source_session, 30),
                    &mut transfer,
                    operation,
                    stored(
                        &f,
                        transfer_id,
                        operation,
                        vault_snapshot,
                        Some(f.source_session),
                    ),
                    &snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                    at(30),
                )
                .unwrap_err(),
            &f,
        );
        assert_eq!(transfer.phase(), VaultTransferPhase::Transferring);
        assert_eq!(transfer.generation(), generation);
        assert_eq!(transfer.stored_at(), None);
        assert_eq!(transfer.retention_deadline(), None);
    }

    #[test]
    fn remaining_presenter_ops_happy_begin_progress_receipt_cancel_complete() {
        let (store, f) = setup();
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);

        // Begin/progress: presenter sai vai generic, đúng vai
        // nguồn qua endpoint, exact-retry begin ack.
        let (mut transfer, transfer_id, _operation, vault_snapshot) =
            create_via_endpoint(&endpoint, &f);
        let begin_operation = VaultTransferOperationId::new();
        assert_generic(
            endpoint
                .begin_transfer(
                    &destination_scope(&f),
                    &mut transfer,
                    begin_operation,
                    &snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
                    at(0),
                )
                .unwrap_err(),
            &f,
        );
        assert_eq!(transfer.phase(), VaultTransferPhase::Paired);
        let outcome = endpoint
            .begin_transfer(
                &source_scope(&f),
                &mut transfer,
                begin_operation,
                &snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                at(0),
            )
            .unwrap();
        assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));
        assert_eq!(transfer.phase(), VaultTransferPhase::Transferring);
        let outcome = endpoint
            .begin_transfer(
                &source_scope(&f),
                &mut transfer,
                begin_operation,
                &snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                at(0),
            )
            .unwrap();
        assert_eq!(outcome, VaultTransferOutcome::AlreadyApplied);

        // Progress trục gửi: đích trình generic, nguồn qua.
        assert_generic(
            endpoint
                .report_progress(
                    &destination_scope(&f),
                    &mut transfer,
                    VaultTransferOperationId::new(),
                    100,
                    &snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
                    at(0),
                )
                .unwrap_err(),
            &f,
        );
        endpoint
            .report_progress(
                &source_scope(&f),
                &mut transfer,
                VaultTransferOperationId::new(),
                100,
                &snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                at(0),
            )
            .unwrap();

        // Confirm + initiate qua endpoint, effectuate domain
        // trực tiếp (setup hệ thống), complete qua endpoint
        // bởi máy đích sau cửa sổ hủy 24 giờ; nguồn trình
        // complete generic trước đó.
        let confirm_operation = VaultTransferOperationId::new();
        endpoint
            .confirm_receipt(
                &destination_scope(&f),
                &mut transfer,
                confirm_operation,
                receipt(
                    &f,
                    transfer_id,
                    confirm_operation,
                    vault_snapshot,
                    Some(f.destination_session),
                ),
                &snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
                at(0),
            )
            .unwrap();
        let initiate_operation = VaultTransferOperationId::new();
        endpoint
            .initiate_promotion(
                &destination_scope(&f),
                &mut transfer,
                initiate_operation,
                grant(
                    &f,
                    f.secondary,
                    SensitiveAction::PromoteVaultTransfer {
                        destination_device: f.secondary,
                    },
                    initiate_operation,
                    Some(f.destination_session),
                ),
                &snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
                at(0),
            )
            .unwrap();
        let later = 24 * 60 * 60;
        transfer
            .effectuate_promotion(
                VaultTransferOperationId::new(),
                &snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
                f.destination_session.session_binding(),
                VaultTransferPolicy::cto(),
                at(later),
            )
            .unwrap();
        let complete_snapshot = VaultTransferSnapshot::new(
            f.account,
            AccountState::Active,
            AccountRestriction::None,
            f.secondary,
            DeviceTrustState::TrustedSecondary,
            DeviceTrustState::TrustedPrimary,
            Some(f.secondary),
            DeviceTrustState::TrustedPrimary,
            OtherActiveVaultTransfer::ThisTransfer,
        );
        assert_generic(
            endpoint
                .complete_promotion(
                    &scope(&f, f.primary, f.source_session, later),
                    &mut transfer,
                    VaultTransferOperationId::new(),
                    &snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                    at(later),
                )
                .unwrap_err(),
            &f,
        );
        let outcome = endpoint
            .complete_promotion(
                &scope(&f, f.secondary, f.destination_session, later),
                &mut transfer,
                VaultTransferOperationId::new(),
                &complete_snapshot,
                at(later),
            )
            .unwrap();
        assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));
        assert_eq!(transfer.phase(), VaultTransferPhase::Completed);

        // Begin-receipt/progress trục nhận/cancel trên đường
        // store-and-forward: nguồn begin-receipt generic, đích
        // qua, nguồn progress trục nhận generic, đích progress
        // qua, đích cancel qua endpoint.
        let (mut transfer, transfer_id, vault_snapshot) = store_forward_transferring(&endpoint, &f);
        let stored_operation = VaultTransferOperationId::new();
        endpoint
            .mark_stored(
                &source_scope(&f),
                &mut transfer,
                stored_operation,
                stored(
                    &f,
                    transfer_id,
                    stored_operation,
                    vault_snapshot,
                    Some(f.source_session),
                ),
                &snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                at(0),
            )
            .unwrap();
        assert_eq!(transfer.phase(), VaultTransferPhase::StoredOnRelay);
        // Progress ở pha không có trục: generic cả hai presenter.
        assert_generic(
            endpoint
                .report_progress(
                    &source_scope(&f),
                    &mut transfer,
                    VaultTransferOperationId::new(),
                    100,
                    &snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                    at(0),
                )
                .unwrap_err(),
            &f,
        );
        assert_generic(
            endpoint
                .report_progress(
                    &destination_scope(&f),
                    &mut transfer,
                    VaultTransferOperationId::new(),
                    100,
                    &snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
                    at(0),
                )
                .unwrap_err(),
            &f,
        );
        assert_generic(
            endpoint
                .begin_receipt(
                    &source_scope(&f),
                    &mut transfer,
                    VaultTransferOperationId::new(),
                    &snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                    at(0),
                )
                .unwrap_err(),
            &f,
        );
        endpoint
            .begin_receipt(
                &destination_scope(&f),
                &mut transfer,
                VaultTransferOperationId::new(),
                &snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
                at(0),
            )
            .unwrap();
        assert_eq!(transfer.phase(), VaultTransferPhase::Receiving);
        assert_generic(
            endpoint
                .report_progress(
                    &source_scope(&f),
                    &mut transfer,
                    VaultTransferOperationId::new(),
                    100,
                    &snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                    at(0),
                )
                .unwrap_err(),
            &f,
        );
        endpoint
            .report_progress(
                &destination_scope(&f),
                &mut transfer,
                VaultTransferOperationId::new(),
                100,
                &snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
                at(0),
            )
            .unwrap();
        let outcome = endpoint
            .cancel(
                &destination_scope(&f),
                &mut transfer,
                VaultTransferOperationId::new(),
                VaultTransferCancelReason::UserCancelled,
                &snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
                at(0),
            )
            .unwrap();
        assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));
        assert_eq!(transfer.phase(), VaultTransferPhase::Cancelled);
    }

    #[test]
    fn remaining_presenter_ops_dead_session_and_stranger_generic_no_state_change() {
        let (store, f) = setup();
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, _transfer_id, _operation, _vault_snapshot) =
            create_via_endpoint(&endpoint, &f);
        let generation = transfer.generation();

        // Phiên chưa register của đúng máy nguồn: generic,
        // aggregate nguyên vẹn, operation_id không cháy (dùng
        // lại được ở phiên sống).
        let begin_operation = VaultTransferOperationId::new();
        assert_generic(
            endpoint
                .begin_transfer(
                    &scope(&f, f.primary, new_session(), 0),
                    &mut transfer,
                    begin_operation,
                    &snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                    at(0),
                )
                .unwrap_err(),
            &f,
        );
        assert_eq!(transfer.phase(), VaultTransferPhase::Paired);
        assert_eq!(transfer.generation(), generation);
        endpoint
            .begin_transfer(
                &source_scope(&f),
                &mut transfer,
                begin_operation,
                &snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                at(0),
            )
            .unwrap();

        // Cancel bởi thiết bị lạ chưa register phiên: generic;
        // cancel bởi nguồn phiên sống qua.
        let stranger = DeviceId::new();
        assert_generic(
            endpoint
                .cancel(
                    &scope(&f, stranger, new_session(), 0),
                    &mut transfer,
                    VaultTransferOperationId::new(),
                    VaultTransferCancelReason::UserCancelled,
                    &snapshot(&f, stranger, OtherActiveVaultTransfer::ThisTransfer),
                    at(0),
                )
                .unwrap_err(),
            &f,
        );
        assert_eq!(transfer.phase(), VaultTransferPhase::Transferring);
        endpoint
            .cancel(
                &source_scope(&f),
                &mut transfer,
                VaultTransferOperationId::new(),
                VaultTransferCancelReason::UserCancelled,
                &snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                at(0),
            )
            .unwrap();
        assert_eq!(transfer.phase(), VaultTransferPhase::Cancelled);
    }
    /// Ảnh chụp thẩm quyền tùy trạng thái/hạn chế, actor cho
    /// trước (con trỏ vẫn máy nguồn, đích phụ tin cậy).
    fn snapshot_authority(
        f: &Fx,
        actor: DeviceId,
        state: AccountState,
        restriction: AccountRestriction,
    ) -> VaultTransferSnapshot {
        VaultTransferSnapshot::new(
            f.account,
            state,
            restriction,
            f.primary,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            Some(actor),
            if actor == f.primary {
                DeviceTrustState::TrustedPrimary
            } else {
                DeviceTrustState::TrustedSecondary
            },
            OtherActiveVaultTransfer::ThisTransfer,
        )
    }

    /// Ảnh chụp actor hệ thống `None` (đường sessionless):
    /// endpoint presenter phải chối generic.
    fn snapshot_no_actor(f: &Fx) -> VaultTransferSnapshot {
        VaultTransferSnapshot::new(
            f.account,
            AccountState::Active,
            AccountRestriction::None,
            f.primary,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            None,
            DeviceTrustState::Untrusted,
            OtherActiveVaultTransfer::ThisTransfer,
        )
    }

    /// Lái một lần chuyển Local qua endpoint presenter tới
    /// `PromotePending` tại `now` (grant/khẳng định fixture cửa
    /// sổ `[0, 300)` nên `now` phải trong cửa sổ đó): hiệu lực
    /// `now + 86_400`, hạn nhận `now + 604_800` theo policy CTO.
    fn promote_pending_via_endpoint(
        endpoint: &VaultTransferEndpoint<'_>,
        f: &Fx,
        now: i64,
    ) -> (VaultTransfer, VaultTransferId) {
        let transfer_id = VaultTransferId::new();
        let operation = VaultTransferOperationId::new();
        let vault_snapshot = VaultSnapshotId::new();
        let mut transfer = endpoint
            .create_transfer(
                &scope(f, f.primary, f.source_session, now),
                transfer_id,
                operation,
                grant_at(
                    f,
                    f.primary,
                    SensitiveAction::TransferVault {
                        destination_device: f.secondary,
                    },
                    operation,
                    Some(f.source_session),
                    now,
                ),
                pairing_at(
                    f,
                    transfer_id,
                    operation,
                    vault_snapshot,
                    Some(f.source_session),
                    now,
                ),
                &snapshot(f, f.primary, OtherActiveVaultTransfer::None),
                at(now),
            )
            .unwrap()
            .transfer;
        let snap = snapshot(f, f.primary, OtherActiveVaultTransfer::ThisTransfer);
        endpoint
            .begin_transfer(
                &scope(f, f.primary, f.source_session, now),
                &mut transfer,
                VaultTransferOperationId::new(),
                &snap,
                at(now),
            )
            .unwrap();
        endpoint
            .report_progress(
                &scope(f, f.primary, f.source_session, now),
                &mut transfer,
                VaultTransferOperationId::new(),
                100,
                &snap,
                at(now),
            )
            .unwrap();
        let confirm_operation = VaultTransferOperationId::new();
        endpoint
            .confirm_receipt(
                &scope(f, f.secondary, f.destination_session, now),
                &mut transfer,
                confirm_operation,
                receipt_at(
                    f,
                    transfer_id,
                    confirm_operation,
                    vault_snapshot,
                    Some(f.destination_session),
                    now,
                ),
                &snapshot(f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
                at(now),
            )
            .unwrap();
        let initiate_operation = VaultTransferOperationId::new();
        endpoint
            .initiate_promotion(
                &scope(f, f.secondary, f.destination_session, now),
                &mut transfer,
                initiate_operation,
                grant_at(
                    f,
                    f.secondary,
                    SensitiveAction::PromoteVaultTransfer {
                        destination_device: f.secondary,
                    },
                    initiate_operation,
                    Some(f.destination_session),
                    now,
                ),
                &snapshot(f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
                at(now),
            )
            .unwrap();
        assert_eq!(transfer.phase(), VaultTransferPhase::PromotePending);
        assert_eq!(transfer.promote_effective_at(), Some(at(now + 86_400)));
        assert_eq!(transfer.received_deadline(), Some(at(now + 604_800)));
        assert_eq!(transfer.promote_effectuated_at(), None);
        (transfer, transfer_id)
    }

    /// Enroll máy đích `Active` qua endpoint sổ thiết bị trên
    /// cùng store (begin generation 1 -> 2, enroll 2 -> 3) để
    /// promote e2e trình token được.
    fn enroll_secondary(store: &DeviceRegistryBundleStore, f: &Fx) {
        let registry = DeviceRegistryEndpoint::new(store, MAX_AGE);
        let registry_snapshot = DeviceRegistrySnapshot {
            account_id: f.account,
            account_state: AccountState::Active,
            restriction: AccountRestriction::None,
            primary_device_id: f.primary,
        };
        let pending_binding = PendingDeviceBinding {
            fingerprint_digest: [7; 32],
            platform_digest: [9; 32],
            digest_version: 1,
        };
        let pending_id = PendingDeviceEnrollmentId::new();
        registry
            .begin_pending_device(
                &destination_scope(f),
                1,
                &registry_snapshot,
                VerifiedPendingDeviceRequestAssertion::from_server_verification_with_session(
                    f.account,
                    pending_id,
                    f.secondary,
                    pending_binding,
                    at(0),
                    at(110),
                    f.destination_session.session_binding(),
                ),
                at(10),
            )
            .unwrap();
        let enroll_operation = DeviceOperationId::new();
        let enroll_grant = authorize_sensitive_action(
            SensitiveActionContext {
                account_id: f.account,
                account_state: AccountState::Active,
                device_id: Some(f.primary),
                device_trust: DeviceTrustState::TrustedPrimary,
                session_authentication: SessionAuthentication::TrustedDevice,
                restriction: AccountRestriction::None,
            },
            SensitiveAction::AddDevice {
                new_device: f.secondary,
            },
            Some(
                VerifiedReauthentication::from_server_verification_with_binding_and_session(
                    f.account,
                    Some(f.primary),
                    SensitiveOperationId::from_uuid(enroll_operation.as_uuid()).unwrap(),
                    SensitiveAction::AddDevice {
                        new_device: f.secondary,
                    },
                    ReauthenticationMethod::VaultPassword,
                    at(10),
                    at(120),
                    SensitiveGrantBinding {
                        param_digest: [1; 32],
                        fence_digest: [2; 32],
                        audience_digest: [3; 32],
                        digest_version: 1,
                    },
                    Some(f.source_session.session_binding()),
                ),
            ),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            at(20),
        )
        .unwrap();
        registry
            .enroll_device(
                &source_scope(f),
                2,
                enroll_operation,
                f.secondary,
                &registry_snapshot,
                EnrollmentEvidence::PrimaryDeviceApproval {
                    assertion:
                        VerifiedPrimaryDeviceApprovalAssertion::from_server_verification_with_session(
                            f.account,
                            enroll_operation,
                            f.primary,
                            f.secondary,
                            pending_id,
                            pending_binding,
                            at(10),
                            at(110),
                            f.source_session.session_binding(),
                        ),
                    grant: enroll_grant,
                },
                at(20),
                Some(expected_grant_binding()),
            )
            .unwrap();
    }

    #[test]
    fn effectuate_at_effective_at_e2e_promote_and_complete_same_scope() {
        let (store, f) = setup();
        enroll_secondary(&store, &f);
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, _transfer_id) = promote_pending_via_endpoint(&endpoint, &f, 30);
        let effective = 30 + 86_400;
        let generation = transfer.generation();

        // Effectuate đúng biên effective_at bởi presenter máy
        // đích: PromoteReady, token bind exact phiên đích của
        // scope, không bind phiên nguồn/phiên khác.
        let outcome = endpoint
            .effectuate_promotion(
                &scope(&f, f.secondary, f.destination_session, effective),
                &mut transfer,
                VaultTransferOperationId::new(),
                &snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
                at(effective),
            )
            .unwrap();
        let completion = match outcome {
            VaultTransferOutcome::PromoteReady { completion, .. } => completion,
            other => panic!("effectuate phải PromoteReady, nhận {other:?}"),
        };
        assert!(completion.is_bound_to_session(f.destination_session.session_binding()));
        assert!(!completion.is_bound_to_session(f.source_session.session_binding()));
        assert!(!completion.is_bound_to_session(new_session().session_binding()));
        assert_eq!(transfer.promote_effectuated_at(), Some(at(effective)));
        assert_eq!(transfer.generation(), generation + 1);
        assert_eq!(transfer.phase(), VaultTransferPhase::PromotePending);

        // Promote qua DeviceRegistryEndpoint cùng scope đích
        // (cùng transaction fake: token tiêu hao ngay, không giữ
        // qua request), rồi complete qua endpoint presenter.
        let registry = DeviceRegistryEndpoint::new(&store, MAX_AGE);
        let registry_snapshot = DeviceRegistrySnapshot {
            account_id: f.account,
            account_state: AccountState::Active,
            restriction: AccountRestriction::None,
            primary_device_id: f.primary,
        };
        let outcome = registry
            .promote_primary(
                &scope(&f, f.secondary, f.destination_session, effective),
                3,
                DeviceOperationId::new(),
                f.secondary,
                &registry_snapshot,
                PromotionEvidence::CompletedDirectTransfer { completion },
                at(effective),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Promoted { .. }));
        let complete_snapshot = VaultTransferSnapshot::new(
            f.account,
            AccountState::Active,
            AccountRestriction::None,
            f.secondary,
            DeviceTrustState::TrustedSecondary,
            DeviceTrustState::TrustedPrimary,
            Some(f.secondary),
            DeviceTrustState::TrustedPrimary,
            OtherActiveVaultTransfer::ThisTransfer,
        );
        let outcome = endpoint
            .complete_promotion(
                &scope(&f, f.secondary, f.destination_session, effective),
                &mut transfer,
                VaultTransferOperationId::new(),
                &complete_snapshot,
                at(effective),
            )
            .unwrap();
        assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));
        assert_eq!(transfer.phase(), VaultTransferPhase::Completed);
    }

    #[test]
    fn effectuate_at_received_deadline_boundary_fresh_destination_session() {
        let (store, f) = setup();
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, _transfer_id) = promote_pending_via_endpoint(&endpoint, &f, 0);
        let deadline = 604_800;
        // Phiên đích fixture hết hạn trước deadline: đăng nhập
        // lại phiên tươi sống qua deadline, token bind phiên mới.
        let fresh = new_session();
        store
            .register_session(
                f.account,
                f.secondary,
                fresh,
                at(deadline - 1_000),
                at(deadline + 1_000),
            )
            .unwrap();
        let outcome = endpoint
            .effectuate_promotion(
                &scope(&f, f.secondary, fresh, deadline),
                &mut transfer,
                VaultTransferOperationId::new(),
                &snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
                at(deadline),
            )
            .unwrap();
        match outcome {
            VaultTransferOutcome::PromoteReady { completion, .. } => {
                assert!(completion.is_bound_to_session(fresh.session_binding()));
                assert!(!completion.is_bound_to_session(f.destination_session.session_binding()));
            }
            other => panic!("effectuate tại deadline phải PromoteReady, nhận {other:?}"),
        }
        assert_eq!(transfer.promote_effectuated_at(), Some(at(deadline)));
    }

    #[test]
    fn effectuate_presenter_matrix_generic_no_change_operation_reusable() {
        let (store, f) = setup();
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, _transfer_id) = promote_pending_via_endpoint(&endpoint, &f, 0);
        let effective = 86_400;
        let generation = transfer.generation();
        let operation = VaultTransferOperationId::new();
        let dest_snap = snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer);

        // Thiết bị thứ ba có phiên sống riêng: sai vai generic.
        let third = DeviceId::new();
        let third_session = new_session();
        store
            .register_session(f.account, third, third_session, at(-1_000), at(100_000))
            .unwrap();
        let other_account = AccountId::new();
        let wrong_account_snapshot = || {
            VaultTransferSnapshot::new(
                other_account,
                AccountState::Active,
                AccountRestriction::None,
                f.primary,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedSecondary,
                Some(f.secondary),
                DeviceTrustState::TrustedSecondary,
                OtherActiveVaultTransfer::ThisTransfer,
            )
        };
        let attempts: Vec<(AuthenticatedScope, VaultTransferSnapshot, i64)> = vec![
            // Presenter máy nguồn.
            (
                scope(&f, f.primary, f.source_session, effective),
                snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                effective,
            ),
            // Presenter thiết bị thứ ba.
            (
                scope(&f, third, third_session, effective),
                snapshot(&f, third, OtherActiveVaultTransfer::ThisTransfer),
                effective,
            ),
            // Scope stale (age = MAX_AGE + 1).
            (
                scope(&f, f.secondary, f.destination_session, effective - 61),
                snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
                effective,
            ),
            // Phiên đích chưa register (phiên chết).
            (
                scope(&f, f.secondary, new_session(), effective),
                snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
                effective,
            ),
            // Snapshot actor lệch presenter (actor máy nguồn).
            (
                scope(&f, f.secondary, f.destination_session, effective),
                snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                effective,
            ),
            // Snapshot actor None (đường sessionless): chối.
            (
                scope(&f, f.secondary, f.destination_session, effective),
                snapshot_no_actor(&f),
                effective,
            ),
            // Snapshot sai tài khoản.
            (
                scope(&f, f.secondary, f.destination_session, effective),
                wrong_account_snapshot(),
                effective,
            ),
            // Scope tài khoản khác, aggregate không thuộc scope.
            (
                AuthenticatedScope::from_server_verification(
                    other_account,
                    f.secondary,
                    f.destination_session,
                    at(effective),
                ),
                wrong_account_snapshot(),
                effective,
            ),
        ];
        for (attempt_scope, attempt_snapshot, now) in &attempts {
            assert_generic(
                endpoint
                    .effectuate_promotion(
                        attempt_scope,
                        &mut transfer,
                        operation,
                        attempt_snapshot,
                        at(*now),
                    )
                    .unwrap_err(),
                &f,
            );
            assert_eq!(transfer.phase(), VaultTransferPhase::PromotePending);
            assert_eq!(transfer.generation(), generation);
            assert_eq!(transfer.promote_effectuated_at(), None);
        }

        // Cùng operation_id dùng lại được bởi presenter đúng.
        let outcome = endpoint
            .effectuate_promotion(
                &scope(&f, f.secondary, f.destination_session, effective),
                &mut transfer,
                operation,
                &dest_snap,
                at(effective),
            )
            .unwrap();
        assert!(matches!(outcome, VaultTransferOutcome::PromoteReady { .. }));
        assert_eq!(transfer.promote_effectuated_at(), Some(at(effective)));
    }

    #[test]
    fn effectuate_window_and_authority_generic_then_observe_expires_after_deadline() {
        let (store, f) = setup();
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, transfer_id) = promote_pending_via_endpoint(&endpoint, &f, 0);
        let effective = 86_400;
        let generation = transfer.generation();
        let operation = VaultTransferOperationId::new();

        // Trước effective_at, Locked, chờ đổi email, Inactive:
        // generic, aggregate không đổi, operation không cháy.
        let attempts: Vec<(i64, VaultTransferSnapshot)> = vec![
            (
                effective - 1,
                snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
            ),
            (
                effective,
                snapshot_authority(
                    &f,
                    f.secondary,
                    AccountState::Active,
                    AccountRestriction::Locked {
                        pending_email_change_initiator: None,
                    },
                ),
            ),
            (
                effective,
                snapshot_authority(
                    &f,
                    f.secondary,
                    AccountState::Active,
                    AccountRestriction::PendingEmailChangeWithoutOldEmail {
                        initiator: RestrictionInitiator::Unknown,
                    },
                ),
            ),
            (
                effective,
                snapshot_authority(
                    &f,
                    f.secondary,
                    AccountState::Inactive,
                    AccountRestriction::None,
                ),
            ),
        ];
        for (now, attempt_snapshot) in &attempts {
            assert_generic(
                endpoint
                    .effectuate_promotion(
                        &scope(&f, f.secondary, f.destination_session, *now),
                        &mut transfer,
                        operation,
                        attempt_snapshot,
                        at(*now),
                    )
                    .unwrap_err(),
                &f,
            );
            assert_eq!(transfer.generation(), generation);
            assert_eq!(transfer.promote_effectuated_at(), None);
        }
        // Sau received_deadline: generic không đổi (phiên tươi
        // sống qua deadline), rồi scheduler observe_time qua
        // endpoint hệ thống hết hạn kèm wipe máy đích — scheduler
        // chỉ observe/expire, không effectuate sessionless.
        let deadline = 604_800;
        let fresh = new_session();
        store
            .register_session(
                f.account,
                f.secondary,
                fresh,
                at(deadline - 1_000),
                at(deadline + 1_000),
            )
            .unwrap();
        assert_generic(
            endpoint
                .effectuate_promotion(
                    &scope(&f, f.secondary, fresh, deadline + 1),
                    &mut transfer,
                    operation,
                    &snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
                    at(deadline + 1),
                )
                .unwrap_err(),
            &f,
        );
        assert_eq!(transfer.generation(), generation);
        assert_eq!(transfer.promote_effectuated_at(), None);
        assert_eq!(transfer.phase(), VaultTransferPhase::PromotePending);

        let system = VaultTransferSystemEndpoint::new();
        let observe_operation = VaultTransferOperationId::new();
        let outcome = system
            .observe_time(
                &mut transfer,
                VerifiedVaultTransferObserveWorkerAssertion::from_server_verification(
                    f.account,
                    transfer_id,
                    observe_operation,
                    VaultTransferChannel::Local,
                    at(deadline + 1),
                    at(deadline + 301),
                ),
                &snapshot_no_actor(&f),
                at(deadline + 1),
            )
            .unwrap();
        match outcome {
            VaultTransferOutcome::Applied { effects } => {
                assert!(
                    effects.contains(&VaultTransferEffect::RequireVaultWipeOnDevice {
                        device_id: f.secondary,
                    })
                );
            }
            other => panic!("observe sau deadline phải Applied expire, nhận {other:?}"),
        }
        assert_eq!(transfer.phase(), VaultTransferPhase::Expired);
    }

    #[test]
    fn effectuate_exact_retry_no_token_new_operation_and_cancel_generic() {
        let (store, f) = setup();
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, _transfer_id) = promote_pending_via_endpoint(&endpoint, &f, 0);
        let effective = 86_400;
        let operation = VaultTransferOperationId::new();
        let dest_snap = snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer);
        let outcome = endpoint
            .effectuate_promotion(
                &scope(&f, f.secondary, f.destination_session, effective),
                &mut transfer,
                operation,
                &dest_snap,
                at(effective),
            )
            .unwrap();
        assert!(matches!(outcome, VaultTransferOutcome::PromoteReady { .. }));
        let generation = transfer.generation();

        // Exact-retry cùng operation/actor đích: AlreadyApplied
        // không token, generation không đổi.
        let outcome = endpoint
            .effectuate_promotion(
                &scope(&f, f.secondary, f.destination_session, effective),
                &mut transfer,
                operation,
                &dest_snap,
                at(effective),
            )
            .unwrap();
        assert_eq!(outcome, VaultTransferOutcome::AlreadyApplied);
        assert_eq!(transfer.generation(), generation);
        assert_eq!(transfer.promote_effectuated_at(), Some(at(effective)));

        // Operation mới sau effectuate: generic không token.
        assert_generic(
            endpoint
                .effectuate_promotion(
                    &scope(&f, f.secondary, f.destination_session, effective),
                    &mut transfer,
                    VaultTransferOperationId::new(),
                    &dest_snap,
                    at(effective),
                )
                .unwrap_err(),
            &f,
        );
        assert_eq!(transfer.generation(), generation);

        // Cancel sau effectuate: generic, không quay lại được.
        assert_generic(
            endpoint
                .cancel(
                    &scope(&f, f.secondary, f.destination_session, effective),
                    &mut transfer,
                    VaultTransferOperationId::new(),
                    VaultTransferCancelReason::UserCancelled,
                    &dest_snap,
                    at(effective),
                )
                .unwrap_err(),
            &f,
        );
        assert_eq!(transfer.phase(), VaultTransferPhase::PromotePending);
        assert_eq!(transfer.generation(), generation);
        assert_eq!(transfer.promote_effectuated_at(), Some(at(effective)));
    }
}
