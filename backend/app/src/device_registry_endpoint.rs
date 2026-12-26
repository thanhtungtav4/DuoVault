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
//!   một lần gọi store, truyền `scope.device_id()` +
//!   `scope.session_id()` làm thiết bị/phiên trình diện để store
//!   đối chiếu với sổ trong cùng critical section: phiên trước
//!   (bộ ba tài khoản/`session_id`/thiết bị, cửa sổ
//!   `[issued_at, expires_at)` theo bản ghi, chưa thu hồi; ngay
//!   sau khi lấy giá trị lưu trữ, trước snapshot/CAS/derivation),
//!   thiết bị trình diện sau CAS + derivation, trước kiểm tái
//!   dùng/domain:
//!   trình diện phải đúng actor/approver của bằng chứng, hoặc chủ
//!   thể ứng viên/đích khi bằng chứng không có actor — begin là
//!   ứng viên, cancel là actor hủy, enroll phê duyệt là máy chính
//!   phê duyệt (= thiết bị grant, `Active`), enroll khóa khôi
//!   phục là ứng viên, revoke là thiết bị grant (`Active`, khác
//!   đích), promote ở endpoint này chỉ khôi phục sao lưu/
//!   exact-retry, presenter là đích (`Active`); token chuyển
//!   trực tiếp không qua endpoint này (kiểu
//!   [`DeviceRegistryPromotionEvidence`] không có biến thể
//!   mang token), chỉ composite chuyển két nội bộ qua bundle
//!   `pub(crate)` (presenter đích; residual domain-direct
//!   `pub` + bundle `pub(crate)` ở mục giới hạn). Trình diện
//!   là mục `Revoked` bị chối mọi thao
//!   tác kể cả exact-retry (không ack idempotent cho máy đã thu
//!   hồi); `generation` chỉ chối trình diện `Revoked`, máy
//!   `Active`/ứng viên pending/chưa có trong sổ đều đọc được khi
//!   phiên đã register còn hợp lệ (phiên tiền-enroll của ứng
//!   viên; ứng viên cần CAS generation trước begin đầu tiên;
//!   đánh đổi: CAS counter đọc được bởi scope đã mint kèm phiên
//!   đã register cho tài khoản đó). Phiên chưa register/đã thu
//!   hồi/hết hạn/chưa tới `issued_at`/bind thiết bị khác/tài
//!   khoản khác đều generic mọi thao tác kể cả exact-retry
//!   (không ack cho phiên đã chết), không đốt
//!   `operation_id`/`pending_id`, trạng thái không đổi. Thu hồi
//!   thiết bị thành công thu hồi mọi phiên của máy đích trong
//!   cùng lần swap; cancel pending thành công thu hồi phiên ứng
//!   viên nếu ứng viên không phải mục `Active`; enroll giữ
//!   phiên ứng viên sống tiếp.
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
//! - Mọi grant/assertion trình qua endpoint này **bắt buộc
//!   bind phiên**: grant `RevokeDevice`, grant `AddDevice` +
//!   assertion phê duyệt máy chính (enroll), assertion begin (ứng
//!   viên), assertion cancel (actor hủy), assertion khóa khôi
//!   phục enroll (ứng viên), assertion + receipt promote khôi
//!   phục sao lưu và receipt exact-retry (máy đích) đều phải
//!   mang `GrantSessionBinding` exact phiên của scope trình diện
//!   (verify/xác thực lại đã xảy ra trong chính phiên đó; cặp hai
//!   component phải cùng một phiên trình diện, ghép chéo phiên
//!   đều fail). Không bind, bind phiên khác — kể cả phiên khác
//!   của cùng tài khoản/thiết bị, phiên đã thu hồi rồi đăng nhập
//!   lại, hay phiên của thiết bị/tài khoản khác — đều lỗi generic
//!   duy nhất, kiểm sau cổng scope tươi/snapshot và **trước** mọi
//!   lần gọi store: bằng chứng cháy theo giá trị, `operation_id`/
//!   `pending_id` không bị đốt, không chạm quota/CAS/domain,
//!   trạng thái không đổi, thử lại cần verify tươi trong phiên
//!   hiện tại mint bằng chứng mới (cùng định danh dùng lại được;
//!   điều kiện wiring G1: assertion/receipt phải re-mint được từ
//!   verify tươi ở phiên retry, nếu không bind sẽ brick retry sau
//!   đăng nhập lại). Exact-retry bind phiên cũ trình ở phiên mới
//!   không ack `AlreadyPending`/`AlreadyApplied`. Token hoàn tất
//!   chuyển trực tiếp không trình qua endpoint này được nữa:
//!   [`DeviceRegistryPromotionEvidence`] không có biến thể mang
//!   token, token chỉ sống nội bộ trong composite domain
//!   chuyển két presenter máy đích qua bundle `pub(crate)`
//!   (binding mint suy từ scope đích trong bundle, phiên sống
//!   và presenter đích `Active` kiểm trong lock trước
//!   composite, token tiêu hao nội bộ composite, cấm
//!   re-mint/giữ token qua request/phiên; actor `None`/
//!   presenter nguồn không được composite chấp nhận — actor
//!   `None` đó của singles effectuate/complete chỉ còn ở
//!   private/`pub(crate)` nội bộ domain, residual ở mục
//!   giới hạn).
//!   Không có đường scheduler sessionless
//!   cho effectuate theo thiết kế, cấm dummy UUID/`Option`
//!   bypass; scheduler chỉ observe/expire/fail/invalidate/
//!   cleanup. Grant
//!   `TransferVault`/`PromoteVaultTransfer` bind phiên ở domain
//!   chuyển két (`create`/`retry_create` đối chiếu exact phiên
//!   nguồn kỳ vọng cho grant + khẳng định ghép cặp,
//!   `mark_stored` exact phiên nguồn kỳ vọng cho khẳng định
//!   lưu tạm relay, `confirm_receipt` exact phiên đích kỳ vọng
//!   cho khẳng định toàn vẹn, `initiate_promotion` exact phiên
//!   đích kỳ vọng, bằng chứng không bind tự fail); endpoint này
//!   không có thao tác chuyển két, endpoint chuyển két fake
//!   ([`crate::vault_transfer_endpoint`]) enforce phiên sống +
//!   presenter đúng vai và suy expected từ scope cho chín
//!   thao tác đơn + một composite presenter người dùng đó
//!   (effectuate chỉ nội bộ composite presenter máy đích,
//!   token không escape; composite effectuate → promote →
//!   complete một lần gọi staged + bundle prepare composite
//!   giữ lock, token nội bộ không qua request, reuse/burned/
//!   capacity + CAS kiểm trước effectuate trong lock, abort
//!   không đốt ba id) —
//!   residual: aggregate do caller giữ/gọi thẳng domain được,
//!   thao tác hệ thống chuyển két (fail/invalidate/observe/
//!   cleanup) chưa endpoint phiên người dùng,
//!   khẳng định dọn relay cố ý không bind phiên người dùng
//!   (system attestation sessionless, BLOCK sub-scope riêng),
//!   sổ grant nguyên tử đã nối revoke/enroll phê duyệt ở store
//!   (hai pha prepare/commit cùng critical section, binding kỳ
//!   vọng server tính độc lập qua `ServerExpectedGrantBinding`,
//!   cấm chép từ grant; enroll recovery/promote/begin/cancel
//!   không qua sổ). Mint bind
//!   phiên là kỷ luật
//!   call-site phía server (grant:
//!   `from_server_verification_with_binding_and_session`;
//!   assertion: `from_server_verification_with_session`, chỉ sau
//!   verify thật trong phiên đã register sẽ trình diện; token
//!   composite: binding suy từ scope đích trong composite);
//!   endpoint chỉ đối chiếu exact, không tự chứng minh verify đã
//!   xảy ra trong phiên đó hay binding thuộc presenter nào
//!   (residual: domain không thẩm định binding thuộc presenter
//!   nào, mint đúng là kỷ luật call-site; composite domain tự
//!   enforce actor đích + presenter đích ở bundle/endpoint,
//!   caller domain-direct tự khai binding vẫn promote được qua
//!   composite pub — least-privilege, không phải ranh giới
//!   chống code độc). Store
//!   enforce lại cùng kiểm này sau
//!   đối chiếu phiên trình diện (phòng thủ chiều sâu cho caller
//!   trong crate gọi thẳng store `pub(crate)`), cùng lỗi generic
//!   qua endpoint. Lệch binding không được tính là lần thử khóa
//!   khôi phục sai ở G1 (mismatch là lỗi wiring/replay).
//! - Mọi lỗi ánh xạ vào một [`DeviceRegistryEndpointError`] duy
//!   nhất, `public_code` đúng `device_registry.not_available`
//!   (khớp hằng contracts): scope stale, snapshot mismatch, trình diện lệch sổ và toàn
//!   bộ lỗi store (`NotFound`, `CasConflict`, `CapacityFull`,
//!   `UnsupportedLastOperationAxes`, `PendingIdAlreadyUsed`,
//!   `OperationIdAlreadyUsed`, `InvalidBundle`, `Poisoned`,
//!   `GrantConsumption`, domain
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
//! Tripwire promote-token dưới đây hẹp, trung thực: chỉ đỏ
//! khi `promote_primary` của endpoint này nhận
//! `PromotionEvidence` của domain ở đúng arity 7 hiện tại
//! (không tính `&self`), hoặc
//! `DeviceRegistryPromotionEvidence` có biến thể đúng tên
//! `CompletedDirectTransfer` dựng được như dưới. Nó không
//! chặn tên/arity khác, biến thể token tên khác, free
//! function, trait method/impl, `From`/`TryFrom`/`Into` hay
//! constructor mới; compile-fail token từ crate ngoài domain
//! (domain `PromotionEvidence::CompletedDirectTransfer`,
//! `VaultTransferCompletion`, `effectuate_promotion`,
//! promote-token internal) ở doc module domain. Token chỉ
//! qua composite nội bộ là thiết kế + review, không dựa
//! riêng tripwire.
//!
//! ```compile_fail
//! use duovault_app::device_registry_endpoint::DeviceRegistryEndpoint;
//! use duovault_domain::device_registry::PromotionEvidence;
//! fn domain_evidence(endpoint: &DeviceRegistryEndpoint<'_>, evidence: PromotionEvidence) {
//!     let _ = endpoint.promote_primary(
//!         todo!(), todo!(), todo!(), todo!(), todo!(), evidence, todo!(),
//!     );
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::device_registry_endpoint::DeviceRegistryPromotionEvidence;
//! fn direct_variant() {
//!     let _ = DeviceRegistryPromotionEvidence::CompletedDirectTransfer {
//!         completion: todo!(),
//!     };
//! }
//! ```
//!
//! # Giới hạn trung thực / residual G1
//!
//! - Fake/in-memory: mint scope là kỷ luật call-site, chưa xác
//!   thực thật (passkey/token); một thao tác một request, scope
//!   `&` dùng lại nhiều call trong tiến trình không bị kiểu ngăn;
//!   remint scope trong crate qua getter + constructor `pub(crate)` vẫn được (ngoài crate chặn trực tiếp; đường vòng facade login fake chỉ còn mở cho mã trong crate mint khẳng định/phiên sai).
//! - `session_id` được kiểm ở sáu thao tác sổ thiết bị
//!   này (và chín thao tác đơn pub + một composite chuyển két ở endpoint riêng), đối
//!   chiếu sổ phiên fake trong store (bind
//!   account+device, `issued_at`/`expires_at` theo bản ghi, thu
//!   hồi từng phiên/theo thiết bị/tất cả ở tầng store). Residual:
//!   chưa xác thực thật (đã có facade login fake qua bundle cấp
//!   phiên + mint scope, register giữ `pub(crate)` trên store,
//!   mint khẳng định `pub(crate)` sealed ngoài crate, trong
//!   crate vẫn kỷ luật call-site, cấm
//!   diễn đạt "thiết bị đã xác thực"), kho dev đã kiểm session ở các thao tác
//!   kho dev scope-bound liệt kê tường minh (production `pub(crate)`:
//!   `probe_space_creation_exact_retry`, `create_space_genesis_bound`,
//!   `invite_slot_generation`, `issue_invite`, `consume_invite_bound`,
//!   `cancel_invite_bound`, `reject_join_bound`, `complete_join_bound`;
//!   `cfg(test)`: `account_operation_ledger_generation`,
//!   `lookup_account_operation`, `record_account_operation`,
//!   `insert_space_slot`, `consume_invite`; ngoại lệ không kiểm presenter:
//!   genesis tài khoản (production `pub(crate)`
//!   `prepare_account_operation_ledger_genesis` +
//!   `PreparedLedgerGenesis::commit` không nhận scope;
//!   `#[cfg(test)] pub(crate)`
//!   `insert_account_operation_ledger_genesis` nhận
//!   `&AuthenticatedScope` chỉ lấy `account_id`),
//!   `lookup_genesis_exact_retry`, register/revoke phiên)
//!   trên cùng một sổ phiên duy nhất dùng chung với sổ ở đây (thu hồi một phía
//!   chết cả hai), đã có logout presenter fake, chưa
//!   nối revoke-all vào flow đóng tài khoản/đổi email, chưa
//!   persistence phiên (mất khi restart, một tiến trình) hay
//!   worker dọn nền; brick vĩnh viễn do bản ghi hết hạn đã gỡ
//!   nhờ prune kèm register, residual là bản ghi sống/đã thu
//!   hồi chưa hết hạn chiếm trần tới `expires_at` (churn
//!   login/logout trong TTL vẫn brick tới `expires_at` xa
//!   nhất, bound theo cấu hình TTL, retention theo
//!   `revoked_at` hoãn tường minh), rollback bản ghi hết hạn
//!   chưa prune vẫn hồi sinh (đã prune thì không), timing quét
//!   tuyến tính (prune `retain` O(trần) trước quét trùng dừng
//!   sớm) chưa xử lý. G1 thật: bản ghi phiên kiểm trong cùng
//!   transaction PostgreSQL với đối chiếu trình diện.
//! - Bind phiên của grant/assertion enforce ở endpoint sổ
//!   thiết bị này, bind phiên của token direct enforce nội bộ
//!   composite domain (binding suy scope đích trong bundle);
//!   riêng grant `TransferVault`/
//!   `PromoteVaultTransfer` + khẳng định ghép cặp/lưu tạm/
//!   toàn vẹn chuyển két enforce ở domain chuyển két +
//!   endpoint chuyển két fake (phiên sống/presenter đúng vai,
//!   expected suy từ scope); các aggregate/endpoint khác chưa
//!   bắt buộc (bằng chứng không bind vẫn dùng được ở đó),
//!   khẳng định dọn relay chuyển két cố ý không bind phiên
//!   người dùng (system attestation sessionless, BLOCK
//!   sub-scope riêng), sổ tiêu thụ grant
//!   nguyên tử đã nối revoke/enroll phê duyệt (ack exact-retry
//!   chỉ khi bản ghi `Applied` chứng minh + fingerprint domain
//!   exact; seed last-op không bản ghi không ack; trần sổ toàn
//!   store đầy là brick chéo tài khoản, retention G1/G6), các
//!   aggregate khác chưa nối, và chuyển đổi
//!   grant sang biên
//!   nhận lifecycle/item làm rơi binding. Mở rộng enforce sang
//!   các đường còn lại là phần sau, không suy ra từ phần này.
//! - Token direct không construct/obtain/nộp được ngoài
//!   domain: domain `PromotionEvidence` pub chỉ còn khôi phục
//!   sao lưu/exact-retry, bundle promote/prepare `pub(crate)`
//!   chỉ hai đường đó presenter máy đích, composite bundle là
//!   đường token duy nhất trong crate presenter máy đích.
//!   Residual tường minh: kiểu token/`PromoteReady` vẫn pub
//!   nameable, chỉ không construct/obtain được ngoài domain;
//!   composite domain pub — caller có aggregate + snapshot/
//!   binding tự khai vẫn promote được (least-privilege/API
//!   discipline, không phải ranh giới chống code độc;
//!   `rehydrate`/`from_storage` còn 6 hàm pub theo tên
//!   trong mẫu số inventory 49 (43/49 giữ nguyên); residual
//!   thứ 7 ngoài mẫu số `SpaceInviteSlot::from_record` đã
//!   thu `pub(crate)` (kho dev giữ trực tiếp aggregate,
//!   không còn caller ngoài crate; danh sách/lý do/re-widen
//!   protocol ở residual doc lib
//!   domain/app), mint domain `from_server*` còn `pub` 19 (9 plain
//!   bind phiên đã seal `pub(crate)`, residual ở doc lib domain;
//!   mint app đã `pub(crate)` sealed ngoài crate);
//!   `complete_promotion` private chỉ composite gọi, actor
//!   `None` của singles effectuate/complete chỉ còn ở
//!   private/`pub(crate)` nội bộ domain, composite enforce
//!   actor máy đích).
//!   Fake/in-memory chưa HTTP/auth thật, composite G1 thật
//!   chưa có; residual ghi tường minh ở đây).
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
    PendingDeviceOutcome, PromotionEvidence, VerifiedBackupRestorePromotionAssertion,
    VerifiedPendingDeviceCancellationAssertion, VerifiedPendingDeviceRequestAssertion,
    VerifiedVaultReceiptAssertion,
};
use duovault_domain::ids::{DeviceId, DeviceOperationId};
use duovault_domain::invite::UnixSeconds;
use duovault_domain::sensitive_action::SensitiveActionGrant;

use crate::atomic_grant::ServerExpectedGrantBinding;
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

/// Bằng chứng promote trình qua endpoint sổ thiết bị: đúng hai
/// đường, khôi phục sao lưu và exact-retry, presenter máy đích.
/// Cố ý không có biến thể mang token hoàn tất chuyển trực tiếp
/// — ở bề mặt endpoint này, token chỉ sống nội bộ trong
/// composite chuyển két qua bundle `pub(crate)`, không qua
/// request/endpoint này. Không
/// `Clone`/`Copy`/`Default`/`Serialize` (không derive nào):
/// bằng chứng cháy theo giá trị khi trình, kể cả khi bị chối.
pub enum DeviceRegistryPromotionEvidence {
    /// Khẳng định khóa khôi phục tươi + biên nhận khôi phục sao
    /// lưu, cả hai bind exact phiên presenter máy đích.
    BackupRestore {
        assertion: VerifiedBackupRestorePromotionAssertion,
        receipt: VerifiedVaultReceiptAssertion,
    },
    /// Thử lại exact lần chuyển cuối: biên nhận tươi bind exact
    /// phiên presenter máy đích.
    ExactRetry {
        receipt: VerifiedVaultReceiptAssertion,
    },
}

impl DeviceRegistryPromotionEvidence {
    /// Chuyển đổi private sang bằng chứng domain cho đúng một
    /// lần gọi store, exhaustive không wildcard: thêm biến thể
    /// mới vào enum này là lỗi biên dịch ở đây buộc xét lại
    /// thiết kế. Không `From`/`TryFrom`/`Into` công khai và
    /// không constructor nhận `PromotionEvidence` của domain.
    fn into_domain_evidence(self) -> PromotionEvidence {
        match self {
            Self::BackupRestore { assertion, receipt } => {
                PromotionEvidence::BackupRestore { assertion, receipt }
            }
            Self::ExactRetry { receipt } => PromotionEvidence::ExactRetry { receipt },
        }
    }
}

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

    /// Policy nội bộ endpoint này: trần cửa sổ khẳng định CTO,
    /// không nhận từ caller. Composite domain chuyển két không
    /// gọi qua đây — nó hardcode `DeviceRegistryPolicy::cto()`
    /// nội bộ domain, cùng nguồn
    /// [`AUTH_ASSERTION_WINDOW_SECS`] qua `cto_policy`, nên hai
    /// đường không drift giá trị dù không dùng chung hàm này.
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

    /// Grant/assertion bắt buộc bind exact phiên của scope trình
    /// diện: không bind/lệch phiên là lỗi generic duy nhất, trước
    /// store. Cặp hai component tính cả hai bool rồi mới kết luận
    /// một lỗi, không phân biệt component nào lệch.
    fn require_session_binding(
        scope: &AuthenticatedScope,
        bound: impl FnOnce(duovault_domain::sensitive_action::GrantSessionBinding) -> bool,
    ) -> Result<(), DeviceRegistryEndpointError> {
        if bound(scope.session_id().session_binding()) {
            Ok(())
        } else {
            Err(DeviceRegistryEndpointError)
        }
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
            .generation(
                scope.account_id(),
                scope.device_id(),
                scope.session_id(),
                server_now,
            )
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
        Self::require_session_binding(scope, |binding| assertion.is_bound_to_session(binding))?;
        self.store
            .begin_pending_device(
                scope.account_id(),
                scope.device_id(),
                scope.session_id(),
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
        Self::require_session_binding(scope, |binding| assertion.is_bound_to_session(binding))?;
        self.store
            .cancel_pending_device(
                scope.account_id(),
                scope.device_id(),
                scope.session_id(),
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
        expected_grant_binding: Option<ServerExpectedGrantBinding>,
    ) -> Result<DeviceRegistryOutcome, DeviceRegistryEndpointError> {
        self.gate(scope, Some(server_snapshot), server_now)?;
        Self::require_session_binding(scope, |binding| match &evidence {
            EnrollmentEvidence::PrimaryDeviceApproval { assertion, grant } => {
                let assertion_bound = assertion.is_bound_to_session(binding);
                // Binding không Clone: dựng lại từ cùng phiên scope
                // cho component thứ hai.
                let grant_bound = grant.is_bound_to_session(scope.session_id().session_binding());
                assertion_bound && grant_bound
            }
            EnrollmentEvidence::RecoveryKey(assertion) => assertion.is_bound_to_session(binding),
        })?;
        self.store
            .enroll_device(
                scope.account_id(),
                scope.device_id(),
                scope.session_id(),
                expected_generation,
                operation_id,
                candidate_device_id,
                server_snapshot,
                evidence,
                Self::policy(),
                server_now,
                expected_grant_binding,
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
        expected_grant_binding: ServerExpectedGrantBinding,
    ) -> Result<DeviceRegistryOutcome, DeviceRegistryEndpointError> {
        self.gate(scope, Some(server_snapshot), server_now)?;
        Self::require_session_binding(scope, |binding| grant.is_bound_to_session(binding))?;
        self.store
            .revoke_device(
                scope.account_id(),
                scope.device_id(),
                scope.session_id(),
                expected_generation,
                operation_id,
                target_device_id,
                server_snapshot,
                grant,
                Self::policy(),
                server_now,
                expected_grant_binding,
            )
            .map_err(|_| DeviceRegistryEndpointError)
    }

    /// Promote thiết bị đích trong sổ của tài khoản scope, chỉ
    /// khôi phục sao lưu/exact-retry presenter máy đích
    /// ([`DeviceRegistryPromotionEvidence`] không có biến thể
    /// mang token chuyển trực tiếp; ở bề mặt endpoint này,
    /// token chỉ qua composite nội bộ qua bundle). Evidence
    /// cháy theo giá trị trên mọi đường.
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
        evidence: DeviceRegistryPromotionEvidence,
        server_now: UnixSeconds,
    ) -> Result<DeviceRegistryOutcome, DeviceRegistryEndpointError> {
        self.gate(scope, Some(server_snapshot), server_now)?;
        Self::require_session_binding(scope, |binding| match &evidence {
            DeviceRegistryPromotionEvidence::BackupRestore { assertion, receipt } => {
                let assertion_bound = assertion.is_bound_to_session(binding);
                let receipt_bound =
                    receipt.is_bound_to_session(scope.session_id().session_binding());
                assertion_bound && receipt_bound
            }
            DeviceRegistryPromotionEvidence::ExactRetry { receipt } => {
                receipt.is_bound_to_session(binding)
            }
        })?;
        self.store
            .promote_primary(
                scope.account_id(),
                scope.device_id(),
                scope.session_id(),
                expected_generation,
                operation_id,
                destination_device_id,
                server_snapshot,
                evidence.into_domain_evidence(),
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
    use crate::device_registry_bundle::{
        DeviceRegistryBundleError, DeviceRegistryBundleStoreLimits,
    };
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
        OtherActiveVaultTransfer, VaultTransfer, VaultTransferChannel, VaultTransferPolicy,
        VaultTransferSnapshot, VerifiedVaultPairingAssertion,
        VerifiedVaultReceiptIntegrityAssertion,
    };
    use std::cell::RefCell;
    use std::collections::HashMap;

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
        store_with_sessions(
            crate::session_registry::SessionLedger::new(4096).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
        )
    }

    fn store_with_sessions(
        sessions: crate::session_registry::SessionLedger,
        grant_ledger: crate::atomic_grant::AtomicGrantLedger,
    ) -> DeviceRegistryBundleStore {
        DeviceRegistryBundleStore::new(
            DeviceRegistryBundleStoreLimits {
                max_bundles: 8,
                max_entries_per_bundle: 32,
                max_refs_per_bundle: 64,
                max_operation_refs_per_bundle: 64,
            },
            sessions,
            grant_ledger,
        )
        .unwrap()
    }

    /// Kho dev dùng chung sổ phiên + sổ grant với bundle + genesis slot sổ
    /// cho tài khoản fixture: chứng minh hiệu ứng phiên phía
    /// bundle (revoke-device/cancel) chết/sống cả phía dev.
    fn dev_store_sharing(
        sessions: crate::session_registry::SessionLedger,
        grant_ledger: crate::atomic_grant::AtomicGrantLedger,
        f: &Fx,
    ) -> crate::in_memory_dev_store::InMemoryDevStore {
        let dev = crate::in_memory_dev_store::InMemoryDevStore::new(
            crate::in_memory_dev_store::DevStoreLimits::new(8, 8, 8).unwrap(),
            sessions,
            grant_ledger,
        );
        dev.insert_account_operation_ledger_genesis(
            &scope(f, 0),
            AccountOperationLedgerPolicy {
                max_tracked_entries: 10,
            },
            Uuid::new_v4(),
            OperationIntentFingerprint::from_bytes([0x33; 32]),
            at(0),
        )
        .unwrap();
        dev
    }

    fn dev_live(
        dev: &crate::in_memory_dev_store::InMemoryDevStore,
        f: &Fx,
        device: DeviceId,
        session: AuthSessionId,
    ) -> bool {
        dev.account_operation_ledger_generation(&scope_with_session(f, device, session, 10), at(10))
            .is_ok()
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
        // Phiên ổn định theo (account, device) + register trước:
        // máy chính Active và ứng viên secondary tiền-enroll.
        register_fixture_session(store, f, f.primary);
        register_fixture_session(store, f, f.secondary);
    }

    thread_local! {
        /// Phiên fixture ổn định theo (account, device) của test
        /// đang chạy (mỗi test một thread): `scope_as` dùng lại
        /// đúng phiên đã register, không mint phiên lạ mỗi lần
        /// gọi. Sau hiệu ứng thu hồi phiên (cancel ứng viên/
        /// revoke máy đích) test phải `register_fixture_session`
        /// lại để có phiên mới, như login lại thật.
        static FIXTURE_SESSIONS: RefCell<HashMap<(AccountId, DeviceId), AuthSessionId>> =
            RefCell::new(HashMap::new());
    }

    /// Register một phiên fixture mới cho (account, device) với
    /// cửa sổ rộng và ghi nhớ làm phiên ổn định của cặp đó.
    fn register_fixture_session(
        store: &DeviceRegistryBundleStore,
        f: &Fx,
        device: DeviceId,
    ) -> AuthSessionId {
        let session_id = AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap();
        store
            .register_session(f.account, device, session_id, at(-1_000), at(100_000))
            .unwrap();
        FIXTURE_SESSIONS.with(|sessions| {
            sessions
                .borrow_mut()
                .insert((f.account, device), session_id);
        });
        session_id
    }

    /// Phiên ổn định đã register cho (account, device); chưa
    /// register thì một định danh suy deterministic chưa từng
    /// register (store sẽ chối generic, đúng kỳ vọng cho scope
    /// tài khoản/máy lạ).
    fn fixture_session(f: &Fx, device: DeviceId) -> AuthSessionId {
        FIXTURE_SESSIONS.with(|sessions| {
            sessions
                .borrow()
                .get(&(f.account, device))
                .copied()
                .unwrap_or_else(|| {
                    AuthSessionId::from_server_issued(Uuid::from_u128(
                        (f.account.as_uuid().as_u128() ^ device.as_uuid().as_u128()) | 1,
                    ))
                    .unwrap()
                })
        })
    }

    fn scope(f: &Fx, verified_offset: i64) -> AuthenticatedScope {
        scope_as(f, f.primary, verified_offset)
    }

    fn scope_as(f: &Fx, device: DeviceId, verified_offset: i64) -> AuthenticatedScope {
        scope_with_session(f, device, fixture_session(f, device), verified_offset)
    }

    fn scope_with_session(
        f: &Fx,
        device: DeviceId,
        session_id: AuthSessionId,
        verified_offset: i64,
    ) -> AuthenticatedScope {
        AuthenticatedScope::from_server_verification(
            f.account,
            device,
            session_id,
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

    /// Binding kỳ vọng server tính cho fixture grant [1]/[2]/[3]
    /// (mô phỏng orchestrator tính độc lập, không chép từ grant).
    fn expected_grant_binding() -> ServerExpectedGrantBinding {
        ServerExpectedGrantBinding::from_server_computation(SensitiveGrantBinding {
            param_digest: [1; 32],
            fence_digest: [2; 32],
            audience_digest: [3; 32],
            digest_version: 1,
        })
    }

    fn begin_assertion(
        f: &Fx,
        pending_id: PendingDeviceEnrollmentId,
        candidate: DeviceId,
        now_offset: i64,
    ) -> VerifiedPendingDeviceRequestAssertion {
        VerifiedPendingDeviceRequestAssertion::from_server_verification_with_session(
            f.account,
            pending_id,
            candidate,
            binding(),
            at(now_offset - 10),
            at(now_offset + 100),
            fixture_session(f, candidate).session_binding(),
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
            VerifiedRecoveryKeyEnrollmentAssertion::from_server_verification_with_session(
                f.account,
                operation,
                candidate,
                pending_id,
                binding(),
                at(now_offset - 10),
                at(now_offset + 100),
                fixture_session(f, candidate).session_binding(),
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
        approval_evidence_in_session(
            f,
            operation,
            candidate,
            pending_id,
            now_offset,
            Some(fixture_session(f, f.primary)),
        )
    }

    fn approval_evidence_in_session(
        f: &Fx,
        operation: DeviceOperationId,
        candidate: DeviceId,
        pending_id: PendingDeviceEnrollmentId,
        now_offset: i64,
        session: Option<AuthSessionId>,
    ) -> EnrollmentEvidence {
        approval_evidence_cross(
            f,
            operation,
            candidate,
            pending_id,
            now_offset,
            session,
            Some(fixture_session(f, f.primary)),
        )
    }

    /// Grant và assertion bind hai phiên độc lập để test ghép
    /// chéo phiên: grant `None` và assertion `None` đều = bind
    /// phiên tươi khác hẳn mọi scope (ngoài crate không còn mint
    /// không-bind: plain đã seal `pub(crate)`, bản `_and_session`
    /// bắt buộc `GrantSessionBinding` non-`Option`).
    #[allow(clippy::too_many_arguments)]
    fn approval_evidence_cross(
        f: &Fx,
        operation: DeviceOperationId,
        candidate: DeviceId,
        pending_id: PendingDeviceEnrollmentId,
        now_offset: i64,
        session: Option<AuthSessionId>,
        assertion_session: Option<AuthSessionId>,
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
                VerifiedReauthentication::from_server_verification_with_binding_and_session(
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
                    session
                        .map(AuthSessionId::session_binding)
                        .unwrap_or_else(|| new_session_id().session_binding()),
                ),
            ),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            at(now_offset),
        )
        .unwrap();
        let assertion = match assertion_session {
            Some(session) => {
                VerifiedPrimaryDeviceApprovalAssertion::from_server_verification_with_session(
                    f.account,
                    operation,
                    f.primary,
                    candidate,
                    pending_id,
                    binding(),
                    at(now_offset - 10),
                    at(now_offset + 100),
                    session.session_binding(),
                )
            }
            None => VerifiedPrimaryDeviceApprovalAssertion::from_server_verification_with_session(
                f.account,
                operation,
                f.primary,
                candidate,
                pending_id,
                binding(),
                at(now_offset - 10),
                at(now_offset + 100),
                new_session_id().session_binding(),
            ),
        };
        EnrollmentEvidence::PrimaryDeviceApproval { assertion, grant }
    }

    fn backup_promotion_evidence(
        f: &Fx,
        operation: DeviceOperationId,
        now_offset: i64,
    ) -> DeviceRegistryPromotionEvidence {
        let snapshot_id = VaultSnapshotId::new();
        let begin_op = VaultBackupOperationId::new();
        let complete_op = VaultBackupOperationId::new();
        DeviceRegistryPromotionEvidence::BackupRestore {
            assertion:
                VerifiedBackupRestorePromotionAssertion::from_server_verification_with_session(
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
                    fixture_session(f, f.secondary).session_binding(),
                ),
            receipt: VerifiedVaultReceiptAssertion::from_server_verification_with_session(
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
                fixture_session(f, f.secondary).session_binding(),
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
                VerifiedReauthentication::from_server_verification_with_binding_and_session(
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
                    // Grant bind phiên của actor trình grant:
                    // nguồn khi khởi tạo, đích khi initiate.
                    fixture_session(f, actor).session_binding(),
                ),
            ),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            at(now_offset),
        )
        .unwrap()
    }

    /// Transfer `PromotePending` primary -> secondary qua
    /// aggregate vault_transfer thật (fake): grant khởi tạo
    /// bind phiên nguồn, grant initiate bind phiên đích tại
    /// `now_offset`, hiệu lực `now_offset + 60`. Token hoàn
    /// tất không mint ở fixture: composite bundle/domain mint
    /// + tiêu hao nội bộ, binding suy scope session.
    fn direct_promote_pending_transfer(f: &Fx, now_offset: i64) -> VaultTransfer {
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
            VerifiedVaultPairingAssertion::from_server_verification_with_session(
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
                fixture_session(f, f.primary).session_binding(),
            ),
            &snapshot(Some(f.primary), OtherActiveVaultTransfer::None),
            fixture_session(f, f.primary).session_binding(),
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
                VerifiedVaultReceiptIntegrityAssertion::from_server_verification_with_session(
                    f.account,
                    transfer_id,
                    confirm_operation,
                    f.secondary,
                    vault_snapshot,
                    100,
                    at(now_offset),
                    at(now_offset + 300),
                    fixture_session(f, f.secondary).session_binding(),
                ),
                &snap,
                fixture_session(f, f.secondary).session_binding(),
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
                fixture_session(f, f.secondary).session_binding(),
                policy,
                at(now_offset),
            )
            .unwrap();
        transfer
    }

    /// Một lần gọi bundle prepare composite với staged
    /// transfer fixture tươi tại `now_offset + 60`, ba id
    /// tường minh để test id không cháy sau abort.
    #[allow(clippy::too_many_arguments)]
    fn prepare_direct_composite<'a>(
        store: &'a DeviceRegistryBundleStore,
        f: &Fx,
        presenter: DeviceId,
        presenter_session: AuthSessionId,
        expected_generation: i64,
        effectuate_id: VaultTransferOperationId,
        promote_id: DeviceOperationId,
        complete_id: VaultTransferOperationId,
        now_offset: i64,
    ) -> Result<
        crate::device_registry_bundle::PreparedEffectuatePromoteComplete<'a>,
        DeviceRegistryBundleError,
    > {
        let transfer_snapshot = VaultTransferSnapshot::new(
            f.account,
            AccountState::Active,
            AccountRestriction::None,
            f.primary,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            Some(f.secondary),
            DeviceTrustState::TrustedSecondary,
            OtherActiveVaultTransfer::ThisTransfer,
        );
        store.prepare_effectuate_promote_complete(
            direct_promote_pending_transfer(f, now_offset),
            f.account,
            presenter,
            presenter_session,
            expected_generation,
            effectuate_id,
            promote_id,
            complete_id,
            &transfer_snapshot,
            &snapshot(f),
            at(now_offset + 60),
        )
    }

    fn revoke_grant(
        f: &Fx,
        operation: DeviceOperationId,
        actor: DeviceId,
        target: DeviceId,
        now_offset: i64,
    ) -> SensitiveActionGrant {
        revoke_grant_in_session(
            f,
            operation,
            actor,
            target,
            now_offset,
            Some(fixture_session(f, actor)),
        )
    }

    fn revoke_grant_in_session(
        f: &Fx,
        operation: DeviceOperationId,
        actor: DeviceId,
        target: DeviceId,
        now_offset: i64,
        session: Option<AuthSessionId>,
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
                VerifiedReauthentication::from_server_verification_with_binding_and_session(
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
                    session
                        .map(AuthSessionId::session_binding)
                        .unwrap_or_else(|| new_session_id().session_binding()),
                ),
            ),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            at(now_offset),
        )
        .unwrap()
    }

    /// Grant revoke bind phiên tươi khác hẳn scope (ngoài crate
    /// không còn mint không-bind): endpoint phải chối generic dù
    /// mọi trục khác đúng.
    fn revoke_grant_other_session(
        f: &Fx,
        operation: DeviceOperationId,
        actor: DeviceId,
        target: DeviceId,
        now_offset: i64,
    ) -> SensitiveActionGrant {
        revoke_grant_in_session(f, operation, actor, target, now_offset, None)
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

        // OTP-only cannot use this legacy facade even with otherwise-valid axes.
        assert!(
            endpoint
                .generation(&scope(&f, 0).otp_only_for_test(), at(0))
                .is_err(),
            "otp_only generation"
        );
        assert_eq!(endpoint.generation(&scope(&f, 0), at(0)).unwrap(), 1);

        // begin -> cancel
        let pending_id = PendingDeviceEnrollmentId::new();
        // OTP-only cannot use this legacy facade even with otherwise-valid axes.
        assert!(
            endpoint
                .begin_pending_device(
                    &scope_as(&f, f.secondary, 100).otp_only_for_test(),
                    1,
                    &snap,
                    begin_assertion(&f, pending_id, f.secondary, 100),
                    at(100),
                )
                .is_err(),
            "otp_only begin_pending_device"
        );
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
        // OTP-only cannot use this legacy facade even with otherwise-valid axes.
        assert!(endpoint
            .cancel_pending_device(
                &scope(&f, 150).otp_only_for_test(),
                2,
                &snap,
                VerifiedPendingDeviceCancellationAssertion::from_server_verification_with_session(
                    f.account,
                    pending_id,
                    f.primary,
                    at(140),
                    at(250),
                    fixture_session(&f, f.primary).session_binding(),
                ),
                at(150),
            ).is_err(), "otp_only cancel_pending_device");
        let outcome = endpoint
            .cancel_pending_device(
                &scope(&f, 150),
                2,
                &snap,
                VerifiedPendingDeviceCancellationAssertion::from_server_verification_with_session(
                    f.account,
                    pending_id,
                    f.primary,
                    at(140),
                    at(250),
                    fixture_session(&f, f.primary).session_binding(),
                ),
                at(150),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            PendingDeviceOutcome::PendingCancelled { .. }
        ));
        assert_eq!(endpoint.generation(&scope(&f, 150), at(150)).unwrap(), 3);

        // begin lại -> enroll recovery (phiên ứng viên đã chết
        // theo cancel: register phiên tiền-enroll mới)
        register_fixture_session(&store, &f, f.secondary);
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
        // OTP-only cannot use this legacy facade even with otherwise-valid axes.
        assert!(
            endpoint
                .enroll_device(
                    &scope_as(&f, f.secondary, 250).otp_only_for_test(),
                    4,
                    enroll_op,
                    f.secondary,
                    &snap,
                    recovery_evidence(&f, enroll_op, f.secondary, pending_id, 250),
                    at(250),
                    None,
                )
                .is_err(),
            "otp_only enroll_device"
        );
        let outcome = endpoint
            .enroll_device(
                &scope_as(&f, f.secondary, 250),
                4,
                enroll_op,
                f.secondary,
                &snap,
                recovery_evidence(&f, enroll_op, f.secondary, pending_id, 250),
                at(250),
                None,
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
                None,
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
                    None,
                )
                .unwrap_err(),
            &f,
        );

        // revoke máy chính bằng máy phụ + khóa khôi phục
        let revoke_op = DeviceOperationId::new();
        // OTP-only cannot use this legacy facade even with otherwise-valid axes.
        assert!(
            endpoint
                .revoke_device(
                    &scope_as(&f, f.secondary, 300).otp_only_for_test(),
                    5,
                    revoke_op,
                    f.primary,
                    &snap,
                    revoke_grant(&f, revoke_op, f.secondary, f.primary, 300),
                    at(300),
                    expected_grant_binding(),
                )
                .is_err(),
            "otp_only revoke_device"
        );
        let outcome = endpoint
            .revoke_device(
                &scope_as(&f, f.secondary, 300),
                5,
                revoke_op,
                f.primary,
                &snap,
                revoke_grant(&f, revoke_op, f.secondary, f.primary, 300),
                at(300),
                expected_grant_binding(),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Revoked { .. }));

        // promote backup-restore máy phụ
        let promote_op = DeviceOperationId::new();
        let snapshot_id = VaultSnapshotId::new();
        let begin_op = VaultBackupOperationId::new();
        let complete_op = VaultBackupOperationId::new();
        let receipt = VerifiedVaultReceiptAssertion::from_server_verification_with_session(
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
            fixture_session(&f, f.secondary).session_binding(),
        );
        let assertion =
            VerifiedBackupRestorePromotionAssertion::from_server_verification_with_session(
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
                fixture_session(&f, f.secondary).session_binding(),
            );
        let outcome = endpoint
            .promote_primary(
                &scope_as(&f, f.secondary, 350),
                6,
                promote_op,
                f.secondary,
                &snap,
                DeviceRegistryPromotionEvidence::BackupRestore { assertion, receipt },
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
                    VerifiedPendingDeviceCancellationAssertion::from_server_verification_with_session(
                        f.account,
                        pending_id,
                        f.primary,
                        at(140),
                        at(250),
            fixture_session(&f, f.primary).session_binding(),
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
                    VerifiedPendingDeviceCancellationAssertion::from_server_verification_with_session(
                        f.account,
                        pending_id,
                        f.primary,
                        at(140),
                        at(250),
            fixture_session(&f, f.primary).session_binding(),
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
                    expected_grant_binding(),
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
        register_fixture_session(&store, &f, unknown);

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
            VerifiedPendingDeviceCancellationAssertion::from_server_verification_with_session(
                f.account,
                pending_id,
                f.primary,
                at(offset - 10),
                at(offset + 100),
                fixture_session(&f, f.primary).session_binding(),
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

        // Begin lại (phiên ứng viên chết theo cancel, register
        // mới), enroll phê duyệt trình diện ứng viên: generic,
        // operation_id không cháy; trình diện approver qua.
        register_fixture_session(&store, &f, f.secondary);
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
                    Some(expected_grant_binding()),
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
                Some(expected_grant_binding()),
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
                    expected_grant_binding(),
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
                expected_grant_binding(),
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
                expected_grant_binding(),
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
            VerifiedPendingDeviceCancellationAssertion::from_server_verification_with_session(
                f.account,
                pending_id,
                f.secondary,
                at(offset - 10),
                at(offset + 100),
                fixture_session(&f, f.secondary).session_binding(),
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
        // trình diện ứng viên qua cùng operation_id. Phiên ứng
        // viên đã chết theo lần tự hủy trên: register mới.
        register_fixture_session(&store, &f, f.secondary);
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
                    None,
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
                None,
            )
            .unwrap();
    }

    #[test]
    fn direct_promote_composite_presenter_destination_active_only_source_third_unknown_rejected() {
        // Convert từ test presenter nguồn/đích cũ sang
        // composite-level: presenter chỉ máy đích Active.
        // Máy lạ (phiên register tiền-enroll), máy nguồn và máy
        // thứ ba Active đều bị chối ở tầng bundle, ba operation
        // id không cháy; presenter máy đích cùng ba id qua.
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
                None,
            )
            .unwrap();
        // Máy thứ ba Active (begin gen 4, enroll gen 5).
        let third = DeviceId::new();
        register_fixture_session(&store, &f, third);
        let third_pending = PendingDeviceEnrollmentId::new();
        endpoint
            .begin_pending_device(
                &scope_as(&f, third, 200),
                3,
                &snap,
                begin_assertion(&f, third_pending, third, 200),
                at(200),
            )
            .unwrap();
        let third_enroll_op = DeviceOperationId::new();
        endpoint
            .enroll_device(
                &scope_as(&f, third, 250),
                4,
                third_enroll_op,
                third,
                &snap,
                recovery_evidence(&f, third_enroll_op, third, third_pending, 250),
                at(250),
                None,
            )
            .unwrap();
        let unknown = DeviceId::new();
        register_fixture_session(&store, &f, unknown);
        let effectuate_id = VaultTransferOperationId::new();
        let promote_op = DeviceOperationId::new();
        let complete_id = VaultTransferOperationId::new();
        for presenter in [unknown, f.primary, third] {
            assert_eq!(
                prepare_direct_composite(
                    &store,
                    &f,
                    presenter,
                    fixture_session(&f, presenter),
                    5,
                    effectuate_id,
                    promote_op,
                    complete_id,
                    300,
                )
                .unwrap_err(),
                DeviceRegistryBundleError::ScopeDeviceMismatch,
                "presenter={presenter:?}"
            );
        }
        assert_eq!(
            endpoint
                .generation(&scope_as(&f, f.secondary, 360), at(360))
                .unwrap(),
            5
        );
        let prepared = prepare_direct_composite(
            &store,
            &f,
            f.secondary,
            fixture_session(&f, f.secondary),
            5,
            effectuate_id,
            promote_op,
            complete_id,
            300,
        )
        .unwrap();
        let (_outcome, transfer, committed) = prepared.commit_promoted();
        drop(committed);
        assert_eq!(
            transfer.phase(),
            duovault_domain::vault_transfer::VaultTransferPhase::Completed
        );
        assert_eq!(
            endpoint
                .generation(&scope_as(&f, f.secondary, 360), at(360))
                .unwrap(),
            6
        );
    }

    /// Genesis + begin/enroll máy phụ qua endpoint; generation 3,
    /// nguồn/đích đều `Active`, phiên fixture ổn định đã register.
    fn enrolled_secondary(f: &Fx, store: &DeviceRegistryBundleStore) {
        genesis(store, f);
        let endpoint = DeviceRegistryEndpoint::new(store, MAX_AGE);
        let snap = snapshot(f);
        let pending_id = PendingDeviceEnrollmentId::new();
        endpoint
            .begin_pending_device(
                &scope_as(f, f.secondary, 100),
                1,
                &snap,
                begin_assertion(f, pending_id, f.secondary, 100),
                at(100),
            )
            .unwrap();
        let enroll_op = DeviceOperationId::new();
        endpoint
            .enroll_device(
                &scope_as(f, f.secondary, 150),
                2,
                enroll_op,
                f.secondary,
                &snap,
                recovery_evidence(f, enroll_op, f.secondary, pending_id, 150),
                at(150),
                None,
            )
            .unwrap();
    }

    #[test]
    fn direct_promote_composite_session_must_bind_destination_cross_source_destination() {
        // Convert từ test token-bind chéo nguồn-đích sang
        // composite-level: binding suy scope session nên phiên
        // của máy nguồn trình cho presenter máy đích (và ngược
        // lại presenter nguồn + phiên đích) đều bị chối
        // ScopeSessionMismatch/ScopeDeviceMismatch, generation
        // không đổi, ba id không cháy; phiên đúng máy đích
        // cùng ba id qua.
        let f = fx();
        let store = store();
        enrolled_secondary(&f, &store);
        let endpoint = DeviceRegistryEndpoint::new(&store, MAX_AGE);
        let effectuate_id = VaultTransferOperationId::new();
        let promote_op = DeviceOperationId::new();
        let complete_id = VaultTransferOperationId::new();
        // Presenter đích + phiên nguồn: bộ ba session lệch.
        assert_eq!(
            prepare_direct_composite(
                &store,
                &f,
                f.secondary,
                fixture_session(&f, f.primary),
                3,
                effectuate_id,
                promote_op,
                complete_id,
                300,
            )
            .unwrap_err(),
            DeviceRegistryBundleError::ScopeSessionMismatch
        );
        // Presenter nguồn + phiên đích: session lệch trước cả
        // kiểm destination.
        assert_eq!(
            prepare_direct_composite(
                &store,
                &f,
                f.primary,
                fixture_session(&f, f.secondary),
                3,
                effectuate_id,
                promote_op,
                complete_id,
                300,
            )
            .unwrap_err(),
            DeviceRegistryBundleError::ScopeSessionMismatch
        );
        // CAS sai với presenter/phiên đúng: generic ở tầng
        // bundle là CasConflict, id không cháy.
        assert_eq!(
            prepare_direct_composite(
                &store,
                &f,
                f.secondary,
                fixture_session(&f, f.secondary),
                999,
                effectuate_id,
                promote_op,
                complete_id,
                300,
            )
            .unwrap_err(),
            DeviceRegistryBundleError::CasConflict
        );
        assert_eq!(
            endpoint
                .generation(&scope_as(&f, f.secondary, 360), at(360))
                .unwrap(),
            3
        );
        let prepared = prepare_direct_composite(
            &store,
            &f,
            f.secondary,
            fixture_session(&f, f.secondary),
            3,
            effectuate_id,
            promote_op,
            complete_id,
            300,
        )
        .unwrap();
        let (_outcome, _transfer, committed) = prepared.commit_promoted();
        drop(committed);
        assert_eq!(
            endpoint
                .generation(&scope_as(&f, f.secondary, 360), at(360))
                .unwrap(),
            4
        );
    }

    #[test]
    fn direct_promote_composite_dead_old_session_rejected_new_session_same_ids() {
        // Convert từ test token-bind phiên cũ sang
        // composite-level: phiên cũ của máy đích đã thu hồi
        // (đăng nhập lại phiên mới) bị chối
        // ScopeSessionMismatch, không đốt ba id; phiên mới
        // cùng ba id qua.
        let f = fx();
        let store = store();
        enrolled_secondary(&f, &store);
        let endpoint = DeviceRegistryEndpoint::new(&store, MAX_AGE);
        let old_session = fixture_session(&f, f.secondary);
        let effectuate_id = VaultTransferOperationId::new();
        let promote_op = DeviceOperationId::new();
        let complete_id = VaultTransferOperationId::new();
        let new_session = register_fixture_session(&store, &f, f.secondary);
        assert_ne!(old_session, new_session);
        store.revoke_session(f.account, old_session).unwrap();
        assert_eq!(
            prepare_direct_composite(
                &store,
                &f,
                f.secondary,
                old_session,
                3,
                effectuate_id,
                promote_op,
                complete_id,
                300,
            )
            .unwrap_err(),
            DeviceRegistryBundleError::ScopeSessionMismatch
        );
        assert_eq!(
            endpoint
                .generation(&scope_as(&f, f.secondary, 360), at(360))
                .unwrap(),
            3
        );
        let prepared = prepare_direct_composite(
            &store,
            &f,
            f.secondary,
            new_session,
            3,
            effectuate_id,
            promote_op,
            complete_id,
            300,
        )
        .unwrap();
        let (_outcome, _transfer, committed) = prepared.commit_promoted();
        drop(committed);
        assert_eq!(
            endpoint
                .generation(&scope_as(&f, f.secondary, 360), at(360))
                .unwrap(),
            4
        );
    }

    #[test]
    fn revoke_presenter_third_active_device_not_grant_actor_blocked() {
        let f = fx();
        let third = DeviceId::new();
        let store = store();
        genesis(&store, &f);
        let endpoint = DeviceRegistryEndpoint::new(&store, MAX_AGE);
        let snap = snapshot(&f);
        register_fixture_session(&store, &f, third);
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
                    None,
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
                    expected_grant_binding(),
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
                expected_grant_binding(),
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

    fn new_session_id() -> AuthSessionId {
        AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap()
    }

    #[test]
    fn session_stable_through_all_six_operations() {
        let f = fx();
        let store = store();
        genesis(&store, &f);
        let endpoint = DeviceRegistryEndpoint::new(&store, MAX_AGE);
        let snap = snapshot(&f);

        // generation + begin (phiên tiền-enroll ứng viên) +
        // cancel (actor máy chính): phiên máy chính sống qua.
        assert_eq!(endpoint.generation(&scope(&f, 0), at(0)).unwrap(), 1);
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
        endpoint
            .cancel_pending_device(
                &scope(&f, 150),
                2,
                &snap,
                VerifiedPendingDeviceCancellationAssertion::from_server_verification_with_session(
                    f.account,
                    pending_id,
                    f.primary,
                    at(140),
                    at(250),
                    fixture_session(&f, f.primary).session_binding(),
                ),
                at(150),
            )
            .unwrap();
        assert_eq!(endpoint.generation(&scope(&f, 150), at(150)).unwrap(), 3);
        // Phiên ứng viên chết theo cancel; register phiên mới.
        assert_generic(
            endpoint
                .generation(&scope_as(&f, f.secondary, 150), at(150))
                .unwrap_err(),
            &f,
        );
        register_fixture_session(&store, &f, f.secondary);

        // begin lại + enroll: phiên ứng viên mới sống tiếp sau
        // enroll, dùng cho revoke + promote.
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
        endpoint
            .enroll_device(
                &scope_as(&f, f.secondary, 250),
                4,
                enroll_op,
                f.secondary,
                &snap,
                recovery_evidence(&f, enroll_op, f.secondary, pending_id, 250),
                at(250),
                None,
            )
            .unwrap();
        assert_eq!(
            endpoint
                .generation(&scope_as(&f, f.secondary, 250), at(250))
                .unwrap(),
            5
        );
        let revoke_op = DeviceOperationId::new();
        endpoint
            .revoke_device(
                &scope_as(&f, f.secondary, 300),
                5,
                revoke_op,
                f.primary,
                &snap,
                revoke_grant(&f, revoke_op, f.secondary, f.primary, 300),
                at(300),
                expected_grant_binding(),
            )
            .unwrap();
        let promote_op = DeviceOperationId::new();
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
    fn session_generic_matrix_no_state_change_no_burn() {
        let f = fx();
        let other = fx();
        let store = store();
        genesis(&store, &f);
        genesis(&store, &other);
        let endpoint = DeviceRegistryEndpoint::new(&store, MAX_AGE);
        let snap = snapshot(&f);

        // Phiên đã thu hồi, phiên hết hạn biên, phiên chưa tới
        // issued_at: register riêng cho máy chính. Phiên future
        // register trước: register mốc at(500) sau sẽ prune bản
        // ghi hết hạn at(100) (issued_at là mốc server_now, cấm
        // future-date ở caller thật; fixture dựng trạng thái
        // chưa tới issued_at bằng thứ tự này).
        let future = new_session_id();
        store
            .register_session(f.account, f.primary, future, at(500), at(600))
            .unwrap();
        let revoked = new_session_id();
        store
            .register_session(f.account, f.primary, revoked, at(0), at(1_000))
            .unwrap();
        store.revoke_session(f.account, revoked).unwrap();
        let expiring = new_session_id();
        store
            .register_session(f.account, f.primary, expiring, at(0), at(100))
            .unwrap();

        // Ma trận generic trên generation: chưa register, đã
        // revoke, now == expires_at, now < issued_at, đúng phiên
        // sai thiết bị, phiên của tài khoản khác, tài khoản chưa
        // genesis. Biên expires_at - 1 qua.
        for bad_scope in [
            scope_with_session(&f, f.primary, new_session_id(), 100),
            scope_with_session(&f, f.primary, revoked, 100),
            scope_with_session(&f, f.primary, expiring, 100),
            scope_with_session(&f, f.primary, future, 100),
            scope_with_session(&f, f.secondary, fixture_session(&f, f.primary), 100),
            scope_with_session(&f, f.primary, fixture_session(&other, other.primary), 100),
        ] {
            assert_generic(endpoint.generation(&bad_scope, at(100)).unwrap_err(), &f);
        }
        let ghost = fx();
        assert_generic(
            endpoint
                .generation(&scope(&ghost, 100), at(100))
                .unwrap_err(),
            &ghost,
        );
        assert_eq!(
            endpoint
                .generation(&scope_with_session(&f, f.primary, expiring, 99), at(99))
                .unwrap(),
            1
        );

        // Begin bằng phiên chưa register/đúng phiên sai thiết bị:
        // generic, generation nguyên, pending_id không cháy —
        // retry phiên hợp lệ cùng pending_id qua.
        let pending_id = PendingDeviceEnrollmentId::new();
        for bad_scope in [
            scope_with_session(&f, f.secondary, new_session_id(), 100),
            scope_with_session(&f, f.secondary, fixture_session(&f, f.primary), 100),
            scope_with_session(&f, f.secondary, revoked, 100),
        ] {
            assert_generic(
                endpoint
                    .begin_pending_device(
                        &bad_scope,
                        1,
                        &snap,
                        begin_assertion(&f, pending_id, f.secondary, 100),
                        at(100),
                    )
                    .unwrap_err(),
                &f,
            );
        }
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

        // Enroll bằng phiên đã revoke: generic, operation_id
        // không cháy — retry phiên hợp lệ cùng operation_id qua.
        let enroll_op = DeviceOperationId::new();
        assert_generic(
            endpoint
                .enroll_device(
                    &scope_with_session(&f, f.secondary, revoked, 150),
                    2,
                    enroll_op,
                    f.secondary,
                    &snap,
                    recovery_evidence(&f, enroll_op, f.secondary, pending_id, 150),
                    at(150),
                    None,
                )
                .unwrap_err(),
            &f,
        );
        assert_eq!(endpoint.generation(&scope(&f, 150), at(150)).unwrap(), 2);
        endpoint
            .enroll_device(
                &scope_as(&f, f.secondary, 150),
                2,
                enroll_op,
                f.secondary,
                &snap,
                recovery_evidence(&f, enroll_op, f.secondary, pending_id, 150),
                at(150),
                None,
            )
            .unwrap();
        assert_eq!(endpoint.generation(&scope(&f, 150), at(150)).unwrap(), 3);
    }

    #[test]
    fn session_exact_retry_revoked_session_generic_no_ack() {
        let f = fx();
        let store = store();
        genesis(&store, &f);
        let endpoint = DeviceRegistryEndpoint::new(&store, MAX_AGE);
        let snap = snapshot(&f);

        // Phiên ứng viên phụ, thu hồi trước exact-retry.
        let dead = new_session_id();
        store
            .register_session(f.account, f.secondary, dead, at(0), at(1_000))
            .unwrap();
        store.revoke_session(f.account, dead).unwrap();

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
        // Exact-retry begin bằng phiên đã revoke: generic, không
        // AlreadyPending; phiên hợp lệ vẫn nhận ack.
        assert_generic(
            endpoint
                .begin_pending_device(
                    &scope_with_session(&f, f.secondary, dead, 110),
                    2,
                    &snap,
                    begin_assertion(&f, pending_id, f.secondary, 110),
                    at(110),
                )
                .unwrap_err(),
            &f,
        );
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

        // Exact-retry enroll bằng phiên đã revoke: generic,
        // không AlreadyApplied; phiên hợp lệ vẫn nhận ack và
        // generation không đổi.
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
                None,
            )
            .unwrap();
        assert_generic(
            endpoint
                .enroll_device(
                    &scope_with_session(&f, f.secondary, dead, 160),
                    3,
                    enroll_op,
                    f.secondary,
                    &snap,
                    recovery_evidence(&f, enroll_op, f.secondary, pending_id, 160),
                    at(160),
                    None,
                )
                .unwrap_err(),
            &f,
        );
        let outcome = endpoint
            .enroll_device(
                &scope_as(&f, f.secondary, 160),
                3,
                enroll_op,
                f.secondary,
                &snap,
                recovery_evidence(&f, enroll_op, f.secondary, pending_id, 160),
                at(160),
                None,
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::AlreadyApplied));
        assert_eq!(endpoint.generation(&scope(&f, 160), at(160)).unwrap(), 3);
    }

    #[test]
    fn session_revoke_device_kills_target_sessions_actor_lives() {
        let f = fx();
        let sessions = crate::session_registry::SessionLedger::new(4096).unwrap();
        let grant_ledger = crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap();
        let store = store_with_sessions(sessions.clone(), grant_ledger.clone());
        genesis(&store, &f);
        let dev = dev_store_sharing(sessions, grant_ledger, &f);
        let endpoint = DeviceRegistryEndpoint::new(&store, MAX_AGE);
        let snap = snapshot(&f);

        // Enroll máy phụ; máy chính có hai phiên sống.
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
                None,
            )
            .unwrap();
        let second_primary_session = new_session_id();
        store
            .register_session(
                f.account,
                f.primary,
                second_primary_session,
                at(0),
                at(1_000),
            )
            .unwrap();

        // Revoke thất bại (CAS lệch): phiên máy đích vẫn sống cả
        // hai phía (staging, không áp revoke sớm trước commit).
        assert_generic(
            endpoint
                .revoke_device(
                    &scope_as(&f, f.secondary, 290),
                    99,
                    DeviceOperationId::new(),
                    f.primary,
                    &snap,
                    revoke_grant(&f, DeviceOperationId::new(), f.secondary, f.primary, 290),
                    at(290),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            &f,
        );
        assert!(dev_live(
            &dev,
            &f,
            f.primary,
            fixture_session(&f, f.primary)
        ));
        assert_eq!(endpoint.generation(&scope(&f, 290), at(290)).unwrap(), 3);

        // Revoke máy chính: mọi phiên máy đích chết ngay kể cả
        // generation, phiên actor sống, chết cả phía kho dev
        // trên sổ dùng chung.
        let revoke_op = DeviceOperationId::new();
        endpoint
            .revoke_device(
                &scope_as(&f, f.secondary, 300),
                3,
                revoke_op,
                f.primary,
                &snap,
                revoke_grant(&f, revoke_op, f.secondary, f.primary, 300),
                at(300),
                expected_grant_binding(),
            )
            .unwrap();
        assert_generic(
            endpoint.generation(&scope(&f, 310), at(310)).unwrap_err(),
            &f,
        );
        assert_generic(
            endpoint
                .generation(
                    &scope_with_session(&f, f.primary, second_primary_session, 310),
                    at(310),
                )
                .unwrap_err(),
            &f,
        );
        assert_eq!(
            endpoint
                .generation(&scope_as(&f, f.secondary, 310), at(310))
                .unwrap(),
            4
        );
        assert!(!dev_live(
            &dev,
            &f,
            f.primary,
            fixture_session(&f, f.primary)
        ));
        assert!(!dev_live(&dev, &f, f.primary, second_primary_session));
        assert!(dev_live(
            &dev,
            &f,
            f.secondary,
            fixture_session(&f, f.secondary)
        ));
        // Register cho máy đã Revoked bị chối.
        assert_eq!(
            store
                .register_session(f.account, f.primary, new_session_id(), at(310), at(1_000))
                .unwrap_err(),
            DeviceRegistryBundleError::SessionDeviceRevoked
        );
        // Exact-retry revoke bởi actor: AlreadyApplied, không
        // hồi sinh phiên máy đích; trình diện máy đích generic.
        let outcome = endpoint
            .revoke_device(
                &scope_as(&f, f.secondary, 320),
                4,
                revoke_op,
                f.primary,
                &snap,
                revoke_grant(&f, revoke_op, f.secondary, f.primary, 320),
                at(320),
                expected_grant_binding(),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::AlreadyApplied));
        assert_generic(
            endpoint.generation(&scope(&f, 320), at(320)).unwrap_err(),
            &f,
        );
        assert_generic(
            endpoint
                .revoke_device(
                    &scope(&f, 320),
                    4,
                    revoke_op,
                    f.primary,
                    &snap,
                    revoke_grant(&f, revoke_op, f.secondary, f.primary, 320),
                    at(320),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            &f,
        );
    }

    #[test]
    fn session_pre_enroll_candidate_cancel_kills_enroll_lives() {
        let f = fx();
        let sessions = crate::session_registry::SessionLedger::new(4096).unwrap();
        let grant_ledger = crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap();
        let store = store_with_sessions(sessions.clone(), grant_ledger.clone());
        genesis(&store, &f);
        let dev = dev_store_sharing(sessions, grant_ledger, &f);
        let endpoint = DeviceRegistryEndpoint::new(&store, MAX_AGE);
        let snap = snapshot(&f);

        // Tiền-enroll: ứng viên chưa có trong sổ đọc generation,
        // begin và tự hủy pending bằng phiên tiền-enroll.
        assert_eq!(
            endpoint
                .generation(&scope_as(&f, f.secondary, 0), at(0))
                .unwrap(),
            1
        );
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
        endpoint
            .cancel_pending_device(
                &scope_as(&f, f.secondary, 150),
                2,
                &snap,
                VerifiedPendingDeviceCancellationAssertion::from_server_verification_with_session(
                    f.account,
                    pending_id,
                    f.secondary,
                    at(140),
                    at(250),
                    fixture_session(&f, f.secondary).session_binding(),
                ),
                at(150),
            )
            .unwrap();
        // Cancel xong phiên ứng viên chết cả phía kho dev trên sổ
        // dùng chung; phiên máy chính sống cả hai phía.
        assert_generic(
            endpoint
                .generation(&scope_as(&f, f.secondary, 150), at(150))
                .unwrap_err(),
            &f,
        );
        assert_eq!(endpoint.generation(&scope(&f, 150), at(150)).unwrap(), 3);
        assert!(!dev_live(
            &dev,
            &f,
            f.secondary,
            fixture_session(&f, f.secondary)
        ));
        assert!(dev_live(
            &dev,
            &f,
            f.primary,
            fixture_session(&f, f.primary)
        ));

        // Register phiên tiền-enroll mới: begin + enroll-recovery
        // qua, enroll xong phiên dùng tiếp được.
        register_fixture_session(&store, &f, f.secondary);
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
        endpoint
            .enroll_device(
                &scope_as(&f, f.secondary, 250),
                4,
                enroll_op,
                f.secondary,
                &snap,
                recovery_evidence(&f, enroll_op, f.secondary, pending_id, 250),
                at(250),
                None,
            )
            .unwrap();
        assert_eq!(
            endpoint
                .generation(&scope_as(&f, f.secondary, 250), at(250))
                .unwrap(),
            5
        );
        // Enroll giữ phiên ứng viên sống tiếp cả phía kho dev.
        assert!(dev_live(
            &dev,
            &f,
            f.secondary,
            fixture_session(&f, f.secondary)
        ));
    }

    #[test]
    fn session_register_rules_duplicate_window_capacity_limits() {
        // Trần 0 ở bất kỳ trường nào của store: InvalidLimits;
        // trần phiên 0 bị sổ phiên dùng chung chối lúc dựng.
        for limits in [
            DeviceRegistryBundleStoreLimits {
                max_bundles: 0,
                max_entries_per_bundle: 1,
                max_refs_per_bundle: 1,
                max_operation_refs_per_bundle: 1,
            },
            DeviceRegistryBundleStoreLimits {
                max_bundles: 1,
                max_entries_per_bundle: 0,
                max_refs_per_bundle: 1,
                max_operation_refs_per_bundle: 1,
            },
        ] {
            assert_eq!(
                DeviceRegistryBundleStore::new(
                    limits,
                    crate::session_registry::SessionLedger::new(1).unwrap(),
                    crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
                )
                .unwrap_err(),
                DeviceRegistryBundleError::InvalidLimits
            );
        }
        assert_eq!(
            crate::session_registry::SessionLedger::new(0).unwrap_err(),
            crate::session_registry::SessionLedgerError::InvalidLimits
        );

        let f = fx();
        let store = store();
        genesis(&store, &f);
        // Cửa sổ rỗng/âm bị chối.
        for (issued, expires) in [(100, 100), (100, 99)] {
            assert_eq!(
                store
                    .register_session(
                        f.account,
                        f.primary,
                        new_session_id(),
                        at(issued),
                        at(expires)
                    )
                    .unwrap_err(),
                DeviceRegistryBundleError::InvalidSessionWindow
            );
        }
        // Trùng định danh khi sống và khi đã revoke nhưng chưa
        // hết hạn đều chối; sau expires_at bản ghi bị prune kèm
        // register nên cùng định danh cấp lại được.
        let id = new_session_id();
        store
            .register_session(f.account, f.primary, id, at(0), at(10))
            .unwrap();
        assert_eq!(
            store
                .register_session(f.account, f.secondary, id, at(0), at(10))
                .unwrap_err(),
            DeviceRegistryBundleError::SessionIdAlreadyUsed
        );
        store.revoke_session(f.account, id).unwrap();
        assert_eq!(
            store
                .register_session(f.account, f.primary, id, at(5), at(30))
                .unwrap_err(),
            DeviceRegistryBundleError::SessionIdAlreadyUsed
        );
        store
            .register_session(f.account, f.primary, id, at(20), at(30))
            .unwrap();
        assert_eq!(
            store.generation(f.account, f.primary, id, at(25)).unwrap(),
            1
        );
        let expired = new_session_id();
        store
            .register_session(f.account, f.primary, expired, at(0), at(10))
            .unwrap();
        store
            .register_session(f.account, f.primary, expired, at(20), at(30))
            .unwrap();
        assert_eq!(
            store
                .generation(f.account, f.primary, expired, at(25))
                .unwrap(),
            1
        );
        // Tài khoản chưa genesis: NotFound nội bộ.
        let ghost = fx();
        assert_eq!(
            store
                .register_session(
                    ghost.account,
                    ghost.primary,
                    new_session_id(),
                    at(0),
                    at(10)
                )
                .unwrap_err(),
            DeviceRegistryBundleError::NotFound
        );

        // Đầy trần phiên: CapacityFull, phiên cũ nguyên vẹn.
        let f = fx();
        let capped = DeviceRegistryBundleStore::new(
            DeviceRegistryBundleStoreLimits {
                max_bundles: 8,
                max_entries_per_bundle: 32,
                max_refs_per_bundle: 64,
                max_operation_refs_per_bundle: 64,
            },
            crate::session_registry::SessionLedger::new(2).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
        )
        .unwrap();
        genesis(&capped, &f);
        let capped_endpoint = DeviceRegistryEndpoint::new(&capped, MAX_AGE);
        assert_eq!(
            capped
                .register_session(f.account, f.primary, new_session_id(), at(0), at(1_000))
                .unwrap_err(),
            DeviceRegistryBundleError::CapacityFull
        );
        assert_eq!(capped_endpoint.generation(&scope(&f, 0), at(0)).unwrap(), 1);
        assert_eq!(
            capped_endpoint
                .generation(&scope_as(&f, f.secondary, 0), at(0))
                .unwrap(),
            1
        );
    }

    #[test]
    fn session_revoke_idempotent_all_forms_then_generic() {
        let f = fx();
        let store = store();
        genesis(&store, &f);
        let endpoint = DeviceRegistryEndpoint::new(&store, MAX_AGE);
        let snap = snapshot(&f);

        // Revoke phiên không tồn tại/đã revoke: Ok idempotent.
        store.revoke_session(f.account, new_session_id()).unwrap();
        let primary_session = fixture_session(&f, f.primary);
        store.revoke_session(f.account, primary_session).unwrap();
        store.revoke_session(f.account, primary_session).unwrap();
        assert_generic(endpoint.generation(&scope(&f, 0), at(0)).unwrap_err(), &f);
        // Phiên máy phụ còn sống: begin vẫn qua.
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

        // Revoke theo thiết bị + revoke tất cả, lặp lại idempotent;
        // sau đó mọi thao tác generic.
        store
            .revoke_sessions_for_device(f.account, f.secondary)
            .unwrap();
        store
            .revoke_sessions_for_device(f.account, f.secondary)
            .unwrap();
        store.revoke_all_sessions(f.account).unwrap();
        store.revoke_all_sessions(f.account).unwrap();
        assert_generic(
            endpoint
                .generation(&scope_as(&f, f.secondary, 100), at(100))
                .unwrap_err(),
            &f,
        );
        assert_generic(
            endpoint
                .cancel_pending_device(
                    &scope(&f, 150),
                    2,
                    &snap,
                    VerifiedPendingDeviceCancellationAssertion::from_server_verification_with_session(
                        f.account,
                        pending_id,
                        f.primary,
                        at(140),
                        at(250),
            fixture_session(&f, f.primary).session_binding(),
        ),
                    at(150),
                )
                .unwrap_err(),
            &f,
        );

        // Tài khoản không tồn tại: NotFound nội bộ mọi dạng revoke.
        let ghost = fx();
        assert_eq!(
            store
                .revoke_session(ghost.account, new_session_id())
                .unwrap_err(),
            DeviceRegistryBundleError::NotFound
        );
        assert_eq!(
            store.revoke_all_sessions(ghost.account).unwrap_err(),
            DeviceRegistryBundleError::NotFound
        );
        assert_eq!(
            store
                .revoke_sessions_for_device(ghost.account, ghost.primary)
                .unwrap_err(),
            DeviceRegistryBundleError::NotFound
        );

        // Register phiên mới sau revoke-all (login lại): dùng được.
        register_fixture_session(&store, &f, f.primary);
        assert_eq!(endpoint.generation(&scope(&f, 150), at(150)).unwrap(), 2);
    }

    #[test]
    fn session_promote_exact_retry_live_ack_revoked_no_ack() {
        let f = fx();
        let store = store();
        genesis(&store, &f);
        let endpoint = DeviceRegistryEndpoint::new(&store, MAX_AGE);
        let snap = snapshot(&f);

        // Enroll máy phụ, thu hồi máy chính, promote máy phụ
        // bằng đúng phiên fixture của nó (gen 1 -> 5).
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
                None,
            )
            .unwrap();
        let revoke_op = DeviceOperationId::new();
        endpoint
            .revoke_device(
                &scope_as(&f, f.secondary, 200),
                3,
                revoke_op,
                f.primary,
                &snap,
                revoke_grant(&f, revoke_op, f.secondary, f.primary, 200),
                at(200),
                expected_grant_binding(),
            )
            .unwrap();
        // Trục bằng chứng cố định để exact-retry trình receipt
        // tươi cùng mọi trục (helper mint id ngẫu nhiên mỗi lần).
        let promote_op = DeviceOperationId::new();
        let snapshot_id = VaultSnapshotId::new();
        let begin_op = VaultBackupOperationId::new();
        let complete_op = VaultBackupOperationId::new();
        let receipt = |now_offset: i64| {
            VerifiedVaultReceiptAssertion::from_server_verification_with_session(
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
                Some(at(210)),
                Some(1),
                Some(false),
                Some(false),
                at(now_offset - 10),
                at(now_offset + 100),
                fixture_session(&f, f.secondary).session_binding(),
            )
        };
        let assertion =
            VerifiedBackupRestorePromotionAssertion::from_server_verification_with_session(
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
                at(240),
                at(350),
                fixture_session(&f, f.secondary).session_binding(),
            );
        let outcome = endpoint
            .promote_primary(
                &scope_as(&f, f.secondary, 250),
                4,
                promote_op,
                f.secondary,
                &snap,
                DeviceRegistryPromotionEvidence::BackupRestore {
                    assertion,
                    receipt: receipt(250),
                },
                at(250),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Promoted { .. }));

        // Exact-retry bằng chính phiên đã promote: AlreadyApplied,
        // generation không đổi, phiên sống tiếp sau promote/retry.
        let mut snap_new_primary = snap;
        snap_new_primary.primary_device_id = f.secondary;
        let outcome = endpoint
            .promote_primary(
                &scope_as(&f, f.secondary, 270),
                5,
                promote_op,
                f.secondary,
                &snap_new_primary,
                DeviceRegistryPromotionEvidence::ExactRetry {
                    receipt: receipt(270),
                },
                at(270),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::AlreadyApplied));
        assert_eq!(
            endpoint
                .generation(&scope_as(&f, f.secondary, 270), at(270))
                .unwrap(),
            5
        );

        // Thu hồi phiên đó rồi exact-retry: generic, không ack
        // cho phiên đã chết; register phiên mới (login lại) thì
        // exact-retry vẫn AlreadyApplied, trạng thái nguyên vẹn.
        let dead = fixture_session(&f, f.secondary);
        store.revoke_session(f.account, dead).unwrap();
        assert_generic(
            endpoint
                .promote_primary(
                    &scope_with_session(&f, f.secondary, dead, 280),
                    5,
                    promote_op,
                    f.secondary,
                    &snap_new_primary,
                    DeviceRegistryPromotionEvidence::ExactRetry {
                        receipt: receipt(280),
                    },
                    at(280),
                )
                .unwrap_err(),
            &f,
        );
        register_fixture_session(&store, &f, f.secondary);
        assert_eq!(
            endpoint
                .generation(&scope_as(&f, f.secondary, 290), at(290))
                .unwrap(),
            5
        );
        let outcome = endpoint
            .promote_primary(
                &scope_as(&f, f.secondary, 290),
                5,
                promote_op,
                f.secondary,
                &snap_new_primary,
                DeviceRegistryPromotionEvidence::ExactRetry {
                    receipt: receipt(290),
                },
                at(290),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::AlreadyApplied));
    }

    #[test]
    fn session_capacity_revoke_no_free_same_device_and_extreme_window() {
        // Trần đầy rồi thu hồi một phiên: bản ghi đã thu hồi
        // chưa hết hạn vẫn chiếm trần tới expires_at
        // (tombstone), register mới vẫn CapacityFull, phiên
        // còn lại sống.
        let f = fx();
        let capped = DeviceRegistryBundleStore::new(
            DeviceRegistryBundleStoreLimits {
                max_bundles: 8,
                max_entries_per_bundle: 32,
                max_refs_per_bundle: 64,
                max_operation_refs_per_bundle: 64,
            },
            crate::session_registry::SessionLedger::new(2).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
        )
        .unwrap();
        genesis(&capped, &f);
        let capped_endpoint = DeviceRegistryEndpoint::new(&capped, MAX_AGE);
        capped
            .revoke_session(f.account, fixture_session(&f, f.secondary))
            .unwrap();
        assert_eq!(
            capped
                .register_session(f.account, f.secondary, new_session_id(), at(0), at(1_000))
                .unwrap_err(),
            DeviceRegistryBundleError::CapacityFull
        );
        assert_generic(
            capped_endpoint
                .generation(&scope_as(&f, f.secondary, 0), at(0))
                .unwrap_err(),
            &f,
        );
        assert_eq!(capped_endpoint.generation(&scope(&f, 0), at(0)).unwrap(), 1);

        // Hai phiên cùng một thiết bị: thu hồi một phiên, phiên
        // kia của cùng máy vẫn dùng được.
        let g = fx();
        let store = store();
        genesis(&store, &g);
        let endpoint = DeviceRegistryEndpoint::new(&store, MAX_AGE);
        let second_primary = new_session_id();
        store
            .register_session(g.account, g.primary, second_primary, at(0), at(1_000))
            .unwrap();
        store
            .revoke_session(g.account, fixture_session(&g, g.primary))
            .unwrap();
        assert_generic(endpoint.generation(&scope(&g, 0), at(0)).unwrap_err(), &g);
        assert_eq!(
            endpoint
                .generation(&scope_with_session(&g, g.primary, second_primary, 0), at(0))
                .unwrap(),
            1
        );

        // Cửa sổ cực trị qua store: [i64::MIN, i64::MAX) register
        // được, biên issued qua và biên expires chối không tràn;
        // cửa sổ rỗng tại cực trị bị chối.
        let extreme = new_session_id();
        store
            .register_session(
                g.account,
                g.primary,
                extreme,
                UnixSeconds::new(i64::MIN),
                UnixSeconds::new(i64::MAX),
            )
            .unwrap();
        assert_eq!(
            store
                .generation(g.account, g.primary, extreme, UnixSeconds::new(i64::MIN))
                .unwrap(),
            1
        );
        assert_eq!(
            store
                .generation(g.account, g.primary, extreme, UnixSeconds::new(i64::MAX))
                .unwrap_err(),
            DeviceRegistryBundleError::ScopeSessionMismatch
        );
        for edge in [i64::MIN, i64::MAX] {
            assert_eq!(
                store
                    .register_session(
                        g.account,
                        g.primary,
                        new_session_id(),
                        UnixSeconds::new(edge),
                        UnixSeconds::new(edge),
                    )
                    .unwrap_err(),
                DeviceRegistryBundleError::InvalidSessionWindow
            );
        }
    }

    #[test]
    fn session_public_code_and_debug_redacted() {
        let f = fx();
        // Mọi lỗi nội bộ liên quan phiên cùng một public_code
        // generic khớp hằng contracts; Debug chỉ nhãn, không
        // định danh/mốc.
        for error in [
            DeviceRegistryBundleError::ScopeSessionMismatch,
            DeviceRegistryBundleError::ScopeDeviceMismatch,
            DeviceRegistryBundleError::NotFound,
            DeviceRegistryBundleError::CapacityFull,
            DeviceRegistryBundleError::InvalidSessionWindow,
            DeviceRegistryBundleError::SessionIdAlreadyUsed,
            DeviceRegistryBundleError::SessionDeviceRevoked,
            DeviceRegistryBundleError::Poisoned,
        ] {
            assert_eq!(error.public_code(), DEVICE_REGISTRY_NOT_AVAILABLE);
            assert_eq!(error.public_code(), "device_registry.not_available");
            let debug = format!("{error:?}");
            assert!(!debug.contains(&f.account.to_string()));
            assert!(!debug.contains(&f.primary.to_string()));
            assert!(!debug.contains(&T0.to_string()));
        }
        assert_eq!(
            format!("{:?}", DeviceRegistryBundleError::ScopeSessionMismatch),
            "ScopeSessionMismatch"
        );
    }

    #[test]
    fn evidence_assertions_must_bind_presenting_session() {
        let f = fx();
        let store = store();
        genesis(&store, &f);
        let endpoint = DeviceRegistryEndpoint::new(&store, MAX_AGE);
        let snap = snapshot(&f);

        // Begin bind phiên khác: generic, không đốt pending_id.
        let pending_id = PendingDeviceEnrollmentId::new();
        assert_generic(
            endpoint
                .begin_pending_device(
                    &scope_as(&f, f.secondary, 100),
                    1,
                    &snap,
                    VerifiedPendingDeviceRequestAssertion::from_server_verification_with_session(
                        f.account,
                        pending_id,
                        f.secondary,
                        binding(),
                        at(90),
                        at(200),
                        new_session_id().session_binding(),
                    ),
                    at(100),
                )
                .unwrap_err(),
            &f,
        );
        assert_eq!(endpoint.generation(&scope(&f, 100), at(100)).unwrap(), 1);
        endpoint
            .begin_pending_device(
                &scope_as(&f, f.secondary, 110),
                1,
                &snap,
                begin_assertion(&f, pending_id, f.secondary, 110),
                at(110),
            )
            .unwrap();

        // Cancel bind phiên khác bởi máy chính: generic; bound cùng
        // pending: qua.
        assert_generic(
            endpoint
                .cancel_pending_device(
                    &scope(&f, 150),
                    2,
                    &snap,
                    VerifiedPendingDeviceCancellationAssertion::from_server_verification_with_session(
                        f.account,
                        pending_id,
                        f.primary,
                        at(140),
                        at(250),
                        new_session_id().session_binding(),
                    ),
                    at(150),
                )
                .unwrap_err(),
            &f,
        );
        endpoint
            .cancel_pending_device(
                &scope(&f, 160),
                2,
                &snap,
                VerifiedPendingDeviceCancellationAssertion::from_server_verification_with_session(
                    f.account,
                    pending_id,
                    f.primary,
                    at(150),
                    at(260),
                    fixture_session(&f, f.primary).session_binding(),
                ),
                at(160),
            )
            .unwrap();

        // Recovery enroll bind phiên khác: generic, không đốt
        // operation_id; bound phiên ứng viên cùng operation: qua.
        register_fixture_session(&store, &f, f.secondary);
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
                    EnrollmentEvidence::RecoveryKey(
                        VerifiedRecoveryKeyEnrollmentAssertion::from_server_verification_with_session(
                            f.account,
                            enroll_op,
                            f.secondary,
                            pending_id,
                            binding(),
                            at(240),
                            at(350),
                            new_session_id().session_binding(),
                        ),
                    ),
                    at(250),
                    None,
                )
                .unwrap_err(),
            &f,
        );
        assert_eq!(endpoint.generation(&scope(&f, 250), at(250)).unwrap(), 4);
        let outcome = endpoint
            .enroll_device(
                &scope_as(&f, f.secondary, 260),
                4,
                enroll_op,
                f.secondary,
                &snap,
                recovery_evidence(&f, enroll_op, f.secondary, pending_id, 260),
                at(260),
                None,
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Enrolled { .. }));

        // Thu hồi máy chính, rồi promote backup: từng component
        // bind phiên khác đều generic, cả hai bound phiên đích cùng
        // operation mới qua; exact-retry receipt bind phiên khác
        // không ack, bound phiên đích ack AlreadyApplied.
        let revoke_op = DeviceOperationId::new();
        endpoint
            .revoke_device(
                &scope_as(&f, f.secondary, 300),
                5,
                revoke_op,
                f.primary,
                &snap,
                revoke_grant(&f, revoke_op, f.secondary, f.primary, 300),
                at(300),
                expected_grant_binding(),
            )
            .unwrap();
        let promote_op = DeviceOperationId::new();
        let snapshot_id = VaultSnapshotId::new();
        let begin_op = VaultBackupOperationId::new();
        let complete_op = VaultBackupOperationId::new();
        let make_evidence =
            |assertion_bound_to_scope: bool, receipt_bound_to_scope: bool, now: i64| {
                let assertion = if assertion_bound_to_scope {
                    VerifiedBackupRestorePromotionAssertion::from_server_verification_with_session(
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
                        at(now - 10),
                        at(now + 100),
                        fixture_session(&f, f.secondary).session_binding(),
                    )
                } else {
                    VerifiedBackupRestorePromotionAssertion::from_server_verification_with_session(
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
                        at(now - 10),
                        at(now + 100),
                        new_session_id().session_binding(),
                    )
                };
                let receipt_args = (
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
                    at(now - 10),
                    at(now + 100),
                );
                let receipt = if receipt_bound_to_scope {
                    VerifiedVaultReceiptAssertion::from_server_verification_with_session(
                        receipt_args.0,
                        receipt_args.1,
                        receipt_args.2,
                        receipt_args.3,
                        receipt_args.4,
                        receipt_args.5,
                        receipt_args.6,
                        receipt_args.7,
                        receipt_args.8,
                        receipt_args.9,
                        receipt_args.10,
                        receipt_args.11,
                        receipt_args.12,
                        receipt_args.13,
                        receipt_args.14,
                        receipt_args.15,
                        receipt_args.16,
                        fixture_session(&f, f.secondary).session_binding(),
                    )
                } else {
                    VerifiedVaultReceiptAssertion::from_server_verification_with_session(
                        receipt_args.0,
                        receipt_args.1,
                        receipt_args.2,
                        receipt_args.3,
                        receipt_args.4,
                        receipt_args.5,
                        receipt_args.6,
                        receipt_args.7,
                        receipt_args.8,
                        receipt_args.9,
                        receipt_args.10,
                        receipt_args.11,
                        receipt_args.12,
                        receipt_args.13,
                        receipt_args.14,
                        receipt_args.15,
                        receipt_args.16,
                        new_session_id().session_binding(),
                    )
                };
                DeviceRegistryPromotionEvidence::BackupRestore { assertion, receipt }
            };
        for (assertion_bound_to_scope, receipt_bound_to_scope) in
            [(false, true), (true, false), (false, false)]
        {
            assert_generic(
                endpoint
                    .promote_primary(
                        &scope_as(&f, f.secondary, 350),
                        6,
                        promote_op,
                        f.secondary,
                        &snap,
                        make_evidence(assertion_bound_to_scope, receipt_bound_to_scope, 350),
                        at(350),
                    )
                    .unwrap_err(),
                &f,
            );
        }
        assert_eq!(
            endpoint
                .generation(&scope_as(&f, f.secondary, 350), at(350))
                .unwrap(),
            6
        );
        // OTP-only cannot use this legacy facade even with otherwise-valid axes.
        assert!(
            endpoint
                .promote_primary(
                    &scope_as(&f, f.secondary, 360).otp_only_for_test(),
                    6,
                    promote_op,
                    f.secondary,
                    &snap,
                    make_evidence(true, true, 360),
                    at(360),
                )
                .is_err(),
            "otp_only promote_primary"
        );
        let outcome = endpoint
            .promote_primary(
                &scope_as(&f, f.secondary, 360),
                6,
                promote_op,
                f.secondary,
                &snap,
                make_evidence(true, true, 360),
                at(360),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Promoted { .. }));

        // Exact-retry: receipt bind phiên khác generic không ack;
        // bound phiên đích ack.
        let mut snap_after = snapshot(&f);
        snap_after.primary_device_id = f.secondary;
        let retry_receipt = |bound_to_scope: bool, now: i64| {
            if bound_to_scope {
                VerifiedVaultReceiptAssertion::from_server_verification_with_session(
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
                    at(now - 10),
                    at(now + 100),
                    fixture_session(&f, f.secondary).session_binding(),
                )
            } else {
                VerifiedVaultReceiptAssertion::from_server_verification_with_session(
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
                    at(now - 10),
                    at(now + 100),
                    new_session_id().session_binding(),
                )
            }
        };
        assert_generic(
            endpoint
                .promote_primary(
                    &scope_as(&f, f.secondary, 400),
                    7,
                    promote_op,
                    f.secondary,
                    &snap_after,
                    DeviceRegistryPromotionEvidence::ExactRetry {
                        receipt: retry_receipt(false, 400),
                    },
                    at(400),
                )
                .unwrap_err(),
            &f,
        );
        let outcome = endpoint
            .promote_primary(
                &scope_as(&f, f.secondary, 410),
                7,
                promote_op,
                f.secondary,
                &snap_after,
                DeviceRegistryPromotionEvidence::ExactRetry {
                    receipt: retry_receipt(true, 410),
                },
                at(410),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::AlreadyApplied));
    }

    #[test]
    fn enroll_approval_assertion_and_grant_must_bind_same_presenting_session() {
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
        let other_session = AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap();
        store
            .register_session(f.account, f.primary, other_session, at(-1_000), at(100_000))
            .unwrap();
        let enroll_op = DeviceOperationId::new();
        // Ghép chéo: assertion@other + grant@fixture trình ở
        // fixture, và assertion@fixture + grant@other trình ở
        // other — đều generic, operation không bị đốt.
        assert_generic(
            endpoint
                .enroll_device(
                    &scope(&f, 150),
                    2,
                    enroll_op,
                    f.secondary,
                    &snap,
                    approval_evidence_cross(
                        &f,
                        enroll_op,
                        f.secondary,
                        pending_id,
                        150,
                        Some(fixture_session(&f, f.primary)),
                        Some(other_session),
                    ),
                    at(150),
                    Some(expected_grant_binding()),
                )
                .unwrap_err(),
            &f,
        );
        assert_generic(
            endpoint
                .enroll_device(
                    &scope_with_session(&f, f.primary, other_session, 160),
                    2,
                    enroll_op,
                    f.secondary,
                    &snap,
                    approval_evidence_cross(
                        &f,
                        enroll_op,
                        f.secondary,
                        pending_id,
                        160,
                        Some(other_session),
                        Some(fixture_session(&f, f.primary)),
                    ),
                    at(160),
                    Some(expected_grant_binding()),
                )
                .unwrap_err(),
            &f,
        );
        // Assertion bind phiên khác, grant đúng: generic.
        assert_generic(
            endpoint
                .enroll_device(
                    &scope(&f, 170),
                    2,
                    enroll_op,
                    f.secondary,
                    &snap,
                    approval_evidence_cross(
                        &f,
                        enroll_op,
                        f.secondary,
                        pending_id,
                        170,
                        Some(fixture_session(&f, f.primary)),
                        None,
                    ),
                    at(170),
                    Some(expected_grant_binding()),
                )
                .unwrap_err(),
            &f,
        );
        assert_eq!(endpoint.generation(&scope(&f, 170), at(170)).unwrap(), 2);
        // Cả hai bind phiên other, trình ở other: qua cùng
        // operation/pending.
        let outcome = endpoint
            .enroll_device(
                &scope_with_session(&f, f.primary, other_session, 180),
                2,
                enroll_op,
                f.secondary,
                &snap,
                approval_evidence_cross(
                    &f,
                    enroll_op,
                    f.secondary,
                    pending_id,
                    180,
                    Some(other_session),
                    Some(other_session),
                ),
                at(180),
                Some(expected_grant_binding()),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Enrolled { .. }));
    }

    #[test]
    fn begin_exact_retry_bound_old_live_session_presented_in_new_session_generic() {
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
        // Phiên mới cùng ứng viên (cả hai phiên còn sống):
        // assertion bind phiên cũ trình ở phiên mới generic không
        // ack AlreadyPending; bind phiên mới thì ack.
        let new_session = AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap();
        store
            .register_session(f.account, f.secondary, new_session, at(-1_000), at(100_000))
            .unwrap();
        assert_generic(
            endpoint
                .begin_pending_device(
                    &scope_with_session(&f, f.secondary, new_session, 110),
                    2,
                    &snap,
                    begin_assertion(&f, pending_id, f.secondary, 110),
                    at(110),
                )
                .unwrap_err(),
            &f,
        );
        let outcome = endpoint
            .begin_pending_device(
                &scope_with_session(&f, f.secondary, new_session, 120),
                2,
                &snap,
                VerifiedPendingDeviceRequestAssertion::from_server_verification_with_session(
                    f.account,
                    pending_id,
                    f.secondary,
                    binding(),
                    at(110),
                    at(220),
                    new_session.session_binding(),
                ),
                at(120),
            )
            .unwrap();
        assert!(matches!(outcome, PendingDeviceOutcome::AlreadyPending));
        assert_eq!(endpoint.generation(&scope(&f, 120), at(120)).unwrap(), 2);
    }

    #[test]
    fn revoke_grant_must_bind_presenting_session() {
        let f = fx();
        let store = store();
        genesis(&store, &f);
        let endpoint = DeviceRegistryEndpoint::new(&store, MAX_AGE);
        let snap = snapshot(&f);
        // Enroll máy phụ qua khóa khôi phục để revoke máy chính.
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
                None,
            )
            .unwrap();

        // Phiên thứ hai cùng tài khoản/thiết bị đã register thật:
        // grant mint trong phiên đó trình ở phiên ổn định vẫn chối.
        let other_session = AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap();
        store
            .register_session(
                f.account,
                f.secondary,
                other_session,
                at(-1_000),
                at(100_000),
            )
            .unwrap();
        let revoke_op = DeviceOperationId::new();
        assert_generic(
            endpoint
                .revoke_device(
                    &scope_as(&f, f.secondary, 200),
                    3,
                    revoke_op,
                    f.primary,
                    &snap,
                    revoke_grant_in_session(
                        &f,
                        revoke_op,
                        f.secondary,
                        f.primary,
                        200,
                        Some(other_session),
                    ),
                    at(200),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            &f,
        );
        // Grant bind phiên tươi khác scope cũng chối, cùng lỗi generic.
        assert_generic(
            endpoint
                .revoke_device(
                    &scope_as(&f, f.secondary, 210),
                    3,
                    revoke_op,
                    f.primary,
                    &snap,
                    revoke_grant_other_session(&f, revoke_op, f.secondary, f.primary, 210),
                    at(210),
                    expected_grant_binding(),
                )
                .unwrap_err(),
            &f,
        );
        assert_eq!(
            endpoint
                .generation(&scope_as(&f, f.secondary, 210), at(210))
                .unwrap(),
            3
        );
        // operation_id không cháy ở kiểm bind: grant tươi bind đúng
        // phiên trình diện, cùng operation, qua.
        let outcome = endpoint
            .revoke_device(
                &scope_as(&f, f.secondary, 220),
                3,
                revoke_op,
                f.primary,
                &snap,
                revoke_grant(&f, revoke_op, f.secondary, f.primary, 220),
                at(220),
                expected_grant_binding(),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Revoked { .. }));
    }

    #[test]
    fn enroll_approval_grant_must_bind_presenting_session() {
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
        let other_session = AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap();
        store
            .register_session(f.account, f.primary, other_session, at(-1_000), at(100_000))
            .unwrap();
        let enroll_op = DeviceOperationId::new();
        for session in [Some(other_session), None] {
            assert_generic(
                endpoint
                    .enroll_device(
                        &scope(&f, 150),
                        2,
                        enroll_op,
                        f.secondary,
                        &snap,
                        approval_evidence_in_session(
                            &f,
                            enroll_op,
                            f.secondary,
                            pending_id,
                            150,
                            session,
                        ),
                        at(150),
                        Some(expected_grant_binding()),
                    )
                    .unwrap_err(),
                &f,
            );
        }
        assert_eq!(endpoint.generation(&scope(&f, 150), at(150)).unwrap(), 2);
        // Cùng operation/pending, grant bind đúng phiên máy chính: qua.
        let outcome = endpoint
            .enroll_device(
                &scope(&f, 160),
                2,
                enroll_op,
                f.secondary,
                &snap,
                approval_evidence(&f, enroll_op, f.secondary, pending_id, 160),
                at(160),
                Some(expected_grant_binding()),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Enrolled { .. }));
    }
}
