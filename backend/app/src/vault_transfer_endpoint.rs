//! Endpoint layer fake cho chuyển két: enforce bind phiên
//! presenter cho mọi thao tác presenter người dùng của
//! aggregate — chín thao tác đơn pub + một composite
//! effectuate → promote → complete một lần gọi presenter máy
//! đích (ba thao tác mang grant nhạy cảm, xác nhận nhận két,
//! lưu tạm relay, begin/progress/begin-receipt/cancel là chín
//! thao tác đơn pub; effectuate/complete đơn không tồn tại ở
//! endpoint này — domain effectuate `pub(crate)`, complete
//! private, cả hai chỉ sống nội bộ composite domain), một
//! `public_code` generic duy nhất.
//!
//! # Hợp đồng
//!
//! - [`VaultTransferEndpoint`] mượn [`DeviceRegistryBundleStore`]
//!   (sổ phiên fake + sổ thiết bị) và trần tuổi scope do cấu hình
//!   server gắn lúc dựng (constructor tường minh, không
//!   `Default`, không hằng bịa). Chín thao tác đơn pub +
//!   một composite (effectuate/complete đơn không tồn tại ở
//!   endpoint này, không phải đường wiring): `create_transfer`,
//!   `retry_create_transfer`,
//!   `begin_transfer`, `report_progress`, `mark_stored`,
//!   `begin_receipt`, `confirm_receipt`, `initiate_promotion`,
//!   `cancel`, và composite `effectuate_promote_complete`
//!   (staged-transfer + một lần gọi bundle prepare composite
//!   giữ lock, một commit point infallible, presenter máy
//!   đích, token không qua request và không escape khỏi
//!   composite domain; hợp đồng đầy đủ ở doc method).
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
//!   request/tầng gọi; riêng composite binding suy từ scope
//!   máy đích trong bundle là binding mint token hoàn tất nội
//!   bộ domain composite, token chỉ sống trong composite đó,
//!   cấm giữ qua request, exact-retry không token/ack. Thứ tự
//!   cố định mọi
//!   thao tác: (1)
//!   `scope.require_fresh(server_now, max_scope_age_secs)` trước
//!   mọi lần gọi store/domain; (2) ảnh chụp đúng tài khoản của
//!   scope và `actor_device_id` đúng thiết bị trình diện của
//!   scope; (3) presenter đúng vai — khởi tạo/thử lại khởi tạo/
//!   begin/lưu tạm relay là máy nguồn (nguồn trong khẳng định
//!   ghép cặp khi khởi tạo, nguồn của aggregate còn lại),
//!   begin-receipt/confirm/initiate promote và composite
//!   effectuate → promote → complete là máy đích của
//!   aggregate, progress theo trục pha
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
//! Tripwire raw-binding ở trên là hẹp: chỉ đỏ khi một method
//! tên `effectuate_promotion` tái xuất hiện trên endpoint này
//! nhận `GrantSessionBinding` trần ở vị trí 4 của 5 tham số,
//! hoặc vị trí 4/5/6 của 6 tham số (không tính `&self`).
//! Effectuate đơn nay không tồn tại ở endpoint này và domain
//! `effectuate_promotion` là `pub(crate)`; tripwire không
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
//! Tripwire composite-only: hai `compile_fail` dưới gọi đúng
//! chữ ký 5 tham số của effectuate/complete đơn — đỏ vì cả
//! hai method đơn đã bị xóa, không tồn tại ở endpoint này
//! (domain `effectuate_promotion` `pub(crate)`,
//! `complete_promotion` private chỉ composite nội bộ module
//! domain gọi). Tripwire hẹp, trung thực: chỉ pin tên +
//! arity 5 của inherent method trên endpoint này, không chặn
//! rename/tên khác, arity khác, free function, trait
//! method/impl, receiver khác hay wrapper ở nơi khác.
//! Doctest từ crate ngoài cũng không phân biệt method vắng
//! mặt/private/`pub(crate)`/`cfg(test)` (ở endpoint này hay
//! domain): mọi dạng đó đều không gọi được từ ngoài nên
//! tripwire vẫn xanh như nhau; nó không pin visibility nội
//! bộ nào — mức thu hẹp nội bộ dựa vào review, không dựa
//! doctest. Các
//! tripwire raw-binding/`Option` ở trên nay
//! cũng fail vì method không tồn tại, chỉ còn vai trò gác
//! tái-expose dạng nguy hiểm, không chứng minh
//! binding-suy-từ-scope. Compile-fail từ crate ngoài domain
//! cho chính các đường token (gọi domain
//! `effectuate_promotion`, dựng
//! `PromotionEvidence::CompletedDirectTransfer`, dựng
//! `VaultTransferCompletion`, gọi promote-token internal) ở
//! doc module domain `device_registry`/`vault_transfer`.
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_endpoint::VaultTransferEndpoint;
//! fn single_effectuate(endpoint: &VaultTransferEndpoint<'_>) {
//!     let _ = endpoint.effectuate_promotion(todo!(), todo!(), todo!(), todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_endpoint::VaultTransferEndpoint;
//! fn single_complete(endpoint: &VaultTransferEndpoint<'_>) {
//!     let _ = endpoint.complete_promotion(todo!(), todo!(), todo!(), todo!(), todo!());
//! }
//! ```
//!
//! Tripwire composite dưới đây hẹp, trung thực: chỉ đỏ khi
//! chữ ký `effectuate_promote_complete` của endpoint này
//! nhận `Option<&AuthenticatedScope>` ở đúng arity 9, hoặc
//! thêm tham số thứ 10 đúng một trong các kiểu đã xét, hoặc
//! outcome composite có trường `completion` truy cập được.
//! Nó không chặn tên khác, arity khác ngoài 9/10 đã xét,
//! free function, trait method/impl hay đường ngoài inherent
//! method trên endpoint này; composite không
//! token/evidence/binding/actor là thiết kế + review, không
//! dựa riêng tripwire.
//!
//! ```compile_fail
//! use duovault_app::AuthenticatedScope;
//! use duovault_app::vault_transfer_endpoint::VaultTransferEndpoint;
//! fn composite_option_scope(
//!     endpoint: &VaultTransferEndpoint<'_>,
//!     scope: Option<&AuthenticatedScope>,
//! ) {
//!     let _ = endpoint.effectuate_promote_complete(
//!         scope, todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(),
//!     );
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_endpoint::VaultTransferEndpoint;
//! use duovault_domain::sensitive_action::GrantSessionBinding;
//! fn composite_binding_10(
//!     endpoint: &VaultTransferEndpoint<'_>,
//!     binding: GrantSessionBinding,
//! ) {
//!     let _ = endpoint.effectuate_promote_complete(
//!         todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(),
//!         binding,
//!     );
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_endpoint::VaultTransferEndpoint;
//! use duovault_domain::device_registry::VaultTransferCompletion;
//! fn composite_completion_10(
//!     endpoint: &VaultTransferEndpoint<'_>,
//!     completion: VaultTransferCompletion,
//! ) {
//!     let _ = endpoint.effectuate_promote_complete(
//!         todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(),
//!         completion,
//!     );
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_endpoint::VaultTransferEndpoint;
//! use duovault_domain::device_registry::PromotionEvidence;
//! fn composite_evidence_10(
//!     endpoint: &VaultTransferEndpoint<'_>,
//!     evidence: PromotionEvidence,
//! ) {
//!     let _ = endpoint.effectuate_promote_complete(
//!         todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(),
//!         evidence,
//!     );
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_endpoint::VaultTransferEndpoint;
//! use duovault_domain::vault_transfer::VaultTransferSnapshot;
//! fn composite_snapshot_10(
//!     endpoint: &VaultTransferEndpoint<'_>,
//!     snapshot: VaultTransferSnapshot,
//! ) {
//!     let _ = endpoint.effectuate_promote_complete(
//!         todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(),
//!         snapshot,
//!     );
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_endpoint::VaultTransferEndpoint;
//! use duovault_domain::ids::AccountId;
//! fn composite_account_10(endpoint: &VaultTransferEndpoint<'_>, account: AccountId) {
//!     let _ = endpoint.effectuate_promote_complete(
//!         todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(),
//!         account,
//!     );
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_endpoint::EffectuatePromoteCompleteOutcome;
//! fn composite_outcome_completion(outcome: EffectuatePromoteCompleteOutcome) {
//!     let _ = outcome.completion;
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
//! - Chín thao tác đơn pub + một composite presenter người
//!   dùng được expose; effectuate/complete đơn không tồn tại
//!   ở endpoint này (ba thao tác
//!   mang grant + confirm + lưu tạm relay + begin/progress/
//!   begin-receipt/cancel không bằng chứng, hàng rào là phiên
//!   sống + presenter đúng vai; progress presenter theo trục
//!   pha, cancel presenter là thiết bị của scope và domain
//!   quyết vai/trust, effectuate chỉ presenter máy đích nội
//!   bộ composite — token hoàn tất chỉ sống trong composite
//!   domain đó, cấm giữ qua request/phiên khác, exact-retry
//!   không token/ack, presenter máy nguồn/actor `None` không
//!   được composite chấp nhận; actor `None` kèm binding
//!   nguồn của singles effectuate/complete chỉ còn ở
//!   private/`pub(crate)` nội bộ domain, không phải đường
//!   endpoint/composite này). Các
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
//!   presenter máy đích nội bộ composite, dummy binding sẽ mồ
//!   côi token): cấm dummy UUID/`Option` bypass, scheduler
//!   chỉ observe/expire/fail/invalidate/cleanup qua endpoint
//!   hệ thống. Mở rộng enforce sang các đường còn lại là
//!   phần sau, không suy ra từ phần này.
//! - Composite `effectuate_promote_complete` là fake một lần
//!   gọi presenter máy đích, staged-transfer + bundle prepare
//!   composite giữ lock, một commit point infallible trong
//!   tiến trình: composite thật G1 chưa có (PostgreSQL CAS
//!   hai hàng + audit/outbox + ledger + ack mất-response +
//!   snapshot hàng DB + auth thật là phần sau; residual
//!   tường minh ở đây). Presenter máy
//!   nguồn/actor `None`/sessionless cho composite bị BLOCK
//!   chờ quyết định riêng, không dummy binding/`Option`
//!   bypass. Composite là đường token duy nhất ở bề mặt
//!   endpoint này và trong crate app: effectuate đơn không
//!   tồn tại ở endpoint, domain `effectuate_promotion`
//!   `pub(crate)`, `PromotionEvidence` pub chỉ còn khôi phục
//!   sao lưu/exact-retry (không biến thể mang token) nên
//!   token không construct/obtain/nộp được ngoài domain, và
//!   bundle promote/prepare `pub(crate)` chỉ còn hai đường đó
//!   presenter máy đích. Residual tường minh: kiểu token/
//!   `PromoteReady` vẫn pub nameable, chỉ không construct/
//!   obtain được ngoài domain; composite domain pub — caller
//!   có aggregate + snapshot tự khai + binding tự khai vẫn
//!   promote được qua đường đó (least-privilege/API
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
//!   `complete_promotion` private chỉ composite gọi,
//!   actor `None` của singles effectuate/complete chỉ còn ở
//!   private/`pub(crate)` nội bộ domain, composite enforce
//!   actor máy đích);
//!   fake/in-memory chưa HTTP/auth thật. Effects
//!   thực thi đúng một lần, persistence hai aggregate và mint
//!   scope là kỷ luật call-site; effects trích trước swap
//!   nên không còn điểm panic tường minh giữa hai gán ở
//!   commit point, panic bất khả thi trước commit point +
//!   poison mutex là residual (fail-closed, không heal
//!   partial); timing side-channel chưa xử lý.
//!   Exact-retry composite không ack, partial thủ công không
//!   heal: cả hai generic không đổi.
//! - Ảnh chụp thẩm quyền fake là server-asserted; G1 thật suy
//!   từ hàng tài khoản/sổ thiết bị trong cùng transaction/CAS.
//!   Timing side-channel, rate-limit, DoS trần store chưa xử
//!   lý. Không tick gate/nâng AC/khóa crypto, không phải bằng
//!   chứng G1/production.

use std::fmt;

use duovault_contracts::VAULT_TRANSFER_NOT_AVAILABLE;
use duovault_domain::device_registry::{DeviceRegistryEffect, DeviceRegistrySnapshot};
use duovault_domain::ids::{
    DeviceId, DeviceOperationId, VaultTransferId, VaultTransferOperationId,
};
use duovault_domain::invite::UnixSeconds;
use duovault_domain::sensitive_action::{GrantSessionBinding, SensitiveActionGrant};
use duovault_domain::vault_transfer::{
    ExpectedVaultTransferBinding, VaultTransfer, VaultTransferCancelReason,
    VaultTransferCreateOutcome, VaultTransferEffect, VaultTransferError, VaultTransferOutcome,
    VaultTransferPhase, VaultTransferPolicy, VaultTransferSnapshot, VerifiedRelayStoredAssertion,
    VerifiedVaultPairingAssertion, VerifiedVaultReceiptIntegrityAssertion,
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

/// Kết cục composite effectuate → promote → complete một lần
/// gọi ([`VaultTransferEndpoint::effectuate_promote_complete`]):
/// effects của ba pha theo đúng thứ tự thực thi. Không token
/// hoàn tất (token chỉ sống trong composite, tiêu hao ở pha
/// promote nội bộ), không `AlreadyApplied`/`NoChange` (exact-
/// retry composite là lỗi generic, không ack), không
/// `Clone`/`Serialize`, `Debug` một nhãn che. Effects là nội
/// bộ server: chứa định danh máy/chuyển nên không serialize
/// ra client/DTO/log; caller thực thi đúng một lần sau `Ok`
/// theo thứ tự effectuate → promote → complete, `Err` không
/// có effects nào để thực thi.
pub struct EffectuatePromoteCompleteOutcome {
    pub effectuate_effects: Vec<VaultTransferEffect>,
    pub promote_effects: Vec<DeviceRegistryEffect>,
    pub complete_effects: Vec<VaultTransferEffect>,
}

impl fmt::Debug for EffectuatePromoteCompleteOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EffectuatePromoteCompleteOutcome(..)")
    }
}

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
        server_snapshot: &VaultTransferSnapshot,
        source: DeviceId,
        destination: DeviceId,
        operation: impl FnOnce(
            &VaultTransferSnapshot,
        )
            -> Result<T, duovault_domain::vault_transfer::VaultTransferError>,
    ) -> Result<T, VaultTransferEndpointError> {
        self.store
            .with_live_presenter_session(
                scope.account_id(),
                scope.device_id(),
                scope.session_id(),
                server_now,
                |registry, authority| {
                    let snapshot = crate::device_registry_bundle::resolve_transfer_snapshot(
                        registry,
                        authority,
                        source,
                        destination,
                        server_snapshot,
                    )
                    .map_err(|_| VaultTransferEndpointError)?;
                    operation(&snapshot).map_err(|_| VaultTransferEndpointError)
                },
            )
            .map_err(|_| VaultTransferEndpointError)?
    }

    /// Khung chung của các thao tác trên aggregate đã tồn tại
    /// (thử lại khởi tạo/begin/progress/lưu tạm relay/
    /// begin-receipt/xác nhận nhận/initiate/cancel pub):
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
            &VaultTransferSnapshot,
        ) -> Result<VaultTransferOutcome, VaultTransferError>,
    ) -> Result<VaultTransferOutcome, VaultTransferEndpointError> {
        self.gate(scope, server_snapshot, presenter, server_now)?;
        if transfer.account_id() != scope.account_id() {
            return Err(VaultTransferEndpointError);
        }
        let expected = scope.session_id().session_binding();
        let source = transfer.source_device_id();
        let destination = transfer.destination_device_id();
        self.run(
            scope,
            server_now,
            server_snapshot,
            source,
            destination,
            move |snapshot| operation(transfer, expected, snapshot),
        )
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
        let source = pairing.source_device_id();
        let destination = pairing.destination_device_id();
        self.run(
            scope,
            server_now,
            server_snapshot,
            source,
            destination,
            move |server_snapshot| {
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
            },
        )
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
            move |transfer, expected, server_snapshot| {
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
            move |transfer, expected, server_snapshot| {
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
            move |transfer, expected, server_snapshot| {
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
            move |transfer, expected, server_snapshot| {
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
            move |transfer, _expected, server_snapshot| {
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
            move |transfer, _expected, server_snapshot| {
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
            move |transfer, _expected, server_snapshot| {
                transfer.begin_receipt(
                    operation_id,
                    server_snapshot,
                    VaultTransferPolicy::cto(),
                    server_now,
                )
            },
        )
    }

    /// Stage một bản sao identity của aggregate cho đúng một
    /// lần gọi composite: `to_record` + `rehydrate` với hàng
    /// rào kỳ vọng suy từ chính getter của aggregate. Chỉ
    /// staging nội bộ endpoint: bản staged không escape/cache/
    /// qua request, drop khi abort; cấm pattern này ở
    /// call-site/persistence (aggregate không `Clone`, staging
    /// không phải đường sao chép qua request). Rehydrate chối
    /// là lỗi generic, aggregate gốc nguyên vẹn. Không sửa
    /// hành vi domain.
    fn stage_transfer(
        transfer: &VaultTransfer,
        server_now: UnixSeconds,
    ) -> Result<VaultTransfer, VaultTransferEndpointError> {
        let expected = ExpectedVaultTransferBinding {
            account_id: transfer.account_id(),
            transfer_id: transfer.transfer_id(),
            generation: transfer.generation(),
            source_device_id: transfer.source_device_id(),
            destination_device_id: transfer.destination_device_id(),
            channel: transfer.channel(),
            total_bytes: transfer.total_bytes(),
            declared_vault_ciphertext_bytes: transfer.declared_vault_ciphertext_bytes(),
            manifest_digest: transfer.manifest_digest(),
            pairing_deadline: transfer.pairing_deadline(),
            relay_deadline: transfer.relay_deadline(),
            legacy_upload_expiry: transfer.legacy_upload_expiry(),
            retention_deadline: transfer.retention_deadline(),
            received_deadline: transfer.received_deadline(),
            promote_effective_at: transfer.promote_effective_at(),
        };
        VaultTransfer::rehydrate(
            transfer.to_record(),
            &expected,
            VaultTransferPolicy::cto(),
            server_now,
        )
        .map_err(|_| VaultTransferEndpointError)
    }

    /// Composite effectuate → promote → complete trong **một
    /// lần gọi**, presenter máy đích, staged-transfer + một
    /// lần gọi bundle prepare composite giữ lock, một commit
    /// point infallible: đường token duy nhất ở bề mặt
    /// endpoint này và trong crate app (effectuate/complete
    /// đơn không tồn tại ở endpoint, domain
    /// `effectuate_promotion` `pub(crate)` và
    /// `complete_promotion` private chỉ sống nội bộ composite
    /// domain, `promote_primary` endpoint sổ thiết bị +
    /// bundle promote/prepare chỉ nhận khôi phục sao lưu/
    /// exact-retry presenter máy đích nên token không
    /// construct/obtain/nộp được ngoài domain; residual
    /// domain-direct composite pub snapshot/binding tự khai,
    /// doc module). Chữ ký không tham số `AccountId`/
    /// destination/binding/token/evidence/policy/
    /// complete-snapshot/actor: tài khoản + presenter đích suy
    /// từ scope + aggregate, binding mint token suy từ scope
    /// máy đích trong bundle, hai policy CTO hardcode nội bộ
    /// composite domain, `expected_generation` (CAS sổ thiết
    /// bị) nguyên caller cấp — cấm tự đọc generation điền,
    /// auto-refresh/retry; không
    /// `expected_transfer_generation`. Ba operation id riêng
    /// caller cấp, pairwise khác nhau gồm chéo họ. Một
    /// `server_now` duy nhất cho cả ba pha.
    ///
    /// Thứ tự cố định: (1) cổng trước lock — scope tươi,
    /// aggregate đúng tài khoản scope, presenter = máy đích =
    /// thiết bị scope, `transfer_snapshot` đúng tài khoản +
    /// actor đúng máy đích, `registry_snapshot` đúng tài
    /// khoản, hai snapshot khớp `account_state`/`restriction`/
    /// `primary_device_id`, ba operation UUID pairwise khác
    /// nhau; lệch là generic chưa chạm store/domain. (2)
    /// Stage aggregate (record + rehydrate), rồi đúng một lần
    /// gọi bundle `prepare_effectuate_promote_complete` với
    /// bản staged theo giá trị: trong lock phiên sống →
    /// account/destination khớp transfer → snapshot account →
    /// CAS `expected_generation` nguyên caller → derive
    /// registry → scope device `Active` → reuse A-B-A →
    /// burned-grant peek → capacity pre-check → composite
    /// domain (effectuate → promote token nội bộ không escape
    /// → complete, snapshot complete dựng nội bộ từ trust
    /// state sau promote, `AlreadyApplied` bất kỳ pha là lỗi
    /// composite không heal/ack) → bundle/self-check/ref;
    /// lỗi generic abort cả hai gốc nguyên vẹn, ba id không
    /// cháy (reuse/burned/capacity kiểm trước effectuate là
    /// đổi thứ tự quan sát duy nhất được phép). (3) Commit
    /// infallible: trích effects + bản staged completed →
    /// swap sổ thiết bị → gán aggregate staged → drop
    /// prepared, trả [`EffectuatePromoteCompleteOutcome`].
    /// Thành công: transfer +2 generation `Completed`, sổ
    /// thiết bị +1 generation primary = máy đích.
    ///
    /// Presenter chỉ máy đích: presenter nguồn/actor `None`/
    /// sessionless bị BLOCK chờ quyết định riêng, không dummy
    /// binding/`Option` bypass. Một lỗi generic duy nhất
    /// `vault.transfer_not_available` mọi nguyên nhân, không
    /// phân biệt stage, không `source()`. Exact-retry
    /// composite không ack: gọi lại sau `Ok` (cùng id hay id
    /// mới) là generic không đổi; partial thủ công (đã
    /// effectuate/promote qua đường đơn/fixture) là generic
    /// không heal. Effects nội bộ server, caller thực thi
    /// đúng một lần sau `Ok` theo thứ tự; `Err` không effects.
    ///
    /// # Errors
    /// [`VaultTransferEndpointError`] generic duy nhất.
    #[allow(clippy::too_many_arguments)]
    pub fn effectuate_promote_complete(
        &self,
        scope: &AuthenticatedScope,
        transfer: &mut VaultTransfer,
        expected_generation: i64,
        effectuate_operation_id: VaultTransferOperationId,
        promote_operation_id: DeviceOperationId,
        complete_operation_id: VaultTransferOperationId,
        transfer_snapshot: &VaultTransferSnapshot,
        registry_snapshot: &DeviceRegistrySnapshot,
        server_now: UnixSeconds,
    ) -> Result<EffectuatePromoteCompleteOutcome, VaultTransferEndpointError> {
        // (1) Cổng trước lock: mọi lệch generic chưa chạm
        // store/domain, ba id không cháy.
        scope
            .require_fresh(server_now, self.max_scope_age_secs)
            .map_err(|_| VaultTransferEndpointError)?;
        let destination = transfer.destination_device_id();
        if transfer.account_id() != scope.account_id()
            || scope.device_id() != destination
            || transfer_snapshot.account_id() != scope.account_id()
            || transfer_snapshot.actor_device_id() != Some(destination)
            || registry_snapshot.account_id != scope.account_id()
            || transfer_snapshot.account_state() != registry_snapshot.account_state
            || transfer_snapshot.restriction() != registry_snapshot.restriction
            || transfer_snapshot.primary_device_id() != registry_snapshot.primary_device_id
            || effectuate_operation_id.as_uuid() == promote_operation_id.as_uuid()
            || effectuate_operation_id.as_uuid() == complete_operation_id.as_uuid()
            || promote_operation_id.as_uuid() == complete_operation_id.as_uuid()
        {
            return Err(VaultTransferEndpointError);
        }

        // (2) Stage aggregate rồi một lần gọi bundle prepare
        // composite: phiên sống + account/destination khớp
        // transfer + snapshot account + CAS nguyên caller +
        // derive + presenter đích Active + reuse A-B-A +
        // burned-grant peek + capacity pre-check (trước
        // effectuate) + composite domain (effectuate ->
        // promote token nội bộ -> complete, binding suy scope
        // đích) + bundle/self-check/ref, chưa swap. Lỗi generic
        // abort: gốc nguyên vẹn, ba id không cháy.
        let staged = Self::stage_transfer(transfer, server_now)?;
        let prepared = self
            .store
            .prepare_effectuate_promote_complete(
                staged,
                scope.account_id(),
                scope.device_id(),
                scope.session_id(),
                expected_generation,
                effectuate_operation_id,
                promote_operation_id,
                complete_operation_id,
                transfer_snapshot,
                registry_snapshot,
                server_now,
            )
            .map_err(|_| VaultTransferEndpointError)?;

        // (3) Commit infallible duy nhất: trích effects +
        // completed staged transfer đã có giá trị cụ thể, swap sổ thiết bị, gán
        // aggregate staged kề ngay sau — không điểm panic tường
        // minh giữa hai gán — rồi drop committed handle (thả guard).
        let (outcome, staged, committed) = prepared.commit_promoted();
        *transfer = staged;
        drop(committed);
        Ok(EffectuatePromoteCompleteOutcome {
            effectuate_effects: outcome.effectuate_effects,
            promote_effects: outcome.promote_effects,
            complete_effects: outcome.complete_effects,
        })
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
            move |transfer, _expected, server_snapshot| {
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
        DeviceRegistryAuditKind, DeviceRegistryEffect, DeviceRegistrySnapshot, EnrollmentEvidence,
        ExpectedDeviceBinding, PendingDeviceBinding, PrimaryTransferPath,
        VerifiedPendingDeviceRequestAssertion, VerifiedPrimaryDeviceApprovalAssertion,
        VerifiedRecoveryKeyEnrollmentAssertion,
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
        VaultTransferEffect, VaultTransferFingerprintKind, VaultTransferLastOperation,
        VaultTransferNotificationKind, VaultTransferOperationFingerprint, VaultTransferPhase,
        VaultTransferRecord,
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
        setup_with_refs(64)
    }

    fn setup_with_refs(max_operation_refs_per_bundle: usize) -> (DeviceRegistryBundleStore, Fx) {
        let f = Fx {
            account: AccountId::new(),
            primary: DeviceId::new(),
            secondary: DeviceId::new(),
            source_session: new_session(),
            destination_session: new_session(),
        };
        (setup_for_fx(f, max_operation_refs_per_bundle), f)
    }

    fn setup_for_fx(f: Fx, max_operation_refs_per_bundle: usize) -> DeviceRegistryBundleStore {
        let store = DeviceRegistryBundleStore::new(
            DeviceRegistryBundleStoreLimits {
                max_bundles: 8,
                max_entries_per_bundle: 32,
                max_refs_per_bundle: 64,
                max_operation_refs_per_bundle,
            },
            crate::session_registry::SessionLedger::new(64).unwrap(),
            crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap(),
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
        store
    }

    fn setup_trusted() -> (DeviceRegistryBundleStore, Fx) {
        let (store, f) = setup();
        enroll_secondary(&store, &f);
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

    /// Grant bind phiên cho trước (`None` = bind phiên tươi khác
    /// hẳn mọi scope, endpoint phải chối; ngoài crate không còn
    /// mint không-bind).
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
                    session
                        .map(AuthSessionId::session_binding)
                        .unwrap_or_else(|| new_session().session_binding()),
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

    /// Khẳng định ghép cặp bind phiên cho trước (`None` = bind
    /// phiên tươi khác hẳn mọi scope, endpoint/domain phải chối
    /// generic; plain không-bind đã seal `pub(crate)` ở domain);
    /// kênh tường minh cho đường lưu tạm.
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
            None => VerifiedVaultPairingAssertion::from_server_verification_with_session(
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
                new_session().session_binding(),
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
    /// (`None` = bind phiên tươi khác hẳn mọi scope,
    /// endpoint/domain phải chối generic; plain không-bind đã
    /// seal `pub(crate)` ở domain).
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
            None => VerifiedVaultReceiptIntegrityAssertion::from_server_verification_with_session(
                f.account,
                transfer_id,
                operation,
                f.secondary,
                vault_snapshot,
                100,
                at(now),
                at(now + 300),
                new_session().session_binding(),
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
    /// bind phiên tươi khác hẳn mọi scope, endpoint/domain phải
    /// chối generic; plain không-bind đã seal `pub(crate)` ở
    /// domain).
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
            None => VerifiedRelayStoredAssertion::from_server_verification_with_session(
                f.account,
                transfer_id,
                operation,
                vault_snapshot,
                100,
                at(0),
                at(300),
                new_session().session_binding(),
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
        // OTP-only cannot use this legacy facade even with otherwise-valid axes.
        assert!(
            endpoint
                .create_transfer(
                    &source_scope(f).otp_only_for_test(),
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
                .is_err(),
            "otp_only create_transfer"
        );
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
        let (store, f) = setup_trusted();
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        assert_eq!(format!("{endpoint:?}"), "VaultTransferEndpoint(..)");

        let (mut transfer, transfer_id, operation, vault_snapshot) =
            create_via_endpoint(&endpoint, &f);
        assert_eq!(transfer.phase(), VaultTransferPhase::Paired);
        assert_eq!(transfer.generation(), 1);

        // Exact-retry cùng phiên nguồn: ack, không đổi trạng thái.
        // OTP-only cannot use this legacy facade even with otherwise-valid axes.
        assert!(
            endpoint
                .retry_create_transfer(
                    &source_scope(&f).otp_only_for_test(),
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
                .is_err(),
            "otp_only retry_create_transfer"
        );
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
        // OTP-only cannot use this legacy facade even with otherwise-valid axes.
        assert!(
            endpoint
                .begin_transfer(
                    &source_scope(&f).otp_only_for_test(),
                    &mut transfer,
                    VaultTransferOperationId::new(),
                    &snap,
                    at(0),
                )
                .is_err(),
            "otp_only begin_transfer"
        );
        endpoint
            .begin_transfer(
                &source_scope(&f),
                &mut transfer,
                VaultTransferOperationId::new(),
                &snap,
                at(0),
            )
            .unwrap();
        // OTP-only cannot use this legacy facade even with otherwise-valid axes.
        assert!(
            endpoint
                .report_progress(
                    &source_scope(&f).otp_only_for_test(),
                    &mut transfer,
                    VaultTransferOperationId::new(),
                    100,
                    &snap,
                    at(0),
                )
                .is_err(),
            "otp_only report_progress"
        );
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
        // OTP-only cannot use this legacy facade even with otherwise-valid axes.
        assert!(
            endpoint
                .confirm_receipt(
                    &destination_scope(&f).otp_only_for_test(),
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
                .is_err(),
            "otp_only confirm_receipt"
        );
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
        // OTP-only cannot use this legacy facade even with otherwise-valid axes.
        assert!(
            endpoint
                .initiate_promotion(
                    &destination_scope(&f).otp_only_for_test(),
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
                .is_err(),
            "otp_only initiate_promotion"
        );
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
    fn create_generic_matrix_other_session_grant_wrong_session_presenter_snapshot_stale() {
        let (store, f) = setup_trusted();
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);

        // Grant bind phiên tươi khác scope / bind phiên đích, khẳng định ghép
        // cặp bind phiên khác / bind chéo phiên đích / bind phiên lạ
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
        let (store, f) = setup_trusted();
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
        // khẳng định ghép cặp bind phiên cũ/bind phiên khác đều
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
        let (store, f) = setup_trusted();
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, ..) = create_via_endpoint(&endpoint, &f);
        let generation = transfer.generation();

        // Presenter nguồn initiate / grant đích bind phiên tươi khác scope /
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
        let (store, f) = setup_trusted();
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
    fn confirm_generic_matrix_wrong_session_cross_stranger_presenter_stale_dead() {
        let (store, f) = setup_trusted();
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

        // Khẳng định bind phiên khác / bind chéo phiên nguồn / bind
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

        // Thử lại exact confirm: khẳng định bind phiên khác/bind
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
        let (store, f) = setup_trusted();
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
        let (store, f) = setup_trusted();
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
        // cũ/bind phiên khác/bind phiên đích đều không ack generic;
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
    fn mark_stored_generic_matrix_wrong_session_cross_presenter_snapshot_stale_dead() {
        let (store, f) = setup_trusted();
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

        // Bind phiên khác / bind chéo phiên đích / bind phiên lạ /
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
        // OTP-only cannot use this legacy facade even with otherwise-valid axes.
        assert!(
            endpoint
                .mark_stored(
                    &scope(&f, f.primary, fresh, 0).otp_only_for_test(),
                    &mut transfer,
                    operation,
                    stored(&f, transfer_id, operation, vault_snapshot, Some(fresh)),
                    &snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                    at(0),
                )
                .is_err(),
            "otp_only mark_stored"
        );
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
                        at(now_offset),
                        at(now_offset + 100),
                        SensitiveGrantBinding {
                            param_digest: [1; 32],
                            fence_digest: [2; 32],
                            audience_digest: [3; 32],
                            digest_version: 1,
                        },
                        session.session_binding(),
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
                at(0),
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
                            at(0),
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
                        0,
                        ReauthenticationMethod::VaultPassword,
                    ),
                },
                at(0),
                            Some(expected_grant_binding()),
            )
            .unwrap();
        let (mut transfer, transfer_id, vault_snapshot) = store_forward_transferring(&endpoint, &f);
        let generation = transfer.generation();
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
    fn remaining_presenter_ops_happy_begin_progress_receipt_cancel() {
        let (store, f) = setup_trusted();
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);

        // Begin/progress: presenter sai vai generic, đúng vai
        // nguồn qua endpoint, exact-retry begin ack.
        let (mut transfer, _transfer_id, _operation, _vault_snapshot) =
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
        // OTP-only cannot use this legacy facade even with otherwise-valid axes.
        assert!(
            endpoint
                .begin_receipt(
                    &destination_scope(&f).otp_only_for_test(),
                    &mut transfer,
                    VaultTransferOperationId::new(),
                    &snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
                    at(0),
                )
                .is_err(),
            "otp_only begin_receipt"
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
        // OTP-only cannot use this legacy facade even with otherwise-valid axes.
        assert!(
            endpoint
                .cancel(
                    &destination_scope(&f).otp_only_for_test(),
                    &mut transfer,
                    VaultTransferOperationId::new(),
                    VaultTransferCancelReason::UserCancelled,
                    &snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
                    at(0),
                )
                .is_err(),
            "otp_only cancel"
        );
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
        let (store, f) = setup_trusted();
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
    /// promote e2e trình token được. Trả operation enroll.
    fn enroll_secondary(store: &DeviceRegistryBundleStore, f: &Fx) -> DeviceOperationId {
        enroll_additional(store, f, f.secondary, f.destination_session, 1, 0)
    }

    /// Enroll một ứng viên `Active` qua endpoint sổ thiết bị:
    /// begin tại `begin_generation`, enroll generation kế,
    /// mốc fixture `t`/`t+10`/`t+20`. Trả operation enroll.
    fn enroll_additional(
        store: &DeviceRegistryBundleStore,
        f: &Fx,
        candidate: DeviceId,
        candidate_session: AuthSessionId,
        begin_generation: i64,
        t: i64,
    ) -> DeviceOperationId {
        let begun = if t == 0 { t } else { t + 10 };
        let enrolled = if t == 0 { t } else { t + 20 };
        let registry = DeviceRegistryEndpoint::new(store, MAX_AGE);
        let registry_snapshot = registry_snapshot(f);
        let pending_binding = PendingDeviceBinding {
            fingerprint_digest: [7; 32],
            platform_digest: [9; 32],
            digest_version: 1,
        };
        let pending_id = PendingDeviceEnrollmentId::new();
        registry
            .begin_pending_device(
                &scope(f, candidate, candidate_session, t),
                begin_generation,
                &registry_snapshot,
                VerifiedPendingDeviceRequestAssertion::from_server_verification_with_session(
                    f.account,
                    pending_id,
                    candidate,
                    pending_binding,
                    at(t),
                    at(t + 110),
                    candidate_session.session_binding(),
                ),
                at(begun),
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
                new_device: candidate,
            },
            Some(
                VerifiedReauthentication::from_server_verification_with_binding_and_session(
                    f.account,
                    Some(f.primary),
                    SensitiveOperationId::from_uuid(enroll_operation.as_uuid()).unwrap(),
                    SensitiveAction::AddDevice {
                        new_device: candidate,
                    },
                    ReauthenticationMethod::VaultPassword,
                    at(begun),
                    at(t + 120),
                    SensitiveGrantBinding {
                        param_digest: [1; 32],
                        fence_digest: [2; 32],
                        audience_digest: [3; 32],
                        digest_version: 1,
                    },
                    f.source_session.session_binding(),
                ),
            ),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            at(begun),
        )
        .unwrap();
        registry
            .enroll_device(
                &scope(f, f.primary, f.source_session, t),
                begin_generation + 1,
                enroll_operation,
                candidate,
                &registry_snapshot,
                EnrollmentEvidence::PrimaryDeviceApproval {
                    assertion:
                        VerifiedPrimaryDeviceApprovalAssertion::from_server_verification_with_session(
                            f.account,
                            enroll_operation,
                            f.primary,
                            candidate,
                            pending_id,
                            pending_binding,
                            at(begun),
                            at(t + 110),
                            f.source_session.session_binding(),
                        ),
                    grant: enroll_grant,
                },
                at(enrolled),
                Some(expected_grant_binding()),
            )
            .unwrap();
        enroll_operation
    }

    /// Enroll máy đích bằng khóa khôi phục (không grant, sổ
    /// grant không bản ghi): last-op enroll này trình lại làm
    /// promote operation sẽ tới domain promote và bị chối xung
    /// đột fingerprint, không bị burned-grant peek chặn trước.
    fn enroll_secondary_recovery(store: &DeviceRegistryBundleStore, f: &Fx) -> DeviceOperationId {
        let registry = DeviceRegistryEndpoint::new(store, MAX_AGE);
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
                &registry_snapshot(f),
                VerifiedPendingDeviceRequestAssertion::from_server_verification_with_session(
                    f.account,
                    pending_id,
                    f.secondary,
                    pending_binding,
                    at(0),
                    at(110),
                    f.destination_session.session_binding(),
                ),
                at(0),
            )
            .unwrap();
        let enroll_operation = DeviceOperationId::new();
        registry
            .enroll_device(
                &destination_scope(f),
                2,
                enroll_operation,
                f.secondary,
                &registry_snapshot(f),
                EnrollmentEvidence::RecoveryKey(
                    VerifiedRecoveryKeyEnrollmentAssertion::from_server_verification_with_session(
                        f.account,
                        enroll_operation,
                        f.secondary,
                        pending_id,
                        pending_binding,
                        at(0),
                        at(110),
                        f.destination_session.session_binding(),
                    ),
                ),
                at(0),
                None,
            )
            .unwrap();
        enroll_operation
    }

    /// Thu hồi một thiết bị qua endpoint sổ thiết bị bởi actor
    /// `Active` khác đích, grant bind phiên actor.
    fn revoke_device(
        store: &DeviceRegistryBundleStore,
        f: &Fx,
        actor: DeviceId,
        actor_session: AuthSessionId,
        target: DeviceId,
        expected_generation: i64,
        now: i64,
    ) {
        let registry = DeviceRegistryEndpoint::new(store, MAX_AGE);
        let operation = DeviceOperationId::new();
        let action = SensitiveAction::RevokeDevice {
            target_device: target,
        };
        let grant = authorize_sensitive_action(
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
                    actor_session.session_binding(),
                ),
            ),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            at(now),
        )
        .unwrap();
        registry
            .revoke_device(
                &scope(f, actor, actor_session, now),
                expected_generation,
                operation,
                target,
                &registry_snapshot(f),
                grant,
                at(now),
                expected_grant_binding(),
            )
            .unwrap();
    }

    fn registry_snapshot(f: &Fx) -> DeviceRegistrySnapshot {
        DeviceRegistrySnapshot {
            account_id: f.account,
            account_state: AccountState::Active,
            restriction: AccountRestriction::None,
            primary_device_id: f.primary,
        }
    }

    /// Ảnh chụp chuyển mặc định cho composite: actor máy đích,
    /// nguồn `TrustedPrimary`, đích `TrustedSecondary`.
    fn composite_snapshot(f: &Fx) -> VaultTransferSnapshot {
        snapshot(f, f.secondary, OtherActiveVaultTransfer::ThisTransfer)
    }

    #[allow(clippy::too_many_arguments)]
    fn run_composite(
        endpoint: &VaultTransferEndpoint<'_>,
        scope: &AuthenticatedScope,
        transfer: &mut VaultTransfer,
        expected_generation: i64,
        effectuate_operation_id: VaultTransferOperationId,
        promote_operation_id: DeviceOperationId,
        complete_operation_id: VaultTransferOperationId,
        transfer_snapshot: &VaultTransferSnapshot,
        registry_snapshot: &DeviceRegistrySnapshot,
        now: i64,
    ) -> Result<EffectuatePromoteCompleteOutcome, VaultTransferEndpointError> {
        endpoint.effectuate_promote_complete(
            scope,
            transfer,
            expected_generation,
            effectuate_operation_id,
            promote_operation_id,
            complete_operation_id,
            transfer_snapshot,
            registry_snapshot,
            at(now),
        )
    }

    /// Composite mặc định presenter máy đích, snapshot mặc định.
    #[allow(clippy::too_many_arguments)]
    fn composite_default(
        endpoint: &VaultTransferEndpoint<'_>,
        f: &Fx,
        transfer: &mut VaultTransfer,
        expected_generation: i64,
        effectuate_operation_id: VaultTransferOperationId,
        promote_operation_id: DeviceOperationId,
        complete_operation_id: VaultTransferOperationId,
        now: i64,
    ) -> Result<EffectuatePromoteCompleteOutcome, VaultTransferEndpointError> {
        run_composite(
            endpoint,
            &scope(f, f.secondary, f.destination_session, now),
            transfer,
            expected_generation,
            effectuate_operation_id,
            promote_operation_id,
            complete_operation_id,
            &composite_snapshot(f),
            &registry_snapshot(f),
            now,
        )
    }

    /// Trạng thái kỳ vọng không đổi sau một composite fail:
    /// transfer generation/phase/effectuated/last-operation +
    /// sổ thiết bị generation/primary (derivation với hàng rào
    /// kỳ vọng exact, lệch là load chối).
    struct Unchanged {
        transfer_generation: u64,
        phase: VaultTransferPhase,
        effectuated_at: Option<UnixSeconds>,
        last_operation: VaultTransferOperationId,
        registry_generation: i64,
        primary: DeviceId,
    }

    fn unchanged(
        transfer: &VaultTransfer,
        registry_generation: i64,
        primary: DeviceId,
    ) -> Unchanged {
        Unchanged {
            transfer_generation: transfer.generation(),
            phase: transfer.phase(),
            effectuated_at: transfer.promote_effectuated_at(),
            last_operation: transfer.last_operation().id,
            registry_generation,
            primary,
        }
    }

    fn assert_unchanged(
        store: &DeviceRegistryBundleStore,
        f: &Fx,
        transfer: &VaultTransfer,
        expected: &Unchanged,
        now: i64,
    ) {
        assert_eq!(transfer.generation(), expected.transfer_generation);
        assert_eq!(transfer.phase(), expected.phase);
        assert_eq!(transfer.promote_effectuated_at(), expected.effectuated_at);
        assert_eq!(transfer.last_operation().id, expected.last_operation);
        let aggregate = store
            .load_registry(
                f.account,
                &ExpectedDeviceBinding {
                    account_id: f.account,
                    generation: u64::try_from(expected.registry_generation).unwrap(),
                    primary_device_id: expected.primary,
                },
                at(now),
            )
            .unwrap();
        assert_eq!(
            aggregate.generation(),
            u64::try_from(expected.registry_generation).unwrap()
        );
        assert_eq!(aggregate.primary_device_id(), expected.primary);
    }

    /// Dựng bản `PromotePending` đã effectuate tại `now` từ
    /// một transfer `PromotePending` tạo dưới policy CTO (mọi
    /// fixture endpoint đều vậy) qua record
    /// `from_storage` + `rehydrate` trục fixture đã biết, kèm
    /// fingerprint thao tác cuối `EffectuatePromotion` actor
    /// máy đích. Đây là fixture dựng trạng thái partial, không
    /// phải đường wiring: effectuate đơn đã thu hẹp
    /// `pub(crate)` trong domain, token không mint ở đây.
    fn effectuated_transfer(
        transfer: &VaultTransfer,
        effectuate_id: VaultTransferOperationId,
        now: i64,
    ) -> VaultTransfer {
        assert_eq!(transfer.phase(), VaultTransferPhase::PromotePending);
        assert_eq!(transfer.promote_effectuated_at(), None);
        let policy = VaultTransferPolicy::cto();
        assert_eq!(
            transfer.pairing_deadline().get() - transfer.created_at().get(),
            policy.pairing_ttl_secs
        );
        let generation = transfer.generation() + 1;
        let record = VaultTransferRecord::from_storage(
            transfer.account_id(),
            transfer.transfer_id(),
            transfer.source_device_id(),
            transfer.destination_device_id(),
            transfer.channel(),
            VaultTransferPhase::PromotePending,
            transfer.relay_cleanup_state(),
            transfer.vault_snapshot_id(),
            transfer.total_bytes(),
            transfer.declared_vault_ciphertext_bytes(),
            transfer.manifest_digest(),
            transfer.sent_bytes(),
            transfer.received_bytes(),
            transfer.relay_consent(),
            transfer.cellular_allowed(),
            transfer.method(),
            policy.pairing_ttl_secs,
            policy.relay_session_ttl_secs,
            policy.store_forward_retention_secs,
            transfer.received_verified_ttl_secs(),
            transfer.promote_cancellation_window_secs(),
            transfer.created_at(),
            transfer.pairing_deadline(),
            transfer.relay_deadline(),
            transfer.legacy_upload_expiry(),
            transfer.stored_at(),
            transfer.retention_deadline(),
            transfer.received_verified_at(),
            transfer.received_deadline(),
            transfer.promote_initiated_at(),
            transfer.promote_effective_at(),
            Some(at(now)),
            generation,
            at(now),
            Some(VaultTransferLastOperation {
                id: effectuate_id,
                fingerprint: VaultTransferOperationFingerprint {
                    kind: VaultTransferFingerprintKind::EffectuatePromotion {
                        actor_device_id: Some(transfer.destination_device_id()),
                    },
                    base_generation: generation - 1,
                    resulting_generation: generation,
                    resulting_phase: VaultTransferPhase::PromotePending,
                    resulting_relay_cleanup: transfer.relay_cleanup_state(),
                    resulting_sent_bytes: transfer.sent_bytes(),
                    resulting_received_bytes: transfer.received_bytes(),
                },
                recorded_at: at(now),
            }),
        );
        let expected = ExpectedVaultTransferBinding {
            account_id: transfer.account_id(),
            transfer_id: transfer.transfer_id(),
            generation,
            source_device_id: transfer.source_device_id(),
            destination_device_id: transfer.destination_device_id(),
            channel: transfer.channel(),
            total_bytes: transfer.total_bytes(),
            declared_vault_ciphertext_bytes: transfer.declared_vault_ciphertext_bytes(),
            manifest_digest: transfer.manifest_digest(),
            pairing_deadline: transfer.pairing_deadline(),
            relay_deadline: transfer.relay_deadline(),
            legacy_upload_expiry: transfer.legacy_upload_expiry(),
            retention_deadline: transfer.retention_deadline(),
            received_deadline: transfer.received_deadline(),
            promote_effective_at: transfer.promote_effective_at(),
        };
        let effectuated = VaultTransfer::rehydrate(record, &expected, policy, at(now)).unwrap();
        assert_eq!(effectuated.promote_effectuated_at(), Some(at(now)));
        effectuated
    }

    #[test]
    fn m1_claim_trusted_destination_not_in_registry_denied() {
        let (store, f) = setup();
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let operation = VaultTransferOperationId::new();
        let transfer = VaultTransferId::new();
        let result = endpoint.create_transfer(
            &source_scope(&f),
            transfer,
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
                transfer,
                operation,
                VaultSnapshotId::new(),
                Some(f.source_session),
            ),
            &snapshot(&f, f.primary, OtherActiveVaultTransfer::None),
            at(0),
        );
        assert!(result.is_err());
    }

    #[test]
    fn m3_stale_primary_snapshot_after_real_promotion_denied() {
        let (store, f) = setup();
        enroll_secondary(&store, &f);
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, _) = promote_pending_via_endpoint(&endpoint, &f, 30);
        let effective = 30 + 86_400;
        let stale = snapshot(&f, f.primary, OtherActiveVaultTransfer::None);
        composite_default(
            &endpoint,
            &f,
            &mut transfer,
            3,
            VaultTransferOperationId::new(),
            DeviceOperationId::new(),
            VaultTransferOperationId::new(),
            effective,
        )
        .unwrap();
        let operation = VaultTransferOperationId::new();
        let next_transfer = VaultTransferId::new();
        let result = endpoint.create_transfer(
            &scope(&f, f.primary, f.source_session, effective),
            next_transfer,
            operation,
            grant_at(
                &f,
                f.primary,
                SensitiveAction::TransferVault {
                    destination_device: f.secondary,
                },
                operation,
                Some(f.source_session),
                effective,
            ),
            pairing_at(
                &f,
                next_transfer,
                operation,
                VaultSnapshotId::new(),
                Some(f.source_session),
                effective,
            ),
            &stale,
            at(effective),
        );
        assert!(result.is_err());
    }

    #[test]
    fn composite_at_effective_at_promote_and_complete_same_scope() {
        // Convert từ test effectuate đơn e2e cũ sang
        // composite-level: đúng biên effective_at, presenter
        // máy đích, một lần gọi hoàn tất cả ba pha. Assertion
        // token bind phiên chỉ còn đúng ở domain (token nội bộ
        // composite, không escape) — giữ ở domain test
        // effectuate/promote-token nội bộ.
        let (store, f) = setup();
        enroll_secondary(&store, &f);
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, _transfer_id) = promote_pending_via_endpoint(&endpoint, &f, 30);
        let effective = 30 + 86_400;
        let generation = transfer.generation();
        assert!(
            endpoint
                .effectuate_promote_complete(
                    &scope(&f, f.secondary, f.destination_session, effective).otp_only_for_test(),
                    &mut transfer,
                    3,
                    VaultTransferOperationId::new(),
                    DeviceOperationId::new(),
                    VaultTransferOperationId::new(),
                    &composite_snapshot(&f),
                    &registry_snapshot(&f),
                    at(effective)
                )
                .is_err(),
            "otp_only effectuate_promote_complete"
        );
        assert_eq!(transfer.generation(), generation);
        let outcome = composite_default(
            &endpoint,
            &f,
            &mut transfer,
            3,
            VaultTransferOperationId::new(),
            DeviceOperationId::new(),
            VaultTransferOperationId::new(),
            effective,
        )
        .unwrap();
        assert_eq!(outcome.effectuate_effects.len(), 1);
        assert_eq!(outcome.promote_effects.len(), 3);
        assert_eq!(outcome.complete_effects.len(), 2);
        assert_eq!(transfer.phase(), VaultTransferPhase::Completed);
        assert_eq!(transfer.generation(), generation + 2);
        assert_eq!(transfer.promote_effectuated_at(), Some(at(effective)));
        let aggregate = store
            .load_registry(
                f.account,
                &ExpectedDeviceBinding {
                    account_id: f.account,
                    generation: 4,
                    primary_device_id: f.secondary,
                },
                at(effective),
            )
            .unwrap();
        assert_eq!(aggregate.primary_device_id(), f.secondary);
    }

    #[test]
    fn composite_at_received_deadline_boundary_fresh_destination_session() {
        // Convert từ test effectuate tại deadline cũ: composite
        // đúng biên received_deadline với phiên đích tươi.
        let (store, f) = setup();
        enroll_secondary(&store, &f);
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, _transfer_id) = promote_pending_via_endpoint(&endpoint, &f, 0);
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
        let outcome = run_composite(
            &endpoint,
            &scope(&f, f.secondary, fresh, deadline),
            &mut transfer,
            3,
            VaultTransferOperationId::new(),
            DeviceOperationId::new(),
            VaultTransferOperationId::new(),
            &composite_snapshot(&f),
            &registry_snapshot(&f),
            deadline,
        )
        .unwrap();
        assert_eq!(outcome.effectuate_effects.len(), 1);
        assert_eq!(transfer.phase(), VaultTransferPhase::Completed);
        assert_eq!(transfer.promote_effectuated_at(), Some(at(deadline)));
    }

    #[test]
    fn composite_presenter_matrix_generic_no_change_ids_reusable() {
        // Convert từ ma trận presenter effectuate đơn cũ sang
        // composite-level: nguồn/thứ ba/stale/phiên chết/actor
        // lệch/actor None/sai tài khoản đều generic không đổi,
        // ba id dùng lại được bởi presenter đúng.
        let (store, f) = setup();
        enroll_secondary(&store, &f);
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, _transfer_id) = promote_pending_via_endpoint(&endpoint, &f, 0);
        let effective = 86_400;
        let before = unchanged(&transfer, 3, f.primary);
        let effectuate_id = VaultTransferOperationId::new();
        let promote_id = DeviceOperationId::new();
        let complete_id = VaultTransferOperationId::new();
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
        let attempts: Vec<(AuthenticatedScope, VaultTransferSnapshot)> = vec![
            (
                scope(&f, f.primary, f.source_session, effective),
                snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
            ),
            (
                scope(&f, third, third_session, effective),
                snapshot(&f, third, OtherActiveVaultTransfer::ThisTransfer),
            ),
            (
                scope(&f, f.secondary, f.destination_session, effective - 61),
                snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
            ),
            (
                scope(&f, f.secondary, new_session(), effective),
                snapshot(&f, f.secondary, OtherActiveVaultTransfer::ThisTransfer),
            ),
            (
                scope(&f, f.secondary, f.destination_session, effective),
                snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
            ),
            (
                scope(&f, f.secondary, f.destination_session, effective),
                snapshot_no_actor(&f),
            ),
            (
                scope(&f, f.secondary, f.destination_session, effective),
                wrong_account_snapshot(),
            ),
            (
                AuthenticatedScope::from_server_verification(
                    other_account,
                    f.secondary,
                    f.destination_session,
                    at(effective),
                ),
                wrong_account_snapshot(),
            ),
        ];
        for (attempt_scope, attempt_snapshot) in &attempts {
            assert_generic(
                run_composite(
                    &endpoint,
                    attempt_scope,
                    &mut transfer,
                    3,
                    effectuate_id,
                    promote_id,
                    complete_id,
                    attempt_snapshot,
                    &registry_snapshot(&f),
                    effective,
                )
                .unwrap_err(),
                &f,
            );
            assert_unchanged(&store, &f, &transfer, &before, effective);
        }
        composite_default(
            &endpoint,
            &f,
            &mut transfer,
            3,
            effectuate_id,
            promote_id,
            complete_id,
            effective,
        )
        .unwrap();
        assert_eq!(transfer.phase(), VaultTransferPhase::Completed);
        assert_eq!(transfer.promote_effectuated_at(), Some(at(effective)));
    }

    #[test]
    fn composite_window_and_authority_generic_then_observe_expires_after_deadline() {
        // Convert từ test cửa sổ/thẩm quyền effectuate đơn cũ
        // sang composite-level (registry snapshot khớp trục
        // thẩm quyền để composite domain là phía chối), rồi
        // scheduler observe hết hạn sau deadline.
        let (store, f) = setup();
        enroll_secondary(&store, &f);
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, transfer_id) = promote_pending_via_endpoint(&endpoint, &f, 0);
        let effective = 86_400;
        let before = unchanged(&transfer, 3, f.primary);
        let effectuate_id = VaultTransferOperationId::new();
        let promote_id = DeviceOperationId::new();
        let complete_id = VaultTransferOperationId::new();
        let attempts: Vec<(i64, AccountState, AccountRestriction)> = vec![
            (
                effective - 1,
                AccountState::Active,
                AccountRestriction::None,
            ),
            (
                effective,
                AccountState::Active,
                AccountRestriction::Locked {
                    pending_email_change_initiator: None,
                },
            ),
            (
                effective,
                AccountState::Active,
                AccountRestriction::PendingEmailChangeWithoutOldEmail {
                    initiator: RestrictionInitiator::Unknown,
                },
            ),
            (effective, AccountState::Inactive, AccountRestriction::None),
        ];
        for (now, state, restriction) in attempts {
            let transfer_snapshot = snapshot_authority(&f, f.secondary, state, restriction);
            let registry_snapshot = DeviceRegistrySnapshot {
                account_id: f.account,
                account_state: state,
                restriction,
                primary_device_id: f.primary,
            };
            assert_generic(
                run_composite(
                    &endpoint,
                    &scope(&f, f.secondary, f.destination_session, now),
                    &mut transfer,
                    3,
                    effectuate_id,
                    promote_id,
                    complete_id,
                    &transfer_snapshot,
                    &registry_snapshot,
                    now,
                )
                .unwrap_err(),
                &f,
            );
            assert_unchanged(&store, &f, &transfer, &before, effective);
        }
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
            run_composite(
                &endpoint,
                &scope(&f, f.secondary, fresh, deadline + 1),
                &mut transfer,
                3,
                effectuate_id,
                promote_id,
                complete_id,
                &composite_snapshot(&f),
                &registry_snapshot(&f),
                deadline + 1,
            )
            .unwrap_err(),
            &f,
        );
        assert_unchanged(&store, &f, &transfer, &before, effective);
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
    fn composite_exact_retry_no_ack_new_ids_and_cancel_generic() {
        // Convert từ test exact-retry effectuate đơn cũ sang
        // composite-level: composite thành công, gọi lại cùng
        // ba id generic không ack, id mới generic, cancel sau
        // Completed generic.
        let (store, f) = setup();
        enroll_secondary(&store, &f);
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, _transfer_id) = promote_pending_via_endpoint(&endpoint, &f, 0);
        let effective = 86_400;
        let effectuate_id = VaultTransferOperationId::new();
        let promote_id = DeviceOperationId::new();
        let complete_id = VaultTransferOperationId::new();
        composite_default(
            &endpoint,
            &f,
            &mut transfer,
            3,
            effectuate_id,
            promote_id,
            complete_id,
            effective,
        )
        .unwrap();
        assert_eq!(transfer.phase(), VaultTransferPhase::Completed);
        let before = unchanged(&transfer, 4, f.secondary);
        assert_generic(
            composite_default(
                &endpoint,
                &f,
                &mut transfer,
                4,
                effectuate_id,
                promote_id,
                complete_id,
                effective,
            )
            .unwrap_err(),
            &f,
        );
        assert_unchanged(&store, &f, &transfer, &before, effective);
        assert_generic(
            composite_default(
                &endpoint,
                &f,
                &mut transfer,
                4,
                VaultTransferOperationId::new(),
                DeviceOperationId::new(),
                VaultTransferOperationId::new(),
                effective,
            )
            .unwrap_err(),
            &f,
        );
        assert_unchanged(&store, &f, &transfer, &before, effective);
        assert_generic(
            endpoint
                .cancel(
                    &scope(&f, f.secondary, f.destination_session, effective),
                    &mut transfer,
                    VaultTransferOperationId::new(),
                    VaultTransferCancelReason::UserCancelled,
                    &composite_snapshot(&f),
                    at(effective),
                )
                .unwrap_err(),
            &f,
        );
        assert_unchanged(&store, &f, &transfer, &before, effective);
    }

    #[test]
    fn composite_success_at_effective_at_exact_retry_and_cancel_generic() {
        let (store, f) = setup();
        enroll_secondary(&store, &f);
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, _transfer_id) = promote_pending_via_endpoint(&endpoint, &f, 0);
        let effective = 86_400;
        let generation = transfer.generation();
        let effectuate_id = VaultTransferOperationId::new();
        let promote_id = DeviceOperationId::new();
        let complete_id = VaultTransferOperationId::new();

        let outcome = composite_default(
            &endpoint,
            &f,
            &mut transfer,
            3,
            effectuate_id,
            promote_id,
            complete_id,
            effective,
        )
        .unwrap();
        assert_eq!(
            outcome.effectuate_effects,
            vec![VaultTransferEffect::RecordAudit {
                kind: VaultTransferAuditKind::PromoteEffectuated,
            }]
        );
        assert_eq!(
            outcome.promote_effects,
            vec![
                DeviceRegistryEffect::RecordAudit {
                    kind: DeviceRegistryAuditKind::PrimaryTransferred {
                        path: PrimaryTransferPath::DirectTransfer,
                    },
                },
                DeviceRegistryEffect::RequireVaultWipeOnNextConnect {
                    device_id: f.primary,
                },
                DeviceRegistryEffect::NotifyPrimaryTransferred {
                    from_device_id: f.primary,
                    to_device_id: f.secondary,
                },
            ]
        );
        assert_eq!(
            outcome.complete_effects,
            vec![
                VaultTransferEffect::RecordAudit {
                    kind: VaultTransferAuditKind::Completed,
                },
                VaultTransferEffect::NotifyTransferEvent {
                    kind: VaultTransferNotificationKind::Completed,
                    source_device_id: f.primary,
                    destination_device_id: f.secondary,
                },
            ]
        );
        assert_eq!(
            format!("{outcome:?}"),
            "EffectuatePromoteCompleteOutcome(..)"
        );
        assert!(!format!("{outcome:?}").contains(&f.account.to_string()));
        assert_eq!(transfer.phase(), VaultTransferPhase::Completed);
        assert_eq!(transfer.generation(), generation + 2);
        assert_eq!(transfer.promote_effectuated_at(), Some(at(effective)));
        assert_eq!(transfer.last_operation().id, complete_id);
        let done = unchanged(&transfer, 4, f.secondary);
        assert_unchanged(&store, &f, &transfer, &done, effective);

        // Exact-retry composite không ack: cùng ba id và id mới
        // đều generic không đổi; cancel sau success generic.
        for (eff, prom, comp) in [
            (effectuate_id, promote_id, complete_id),
            (
                VaultTransferOperationId::new(),
                DeviceOperationId::new(),
                VaultTransferOperationId::new(),
            ),
        ] {
            assert_generic(
                composite_default(&endpoint, &f, &mut transfer, 4, eff, prom, comp, effective)
                    .unwrap_err(),
                &f,
            );
            assert_unchanged(&store, &f, &transfer, &done, effective);
        }
        assert_generic(
            endpoint
                .cancel(
                    &scope(&f, f.secondary, f.destination_session, effective),
                    &mut transfer,
                    VaultTransferOperationId::new(),
                    VaultTransferCancelReason::UserCancelled,
                    &composite_snapshot(&f),
                    at(effective),
                )
                .unwrap_err(),
            &f,
        );
        assert_unchanged(&store, &f, &transfer, &done, effective);
    }

    #[test]
    fn composite_success_at_received_deadline_fresh_session() {
        let (store, f) = setup();
        enroll_secondary(&store, &f);
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, _transfer_id) = promote_pending_via_endpoint(&endpoint, &f, 0);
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
        let generation = transfer.generation();
        let outcome = run_composite(
            &endpoint,
            &scope(&f, f.secondary, fresh, deadline),
            &mut transfer,
            3,
            VaultTransferOperationId::new(),
            DeviceOperationId::new(),
            VaultTransferOperationId::new(),
            &composite_snapshot(&f),
            &registry_snapshot(&f),
            deadline,
        )
        .unwrap();
        assert!(!outcome.promote_effects.is_empty());
        assert_eq!(transfer.phase(), VaultTransferPhase::Completed);
        assert_eq!(transfer.generation(), generation + 2);
        assert_eq!(transfer.promote_effectuated_at(), Some(at(deadline)));
        assert_unchanged(
            &store,
            &f,
            &transfer,
            &unchanged(&transfer, 4, f.secondary),
            deadline,
        );
    }

    #[test]
    fn composite_source_revoked_success_destination_revoked_or_not_active_fail() {
        // Nguồn Revoked sau initiate: composite thành công,
        // trust nguồn sau promote là Revoked (không wipe
        // effect cho máy đã thu hồi).
        let (store, f) = setup();
        enroll_secondary(&store, &f);
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, _id) = promote_pending_via_endpoint(&endpoint, &f, 0);
        revoke_device(
            &store,
            &f,
            f.secondary,
            f.destination_session,
            f.primary,
            3,
            30,
        );
        let effective = 86_400;
        let revoked_source_snapshot = VaultTransferSnapshot::new(
            f.account,
            AccountState::Active,
            AccountRestriction::None,
            f.primary,
            DeviceTrustState::Revoked,
            DeviceTrustState::TrustedSecondary,
            Some(f.secondary),
            DeviceTrustState::TrustedSecondary,
            OtherActiveVaultTransfer::ThisTransfer,
        );
        let outcome = run_composite(
            &endpoint,
            &scope(&f, f.secondary, f.destination_session, effective),
            &mut transfer,
            4,
            VaultTransferOperationId::new(),
            DeviceOperationId::new(),
            VaultTransferOperationId::new(),
            &revoked_source_snapshot,
            &registry_snapshot(&f),
            effective,
        )
        .unwrap();
        assert_eq!(
            outcome.promote_effects,
            vec![
                DeviceRegistryEffect::RecordAudit {
                    kind: DeviceRegistryAuditKind::PrimaryTransferred {
                        path: PrimaryTransferPath::DirectTransfer,
                    },
                },
                DeviceRegistryEffect::NotifyPrimaryTransferred {
                    from_device_id: f.primary,
                    to_device_id: f.secondary,
                },
            ]
        );
        assert_eq!(transfer.phase(), VaultTransferPhase::Completed);
        assert_unchanged(
            &store,
            &f,
            &transfer,
            &unchanged(&transfer, 5, f.secondary),
            effective,
        );

        // Đích Revoked (phiên đích bị thu hồi cùng swap): generic
        // không đổi cả hai aggregate.
        let (store, f) = setup();
        enroll_secondary(&store, &f);
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, _id) = promote_pending_via_endpoint(&endpoint, &f, 0);
        revoke_device(&store, &f, f.primary, f.source_session, f.secondary, 3, 30);
        let before = unchanged(&transfer, 4, f.primary);
        assert_generic(
            composite_default(
                &endpoint,
                &f,
                &mut transfer,
                4,
                VaultTransferOperationId::new(),
                DeviceOperationId::new(),
                VaultTransferOperationId::new(),
                effective,
            )
            .unwrap_err(),
            &f,
        );
        assert_unchanged(&store, &f, &transfer, &before, effective);

        // Đích chưa enroll (không Active): generic không đổi, ba
        // id dùng lại được sau enroll.
        let (store, f) = setup();
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        // An already-persisted transfer may survive registry drift. Construct
        // it using an independently enrolled historical fixture, not a forged
        // authority claim against the current store with absent destination.
        let historical_store = setup_for_fx(f, 64);
        enroll_secondary(&historical_store, &f);
        let historical_endpoint = VaultTransferEndpoint::new(&historical_store, MAX_AGE);
        let (mut transfer, _id) = promote_pending_via_endpoint(&historical_endpoint, &f, 0);
        let before = unchanged(&transfer, 1, f.primary);
        let effectuate_id = VaultTransferOperationId::new();
        let promote_id = DeviceOperationId::new();
        let complete_id = VaultTransferOperationId::new();
        assert_generic(
            composite_default(
                &endpoint,
                &f,
                &mut transfer,
                1,
                effectuate_id,
                promote_id,
                complete_id,
                effective,
            )
            .unwrap_err(),
            &f,
        );
        assert_unchanged(&store, &f, &transfer, &before, effective);
        enroll_secondary(&store, &f);
        composite_default(
            &endpoint,
            &f,
            &mut transfer,
            3,
            effectuate_id,
            promote_id,
            complete_id,
            effective,
        )
        .unwrap();
        assert_eq!(transfer.phase(), VaultTransferPhase::Completed);
    }

    #[test]
    fn composite_presenter_scope_session_account_matrix_ids_reusable() {
        let (store, f) = setup();
        enroll_secondary(&store, &f);
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, _id) = promote_pending_via_endpoint(&endpoint, &f, 0);
        let effective = 86_400;
        let before = unchanged(&transfer, 3, f.primary);
        let effectuate_id = VaultTransferOperationId::new();
        let promote_id = DeviceOperationId::new();
        let complete_id = VaultTransferOperationId::new();

        let third = DeviceId::new();
        let third_session = new_session();
        store
            .register_session(f.account, third, third_session, at(-1_000), at(100_000))
            .unwrap();
        let revoked_session = new_session();
        store
            .register_session(
                f.account,
                f.secondary,
                revoked_session,
                at(-1_000),
                at(100_000),
            )
            .unwrap();
        store.revoke_session(f.account, revoked_session).unwrap();
        let expired_session = new_session();
        store
            .register_session(
                f.account,
                f.secondary,
                expired_session,
                at(effective - 1_000),
                at(effective - 10),
            )
            .unwrap();
        let other_account = AccountId::new();
        let wrong_account_snapshot = VaultTransferSnapshot::new(
            other_account,
            AccountState::Active,
            AccountRestriction::None,
            f.primary,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            Some(f.secondary),
            DeviceTrustState::TrustedSecondary,
            OtherActiveVaultTransfer::ThisTransfer,
        );
        let mut wrong_account_registry = registry_snapshot(&f);
        wrong_account_registry.account_id = other_account;

        let attempts: Vec<(
            AuthenticatedScope,
            VaultTransferSnapshot,
            DeviceRegistrySnapshot,
        )> = vec![
            // Presenter máy nguồn.
            (
                scope(&f, f.primary, f.source_session, effective),
                snapshot(&f, f.primary, OtherActiveVaultTransfer::ThisTransfer),
                registry_snapshot(&f),
            ),
            // Presenter thiết bị thứ ba.
            (
                scope(&f, third, third_session, effective),
                snapshot(&f, third, OtherActiveVaultTransfer::ThisTransfer),
                registry_snapshot(&f),
            ),
            // Scope stale.
            (
                scope(&f, f.secondary, f.destination_session, effective - 61),
                composite_snapshot(&f),
                registry_snapshot(&f),
            ),
            // Phiên chưa register (chết).
            (
                scope(&f, f.secondary, new_session(), effective),
                composite_snapshot(&f),
                registry_snapshot(&f),
            ),
            // Phiên đã thu hồi.
            (
                scope(&f, f.secondary, revoked_session, effective),
                composite_snapshot(&f),
                registry_snapshot(&f),
            ),
            // Phiên hết hạn.
            (
                scope(&f, f.secondary, expired_session, effective),
                composite_snapshot(&f),
                registry_snapshot(&f),
            ),
            // Scope tài khoản khác, aggregate không thuộc scope.
            (
                AuthenticatedScope::from_server_verification(
                    other_account,
                    f.secondary,
                    f.destination_session,
                    at(effective),
                ),
                wrong_account_snapshot,
                wrong_account_registry,
            ),
        ];
        for (attempt_scope, transfer_snapshot, registry_snapshot) in &attempts {
            assert_generic(
                run_composite(
                    &endpoint,
                    attempt_scope,
                    &mut transfer,
                    3,
                    effectuate_id,
                    promote_id,
                    complete_id,
                    transfer_snapshot,
                    registry_snapshot,
                    effective,
                )
                .unwrap_err(),
                &f,
            );
            assert_unchanged(&store, &f, &transfer, &before, effective);
        }

        // Cùng ba id dùng lại được bởi presenter đúng.
        composite_default(
            &endpoint,
            &f,
            &mut transfer,
            3,
            effectuate_id,
            promote_id,
            complete_id,
            effective,
        )
        .unwrap();
        assert_eq!(transfer.phase(), VaultTransferPhase::Completed);
    }

    #[test]
    fn composite_snapshot_axes_and_cross_snapshot_mismatch_ids_reusable() {
        let (store, f) = setup();
        enroll_secondary(&store, &f);
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, _id) = promote_pending_via_endpoint(&endpoint, &f, 0);
        let effective = 86_400;
        let before = unchanged(&transfer, 3, f.primary);
        let effectuate_id = VaultTransferOperationId::new();
        let promote_id = DeviceOperationId::new();
        let complete_id = VaultTransferOperationId::new();
        let third = DeviceId::new();
        let locked = AccountRestriction::Locked {
            pending_email_change_initiator: None,
        };
        #[allow(clippy::too_many_arguments)]
        let mk = |account: AccountId,
                  state: AccountState,
                  restriction: AccountRestriction,
                  primary: DeviceId,
                  source_trust: DeviceTrustState,
                  destination_trust: DeviceTrustState,
                  actor: Option<DeviceId>,
                  actor_trust: DeviceTrustState| {
            VaultTransferSnapshot::new(
                account,
                state,
                restriction,
                primary,
                source_trust,
                destination_trust,
                actor,
                actor_trust,
                OtherActiveVaultTransfer::ThisTransfer,
            )
        };
        let base = |f: &Fx| {
            mk(
                f.account,
                AccountState::Active,
                AccountRestriction::None,
                f.primary,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedSecondary,
                Some(f.secondary),
                DeviceTrustState::TrustedSecondary,
            )
        };
        let other_account = AccountId::new();
        let mut registry_other_account = registry_snapshot(&f);
        registry_other_account.account_id = other_account;
        let mut registry_inactive = registry_snapshot(&f);
        registry_inactive.account_state = AccountState::Inactive;
        let mut registry_locked = registry_snapshot(&f);
        registry_locked.restriction = locked;
        let mut registry_primary_destination = registry_snapshot(&f);
        registry_primary_destination.primary_device_id = f.secondary;

        let attempts: Vec<(VaultTransferSnapshot, DeviceRegistrySnapshot)> = vec![
            // transfer_snapshot lệch từng trục.
            (
                mk(
                    other_account,
                    AccountState::Active,
                    AccountRestriction::None,
                    f.primary,
                    DeviceTrustState::TrustedPrimary,
                    DeviceTrustState::TrustedSecondary,
                    Some(f.secondary),
                    DeviceTrustState::TrustedSecondary,
                ),
                registry_snapshot(&f),
            ),
            (
                mk(
                    f.account,
                    AccountState::Active,
                    AccountRestriction::None,
                    f.primary,
                    DeviceTrustState::TrustedPrimary,
                    DeviceTrustState::TrustedSecondary,
                    Some(f.primary),
                    DeviceTrustState::TrustedPrimary,
                ),
                registry_snapshot(&f),
            ),
            (
                mk(
                    f.account,
                    AccountState::Active,
                    AccountRestriction::None,
                    f.primary,
                    DeviceTrustState::TrustedPrimary,
                    DeviceTrustState::TrustedSecondary,
                    None,
                    DeviceTrustState::Untrusted,
                ),
                registry_snapshot(&f),
            ),
            (
                mk(
                    f.account,
                    AccountState::Active,
                    AccountRestriction::None,
                    f.primary,
                    DeviceTrustState::TrustedPrimary,
                    DeviceTrustState::TrustedSecondary,
                    Some(third),
                    DeviceTrustState::TrustedSecondary,
                ),
                registry_snapshot(&f),
            ),
            // Hai snapshot mâu thuẫn từng trục cross-check.
            (
                mk(
                    f.account,
                    AccountState::Inactive,
                    AccountRestriction::None,
                    f.primary,
                    DeviceTrustState::TrustedPrimary,
                    DeviceTrustState::TrustedSecondary,
                    Some(f.secondary),
                    DeviceTrustState::TrustedSecondary,
                ),
                registry_snapshot(&f),
            ),
            (
                mk(
                    f.account,
                    AccountState::Active,
                    locked,
                    f.primary,
                    DeviceTrustState::TrustedPrimary,
                    DeviceTrustState::TrustedSecondary,
                    Some(f.secondary),
                    DeviceTrustState::TrustedSecondary,
                ),
                registry_snapshot(&f),
            ),
            (
                mk(
                    f.account,
                    AccountState::Active,
                    AccountRestriction::None,
                    f.secondary,
                    DeviceTrustState::TrustedPrimary,
                    DeviceTrustState::TrustedSecondary,
                    Some(f.secondary),
                    DeviceTrustState::TrustedSecondary,
                ),
                registry_snapshot(&f),
            ),
            // Trust trục nguồn/đích/actor lệch domain.
            (
                mk(
                    f.account,
                    AccountState::Active,
                    AccountRestriction::None,
                    f.primary,
                    DeviceTrustState::TrustedSecondary,
                    DeviceTrustState::TrustedSecondary,
                    Some(f.secondary),
                    DeviceTrustState::TrustedSecondary,
                ),
                registry_snapshot(&f),
            ),
            (
                mk(
                    f.account,
                    AccountState::Active,
                    AccountRestriction::None,
                    f.primary,
                    DeviceTrustState::TrustedPrimary,
                    DeviceTrustState::TrustedPrimary,
                    Some(f.secondary),
                    DeviceTrustState::TrustedPrimary,
                ),
                registry_snapshot(&f),
            ),
            (
                mk(
                    f.account,
                    AccountState::Active,
                    AccountRestriction::None,
                    f.primary,
                    DeviceTrustState::TrustedPrimary,
                    DeviceTrustState::Revoked,
                    Some(f.secondary),
                    DeviceTrustState::Revoked,
                ),
                registry_snapshot(&f),
            ),
            (
                mk(
                    f.account,
                    AccountState::Active,
                    AccountRestriction::None,
                    f.primary,
                    DeviceTrustState::TrustedPrimary,
                    DeviceTrustState::TrustedSecondary,
                    Some(f.secondary),
                    DeviceTrustState::TrustedPrimary,
                ),
                registry_snapshot(&f),
            ),
            // registry_snapshot lệch từng trục.
            (base(&f), registry_other_account),
            (base(&f), registry_inactive),
            (base(&f), registry_locked),
            (base(&f), registry_primary_destination),
        ];
        for (transfer_snapshot, registry_snapshot) in &attempts {
            assert_generic(
                run_composite(
                    &endpoint,
                    &scope(&f, f.secondary, f.destination_session, effective),
                    &mut transfer,
                    3,
                    effectuate_id,
                    promote_id,
                    complete_id,
                    transfer_snapshot,
                    registry_snapshot,
                    effective,
                )
                .unwrap_err(),
                &f,
            );
            assert_unchanged(&store, &f, &transfer, &before, effective);
        }
        composite_default(
            &endpoint,
            &f,
            &mut transfer,
            3,
            effectuate_id,
            promote_id,
            complete_id,
            effective,
        )
        .unwrap();
        assert_eq!(transfer.phase(), VaultTransferPhase::Completed);
    }

    #[test]
    fn composite_cas_conflict_rollback_retry_same_ids_and_cancel_after() {
        // CAS cũ + tương lai: generic, transfer chưa
        // effectuated, retry cùng ba id generation đúng thành
        // công (bắt buộc).
        let (store, f) = setup();
        enroll_secondary(&store, &f);
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, _id) = promote_pending_via_endpoint(&endpoint, &f, 0);
        let effective = 86_400;
        let before = unchanged(&transfer, 3, f.primary);
        let effectuate_id = VaultTransferOperationId::new();
        let promote_id = DeviceOperationId::new();
        let complete_id = VaultTransferOperationId::new();
        for expected_generation in [2, 4] {
            assert_generic(
                composite_default(
                    &endpoint,
                    &f,
                    &mut transfer,
                    expected_generation,
                    effectuate_id,
                    promote_id,
                    complete_id,
                    effective,
                )
                .unwrap_err(),
                &f,
            );
            assert_unchanged(&store, &f, &transfer, &before, effective);
            assert_eq!(transfer.promote_effectuated_at(), None);
        }
        composite_default(
            &endpoint,
            &f,
            &mut transfer,
            3,
            effectuate_id,
            promote_id,
            complete_id,
            effective,
        )
        .unwrap();
        assert_eq!(transfer.phase(), VaultTransferPhase::Completed);
        assert_unchanged(
            &store,
            &f,
            &transfer,
            &unchanged(&transfer, 4, f.secondary),
            effective,
        );

        // Rollback proof riêng: CAS conflict xong cancel chạy.
        let (store, f) = setup();
        enroll_secondary(&store, &f);
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, _id) = promote_pending_via_endpoint(&endpoint, &f, 0);
        assert_generic(
            composite_default(
                &endpoint,
                &f,
                &mut transfer,
                2,
                VaultTransferOperationId::new(),
                DeviceOperationId::new(),
                VaultTransferOperationId::new(),
                effective,
            )
            .unwrap_err(),
            &f,
        );
        assert_eq!(transfer.promote_effectuated_at(), None);
        endpoint
            .cancel(
                &scope(&f, f.secondary, f.destination_session, effective),
                &mut transfer,
                VaultTransferOperationId::new(),
                VaultTransferCancelReason::UserCancelled,
                &composite_snapshot(&f),
                at(effective),
            )
            .unwrap();
        assert_eq!(transfer.phase(), VaultTransferPhase::Cancelled);
        assert_unchanged(
            &store,
            &f,
            &transfer,
            &unchanged(&transfer, 3, f.primary),
            effective,
        );
    }

    #[test]
    fn composite_prepare_rejects_rollback_reuse_burned_domain_capacity() {
        let effective = 86_400;

        // Reuse A-B-A họ Device: promote id là enroll đích đã
        // không còn last-op (enroll máy thứ ba sau đó).
        let (store, f) = setup();
        let enroll_operation = enroll_secondary(&store, &f);
        let third = DeviceId::new();
        let third_session = new_session();
        store
            .register_session(f.account, third, third_session, at(-1_000), at(100_000))
            .unwrap();
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, _id) = promote_pending_via_endpoint(&endpoint, &f, 0);
        enroll_additional(&store, &f, third, third_session, 3, 30);
        let before = unchanged(&transfer, 5, f.primary);
        let effectuate_id = VaultTransferOperationId::new();
        let complete_id = VaultTransferOperationId::new();
        assert_generic(
            composite_default(
                &endpoint,
                &f,
                &mut transfer,
                5,
                effectuate_id,
                enroll_operation,
                complete_id,
                effective,
            )
            .unwrap_err(),
            &f,
        );
        assert_unchanged(&store, &f, &transfer, &before, effective);
        assert_eq!(transfer.promote_effectuated_at(), None);
        // Effectuate/complete id không cháy: promote id mới
        // cùng hai id còn lại thành công.
        composite_default(
            &endpoint,
            &f,
            &mut transfer,
            5,
            effectuate_id,
            DeviceOperationId::new(),
            complete_id,
            effective,
        )
        .unwrap();
        assert_eq!(transfer.phase(), VaultTransferPhase::Completed);

        // Burned-grant peek: promote id là enroll operation đã
        // tiêu hao grant (last-op).
        let (store, f) = setup();
        let enroll_operation = enroll_secondary(&store, &f);
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, _id) = promote_pending_via_endpoint(&endpoint, &f, 0);
        let before = unchanged(&transfer, 3, f.primary);
        let effectuate_id = VaultTransferOperationId::new();
        let complete_id = VaultTransferOperationId::new();
        assert_generic(
            composite_default(
                &endpoint,
                &f,
                &mut transfer,
                3,
                effectuate_id,
                enroll_operation,
                complete_id,
                effective,
            )
            .unwrap_err(),
            &f,
        );
        assert_unchanged(&store, &f, &transfer, &before, effective);
        composite_default(
            &endpoint,
            &f,
            &mut transfer,
            3,
            effectuate_id,
            DeviceOperationId::new(),
            complete_id,
            effective,
        )
        .unwrap();
        assert_eq!(transfer.phase(), VaultTransferPhase::Completed);

        // Promote domain reject: promote id là enroll khóa khôi
        // phục (last-op, không grant) — domain chối xung đột
        // fingerprint sau staged effectuate, rollback nguyên.
        let (store, f) = setup();
        let enroll_operation = enroll_secondary_recovery(&store, &f);
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, _id) = promote_pending_via_endpoint(&endpoint, &f, 0);
        let before = unchanged(&transfer, 3, f.primary);
        let effectuate_id = VaultTransferOperationId::new();
        let complete_id = VaultTransferOperationId::new();
        assert_generic(
            composite_default(
                &endpoint,
                &f,
                &mut transfer,
                3,
                effectuate_id,
                enroll_operation,
                complete_id,
                effective,
            )
            .unwrap_err(),
            &f,
        );
        assert_unchanged(&store, &f, &transfer, &before, effective);
        assert_eq!(transfer.promote_effectuated_at(), None);
        composite_default(
            &endpoint,
            &f,
            &mut transfer,
            3,
            effectuate_id,
            DeviceOperationId::new(),
            complete_id,
            effective,
        )
        .unwrap();
        assert_eq!(transfer.phase(), VaultTransferPhase::Completed);

        // Refs đầy CapacityFull ở prepare: rollback nguyên,
        // cancel sau đó chạy.
        let (store, f) = setup_with_refs(1);
        enroll_secondary(&store, &f);
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, _id) = promote_pending_via_endpoint(&endpoint, &f, 0);
        let before = unchanged(&transfer, 3, f.primary);
        assert_generic(
            composite_default(
                &endpoint,
                &f,
                &mut transfer,
                3,
                VaultTransferOperationId::new(),
                DeviceOperationId::new(),
                VaultTransferOperationId::new(),
                effective,
            )
            .unwrap_err(),
            &f,
        );
        assert_unchanged(&store, &f, &transfer, &before, effective);
        assert_eq!(transfer.promote_effectuated_at(), None);
        endpoint
            .cancel(
                &scope(&f, f.secondary, f.destination_session, effective),
                &mut transfer,
                VaultTransferOperationId::new(),
                VaultTransferCancelReason::UserCancelled,
                &composite_snapshot(&f),
                at(effective),
            )
            .unwrap();
        assert_eq!(transfer.phase(), VaultTransferPhase::Cancelled);
    }

    #[test]
    fn composite_window_authority_generic_then_observe_expires_after_deadline() {
        let (store, f) = setup();
        enroll_secondary(&store, &f);
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, _id) = promote_pending_via_endpoint(&endpoint, &f, 0);
        let effective = 86_400;
        let before = unchanged(&transfer, 3, f.primary);
        let effectuate_id = VaultTransferOperationId::new();
        let promote_id = DeviceOperationId::new();
        let complete_id = VaultTransferOperationId::new();
        let locked = AccountRestriction::Locked {
            pending_email_change_initiator: None,
        };
        let pending_email = AccountRestriction::PendingEmailChangeWithoutOldEmail {
            initiator: RestrictionInitiator::Unknown,
        };
        let authority_attempts: Vec<(AccountState, AccountRestriction)> = vec![
            (AccountState::Active, locked),
            (AccountState::Active, pending_email),
            (AccountState::Inactive, AccountRestriction::None),
            (AccountState::Unknown, AccountRestriction::None),
            (AccountState::Active, AccountRestriction::Unknown),
        ];
        // Trước cửa sổ hiệu lực.
        assert_generic(
            composite_default(
                &endpoint,
                &f,
                &mut transfer,
                3,
                effectuate_id,
                promote_id,
                complete_id,
                effective - 1,
            )
            .unwrap_err(),
            &f,
        );
        assert_unchanged(&store, &f, &transfer, &before, effective - 1);
        // Authority nhất quán hai snapshot: Locked/chờ đổi
        // email/Inactive/Unknown generic không đổi.
        for (state, restriction) in authority_attempts {
            let mut registry = registry_snapshot(&f);
            registry.account_state = state;
            registry.restriction = restriction;
            assert_generic(
                run_composite(
                    &endpoint,
                    &scope(&f, f.secondary, f.destination_session, effective),
                    &mut transfer,
                    3,
                    effectuate_id,
                    promote_id,
                    complete_id,
                    &snapshot_authority(&f, f.secondary, state, restriction),
                    &registry,
                    effective,
                )
                .unwrap_err(),
                &f,
            );
            assert_unchanged(&store, &f, &transfer, &before, effective);
        }
        // Ba id dùng lại được khi authority đúng.
        composite_default(
            &endpoint,
            &f,
            &mut transfer,
            3,
            effectuate_id,
            promote_id,
            complete_id,
            effective,
        )
        .unwrap();
        assert_eq!(transfer.phase(), VaultTransferPhase::Completed);

        // Sau received_deadline: composite generic không đổi,
        // scheduler observe_time hết hạn kèm wipe vẫn chạy.
        let (store, f) = setup();
        enroll_secondary(&store, &f);
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, transfer_id) = promote_pending_via_endpoint(&endpoint, &f, 0);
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
        let before = unchanged(&transfer, 3, f.primary);
        assert_generic(
            run_composite(
                &endpoint,
                &scope(&f, f.secondary, fresh, deadline + 1),
                &mut transfer,
                3,
                VaultTransferOperationId::new(),
                DeviceOperationId::new(),
                VaultTransferOperationId::new(),
                &composite_snapshot(&f),
                &registry_snapshot(&f),
                deadline + 1,
            )
            .unwrap_err(),
            &f,
        );
        assert_unchanged(&store, &f, &transfer, &before, deadline + 1);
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
    fn composite_operation_id_collisions_each_pair_cross_family() {
        let (store, f) = setup();
        enroll_secondary(&store, &f);
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, _id) = promote_pending_via_endpoint(&endpoint, &f, 0);
        let effective = 86_400;
        let before = unchanged(&transfer, 3, f.primary);
        let effectuate_id = VaultTransferOperationId::new();
        let promote_id = DeviceOperationId::new();
        let complete_id = VaultTransferOperationId::new();
        let attempts = [
            // effectuate == promote (chéo họ).
            (
                effectuate_id,
                DeviceOperationId::from_uuid(effectuate_id.as_uuid()).unwrap(),
                complete_id,
            ),
            // effectuate == complete.
            (effectuate_id, promote_id, effectuate_id),
            // promote == complete (chéo họ).
            (
                effectuate_id,
                DeviceOperationId::from_uuid(complete_id.as_uuid()).unwrap(),
                complete_id,
            ),
        ];
        for (eff, prom, comp) in attempts {
            assert_generic(
                composite_default(&endpoint, &f, &mut transfer, 3, eff, prom, comp, effective)
                    .unwrap_err(),
                &f,
            );
            assert_unchanged(&store, &f, &transfer, &before, effective);
        }
        composite_default(
            &endpoint,
            &f,
            &mut transfer,
            3,
            effectuate_id,
            promote_id,
            complete_id,
            effective,
        )
        .unwrap();
        assert_eq!(transfer.phase(), VaultTransferPhase::Completed);
    }

    #[test]
    fn composite_partial_manual_generic_no_heal() {
        let effective = 86_400;
        // Partial dạng 1: đã effectuate (record fixture
        // from_storage + rehydrate), sổ chưa promote.
        // Composite generic không heal, không đổi.
        let (store, f) = setup();
        enroll_secondary(&store, &f);
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (transfer, _id) = promote_pending_via_endpoint(&endpoint, &f, 0);
        let mut transfer =
            effectuated_transfer(&transfer, VaultTransferOperationId::new(), effective);
        let before = unchanged(&transfer, 3, f.primary);
        assert_generic(
            composite_default(
                &endpoint,
                &f,
                &mut transfer,
                3,
                VaultTransferOperationId::new(),
                DeviceOperationId::new(),
                VaultTransferOperationId::new(),
                effective,
            )
            .unwrap_err(),
            &f,
        );
        assert_unchanged(&store, &f, &transfer, &before, effective);

        // Partial dạng 2: sổ đã promote (composite trên chính
        // transfer này đưa registry primary = đích gen 4) +
        // transfer partial đã effectuate chưa complete dựng lại
        // qua record fixture. Composite generic cả với snapshot
        // cũ lẫn snapshot trung thực primary mới; composite
        // generic không heal, không đổi (assert_unchanged dưới;
        // complete nội bộ sau reject chứng ở domain test
        // composite_domain_partial_promoted_no_heal).
        let (store, f) = setup();
        enroll_secondary(&store, &f);
        let endpoint = VaultTransferEndpoint::new(&store, MAX_AGE);
        let (mut transfer, _id) = promote_pending_via_endpoint(&endpoint, &f, 0);
        let pending_transfer_generation = transfer.generation();
        let partial = effectuated_transfer(&transfer, VaultTransferOperationId::new(), effective);
        assert_eq!(partial.generation(), pending_transfer_generation + 1);
        composite_default(
            &endpoint,
            &f,
            &mut transfer,
            3,
            VaultTransferOperationId::new(),
            DeviceOperationId::new(),
            VaultTransferOperationId::new(),
            effective,
        )
        .unwrap();
        assert_eq!(transfer.phase(), VaultTransferPhase::Completed);
        // Dựng lại partial: cùng trục transfer nhưng pha
        // PromotePending đã effectuate (generation pending + 1)
        // qua record fixture từ một transfer pending tương
        // đương trục fixture.
        // Use the pre-commit record, not a second create authorized by the
        // now-stale primary after promotion.
        let mut transfer = partial;
        let before = unchanged(&transfer, 4, f.secondary);
        assert_generic(
            composite_default(
                &endpoint,
                &f,
                &mut transfer,
                4,
                VaultTransferOperationId::new(),
                DeviceOperationId::new(),
                VaultTransferOperationId::new(),
                effective,
            )
            .unwrap_err(),
            &f,
        );
        assert_unchanged(&store, &f, &transfer, &before, effective);
        let honest_snapshot = VaultTransferSnapshot::new(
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
        let mut honest_registry = registry_snapshot(&f);
        honest_registry.primary_device_id = f.secondary;
        assert_generic(
            run_composite(
                &endpoint,
                &scope(&f, f.secondary, f.destination_session, effective),
                &mut transfer,
                4,
                VaultTransferOperationId::new(),
                DeviceOperationId::new(),
                VaultTransferOperationId::new(),
                &honest_snapshot,
                &honest_registry,
                effective,
            )
            .unwrap_err(),
            &f,
        );
        assert_unchanged(&store, &f, &transfer, &before, effective);
    }
}
