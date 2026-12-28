//! Endpoint hệ thống fake sessionless cho bốn thao tác chuyển
//! két phía worker/scheduler:
//! [`VaultTransferSystemEndpoint::confirm_relay_cleanup`] xác
//! nhận relay đã xóa vật lý qua hai khẳng định tươi riêng biệt,
//! [`VaultTransferSystemEndpoint::observe_time`] quan sát đồng
//! hồ/hết hạn, [`VaultTransferSystemEndpoint::fail`] ghi thất
//! bại nguyên nhân đóng và
//! [`VaultTransferSystemEndpoint::invalidate_destination_revoked`]
//! vô hiệu vì máy đích bị thu hồi — ba thao tác sau mỗi thao tác
//! một khẳng định worker tươi riêng. Đây là đường
//! worker/scheduler hệ thống, cố ý **không** bind phiên người
//! dùng: bind phiên user sẽ brick dọn dẹp/hết hạn/vô hiệu khi
//! phiên đã chết, và khẳng định dọn relay của domain cũng cố ý
//! không bind phiên. Effectuate cố ý **không** thuộc endpoint
//! này theo thiết kế: effectuate là presenter-transaction-only
//! nội bộ composite (presenter máy đích qua
//! [`crate::vault_transfer_endpoint::VaultTransferEndpoint`],
//! domain `effectuate_promotion` `pub(crate)`, token mint bind
//! exact phiên presenter máy đích và chỉ tiêu hao nội bộ
//! composite, không escape; `complete_promotion` private
//! chỉ composite gọi, actor `None` của singles
//! effectuate/complete chỉ còn ở private/`pub(crate)` nội
//! bộ domain, composite enforce actor máy đích; bốn system
//! singles pub `fail`/`invalidate_destination_revoked`/
//! `observe_time`/`confirm_relay_cleanup` vẫn nhận actor
//! `None` theo thiết kế sessionless — ở endpoint này qua
//! khẳng định worker tươi, còn gọi domain trực tiếp với
//! ảnh chụp tự khai là residual đã khai ở mục giới hạn;
//! residual composite domain pub snapshot/binding tự khai),
//! không có đường
//! scheduler sessionless cho effectuate — scheduler chỉ
//! observe/expire/fail/invalidate/cleanup ở đây.
//!
//! # Hợp đồng
//!
//! - [`VaultTransferSystemEndpoint`] stateless: không store,
//!   không sổ phiên, không scope, không `Default`, không cấu
//!   hình; aggregate [`VaultTransfer`] do tầng gọi giữ và truyền
//!   `&mut`, ảnh chụp thẩm quyền `server_snapshot` do server cấp
//!   độc lập từ hàng tài khoản/sổ thiết bị cùng giao dịch (cấm
//!   chép từ aggregate/request), `server_now` chỉ từ đồng hồ
//!   server (kỷ luật call-site, fake không dựng clock trait),
//!   không bao giờ từ request. Không HTTP/DTO/credential thật,
//!   không nối router/`main`/binary, không persistence aggregate,
//!   không tự thực thi effects: caller thực thi đúng một lần sau
//!   CAS thành công cùng audit/outbox/khử trùng lặp, như endpoint
//!   presenter. Outcome/effects trả nguyên của domain; effects
//!   chứa định danh nên không serialize ra client/DTO/log, và
//!   `NoChange`/`AlreadyApplied` chỉ là tín hiệu nội bộ server —
//!   cấm phơi ra HTTP/DTO/log phía client (chúng phân biệt được
//!   trạng thái/thao tác cuối của lần chuyển).
//! - Khẳng định theo giá trị và cháy trên mọi đường kể cả bị
//!   chối (thử lại — kể cả exact-retry — luôn cần khẳng định
//!   tươi mới): cleanup đòi hai khẳng định riêng
//!   [`VerifiedRelayCleanupWorkerAssertion`] tầng app (worker/
//!   scheduler đã được tầng gọi xác thực nội bộ và được phép xác
//!   nhận dọn đúng thao tác này) +
//!   [`VerifiedRelayCleanupAssertion`] domain (relay đã xóa vật
//!   lý gồm versions/delete markers/partial); observe/fail/
//!   invalidate mỗi thao tác đúng một khẳng định worker riêng
//!   [`VerifiedVaultTransferObserveWorkerAssertion`]/
//!   [`VerifiedVaultTransferFailWorkerAssertion`]/
//!   [`VerifiedVaultTransferInvalidateWorkerAssertion`] — không
//!   tái dùng khẳng định cleanup hay khẳng định của thao tác
//!   khác thay nhau (kiểu riêng chặn ghép chéo lúc biên dịch).
//!   Mọi khẳng định worker bind exact `account_id` +
//!   `transfer_id` + `operation_id` + `channel` +
//!   `observed_at`/`valid_until`; khẳng định fail mang thêm
//!   chính `cause` trình domain (nguyên nhân worker khai lúc
//!   mint, method không nhận nguyên nhân riêng từ caller),
//!   khẳng định invalidate mang thêm `destination_device_id`
//!   đối chiếu exact aggregate. Trường private, không
//!   `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che toàn bộ.
//!   Chữ ký không có ID trần, không `AuthenticatedScope`/phiên/
//!   `Option` bypass (cấm dummy UUID/`Option` cho scheduler
//!   không phiên): `operation_id` (và `cause`/máy đích) trình
//!   domain suy từ khẳng định, không nhận riêng từ caller, khẳng
//!   định không ghép chéo được giữa các tài khoản/chuyển/thao
//!   tác/kênh/máy đích.
//! - Thứ tự kiểm cố định, dùng chung bốn thao tác. Tiền-domain,
//!   mọi lệch là lỗi generic duy nhất, không gọi domain, không
//!   đổi aggregate và `operation_id` không bị ghi vào aggregate
//!   (thử lại cùng `operation_id` bằng khẳng định tươi được
//!   phép; khẳng định đã nộp vẫn cháy): (1) `actor_device_id`
//!   của ảnh chụp phải đúng `None` — `Some` bất kỳ (kể cả máy
//!   nguồn/đích mà domain tự nó chấp nhận cho actor hệ thống,
//!   hay thiết bị thứ ba) đều chối, vì đường này là hệ thống
//!   sessionless, không phải presenter người dùng; (2) đối
//!   chiếu chéo exact trên mọi trục đọc được: tài khoản khẳng
//!   định ↔ aggregate ↔ ảnh chụp, chuyển và kênh khẳng định ↔
//!   aggregate (cleanup thêm worker ↔ khẳng định dọn relay trên
//!   tài khoản/chuyển/thao tác/kênh), invalidate thêm máy đích
//!   khẳng định ↔ aggregate; (3) cửa sổ khẳng định worker
//!   `0 < valid_until - observed_at <=
//!   SYSTEM_EVIDENCE_WINDOW_SECS` (900 giây, hằng CTO domain,
//!   không alias trần 300 của grant/khẳng định xác thực, không
//!   hằng mới) tính checked — tràn là lỗi generic, không panic
//!   — `observed_at >= transfer.last_event_at()` (khẳng định
//!   mint trước mốc sự kiện cuối, trước khi trạng thái nó tác
//!   động tồn tại, bị chối dù cửa sổ còn chứa `server_now`) và
//!   `observed_at <= server_now < valid_until`. Sau đó đúng một
//!   lần gọi domain tương ứng với chính sách cố định
//!   [`VaultTransferPolicy::cto`] (không nhận policy từ caller:
//!   truyền policy là cho phép nới cửa sổ/TTL); không retry,
//!   không gọi lại khi lỗi. Riêng cleanup, cửa sổ của khẳng định
//!   dọn relay (độ dài không vượt trần chính sách, chứa
//!   `server_now`, không quan sát trước mốc sự kiện cuối) do
//!   domain kiểm trong lần gọi duy nhất đó; khẳng định domain
//!   không expose getter hai mốc nên endpoint không đối chiếu
//!   hai cửa sổ bằng nhau từng mốc — mỗi cửa sổ tự bị chặn trần
//!   900 và chứa `server_now`, và đó là giới hạn ghi rõ, không
//!   diễn đạt quá.
//! - Ngữ nghĩa domain giữ nguyên, không siết không nới ngoài
//!   actor `None` ở trên. Cleanup: `Pending -> Confirmed` ở pha
//!   terminal/`Completed` và `ReceivedVerified`/
//!   `PromotePending`, chỉ audit `RelayCleanupConfirmed`,
//!   `generation` tăng một; lặp bằng thao tác mới khi đã
//!   `Confirmed` là `NoChange` không ghi. Observe: tại/sau hạn
//!   governing của pha/kênh thì `Expired` (đúng mốc hạn đã hết
//!   hạn; pha đã nhận toàn vẹn kèm wipe máy đích, cleanup relay
//!   theo domain), ngoại lệ `PromotePending` chưa effectuate chỉ
//!   **sau** `received_deadline` mới `Expired` — tại đúng mốc đó
//!   còn effectuate được nên `NoChange`; trước hạn, đã
//!   effectuate tại/sau `received_deadline` và ở pha đã kết thúc
//!   là `NoChange` không ghi —
//!   `NoChange` **không tiêu hao `operation_id`**, dùng lại
//!   được cho lần quan sát/thao tác sau. Fail: chỉ các pha trước
//!   `ReceivedVerified` ghi `Failed` với `cause` trong khẳng
//!   định; pha đã nhận toàn vẹn/đã kết thúc là lỗi generic.
//!   Invalidate: mọi pha chưa kết thúc — gồm `PromotePending`
//!   đã effectuate — khi ảnh chụp chứng minh đích `Revoked` và
//!   con trỏ máy chính vẫn là máy nguồn; pha đã nhận toàn vẹn
//!   (`ReceivedVerified`/`PromotePending`) kèm yêu cầu wipe máy
//!   đích, cleanup relay theo domain. Cả bốn thao tác đi đường
//!   thẩm quyền cleanup của domain: tài khoản `Inactive`, chờ
//!   đổi email và hạn chế khóa phòng thủ (`Locked`) vẫn chạy —
//!   phiên/tài khoản không hoạt động không brick hệ thống — chỉ
//!   `Unknown` ở trạng thái tài khoản/hạn chế là fail-closed
//!   (nhất quán `actor_trust` của ảnh chụp vẫn do domain kiểm;
//!   ảnh chụp stale tự mâu thuẫn, đồng hồ lùi, pha/thẩm quyền/
//!   xung đột thao tác đều generic). Exact-retry còn là thao tác
//!   cuối chỉ nhận `AlreadyApplied` khi vẫn qua mọi trục hiện
//!   tại: khẳng định tươi + actor `None` ở endpoint, và ảnh chụp
//!   trình domain vẫn chứng minh các trục domain của thao tác —
//!   đồng hồ không lùi, tài khoản/`actor_trust` nhất quán, thẩm
//!   quyền cleanup không `Unknown` ở trạng thái tài khoản/hạn
//!   chế (`Inactive`/chờ đổi email/`Locked` vẫn qua), riêng
//!   invalidate đích vẫn `Revoked` và con trỏ máy chính vẫn là
//!   máy nguồn. Lệch bất kỳ trục nào (đích được tin lại, primary
//!   rời nguồn, authority `Unknown`...) là generic fail-closed,
//!   không đổi aggregate, không ack mù theo `operation_id`
//!   (khẳng định stale cũng không ack; cùng `operation_id` fail
//!   khác `cause` là xung đột generic). Worker không retry vô
//!   hạn cùng operation chờ ack khi trục đã đổi vĩnh viễn: đối
//!   soát từ trạng thái aggregate/thao tác cuối nội bộ (và
//!   operation mới theo ngữ nghĩa dưới nếu cần), chỉ exact-retry
//!   lại khi ảnh chụp lại chứng minh đủ trục. Thao tác **mới**
//!   sau khi lần chuyển đã kết thúc: observe `NoChange` không
//!   ghi, fail/invalidate lỗi generic. Ack chéo actor `Some`
//!   (domain trực tiếp) với actor `None` (hệ thống) có
//!   fingerprint khác nên cùng `operation_id` không ack chéo,
//!   nhưng lỗi hai chiều khác nhau: qua endpoint này là generic
//!   duy nhất (`OperationConflict` của domain bị ánh xạ generic
//!   như mọi lỗi domain), còn gọi domain trực tiếp là lỗi domain
//!   `OperationConflict` tường minh — không phải generic
//!   endpoint — sau khi các trục snapshot/thẩm quyền (và
//!   `Revoked` + primary nguồn với invalidate) đã qua; lệch các
//!   trục đó thì lỗi domain tương ứng đến trước. Đối soát bằng
//!   operation mới theo ngữ nghĩa trên (observe `NoChange`,
//!   fail/invalidate generic), tránh retry vô hạn cùng
//!   operation. Mọi lỗi — lệch tiền-domain và toàn
//!   bộ lỗi domain — ánh xạ vào một
//!   [`VaultTransferEndpointError`] duy nhất, `public_code`
//!   generic `vault.transfer_not_available` khớp hằng contracts,
//!   không `source()` lộ lỗi trong, `Debug`/`Display` một nhãn
//!   che, không ID/mốc thời gian: không phân biệt được từ ngoài
//!   tài khoản/chuyển/pha có tồn tại hay không.
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_system_endpoint::VerifiedRelayCleanupWorkerAssertion;
//! fn clone_assertion(assertion: VerifiedRelayCleanupWorkerAssertion) {
//!     let _ = assertion.clone();
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_system_endpoint::VerifiedRelayCleanupWorkerAssertion;
//! let _assertion = VerifiedRelayCleanupWorkerAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_system_endpoint::VerifiedVaultTransferObserveWorkerAssertion;
//! fn clone_assertion(assertion: VerifiedVaultTransferObserveWorkerAssertion) {
//!     let _ = assertion.clone();
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_system_endpoint::VerifiedVaultTransferObserveWorkerAssertion;
//! let _assertion = VerifiedVaultTransferObserveWorkerAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_system_endpoint::VerifiedVaultTransferFailWorkerAssertion;
//! fn clone_assertion(assertion: VerifiedVaultTransferFailWorkerAssertion) {
//!     let _ = assertion.clone();
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_system_endpoint::VerifiedVaultTransferFailWorkerAssertion;
//! let _assertion = VerifiedVaultTransferFailWorkerAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_system_endpoint::VerifiedVaultTransferInvalidateWorkerAssertion;
//! fn clone_assertion(assertion: VerifiedVaultTransferInvalidateWorkerAssertion) {
//!     let _ = assertion.clone();
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_system_endpoint::VerifiedVaultTransferInvalidateWorkerAssertion;
//! let _assertion = VerifiedVaultTransferInvalidateWorkerAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_system_endpoint::{
//!     VaultTransferSystemEndpoint, VerifiedVaultTransferObserveWorkerAssertion,
//! };
//! fn observe_assertion_into_fail(
//!     endpoint: &VaultTransferSystemEndpoint,
//!     assertion: VerifiedVaultTransferObserveWorkerAssertion,
//! ) {
//!     let _ = endpoint.fail(todo!(), assertion, todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_system_endpoint::VaultTransferSystemEndpoint;
//! let _endpoint = VaultTransferSystemEndpoint::default();
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_system_endpoint::VaultTransferSystemEndpoint;
//! use duovault_domain::ids::AccountId;
//! fn raw_id(endpoint: &VaultTransferSystemEndpoint, account: AccountId) {
//!     let _ = endpoint.confirm_relay_cleanup(todo!(), account, todo!(), todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_system_endpoint::VaultTransferSystemEndpoint;
//! use duovault_domain::ids::AccountId;
//! fn raw_id(endpoint: &VaultTransferSystemEndpoint, account: AccountId) {
//!     let _ = endpoint.observe_time(todo!(), account, todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::AuthenticatedScope;
//! use duovault_app::vault_transfer_system_endpoint::VaultTransferSystemEndpoint;
//! fn scoped(endpoint: &VaultTransferSystemEndpoint, scope: AuthenticatedScope) {
//!     let _ = endpoint.confirm_relay_cleanup(todo!(), scope, todo!(), todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::AuthenticatedScope;
//! use duovault_app::vault_transfer_system_endpoint::VaultTransferSystemEndpoint;
//! fn scoped(endpoint: &VaultTransferSystemEndpoint, scope: AuthenticatedScope) {
//!     let _ = endpoint.fail(todo!(), scope, todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_system_endpoint::VaultTransferSystemEndpoint;
//! fn option_bypass(endpoint: &VaultTransferSystemEndpoint) {
//!     let _ = endpoint.confirm_relay_cleanup(todo!(), None, todo!(), todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_system_endpoint::VaultTransferSystemEndpoint;
//! fn option_bypass(endpoint: &VaultTransferSystemEndpoint) {
//!     let _ = endpoint.invalidate_destination_revoked(todo!(), None, todo!(), todo!());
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
//! use duovault_app::vault_transfer_system_endpoint::VerifiedRelayCleanupWorkerAssertion;
//! let _minted = VerifiedRelayCleanupWorkerAssertion::from_server_verification(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(),
//! );
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_system_endpoint::VerifiedVaultTransferObserveWorkerAssertion;
//! let _minted = VerifiedVaultTransferObserveWorkerAssertion::from_server_verification(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(),
//! );
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_system_endpoint::VerifiedVaultTransferFailWorkerAssertion;
//! let _minted = VerifiedVaultTransferFailWorkerAssertion::from_server_verification(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(),
//! );
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_system_endpoint::VerifiedVaultTransferInvalidateWorkerAssertion;
//! let _minted = VerifiedVaultTransferInvalidateWorkerAssertion::from_server_verification(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(),
//! );
//! ```
//!
//! Tripwire hẹp cho effectuate sessionless: bốn doctest
//! `compile_fail` dưới đây chỉ đỏ khi thêm inherent method
//! đúng tên `effectuate_promotion` trên endpoint này với
//! 3/4/5/6 tham số (không tính `&self`) — gồm hình dạng
//! 5 tham số mang binding mà domain cần. Chúng không chặn
//! tên khác, arity ngoài 3–6, hay đường không phải inherent
//! method trên endpoint này (free function/trait method/
//! `pub(crate)`); vắng mặt đường sessionless dựa vào thiết
//! kế + review, không dựa riêng tripwire.
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_system_endpoint::VaultTransferSystemEndpoint;
//! fn effectuate_sessionless_3(endpoint: &VaultTransferSystemEndpoint) {
//!     let _ = endpoint.effectuate_promotion(todo!(), todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_system_endpoint::VaultTransferSystemEndpoint;
//! fn effectuate_sessionless_4(endpoint: &VaultTransferSystemEndpoint) {
//!     let _ = endpoint.effectuate_promotion(todo!(), todo!(), todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_system_endpoint::VaultTransferSystemEndpoint;
//! fn effectuate_sessionless_5(endpoint: &VaultTransferSystemEndpoint) {
//!     let _ = endpoint.effectuate_promotion(todo!(), todo!(), todo!(), todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_system_endpoint::VaultTransferSystemEndpoint;
//! fn effectuate_sessionless_6(endpoint: &VaultTransferSystemEndpoint) {
//!     let _ = endpoint.effectuate_promotion(
//!         todo!(), todo!(), todo!(), todo!(), todo!(), todo!(),
//!     );
//! }
//! ```
//!
//! # Giới hạn trung thực / residual G1
//!
//! - Fake: mint khẳng định worker của app nay `pub(crate)`
//!   sealed ngoài crate, nhưng trong crate vẫn là kỷ luật
//!   call-site (mã trong crate mint sai vẫn qua; khẳng định dọn
//!   relay của domain vẫn `pub`, domain giữ nguyên), endpoint
//!   không tự xác thực worker/scheduler
//!   nào, không tự xác minh relay đã xóa, không tự phân loại
//!   nguyên nhân fail (`cause` là khai báo của worker lúc mint,
//!   endpoint/domain không chứng minh nguyên nhân đúng thật) và
//!   không tự chứng minh máy đích đã thu hồi (trạng thái
//!   `Revoked` + con trỏ máy chính là ảnh chụp thẩm quyền
//!   server-asserted trình domain); cấm diễn đạt "worker đã xác
//!   thực thật", "relay đã xóa thật", "nguyên nhân đã xác minh
//!   thật" hay "đích đã thu hồi thật" từ phần này. Ảnh chụp thẩm
//!   quyền fake là server-asserted; G1 thật suy từ hàng tài
//!   khoản/sổ thiết bị trong cùng transaction/CAS với aggregate.
//!   Caller giữ aggregate và vẫn gọi thẳng domain công khai được
//!   ngoài endpoint (kể cả với actor máy nguồn/đích mà endpoint
//!   này chối): endpoint là kỷ luật call-site, không phải hàng
//!   rào duy nhất. CAS/audit/outbox/khử trùng lặp vĩnh viễn
//!   `(account_id, operation UUID)` là nghĩa vụ caller, fake này
//!   không làm; `NoChange`/`AlreadyApplied` chỉ nội bộ, cấm phơi
//!   HTTP; timing side-channel/rate-limit chưa xử lý.
//! - BLOCK sub-scope chưa đóng: xác thực nội bộ worker/scheduler
//!   sessionless thật (G1) và xác minh xóa relay thật.
//!   Effectuate không còn là BLOCK chờ đường sessionless:
//!   effectuate presenter-transaction-only nội bộ composite
//!   theo thiết kế (presenter máy đích, token bind exact phiên
//!   presenter máy đích, chỉ tiêu hao nội bộ composite, cấm dummy
//!   UUID/`Option` bypass; tripwire `compile_fail` ở trên chỉ
//!   đỏ khi thêm inherent method đúng tên
//!   `effectuate_promotion` với 3/4/5/6 tham số trên endpoint
//!   này, không chặn tên khác/arity khác/đường ngoài inherent
//!   method — giới hạn ghi ở tripwire) —
//!   observe/fail/invalidate/cleanup có endpoint hệ thống fake
//!   không suy ra effectuate hay xác thực worker thật. Không
//!   tick gate/nâng AC/khóa crypto, không phải bằng chứng
//!   G1/production.

use std::fmt;

use duovault_domain::cto_policy::SYSTEM_EVIDENCE_WINDOW_SECS;
use duovault_domain::ids::{AccountId, DeviceId, VaultTransferId, VaultTransferOperationId};
use duovault_domain::invite::UnixSeconds;
use duovault_domain::vault_transfer::{
    VaultTransfer, VaultTransferChannel, VaultTransferFailureCause, VaultTransferOutcome,
    VaultTransferPolicy, VaultTransferSnapshot, VerifiedRelayCleanupAssertion,
};

use crate::vault_transfer_endpoint::VaultTransferEndpointError;

/// Khẳng định phía server rằng worker/scheduler dọn dẹp nội bộ
/// đã được xác thực và được phép xác nhận dọn relay cho đúng bộ
/// tài khoản/chuyển/thao tác/kênh trong cửa sổ
/// `[observed_at, valid_until)`. Trường private, không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che toàn bộ,
/// tiêu hao theo giá trị kể cả khi bị chối; đường dựng duy nhất
/// constructor `from_server_verification` `pub(crate)`.
/// Không bind phiên người dùng/`AuthenticatedScope` (sessionless
/// cố ý), không chứa credential/token/IP/danh tính worker.
///
/// Khẳng định tự thân **không phải bằng chứng mật mã** và không
/// chứng minh worker nào đã xác thực thật: constructor
/// `pub(crate)` sealed ngoài crate, nhưng mã trong crate mint
/// sai vẫn qua (kỷ luật call-site). Chỉ mint sau xác thực nội bộ
/// worker/scheduler thật ở tầng gọi tương lai, không mint từ
/// ID/mốc máy khách hay request tự khai; hôm nay là fake, cấm
/// diễn đạt "worker đã xác thực thật". Nó cũng không thay
/// [`VerifiedRelayCleanupAssertion`]: khẳng định worker nói
/// *ai được phép xác nhận*, khẳng định dọn relay nói *relay đã
/// xóa vật lý* — endpoint đòi cả hai, bind exact cùng bộ trục.
pub struct VerifiedRelayCleanupWorkerAssertion {
    account_id: AccountId,
    transfer_id: VaultTransferId,
    operation_id: VaultTransferOperationId,
    channel: VaultTransferChannel,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedRelayCleanupWorkerAssertion {
    /// Mint khẳng định sau khi tầng gọi đã xác thực nội bộ
    /// worker/scheduler dọn dẹp phía server và chốt đúng
    /// tài khoản/chuyển/thao tác/kênh nó được phép xác nhận,
    /// với `observed_at` là giờ server xác thực.
    #[must_use]
    // Chỉ fixture test mint hôm nay; worker/scheduler tương lai mint
    // trong lib crate (`main.rs` chỉ `build_router`).
    // Allow scoped đúng constructor này, không module/crate.
    #[allow(dead_code)]
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        transfer_id: VaultTransferId,
        operation_id: VaultTransferOperationId,
        channel: VaultTransferChannel,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            transfer_id,
            operation_id,
            channel,
            observed_at,
            valid_until,
        }
    }
}

impl fmt::Debug for VerifiedRelayCleanupWorkerAssertion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifiedRelayCleanupWorkerAssertion(..)")
    }
}

/// Khẳng định phía server rằng worker/scheduler nội bộ đã được
/// xác thực và được phép quan sát đồng hồ (`observe_time`) cho
/// đúng bộ tài khoản/chuyển/thao tác/kênh trong cửa sổ
/// `[observed_at, valid_until)`. Trường private, không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che toàn bộ,
/// tiêu hao theo giá trị kể cả khi bị chối; đường dựng duy nhất
/// constructor `from_server_verification` `pub(crate)`.
/// Không bind phiên người dùng/`AuthenticatedScope` (sessionless
/// cố ý), không chứa credential/token/IP/danh tính worker, và
/// không dùng thay được khẳng định fail/invalidate/cleanup:
/// mỗi thao tác hệ thống có kiểu khẳng định riêng.
///
/// Khẳng định tự thân **không phải bằng chứng mật mã** và không
/// chứng minh worker nào đã xác thực thật: constructor
/// `pub(crate)` sealed ngoài crate, nhưng mã trong crate mint
/// sai vẫn qua (kỷ luật call-site). Chỉ mint sau xác thực nội bộ
/// worker/scheduler thật ở tầng gọi tương lai, không mint từ
/// ID/mốc máy khách hay request tự khai; hôm nay là fake, cấm
/// diễn đạt "worker đã xác thực thật".
pub struct VerifiedVaultTransferObserveWorkerAssertion {
    account_id: AccountId,
    transfer_id: VaultTransferId,
    operation_id: VaultTransferOperationId,
    channel: VaultTransferChannel,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedVaultTransferObserveWorkerAssertion {
    /// Mint khẳng định sau khi tầng gọi đã xác thực nội bộ
    /// worker/scheduler phía server và chốt đúng
    /// tài khoản/chuyển/thao tác/kênh nó được phép quan sát,
    /// với `observed_at` là giờ server xác thực.
    #[must_use]
    // Chỉ fixture test mint hôm nay; worker/scheduler tương lai mint
    // trong lib crate (`main.rs` chỉ `build_router`).
    // Allow scoped đúng constructor này, không module/crate.
    #[allow(dead_code)]
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        transfer_id: VaultTransferId,
        operation_id: VaultTransferOperationId,
        channel: VaultTransferChannel,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            transfer_id,
            operation_id,
            channel,
            observed_at,
            valid_until,
        }
    }
}

impl fmt::Debug for VerifiedVaultTransferObserveWorkerAssertion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifiedVaultTransferObserveWorkerAssertion(..)")
    }
}

/// Khẳng định phía server rằng worker/scheduler nội bộ đã được
/// xác thực và được phép ghi thất bại (`fail`) với đúng
/// `cause` khai báo cho bộ tài khoản/chuyển/thao tác/kênh trong
/// cửa sổ `[observed_at, valid_until)`. `cause` nằm **trong**
/// khẳng định (không nhận riêng từ caller ở method) để nguyên
/// nhân trình domain là nguyên nhân worker đã khai lúc mint.
/// Trường private, không `Clone`/`Copy`/`Default`/`Serialize`,
/// `Debug` che toàn bộ (kể cả `cause`), tiêu hao theo giá trị
/// kể cả khi bị chối; đường dựng duy nhất
/// constructor `from_server_verification` `pub(crate)`.
/// Không bind phiên/`AuthenticatedScope`, không chứa
/// credential/token/IP/danh tính worker, không dùng thay được
/// khẳng định observe/invalidate/cleanup.
///
/// Khẳng định tự thân **không phải bằng chứng mật mã**, không
/// chứng minh worker nào đã xác thực thật và không chứng minh
/// `cause` đúng thật: constructor `pub(crate)` sealed ngoài
/// crate, nhưng mã trong crate mint sai vẫn qua với nguyên
/// nhân tự khai (kỷ luật call-site). Chỉ mint sau xác thực nội bộ
/// worker/scheduler thật và phân loại nguyên nhân phía server ở
/// tầng gọi tương lai, không mint từ ID/mốc/nguyên nhân máy
/// khách hay request tự khai; hôm nay là fake.
pub struct VerifiedVaultTransferFailWorkerAssertion {
    account_id: AccountId,
    transfer_id: VaultTransferId,
    operation_id: VaultTransferOperationId,
    channel: VaultTransferChannel,
    cause: VaultTransferFailureCause,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedVaultTransferFailWorkerAssertion {
    /// Mint khẳng định sau khi tầng gọi đã xác thực nội bộ
    /// worker/scheduler phía server, phân loại đúng `cause`
    /// phía server và chốt đúng tài khoản/chuyển/thao tác/kênh
    /// nó được phép ghi thất bại, với `observed_at` là giờ
    /// server xác thực.
    #[must_use]
    // Chỉ fixture test mint hôm nay; worker/scheduler tương lai mint
    // trong lib crate (`main.rs` chỉ `build_router`).
    // Allow scoped đúng constructor này, không module/crate.
    #[allow(dead_code)]
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        transfer_id: VaultTransferId,
        operation_id: VaultTransferOperationId,
        channel: VaultTransferChannel,
        cause: VaultTransferFailureCause,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            transfer_id,
            operation_id,
            channel,
            cause,
            observed_at,
            valid_until,
        }
    }
}

impl fmt::Debug for VerifiedVaultTransferFailWorkerAssertion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifiedVaultTransferFailWorkerAssertion(..)")
    }
}

/// Khẳng định phía server rằng worker/scheduler nội bộ đã được
/// xác thực và được phép vô hiệu lần chuyển vì máy đích bị thu
/// hồi (`invalidate_destination_revoked`) cho đúng bộ
/// tài khoản/chuyển/thao tác/kênh và đúng `destination_device_id`
/// trong cửa sổ `[observed_at, valid_until)`. Máy đích nằm
/// **trong** khẳng định và được đối chiếu exact với aggregate
/// tiền-domain (không nhận riêng từ caller ở method). Trường
/// private, không `Clone`/`Copy`/`Default`/`Serialize`, `Debug`
/// che toàn bộ, tiêu hao theo giá trị kể cả khi bị chối; đường
/// dựng duy nhất
/// constructor `from_server_verification` `pub(crate)`.
/// Không bind phiên/`AuthenticatedScope`, không chứa
/// credential/token/IP/danh tính worker, không dùng thay được
/// khẳng định observe/fail/cleanup.
///
/// Khẳng định tự thân **không phải bằng chứng mật mã**, không
/// chứng minh worker nào đã xác thực thật và không chứng minh
/// máy đích đã bị thu hồi thật: constructor `pub(crate)`
/// sealed ngoài crate, nhưng mã trong crate mint sai vẫn qua
/// (kỷ luật call-site), và trạng thái `Revoked`/con trỏ máy
/// chính vẫn do
/// ảnh chụp thẩm quyền server-asserted trình domain. Chỉ mint
/// sau xác thực nội bộ worker/scheduler thật ở tầng gọi tương
/// lai, không mint từ ID/mốc máy khách hay request tự khai; hôm
/// nay là fake.
pub struct VerifiedVaultTransferInvalidateWorkerAssertion {
    account_id: AccountId,
    transfer_id: VaultTransferId,
    operation_id: VaultTransferOperationId,
    channel: VaultTransferChannel,
    destination_device_id: DeviceId,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedVaultTransferInvalidateWorkerAssertion {
    /// Mint khẳng định sau khi tầng gọi đã xác thực nội bộ
    /// worker/scheduler phía server và chốt đúng
    /// tài khoản/chuyển/thao tác/kênh/máy đích nó được phép vô
    /// hiệu, với `observed_at` là giờ server xác thực.
    #[must_use]
    // Chỉ fixture test mint hôm nay; worker/scheduler tương lai mint
    // trong lib crate (`main.rs` chỉ `build_router`).
    // Allow scoped đúng constructor này, không module/crate.
    #[allow(dead_code)]
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        transfer_id: VaultTransferId,
        operation_id: VaultTransferOperationId,
        channel: VaultTransferChannel,
        destination_device_id: DeviceId,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            transfer_id,
            operation_id,
            channel,
            destination_device_id,
            observed_at,
            valid_until,
        }
    }
}

impl fmt::Debug for VerifiedVaultTransferInvalidateWorkerAssertion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifiedVaultTransferInvalidateWorkerAssertion(..)")
    }
}

/// Endpoint hệ thống fake sessionless cho
/// bốn thao tác hệ thống
/// (`confirm_relay_cleanup`/`observe_time`/`fail`/
/// `invalidate_destination_revoked`) (hợp đồng ở doc module). Stateless:
/// không store/phiên/scope/cấu hình, không `Default`.
pub struct VaultTransferSystemEndpoint;

impl fmt::Debug for VaultTransferSystemEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultTransferSystemEndpoint(..)")
    }
}

impl VaultTransferSystemEndpoint {
    /// Dựng endpoint stateless; không `Default` để việc dựng
    /// luôn tường minh như các endpoint fake khác.
    #[must_use]
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self
    }

    /// Tiền-domain dùng chung bốn thao tác hệ thống, phần trục:
    /// actor ảnh chụp đúng `None` (`Some` bất kỳ — kể cả máy
    /// nguồn/đích domain tự chấp nhận cho actor hệ thống, hay
    /// thiết bị thứ ba — đều chối: đường này sessionless, không
    /// phải presenter người dùng) và đối chiếu exact tài khoản
    /// khẳng định ↔ aggregate ↔ ảnh chụp, chuyển + kênh khẳng
    /// định ↔ aggregate. Chỉ đọc; mọi lệch generic duy nhất,
    /// không gọi domain, không đổi aggregate, `operation_id`
    /// không bị ghi.
    fn check_worker_axes(
        transfer: &VaultTransfer,
        server_snapshot: &VaultTransferSnapshot,
        account_id: AccountId,
        transfer_id: VaultTransferId,
        channel: VaultTransferChannel,
    ) -> Result<(), VaultTransferEndpointError> {
        if server_snapshot.actor_device_id().is_some()
            || account_id != transfer.account_id()
            || account_id != server_snapshot.account_id()
            || transfer_id != transfer.transfer_id()
            || channel != transfer.channel()
        {
            return Err(VaultTransferEndpointError);
        }
        Ok(())
    }

    /// Tiền-domain dùng chung bốn thao tác hệ thống, phần cửa
    /// sổ: `0 < valid_until - observed_at <=
    /// SYSTEM_EVIDENCE_WINDOW_SECS` (900 giây, hằng CTO domain,
    /// không alias trần 300 của grant/khẳng định xác thực,
    /// không hằng mới) tính checked — tràn là lỗi generic,
    /// không panic — `observed_at >= transfer.last_event_at()`
    /// (khẳng định mint trước mốc sự kiện cuối, trước khi trạng
    /// thái nó tác động tồn tại, bị chối dù cửa sổ còn chứa
    /// `server_now`) và `observed_at <= server_now <
    /// valid_until`. Chỉ đọc; mọi lệch generic duy nhất, không
    /// gọi domain, không đổi aggregate, `operation_id` không
    /// bị ghi.
    fn check_worker_window(
        transfer: &VaultTransfer,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        server_now: UnixSeconds,
    ) -> Result<(), VaultTransferEndpointError> {
        let window = valid_until
            .get()
            .checked_sub(observed_at.get())
            .ok_or(VaultTransferEndpointError)?;
        if window <= 0 || window > SYSTEM_EVIDENCE_WINDOW_SECS {
            return Err(VaultTransferEndpointError);
        }
        if observed_at < transfer.last_event_at()
            || server_now < observed_at
            || server_now >= valid_until
        {
            return Err(VaultTransferEndpointError);
        }
        Ok(())
    }

    /// Xác nhận relay đã xóa vật lý qua hai khẳng định tươi bind
    /// exact cùng tài khoản/chuyển/thao tác/kênh, ảnh chụp actor
    /// `None`, chính sách CTO cố định, đúng một lần gọi domain.
    /// Hai khẳng định cháy theo giá trị trên mọi đường, kể cả
    /// exact-retry (thử lại cần khẳng định tươi mới).
    ///
    /// # Errors
    ///
    /// [`VaultTransferEndpointError`] generic duy nhất cho mọi
    /// nguyên nhân (doc module): lệch tiền-domain không gọi
    /// domain/không đổi aggregate/`operation_id` không bị ghi,
    /// lỗi domain ánh xạ generic không source/ID/mốc.
    pub fn confirm_relay_cleanup(
        &self,
        transfer: &mut VaultTransfer,
        worker_assertion: VerifiedRelayCleanupWorkerAssertion,
        cleanup_assertion: VerifiedRelayCleanupAssertion,
        server_snapshot: &VaultTransferSnapshot,
        server_now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferEndpointError> {
        // Tiền-domain (1)+(2): actor hệ thống đúng None và đối
        // chiếu chéo exact worker ↔ cleanup ↔ aggregate ↔ ảnh
        // chụp (trục worker ↔ aggregate ↔ ảnh chụp qua helper
        // dùng chung với observe/fail/invalidate). Chỉ đọc
        // aggregate; mọi lệch generic, không gọi domain nên
        // operation_id chưa bị ghi/cháy trong aggregate, thử lại
        // cùng operation_id bằng khẳng định tươi được phép.
        Self::check_worker_axes(
            transfer,
            server_snapshot,
            worker_assertion.account_id,
            worker_assertion.transfer_id,
            worker_assertion.channel,
        )?;
        if worker_assertion.account_id != cleanup_assertion.account_id()
            || worker_assertion.transfer_id != cleanup_assertion.transfer_id()
            || worker_assertion.operation_id != cleanup_assertion.operation_id()
            || worker_assertion.channel != cleanup_assertion.channel()
        {
            return Err(VaultTransferEndpointError);
        }
        // Tiền-domain (3): cửa sổ khẳng định worker qua helper
        // dùng chung (khẳng định mint trước khi cleanup tồn tại
        // không qua được dù cửa sổ còn chứa server_now). Cửa sổ
        // khẳng định dọn relay do domain kiểm trong lần gọi duy
        // nhất dưới đây, với cùng sàn mốc sự kiện cuối.
        Self::check_worker_window(
            transfer,
            worker_assertion.observed_at,
            worker_assertion.valid_until,
            server_now,
        )?;
        // Đúng một lần gọi domain: operation_id suy từ khẳng
        // định (đã đối chiếu hai khẳng định khớp nhau), policy
        // CTO cố định trong endpoint, mọi lỗi domain generic.
        transfer
            .confirm_relay_cleanup(
                worker_assertion.operation_id,
                cleanup_assertion,
                server_snapshot,
                VaultTransferPolicy::cto(),
                server_now,
            )
            .map_err(|_| VaultTransferEndpointError)
    }
    /// Quan sát đồng hồ qua một khẳng định worker tươi bind
    /// exact tài khoản/chuyển/thao tác/kênh, ảnh chụp actor
    /// `None`, chính sách CTO cố định, đúng một lần gọi domain
    /// `observe_time`. Khẳng định cháy theo giá trị trên mọi
    /// đường, kể cả exact-retry (thử lại cần khẳng định tươi
    /// mới). Tại/sau hạn governing của pha/kênh là `Expired`
    /// (đúng mốc hạn đã hết hạn; kèm wipe máy đích ở pha đã nhận
    /// toàn vẹn, cleanup relay theo domain), ngoại lệ
    /// `PromotePending` chưa effectuate chỉ **sau**
    /// `received_deadline` mới `Expired` — tại đúng mốc đó còn
    /// effectuate được nên `NoChange`. Trước hạn, đã effectuate
    /// tại/sau `received_deadline` và ở pha đã kết thúc cũng là
    /// `NoChange` không ghi — `operation_id` **không** bị tiêu
    /// hao, dùng lại được cho lần quan sát/thao tác sau. Thao tác
    /// mới sau khi đã kết thúc vẫn `NoChange`.
    ///
    /// # Errors
    ///
    /// [`VaultTransferEndpointError`] generic duy nhất cho mọi
    /// nguyên nhân (doc module): lệch tiền-domain không gọi
    /// domain/không đổi aggregate/`operation_id` không bị ghi,
    /// lỗi domain ánh xạ generic không source/ID/mốc.
    pub fn observe_time(
        &self,
        transfer: &mut VaultTransfer,
        worker_assertion: VerifiedVaultTransferObserveWorkerAssertion,
        server_snapshot: &VaultTransferSnapshot,
        server_now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferEndpointError> {
        Self::check_worker_axes(
            transfer,
            server_snapshot,
            worker_assertion.account_id,
            worker_assertion.transfer_id,
            worker_assertion.channel,
        )?;
        Self::check_worker_window(
            transfer,
            worker_assertion.observed_at,
            worker_assertion.valid_until,
            server_now,
        )?;
        // Đúng một lần gọi domain: operation_id suy từ khẳng
        // định, policy CTO cố định trong endpoint, mọi lỗi
        // domain generic, outcome trả nguyên.
        transfer
            .observe_time(
                worker_assertion.operation_id,
                server_snapshot,
                VaultTransferPolicy::cto(),
                server_now,
            )
            .map_err(|_| VaultTransferEndpointError)
    }

    /// Ghi thất bại nguyên nhân đóng qua một khẳng định worker
    /// tươi bind exact tài khoản/chuyển/thao tác/kênh và mang
    /// chính `cause` trình domain (không nhận nguyên nhân riêng
    /// từ caller), ảnh chụp actor `None`, chính sách CTO cố
    /// định, đúng một lần gọi domain `fail`. Khẳng định cháy
    /// theo giá trị trên mọi đường, kể cả exact-retry (thử lại
    /// cần khẳng định tươi mới, cùng `cause`; cùng
    /// `operation_id` khác `cause` là xung đột generic). Chỉ
    /// các pha trước `ReceivedVerified` ghi được `Failed`; pha
    /// đã nhận toàn vẹn/đã kết thúc — kể cả thao tác mới sau
    /// khi kết thúc — là lỗi generic, không đổi aggregate.
    ///
    /// # Errors
    ///
    /// [`VaultTransferEndpointError`] generic duy nhất cho mọi
    /// nguyên nhân (doc module): lệch tiền-domain không gọi
    /// domain/không đổi aggregate/`operation_id` không bị ghi,
    /// lỗi domain ánh xạ generic không source/ID/mốc.
    pub fn fail(
        &self,
        transfer: &mut VaultTransfer,
        worker_assertion: VerifiedVaultTransferFailWorkerAssertion,
        server_snapshot: &VaultTransferSnapshot,
        server_now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferEndpointError> {
        Self::check_worker_axes(
            transfer,
            server_snapshot,
            worker_assertion.account_id,
            worker_assertion.transfer_id,
            worker_assertion.channel,
        )?;
        Self::check_worker_window(
            transfer,
            worker_assertion.observed_at,
            worker_assertion.valid_until,
            server_now,
        )?;
        transfer
            .fail(
                worker_assertion.operation_id,
                worker_assertion.cause,
                server_snapshot,
                VaultTransferPolicy::cto(),
                server_now,
            )
            .map_err(|_| VaultTransferEndpointError)
    }

    /// Vô hiệu vì máy đích bị thu hồi qua một khẳng định worker
    /// tươi bind exact tài khoản/chuyển/thao tác/kênh/máy đích
    /// (máy đích trong khẳng định đối chiếu exact aggregate
    /// tiền-domain, không nhận riêng từ caller), ảnh chụp actor
    /// `None`, chính sách CTO cố định, đúng một lần gọi domain
    /// `invalidate_destination_revoked`. Khẳng định cháy theo
    /// giá trị trên mọi đường, kể cả exact-retry (thử lại cần
    /// khẳng định tươi mới). Mọi pha chưa kết thúc vô hiệu được
    /// — gồm `PromotePending` đã effectuate — khi ảnh chụp
    /// chứng minh đích `Revoked` và con trỏ máy chính vẫn là
    /// máy nguồn; pha đã nhận toàn vẹn kèm yêu cầu wipe máy
    /// đích, cleanup relay theo domain. Exact-retry chỉ nhận
    /// `AlreadyApplied` khi ảnh chụp vẫn chứng minh đích
    /// `Revoked`, primary vẫn máy nguồn và authority không
    /// `Unknown`; đích được tin lại/primary rời nguồn/authority
    /// `Unknown` là generic fail-closed không đổi aggregate,
    /// worker đối soát thay vì retry vô hạn cùng operation chờ
    /// ack (doc module). Thao tác mới sau khi đã kết thúc là lỗi
    /// generic, không đổi aggregate.
    ///
    /// # Errors
    ///
    /// [`VaultTransferEndpointError`] generic duy nhất cho mọi
    /// nguyên nhân (doc module): lệch tiền-domain không gọi
    /// domain/không đổi aggregate/`operation_id` không bị ghi,
    /// lỗi domain ánh xạ generic không source/ID/mốc.
    pub fn invalidate_destination_revoked(
        &self,
        transfer: &mut VaultTransfer,
        worker_assertion: VerifiedVaultTransferInvalidateWorkerAssertion,
        server_snapshot: &VaultTransferSnapshot,
        server_now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferEndpointError> {
        Self::check_worker_axes(
            transfer,
            server_snapshot,
            worker_assertion.account_id,
            worker_assertion.transfer_id,
            worker_assertion.channel,
        )?;
        if worker_assertion.destination_device_id != transfer.destination_device_id() {
            return Err(VaultTransferEndpointError);
        }
        Self::check_worker_window(
            transfer,
            worker_assertion.observed_at,
            worker_assertion.valid_until,
            server_now,
        )?;
        transfer
            .invalidate_destination_revoked(
                worker_assertion.operation_id,
                server_snapshot,
                VaultTransferPolicy::cto(),
                server_now,
            )
            .map_err(|_| VaultTransferEndpointError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use duovault_domain::ids::{DeviceId, SensitiveOperationId, VaultSnapshotId};
    use duovault_domain::lease::AccountState;
    use duovault_domain::sensitive_action::{
        AccountRestriction, DeviceTrustState, GrantSessionBinding, ReauthenticationMethod,
        RestrictionInitiator, SensitiveAction, SensitiveActionContext, SensitiveActionPolicy,
        SensitiveGrantBinding, SessionAuthentication, VerifiedReauthentication,
        authorize_sensitive_action,
    };
    use duovault_domain::vault_transfer::{
        ExpectedVaultTransferBinding, OtherActiveVaultTransfer, RelayCleanupState,
        VaultTransferAuditKind, VaultTransferCancelReason, VaultTransferEffect, VaultTransferError,
        VaultTransferFingerprintKind, VaultTransferLastOperation, VaultTransferNotificationKind,
        VaultTransferOperationFingerprint, VaultTransferPhase, VaultTransferRecord,
        VerifiedRelayStoredAssertion, VerifiedVaultPairingAssertion,
        VerifiedVaultReceiptIntegrityAssertion,
    };
    use uuid::Uuid;

    const T0: i64 = 1_700_000_000;
    const TOTAL: u64 = 100;

    fn at(offset: i64) -> UnixSeconds {
        UnixSeconds::new(T0 + offset)
    }

    #[derive(Clone, Copy)]
    struct Fx {
        account: AccountId,
        other_account: AccountId,
        source: DeviceId,
        destination: DeviceId,
        third: DeviceId,
        transfer_id: VaultTransferId,
        vault_snapshot: VaultSnapshotId,
    }

    fn fx() -> Fx {
        Fx {
            account: AccountId::new(),
            other_account: AccountId::new(),
            source: DeviceId::new(),
            destination: DeviceId::new(),
            third: DeviceId::new(),
            transfer_id: VaultTransferId::new(),
            vault_snapshot: VaultSnapshotId::new(),
        }
    }

    fn source_binding() -> GrantSessionBinding {
        GrantSessionBinding::from_server_session(Uuid::from_u128(0x534f_5552_4345_0001)).unwrap()
    }

    fn destination_binding() -> GrantSessionBinding {
        GrantSessionBinding::from_server_session(Uuid::from_u128(0x4445_5354_0000_0001)).unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    fn snap_custom(
        f: &Fx,
        account: AccountId,
        state: AccountState,
        restriction: AccountRestriction,
        actor: Option<DeviceId>,
        actor_trust_override: Option<DeviceTrustState>,
        other: OtherActiveVaultTransfer,
    ) -> VaultTransferSnapshot {
        // actor_trust suy như server: None là Untrusted, nguồn/
        // đích đúng trục của cặp máy, thiết bị thứ ba tin cậy phụ.
        let actor_trust = actor_trust_override.unwrap_or(match actor {
            None => DeviceTrustState::Untrusted,
            Some(device) if device == f.source => DeviceTrustState::TrustedPrimary,
            Some(_) => DeviceTrustState::TrustedSecondary,
        });
        VaultTransferSnapshot::new(
            account,
            state,
            restriction,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            actor,
            actor_trust,
            other,
        )
    }

    fn snap(f: &Fx, actor: Option<DeviceId>) -> VaultTransferSnapshot {
        snap_custom(
            f,
            f.account,
            AccountState::Active,
            AccountRestriction::None,
            actor,
            None,
            OtherActiveVaultTransfer::ThisTransfer,
        )
    }

    fn snap_system(f: &Fx) -> VaultTransferSnapshot {
        snap(f, None)
    }

    /// Ảnh chụp hệ thống tùy trục con trỏ/độ tin cậy cặp máy:
    /// actor `None`/`Untrusted` trừ khi ghi đè tường minh.
    #[allow(clippy::too_many_arguments)]
    fn snap_full(
        f: &Fx,
        primary: DeviceId,
        source_trust: DeviceTrustState,
        destination_trust: DeviceTrustState,
        actor: Option<DeviceId>,
        actor_trust: DeviceTrustState,
        state: AccountState,
        restriction: AccountRestriction,
    ) -> VaultTransferSnapshot {
        VaultTransferSnapshot::new(
            f.account,
            state,
            restriction,
            primary,
            source_trust,
            destination_trust,
            actor,
            actor_trust,
            OtherActiveVaultTransfer::ThisTransfer,
        )
    }

    /// Ảnh chụp đích đã `Revoked`, con trỏ vẫn máy nguồn, actor
    /// cho trước với `actor_trust` nhất quán trục đích/nguồn.
    fn snap_revoked(f: &Fx, actor: Option<DeviceId>) -> VaultTransferSnapshot {
        let actor_trust = match actor {
            None => DeviceTrustState::Untrusted,
            Some(device) if device == f.source => DeviceTrustState::TrustedPrimary,
            Some(device) if device == f.destination => DeviceTrustState::Revoked,
            Some(_) => DeviceTrustState::TrustedSecondary,
        };
        snap_full(
            f,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::Revoked,
            actor,
            actor_trust,
            AccountState::Active,
            AccountRestriction::None,
        )
    }

    fn snap_system_state_restriction(
        f: &Fx,
        state: AccountState,
        restriction: AccountRestriction,
    ) -> VaultTransferSnapshot {
        snap_custom(
            f,
            f.account,
            state,
            restriction,
            None,
            None,
            OtherActiveVaultTransfer::ThisTransfer,
        )
    }

    fn snap_revoked_state_restriction(
        f: &Fx,
        state: AccountState,
        restriction: AccountRestriction,
    ) -> VaultTransferSnapshot {
        snap_full(
            f,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::Revoked,
            None,
            DeviceTrustState::Untrusted,
            state,
            restriction,
        )
    }

    /// Grant qua cổng nhạy cảm thật của domain, bind exact phiên
    /// presenter cho trước, cửa sổ 300 giây từ `now`.
    #[allow(clippy::too_many_arguments)]
    fn grant(
        f: &Fx,
        actor: DeviceId,
        trust: DeviceTrustState,
        action: SensitiveAction,
        operation: VaultTransferOperationId,
        binding: GrantSessionBinding,
        now: i64,
    ) -> duovault_domain::sensitive_action::SensitiveActionGrant {
        authorize_sensitive_action(
            SensitiveActionContext {
                account_id: f.account,
                account_state: AccountState::Active,
                device_id: Some(actor),
                device_trust: trust,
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
                    binding,
                ),
            ),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            at(now),
        )
        .unwrap()
    }

    fn create(f: &Fx, channel: VaultTransferChannel) -> VaultTransfer {
        let operation = VaultTransferOperationId::new();
        let pairing = VerifiedVaultPairingAssertion::from_server_verification_with_session(
            f.account,
            f.transfer_id,
            operation,
            f.source,
            f.destination,
            channel,
            f.vault_snapshot,
            TOTAL,
            TOTAL,
            [9; 32],
            channel != VaultTransferChannel::Local,
            false,
            at(100),
            at(400),
            source_binding(),
        );
        let snapshot = snap_custom(
            f,
            f.account,
            AccountState::Active,
            AccountRestriction::None,
            Some(f.source),
            None,
            OtherActiveVaultTransfer::None,
        );
        VaultTransfer::create(
            f.transfer_id,
            operation,
            grant(
                f,
                f.source,
                DeviceTrustState::TrustedPrimary,
                SensitiveAction::TransferVault {
                    destination_device: f.destination,
                },
                operation,
                source_binding(),
                100,
            ),
            pairing,
            &snapshot,
            source_binding(),
            VaultTransferPolicy::cto(),
            at(100),
        )
        .unwrap()
        .transfer
    }

    fn begin_progress(t: &mut VaultTransfer, f: &Fx, sent: u64) {
        t.begin_transfer(
            VaultTransferOperationId::new(),
            &snap(f, Some(f.source)),
            VaultTransferPolicy::cto(),
            at(110),
        )
        .unwrap();
        t.report_progress(
            VaultTransferOperationId::new(),
            &snap(f, Some(f.source)),
            sent,
            VaultTransferPolicy::cto(),
            at(120),
        )
        .unwrap();
    }

    /// Kênh relay thời gian thực đã gửi byte rồi hủy: terminal
    /// `Cancelled`, cleanup `Pending`, mốc sự kiện cuối 130.
    fn cancelled_pending() -> (Fx, VaultTransfer) {
        let f = fx();
        let mut t = create(&f, VaultTransferChannel::RealtimeRelay);
        begin_progress(&mut t, &f, 40);
        t.cancel(
            VaultTransferOperationId::new(),
            VaultTransferCancelReason::UserCancelled,
            &snap(&f, Some(f.source)),
            VaultTransferPolicy::cto(),
            at(130),
        )
        .unwrap();
        assert_eq!(t.phase(), VaultTransferPhase::Cancelled);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
        (f, t)
    }

    fn transferring(channel: VaultTransferChannel, sent: u64) -> (Fx, VaultTransfer) {
        let f = fx();
        let mut t = create(&f, channel);
        begin_progress(&mut t, &f, sent);
        assert_eq!(t.phase(), VaultTransferPhase::Transferring);
        (f, t)
    }

    /// Lưu tạm ở relay: `StoredOnRelay`, mốc sự kiện cuối 130,
    /// retention deadline 130 + 604_800.
    fn stored_on_relay() -> (Fx, VaultTransfer) {
        let (f, mut t) = transferring(VaultTransferChannel::StoreAndForward, TOTAL);
        let stored_operation = VaultTransferOperationId::new();
        t.mark_stored(
            stored_operation,
            VerifiedRelayStoredAssertion::from_server_verification_with_session(
                f.account,
                f.transfer_id,
                stored_operation,
                f.vault_snapshot,
                TOTAL,
                at(130),
                at(430),
                source_binding(),
            ),
            &snap(&f, Some(f.source)),
            source_binding(),
            VaultTransferPolicy::cto(),
            at(130),
        )
        .unwrap();
        assert_eq!(t.phase(), VaultTransferPhase::StoredOnRelay);
        (f, t)
    }

    /// Đang nhận bản lưu tạm: `Receiving`, mốc sự kiện cuối 150.
    fn receiving() -> (Fx, VaultTransfer) {
        let (f, mut t) = stored_on_relay();
        t.begin_receipt(
            VaultTransferOperationId::new(),
            &snap(&f, Some(f.destination)),
            VaultTransferPolicy::cto(),
            at(140),
        )
        .unwrap();
        t.report_progress(
            VaultTransferOperationId::new(),
            &snap(&f, Some(f.destination)),
            TOTAL,
            VaultTransferPolicy::cto(),
            at(150),
        )
        .unwrap();
        assert_eq!(t.phase(), VaultTransferPhase::Receiving);
        (f, t)
    }

    /// Lưu tạm đã nhận đủ xác minh: `ReceivedVerified`, cleanup
    /// `Pending` phát xóa từ confirm, mốc sự kiện cuối 160,
    /// received deadline 160 + 604_800.
    fn received_verified() -> (Fx, VaultTransfer) {
        let (f, mut t) = receiving();
        let confirm_operation = VaultTransferOperationId::new();
        t.confirm_receipt(
            confirm_operation,
            VerifiedVaultReceiptIntegrityAssertion::from_server_verification_with_session(
                f.account,
                f.transfer_id,
                confirm_operation,
                f.destination,
                f.vault_snapshot,
                TOTAL,
                at(160),
                at(460),
                destination_binding(),
            ),
            &snap(&f, Some(f.destination)),
            destination_binding(),
            VaultTransferPolicy::cto(),
            at(160),
        )
        .unwrap();
        assert_eq!(t.phase(), VaultTransferPhase::ReceivedVerified);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
        (f, t)
    }

    fn promote_pending() -> (Fx, VaultTransfer) {
        let (f, mut t) = received_verified();
        let operation = VaultTransferOperationId::new();
        t.initiate_promotion(
            operation,
            grant(
                &f,
                f.destination,
                DeviceTrustState::TrustedSecondary,
                SensitiveAction::PromoteVaultTransfer {
                    destination_device: f.destination,
                },
                operation,
                destination_binding(),
                161,
            ),
            &snap(&f, Some(f.destination)),
            destination_binding(),
            VaultTransferPolicy::cto(),
            at(161),
        )
        .unwrap();
        assert_eq!(t.phase(), VaultTransferPhase::PromotePending);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
        (f, t)
    }

    /// Dựng lại transfer ở pha/mốc cho trước qua record
    /// `from_storage` + `rehydrate` trục fixture đã biết
    /// (transfer tạo dưới policy CTO, kèm fingerprint thao tác
    /// cuối exact). Fixture dựng trạng thái, không phải đường
    /// wiring: effectuate đơn đã thu hẹp `pub(crate)` trong
    /// domain, token không mint ở đây.
    fn rebuild_transfer(
        transfer: &VaultTransfer,
        phase: VaultTransferPhase,
        effectuated_at: Option<i64>,
        last_kind: VaultTransferFingerprintKind,
        now: i64,
    ) -> VaultTransfer {
        let policy = VaultTransferPolicy::cto();
        assert_eq!(
            transfer.pairing_deadline().get() - transfer.created_at().get(),
            policy.pairing_ttl_secs
        );
        let generation = transfer.generation() + 1;
        let last_id = VaultTransferOperationId::new();
        let record = VaultTransferRecord::from_storage(
            transfer.account_id(),
            transfer.transfer_id(),
            transfer.source_device_id(),
            transfer.destination_device_id(),
            transfer.channel(),
            phase,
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
            effectuated_at.map(at),
            generation,
            at(now),
            Some(VaultTransferLastOperation {
                id: last_id,
                fingerprint: VaultTransferOperationFingerprint {
                    kind: last_kind,
                    base_generation: generation - 1,
                    resulting_generation: generation,
                    resulting_phase: phase,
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
        VaultTransfer::rehydrate(record, &expected, policy, at(now)).unwrap()
    }

    /// `PromotePending` đã effectuate tại mốc hiệu lực
    /// 161 + 86_400, mốc sự kiện cuối 86_561 (record fixture).
    fn effectuated_promote_pending() -> (Fx, VaultTransfer) {
        let (f, t) = promote_pending();
        let t = rebuild_transfer(
            &t,
            VaultTransferPhase::PromotePending,
            Some(86_561),
            VaultTransferFingerprintKind::EffectuatePromotion {
                actor_device_id: Some(f.destination),
            },
            86_561,
        );
        assert_eq!(t.phase(), VaultTransferPhase::PromotePending);
        assert_eq!(t.promote_effectuated_at(), Some(at(86_561)));
        (f, t)
    }

    /// `Completed` lưu tạm, cleanup còn `Pending` từ confirm,
    /// mốc sự kiện cuối 86_562 (record fixture từ bản đã
    /// effectuate, fingerprint `CompletePromotion`).
    fn completed() -> (Fx, VaultTransfer) {
        let (f, t) = effectuated_promote_pending();
        let t = rebuild_transfer(
            &t,
            VaultTransferPhase::Completed,
            Some(86_561),
            VaultTransferFingerprintKind::CompletePromotion {
                actor_device_id: Some(f.destination),
            },
            86_562,
        );
        assert_eq!(t.phase(), VaultTransferPhase::Completed);
        (f, t)
    }

    fn worker(
        account: AccountId,
        transfer_id: VaultTransferId,
        operation: VaultTransferOperationId,
        channel: VaultTransferChannel,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> VerifiedRelayCleanupWorkerAssertion {
        VerifiedRelayCleanupWorkerAssertion::from_server_verification(
            account,
            transfer_id,
            operation,
            channel,
            observed_at,
            valid_until,
        )
    }

    fn cleanup(
        account: AccountId,
        transfer_id: VaultTransferId,
        operation: VaultTransferOperationId,
        channel: VaultTransferChannel,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> VerifiedRelayCleanupAssertion {
        VerifiedRelayCleanupAssertion::from_server_verification(
            account,
            transfer_id,
            operation,
            channel,
            observed_at,
            valid_until,
        )
    }

    fn fresh_worker(
        f: &Fx,
        operation: VaultTransferOperationId,
        channel: VaultTransferChannel,
        now: i64,
    ) -> VerifiedRelayCleanupWorkerAssertion {
        worker(
            f.account,
            f.transfer_id,
            operation,
            channel,
            at(now),
            at(now + 300),
        )
    }

    fn fresh_cleanup(
        f: &Fx,
        operation: VaultTransferOperationId,
        channel: VaultTransferChannel,
        now: i64,
    ) -> VerifiedRelayCleanupAssertion {
        cleanup(
            f.account,
            f.transfer_id,
            operation,
            channel,
            at(now),
            at(now + 300),
        )
    }

    fn confirm_fresh(
        endpoint: &VaultTransferSystemEndpoint,
        t: &mut VaultTransfer,
        f: &Fx,
        operation: VaultTransferOperationId,
        channel: VaultTransferChannel,
        now: i64,
    ) -> Result<VaultTransferOutcome, VaultTransferEndpointError> {
        endpoint.confirm_relay_cleanup(
            t,
            fresh_worker(f, operation, channel, now),
            fresh_cleanup(f, operation, channel, now),
            &snap_system(f),
            at(now),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn observe_assertion(
        account: AccountId,
        transfer_id: VaultTransferId,
        operation: VaultTransferOperationId,
        channel: VaultTransferChannel,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> VerifiedVaultTransferObserveWorkerAssertion {
        VerifiedVaultTransferObserveWorkerAssertion::from_server_verification(
            account,
            transfer_id,
            operation,
            channel,
            observed_at,
            valid_until,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn fail_assertion(
        account: AccountId,
        transfer_id: VaultTransferId,
        operation: VaultTransferOperationId,
        channel: VaultTransferChannel,
        cause: VaultTransferFailureCause,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> VerifiedVaultTransferFailWorkerAssertion {
        VerifiedVaultTransferFailWorkerAssertion::from_server_verification(
            account,
            transfer_id,
            operation,
            channel,
            cause,
            observed_at,
            valid_until,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn invalidate_assertion(
        account: AccountId,
        transfer_id: VaultTransferId,
        operation: VaultTransferOperationId,
        channel: VaultTransferChannel,
        destination: DeviceId,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> VerifiedVaultTransferInvalidateWorkerAssertion {
        VerifiedVaultTransferInvalidateWorkerAssertion::from_server_verification(
            account,
            transfer_id,
            operation,
            channel,
            destination,
            observed_at,
            valid_until,
        )
    }

    fn fresh_observe(
        f: &Fx,
        operation: VaultTransferOperationId,
        channel: VaultTransferChannel,
        now: i64,
    ) -> VerifiedVaultTransferObserveWorkerAssertion {
        observe_assertion(
            f.account,
            f.transfer_id,
            operation,
            channel,
            at(now),
            at(now + 300),
        )
    }

    fn fresh_fail(
        f: &Fx,
        operation: VaultTransferOperationId,
        channel: VaultTransferChannel,
        cause: VaultTransferFailureCause,
        now: i64,
    ) -> VerifiedVaultTransferFailWorkerAssertion {
        fail_assertion(
            f.account,
            f.transfer_id,
            operation,
            channel,
            cause,
            at(now),
            at(now + 300),
        )
    }

    fn fresh_invalidate(
        f: &Fx,
        operation: VaultTransferOperationId,
        channel: VaultTransferChannel,
        now: i64,
    ) -> VerifiedVaultTransferInvalidateWorkerAssertion {
        invalidate_assertion(
            f.account,
            f.transfer_id,
            operation,
            channel,
            f.destination,
            at(now),
            at(now + 300),
        )
    }

    fn observe_fresh_snap(
        endpoint: &VaultTransferSystemEndpoint,
        t: &mut VaultTransfer,
        f: &Fx,
        operation: VaultTransferOperationId,
        channel: VaultTransferChannel,
        snapshot: &VaultTransferSnapshot,
        now: i64,
    ) -> Result<VaultTransferOutcome, VaultTransferEndpointError> {
        endpoint.observe_time(
            t,
            fresh_observe(f, operation, channel, now),
            snapshot,
            at(now),
        )
    }

    fn observe_fresh(
        endpoint: &VaultTransferSystemEndpoint,
        t: &mut VaultTransfer,
        f: &Fx,
        operation: VaultTransferOperationId,
        channel: VaultTransferChannel,
        now: i64,
    ) -> Result<VaultTransferOutcome, VaultTransferEndpointError> {
        observe_fresh_snap(endpoint, t, f, operation, channel, &snap_system(f), now)
    }

    #[allow(clippy::too_many_arguments)]
    fn fail_fresh_snap(
        endpoint: &VaultTransferSystemEndpoint,
        t: &mut VaultTransfer,
        f: &Fx,
        operation: VaultTransferOperationId,
        channel: VaultTransferChannel,
        cause: VaultTransferFailureCause,
        snapshot: &VaultTransferSnapshot,
        now: i64,
    ) -> Result<VaultTransferOutcome, VaultTransferEndpointError> {
        endpoint.fail(
            t,
            fresh_fail(f, operation, channel, cause, now),
            snapshot,
            at(now),
        )
    }

    fn fail_fresh(
        endpoint: &VaultTransferSystemEndpoint,
        t: &mut VaultTransfer,
        f: &Fx,
        operation: VaultTransferOperationId,
        channel: VaultTransferChannel,
        cause: VaultTransferFailureCause,
        now: i64,
    ) -> Result<VaultTransferOutcome, VaultTransferEndpointError> {
        fail_fresh_snap(
            endpoint,
            t,
            f,
            operation,
            channel,
            cause,
            &snap_system(f),
            now,
        )
    }

    fn invalidate_fresh_snap(
        endpoint: &VaultTransferSystemEndpoint,
        t: &mut VaultTransfer,
        f: &Fx,
        operation: VaultTransferOperationId,
        channel: VaultTransferChannel,
        snapshot: &VaultTransferSnapshot,
        now: i64,
    ) -> Result<VaultTransferOutcome, VaultTransferEndpointError> {
        endpoint.invalidate_destination_revoked(
            t,
            fresh_invalidate(f, operation, channel, now),
            snapshot,
            at(now),
        )
    }

    fn invalidate_fresh(
        endpoint: &VaultTransferSystemEndpoint,
        t: &mut VaultTransfer,
        f: &Fx,
        operation: VaultTransferOperationId,
        channel: VaultTransferChannel,
        now: i64,
    ) -> Result<VaultTransferOutcome, VaultTransferEndpointError> {
        invalidate_fresh_snap(
            endpoint,
            t,
            f,
            operation,
            channel,
            &snap_revoked(f, None),
            now,
        )
    }

    /// Hiệu ứng kết thúc kỳ vọng đúng thứ tự domain: audit,
    /// wipe (nếu có), invalidate + delete relay (nếu cleanup
    /// vào `Pending` tại thao tác này), thông báo.
    fn ending_effects(
        f: &Fx,
        audit: VaultTransferAuditKind,
        notification: VaultTransferNotificationKind,
        cleanup_pending: bool,
        wipe: bool,
    ) -> Vec<VaultTransferEffect> {
        let mut effects = vec![VaultTransferEffect::RecordAudit { kind: audit }];
        if wipe {
            effects.push(VaultTransferEffect::RequireVaultWipeOnDevice {
                device_id: f.destination,
            });
        }
        if cleanup_pending {
            effects.push(VaultTransferEffect::InvalidateRelaySession {
                transfer_id: f.transfer_id,
            });
            effects.push(VaultTransferEffect::DeleteRelayCiphertext {
                transfer_id: f.transfer_id,
            });
        }
        effects.push(VaultTransferEffect::NotifyTransferEvent {
            kind: notification,
            source_device_id: f.source,
            destination_device_id: f.destination,
        });
        effects
    }

    fn state(
        t: &VaultTransfer,
    ) -> (
        VaultTransferPhase,
        RelayCleanupState,
        u64,
        VaultTransferOperationId,
        UnixSeconds,
    ) {
        (
            t.phase(),
            t.relay_cleanup_state(),
            t.generation(),
            t.last_operation().id,
            t.last_event_at(),
        )
    }

    fn assert_generic(error: VaultTransferEndpointError, f: &Fx) {
        assert_eq!(error, VaultTransferEndpointError);
        assert_eq!(error.public_code(), "vault.transfer_not_available");
        assert_eq!(
            error.public_code(),
            duovault_contracts::VAULT_TRANSFER_NOT_AVAILABLE
        );
        assert_eq!(format!("{error:?}"), "VaultTransferEndpointError");
        assert_eq!(format!("{error:#?}"), "VaultTransferEndpointError");
        assert_eq!(error.to_string(), "vault transfer not available");
        for rendered in [format!("{error:?}"), error.to_string()] {
            assert!(!rendered.contains(&f.account.to_string()));
            assert!(!rendered.contains(&f.transfer_id.to_string()));
            assert!(!rendered.contains(&T0.to_string()));
        }
        assert!(std::error::Error::source(&error).is_none());
    }

    fn assert_applied_cleanup(outcome: VaultTransferOutcome) {
        assert_eq!(
            outcome,
            VaultTransferOutcome::Applied {
                effects: vec![VaultTransferEffect::RecordAudit {
                    kind: VaultTransferAuditKind::RelayCleanupConfirmed,
                }],
            }
        );
    }

    #[test]
    fn happy_terminal_pending_to_confirmed_audit_generation_plus_one() {
        let endpoint = VaultTransferSystemEndpoint::new();
        let (f, mut t) = cancelled_pending();
        let generation = t.generation();
        let operation = VaultTransferOperationId::new();
        let outcome = confirm_fresh(
            &endpoint,
            &mut t,
            &f,
            operation,
            VaultTransferChannel::RealtimeRelay,
            200,
        )
        .unwrap();
        assert_applied_cleanup(outcome);
        assert_eq!(t.phase(), VaultTransferPhase::Cancelled);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Confirmed);
        assert_eq!(t.generation(), generation + 1);
        assert_eq!(t.last_operation().id, operation);
    }

    #[test]
    fn happy_received_verified_and_promote_pending_audit_generation_plus_one() {
        let endpoint = VaultTransferSystemEndpoint::new();
        for (f, mut t, phase) in [
            {
                let (f, t) = received_verified();
                (f, t, VaultTransferPhase::ReceivedVerified)
            },
            {
                let (f, t) = promote_pending();
                (f, t, VaultTransferPhase::PromotePending)
            },
        ] {
            let generation = t.generation();
            let outcome = confirm_fresh(
                &endpoint,
                &mut t,
                &f,
                VaultTransferOperationId::new(),
                VaultTransferChannel::StoreAndForward,
                200,
            )
            .unwrap();
            assert_applied_cleanup(outcome);
            assert_eq!(t.phase(), phase);
            assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Confirmed);
            assert_eq!(t.generation(), generation + 1);
        }
    }

    #[test]
    fn inactive_account_cleanup_still_applies_sessionless() {
        // Đường cleanup của domain chấp nhận Inactive: phiên
        // người dùng đã chết/tài khoản không hoạt động không
        // brick dọn dẹp, endpoint không tự siết thêm.
        let endpoint = VaultTransferSystemEndpoint::new();
        let (f, mut t) = cancelled_pending();
        let operation = VaultTransferOperationId::new();
        let snapshot = snap_custom(
            &f,
            f.account,
            AccountState::Inactive,
            AccountRestriction::None,
            None,
            None,
            OtherActiveVaultTransfer::ThisTransfer,
        );
        let outcome = endpoint
            .confirm_relay_cleanup(
                &mut t,
                fresh_worker(&f, operation, VaultTransferChannel::RealtimeRelay, 200),
                fresh_cleanup(&f, operation, VaultTransferChannel::RealtimeRelay, 200),
                &snapshot,
                at(200),
            )
            .unwrap();
        assert_applied_cleanup(outcome);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Confirmed);
    }

    #[test]
    fn actor_some_source_destination_third_rejected_then_fresh_retry_actor_none_succeeds() {
        let endpoint = VaultTransferSystemEndpoint::new();
        let (f, mut t) = cancelled_pending();
        let before = state(&t);
        let operation = VaultTransferOperationId::new();
        for actor in [f.source, f.destination, f.third] {
            let error = endpoint
                .confirm_relay_cleanup(
                    &mut t,
                    fresh_worker(&f, operation, VaultTransferChannel::RealtimeRelay, 200),
                    fresh_cleanup(&f, operation, VaultTransferChannel::RealtimeRelay, 200),
                    &snap(&f, Some(actor)),
                    at(200),
                )
                .unwrap_err();
            assert_generic(error, &f);
            assert_eq!(state(&t), before);
        }
        // Cùng operation_id, hai khẳng định tươi, actor None:
        // operation chưa cháy ở các lượt chối tiền-domain.
        let outcome = confirm_fresh(
            &endpoint,
            &mut t,
            &f,
            operation,
            VaultTransferChannel::RealtimeRelay,
            200,
        )
        .unwrap();
        assert_applied_cleanup(outcome);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Confirmed);
    }

    #[test]
    fn cross_mismatch_each_axis_rejected_generic_state_unchanged() {
        let endpoint = VaultTransferSystemEndpoint::new();
        let (f, mut t) = cancelled_pending();
        let before = state(&t);
        let operation = VaultTransferOperationId::new();
        let other_operation = VaultTransferOperationId::new();
        let other_transfer = VaultTransferId::new();
        let channel = VaultTransferChannel::RealtimeRelay;
        let wrong_channel = VaultTransferChannel::StoreAndForward;
        // (worker, cleanup, snapshot) lệch đúng một trục mỗi ca.
        let cases: Vec<(
            VerifiedRelayCleanupWorkerAssertion,
            VerifiedRelayCleanupAssertion,
            VaultTransferSnapshot,
        )> = vec![
            (
                worker(
                    f.other_account,
                    f.transfer_id,
                    operation,
                    channel,
                    at(200),
                    at(500),
                ),
                fresh_cleanup(&f, operation, channel, 200),
                snap_system(&f),
            ),
            (
                fresh_worker(&f, operation, channel, 200),
                cleanup(
                    f.other_account,
                    f.transfer_id,
                    operation,
                    channel,
                    at(200),
                    at(500),
                ),
                snap_system(&f),
            ),
            (
                worker(
                    f.other_account,
                    f.transfer_id,
                    operation,
                    channel,
                    at(200),
                    at(500),
                ),
                cleanup(
                    f.other_account,
                    f.transfer_id,
                    operation,
                    channel,
                    at(200),
                    at(500),
                ),
                snap_system(&f),
            ),
            (
                fresh_worker(&f, operation, channel, 200),
                fresh_cleanup(&f, operation, channel, 200),
                snap_custom(
                    &f,
                    f.other_account,
                    AccountState::Active,
                    AccountRestriction::None,
                    None,
                    None,
                    OtherActiveVaultTransfer::ThisTransfer,
                ),
            ),
            (
                worker(
                    f.account,
                    other_transfer,
                    operation,
                    channel,
                    at(200),
                    at(500),
                ),
                fresh_cleanup(&f, operation, channel, 200),
                snap_system(&f),
            ),
            (
                fresh_worker(&f, operation, channel, 200),
                cleanup(
                    f.account,
                    other_transfer,
                    operation,
                    channel,
                    at(200),
                    at(500),
                ),
                snap_system(&f),
            ),
            (
                worker(
                    f.account,
                    f.transfer_id,
                    other_operation,
                    channel,
                    at(200),
                    at(500),
                ),
                fresh_cleanup(&f, operation, channel, 200),
                snap_system(&f),
            ),
            (
                fresh_worker(&f, operation, channel, 200),
                cleanup(
                    f.account,
                    f.transfer_id,
                    other_operation,
                    channel,
                    at(200),
                    at(500),
                ),
                snap_system(&f),
            ),
            (
                worker(
                    f.account,
                    f.transfer_id,
                    operation,
                    wrong_channel,
                    at(200),
                    at(500),
                ),
                fresh_cleanup(&f, operation, channel, 200),
                snap_system(&f),
            ),
            (
                fresh_worker(&f, operation, channel, 200),
                cleanup(
                    f.account,
                    f.transfer_id,
                    operation,
                    wrong_channel,
                    at(200),
                    at(500),
                ),
                snap_system(&f),
            ),
            (
                worker(
                    f.account,
                    f.transfer_id,
                    operation,
                    wrong_channel,
                    at(200),
                    at(500),
                ),
                cleanup(
                    f.account,
                    f.transfer_id,
                    operation,
                    wrong_channel,
                    at(200),
                    at(500),
                ),
                snap_system(&f),
            ),
            (
                worker(
                    f.account,
                    f.transfer_id,
                    operation,
                    VaultTransferChannel::Local,
                    at(200),
                    at(500),
                ),
                cleanup(
                    f.account,
                    f.transfer_id,
                    operation,
                    VaultTransferChannel::Local,
                    at(200),
                    at(500),
                ),
                snap_system(&f),
            ),
        ];
        for (worker_assertion, cleanup_assertion, snapshot) in cases {
            let error = endpoint
                .confirm_relay_cleanup(
                    &mut t,
                    worker_assertion,
                    cleanup_assertion,
                    &snapshot,
                    at(200),
                )
                .unwrap_err();
            assert_generic(error, &f);
            assert_eq!(state(&t), before);
        }
        // Không ca lệch nào ghi operation vào aggregate: cùng
        // operation_id với hai khẳng định tươi đúng trục thành công.
        let outcome = confirm_fresh(&endpoint, &mut t, &f, operation, channel, 200).unwrap();
        assert_applied_cleanup(outcome);
    }

    #[test]
    fn worker_window_boundaries_and_overflow_rejected_generic() {
        let endpoint = VaultTransferSystemEndpoint::new();
        let (f, mut t) = cancelled_pending();
        let before = state(&t);
        let operation = VaultTransferOperationId::new();
        let channel = VaultTransferChannel::RealtimeRelay;
        // (observed_at, valid_until, server_now) đều phải chối:
        // cửa sổ 0, cửa sổ 901, cửa sổ âm, observed tương lai,
        // now == valid_until, tràn checked_sub.
        let rejected = [
            (at(200), at(200), at(200)),
            (at(200), at(1_101), at(200)),
            (at(300), at(200), at(200)),
            (at(201), at(501), at(200)),
            (at(100), at(200), at(200)),
            (
                UnixSeconds::new(i64::MIN),
                UnixSeconds::new(i64::MAX),
                at(200),
            ),
            (at(-10_000), at(200), at(200)),
        ];
        for (observed_at, valid_until, now) in rejected {
            let error = endpoint
                .confirm_relay_cleanup(
                    &mut t,
                    worker(
                        f.account,
                        f.transfer_id,
                        operation,
                        channel,
                        observed_at,
                        valid_until,
                    ),
                    fresh_cleanup(&f, operation, channel, 200),
                    &snap_system(&f),
                    now,
                )
                .unwrap_err();
            assert_generic(error, &f);
            assert_eq!(state(&t), before);
        }
        // Biên trên đúng 900 và now == observed_at được chấp nhận.
        let outcome = endpoint
            .confirm_relay_cleanup(
                &mut t,
                worker(
                    f.account,
                    f.transfer_id,
                    operation,
                    channel,
                    at(200),
                    at(1_100),
                ),
                fresh_cleanup(&f, operation, channel, 200),
                &snap_system(&f),
                at(200),
            )
            .unwrap();
        assert_applied_cleanup(outcome);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Confirmed);
    }

    #[test]
    fn worker_observed_before_last_event_rejected_then_fresh_retry_same_operation_applies() {
        // PoC: worker mint ở 120, trước khi cleanup tồn tại
        // (hủy ở 130 đặt cleanup Pending, mốc sự kiện cuối 130);
        // cửa sổ [120, 420) vẫn chứa now 200 và khẳng định dọn
        // relay tươi, nhưng observed_at dưới sàn last_event_at
        // nên chối generic tiền-domain, không đổi trạng thái,
        // operation không cháy.
        let endpoint = VaultTransferSystemEndpoint::new();
        let (f, mut t) = cancelled_pending();
        assert_eq!(t.last_event_at(), at(130));
        let before = state(&t);
        let operation = VaultTransferOperationId::new();
        let channel = VaultTransferChannel::RealtimeRelay;
        let error = endpoint
            .confirm_relay_cleanup(
                &mut t,
                worker(
                    f.account,
                    f.transfer_id,
                    operation,
                    channel,
                    at(120),
                    at(420),
                ),
                fresh_cleanup(&f, operation, channel, 200),
                &snap_system(&f),
                at(200),
            )
            .unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&t), before);
        assert_eq!(t.last_event_at(), at(130));

        // Retry tươi cùng operation_id: thành công, rồi
        // exact-retry tươi cùng operation vẫn AlreadyApplied.
        let outcome = confirm_fresh(&endpoint, &mut t, &f, operation, channel, 200).unwrap();
        assert_applied_cleanup(outcome);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Confirmed);
        let confirmed = state(&t);
        let outcome = confirm_fresh(&endpoint, &mut t, &f, operation, channel, 210).unwrap();
        assert_eq!(outcome, VaultTransferOutcome::AlreadyApplied);
        assert_eq!(state(&t), confirmed);

        // Biên sàn: observed_at đúng bằng last_event_at qua.
        let (f, mut t) = cancelled_pending();
        let operation = VaultTransferOperationId::new();
        let outcome = endpoint
            .confirm_relay_cleanup(
                &mut t,
                worker(
                    f.account,
                    f.transfer_id,
                    operation,
                    channel,
                    at(130),
                    at(430),
                ),
                fresh_cleanup(&f, operation, channel, 200),
                &snap_system(&f),
                at(200),
            )
            .unwrap();
        assert_applied_cleanup(outcome);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Confirmed);
    }

    #[test]
    fn cleanup_assertion_window_enforced_by_domain_generic() {
        // Endpoint không đọc được hai mốc của khẳng định dọn
        // relay; domain kiểm cửa sổ của nó trong lần gọi duy
        // nhất: quá dài 901, quan sát trước mốc sự kiện cuối,
        // now == valid_until đều generic, không đổi trạng thái.
        let endpoint = VaultTransferSystemEndpoint::new();
        let (f, mut t) = cancelled_pending();
        let before = state(&t);
        let operation = VaultTransferOperationId::new();
        let channel = VaultTransferChannel::RealtimeRelay;
        for (observed_at, valid_until) in
            [(at(200), at(1_101)), (at(100), at(400)), (at(50), at(200))]
        {
            let error = endpoint
                .confirm_relay_cleanup(
                    &mut t,
                    fresh_worker(&f, operation, channel, 200),
                    cleanup(
                        f.account,
                        f.transfer_id,
                        operation,
                        channel,
                        observed_at,
                        valid_until,
                    ),
                    &snap_system(&f),
                    at(200),
                )
                .unwrap_err();
            assert_generic(error, &f);
            assert_eq!(state(&t), before);
        }
        let outcome = confirm_fresh(&endpoint, &mut t, &f, operation, channel, 200).unwrap();
        assert_applied_cleanup(outcome);
    }

    #[test]
    fn domain_errors_generic_not_required_phase_restriction_unknown_snapshot_stale() {
        let endpoint = VaultTransferSystemEndpoint::new();
        let channel = VaultTransferChannel::RealtimeRelay;

        // NotRequired ở pha terminal kênh Local: không có gì
        // phải dọn, domain chối generic.
        let f = fx();
        let mut local = create(&f, VaultTransferChannel::Local);
        begin_progress(&mut local, &f, 40);
        local
            .cancel(
                VaultTransferOperationId::new(),
                VaultTransferCancelReason::UserCancelled,
                &snap(&f, Some(f.source)),
                VaultTransferPolicy::cto(),
                at(130),
            )
            .unwrap();
        assert_eq!(local.relay_cleanup_state(), RelayCleanupState::NotRequired);
        let before = state(&local);
        let error = confirm_fresh(
            &endpoint,
            &mut local,
            &f,
            VaultTransferOperationId::new(),
            VaultTransferChannel::Local,
            200,
        )
        .unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&local), before);

        // Pha trước nhận (Paired) cleanup NotRequired: generic.
        let f = fx();
        let mut paired = create(&f, channel);
        let before = state(&paired);
        let error = confirm_fresh(
            &endpoint,
            &mut paired,
            &f,
            VaultTransferOperationId::new(),
            channel,
            200,
        )
        .unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&paired), before);

        // Hạn chế Unknown và ảnh chụp stale tự mâu thuẫn
        // (actor None nhưng actor_trust không Untrusted): domain
        // chối generic. Đồng hồ lùi trước mốc sự kiện cuối bị
        // sàn worker tiền-domain chặn trước domain, cùng generic.
        // Mọi ca operation không cháy, thử lại tươi cùng
        // operation thành công.
        let (f, mut t) = cancelled_pending();
        let before = state(&t);
        let operation = VaultTransferOperationId::new();
        let restriction_unknown = snap_custom(
            &f,
            f.account,
            AccountState::Active,
            AccountRestriction::Unknown,
            None,
            None,
            OtherActiveVaultTransfer::ThisTransfer,
        );
        let stale_snapshot = snap_custom(
            &f,
            f.account,
            AccountState::Active,
            AccountRestriction::None,
            None,
            Some(DeviceTrustState::TrustedPrimary),
            OtherActiveVaultTransfer::ThisTransfer,
        );
        for snapshot in [&restriction_unknown, &stale_snapshot] {
            let error = endpoint
                .confirm_relay_cleanup(
                    &mut t,
                    fresh_worker(&f, operation, channel, 200),
                    fresh_cleanup(&f, operation, channel, 200),
                    snapshot,
                    at(200),
                )
                .unwrap_err();
            assert_generic(error, &f);
            assert_eq!(state(&t), before);
        }
        let error = endpoint
            .confirm_relay_cleanup(
                &mut t,
                worker(
                    f.account,
                    f.transfer_id,
                    operation,
                    channel,
                    at(120),
                    at(420),
                ),
                cleanup(
                    f.account,
                    f.transfer_id,
                    operation,
                    channel,
                    at(120),
                    at(420),
                ),
                &snap_system(&f),
                at(120),
            )
            .unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&t), before);

        let outcome = confirm_fresh(&endpoint, &mut t, &f, operation, channel, 200).unwrap();
        assert_applied_cleanup(outcome);
    }

    #[test]
    fn retry_fresh_already_applied_new_operation_no_change_stale_retry_rejected() {
        let endpoint = VaultTransferSystemEndpoint::new();
        let (f, mut t) = cancelled_pending();
        let channel = VaultTransferChannel::RealtimeRelay;
        let operation = VaultTransferOperationId::new();
        let outcome = confirm_fresh(&endpoint, &mut t, &f, operation, channel, 200).unwrap();
        assert_applied_cleanup(outcome);
        let confirmed = state(&t);

        // Exact-retry bằng khẳng định stale (một trong hai cửa
        // sổ không chứa now) vẫn chối generic, không ack.
        let error = endpoint
            .confirm_relay_cleanup(
                &mut t,
                worker(
                    f.account,
                    f.transfer_id,
                    operation,
                    channel,
                    at(200),
                    at(500),
                ),
                fresh_cleanup(&f, operation, channel, 600),
                &snap_system(&f),
                at(600),
            )
            .unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&t), confirmed);
        let error = endpoint
            .confirm_relay_cleanup(
                &mut t,
                fresh_worker(&f, operation, channel, 600),
                cleanup(
                    f.account,
                    f.transfer_id,
                    operation,
                    channel,
                    at(200),
                    at(500),
                ),
                &snap_system(&f),
                at(600),
            )
            .unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&t), confirmed);

        // Exact-retry hai khẳng định tươi: AlreadyApplied,
        // không hiệu ứng, generation/thao tác cuối không đổi.
        let outcome = confirm_fresh(&endpoint, &mut t, &f, operation, channel, 210).unwrap();
        assert_eq!(outcome, VaultTransferOutcome::AlreadyApplied);
        assert_eq!(state(&t), confirmed);

        // Thao tác mới khi đã Confirmed: NoChange không ghi,
        // thao tác cuối vẫn là operation gốc nên exact-retry
        // gốc sau đó vẫn AlreadyApplied.
        let outcome = confirm_fresh(
            &endpoint,
            &mut t,
            &f,
            VaultTransferOperationId::new(),
            channel,
            220,
        )
        .unwrap();
        assert_eq!(outcome, VaultTransferOutcome::NoChange);
        assert_eq!(state(&t), confirmed);
        let outcome = confirm_fresh(&endpoint, &mut t, &f, operation, channel, 230).unwrap();
        assert_eq!(outcome, VaultTransferOutcome::AlreadyApplied);
        assert_eq!(state(&t), confirmed);

        // Retry gốc với actor Some hoặc kênh lệch: generic,
        // không ack AlreadyApplied.
        let error = endpoint
            .confirm_relay_cleanup(
                &mut t,
                fresh_worker(&f, operation, channel, 240),
                fresh_cleanup(&f, operation, channel, 240),
                &snap(&f, Some(f.source)),
                at(240),
            )
            .unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&t), confirmed);
        let error = confirm_fresh(
            &endpoint,
            &mut t,
            &f,
            operation,
            VaultTransferChannel::StoreAndForward,
            240,
        )
        .unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&t), confirmed);
    }

    #[test]
    fn observe_expires_each_phase_wipe_and_promote_pending_after_deadline() {
        let endpoint = VaultTransferSystemEndpoint::new();
        // (fixture, kênh, mốc hết hạn governing, cleanup vào
        // Pending tại observe, wipe đích). Tạo tại 100: hạn ghép
        // cặp 1_000, hạn relay realtime 86_500, retention lưu
        // tạm 130 + 604_800, received deadline 160 + 604_800;
        // PromotePending chỉ sau received deadline mới hết hạn.
        let cases: Vec<(Fx, VaultTransfer, VaultTransferChannel, i64, bool, bool)> = vec![
            {
                let f = fx();
                let t = create(&f, VaultTransferChannel::Local);
                (f, t, VaultTransferChannel::Local, 1_000, false, false)
            },
            {
                let (f, t) = transferring(VaultTransferChannel::RealtimeRelay, 40);
                (
                    f,
                    t,
                    VaultTransferChannel::RealtimeRelay,
                    86_500,
                    true,
                    false,
                )
            },
            {
                let (f, t) = transferring(VaultTransferChannel::StoreAndForward, 40);
                (
                    f,
                    t,
                    VaultTransferChannel::StoreAndForward,
                    86_500,
                    true,
                    false,
                )
            },
            {
                let (f, t) = stored_on_relay();
                (
                    f,
                    t,
                    VaultTransferChannel::StoreAndForward,
                    604_930,
                    true,
                    false,
                )
            },
            {
                let (f, t) = receiving();
                (
                    f,
                    t,
                    VaultTransferChannel::StoreAndForward,
                    604_930,
                    true,
                    false,
                )
            },
            {
                // Cleanup đã Pending từ confirm: không phát lại
                // hiệu ứng xóa, wipe đích.
                let (f, t) = received_verified();
                (
                    f,
                    t,
                    VaultTransferChannel::StoreAndForward,
                    604_960,
                    false,
                    true,
                )
            },
            {
                let (f, t) = promote_pending();
                (
                    f,
                    t,
                    VaultTransferChannel::StoreAndForward,
                    604_961,
                    false,
                    true,
                )
            },
        ];
        for (f, mut t, channel, deadline, cleanup_pending, wipe) in cases {
            let generation = t.generation();
            let operation = VaultTransferOperationId::new();
            let outcome =
                observe_fresh(&endpoint, &mut t, &f, operation, channel, deadline).unwrap();
            assert_eq!(
                outcome,
                VaultTransferOutcome::Applied {
                    effects: ending_effects(
                        &f,
                        VaultTransferAuditKind::Expired,
                        VaultTransferNotificationKind::Expired,
                        cleanup_pending,
                        wipe,
                    ),
                }
            );
            assert_eq!(t.phase(), VaultTransferPhase::Expired);
            assert_eq!(t.generation(), generation + 1);
            assert_eq!(t.last_operation().id, operation);
            assert_eq!(t.last_event_at(), at(deadline));
            if cleanup_pending {
                assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
            }
        }
    }

    #[test]
    fn fail_each_cause_pre_received_phases_applies() {
        let endpoint = VaultTransferSystemEndpoint::new();
        for cause in [
            VaultTransferFailureCause::IntegrityMismatch,
            VaultTransferFailureCause::DestinationStorageInsufficient,
            VaultTransferFailureCause::ChannelUnavailable,
        ] {
            let (f, mut t) = transferring(VaultTransferChannel::RealtimeRelay, 40);
            let generation = t.generation();
            let operation = VaultTransferOperationId::new();
            let outcome = fail_fresh(
                &endpoint,
                &mut t,
                &f,
                operation,
                VaultTransferChannel::RealtimeRelay,
                cause,
                200,
            )
            .unwrap();
            assert_eq!(
                outcome,
                VaultTransferOutcome::Applied {
                    effects: ending_effects(
                        &f,
                        VaultTransferAuditKind::Failed { cause },
                        VaultTransferNotificationKind::Failed { cause },
                        true,
                        false,
                    ),
                }
            );
            assert_eq!(t.phase(), VaultTransferPhase::Failed);
            assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
            assert_eq!(t.generation(), generation + 1);
            assert_eq!(t.last_operation().id, operation);
        }
        // Các pha tiền-nhận còn lại cũng ghi được: Paired kênh
        // Local không cleanup, StoredOnRelay/Receiving cleanup
        // vào Pending, không wipe (đích chưa có két toàn vẹn).
        let cause = VaultTransferFailureCause::ChannelUnavailable;
        let cases: Vec<(Fx, VaultTransfer, VaultTransferChannel, bool)> = vec![
            {
                let f = fx();
                let t = create(&f, VaultTransferChannel::Local);
                (f, t, VaultTransferChannel::Local, false)
            },
            {
                let (f, t) = stored_on_relay();
                (f, t, VaultTransferChannel::StoreAndForward, true)
            },
            {
                let (f, t) = receiving();
                (f, t, VaultTransferChannel::StoreAndForward, true)
            },
        ];
        for (f, mut t, channel, cleanup_pending) in cases {
            let outcome = fail_fresh(
                &endpoint,
                &mut t,
                &f,
                VaultTransferOperationId::new(),
                channel,
                cause,
                200,
            )
            .unwrap();
            assert_eq!(
                outcome,
                VaultTransferOutcome::Applied {
                    effects: ending_effects(
                        &f,
                        VaultTransferAuditKind::Failed { cause },
                        VaultTransferNotificationKind::Failed { cause },
                        cleanup_pending,
                        false,
                    ),
                }
            );
            assert_eq!(t.phase(), VaultTransferPhase::Failed);
        }
    }

    #[test]
    fn invalidate_transferring_promote_pending_and_effectuated_wipe_received_active() {
        let endpoint = VaultTransferSystemEndpoint::new();
        // Transferring relay đã gửi byte: cleanup vào Pending,
        // không wipe.
        let (f, mut t) = transferring(VaultTransferChannel::RealtimeRelay, 40);
        let generation = t.generation();
        let operation = VaultTransferOperationId::new();
        let outcome = invalidate_fresh(
            &endpoint,
            &mut t,
            &f,
            operation,
            VaultTransferChannel::RealtimeRelay,
            200,
        )
        .unwrap();
        assert_eq!(
            outcome,
            VaultTransferOutcome::Applied {
                effects: ending_effects(
                    &f,
                    VaultTransferAuditKind::InvalidatedDestinationRevoked,
                    VaultTransferNotificationKind::InvalidatedDestinationRevoked,
                    true,
                    false,
                ),
            }
        );
        assert_eq!(t.phase(), VaultTransferPhase::Invalidated);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
        assert_eq!(t.generation(), generation + 1);
        assert_eq!(t.last_operation().id, operation);

        // ReceivedVerified/PromotePending (kể cả đã effectuate):
        // wipe đích, cleanup đã Pending từ confirm không phát
        // lại hiệu ứng xóa.
        for (f, mut t, now) in [
            {
                let (f, t) = received_verified();
                (f, t, 200)
            },
            {
                let (f, t) = promote_pending();
                (f, t, 200)
            },
            {
                let (f, t) = effectuated_promote_pending();
                (f, t, 86_600)
            },
        ] {
            let generation = t.generation();
            let outcome = invalidate_fresh(
                &endpoint,
                &mut t,
                &f,
                VaultTransferOperationId::new(),
                VaultTransferChannel::StoreAndForward,
                now,
            )
            .unwrap();
            assert_eq!(
                outcome,
                VaultTransferOutcome::Applied {
                    effects: ending_effects(
                        &f,
                        VaultTransferAuditKind::InvalidatedDestinationRevoked,
                        VaultTransferNotificationKind::InvalidatedDestinationRevoked,
                        false,
                        true,
                    ),
                }
            );
            assert_eq!(t.phase(), VaultTransferPhase::Invalidated);
            assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
            assert_eq!(t.generation(), generation + 1);
        }
    }

    #[test]
    fn observe_no_change_before_deadline_at_promote_deadline_terminal_operation_reusable() {
        let endpoint = VaultTransferSystemEndpoint::new();

        // Trước hạn ghép cặp: NoChange không ghi, cùng
        // operation_id quan sát tại hạn hết hạn thật (không bị
        // tiêu hao bởi NoChange).
        let f = fx();
        let mut t = create(&f, VaultTransferChannel::Local);
        let before = state(&t);
        let operation = VaultTransferOperationId::new();
        let outcome = observe_fresh(
            &endpoint,
            &mut t,
            &f,
            operation,
            VaultTransferChannel::Local,
            999,
        )
        .unwrap();
        assert_eq!(outcome, VaultTransferOutcome::NoChange);
        assert_eq!(state(&t), before);
        let outcome = observe_fresh(
            &endpoint,
            &mut t,
            &f,
            operation,
            VaultTransferChannel::Local,
            1_000,
        )
        .unwrap();
        assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));
        assert_eq!(t.phase(), VaultTransferPhase::Expired);
        assert_eq!(t.last_operation().id, operation);

        // PromotePending tại đúng received deadline: NoChange
        // (còn effectuate được), cùng operation sau deadline
        // hết hạn kèm wipe.
        let (f, mut t) = promote_pending();
        let before = state(&t);
        let operation = VaultTransferOperationId::new();
        let outcome = observe_fresh(
            &endpoint,
            &mut t,
            &f,
            operation,
            VaultTransferChannel::StoreAndForward,
            604_960,
        )
        .unwrap();
        assert_eq!(outcome, VaultTransferOutcome::NoChange);
        assert_eq!(state(&t), before);
        let outcome = observe_fresh(
            &endpoint,
            &mut t,
            &f,
            operation,
            VaultTransferChannel::StoreAndForward,
            604_961,
        )
        .unwrap();
        assert_eq!(
            outcome,
            VaultTransferOutcome::Applied {
                effects: ending_effects(
                    &f,
                    VaultTransferAuditKind::Expired,
                    VaultTransferNotificationKind::Expired,
                    false,
                    true,
                ),
            }
        );
        assert_eq!(t.phase(), VaultTransferPhase::Expired);

        // Đã effectuate sau received deadline: NoChange không
        // ghi, cùng operation dùng lại cho invalidate thành
        // công (operation chưa bị tiêu hao).
        let (f, mut t) = effectuated_promote_pending();
        let before = state(&t);
        let operation = VaultTransferOperationId::new();
        let outcome = observe_fresh(
            &endpoint,
            &mut t,
            &f,
            operation,
            VaultTransferChannel::StoreAndForward,
            604_961,
        )
        .unwrap();
        assert_eq!(outcome, VaultTransferOutcome::NoChange);
        assert_eq!(state(&t), before);
        let outcome = invalidate_fresh(
            &endpoint,
            &mut t,
            &f,
            operation,
            VaultTransferChannel::StoreAndForward,
            604_962,
        )
        .unwrap();
        assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));
        assert_eq!(t.phase(), VaultTransferPhase::Invalidated);
        assert_eq!(t.last_operation().id, operation);

        // Pha terminal: NoChange không ghi, cùng operation dùng
        // lại cho confirm cleanup thành công.
        let (f, mut t) = cancelled_pending();
        let before = state(&t);
        let operation = VaultTransferOperationId::new();
        let outcome = observe_fresh(
            &endpoint,
            &mut t,
            &f,
            operation,
            VaultTransferChannel::RealtimeRelay,
            200,
        )
        .unwrap();
        assert_eq!(outcome, VaultTransferOutcome::NoChange);
        assert_eq!(state(&t), before);
        let outcome = confirm_fresh(
            &endpoint,
            &mut t,
            &f,
            operation,
            VaultTransferChannel::RealtimeRelay,
            210,
        )
        .unwrap();
        assert_applied_cleanup(outcome);
        assert_eq!(t.last_operation().id, operation);
    }

    #[test]
    fn actor_some_source_destination_third_rejected_all_three_then_fresh_none_same_operation() {
        let endpoint = VaultTransferSystemEndpoint::new();
        let cause = VaultTransferFailureCause::ChannelUnavailable;

        // Observe hết hạn: actor Some nguồn/đích/thứ ba đều
        // chối tiền-domain (domain tự chấp nhận nguồn/đích),
        // trạng thái không đổi, operation không cháy.
        let f = fx();
        let mut t = create(&f, VaultTransferChannel::Local);
        let before = state(&t);
        let operation = VaultTransferOperationId::new();
        for actor in [f.source, f.destination, f.third] {
            let error = observe_fresh_snap(
                &endpoint,
                &mut t,
                &f,
                operation,
                VaultTransferChannel::Local,
                &snap(&f, Some(actor)),
                1_000,
            )
            .unwrap_err();
            assert_generic(error, &f);
            assert_eq!(state(&t), before);
        }
        let outcome = observe_fresh(
            &endpoint,
            &mut t,
            &f,
            operation,
            VaultTransferChannel::Local,
            1_000,
        )
        .unwrap();
        assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));
        assert_eq!(t.phase(), VaultTransferPhase::Expired);

        // Fail.
        let (f, mut t) = transferring(VaultTransferChannel::RealtimeRelay, 40);
        let before = state(&t);
        let operation = VaultTransferOperationId::new();
        for actor in [f.source, f.destination, f.third] {
            let error = fail_fresh_snap(
                &endpoint,
                &mut t,
                &f,
                operation,
                VaultTransferChannel::RealtimeRelay,
                cause,
                &snap(&f, Some(actor)),
                200,
            )
            .unwrap_err();
            assert_generic(error, &f);
            assert_eq!(state(&t), before);
        }
        let outcome = fail_fresh(
            &endpoint,
            &mut t,
            &f,
            operation,
            VaultTransferChannel::RealtimeRelay,
            cause,
            200,
        )
        .unwrap();
        assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));
        assert_eq!(t.phase(), VaultTransferPhase::Failed);

        // Invalidate (ảnh chụp đích Revoked, actor Some).
        let (f, mut t) = transferring(VaultTransferChannel::RealtimeRelay, 40);
        let before = state(&t);
        let operation = VaultTransferOperationId::new();
        for actor in [f.source, f.destination, f.third] {
            let error = invalidate_fresh_snap(
                &endpoint,
                &mut t,
                &f,
                operation,
                VaultTransferChannel::RealtimeRelay,
                &snap_revoked(&f, Some(actor)),
                200,
            )
            .unwrap_err();
            assert_generic(error, &f);
            assert_eq!(state(&t), before);
        }
        let outcome = invalidate_fresh(
            &endpoint,
            &mut t,
            &f,
            operation,
            VaultTransferChannel::RealtimeRelay,
            200,
        )
        .unwrap();
        assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));
        assert_eq!(t.phase(), VaultTransferPhase::Invalidated);
    }

    #[test]
    fn cross_mismatch_each_axis_rejected_all_three_state_unchanged() {
        let endpoint = VaultTransferSystemEndpoint::new();
        let cause = VaultTransferFailureCause::IntegrityMismatch;
        let other_transfer = VaultTransferId::new();
        let channel = VaultTransferChannel::RealtimeRelay;
        let wrong_channel = VaultTransferChannel::StoreAndForward;

        // Observe: tài khoản khẳng định lệch, tài khoản ảnh
        // chụp lệch, cả hai cùng lệch, chuyển lệch, kênh lệch.
        let (f, mut t) = transferring(channel, 40);
        let before = state(&t);
        let operation = VaultTransferOperationId::new();
        let other_account_snapshot = snap_custom(
            &f,
            f.other_account,
            AccountState::Active,
            AccountRestriction::None,
            None,
            None,
            OtherActiveVaultTransfer::ThisTransfer,
        );
        for (assertion, snapshot) in [
            (
                observe_assertion(
                    f.other_account,
                    f.transfer_id,
                    operation,
                    channel,
                    at(86_500),
                    at(86_800),
                ),
                snap_system(&f),
            ),
            (
                fresh_observe(&f, operation, channel, 86_500),
                other_account_snapshot,
            ),
            (
                observe_assertion(
                    f.other_account,
                    f.transfer_id,
                    operation,
                    channel,
                    at(86_500),
                    at(86_800),
                ),
                snap_custom(
                    &f,
                    f.other_account,
                    AccountState::Active,
                    AccountRestriction::None,
                    None,
                    None,
                    OtherActiveVaultTransfer::ThisTransfer,
                ),
            ),
            (
                observe_assertion(
                    f.account,
                    other_transfer,
                    operation,
                    channel,
                    at(86_500),
                    at(86_800),
                ),
                snap_system(&f),
            ),
            (
                observe_assertion(
                    f.account,
                    f.transfer_id,
                    operation,
                    wrong_channel,
                    at(86_500),
                    at(86_800),
                ),
                snap_system(&f),
            ),
        ] {
            let error = endpoint
                .observe_time(&mut t, assertion, &snapshot, at(86_500))
                .unwrap_err();
            assert_generic(error, &f);
            assert_eq!(state(&t), before);
        }
        let outcome = observe_fresh(&endpoint, &mut t, &f, operation, channel, 86_500).unwrap();
        assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));
        assert_eq!(t.phase(), VaultTransferPhase::Expired);

        // Fail: cùng các trục.
        let (f, mut t) = transferring(channel, 40);
        let before = state(&t);
        let operation = VaultTransferOperationId::new();
        for (assertion, snapshot) in [
            (
                fail_assertion(
                    f.other_account,
                    f.transfer_id,
                    operation,
                    channel,
                    cause,
                    at(200),
                    at(500),
                ),
                snap_system(&f),
            ),
            (
                fresh_fail(&f, operation, channel, cause, 200),
                snap_custom(
                    &f,
                    f.other_account,
                    AccountState::Active,
                    AccountRestriction::None,
                    None,
                    None,
                    OtherActiveVaultTransfer::ThisTransfer,
                ),
            ),
            (
                fail_assertion(
                    f.account,
                    other_transfer,
                    operation,
                    channel,
                    cause,
                    at(200),
                    at(500),
                ),
                snap_system(&f),
            ),
            (
                fail_assertion(
                    f.account,
                    f.transfer_id,
                    operation,
                    wrong_channel,
                    cause,
                    at(200),
                    at(500),
                ),
                snap_system(&f),
            ),
        ] {
            let error = endpoint
                .fail(&mut t, assertion, &snapshot, at(200))
                .unwrap_err();
            assert_generic(error, &f);
            assert_eq!(state(&t), before);
        }
        let outcome = fail_fresh(&endpoint, &mut t, &f, operation, channel, cause, 200).unwrap();
        assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));
        assert_eq!(t.phase(), VaultTransferPhase::Failed);

        // Invalidate: cùng các trục + máy đích khẳng định lệch
        // (nguồn/thứ ba thay đích thật).
        let (f, mut t) = transferring(channel, 40);
        let before = state(&t);
        let operation = VaultTransferOperationId::new();
        // Ảnh chụp tài khoản lệch mang đúng trục Revoked của
        // đích để chỉ lệch đúng trục tài khoản.
        let revoked_other_account = VaultTransferSnapshot::new(
            f.other_account,
            AccountState::Active,
            AccountRestriction::None,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::Revoked,
            None,
            DeviceTrustState::Untrusted,
            OtherActiveVaultTransfer::ThisTransfer,
        );
        for (assertion, snapshot) in [
            (
                invalidate_assertion(
                    f.other_account,
                    f.transfer_id,
                    operation,
                    channel,
                    f.destination,
                    at(200),
                    at(500),
                ),
                snap_revoked(&f, None),
            ),
            (
                fresh_invalidate(&f, operation, channel, 200),
                revoked_other_account,
            ),
            (
                invalidate_assertion(
                    f.account,
                    other_transfer,
                    operation,
                    channel,
                    f.destination,
                    at(200),
                    at(500),
                ),
                snap_revoked(&f, None),
            ),
            (
                invalidate_assertion(
                    f.account,
                    f.transfer_id,
                    operation,
                    wrong_channel,
                    f.destination,
                    at(200),
                    at(500),
                ),
                snap_revoked(&f, None),
            ),
            (
                invalidate_assertion(
                    f.account,
                    f.transfer_id,
                    operation,
                    channel,
                    f.source,
                    at(200),
                    at(500),
                ),
                snap_revoked(&f, None),
            ),
            (
                invalidate_assertion(
                    f.account,
                    f.transfer_id,
                    operation,
                    channel,
                    f.third,
                    at(200),
                    at(500),
                ),
                snap_revoked(&f, None),
            ),
        ] {
            let error = endpoint
                .invalidate_destination_revoked(&mut t, assertion, &snapshot, at(200))
                .unwrap_err();
            assert_generic(error, &f);
            assert_eq!(state(&t), before);
        }
        let outcome = invalidate_fresh(&endpoint, &mut t, &f, operation, channel, 200).unwrap();
        assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));
        assert_eq!(t.phase(), VaultTransferPhase::Invalidated);
    }

    #[test]
    fn worker_window_boundaries_rejected_all_three_then_900_window_applies() {
        let endpoint = VaultTransferSystemEndpoint::new();
        let cause = VaultTransferFailureCause::ChannelUnavailable;
        let channel = VaultTransferChannel::RealtimeRelay;
        // Transferring mốc sự kiện cuối 120, now 200: cửa sổ 0,
        // âm, 901, tràn checked, observed tương lai,
        // now == valid_until, observed trước last_event_at.
        let rejected: [(UnixSeconds, UnixSeconds); 7] = [
            (at(200), at(200)),
            (at(300), at(200)),
            (at(200), at(1_101)),
            (UnixSeconds::new(i64::MIN), UnixSeconds::new(i64::MAX)),
            (at(201), at(501)),
            (at(150), at(200)),
            (at(119), at(419)),
        ];

        let (f, mut t) = transferring(channel, 40);
        let before = state(&t);
        let operation = VaultTransferOperationId::new();
        for (observed_at, valid_until) in rejected {
            let error = endpoint
                .observe_time(
                    &mut t,
                    observe_assertion(
                        f.account,
                        f.transfer_id,
                        operation,
                        channel,
                        observed_at,
                        valid_until,
                    ),
                    &snap_system(&f),
                    at(200),
                )
                .unwrap_err();
            assert_generic(error, &f);
            assert_eq!(state(&t), before);
        }
        // Biên trên đúng 900, now == observed_at: qua tiền-domain
        // (trước hạn relay nên NoChange, operation không cháy),
        // rồi cùng operation hết hạn tại hạn relay.
        let outcome = endpoint
            .observe_time(
                &mut t,
                observe_assertion(
                    f.account,
                    f.transfer_id,
                    operation,
                    channel,
                    at(200),
                    at(1_100),
                ),
                &snap_system(&f),
                at(200),
            )
            .unwrap();
        assert_eq!(outcome, VaultTransferOutcome::NoChange);
        assert_eq!(state(&t), before);
        let outcome = observe_fresh(&endpoint, &mut t, &f, operation, channel, 86_500).unwrap();
        assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));

        let (f, mut t) = transferring(channel, 40);
        let before = state(&t);
        let operation = VaultTransferOperationId::new();
        for (observed_at, valid_until) in rejected {
            let error = endpoint
                .fail(
                    &mut t,
                    fail_assertion(
                        f.account,
                        f.transfer_id,
                        operation,
                        channel,
                        cause,
                        observed_at,
                        valid_until,
                    ),
                    &snap_system(&f),
                    at(200),
                )
                .unwrap_err();
            assert_generic(error, &f);
            assert_eq!(state(&t), before);
        }
        let outcome = endpoint
            .fail(
                &mut t,
                fail_assertion(
                    f.account,
                    f.transfer_id,
                    operation,
                    channel,
                    cause,
                    at(200),
                    at(1_100),
                ),
                &snap_system(&f),
                at(200),
            )
            .unwrap();
        assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));
        assert_eq!(t.phase(), VaultTransferPhase::Failed);

        let (f, mut t) = transferring(channel, 40);
        let before = state(&t);
        let operation = VaultTransferOperationId::new();
        for (observed_at, valid_until) in rejected {
            let error = endpoint
                .invalidate_destination_revoked(
                    &mut t,
                    invalidate_assertion(
                        f.account,
                        f.transfer_id,
                        operation,
                        channel,
                        f.destination,
                        observed_at,
                        valid_until,
                    ),
                    &snap_revoked(&f, None),
                    at(200),
                )
                .unwrap_err();
            assert_generic(error, &f);
            assert_eq!(state(&t), before);
        }
        let outcome = endpoint
            .invalidate_destination_revoked(
                &mut t,
                invalidate_assertion(
                    f.account,
                    f.transfer_id,
                    operation,
                    channel,
                    f.destination,
                    at(200),
                    at(1_100),
                ),
                &snap_revoked(&f, None),
                at(200),
            )
            .unwrap();
        assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));
        assert_eq!(t.phase(), VaultTransferPhase::Invalidated);
    }

    #[test]
    fn domain_errors_generic_fail_received_invalidate_not_revoked_primary_wrong_stale_unknown_clock()
     {
        let endpoint = VaultTransferSystemEndpoint::new();
        let cause = VaultTransferFailureCause::IntegrityMismatch;

        // Fail ở pha đã nhận toàn vẹn/terminal: domain generic,
        // trạng thái không đổi, operation không cháy (dùng lại
        // cho invalidate cùng aggregate thành công).
        for (f, mut t, channel, now) in [
            {
                let (f, t) = received_verified();
                (f, t, VaultTransferChannel::StoreAndForward, 200)
            },
            {
                let (f, t) = promote_pending();
                (f, t, VaultTransferChannel::StoreAndForward, 200)
            },
            {
                let (f, t) = cancelled_pending();
                (f, t, VaultTransferChannel::RealtimeRelay, 200)
            },
        ] {
            let before = state(&t);
            let operation = VaultTransferOperationId::new();
            let error =
                fail_fresh(&endpoint, &mut t, &f, operation, channel, cause, now).unwrap_err();
            assert_generic(error, &f);
            assert_eq!(state(&t), before);
            if t.phase() == VaultTransferPhase::ReceivedVerified
                || t.phase() == VaultTransferPhase::PromotePending
            {
                let outcome =
                    invalidate_fresh(&endpoint, &mut t, &f, operation, channel, now).unwrap();
                assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));
                assert_eq!(t.phase(), VaultTransferPhase::Invalidated);
            }
        }

        // Invalidate khi đích chưa Revoked (mọi trục tin cậy
        // khác) hoặc con trỏ máy chính không phải máy nguồn:
        // domain generic, operation không cháy.
        let (f, mut t) = transferring(VaultTransferChannel::RealtimeRelay, 40);
        let before = state(&t);
        let operation = VaultTransferOperationId::new();
        let channel = VaultTransferChannel::RealtimeRelay;
        let mut snapshots = vec![
            snap_system(&f),
            snap_full(
                &f,
                f.source,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::Untrusted,
                None,
                DeviceTrustState::Untrusted,
                AccountState::Active,
                AccountRestriction::None,
            ),
            snap_full(
                &f,
                f.source,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::Unknown,
                None,
                DeviceTrustState::Untrusted,
                AccountState::Active,
                AccountRestriction::None,
            ),
            snap_full(
                &f,
                f.source,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedPrimary,
                None,
                DeviceTrustState::Untrusted,
                AccountState::Active,
                AccountRestriction::None,
            ),
            // Đích Revoked nhưng con trỏ đã là máy đích/thứ ba.
            snap_full(
                &f,
                f.destination,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::Revoked,
                None,
                DeviceTrustState::Untrusted,
                AccountState::Active,
                AccountRestriction::None,
            ),
            snap_full(
                &f,
                f.third,
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::Revoked,
                None,
                DeviceTrustState::Untrusted,
                AccountState::Active,
                AccountRestriction::None,
            ),
        ];
        for snapshot in snapshots.drain(..) {
            let error =
                invalidate_fresh_snap(&endpoint, &mut t, &f, operation, channel, &snapshot, 200)
                    .unwrap_err();
            assert_generic(error, &f);
            assert_eq!(state(&t), before);
        }
        let outcome = invalidate_fresh(&endpoint, &mut t, &f, operation, channel, 200).unwrap();
        assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));

        // Ảnh chụp stale tự mâu thuẫn (actor None nhưng
        // actor_trust không Untrusted), Unknown trạng thái/hạn
        // chế, đồng hồ lùi trước mốc sự kiện cuối: generic cả
        // ba thao tác, trạng thái không đổi. Đồng hồ lùi bị sàn
        // observed_at tiền-domain chặn trước domain (cùng
        // generic, không phân biệt được từ ngoài).
        let stale = |f: &Fx| {
            snap_custom(
                f,
                f.account,
                AccountState::Active,
                AccountRestriction::None,
                None,
                Some(DeviceTrustState::TrustedPrimary),
                OtherActiveVaultTransfer::ThisTransfer,
            )
        };
        let unknown_state = |f: &Fx| {
            snap_system_state_restriction(f, AccountState::Unknown, AccountRestriction::None)
        };
        let unknown_restriction = |f: &Fx| {
            snap_system_state_restriction(f, AccountState::Active, AccountRestriction::Unknown)
        };

        let (f, mut t) = transferring(channel, 40);
        let before = state(&t);
        let operation = VaultTransferOperationId::new();
        for snapshot in [stale(&f), unknown_state(&f), unknown_restriction(&f)] {
            let error =
                observe_fresh_snap(&endpoint, &mut t, &f, operation, channel, &snapshot, 86_500)
                    .unwrap_err();
            assert_generic(error, &f);
            assert_eq!(state(&t), before);
        }
        // Đồng hồ lùi: now 119 < last_event_at 120.
        let error = endpoint
            .observe_time(
                &mut t,
                observe_assertion(
                    f.account,
                    f.transfer_id,
                    operation,
                    channel,
                    at(120),
                    at(420),
                ),
                &snap_system(&f),
                at(119),
            )
            .unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&t), before);
        let outcome = observe_fresh(&endpoint, &mut t, &f, operation, channel, 86_500).unwrap();
        assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));

        let (f, mut t) = transferring(channel, 40);
        let before = state(&t);
        let operation = VaultTransferOperationId::new();
        for snapshot in [stale(&f), unknown_state(&f), unknown_restriction(&f)] {
            let error = fail_fresh_snap(
                &endpoint, &mut t, &f, operation, channel, cause, &snapshot, 200,
            )
            .unwrap_err();
            assert_generic(error, &f);
            assert_eq!(state(&t), before);
        }
        let error = endpoint
            .fail(
                &mut t,
                fail_assertion(
                    f.account,
                    f.transfer_id,
                    operation,
                    channel,
                    cause,
                    at(120),
                    at(420),
                ),
                &snap_system(&f),
                at(119),
            )
            .unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&t), before);
        let outcome = fail_fresh(&endpoint, &mut t, &f, operation, channel, cause, 200).unwrap();
        assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));

        let (f, mut t) = transferring(channel, 40);
        let before = state(&t);
        let operation = VaultTransferOperationId::new();
        let stale_revoked = snap_full(
            &f,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::Revoked,
            None,
            DeviceTrustState::TrustedPrimary,
            AccountState::Active,
            AccountRestriction::None,
        );
        for snapshot in [
            stale_revoked,
            snap_revoked_state_restriction(&f, AccountState::Unknown, AccountRestriction::None),
            snap_revoked_state_restriction(&f, AccountState::Active, AccountRestriction::Unknown),
        ] {
            let error =
                invalidate_fresh_snap(&endpoint, &mut t, &f, operation, channel, &snapshot, 200)
                    .unwrap_err();
            assert_generic(error, &f);
            assert_eq!(state(&t), before);
        }
        let error = endpoint
            .invalidate_destination_revoked(
                &mut t,
                invalidate_assertion(
                    f.account,
                    f.transfer_id,
                    operation,
                    channel,
                    f.destination,
                    at(120),
                    at(420),
                ),
                &snap_revoked(&f, None),
                at(119),
            )
            .unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&t), before);
        let outcome = invalidate_fresh(&endpoint, &mut t, &f, operation, channel, 200).unwrap();
        assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));
    }

    #[test]
    fn inactive_pending_email_and_locked_cleanup_path_applies_all_three() {
        let endpoint = VaultTransferSystemEndpoint::new();
        let cause = VaultTransferFailureCause::DestinationStorageInsufficient;
        let channel = VaultTransferChannel::RealtimeRelay;
        // Đường thẩm quyền cleanup của domain: Inactive, chờ đổi
        // email mất email cũ và khóa phòng thủ Locked (kể cả khóa
        // đồng thời đang chờ đổi email) vẫn chạy cả ba thao tác
        // hệ thống. Initiator Unknown không phải restriction
        // Unknown fail-closed: trục khởi tạo không chặn cleanup.
        for (state, restriction) in [
            (AccountState::Inactive, AccountRestriction::None),
            (
                AccountState::Active,
                AccountRestriction::PendingEmailChangeWithoutOldEmail {
                    initiator: RestrictionInitiator::Unknown,
                },
            ),
            (
                AccountState::Active,
                AccountRestriction::Locked {
                    pending_email_change_initiator: None,
                },
            ),
            (
                AccountState::Active,
                AccountRestriction::Locked {
                    pending_email_change_initiator: Some(RestrictionInitiator::Unknown),
                },
            ),
            (
                AccountState::Inactive,
                AccountRestriction::Locked {
                    pending_email_change_initiator: None,
                },
            ),
        ] {
            let (f, mut t) = transferring(channel, 40);
            let snapshot = snap_system_state_restriction(&f, state, restriction);
            let outcome = observe_fresh_snap(
                &endpoint,
                &mut t,
                &f,
                VaultTransferOperationId::new(),
                channel,
                &snapshot,
                86_500,
            )
            .unwrap();
            assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));
            assert_eq!(t.phase(), VaultTransferPhase::Expired);

            let (f, mut t) = transferring(channel, 40);
            let snapshot = snap_system_state_restriction(&f, state, restriction);
            let outcome = fail_fresh_snap(
                &endpoint,
                &mut t,
                &f,
                VaultTransferOperationId::new(),
                channel,
                cause,
                &snapshot,
                200,
            )
            .unwrap();
            assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));
            assert_eq!(t.phase(), VaultTransferPhase::Failed);

            let (f, mut t) = transferring(channel, 40);
            let snapshot = snap_revoked_state_restriction(&f, state, restriction);
            let outcome = invalidate_fresh_snap(
                &endpoint,
                &mut t,
                &f,
                VaultTransferOperationId::new(),
                channel,
                &snapshot,
                200,
            )
            .unwrap();
            assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));
            assert_eq!(t.phase(), VaultTransferPhase::Invalidated);
        }
    }

    #[test]
    fn exact_retry_fresh_already_applied_new_operation_after_ended_same_operation_different_cause()
    {
        let endpoint = VaultTransferSystemEndpoint::new();
        let channel = VaultTransferChannel::RealtimeRelay;

        // Observe hết hạn: exact-retry khẳng định stale chối,
        // tươi AlreadyApplied; operation mới sau kết thúc
        // NoChange, fail/invalidate operation mới generic.
        let (f, mut t) = transferring(channel, 40);
        let operation = VaultTransferOperationId::new();
        let outcome = observe_fresh(&endpoint, &mut t, &f, operation, channel, 86_500).unwrap();
        assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));
        let ended = state(&t);
        let error = endpoint
            .observe_time(
                &mut t,
                observe_assertion(
                    f.account,
                    f.transfer_id,
                    operation,
                    channel,
                    at(86_500),
                    at(86_800),
                ),
                &snap_system(&f),
                at(86_900),
            )
            .unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&t), ended);
        let outcome = observe_fresh(&endpoint, &mut t, &f, operation, channel, 86_600).unwrap();
        assert_eq!(outcome, VaultTransferOutcome::AlreadyApplied);
        assert_eq!(state(&t), ended);
        let outcome = observe_fresh(
            &endpoint,
            &mut t,
            &f,
            VaultTransferOperationId::new(),
            channel,
            86_700,
        )
        .unwrap();
        assert_eq!(outcome, VaultTransferOutcome::NoChange);
        assert_eq!(state(&t), ended);
        let error = fail_fresh(
            &endpoint,
            &mut t,
            &f,
            VaultTransferOperationId::new(),
            channel,
            VaultTransferFailureCause::ChannelUnavailable,
            86_700,
        )
        .unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&t), ended);
        let error = invalidate_fresh(
            &endpoint,
            &mut t,
            &f,
            VaultTransferOperationId::new(),
            channel,
            86_700,
        )
        .unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&t), ended);

        // Fail: exact-retry tươi cùng cause AlreadyApplied,
        // cùng operation khác cause xung đột generic, operation
        // mới sau kết thúc observe NoChange/fail/invalidate
        // generic.
        let (f, mut t) = transferring(channel, 40);
        let operation = VaultTransferOperationId::new();
        let cause = VaultTransferFailureCause::IntegrityMismatch;
        let outcome = fail_fresh(&endpoint, &mut t, &f, operation, channel, cause, 200).unwrap();
        assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));
        let ended = state(&t);
        let error = fail_fresh(
            &endpoint,
            &mut t,
            &f,
            operation,
            channel,
            VaultTransferFailureCause::ChannelUnavailable,
            210,
        )
        .unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&t), ended);
        let outcome = fail_fresh(&endpoint, &mut t, &f, operation, channel, cause, 220).unwrap();
        assert_eq!(outcome, VaultTransferOutcome::AlreadyApplied);
        assert_eq!(state(&t), ended);
        let outcome = observe_fresh(
            &endpoint,
            &mut t,
            &f,
            VaultTransferOperationId::new(),
            channel,
            230,
        )
        .unwrap();
        assert_eq!(outcome, VaultTransferOutcome::NoChange);
        assert_eq!(state(&t), ended);
        let error = fail_fresh(
            &endpoint,
            &mut t,
            &f,
            VaultTransferOperationId::new(),
            channel,
            cause,
            230,
        )
        .unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&t), ended);
        let error = invalidate_fresh(
            &endpoint,
            &mut t,
            &f,
            VaultTransferOperationId::new(),
            channel,
            230,
        )
        .unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&t), ended);

        // Invalidate: exact-retry tươi AlreadyApplied,
        // operation mới sau kết thúc như trên.
        let (f, mut t) = transferring(channel, 40);
        let operation = VaultTransferOperationId::new();
        let outcome = invalidate_fresh(&endpoint, &mut t, &f, operation, channel, 200).unwrap();
        assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));
        let ended = state(&t);
        let outcome = invalidate_fresh(&endpoint, &mut t, &f, operation, channel, 210).unwrap();
        assert_eq!(outcome, VaultTransferOutcome::AlreadyApplied);
        assert_eq!(state(&t), ended);
        let outcome = observe_fresh(
            &endpoint,
            &mut t,
            &f,
            VaultTransferOperationId::new(),
            channel,
            220,
        )
        .unwrap();
        assert_eq!(outcome, VaultTransferOutcome::NoChange);
        assert_eq!(state(&t), ended);
        let error = fail_fresh(
            &endpoint,
            &mut t,
            &f,
            VaultTransferOperationId::new(),
            channel,
            cause,
            220,
        )
        .unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&t), ended);
        let error = invalidate_fresh(
            &endpoint,
            &mut t,
            &f,
            VaultTransferOperationId::new(),
            channel,
            220,
        )
        .unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&t), ended);

        // Completed cũng là đã kết thúc: operation mới observe
        // NoChange, fail/invalidate generic.
        let (f, mut t) = completed();
        let ended = state(&t);
        let outcome = observe_fresh(
            &endpoint,
            &mut t,
            &f,
            VaultTransferOperationId::new(),
            VaultTransferChannel::StoreAndForward,
            86_700,
        )
        .unwrap();
        assert_eq!(outcome, VaultTransferOutcome::NoChange);
        assert_eq!(state(&t), ended);
        let error = fail_fresh(
            &endpoint,
            &mut t,
            &f,
            VaultTransferOperationId::new(),
            VaultTransferChannel::StoreAndForward,
            cause,
            86_700,
        )
        .unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&t), ended);
        let error = invalidate_fresh(
            &endpoint,
            &mut t,
            &f,
            VaultTransferOperationId::new(),
            VaultTransferChannel::StoreAndForward,
            86_700,
        )
        .unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&t), ended);
    }

    #[test]
    fn exact_retry_invalidate_snapshot_must_still_prove_revoked_source_primary_authority() {
        let endpoint = VaultTransferSystemEndpoint::new();
        let channel = VaultTransferChannel::RealtimeRelay;
        let (f, mut t) = transferring(channel, 40);
        let operation = VaultTransferOperationId::new();
        let outcome = invalidate_fresh(&endpoint, &mut t, &f, operation, channel, 200).unwrap();
        assert!(matches!(outcome, VaultTransferOutcome::Applied { .. }));
        assert_eq!(t.phase(), VaultTransferPhase::Invalidated);
        let ended = state(&t);

        // Domain kiểm trục ảnh chụp trước nhận diện exact-retry:
        // đích được tin lại, primary rời nguồn (đích vẫn Revoked)
        // hay authority Unknown đều generic fail-closed, không
        // ack mù AlreadyApplied theo operation_id, trạng thái
        // không đổi. Worker đối soát thay vì retry vô hạn chờ ack
        // khi các trục này đã đổi vĩnh viễn (doc module).
        let bad_snapshots = [
            // Đích re-trusted TrustedSecondary, primary vẫn nguồn.
            snap_system(&f),
            // Đích vẫn Revoked nhưng primary đã rời nguồn.
            snap_full(
                &f,
                f.third,
                DeviceTrustState::TrustedSecondary,
                DeviceTrustState::Revoked,
                None,
                DeviceTrustState::Untrusted,
                AccountState::Active,
                AccountRestriction::None,
            ),
            // Đích Revoked + primary nguồn nhưng authority Unknown.
            snap_revoked_state_restriction(&f, AccountState::Active, AccountRestriction::Unknown),
        ];
        for (index, snapshot) in bad_snapshots.iter().enumerate() {
            let now = 210 + i64::try_from(index).unwrap() * 10;
            let error =
                invalidate_fresh_snap(&endpoint, &mut t, &f, operation, channel, snapshot, now)
                    .unwrap_err();
            assert_generic(error, &f);
            assert_eq!(state(&t), ended);
        }

        // Ảnh chụp lại chứng minh đủ trục (Revoked + primary
        // nguồn + authority không Unknown): exact-retry tươi
        // cùng operation vẫn AlreadyApplied, không ghi thêm.
        let outcome = invalidate_fresh(&endpoint, &mut t, &f, operation, channel, 240).unwrap();
        assert_eq!(outcome, VaultTransferOutcome::AlreadyApplied);
        assert_eq!(state(&t), ended);
    }

    #[test]
    fn cross_actor_ack_some_none_fingerprint_conflict_both_directions() {
        let endpoint = VaultTransferSystemEndpoint::new();
        let channel = VaultTransferChannel::RealtimeRelay;
        let cause = VaultTransferFailureCause::ChannelUnavailable;

        // Domain trực tiếp actor Some(máy nguồn) áp dụng trước,
        // endpoint actor None cùng operation chối generic cả ba
        // thao tác (fingerprint khác trục actor).
        let (f, mut t) = transferring(channel, 40);
        let operation = VaultTransferOperationId::new();
        t.observe_time(
            operation,
            &snap(&f, Some(f.source)),
            VaultTransferPolicy::cto(),
            at(86_500),
        )
        .unwrap();
        let ended = state(&t);
        let error = observe_fresh(&endpoint, &mut t, &f, operation, channel, 86_600).unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&t), ended);

        let (f, mut t) = transferring(channel, 40);
        let operation = VaultTransferOperationId::new();
        t.fail(
            operation,
            cause,
            &snap(&f, Some(f.source)),
            VaultTransferPolicy::cto(),
            at(200),
        )
        .unwrap();
        let ended = state(&t);
        let error = fail_fresh(&endpoint, &mut t, &f, operation, channel, cause, 210).unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&t), ended);

        let (f, mut t) = transferring(channel, 40);
        let operation = VaultTransferOperationId::new();
        t.invalidate_destination_revoked(
            operation,
            &snap_revoked(&f, Some(f.source)),
            VaultTransferPolicy::cto(),
            at(200),
        )
        .unwrap();
        let ended = state(&t);
        let error = invalidate_fresh(&endpoint, &mut t, &f, operation, channel, 210).unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&t), ended);

        // Chiều ngược: endpoint actor None áp dụng trước, domain
        // trực tiếp actor Some cùng operation là lỗi domain
        // OperationConflict tường minh (không phải generic
        // endpoint như chiều trên), trạng thái không đổi.
        let (f, mut t) = transferring(channel, 40);
        let operation = VaultTransferOperationId::new();
        observe_fresh(&endpoint, &mut t, &f, operation, channel, 86_500).unwrap();
        let ended = state(&t);
        assert_eq!(
            t.observe_time(
                operation,
                &snap(&f, Some(f.source)),
                VaultTransferPolicy::cto(),
                at(86_600),
            ),
            Err(VaultTransferError::OperationConflict)
        );
        assert_eq!(state(&t), ended);

        let (f, mut t) = transferring(channel, 40);
        let operation = VaultTransferOperationId::new();
        fail_fresh(&endpoint, &mut t, &f, operation, channel, cause, 200).unwrap();
        let ended = state(&t);
        assert_eq!(
            t.fail(
                operation,
                cause,
                &snap(&f, Some(f.destination)),
                VaultTransferPolicy::cto(),
                at(210),
            ),
            Err(VaultTransferError::OperationConflict)
        );
        assert_eq!(state(&t), ended);

        let (f, mut t) = transferring(channel, 40);
        let operation = VaultTransferOperationId::new();
        invalidate_fresh(&endpoint, &mut t, &f, operation, channel, 200).unwrap();
        let ended = state(&t);
        assert_eq!(
            t.invalidate_destination_revoked(
                operation,
                &snap_revoked(&f, Some(f.destination)),
                VaultTransferPolicy::cto(),
                at(210),
            ),
            Err(VaultTransferError::OperationConflict)
        );
        assert_eq!(state(&t), ended);
    }

    #[test]
    fn debug_redacted_and_public_code_matches_contracts() {
        let endpoint = VaultTransferSystemEndpoint::new();
        assert_eq!(format!("{endpoint:?}"), "VaultTransferSystemEndpoint(..)");
        let f = fx();
        let assertion = fresh_worker(
            &f,
            VaultTransferOperationId::new(),
            VaultTransferChannel::RealtimeRelay,
            200,
        );
        let rendered = format!("{assertion:?}");
        assert_eq!(rendered, "VerifiedRelayCleanupWorkerAssertion(..)");
        assert_eq!(
            format!("{assertion:#?}"),
            "VerifiedRelayCleanupWorkerAssertion(..)"
        );
        for secret in [
            f.account.to_string(),
            f.transfer_id.to_string(),
            T0.to_string(),
        ] {
            assert!(!rendered.contains(&secret));
        }
        // Ba khẳng định worker mới: Debug che toàn bộ gồm
        // cause/máy đích, đúng nhãn "(..)".
        let observe = fresh_observe(
            &f,
            VaultTransferOperationId::new(),
            VaultTransferChannel::RealtimeRelay,
            200,
        );
        let fail = fresh_fail(
            &f,
            VaultTransferOperationId::new(),
            VaultTransferChannel::RealtimeRelay,
            VaultTransferFailureCause::IntegrityMismatch,
            200,
        );
        let invalidate = fresh_invalidate(
            &f,
            VaultTransferOperationId::new(),
            VaultTransferChannel::RealtimeRelay,
            200,
        );
        for (rendered, expected) in [
            (
                format!("{observe:?}"),
                "VerifiedVaultTransferObserveWorkerAssertion(..)",
            ),
            (
                format!("{observe:#?}"),
                "VerifiedVaultTransferObserveWorkerAssertion(..)",
            ),
            (
                format!("{fail:?}"),
                "VerifiedVaultTransferFailWorkerAssertion(..)",
            ),
            (
                format!("{fail:#?}"),
                "VerifiedVaultTransferFailWorkerAssertion(..)",
            ),
            (
                format!("{invalidate:?}"),
                "VerifiedVaultTransferInvalidateWorkerAssertion(..)",
            ),
            (
                format!("{invalidate:#?}"),
                "VerifiedVaultTransferInvalidateWorkerAssertion(..)",
            ),
        ] {
            assert_eq!(rendered, expected);
            for secret in [
                f.account.to_string(),
                f.transfer_id.to_string(),
                f.destination.to_string(),
                T0.to_string(),
                "IntegrityMismatch".to_string(),
            ] {
                assert!(!rendered.contains(&secret));
            }
        }
        assert_generic(VaultTransferEndpointError, &f);
    }
}
