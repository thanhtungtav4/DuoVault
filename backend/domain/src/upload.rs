//! Đặt chỗ quota và cổng commit một tệp tải lên space (thu hẹp của
//! FR-06/FR-07/§10: một upload, một tệp, một bundle đóng).
//!
//! Module này chỉ quyết định trên các giá trị được truyền vào: không đọc
//! đồng hồ, không chạm CSDL/cloud/provider, không mật mã, không giữ
//! hash/khóa/tên đối tượng/tên tệp/metadata nào. Mọi chuyển trạng thái
//! trả [`UploadOutcome`] kèm danh sách [`UploadEffect`] đóng, thứ tự cố
//! định, để tầng gọi thực thi đúng một lần trong cùng giao dịch/CAS với
//! lần ghi bản ghi ([`SpaceItemUpload::to_record`]).
//!
//! # Máy trạng thái
//!
//! - `SpaceItemUpload::reserve` → `Reserved` (`generation` 0): quota
//!   ứng dụng của chủ được đặt chỗ đúng tổng bundle; dung lượng provider
//!   chỉ đặt chỗ khi biết và vừa (`provider_reserved`), chưa biết vẫn
//!   đặt chỗ quota ứng dụng và không hứa gì ở provider. Tệp chưa hiển
//!   thị, không audit/thông báo trước commit.
//! - `Reserved` + [`SpaceItemUpload::commit`] trước deadline, hàng rào
//!   còn nguyên, ủy quyền `AddItem` hiện tại còn đúng và bằng chứng kiểm
//!   chứng đủ mọi đối tượng → `Committed` (`generation` 1): đặt chỗ
//!   chuyển thành đã dùng, tệp được công bố, audit + thông báo phía kia
//!   (nếu còn). Đích tiêu thụ của hiệu ứng audit `ItemAdded` là
//!   aggregate sổ nhật ký [`crate::space_audit_log::SpaceAuditLog`]
//!   (§11): append trong cùng giao dịch commit, sự kiện đính kèm
//!   nguyên văn để đối chiếu rồi loại `quota_bytes`/`epoch`/`added_by`
//!   tại biên sổ, không lưu (xem doc [`crate::space_audit_log`]).
//!   Commit là đường duy nhất sinh aggregate tệp `Present`
//!   của [`crate::item_deletion`].
//! - `Reserved` + hủy bởi chính người tải / hủy hệ thống / hết deadline
//!   → `CleanupPending` (`generation` 1) kèm nguyên nhân: chỉ phát yêu
//!   cầu xóa đối tượng tạm; quota **vẫn giữ** trong lúc chờ dọn.
//! - `CleanupPending` + bằng chứng dọn `Complete` (chứng thực không còn
//!   đối tượng tạm nào của upload ở đích, tập loại đã dọn khớp đúng
//!   bundle) → `Closed` (`generation` 2): chỉ tại đây đặt chỗ quota (và
//!   provider nếu có) mới được giải phóng, đúng một lần. Số byte đã xóa
//!   quan sát được chỉ là quan sát trong `0..=tổng` (hủy sớm có thể là
//!   0, tải dở có thể nhỏ hơn tổng), không phải điều kiện bằng tổng.
//!
//! `generation` chính xác theo trạng thái (0/1/1/2): mỗi `Applied` tăng
//! đúng 1 (checked), `NoChange`/`AlreadyApplied`/lỗi không tăng và
//! không tiến mốc sự kiện. `last_event_at` là mốc vào trạng thái hiện
//! tại; đồng hồ rollback bị từ chối ở mọi thao tác.
//!
//! # Bundle, quota và chính sách
//!
//! Bundle đóng gồm tối đa ba đối tượng `Original`/`Optimized`/`Preview`,
//! ít nhất một trong `Original`/`Optimized`, mọi đối tượng có mặt đều
//! lớn hơn 0 byte, tổng checked là `quota_bytes` (ciphertext sau đệm).
//! [`UploadPolicy`] do tầng gọi cấp toàn bộ, không `Default`; TTL
//! đặt chỗ và trần của nó đã chốt ở
//! [`crate::cto_policy::UPLOAD_RESERVATION_TTL_SECS`] (CTO-QUOTA-01)
//! và trần cửa sổ bằng chứng đã chốt
//! [`crate::cto_policy::SYSTEM_EVIDENCE_WINDOW_SECS`] 900 giây
//! (CTO-AUTH-01, CTO bổ sung; constructor [`UploadPolicy::cto`]).
//! TTL đặt chỗ dương và không vượt trần `max_reservation_ttl_secs`
//! (cũng dương) để một TTL cực lớn không khóa quota vô hạn, deadline
//! tính checked; `validate` thực thi cả hai TTL và trần bằng chứng
//! không vượt hằng CTO. Trần độ dài cửa sổ bằng chứng
//! `max_evidence_window_secs` thuộc `1..=900` được **lưu cùng bản
//! ghi** để commit/hủy hệ thống kiểm cửa sổ bằng chứng không dài hơn
//! trần đã chốt lúc đặt chỗ; rehydrate từ chối giá trị lưu vượt 900
//! (`InvalidRecord`, sau đối chiếu hàng rào). Xét quota qua
//! [`crate::quota::upload_admission`] trên [`UploadQuotaSnapshot`]
//! trong cửa sổ hiệu lực của nó và độ dài cửa sổ ảnh chụp cũng không
//! dài hơn `max_evidence_window_secs` (xét sau gắn kết chủ/đích,
//! trước xét dung lượng); ảnh chụp phải gắn đúng đích của lần đặt
//! chỗ và chủ của đích đó phải là chủ vòng đời hiện tại, không chỉ
//! đúng chủ quota. Commit không xét lại hạn mức quota.
//!
//! # Hàng rào lịch sử và ủy quyền hiện tại
//!
//! Đặt chỗ chốt hàng rào lịch sử space/upload/tệp/định danh thao tác
//! đặt chỗ (`reserve_operation_id`)/người tải/thiết bị/chủ lúc đặt
//! chỗ/đích/epoch/`policy_version`/bundle/tổng/`provider_reserved`/
//! mốc đặt chỗ/deadline/trần cửa sổ bằng chứng.
//! [`ExpectedUploadBinding`] là hàng rào/định danh **lịch sử** đó: tầng
//! gọi suy nó từ hàng chỉ mục đặt chỗ/sổ quota theo `item_id` độc lập
//! với bản ghi upload — hàng chỉ mục/sổ quota đó phải lưu cả
//! `reserve_operation_id` lúc đặt chỗ để suy trường này — không phải
//! hàng space hiện tại, không chép từ chính bản ghi đang dựng lại
//! (chép từ bản ghi thì đối chiếu vô nghĩa; riêng
//! `reserve_operation_id` bị sửa trong bản ghi mà không đối chiếu thì
//! định danh đặt chỗ gốc hết bị chặn tái dùng cho commit/hủy/hủy hệ
//! thống).
//! `SpaceItemUpload::rehydrate` đối chiếu đủ mọi trường của hàng rào
//! lịch sử, nên sau khi epoch/`policy_version`/chủ/đích **hiện tại**
//! đã đổi, aggregate vẫn dựng lại được để hủy bởi người tải, hủy hệ
//! thống, hết hạn, dọn dẹp và thử lại các thao tác đó. Ngược lại commit
//! đối chiếu hàng rào trong bản ghi với vòng đời **hiện tại**: hàng rào
//! lệch thì không commit và cũng không tự hủy (fail-closed; xử lý
//! upload mắc kẹt vì hàng rào đổi là điểm B-S2 chưa chốt, chờ Smith):
//! đường ra là hủy bởi người tải, hủy hệ thống bằng bằng chứng, hoặc
//! hết deadline.
//!
//! Thứ tự kiểm cố định, lỗi không mutate:
//!
//! - Đặt chỗ: bundle → chính sách (TTL/trần TTL/trần cửa sổ) → tràn
//!   deadline → ảnh chụp thuộc đúng space vòng đời → ủy quyền
//!   `AddItem` hiện tại → ảnh chụp quota khớp chủ/đích/chủ đích → độ
//!   dài cửa sổ ảnh chụp quota không vượt trần bằng chứng và chứa
//!   `now` → xét dung lượng → mutate.
//! - Commit: đồng hồ → thử lại/xung đột → hàng rào bản ghi đối chiếu
//!   vòng đời + ảnh chụp hiện tại → ủy quyền `AddItem` hiện tại qua
//!   [`SpaceLifecycle::authorize_action`](crate::lifecycle::SpaceLifecycle::authorize_action)
//!   → gắn bằng chứng (space/upload/tệp/đích) → nội dung bằng chứng →
//!   cửa sổ bằng chứng → trả thử lại nếu có → trạng thái/deadline →
//!   mutate.
//! - Hủy bởi người tải: đồng hồ → thử lại/xung đột → đúng
//!   space/người tải/thiết bị đã đặt chỗ → tài khoản còn hoạt động và
//!   thiết bị là thiết bị chính còn hoạt động → trả thử lại nếu có →
//!   trạng thái/deadline → mutate. Không đòi `can_add`, tư cách thành
//!   viên, epoch/`policy_version`, chủ hiện tại hay `expected_owner`
//!   của ảnh chụp: hủy là hướng dọn dẹp an toàn, kể cả sau chuyển chủ,
//!   thành viên rời/thu hồi, hay space đã `Deleted`. Chủ hủy hộ upload
//!   của thành viên, người khác và thiết bị khác đều bị từ chối; thiết
//!   bị phụ bị từ chối (AC-30: thiết bị phụ chỉ xem/audit/rời).
//! - Hủy hệ thống: đồng hồ → thử lại/xung đột → gắn bằng chứng
//!   space/upload/tệp/nguyên nhân → cửa sổ bằng chứng → trả thử lại nếu
//!   có → trạng thái/deadline → mutate. Tráo đối tượng là lệch bằng
//!   chứng kể cả khi cũng quá cửa sổ.
//! - Xác nhận dọn: đồng hồ → gắn bằng chứng space/upload/tệp/đích +
//!   `Complete` + tập loại đã dọn khớp đúng bundle + byte quan sát
//!   trong `0..=tổng` → trạng thái (`Closed` khớp là `NoChange` không
//!   giải phóng lại; `Reserved`/`Committed` là sai trạng thái) →
//!   mutate/giải phóng.
//!
//! # Bằng chứng
//!
//! Mọi bằng chứng do server suy (không lấy từ request). Bằng chứng
//! kiểm chứng gắn space/upload/tệp/đích, tập loại đối tượng đúng bằng
//! bundle, kích thước thực bằng kích thước khai, toàn bộ `Verified`
//! mới commit; thiếu/thừa/sai kích thước/`Mismatch`/`Unknown` đều ở
//! lại `Reserved` không mutate. Cửa sổ của bằng chứng kiểm chứng và
//! hủy hệ thống phải chứa `now`, bắt đầu không trước mốc đặt chỗ
//! (`observed_at >= reserved_at`: bằng chứng quan sát trước khi đặt chỗ
//! tồn tại không chứng minh được gì về upload này) và không dài hơn
//! trần đã lưu lúc đặt chỗ. Bằng chứng dọn `Complete` chứng thực không
//! còn đối tượng tạm của upload ở đích với tập loại đã dọn khớp đúng
//! bundle; `Incomplete`/`Unknown`/thiếu-thừa loại/tráo gắn kết/byte
//! quan sát vượt tổng đều bị từ chối không mutate, kể cả khi lặp lại ở
//! `Closed`. Domain không nhận hash/khóa/tên đối tượng: tính toàn vẹn
//! và việc dọn xong là kết luận của server, chi tiết
//! manifest/hash/provider là điểm chờ Smith.
//!
//! # Thử lại
//!
//! Cùng [`UploadOperationId`] + loại + chủ thể + tham số ngay sau thao
//! tác cuối nhận `AlreadyApplied` không hiệu ứng — kể cả thử lại
//! hủy/hủy hệ thống sau deadline hay sau khi đã `Closed` — nhưng vẫn
//! phải qua ràng buộc/ủy quyền/bằng chứng tươi của chính thao tác đó;
//! khác bất kỳ yếu tố nào là xung đột. Thao tác thất bại không ghi thao
//! tác cuối nên thử lại cùng định danh sau khi sửa nguyên nhân vẫn
//! được. Tham số commit tóm tắt loại/kích thước/toàn vẹn của bằng
//! chứng, không gồm cửa sổ hiệu lực (thử lại được cấp bằng chứng tươi);
//! tham số hủy hệ thống là nguyên nhân. Aggregate chỉ nhớ thao tác
//! cuối, nên tầng gọi khử trùng lặp định danh **vĩnh viễn** (A-B-A) và
//! không tái dùng `upload_id`/`item_id`/`operation_id` bao giờ.
//!
//! Đặt chỗ không có `AlreadyApplied` ở domain: `SpaceItemUpload::reserve`
//! luôn sinh aggregate mới và phát hiệu ứng đặt chỗ, nên tầng gọi
//! **bắt buộc** chặn thử lại đặt chỗ trước khi gọi nó — thử lại cùng
//! `operation_id`/`upload_id`/`item_id` và cùng tham số phải trả bản
//! ghi đã có mà không phát lại `ReserveQuota`/
//! `ReserveProviderCapacity`, cùng định danh nhưng khác tham số là xung
//! đột, và CSDL giữ ràng buộc duy nhất vĩnh viễn trên cả ba định danh.
//! Gọi `reserve` hai lần trên cùng ảnh chụp ở domain thuần đều thành
//! công chính là lý do hợp đồng này thuộc tầng gọi/giao dịch.
//!
//! # Bất biến phía tầng gọi
//!
//! Xem thêm bất biến chung ở doc crate. Riêng upload: thẩm quyền, ảnh
//! chụp quota, đích lưu trữ và mọi bằng chứng suy từ CSDL/server; sẵn
//! sàng đích suy từ aggregate kết nối cloud của chủ
//! ([`crate::cloud_connection::AccountCloudConnection::destination_serving_state`]:
//! chỉ `Usable`/`UsableDegraded` khi cặp đích khớp chủ, suy giảm vẫn
//! phục vụ, mất ủy quyền/đã ngắt là `LockedCloud`) trong cùng giao
//! dịch đặt chỗ/commit, không boolean tự khai và không suy từ trạng
//! thái request; kiểm
//! tra + đặt chỗ/commit/dọn dẹp cùng một giao dịch/CAS `generation` của
//! upload + vòng đời + sổ quota theo `item_id`, và hàng chỉ mục đặt
//! chỗ/sổ quota đó là nguồn độc lập của [`ExpectedUploadBinding`]
//! lịch sử — nó phải lưu mọi trường của hàng rào, gồm
//! `reserve_operation_id` lúc đặt chỗ; đường dữ liệu chunk ngoài domain
//! xét lại quyền từng request, tên tạm do server sinh và không ghi vượt
//! kích thước khai (vé proxy vẫn bị B-S2 chặn); không bắt đầu chép chuyển chủ khi còn
//! upload chưa đóng; xóa space giải phóng quota phải đánh dấu
//! `item_id` chống giải phóng đôi; rate-limit các endpoint upload/nộp
//! bằng chứng; trần upload đồng thời chờ Smith. Phiên chỉ-OTP/chưa tin
//! cậy không bao giờ được ánh xạ thành
//! `DeviceState::Active(DeviceContext::Primary)`: đặt chỗ/commit (và
//! hủy) chỉ từ thiết bị tin cậy/máy chính, và domain tin ảnh chụp thiết
//! bị tầng gọi cấp nên ánh xạ sai là cấp quyền sai. Hiệu ứng thông báo
//! chỉ mang vai trò phía kia tại thời điểm commit: outbox chốt tài
//! khoản người nhận trong cùng giao dịch, không suy lại lúc gửi.
//! `Debug` của mọi kiểu công khai bị che toàn bộ; ra ngoài chỉ
//! `public_code` generic duy nhất (`"space.upload_not_available"`),
//! cấm đưa `Display`/`Debug` của lỗi/aggregate/bản ghi/bằng chứng ra
//! API hay log.
//!
//! Đích tiêu thụ khử trùng lặp: sổ
//! [`crate::space_operation_ledger::SpaceOperationLedger`] của
//! space, khóa `(space_id, operation UUID)` gồm cả đặt chỗ
//! (`reserve_operation_id`) — tra trước `reserve`/thao tác, ghi sau
//! kết cục đã ghi trong cùng giao dịch; thử lại đặt chỗ exact nhận
//! `ExactRetry` từ sổ, không phát lại hiệu ứng đặt chỗ. Module này
//! không đổi hành vi/API vì đích đó.
//!
//! # Điểm chưa chốt, đóng fail-closed chờ Smith
//!
//! TTL đặt chỗ/trần của nó, trần cửa sổ bằng chứng 900 giây và đơn
//! vị GiB byte canonical đã chốt ở [`crate::cto_policy`]
//! (CTO-QUOTA-01/CTO-AUTH-01); `validate` thực thi trần TTL/bằng
//! chứng CTO ở `reserve`, rehydrate từ chối trần bằng chứng lưu
//! vượt 900. Phần còn lại chưa chốt: B-S2 (vé proxy, hàng rào epoch
//! khi commit, upload mắc kẹt khi hàng rào đổi), gia hạn/resume, hạn
//! mức gói trả phí (O12), định nghĩa đếm quota, quy tắc downgrade,
//! bundle preview/thumbnail và tệp 0 byte, chủ hủy hộ upload của
//! thành viên, audit/thông báo khi thất bại, và
//! manifest/hash/provider của bằng chứng; module chọn hướng đóng
//! ghi ở trên, không trình bày như đã thống nhất.
//!
//!
//! Liên aggregate chuyển cloud FR-12
//! ([`crate::space_cloud_migration::SpaceCloudStorage`]): đích đặt
//! chỗ/commit upload là `storage_connection_id` của con trỏ đích
//! hiện tại của aggregate chuyển; khi `write_freeze` bật (lần
//! chuyển chưa terminal, kể cả chờ dọn) tầng gọi đóng băng đặt
//! chỗ/commit upload mới, và con trỏ chỉ đổi tại commit đã kiểm
//! chứng nên upload không bao giờ ghi vào đích dự phòng trước
//! commit. Upload chưa đóng vẫn chặn bắt đầu chép chuyển chủ như
//! trên; quota bản sao di chuyển thuộc aggregate chuyển, không sổ
//! quota upload.
//!
//! Đích tiêu thụ hiệu ứng quota của upload là sổ quota lưu trữ
//! [`crate::quota_ledger::AccountQuotaLedger`] của chủ space: đặt chỗ
//! `Applied` mint
//! [`crate::quota_ledger::VerifiedQuotaReserveAssertion`] (đủ trục
//! [`ExpectedUploadBinding`] lịch sử sổ lưu độc lập để dựng lại
//! upload, `limit`/`provider_available` ảnh chụp thẩm quyền cùng giao
//! dịch; tổng đã dùng/đặt chỗ/bản sao giữ và đặt chỗ provider theo
//! đích suy từ chính sổ đó, không ảnh chụp rời), commit `Applied`
//! mint [`crate::quota_ledger::VerifiedQuotaConvertAssertion`], đóng
//! sau dọn `Applied` mint khẳng định giải phóng `UploadClosed`.
//! Khẳng định chỉ mint từ kết cục `Applied` + hiệu ứng quota đúng
//! loại trong cùng giao dịch/CAS với upload + sổ; thử lại exact phía
//! sổ nhận `AlreadyApplied` không xét lại admission. Hành vi/API
//! upload không đổi ở phần này.
//! ```compile_fail
//! use duovault_domain::upload::SpaceItemUpload;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceItemUpload>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::upload::SpaceItemUploadRecord;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceItemUploadRecord>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::upload::SpaceItemUpload;
//! let _upload = SpaceItemUpload::default();
//! ```
//!
//! Tệp `Present` không dựng được ngoài crate: chỉ commit upload đã kiểm
//! chứng mới sinh tệp hiện diện.
//!
//! ```compile_fail
//! use duovault_domain::item_deletion::ItemDeletion;
//! fn present() {
//!     let _item = ItemDeletion::new_present;
//! }
//! ```
//!
//! # Tripwire visibility `rehydrate`/`from_storage` đã thu hẹp
//!
//! `SpaceItemUploadRecord::from_storage` (arity 20),
//! `SpaceItemUpload::rehydrate` (arity 3)
//! đã thu xuống `pub(crate)` (cặp record/aggregate
//! cùng mức khi có cặp): caller hợp lệ ngoài crate hiện
//! không có. Mỗi block `compile_fail` dưới đây gọi đúng
//! tên + arity đó từ crate ngoài bằng `todo!()`; nó chỉ đỏ
//! (doctest fail) khi đúng tên/arity/receiver đó tái xuất
//! hiện gọi được từ ngoài crate. Disclaimer trung thực:
//! doctest từ crate ngoài không phân biệt hàm vắng
//! mặt/private/`pub(crate)`/`cfg(test)` — mọi dạng đều
//! không gọi được từ ngoài nên xanh như nhau, không pin mức
//! visibility nội bộ; tripwire không chặn rename/tên khác,
//! arity khác, `From`/free function/trait method/impl,
//! receiver khác hay wrapper ở nơi khác, và không chứng
//! minh không còn đường forge nào khác. Mức thu hẹp dựa vào
//! visibility + review + grep inventory, không dựa riêng
//! doctest. Re-widen protocol: chỉ mở lại `pub` khi có
//! caller hợp lệ ngoài crate do adapter wiring thật, ghi rõ
//! caller/lý do trong residual doc, gỡ/điều chỉnh tripwire
//! tương ứng trong cùng thay đổi, giữ cặp record/aggregate
//! cùng mức và review lại; không mở vì tiện test/fixture.
//!
//! ```compile_fail
//! use duovault_domain::upload::SpaceItemUploadRecord;
//! let _ = SpaceItemUploadRecord::from_storage(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//! );
//! ```
//!
//! ```compile_fail
//! use duovault_domain::upload::SpaceItemUpload;
//! let _ = SpaceItemUpload::rehydrate(todo!(), todo!(), todo!());
//! ```
//!
//! # Tripwire visibility constructor aggregate đã thu hẹp
//!
//! `SpaceItemUpload::reserve` đã thu xuống `pub(crate)`: caller hợp lệ ngoài
//! crate hiện không có; chỉ nội bộ domain (gồm domain test) gọi.
//! Không blanket-seal, không shim/wrapper/`pub use`/facade mint hộ,
//! không feature/re-export mở lại. Block `compile_fail` dưới đây là
//! một path-expression đúng tên hàm đó từ crate ngoài (doctest là
//! external crate nên bắt visibility): nếu mutation mở lại `pub`,
//! path resolve được và block biên dịch thành công, doctest
//! `compile_fail` sẽ đỏ. Disclaimer blindness trung thực: doctest
//! không phân biệt hàm vắng mặt/private/`pub(crate)`/`cfg(test)` —
//! mọi dạng không gọi được từ ngoài đều xanh như nhau, không pin mức
//! visibility nội bộ; tripwire không chặn rename/tên khác,
//! `From`/free function/trait method/wrapper/re-export ở nơi khác,
//! và không chứng minh hết đường forge/không còn đường forge nào
//! khác. Mức thu hẹp dựa vào visibility + review + grep inventory,
//! không dựa riêng doctest. Re-widen protocol: chỉ mở lại `pub` khi
//! wiring thật có caller hợp lệ ngoài crate, ghi rõ caller/lý do
//! trong residual doc, gỡ tripwire + `#[allow(dead_code)]` tương ứng
//! trong cùng thay đổi và cross-review; cấm mở vì tiện test/fixture.
//!
//! ```compile_fail
//! let _ = duovault_domain::upload::SpaceItemUpload::reserve;
//! ```

use std::fmt;

use thiserror::Error;

use crate::ids::{
    AccountId, DeviceId, ItemId, SpaceId, StorageConnectionId, UploadId, UploadOperationId,
};
use crate::invite::UnixSeconds;
use crate::item_deletion::ItemDeletion;
use crate::lease::{AccountState, DeviceState, PolicyVersion};
use crate::lifecycle::{LifecycleSnapshot, SpaceLifecycle};
use crate::permission::{Action, DeviceContext};
use crate::quota::{ByteCount, UploadAdmission, UploadBlocker, upload_admission};
use crate::space::Epoch;

const PUBLIC_CODE: &str = "space.upload_not_available";

/// Loại đối tượng trong bundle của một tệp. Bundle đóng: không loại nào
/// ngoài ba loại này tồn tại ở domain.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum UploadObjectKind {
    /// Bản gốc mã hóa.
    Original,
    /// Bản tối ưu mã hóa.
    Optimized,
    /// Bản xem nhanh mã hóa.
    Preview,
}

/// Bundle đối tượng của một tệp tải lên: tối đa một đối tượng mỗi loại,
/// ít nhất `Original` hoặc `Optimized`, mọi đối tượng có mặt lớn hơn 0
/// byte (kiểm ở đặt chỗ/dựng lại, không ở đây để bản ghi giả mạo còn
/// biểu diễn được mà từ chối). Kích thước là ciphertext sau đệm.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct UploadBundle {
    pub original: Option<ByteCount>,
    pub optimized: Option<ByteCount>,
    pub preview: Option<ByteCount>,
}

impl UploadBundle {
    /// Tổng kích thước bundle, `None` khi tràn `u64`. Không kiểm tính
    /// hợp lệ (thiếu gốc/tối ưu, đối tượng 0 byte) — xem
    /// `SpaceItemUpload::reserve`.
    #[must_use]
    pub fn total(self) -> Option<ByteCount> {
        let mut total = 0_u64;
        for size in [self.original, self.optimized, self.preview]
            .into_iter()
            .flatten()
        {
            total = total.checked_add(size.get())?;
        }
        Some(ByteCount::new(total))
    }

    fn declared(self, kind: UploadObjectKind) -> Option<ByteCount> {
        match kind {
            UploadObjectKind::Original => self.original,
            UploadObjectKind::Optimized => self.optimized,
            UploadObjectKind::Preview => self.preview,
        }
    }

    /// Bundle hợp lệ và tổng của nó: ít nhất gốc hoặc tối ưu, mọi đối
    /// tượng có mặt lớn hơn 0, tổng không tràn (do đó lớn hơn 0).
    fn validated_total(self) -> Option<ByteCount> {
        if self.original.is_none() && self.optimized.is_none() {
            return None;
        }
        if [self.original, self.optimized, self.preview]
            .into_iter()
            .flatten()
            .any(|size| size.get() == 0)
        {
            return None;
        }
        self.total()
    }
}

/// Chính sách đặt chỗ do tầng gọi cấp toàn bộ; TTL đặt chỗ và trần
/// của nó đã chốt ở [`crate::cto_policy::UPLOAD_RESERVATION_TTL_SECS`]
/// (CTO-QUOTA-01) và trần cửa sổ bằng chứng đã chốt
/// [`crate::cto_policy::SYSTEM_EVIDENCE_WINDOW_SECS`] 900 giây
/// (CTO-AUTH-01, CTO bổ sung; constructor [`UploadPolicy::cto`]);
/// không `Default`. Mọi giá trị phải dương, TTL không vượt trần của
/// nó và trần bằng chứng thuộc `1..=900`, để một TTL/trần cực lớn
/// không khóa quota/provider hay mở cửa sổ phát lại vô hạn (chống
/// DoS đặt chỗ). Trần cửa sổ bằng chứng được lưu cùng bản ghi lúc
/// đặt chỗ, kiểm ở commit/hủy hệ thống và độ dài cửa sổ ảnh chụp
/// quota lúc đặt chỗ; rehydrate từ chối giá trị lưu vượt 900.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct UploadPolicy {
    pub reservation_ttl_secs: i64,
    /// Trần TTL đặt chỗ tầng gọi cho phép; `reservation_ttl_secs` phải
    /// dương và không lớn hơn giá trị này.
    pub max_reservation_ttl_secs: i64,
    /// Độ dài tối đa của cửa sổ bằng chứng kiểm chứng/hủy hệ thống
    /// (`valid_until - observed_at`), lưu cùng bản ghi.
    pub max_evidence_window_secs: i64,
}

impl UploadPolicy {
    /// Tính dương/nhất quán cũ cộng trần CTO: cả TTL đặt chỗ lẫn
    /// trần của nó không vượt
    /// [`crate::cto_policy::UPLOAD_RESERVATION_TTL_SECS`], trần bằng
    /// chứng không vượt
    /// [`crate::cto_policy::SYSTEM_EVIDENCE_WINDOW_SECS`]. Điểm chặn
    /// phủ struct-literal/gán lại trường sau khi dựng.
    fn validate(self) -> Result<(), UploadError> {
        if self.reservation_ttl_secs <= 0
            || self.max_reservation_ttl_secs <= 0
            || self.reservation_ttl_secs > self.max_reservation_ttl_secs
            || self.reservation_ttl_secs > crate::cto_policy::UPLOAD_RESERVATION_TTL_SECS
            || self.max_reservation_ttl_secs > crate::cto_policy::UPLOAD_RESERVATION_TTL_SECS
            || self.max_evidence_window_secs <= 0
            || self.max_evidence_window_secs > crate::cto_policy::SYSTEM_EVIDENCE_WINDOW_SECS
        {
            return Err(UploadError::InvalidPolicy);
        }
        Ok(())
    }
}

/// Ảnh chụp quota tại thời điểm đặt chỗ, do tầng gọi đọc từ CSDL/server
/// trong cùng giao dịch/CAS. Ảnh chụp gắn đúng đích lưu trữ của lần đặt
/// chỗ: `destination` phải bằng đích được truyền vào đặt chỗ và
/// `destination_owner` (chủ của kết nối đích) phải bằng chủ vòng đời
/// hiện tại, như `owner` của quota — quota của chủ này không được đặt
/// chỗ ghi vào cloud của người khác. `reserved_other`/
/// `provider_reserved_other` loại trừ chính upload đang xét; cửa sổ
/// `observed_at <= now < valid_until` và độ dài
/// `valid_until - observed_at` không vượt
/// `UploadPolicy::max_evidence_window_secs` do tầng gọi cấp, kiểm
/// sau gắn kết chủ/đích và trước xét dung lượng.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UploadQuotaSnapshot {
    /// Chủ space mà quota thuộc về; phải bằng chủ vòng đời.
    pub owner: AccountId,
    /// Đích lưu trữ ảnh chụp này xét; phải bằng đích của lần đặt chỗ.
    pub destination: StorageConnectionId,
    /// Chủ của kết nối đích; phải bằng chủ vòng đời.
    pub destination_owner: AccountId,
    pub used: ByteCount,
    pub reserved_other: ByteCount,
    pub limit: ByteCount,
    /// Dung lượng trống provider nếu biết; `None` là chưa biết, không
    /// phải bảo đảm tải lên thành công ở provider.
    pub provider_available: Option<ByteCount>,
    pub provider_reserved_other: ByteCount,
    pub observed_at: UnixSeconds,
    pub valid_until: UnixSeconds,
}

/// Nguyên nhân một upload đi vào chờ dọn/đã đóng.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum UploadCleanupCause {
    /// Chính người tải hủy trước deadline.
    CancelledByActor,
    /// Hệ thống hủy vì hàng rào (epoch/`policy_version`/chủ/đích…) đã
    /// đổi so với lúc đặt chỗ, theo bằng chứng hệ thống.
    FenceChanged,
    /// Provider thất bại vĩnh viễn theo bằng chứng hệ thống.
    ProviderDefinitiveFailure,
    /// Deadline đặt chỗ tới mà chưa commit/hủy.
    Expired,
}

/// Nguyên nhân hủy hệ thống trong bằng chứng: chỉ hai nguyên nhân hệ
/// thống được khẳng định bằng bằng chứng; hủy bởi người tải và hết hạn
/// không đi đường này.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum UploadAbortCause {
    FenceChanged,
    ProviderDefinitiveFailure,
}

impl UploadAbortCause {
    const fn cleanup_cause(self) -> UploadCleanupCause {
        match self {
            Self::FenceChanged => UploadCleanupCause::FenceChanged,
            Self::ProviderDefinitiveFailure => UploadCleanupCause::ProviderDefinitiveFailure,
        }
    }
}

/// Trạng thái của một upload. `generation` chính xác theo trạng thái:
/// `Reserved` 0, `Committed` 1, `CleanupPending` 1, `Closed` 2.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UploadState {
    /// Đã đặt chỗ quota, chưa commit; tệp chưa hiển thị.
    Reserved,
    /// Đã commit trước deadline; tệp đã công bố, quota đã dùng.
    Committed { committed_at: UnixSeconds },
    /// Đang chờ xóa đối tượng tạm; quota vẫn giữ tới khi đóng.
    CleanupPending {
        cause: UploadCleanupCause,
        since: UnixSeconds,
    },
    /// Đối tượng tạm đã xóa xong và đặt chỗ đã giải phóng, terminal.
    /// `cleanup_since` giữ mốc vào chờ dọn để kiểm bản ghi.
    Closed {
        cause: UploadCleanupCause,
        cleanup_since: UnixSeconds,
        closed_at: UnixSeconds,
    },
}

/// Kết luận toàn vẹn của một đối tượng, do server suy. Domain không
/// nhận hash/khóa/tên đối tượng đứng sau kết luận này.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObjectIntegrity {
    Verified,
    Mismatch,
    /// Không khẳng định được. Fail-closed: không commit.
    Unknown,
}

/// Kiểm chứng một đối tượng: kích thước thực tế ở đích và kết luận toàn
/// vẹn. Kích thước thực phải bằng đúng kích thước khai trong bundle.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ObjectVerification {
    pub actual_bytes: ByteCount,
    pub integrity: ObjectIntegrity,
}

/// Bằng chứng kiểm chứng bundle trước commit, do server suy và gắn chặt
/// space/upload/tệp/đích. Tập loại có mặt phải đúng bằng bundle; cửa sổ
/// `observed_at <= now < valid_until` do tầng gọi cấp.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UploadVerificationEvidence {
    pub space_id: SpaceId,
    pub upload_id: UploadId,
    pub item_id: ItemId,
    pub destination: StorageConnectionId,
    pub original: Option<ObjectVerification>,
    pub optimized: Option<ObjectVerification>,
    pub preview: Option<ObjectVerification>,
    pub observed_at: UnixSeconds,
    pub valid_until: UnixSeconds,
}

impl UploadVerificationEvidence {
    fn object(self, kind: UploadObjectKind) -> Option<ObjectVerification> {
        match kind {
            UploadObjectKind::Original => self.original,
            UploadObjectKind::Optimized => self.optimized,
            UploadObjectKind::Preview => self.preview,
        }
    }
}

/// Bằng chứng hủy hệ thống, gắn chặt space/upload/tệp/nguyên nhân, chỉ
/// hiệu lực trong cửa sổ `observed_at <= now < valid_until`. Tráo đối
/// tượng là lệch bằng chứng kể cả khi cũng quá cửa sổ.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UploadAbortEvidence {
    pub space_id: SpaceId,
    pub upload_id: UploadId,
    pub item_id: ItemId,
    pub cause: UploadAbortCause,
    pub observed_at: UnixSeconds,
    pub valid_until: UnixSeconds,
}

/// Kết quả một lần provider báo cáo dọn đối tượng tạm.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum UploadCleanupOutcome {
    /// Chứng thực không còn đối tượng tạm nào của upload ở đích. Đây
    /// là khẳng định về sự vắng mặt của đối tượng, không phải khẳng
    /// định đã xóa đúng tổng byte đã khai.
    Complete,
    /// Chưa xóa xong; không đóng, không giải phóng quota.
    Incomplete,
    /// Không khẳng định được. Fail-closed: không đóng.
    Unknown,
}

/// Tập loại đối tượng tạm đã được chứng thực không còn ở đích. Phải
/// khớp đúng tập loại có mặt trong bundle (thiếu/thừa loại đều bị từ
/// chối): dọn xong một phần bundle không đóng được upload.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct UploadCleanupKinds {
    pub original: bool,
    pub optimized: bool,
    pub preview: bool,
}

/// Bằng chứng dọn đối tượng tạm, gắn chặt space/upload/tệp/đích. Chỉ
/// `Complete` với tập loại đã dọn khớp đúng bundle mới đóng được.
/// `deleted_bytes_observed` là số byte đã xóa **quan sát được**, chỉ
/// bị chặn trong `0..=tổng đặt chỗ` (hủy sớm trước khi ghi byte nào là
/// 0, tải dở nhỏ hơn tổng vẫn đóng được; vượt tổng là bằng chứng không
/// thể đúng nên bị từ chối) — không ép khai khống bằng đúng tổng.
/// Không cửa sổ hiệu lực: không còn đối tượng tạm của đúng
/// upload/tệp/đích (không tái dùng định danh) là sự kiện đơn điệu
/// không hết hạn, lặp lại khớp ở `Closed` là `NoChange`, còn
/// `Incomplete`/`Unknown`/thiếu-thừa loại/tráo gắn kết ở `Closed` vẫn
/// bị từ chối.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UploadCleanupEvidence {
    pub space_id: SpaceId,
    pub upload_id: UploadId,
    pub item_id: ItemId,
    pub destination: StorageConnectionId,
    pub outcome: UploadCleanupOutcome,
    pub cleaned_kinds: UploadCleanupKinds,
    pub deleted_bytes_observed: ByteCount,
}

/// Loại sự kiện upload cho nhật ký kiểm toán và thông báo. Chỉ
/// `ItemAdded` ở commit; không sự kiện nào trước commit (audit/thông
/// báo thất bại chờ Smith). Không mang tên tệp/email/tham chiếu
/// provider.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum UploadAuditKind {
    ItemAdded,
}

/// Một sự kiện nhật ký kiểm toán của upload tại commit. Không tên
/// tệp/nội dung/email/tham chiếu provider.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UploadAuditEvent {
    pub kind: UploadAuditKind,
    pub space_id: SpaceId,
    pub item_id: ItemId,
    pub actor: AccountId,
    pub added_by: AccountId,
    pub quota_bytes: ByteCount,
    pub epoch: Epoch,
    pub occurred_at: UnixSeconds,
}

/// Đối tượng nhận thông báo, theo vai trò phía kia tại thời điểm
/// commit. Chỉ mang vai trò, không mang tài khoản: outbox tầng gọi chốt
/// tài khoản người nhận tại thời điểm sự kiện trong cùng giao dịch và
/// dispatch đúng tài khoản đã chốt, không suy lại vai trò lúc gửi.
/// Thông báo không mang `item_id`/tên/ảnh. Đích tiêu thụ giao
/// push/email là sổ
/// [`crate::notification_delivery::NotificationDelivery`], mỗi
/// người nhận × kênh một bản ghi giao.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum UploadNotifyTarget {
    Owner,
    Member,
}

/// Hiệu ứng tầng gọi phải thực thi đúng một lần sau chuyển trạng thái,
/// theo thứ tự đóng ghi ở từng thao tác. Enum đóng, không chứa
/// token/khóa/hash/tên đối tượng/đường dẫn/nội dung/tên tệp/email/
/// tham chiếu provider.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UploadEffect {
    /// Đặt chỗ: ghi đặt chỗ quota ứng dụng của chủ theo `item_id`.
    ReserveQuota {
        owner: AccountId,
        item_id: ItemId,
        bytes: ByteCount,
    },
    /// Đặt chỗ: ghi đặt chỗ dung lượng provider ở đích (chỉ khi biết
    /// dung lượng và vừa).
    ReserveProviderCapacity {
        destination: StorageConnectionId,
        item_id: ItemId,
        bytes: ByteCount,
    },
    /// Commit: chuyển đặt chỗ quota thành đã dùng, đúng một lần.
    ConvertQuotaReservationToUsed {
        owner: AccountId,
        item_id: ItemId,
        bytes: ByteCount,
    },
    /// Commit: chuyển đặt chỗ provider thành đã dùng (chỉ khi đã đặt
    /// chỗ provider).
    ConvertProviderReservationToUsed {
        destination: StorageConnectionId,
        item_id: ItemId,
        bytes: ByteCount,
    },
    /// Commit: công bố tệp trong space ở epoch đã chốt.
    PublishItem {
        item_id: ItemId,
        added_by: AccountId,
        quota_bytes: ByteCount,
        epoch: Epoch,
    },
    /// Commit: ghi nhật ký kiểm toán `ItemAdded`.
    Audit(UploadAuditEvent),
    /// Commit: thông báo phía kia (chỉ khi còn phía kia).
    Notify {
        target: UploadNotifyTarget,
        kind: UploadAuditKind,
    },
    /// Hủy/hủy hệ thống/hết hạn: xóa đối tượng tạm của đúng bundle ở
    /// đích. Hiệu ứng duy nhất của các đường này; quota chưa giải
    /// phóng tại đây.
    DeleteTemporaryObjects {
        upload_id: UploadId,
        item_id: ItemId,
        destination: StorageConnectionId,
        bundle: UploadBundle,
    },
    /// Đóng sau dọn xong: giải phóng đặt chỗ quota, đúng một lần.
    ReleaseQuotaReservation {
        owner: AccountId,
        item_id: ItemId,
        bytes: ByteCount,
    },
    /// Đóng sau dọn xong: giải phóng đặt chỗ provider (chỉ khi đã đặt
    /// chỗ provider).
    ReleaseProviderReservation {
        destination: StorageConnectionId,
        item_id: ItemId,
        bytes: ByteCount,
    },
}

/// Kết cục một lần chuyển trạng thái upload.
#[derive(Clone, PartialEq, Eq)]
pub enum UploadOutcome {
    Applied {
        effects: Vec<UploadEffect>,
    },
    /// Thử lại đúng thao tác đã áp dụng: không hiệu ứng mới.
    AlreadyApplied,
    /// Không có gì thay đổi (quan sát chưa tới deadline, trạng thái
    /// terminal/chờ dọn, bằng chứng dọn lặp lại ở `Closed`).
    NoChange,
}

/// Loại thao tác upload cho khóa idempotency. Đặt chỗ không nằm ở đây
/// và không có `AlreadyApplied` ở domain: nó sinh aggregate, định danh
/// của nó được giữ riêng để các thao tác sau không tái dùng, và thử lại
/// đặt chỗ là hợp đồng tầng gọi/CSDL (xem doc module).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum UploadOperationKind {
    Commit,
    CancelByActor,
    AbortBySystem,
}

/// Tham số ngữ nghĩa của thao tác cuối, để thử lại cùng định danh nhưng
/// khác tham số bị nhận là xung đột. Tham số commit tóm tắt
/// loại/kích thước/toàn vẹn của bằng chứng kiểm chứng, không gồm cửa sổ
/// hiệu lực; tham số hủy hệ thống là nguyên nhân.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UploadOperationParameters {
    Commit {
        original: Option<ObjectVerification>,
        optimized: Option<ObjectVerification>,
        preview: Option<ObjectVerification>,
    },
    CancelByActor,
    AbortBySystem {
        cause: UploadAbortCause,
    },
}

/// Thao tác cuối đã ghi, cho idempotency thử lại ngay sau nó. Tầng gọi
/// vẫn phải khử trùng lặp định danh vĩnh viễn (xem doc module, A-B-A).
/// `actor` là `None` chỉ ở hủy hệ thống.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UploadLastOperation {
    pub id: UploadOperationId,
    pub kind: UploadOperationKind,
    pub actor: Option<AccountId>,
    pub parameters: UploadOperationParameters,
}

/// Hàng rào/định danh **lịch sử** lúc đặt chỗ, để dựng lại aggregate từ
/// bản ghi. Tầng gọi suy mọi trường từ hàng chỉ mục đặt chỗ/sổ quota
/// theo `item_id` độc lập với bản ghi upload — hàng chỉ mục/sổ quota
/// đó phải lưu cả `reserve_operation_id` lúc đặt chỗ — **không** phải
/// hàng space hiện tại (epoch/`policy_version`/chủ/đích hiện tại có thể đã
/// đổi và aggregate vẫn phải dựng lại được để hủy/hủy hệ thống/hết
/// hạn/dọn dẹp/thử lại) và **không** chép từ chính bản ghi đang kiểm
/// (đối chiếu một bản ghi với chính nó không phát hiện được giả mạo).
/// `SpaceItemUpload::rehydrate` đối chiếu đủ mọi trường; commit mới
/// là nơi hàng rào lịch sử này được đối chiếu với vòng đời hiện tại.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExpectedUploadBinding {
    pub space_id: SpaceId,
    pub upload_id: UploadId,
    pub item_id: ItemId,
    /// Định danh thao tác đặt chỗ gốc: bản ghi bị sửa trường này thì
    /// dựng lại bị chặn, để định danh đặt chỗ gốc không tái dùng được
    /// cho commit/hủy/hủy hệ thống sau khi giả mạo.
    pub reserve_operation_id: UploadOperationId,
    pub actor: AccountId,
    pub device_id: DeviceId,
    /// Chủ space tại thời điểm đặt chỗ, chủ của quota đã đặt chỗ; chủ
    /// hiện tại có thể đã khác sau chuyển chủ.
    pub owner_at_reserve: AccountId,
    pub destination: StorageConnectionId,
    pub epoch: Epoch,
    pub policy_version: PolicyVersion,
    /// Phân bổ bundle lúc đặt chỗ; tổng bằng nhau nhưng phân bổ khác
    /// vẫn là lệch.
    pub bundle: UploadBundle,
    pub total: ByteCount,
    pub provider_reserved: bool,
    pub reserved_at: UnixSeconds,
    pub deadline: UnixSeconds,
    /// Trần cửa sổ bằng chứng đã lưu lúc đặt chỗ.
    pub max_evidence_window_secs: i64,
}

/// Lỗi upload phía server. Phân biệt lý do cho nội bộ; ra ngoài chỉ có
/// [`UploadError::public_code`] generic duy nhất, cấm đưa `Display`/
/// `Debug` ra API hay log.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum UploadError {
    #[error("clock rollback")]
    ClockRollback,
    #[error("operation id conflict")]
    OperationConflict,
    #[error("snapshot mismatch")]
    SnapshotMismatch,
    #[error("not authorized")]
    NotAuthorized,
    #[error("evidence mismatch")]
    EvidenceMismatch,
    #[error("evidence outside validity window")]
    EvidenceExpired,
    #[error("invalid state for operation")]
    InvalidState,
    #[error("deadline passed")]
    DeadlinePassed,
    #[error("invalid bundle")]
    InvalidBundle,
    #[error("invalid upload policy")]
    InvalidPolicy,
    #[error("app quota exceeded")]
    AppQuotaExceeded,
    #[error("provider capacity exceeded")]
    ProviderCapacityExceeded,
    #[error("counter or deadline overflow")]
    Overflow,
    #[error("invalid upload record")]
    InvalidRecord,
}

impl UploadError {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài, giống nhau cho
    /// mọi biến thể để không lộ lý do.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

macro_rules! redacted_debug {
    ($($name:ident),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    )+};
}

redacted_debug!(
    UploadObjectKind,
    UploadBundle,
    UploadPolicy,
    UploadQuotaSnapshot,
    UploadCleanupCause,
    UploadAbortCause,
    UploadState,
    ObjectIntegrity,
    ObjectVerification,
    UploadVerificationEvidence,
    UploadAbortEvidence,
    UploadCleanupOutcome,
    UploadCleanupKinds,
    UploadCleanupEvidence,
    UploadAuditKind,
    UploadAuditEvent,
    UploadNotifyTarget,
    UploadEffect,
    UploadOutcome,
    UploadOperationKind,
    UploadOperationParameters,
    UploadLastOperation,
    ExpectedUploadBinding,
    UploadError,
    SpaceItemUpload,
    SpaceItemUploadRecord,
);

/// Getter của các trường dùng chung giữa aggregate và bản ghi lưu trữ:
/// một nguồn duy nhất để hai phía không lệch nhau. Định nghĩa trường
/// vẫn tường minh ở từng struct.
macro_rules! upload_getters {
    ($($name:ident),+ $(,)?) => {$(
        impl $name {
            #[must_use]
            pub const fn space_id(&self) -> SpaceId {
                self.space_id
            }

            #[must_use]
            pub const fn upload_id(&self) -> UploadId {
                self.upload_id
            }

            #[must_use]
            pub const fn item_id(&self) -> ItemId {
                self.item_id
            }

            /// Người tải tệp (người thêm của tệp sau commit).
            #[must_use]
            pub const fn actor(&self) -> AccountId {
                self.actor
            }

            #[must_use]
            pub const fn device_id(&self) -> DeviceId {
                self.device_id
            }

            /// Chủ space tại thời điểm đặt chỗ, chủ của quota đã đặt
            /// chỗ (chủ hiện tại có thể đã khác).
            #[must_use]
            pub const fn owner(&self) -> AccountId {
                self.owner
            }

            #[must_use]
            pub const fn destination(&self) -> StorageConnectionId {
                self.destination
            }

            #[must_use]
            pub const fn epoch(&self) -> Epoch {
                self.epoch
            }

            #[must_use]
            pub const fn policy_version(&self) -> PolicyVersion {
                self.policy_version
            }

            #[must_use]
            pub const fn bundle(&self) -> UploadBundle {
                self.bundle
            }

            /// Tổng bundle: quota ciphertext sau đệm đã đặt chỗ.
            #[must_use]
            pub const fn quota_bytes(&self) -> ByteCount {
                self.quota_bytes
            }

            /// Đã đặt chỗ dung lượng provider hay chưa (chỉ khi biết
            /// dung lượng trống và vừa lúc đặt chỗ).
            #[must_use]
            pub const fn provider_reserved(&self) -> bool {
                self.provider_reserved
            }

            #[must_use]
            pub const fn reserved_at(&self) -> UnixSeconds {
                self.reserved_at
            }

            /// Hạn commit/hủy/hủy hệ thống: còn hạn khi `now < deadline`.
            #[must_use]
            pub const fn deadline(&self) -> UnixSeconds {
                self.deadline
            }

            #[must_use]
            pub const fn state(&self) -> UploadState {
                self.state
            }

            /// Phiên bản bản ghi cho CAS, chính xác theo trạng thái
            /// (0/1/1/2).
            #[must_use]
            pub const fn generation(&self) -> u64 {
                self.generation
            }

            #[must_use]
            pub const fn last_event_at(&self) -> UnixSeconds {
                self.last_event_at
            }

            #[must_use]
            pub const fn reserve_operation_id(&self) -> UploadOperationId {
                self.reserve_operation_id
            }

            #[must_use]
            pub const fn last_operation(&self) -> Option<UploadLastOperation> {
                self.last_operation
            }

            /// Trần độ dài cửa sổ bằng chứng đã chốt lúc đặt chỗ.
            #[must_use]
            pub const fn max_evidence_window_secs(&self) -> i64 {
                self.max_evidence_window_secs
            }
        }
    )+};
}

/// Cửa sổ hiệu lực của bằng chứng/ảnh chụp: `observed_at <= now <
/// valid_until`. Chỉ gọi sau khi đã kiểm gắn đối tượng, để tráo đối
/// tượng luôn là lệch bằng chứng kể cả khi cũng quá cửa sổ.
fn check_window(
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
    now: UnixSeconds,
) -> Result<(), UploadError> {
    if observed_at <= now && now < valid_until {
        Ok(())
    } else {
        Err(UploadError::EvidenceExpired)
    }
}

/// Cửa sổ bằng chứng kiểm chứng/hủy hệ thống: chứa `now`, quan sát
/// không trước mốc đặt chỗ, và không dài hơn trần đã lưu lúc đặt chỗ.
/// Chỉ gọi sau khi đã kiểm gắn đối tượng/nội dung, để tráo đối tượng
/// luôn là lệch bằng chứng kể cả khi cũng quá cửa sổ.
fn check_evidence_window(
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
    reserved_at: UnixSeconds,
    max_window_secs: i64,
    now: UnixSeconds,
) -> Result<(), UploadError> {
    let window_len = i128::from(valid_until.get()) - i128::from(observed_at.get());
    if observed_at < reserved_at || window_len > i128::from(max_window_secs) {
        return Err(UploadError::EvidenceExpired);
    }
    check_window(observed_at, valid_until, now)
}

/// Aggregate đặt chỗ/commit của một tệp tải lên. Không `Clone`, không
/// `Default`: sinh bằng `SpaceItemUpload::reserve` hoặc dựng lại bằng
/// `SpaceItemUpload::rehydrate` từ bản ghi CSDL trong giao dịch của
/// thao tác.
pub struct SpaceItemUpload {
    space_id: SpaceId,
    upload_id: UploadId,
    item_id: ItemId,
    actor: AccountId,
    device_id: DeviceId,
    owner: AccountId,
    destination: StorageConnectionId,
    epoch: Epoch,
    policy_version: PolicyVersion,
    bundle: UploadBundle,
    quota_bytes: ByteCount,
    provider_reserved: bool,
    reserved_at: UnixSeconds,
    deadline: UnixSeconds,
    state: UploadState,
    generation: u64,
    last_event_at: UnixSeconds,
    reserve_operation_id: UploadOperationId,
    last_operation: Option<UploadLastOperation>,
    max_evidence_window_secs: i64,
}

impl SpaceItemUpload {
    /// Đặt chỗ quota cho một tệp. Thứ tự kiểm: bundle → chính sách
    /// (TTL dương, không vượt trần TTL, trần cửa sổ bằng chứng thuộc
    /// `1..=900`) → tràn deadline → ảnh chụp thuộc đúng space vòng
    /// đời → ủy quyền `AddItem` hiện tại qua vòng đời → ảnh chụp
    /// quota khớp chủ vòng đời, đúng đích và chủ đích là chủ vòng đời
    /// → độ dài cửa sổ ảnh chụp quota không vượt trần bằng chứng và
    /// chứa `now` → xét dung lượng. Tổng vừa quota ứng dụng (và
    /// dung lượng provider nếu biết) mới sinh aggregate `Reserved` kèm
    /// hiệu ứng đặt chỗ theo thứ tự: quota ứng dụng, rồi provider nếu
    /// đặt chỗ được. Chưa biết dung lượng provider vẫn đặt chỗ quota
    /// ứng dụng với `provider_reserved = false`. Trần cửa sổ bằng
    /// chứng của chính sách được lưu cùng aggregate/bản ghi.
    ///
    /// Không có `AlreadyApplied` cho đặt chỗ ở domain: hàm này luôn
    /// sinh aggregate mới và phát hiệu ứng đặt chỗ. Tầng gọi bắt buộc
    /// chặn thử lại trước khi gọi — cùng
    /// `operation_id`/`upload_id`/`item_id` và cùng tham số trả bản ghi
    /// đã có, không phát lại hiệu ứng đặt chỗ; cùng định danh khác
    /// tham số là xung đột; ràng buộc duy nhất vĩnh viễn trên cả ba
    /// định danh trong CSDL. Đích phải là kết nối lưu trữ của chủ, do
    /// server suy; phiên chỉ-OTP/chưa tin cậy không được ánh xạ thành
    /// thiết bị chính còn hoạt động (xem doc module).
    ///
    /// # Errors
    ///
    /// Bundle/chính sách không hợp lệ, ảnh chụp lệch, không đủ quyền,
    /// cửa sổ quota ngoài hiệu lực, vượt quota/provider, hoặc tràn
    /// deadline; ra ngoài chỉ trả `public_code`.
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chỉ domain test gọi, chưa wiring ngoài crate; gỡ khi có caller production nội bộ hoặc re-widen theo tripwire doc module
    pub(crate) fn reserve(
        lifecycle: &SpaceLifecycle,
        snapshot: &LifecycleSnapshot,
        operation_id: UploadOperationId,
        upload_id: UploadId,
        item_id: ItemId,
        destination: StorageConnectionId,
        bundle: UploadBundle,
        policy: UploadPolicy,
        quota_snapshot: &UploadQuotaSnapshot,
        now: UnixSeconds,
    ) -> Result<(Self, UploadOutcome), UploadError> {
        let total = bundle.validated_total().ok_or(UploadError::InvalidBundle)?;
        policy.validate()?;
        let deadline = now
            .get()
            .checked_add(policy.reservation_ttl_secs)
            .map(UnixSeconds::new)
            .ok_or(UploadError::Overflow)?;
        if snapshot.space_id != lifecycle.space_id() {
            return Err(UploadError::SnapshotMismatch);
        }
        if !lifecycle.authorize_action(snapshot, Action::AddItem, now) {
            return Err(UploadError::NotAuthorized);
        }
        if quota_snapshot.owner != lifecycle.owner()
            || quota_snapshot.destination != destination
            || quota_snapshot.destination_owner != lifecycle.owner()
        {
            return Err(UploadError::SnapshotMismatch);
        }
        // Ảnh chụp quota là bằng chứng hệ thống: độ dài cửa sổ
        // cũng bị trần `max_evidence_window_secs` của chính sách
        // (đúng trần được chấp nhận), xét sau gắn kết chủ/đích ở
        // trên và trước xét dung lượng; `i128` để mốc cực trị
        // không tràn. Cửa sổ còn phải chứa `now` như cũ.
        let quota_window_len = i128::from(quota_snapshot.valid_until.get())
            - i128::from(quota_snapshot.observed_at.get());
        if quota_window_len > i128::from(policy.max_evidence_window_secs) {
            return Err(UploadError::EvidenceExpired);
        }
        check_window(quota_snapshot.observed_at, quota_snapshot.valid_until, now)?;
        let provider_reserved = match upload_admission(
            quota_snapshot.used,
            quota_snapshot.reserved_other,
            total,
            quota_snapshot.limit,
            quota_snapshot.provider_available,
            quota_snapshot.provider_reserved_other,
        ) {
            UploadAdmission::Allowed { .. } => true,
            UploadAdmission::AllowedProviderCapacityUnknown { .. } => false,
            UploadAdmission::Blocked(UploadBlocker::ProviderCapacity { .. }) => {
                return Err(UploadError::ProviderCapacityExceeded);
            }
            UploadAdmission::Blocked(
                UploadBlocker::AppQuota { .. } | UploadBlocker::Both { .. },
            ) => {
                return Err(UploadError::AppQuotaExceeded);
            }
        };
        let upload = Self {
            space_id: lifecycle.space_id(),
            upload_id,
            item_id,
            actor: snapshot.actor,
            device_id: snapshot.device_id,
            owner: lifecycle.owner(),
            destination,
            epoch: lifecycle.epoch(),
            policy_version: lifecycle.policy_version(),
            bundle,
            quota_bytes: total,
            provider_reserved,
            reserved_at: now,
            deadline,
            state: UploadState::Reserved,
            generation: 0,
            last_event_at: now,
            reserve_operation_id: operation_id,
            last_operation: None,
            max_evidence_window_secs: policy.max_evidence_window_secs,
        };
        let effects = upload.paired_quota_provider_effects(
            UploadEffect::ReserveQuota {
                owner: upload.owner,
                item_id: upload.item_id,
                bytes: upload.quota_bytes,
            },
            UploadEffect::ReserveProviderCapacity {
                destination: upload.destination,
                item_id: upload.item_id,
                bytes: upload.quota_bytes,
            },
        );
        Ok((upload, UploadOutcome::Applied { effects }))
    }

    fn check_clock(&self, now: UnixSeconds) -> Result<(), UploadError> {
        if now < self.last_event_at {
            Err(UploadError::ClockRollback)
        } else {
            Ok(())
        }
    }

    /// Cổng thử lại của mutation mang khóa idempotency (sau kiểm đồng
    /// hồ): cùng định danh + loại + chủ thể + tham số là thử lại
    /// (`Ok(true)`, vẫn phải kiểm ràng buộc/ủy quyền/bằng chứng hiện
    /// tại trước khi trả `AlreadyApplied`); tái dùng định danh đặt chỗ
    /// hoặc cùng định danh khác bất kỳ yếu tố nào là xung đột.
    fn begin_operation(
        &self,
        operation_id: UploadOperationId,
        kind: UploadOperationKind,
        actor: Option<AccountId>,
        parameters: UploadOperationParameters,
    ) -> Result<bool, UploadError> {
        if operation_id == self.reserve_operation_id {
            return Err(UploadError::OperationConflict);
        }
        match self.last_operation {
            Some(last) if last.id == operation_id => {
                if last.kind == kind && last.actor == actor && last.parameters == parameters {
                    Ok(true)
                } else {
                    Err(UploadError::OperationConflict)
                }
            }
            _ => Ok(false),
        }
    }

    /// Cổng trạng thái/deadline dùng chung của commit/hủy/hủy hệ
    /// thống, gọi đúng sau khi đã trả thử lại nếu có: chỉ `Reserved`
    /// và `now < deadline`, sai trạng thái xét trước quá deadline.
    fn check_reserved_before_deadline(&self, now: UnixSeconds) -> Result<(), UploadError> {
        if self.state != UploadState::Reserved {
            return Err(UploadError::InvalidState);
        }
        if now >= self.deadline {
            return Err(UploadError::DeadlinePassed);
        }
        Ok(())
    }

    /// Gắn bằng chứng với đúng upload này: space/upload/tệp, và đích
    /// khi bằng chứng mang đích (kiểm chứng/dọn; bằng chứng hủy hệ
    /// thống không mang đích nên truyền `None`). Chỉ gọi trước kiểm
    /// nội dung/cửa sổ, để tráo đối tượng luôn là lệch bằng chứng.
    fn check_evidence_binding(
        &self,
        space_id: SpaceId,
        upload_id: UploadId,
        item_id: ItemId,
        destination: Option<StorageConnectionId>,
    ) -> Result<(), UploadError> {
        if space_id != self.space_id
            || upload_id != self.upload_id
            || item_id != self.item_id
            || destination.is_some_and(|destination| destination != self.destination)
        {
            Err(UploadError::EvidenceMismatch)
        } else {
            Ok(())
        }
    }

    /// Cặp hiệu ứng quota/provider theo thứ tự đóng của đặt chỗ,
    /// commit và đóng sau dọn: hiệu ứng quota ứng dụng trước, hiệu
    /// ứng provider ngay sau chỉ khi đã đặt chỗ provider. Hiệu ứng
    /// provider được dựng sẵn ở nơi gọi và bị bỏ khi chưa đặt chỗ
    /// (giá trị thuần, không hiệu ứng phụ).
    fn paired_quota_provider_effects(
        &self,
        quota_effect: UploadEffect,
        provider_effect: UploadEffect,
    ) -> Vec<UploadEffect> {
        let mut effects = vec![quota_effect];
        if self.provider_reserved {
            effects.push(provider_effect);
        }
        effects
    }

    fn next_generation(&self) -> Result<u64, UploadError> {
        self.generation.checked_add(1).ok_or(UploadError::Overflow)
    }

    /// Chốt một lần ghi `Applied` đã kiểm tràn `generation` từ trước:
    /// trạng thái, `generation`, mốc sự kiện và thao tác cuối đi cùng
    /// nhau ở mọi đường ghi.
    fn apply(
        &mut self,
        generation: u64,
        state: UploadState,
        now: UnixSeconds,
        last_operation: Option<UploadLastOperation>,
    ) {
        self.state = state;
        self.generation = generation;
        self.last_event_at = now;
        self.last_operation = last_operation;
    }

    fn delete_temporary_effect(&self) -> UploadEffect {
        UploadEffect::DeleteTemporaryObjects {
            upload_id: self.upload_id,
            item_id: self.item_id,
            destination: self.destination,
            bundle: self.bundle,
        }
    }

    /// Vào chờ dọn từ `Reserved` (hủy/hủy hệ thống/hết hạn): hiệu ứng
    /// duy nhất là xóa đối tượng tạm, quota vẫn giữ tới khi đóng.
    fn enter_cleanup(
        &mut self,
        cause: UploadCleanupCause,
        now: UnixSeconds,
        last_operation: Option<UploadLastOperation>,
    ) -> Result<UploadOutcome, UploadError> {
        let generation = self.next_generation()?;
        let effects = vec![self.delete_temporary_effect()];
        self.apply(
            generation,
            UploadState::CleanupPending { cause, since: now },
            now,
            last_operation,
        );
        Ok(UploadOutcome::Applied { effects })
    }

    /// Cổng commit một tệp: chỉ `Reserved` và `now < deadline`, hàng
    /// rào lịch sử trong bản ghi còn khớp vòng đời hiện tại, ủy quyền
    /// `AddItem` hiện tại còn đúng và bằng chứng kiểm chứng
    /// đủ/đúng/toàn bộ `Verified` trong cửa sổ. Thứ tự kiểm cố định:
    /// đồng hồ → thử lại/xung đột → hàng rào bản ghi đối chiếu vòng
    /// đời + ảnh chụp hiện tại → ủy quyền → gắn bằng chứng
    /// (space/upload/tệp/đích) → nội dung bằng chứng → cửa sổ bằng
    /// chứng (chứa `now`, quan sát không trước mốc đặt chỗ, không dài
    /// hơn trần đã lưu) → trả thử lại nếu có → trạng thái/deadline →
    /// mutate; lỗi không mutate, hàng rào lệch không tự hủy, không xét
    /// lại hạn mức quota.
    ///
    /// Hiệu ứng theo thứ tự: chuyển đặt chỗ quota thành đã dùng, chuyển
    /// đặt chỗ provider (nếu có), công bố tệp, audit `ItemAdded`, thông
    /// báo phía kia nếu còn (người tải là chủ và có thành viên thì báo
    /// thành viên, người tải là thành viên thì báo chủ, chủ chưa có
    /// thành viên thì không thông báo). `Applied` kèm aggregate tệp
    /// `Present` để tầng gọi lưu cùng giao dịch với bản ghi upload,
    /// audit và outbox; thử lại `AlreadyApplied` không sinh tệp nữa.
    ///
    /// # Errors
    ///
    /// Hàng rào/ảnh chụp lệch, không đủ quyền, bằng chứng lệch/quá cửa
    /// sổ, sai trạng thái, quá deadline hoặc đồng hồ rollback.
    pub fn commit(
        &mut self,
        lifecycle: &SpaceLifecycle,
        snapshot: &LifecycleSnapshot,
        operation_id: UploadOperationId,
        verification: &UploadVerificationEvidence,
        now: UnixSeconds,
    ) -> Result<(UploadOutcome, Option<ItemDeletion>), UploadError> {
        self.check_clock(now)?;
        let parameters = UploadOperationParameters::Commit {
            original: verification.original,
            optimized: verification.optimized,
            preview: verification.preview,
        };
        let replay = self.begin_operation(
            operation_id,
            UploadOperationKind::Commit,
            Some(snapshot.actor),
            parameters,
        )?;
        // Ràng buộc hàng rào: vòng đời + ảnh chụp + đích phải khớp đúng
        // hàng rào đã chốt lúc đặt chỗ.
        if lifecycle.space_id() != self.space_id
            || snapshot.space_id != self.space_id
            || snapshot.actor != self.actor
            || snapshot.device_id != self.device_id
            || lifecycle.owner() != self.owner
            || snapshot.expected_owner != self.owner
            || lifecycle.epoch() != self.epoch
            || snapshot.epoch != self.epoch
            || lifecycle.policy_version() != self.policy_version
            || snapshot.policy_version != self.policy_version
        {
            return Err(UploadError::SnapshotMismatch);
        }
        if !lifecycle.authorize_action(snapshot, Action::AddItem, now) {
            return Err(UploadError::NotAuthorized);
        }
        // Gắn bằng chứng, rồi nội dung: tráo đối tượng/thiếu/thừa/sai
        // kích thước/không Verified đều là lệch bằng chứng kể cả khi
        // cũng quá cửa sổ.
        self.check_evidence_binding(
            verification.space_id,
            verification.upload_id,
            verification.item_id,
            Some(verification.destination),
        )?;
        for kind in [
            UploadObjectKind::Original,
            UploadObjectKind::Optimized,
            UploadObjectKind::Preview,
        ] {
            if !object_matches_declared(self.bundle.declared(kind), verification.object(kind)) {
                return Err(UploadError::EvidenceMismatch);
            }
        }
        check_evidence_window(
            verification.observed_at,
            verification.valid_until,
            self.reserved_at,
            self.max_evidence_window_secs,
            now,
        )?;
        if replay {
            return Ok((UploadOutcome::AlreadyApplied, None));
        }
        self.check_reserved_before_deadline(now)?;
        let generation = self.next_generation()?;
        let notify = if snapshot.actor == self.owner {
            lifecycle.member().map(|_| UploadNotifyTarget::Member)
        } else {
            Some(UploadNotifyTarget::Owner)
        };
        let mut effects = self.paired_quota_provider_effects(
            UploadEffect::ConvertQuotaReservationToUsed {
                owner: self.owner,
                item_id: self.item_id,
                bytes: self.quota_bytes,
            },
            UploadEffect::ConvertProviderReservationToUsed {
                destination: self.destination,
                item_id: self.item_id,
                bytes: self.quota_bytes,
            },
        );
        effects.push(UploadEffect::PublishItem {
            item_id: self.item_id,
            added_by: self.actor,
            quota_bytes: self.quota_bytes,
            epoch: self.epoch,
        });
        effects.push(UploadEffect::Audit(UploadAuditEvent {
            kind: UploadAuditKind::ItemAdded,
            space_id: self.space_id,
            item_id: self.item_id,
            actor: snapshot.actor,
            added_by: self.actor,
            quota_bytes: self.quota_bytes,
            epoch: self.epoch,
            occurred_at: now,
        }));
        if let Some(target) = notify {
            effects.push(UploadEffect::Notify {
                target,
                kind: UploadAuditKind::ItemAdded,
            });
        }
        let item = ItemDeletion::new_present(
            self.space_id,
            self.item_id,
            self.actor,
            self.quota_bytes,
            now,
        );
        self.apply(
            generation,
            UploadState::Committed { committed_at: now },
            now,
            Some(UploadLastOperation {
                id: operation_id,
                kind: UploadOperationKind::Commit,
                actor: Some(snapshot.actor),
                parameters,
            }),
        );
        Ok((UploadOutcome::Applied { effects }, Some(item)))
    }

    /// Chính người tải hủy upload trước deadline. Thứ tự kiểm: đồng
    /// hồ → thử lại/xung đột → đúng space/người tải/thiết bị đã đặt chỗ
    /// → tài khoản còn hoạt động và thiết bị là thiết bị chính còn hoạt
    /// động → trả thử lại nếu có → trạng thái/deadline → mutate. Không
    /// đòi `can_add`, tư cách thành viên, epoch/`policy_version`, chủ
    /// hiện tại hay `expected_owner` của ảnh chụp (hủy là hướng dọn dẹp
    /// an toàn, kể cả sau chuyển chủ, thành viên rời/thu hồi hay space
    /// đã `Deleted`); chủ hủy hộ, người khác, thiết bị khác và thiết bị
    /// phụ (AC-30) đều bị từ chối. Vào chờ dọn, hiệu ứng duy nhất là
    /// xóa đối tượng tạm.
    ///
    /// # Errors
    ///
    /// Định danh ảnh chụp lệch, tài khoản không hoạt động/thiết bị
    /// không phải thiết bị chính còn hoạt động, sai trạng thái, quá
    /// deadline hoặc đồng hồ rollback.
    pub fn cancel_by_actor(
        &mut self,
        snapshot: &LifecycleSnapshot,
        operation_id: UploadOperationId,
        now: UnixSeconds,
    ) -> Result<UploadOutcome, UploadError> {
        self.check_clock(now)?;
        let replay = self.begin_operation(
            operation_id,
            UploadOperationKind::CancelByActor,
            Some(snapshot.actor),
            UploadOperationParameters::CancelByActor,
        )?;
        if snapshot.space_id != self.space_id
            || snapshot.actor != self.actor
            || snapshot.device_id != self.device_id
        {
            return Err(UploadError::SnapshotMismatch);
        }
        if snapshot.account != AccountState::Active
            || snapshot.device != DeviceState::Active(DeviceContext::Primary)
        {
            return Err(UploadError::NotAuthorized);
        }
        if replay {
            return Ok(UploadOutcome::AlreadyApplied);
        }
        self.check_reserved_before_deadline(now)?;
        self.enter_cleanup(
            UploadCleanupCause::CancelledByActor,
            now,
            Some(UploadLastOperation {
                id: operation_id,
                kind: UploadOperationKind::CancelByActor,
                actor: Some(snapshot.actor),
                parameters: UploadOperationParameters::CancelByActor,
            }),
        )
    }

    /// Hệ thống hủy upload trước deadline theo bằng chứng gắn
    /// space/upload/tệp/nguyên nhân (hàng rào đổi hoặc provider thất
    /// bại vĩnh viễn). Thứ tự kiểm: đồng hồ → thử lại/xung đột → gắn
    /// bằng chứng → cửa sổ bằng chứng (chứa `now`, quan sát không trước
    /// mốc đặt chỗ, không dài hơn trần đã lưu) → trả thử lại nếu có →
    /// trạng thái/deadline → mutate. Vào chờ dọn, hiệu ứng duy nhất là
    /// xóa đối tượng tạm.
    ///
    /// # Errors
    ///
    /// Bằng chứng lệch/quá cửa sổ, sai trạng thái, quá deadline hoặc
    /// đồng hồ rollback.
    pub fn abort_by_system(
        &mut self,
        evidence: &UploadAbortEvidence,
        operation_id: UploadOperationId,
        now: UnixSeconds,
    ) -> Result<UploadOutcome, UploadError> {
        self.check_clock(now)?;
        let parameters = UploadOperationParameters::AbortBySystem {
            cause: evidence.cause,
        };
        let replay = self.begin_operation(
            operation_id,
            UploadOperationKind::AbortBySystem,
            None,
            parameters,
        )?;
        self.check_evidence_binding(
            evidence.space_id,
            evidence.upload_id,
            evidence.item_id,
            None,
        )?;
        check_evidence_window(
            evidence.observed_at,
            evidence.valid_until,
            self.reserved_at,
            self.max_evidence_window_secs,
            now,
        )?;
        if replay {
            return Ok(UploadOutcome::AlreadyApplied);
        }
        self.check_reserved_before_deadline(now)?;
        self.enter_cleanup(
            evidence.cause.cleanup_cause(),
            now,
            Some(UploadLastOperation {
                id: operation_id,
                kind: UploadOperationKind::AbortBySystem,
                actor: None,
                parameters,
            }),
        )
    }

    /// Quan sát thời gian, idempotent: `Reserved` chưa tới deadline là
    /// `NoChange`, tại/sau deadline vào chờ dọn nguyên nhân `Expired`
    /// và phát xóa đối tượng tạm đúng một lần; trạng thái khác là
    /// `NoChange`. `NoChange` không tăng `generation`, không tiến mốc
    /// sự kiện.
    ///
    /// # Errors
    ///
    /// Đồng hồ rollback hoặc tràn `generation`.
    pub fn observe_time(&mut self, now: UnixSeconds) -> Result<UploadOutcome, UploadError> {
        self.check_clock(now)?;
        if self.state != UploadState::Reserved || now < self.deadline {
            return Ok(UploadOutcome::NoChange);
        }
        self.enter_cleanup(UploadCleanupCause::Expired, now, None)
    }

    /// Xác nhận dọn đối tượng tạm xong. Thứ tự kiểm: đồng hồ → gắn
    /// bằng chứng space/upload/tệp/đích + `Complete` (chứng thực không
    /// còn đối tượng tạm của upload ở đích) + tập loại đã dọn khớp đúng
    /// bundle + `deleted_bytes_observed` trong `0..=tổng` (hủy sớm 0,
    /// tải dở nhỏ hơn tổng vẫn đóng; vượt tổng bị từ chối) → trạng
    /// thái → mutate. Chỉ `CleanupPending` mới đóng và giải phóng đặt
    /// chỗ quota (rồi provider nếu có) đúng một lần;
    /// `Incomplete`/`Unknown`/thiếu-thừa loại/tráo gắn kết/vượt tổng bị
    /// từ chối không mutate, kể cả ở `Closed`. Lặp bằng chứng `Complete`
    /// khớp gắn kết/tập loại ở `Closed` là `NoChange`, không phát lại
    /// giải phóng.
    ///
    /// # Errors
    ///
    /// Bằng chứng lệch, sai trạng thái hoặc đồng hồ rollback.
    pub fn confirm_cleanup(
        &mut self,
        evidence: &UploadCleanupEvidence,
        now: UnixSeconds,
    ) -> Result<UploadOutcome, UploadError> {
        self.check_clock(now)?;
        self.check_evidence_binding(
            evidence.space_id,
            evidence.upload_id,
            evidence.item_id,
            Some(evidence.destination),
        )?;
        if evidence.outcome != UploadCleanupOutcome::Complete
            || evidence.cleaned_kinds.original != self.bundle.original.is_some()
            || evidence.cleaned_kinds.optimized != self.bundle.optimized.is_some()
            || evidence.cleaned_kinds.preview != self.bundle.preview.is_some()
            || evidence.deleted_bytes_observed > self.quota_bytes
        {
            return Err(UploadError::EvidenceMismatch);
        }
        let (cause, since) = match self.state {
            UploadState::CleanupPending { cause, since } => (cause, since),
            UploadState::Closed { .. } => return Ok(UploadOutcome::NoChange),
            UploadState::Reserved | UploadState::Committed { .. } => {
                return Err(UploadError::InvalidState);
            }
        };
        let generation = self.next_generation()?;
        let effects = self.paired_quota_provider_effects(
            UploadEffect::ReleaseQuotaReservation {
                owner: self.owner,
                item_id: self.item_id,
                bytes: self.quota_bytes,
            },
            UploadEffect::ReleaseProviderReservation {
                destination: self.destination,
                item_id: self.item_id,
                bytes: self.quota_bytes,
            },
        );
        let last_operation = self.last_operation;
        self.apply(
            generation,
            UploadState::Closed {
                cause,
                cleanup_since: since,
                closed_at: now,
            },
            now,
            last_operation,
        );
        Ok(UploadOutcome::Applied { effects })
    }
}

/// Bản ghi lưu trữ của aggregate upload. Trường riêng, không `Clone`:
/// tầng gọi dựng bằng `SpaceItemUploadRecord::from_storage` từ hàng
/// CSDL và lưu bản từ [`SpaceItemUpload::to_record`] trong cùng giao
/// dịch/CAS `generation` với hiệu ứng đã phát.
pub struct SpaceItemUploadRecord {
    space_id: SpaceId,
    upload_id: UploadId,
    item_id: ItemId,
    actor: AccountId,
    device_id: DeviceId,
    owner: AccountId,
    destination: StorageConnectionId,
    epoch: Epoch,
    policy_version: PolicyVersion,
    bundle: UploadBundle,
    quota_bytes: ByteCount,
    provider_reserved: bool,
    reserved_at: UnixSeconds,
    deadline: UnixSeconds,
    state: UploadState,
    generation: u64,
    last_event_at: UnixSeconds,
    reserve_operation_id: UploadOperationId,
    last_operation: Option<UploadLastOperation>,
    max_evidence_window_secs: i64,
}

upload_getters!(SpaceItemUpload, SpaceItemUploadRecord);

impl SpaceItemUploadRecord {
    /// Dựng bản ghi từ một hàng CSDL. Tính nhất quán kiểm ở
    /// `SpaceItemUpload::rehydrate`, không ở đây.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn from_storage(
        space_id: SpaceId,
        upload_id: UploadId,
        item_id: ItemId,
        actor: AccountId,
        device_id: DeviceId,
        owner: AccountId,
        destination: StorageConnectionId,
        epoch: Epoch,
        policy_version: PolicyVersion,
        bundle: UploadBundle,
        quota_bytes: ByteCount,
        provider_reserved: bool,
        reserved_at: UnixSeconds,
        deadline: UnixSeconds,
        state: UploadState,
        generation: u64,
        last_event_at: UnixSeconds,
        reserve_operation_id: UploadOperationId,
        last_operation: Option<UploadLastOperation>,
        max_evidence_window_secs: i64,
    ) -> Self {
        Self {
            space_id,
            upload_id,
            item_id,
            actor,
            device_id,
            owner,
            destination,
            epoch,
            policy_version,
            bundle,
            quota_bytes,
            provider_reserved,
            reserved_at,
            deadline,
            state,
            generation,
            last_event_at,
            reserve_operation_id,
            last_operation,
            max_evidence_window_secs,
        }
    }
}

impl SpaceItemUpload {
    /// Bản ghi để tầng gọi lưu trong cùng giao dịch/CAS `generation`
    /// với hiệu ứng đã phát.
    #[must_use]
    pub fn to_record(&self) -> SpaceItemUploadRecord {
        SpaceItemUploadRecord {
            space_id: self.space_id,
            upload_id: self.upload_id,
            item_id: self.item_id,
            actor: self.actor,
            device_id: self.device_id,
            owner: self.owner,
            destination: self.destination,
            epoch: self.epoch,
            policy_version: self.policy_version,
            bundle: self.bundle,
            quota_bytes: self.quota_bytes,
            provider_reserved: self.provider_reserved,
            reserved_at: self.reserved_at,
            deadline: self.deadline,
            state: self.state,
            generation: self.generation,
            last_event_at: self.last_event_at,
            reserve_operation_id: self.reserve_operation_id,
            last_operation: self.last_operation,
            max_evidence_window_secs: self.max_evidence_window_secs,
        }
    }

    /// Dựng lại aggregate từ bản ghi CSDL, kiểm toàn bộ nhất quán và đối
    /// chiếu đủ hàng rào lịch sử kỳ vọng độc lập (xem
    /// [`ExpectedUploadBinding`]: suy từ hàng chỉ mục đặt chỗ/sổ quota
    /// theo `item_id` — hàng đó phải lưu cả `reserve_operation_id` —
    /// không phải hàng space hiện tại, không chép từ bản ghi; lệch
    /// `reserve_operation_id` cũng là
    /// [`UploadError::SnapshotMismatch`]). Epoch/`policy_version`/chủ/
    /// đích hiện tại đã đổi không chặn dựng lại: aggregate dựng lại dùng để hủy/hủy hệ thống/hết
    /// hạn/dọn dẹp/thử lại, còn commit tự đối chiếu hàng rào lịch sử
    /// với vòng đời hiện tại. Bản ghi không thể sinh từ đường thật bị
    /// từ chối: bundle/tổng sai, trần cửa sổ bằng chứng ngoài
    /// `1..=900` (kiểm sau hàng rào: hàng rào lệch là
    /// `SnapshotMismatch` trước, cả hai phía cùng 901 là
    /// `InvalidRecord`),
    /// deadline không sau mốc đặt chỗ, commit/hủy/hủy hệ thống tại/sau
    /// deadline, hết hạn trước deadline, đóng trước mốc chờ dọn,
    /// `generation` không chính xác theo trạng thái, thao tác cuối
    /// thiếu/thừa/sai loại/chủ thể/tham số theo trạng thái/nguyên nhân
    /// (kể cả tóm tắt kiểm chứng của commit không khớp bundle), mốc sự
    /// kiện lệch mốc vào trạng thái, hoặc mốc sự kiện ở tương lai so
    /// với `now`.
    ///
    /// # Errors
    ///
    /// [`UploadError::InvalidRecord`] khi bất kỳ bất biến nào vỡ,
    /// [`UploadError::SnapshotMismatch`] khi hàng rào lịch sử lệch.
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn rehydrate(
        record: SpaceItemUploadRecord,
        expected: &ExpectedUploadBinding,
        now: UnixSeconds,
    ) -> Result<Self, UploadError> {
        if record.space_id != expected.space_id
            || record.upload_id != expected.upload_id
            || record.item_id != expected.item_id
            || record.reserve_operation_id != expected.reserve_operation_id
            || record.actor != expected.actor
            || record.device_id != expected.device_id
            || record.owner != expected.owner_at_reserve
            || record.destination != expected.destination
            || record.epoch != expected.epoch
            || record.policy_version != expected.policy_version
            || record.bundle != expected.bundle
            || record.quota_bytes != expected.total
            || record.provider_reserved != expected.provider_reserved
            || record.reserved_at != expected.reserved_at
            || record.deadline != expected.deadline
            || record.max_evidence_window_secs != expected.max_evidence_window_secs
        {
            return Err(UploadError::SnapshotMismatch);
        }
        let invalid = UploadError::InvalidRecord;
        if record.bundle.validated_total() != Some(record.quota_bytes)
            || record.max_evidence_window_secs <= 0
            || record.max_evidence_window_secs > crate::cto_policy::SYSTEM_EVIDENCE_WINDOW_SECS
            || record.deadline <= record.reserved_at
            || record
                .deadline
                .get()
                .checked_sub(record.reserved_at.get())
                .is_none_or(|ttl| ttl > crate::cto_policy::UPLOAD_RESERVATION_TTL_SECS)
            || record.last_event_at > now
        {
            return Err(invalid);
        }
        // generation chính xác, mốc sự kiện đúng mốc vào trạng thái, và
        // quan hệ mốc trạng thái với mốc đặt chỗ/deadline.
        let (expected_generation, state_at) = match record.state {
            UploadState::Reserved => (0, record.reserved_at),
            UploadState::Committed { committed_at } => {
                if committed_at < record.reserved_at || committed_at >= record.deadline {
                    return Err(invalid);
                }
                (1, committed_at)
            }
            UploadState::CleanupPending { cause, since } => {
                if !cleanup_since_valid(cause, since, record.reserved_at, record.deadline) {
                    return Err(invalid);
                }
                (1, since)
            }
            UploadState::Closed {
                cause,
                cleanup_since,
                closed_at,
            } => {
                if !cleanup_since_valid(cause, cleanup_since, record.reserved_at, record.deadline)
                    || closed_at < cleanup_since
                {
                    return Err(invalid);
                }
                (2, closed_at)
            }
        };
        if record.generation != expected_generation || record.last_event_at != state_at {
            return Err(invalid);
        }
        // Thao tác cuối nhất quán trạng thái/nguyên nhân: Reserved và
        // hết hạn không có thao tác cuối; commit/hủy/hủy hệ thống có
        // đúng loại/chủ thể/tham số của đường đã đi.
        let last_ok = match (record.state, record.last_operation) {
            (UploadState::Reserved, None) => true,
            (UploadState::Committed { .. }, Some(last)) => {
                last.kind == UploadOperationKind::Commit
                    && last.actor == Some(record.actor)
                    && commit_parameters_match_bundle(last.parameters, record.bundle)
            }
            (
                UploadState::CleanupPending { cause, .. } | UploadState::Closed { cause, .. },
                last,
            ) => match cause {
                UploadCleanupCause::CancelledByActor => last.is_some_and(|last| {
                    last.kind == UploadOperationKind::CancelByActor
                        && last.actor == Some(record.actor)
                        && last.parameters == UploadOperationParameters::CancelByActor
                }),
                UploadCleanupCause::FenceChanged
                | UploadCleanupCause::ProviderDefinitiveFailure => {
                    let abort_cause = match cause {
                        UploadCleanupCause::FenceChanged => UploadAbortCause::FenceChanged,
                        _ => UploadAbortCause::ProviderDefinitiveFailure,
                    };
                    last.is_some_and(|last| {
                        last.kind == UploadOperationKind::AbortBySystem
                            && last.actor.is_none()
                            && last.parameters
                                == UploadOperationParameters::AbortBySystem { cause: abort_cause }
                    })
                }
                UploadCleanupCause::Expired => last.is_none(),
            },
            _ => false,
        };
        if !last_ok
            || record
                .last_operation
                .is_some_and(|last| last.id == record.reserve_operation_id)
        {
            return Err(invalid);
        }
        Ok(Self {
            space_id: record.space_id,
            upload_id: record.upload_id,
            item_id: record.item_id,
            actor: record.actor,
            device_id: record.device_id,
            owner: record.owner,
            destination: record.destination,
            epoch: record.epoch,
            policy_version: record.policy_version,
            bundle: record.bundle,
            quota_bytes: record.quota_bytes,
            provider_reserved: record.provider_reserved,
            reserved_at: record.reserved_at,
            deadline: record.deadline,
            state: record.state,
            generation: record.generation,
            last_event_at: record.last_event_at,
            reserve_operation_id: record.reserve_operation_id,
            last_operation: record.last_operation,
            max_evidence_window_secs: record.max_evidence_window_secs,
        })
    }
}

/// Mốc vào chờ dọn khả thi theo nguyên nhân: hủy/hủy hệ thống trong
/// `[reserved_at, deadline)`, hết hạn tại/sau deadline (và không trước
/// mốc đặt chỗ, vốn trước deadline).
fn cleanup_since_valid(
    cause: UploadCleanupCause,
    since: UnixSeconds,
    reserved_at: UnixSeconds,
    deadline: UnixSeconds,
) -> bool {
    match cause {
        UploadCleanupCause::CancelledByActor
        | UploadCleanupCause::FenceChanged
        | UploadCleanupCause::ProviderDefinitiveFailure => reserved_at <= since && since < deadline,
        UploadCleanupCause::Expired => since >= deadline,
    }
}

/// Một đối tượng kiểm chứng khớp khai trong bundle: cùng hiện diện
/// (thiếu/thừa đều lệch), kích thước thực bằng đúng kích thước khai và
/// toàn vẹn `Verified`. Dùng chung cho bằng chứng commit tươi và tóm
/// tắt kiểm chứng đã ghi khi dựng lại bản ghi `Committed`.
fn object_matches_declared(
    declared: Option<ByteCount>,
    object: Option<ObjectVerification>,
) -> bool {
    match (declared, object) {
        (None, None) => true,
        (Some(declared), Some(object)) => {
            object.actual_bytes == declared && object.integrity == ObjectIntegrity::Verified
        }
        (None, Some(_)) | (Some(_), None) => false,
    }
}

/// Tóm tắt kiểm chứng đã ghi của một commit phải đúng bundle: cùng tập
/// loại, kích thước thực bằng khai, toàn bộ `Verified`.
fn commit_parameters_match_bundle(
    parameters: UploadOperationParameters,
    bundle: UploadBundle,
) -> bool {
    let UploadOperationParameters::Commit {
        original,
        optimized,
        preview,
    } = parameters
    else {
        return false;
    };
    [
        (bundle.original, original),
        (bundle.optimized, optimized),
        (bundle.preview, preview),
    ]
    .into_iter()
    .all(|(declared, object)| object_matches_declared(declared, object))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{LifecycleOperationId, TransferId};
    use crate::lease::MembershipState;
    use crate::lifecycle::{
        CloudPolicyEvidence, CloudPolicyState, CopyVerification, DeleteMode, ExpiryBehavior,
        ExpiryEvidence, LifecyclePhase, ProviderDeletionEvidence, ProviderDeletionOutcome,
        RecipientCapacityEvidence, RecipientCloudReadiness, RecipientCloudReadinessEvidence,
        RecipientOwnershipEvidence, SensitiveOperationEvidence, SensitiveOperationKind,
    };
    use crate::permission::{DeviceContext, MemberPermissions};
    use crate::sensitive_action::AccountRestriction;
    use crate::space::Role;
    use uuid::Uuid;

    const T0: i64 = 1_700_000_000;
    const TTL: i64 = 3600;
    const TOTAL: u64 = 150;
    const ALL: MemberPermissions = MemberPermissions {
        can_view: true,
        can_add: true,
        can_delete_own_items: true,
        can_delete_space: true,
    };
    const NO_ADD: MemberPermissions = MemberPermissions {
        can_add: false,
        ..ALL
    };

    fn at(offset: i64) -> UnixSeconds {
        UnixSeconds::new(T0 + offset)
    }

    fn account(n: u128) -> AccountId {
        AccountId::from_uuid(Uuid::from_u128(n)).unwrap()
    }

    fn op(n: u128) -> UploadOperationId {
        UploadOperationId::from_uuid(Uuid::from_u128(10_000 + n)).unwrap()
    }

    struct Fx {
        space: SpaceId,
        owner: AccountId,
        member: AccountId,
        outsider: AccountId,
        owner_device: DeviceId,
        member_device: DeviceId,
        upload: UploadId,
        item: ItemId,
        destination: StorageConnectionId,
    }

    impl Fx {
        fn device_for(&self, actor: AccountId) -> DeviceId {
            if actor == self.owner {
                self.owner_device
            } else {
                self.member_device
            }
        }
    }

    fn fx() -> Fx {
        Fx {
            space: SpaceId::from_uuid(Uuid::from_u128(100)).unwrap(),
            owner: account(1),
            member: account(2),
            outsider: account(3),
            owner_device: DeviceId::from_uuid(Uuid::from_u128(201)).unwrap(),
            member_device: DeviceId::from_uuid(Uuid::from_u128(202)).unwrap(),
            upload: UploadId::from_uuid(Uuid::from_u128(300)).unwrap(),
            item: ItemId::from_uuid(Uuid::from_u128(400)).unwrap(),
            destination: StorageConnectionId::from_uuid(Uuid::from_u128(500)).unwrap(),
        }
    }

    fn lc(f: &Fx, member: Option<AccountId>) -> SpaceLifecycle {
        SpaceLifecycle::new(
            f.space,
            f.owner,
            member,
            DeleteMode::Recovery24h,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            at(0),
        )
        .unwrap()
    }

    fn lc_active(f: &Fx) -> SpaceLifecycle {
        lc(f, Some(f.member))
    }

    fn snap(f: &Fx, space: &SpaceLifecycle, actor: AccountId) -> LifecycleSnapshot {
        let role = if actor == space.owner() {
            Role::Owner
        } else {
            Role::Member
        };
        LifecycleSnapshot {
            space_id: f.space,
            actor,
            device_id: f.device_for(actor),
            account: AccountState::Active,
            membership: MembershipState::Active(role),
            member_permissions: ALL,
            device: DeviceState::Active(DeviceContext::Primary),
            expected_owner: space.owner(),
            expected_member: space.member(),
            epoch: space.epoch(),
            policy_version: space.policy_version(),
            restriction: AccountRestriction::None,
        }
    }

    fn bundle() -> UploadBundle {
        UploadBundle {
            original: Some(ByteCount::new(100)),
            optimized: Some(ByteCount::new(40)),
            preview: Some(ByteCount::new(10)),
        }
    }

    const MAX_EVIDENCE_WINDOW: i64 = 900;

    fn policy() -> UploadPolicy {
        UploadPolicy {
            reservation_ttl_secs: TTL,
            max_reservation_ttl_secs: TTL,
            max_evidence_window_secs: MAX_EVIDENCE_WINDOW,
        }
    }

    fn quota(f: &Fx, now: UnixSeconds) -> UploadQuotaSnapshot {
        UploadQuotaSnapshot {
            owner: f.owner,
            destination: f.destination,
            destination_owner: f.owner,
            used: ByteCount::new(0),
            reserved_other: ByteCount::new(0),
            limit: ByteCount::new(1000),
            provider_available: Some(ByteCount::new(1000)),
            provider_reserved_other: ByteCount::new(0),
            observed_at: UnixSeconds::new(now.get().saturating_sub(10)),
            valid_until: UnixSeconds::new(now.get().saturating_add(300)),
        }
    }

    fn do_reserve(
        f: &Fx,
        space: &SpaceLifecycle,
        snapshot: &LifecycleSnapshot,
        now: UnixSeconds,
    ) -> Result<(SpaceItemUpload, UploadOutcome), UploadError> {
        SpaceItemUpload::reserve(
            space,
            snapshot,
            op(1),
            f.upload,
            f.item,
            f.destination,
            bundle(),
            policy(),
            &quota(f, now),
            now,
        )
    }

    fn reserved(f: &Fx, space: &SpaceLifecycle, actor: AccountId) -> SpaceItemUpload {
        do_reserve(f, space, &snap(f, space, actor), at(0))
            .unwrap()
            .0
    }

    fn verified(size: u64) -> Option<ObjectVerification> {
        Some(ObjectVerification {
            actual_bytes: ByteCount::new(size),
            integrity: ObjectIntegrity::Verified,
        })
    }

    fn verification(
        f: &Fx,
        upload: &SpaceItemUpload,
        now: UnixSeconds,
    ) -> UploadVerificationEvidence {
        let b = upload.bundle();
        UploadVerificationEvidence {
            space_id: f.space,
            upload_id: upload.upload_id(),
            item_id: upload.item_id(),
            destination: upload.destination(),
            original: b.original.and_then(|s| verified(s.get())),
            optimized: b.optimized.and_then(|s| verified(s.get())),
            preview: b.preview.and_then(|s| verified(s.get())),
            observed_at: UnixSeconds::new(now.get().saturating_sub(10)),
            valid_until: UnixSeconds::new(now.get().saturating_add(300)),
        }
    }

    fn abort_ev(
        f: &Fx,
        upload: &SpaceItemUpload,
        cause: UploadAbortCause,
        now: UnixSeconds,
    ) -> UploadAbortEvidence {
        UploadAbortEvidence {
            space_id: f.space,
            upload_id: upload.upload_id(),
            item_id: upload.item_id(),
            cause,
            observed_at: UnixSeconds::new(now.get().saturating_sub(10)),
            valid_until: UnixSeconds::new(now.get().saturating_add(300)),
        }
    }

    fn cleanup_ev(
        f: &Fx,
        upload: &SpaceItemUpload,
        outcome: UploadCleanupOutcome,
        deleted: u64,
    ) -> UploadCleanupEvidence {
        UploadCleanupEvidence {
            space_id: f.space,
            upload_id: upload.upload_id(),
            item_id: upload.item_id(),
            destination: upload.destination(),
            outcome,
            cleaned_kinds: UploadCleanupKinds {
                original: upload.bundle().original.is_some(),
                optimized: upload.bundle().optimized.is_some(),
                preview: upload.bundle().preview.is_some(),
            },
            deleted_bytes_observed: ByteCount::new(deleted),
        }
    }

    fn effects(outcome: UploadOutcome) -> Vec<UploadEffect> {
        match outcome {
            UploadOutcome::Applied { effects } => effects,
            other => panic!("expected Applied, got {other:?}"),
        }
    }

    fn has_publish_or_notify(effects: &[UploadEffect]) -> bool {
        effects.iter().any(|e| {
            matches!(
                e,
                UploadEffect::PublishItem { .. }
                    | UploadEffect::Audit(_)
                    | UploadEffect::Notify { .. }
            )
        })
    }

    fn has_release(effects: &[UploadEffect]) -> bool {
        effects.iter().any(|e| {
            matches!(
                e,
                UploadEffect::ReleaseQuotaReservation { .. }
                    | UploadEffect::ReleaseProviderReservation { .. }
            )
        })
    }

    fn lc_op(n: u128) -> LifecycleOperationId {
        LifecycleOperationId::from_uuid(Uuid::from_u128(700 + n)).unwrap()
    }

    fn sensitive(
        f: &Fx,
        actor: AccountId,
        operation_id: LifecycleOperationId,
        kind: SensitiveOperationKind,
        now: UnixSeconds,
    ) -> SensitiveOperationEvidence {
        SensitiveOperationEvidence {
            actor,
            device_id: f.device_for(actor),
            space_id: f.space,
            operation_id,
            kind,
            observed_at: UnixSeconds::new(now.get().saturating_sub(10)),
            valid_until: UnixSeconds::new(now.get().saturating_add(290)),
        }
    }

    /// Ảnh chụp trung thực của người đã rời/bị loại: không còn tư cách
    /// thành viên, không `can_add`, nhưng chủ/thành viên/epoch/policy
    /// kỳ vọng lấy từ vòng đời hiện tại.
    fn departed_snapshot(f: &Fx, space: &SpaceLifecycle, actor: AccountId) -> LifecycleSnapshot {
        let mut snapshot = snap(f, space, actor);
        snapshot.membership = MembershipState::NotMember;
        snapshot.member_permissions = NO_ADD;
        snapshot
    }

    /// Chuyển chủ thật qua vòng đời: yêu cầu → chép → commit, chủ mới
    /// là thành viên, epoch/policy xoay, chủ cũ bị loại.
    fn transfer_to_member(f: &Fx, space: &mut SpaceLifecycle) {
        let request_op = lc_op(10);
        space
            .request_transfer(
                &snap(f, space, f.owner),
                request_op,
                TransferId::from_uuid(Uuid::from_u128(710)).unwrap(),
                &sensitive(
                    f,
                    f.owner,
                    request_op,
                    SensitiveOperationKind::TransferOwnership,
                    at(1),
                ),
                at(1),
            )
            .unwrap();
        let copy_op = lc_op(11);
        space
            .begin_transfer_copy(
                &snap(f, space, f.member),
                copy_op,
                &sensitive(
                    f,
                    f.member,
                    copy_op,
                    SensitiveOperationKind::BeginTransferCopy,
                    at(2),
                ),
                &RecipientCloudReadinessEvidence {
                    space_id: f.space,
                    recipient: f.member,
                    state: RecipientCloudReadiness::Ready {
                        available: ByteCount::new(1000),
                        required: ByteCount::new(0),
                    },
                    observed_at: at(0),
                    valid_until: at(900),
                },
                at(2),
            )
            .unwrap();
        let commit_op = lc_op(12);
        let mut invite_slot = crate::invite::SpaceInviteSlot::new(f.space, f.owner);
        let transfer_outcome = space
            .commit_transfer_with_invite(
                &mut invite_slot,
                &snap(f, space, f.member),
                commit_op,
                &sensitive(
                    f,
                    f.member,
                    commit_op,
                    SensitiveOperationKind::CommitTransfer,
                    at(3),
                ),
                &CopyVerification::Complete {
                    space_id: f.space,
                    transfer_id: TransferId::from_uuid(Uuid::from_u128(710)).unwrap(),
                    total: ByteCount::ZERO,
                    verified: ByteCount::ZERO,
                    destination_still_connected: true,
                    observed_at: at(0),
                    valid_until: at(900),
                },
                &RecipientCapacityEvidence {
                    space_id: f.space,
                    recipient: f.member,
                    used_after: ByteCount::ZERO,
                    limit: ByteCount::new(1000),
                    observed_at: at(0),
                    valid_until: at(900),
                },
                &RecipientOwnershipEvidence {
                    space_id: f.space,
                    recipient: f.member,
                    owned_spaces_before_transfer: 0,
                    max_owned_spaces: 5,
                    observed_at: at(0),
                    valid_until: at(900),
                },
                at(3),
            )
            .unwrap();
        assert_eq!(invite_slot.owner_id(), space.owner());
        assert!(matches!(
            transfer_outcome.transition(),
            crate::lifecycle::TransitionOutcome::Applied { .. }
        ));
        assert_eq!(space.owner(), f.member);
        assert_eq!(space.member(), None);
    }

    /// Xóa space thật tới `Deleted` (chế độ xóa ngay + provider xác
    /// nhận xong).
    fn delete_space_fully(f: &Fx, space: &mut SpaceLifecycle) {
        let delete_op = lc_op(20);
        space
            .request_delete(
                &snap(f, space, f.owner),
                delete_op,
                &sensitive(
                    f,
                    f.owner,
                    delete_op,
                    SensitiveOperationKind::DeleteSpace,
                    at(1),
                ),
                at(1),
            )
            .unwrap();
        space
            .confirm_provider_deletion(
                &ProviderDeletionEvidence {
                    space_id: f.space,
                    total: ByteCount::ZERO,
                    deleted: ByteCount::ZERO,
                    outcome: ProviderDeletionOutcome::Complete,
                    observed_at: at(0),
                    valid_until: at(900),
                },
                at(2),
            )
            .unwrap();
        assert!(matches!(space.phase(), LifecyclePhase::Deleted { .. }));
    }

    /// Vòng đời `Open` ở `policy_version` 2: hàng rào của upload đặt
    /// trên nó khớp vòng đời đã chuyển trạng thái (mỗi chuyển trạng
    /// thái dưới đây tăng policy 1 → 2, epoch giữ nguyên), để test
    /// commit cô lập được cổng ủy quyền theo trạng thái thay vì lệch
    /// hàng rào.
    fn aligned_open(f: &Fx) -> SpaceLifecycle {
        SpaceLifecycle::new(
            f.space,
            f.owner,
            Some(f.member),
            DeleteMode::Recovery24h,
            Epoch::INITIAL,
            PolicyVersion::new(2),
            at(0),
        )
        .unwrap()
    }

    fn aligned_reserved(f: &Fx, actor: AccountId) -> SpaceItemUpload {
        let space = aligned_open(f);
        do_reserve(f, &space, &snap(f, &space, actor), at(0))
            .unwrap()
            .0
    }

    fn transfer_pending_lc(f: &Fx) -> SpaceLifecycle {
        let mut space = lc_active(f);
        let operation = lc_op(30);
        space
            .begin_account_closure_transfer(
                &snap(f, &space, f.owner),
                operation,
                TransferId::from_uuid(Uuid::from_u128(730)).unwrap(),
                &sensitive(
                    f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::AccountClosureTransfer,
                    at(1),
                ),
                at(1),
            )
            .unwrap();
        space
    }

    fn recovery_hold_lc(f: &Fx) -> SpaceLifecycle {
        let mut space = lc_active(f);
        let operation = lc_op(31);
        space
            .request_delete(
                &snap(f, &space, f.owner),
                operation,
                &sensitive(
                    f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(1),
                ),
                at(1),
            )
            .unwrap();
        assert!(matches!(space.phase(), LifecyclePhase::RecoveryHold { .. }));
        space
    }

    fn locked_cloud_lc(f: &Fx) -> SpaceLifecycle {
        let mut space = lc_active(f);
        space
            .set_cloud_quota_policy_lock(
                lc_op(32),
                &CloudPolicyEvidence {
                    space_id: f.space,
                    owner: f.owner,
                    state: CloudPolicyState::Locked,
                    observed_at: at(0),
                    valid_until: at(900),
                },
                at(1),
            )
            .unwrap();
        space
    }

    fn expired_lc(f: &Fx) -> SpaceLifecycle {
        let mut space = lc_active(f);
        space
            .observe_space_expiry(
                lc_op(33),
                &ExpiryEvidence {
                    space_id: f.space,
                    deadline: at(1),
                    behavior: ExpiryBehavior::CeaseAccess,
                    observed_at: at(0),
                    valid_until: at(900),
                },
                at(1),
            )
            .unwrap();
        assert!(space.expired_awaiting_extension());
        space
    }

    fn copying_lc(f: &Fx) -> SpaceLifecycle {
        let mut space = lc_active(f);
        let request_op = lc_op(34);
        space
            .request_transfer(
                &snap(f, &space, f.owner),
                request_op,
                TransferId::from_uuid(Uuid::from_u128(734)).unwrap(),
                &sensitive(
                    f,
                    f.owner,
                    request_op,
                    SensitiveOperationKind::TransferOwnership,
                    at(1),
                ),
                at(1),
            )
            .unwrap();
        let copy_op = lc_op(35);
        space
            .begin_transfer_copy(
                &snap(f, &space, f.member),
                copy_op,
                &sensitive(
                    f,
                    f.member,
                    copy_op,
                    SensitiveOperationKind::BeginTransferCopy,
                    at(2),
                ),
                &RecipientCloudReadinessEvidence {
                    space_id: f.space,
                    recipient: f.member,
                    state: RecipientCloudReadiness::Ready {
                        available: ByteCount::new(1000),
                        required: ByteCount::new(0),
                    },
                    observed_at: at(0),
                    valid_until: at(900),
                },
                at(2),
            )
            .unwrap();
        space
    }

    #[test]
    fn reserve_owner_and_member_happy_effects_and_fence() {
        let f = fx();
        let space = lc_active(&f);
        for actor in [f.owner, f.member] {
            let (upload, outcome) =
                do_reserve(&f, &space, &snap(&f, &space, actor), at(0)).unwrap();
            assert_eq!(
                effects(outcome),
                vec![
                    UploadEffect::ReserveQuota {
                        owner: f.owner,
                        item_id: f.item,
                        bytes: ByteCount::new(TOTAL),
                    },
                    UploadEffect::ReserveProviderCapacity {
                        destination: f.destination,
                        item_id: f.item,
                        bytes: ByteCount::new(TOTAL),
                    },
                ]
            );
            assert_eq!(upload.state(), UploadState::Reserved);
            assert_eq!(upload.generation(), 0);
            assert_eq!(upload.actor(), actor);
            assert_eq!(upload.owner(), f.owner);
            assert_eq!(upload.quota_bytes(), ByteCount::new(TOTAL));
            assert!(upload.provider_reserved());
            assert_eq!(upload.reserved_at(), at(0));
            assert_eq!(upload.deadline(), at(TTL));
            assert_eq!(upload.last_event_at(), at(0));
            assert_eq!(upload.epoch(), space.epoch());
            assert_eq!(upload.policy_version(), space.policy_version());
            assert_eq!(upload.last_operation(), None);
        }
    }

    #[test]
    fn cto_policy_bounds_reservation_ttl_plus_minus_one_extremes() {
        let f = fx();
        let space = lc_active(&f);
        let snapshot = snap(&f, &space, f.owner);
        for (ttl, max_ttl, ok) in [
            (86_399_i64, 86_400_i64, true),
            (86_400, 86_400, true),
            (86_401, 86_401, false),
            (i64::MAX, i64::MAX, false),
            (3_600, 86_401, false),
            (3_600, i64::MAX, false),
        ] {
            let result = SpaceItemUpload::reserve(
                &space,
                &snapshot,
                op(1),
                f.upload,
                f.item,
                f.destination,
                bundle(),
                UploadPolicy {
                    reservation_ttl_secs: ttl,
                    max_reservation_ttl_secs: max_ttl,
                    ..policy()
                },
                &quota(&f, at(0)),
                at(0),
            );
            assert_eq!(result.is_ok(), ok, "ttl={ttl} max_ttl={max_ttl}");
            if !ok {
                assert_eq!(result.map(|_| ()), Err(UploadError::InvalidPolicy));
            }
        }
    }

    /// QA độc lập: record sửa deadline đặt chỗ vượt trần TTL CTO
    /// bị rehydrate từ chối kể cả khi binding lịch sử cũng khai
    /// cùng deadline; đúng trần 86_400 giây qua.
    #[test]
    fn qa_rehydrate_record_reservation_deadline_above_cto_cap_tampered() {
        let f = fx();
        let space = lc_active(&f);
        let base = reserved(&f, &space, f.owner);
        let binding = expected(&base);
        for (deadline, ok) in [
            (at(86_399), true),
            (at(86_400), true),
            (at(86_401), false),
            (UnixSeconds::new(i64::MAX), false),
        ] {
            let mut record = base.to_record();
            record.deadline = deadline;
            let mut same = binding;
            same.deadline = deadline;
            let result = SpaceItemUpload::rehydrate(record, &same, at(10));
            assert_eq!(result.is_ok(), ok, "deadline={deadline:?}");
            if !ok {
                assert_eq!(result.map(|_| ()), Err(UploadError::InvalidRecord));
            }
        }
    }

    #[test]
    fn reserve_authorization_states_roles_devices() {
        let f = fx();
        let space = lc_active(&f);
        // Thành viên không can_add, thiết bị phụ, người ngoài, tài khoản
        // không hoạt động/không rõ, thiết bị thu hồi/không rõ, tư cách
        // không rõ/không phải thành viên: đều bị từ chối.
        let mut cases: Vec<LifecycleSnapshot> = Vec::new();
        let mut s = snap(&f, &space, f.member);
        s.member_permissions = NO_ADD;
        cases.push(s);
        let mut s = snap(&f, &space, f.owner);
        s.device = DeviceState::Active(DeviceContext::Secondary);
        cases.push(s);
        let mut s = snap(&f, &space, f.member);
        s.device = DeviceState::Active(DeviceContext::Secondary);
        cases.push(s);
        cases.push(snap(&f, &space, f.outsider));
        for account_state in [AccountState::Inactive, AccountState::Unknown] {
            let mut s = snap(&f, &space, f.owner);
            s.account = account_state;
            cases.push(s);
        }
        for device in [DeviceState::Revoked, DeviceState::Unknown] {
            let mut s = snap(&f, &space, f.member);
            s.device = device;
            cases.push(s);
        }
        for membership in [
            MembershipState::NotMember,
            MembershipState::Unknown,
            MembershipState::Active(Role::Owner),
        ] {
            let mut s = snap(&f, &space, f.member);
            s.membership = membership;
            cases.push(s);
        }
        for snapshot in cases {
            assert_eq!(
                do_reserve(&f, &space, &snapshot, at(0)).err(),
                Some(UploadError::NotAuthorized)
            );
        }
        // Ảnh chụp lệch vòng đời (space/chủ/thành viên/epoch/policy).
        let mut s = snap(&f, &space, f.owner);
        s.space_id = SpaceId::from_uuid(Uuid::from_u128(101)).unwrap();
        assert_eq!(
            do_reserve(&f, &space, &s, at(0)).err(),
            Some(UploadError::SnapshotMismatch)
        );
        for mutate in [
            |s: &mut LifecycleSnapshot| s.expected_owner = account(9),
            |s: &mut LifecycleSnapshot| s.expected_member = None,
            |s: &mut LifecycleSnapshot| s.epoch = Epoch::from_raw(2).unwrap(),
            |s: &mut LifecycleSnapshot| s.policy_version = PolicyVersion::new(2),
        ] {
            let mut s = snap(&f, &space, f.owner);
            mutate(&mut s);
            assert_eq!(
                do_reserve(&f, &space, &s, at(0)).err(),
                Some(UploadError::NotAuthorized)
            );
        }
        // DraftOrInvited: chủ đặt chỗ được, người chưa phải thành viên không.
        let draft = lc(&f, None);
        assert!(do_reserve(&f, &draft, &snap(&f, &draft, f.owner), at(0)).is_ok());
        assert_eq!(
            do_reserve(&f, &draft, &snap(&f, &draft, f.member), at(0)).err(),
            Some(UploadError::NotAuthorized)
        );
        // Khóa bảo mật: không ai thêm được.
        let mut locked = lc_active(&f);
        locked
            .set_security_lock(
                LifecycleOperationId::from_uuid(Uuid::from_u128(700)).unwrap(),
                at(0),
            )
            .unwrap();
        for actor in [f.owner, f.member] {
            assert_eq!(
                do_reserve(&f, &locked, &snap(&f, &locked, actor), at(0)).err(),
                Some(UploadError::NotAuthorized)
            );
        }
    }

    #[test]
    fn reserve_rejected_while_transfer_copying_freezes_writes() {
        let f = fx();
        let mut space = lc_active(&f);
        let owner_snap = snap(&f, &space, f.owner);
        let transfer_op = LifecycleOperationId::from_uuid(Uuid::from_u128(701)).unwrap();
        let evidence = SensitiveOperationEvidence {
            actor: f.owner,
            device_id: f.owner_device,
            space_id: f.space,
            operation_id: transfer_op,
            kind: SensitiveOperationKind::TransferOwnership,
            observed_at: at(-10),
            valid_until: at(290),
        };
        space
            .request_transfer(
                &owner_snap,
                transfer_op,
                TransferId::from_uuid(Uuid::from_u128(702)).unwrap(),
                &evidence,
                at(0),
            )
            .unwrap();
        let member_snap = snap(&f, &space, f.member);
        let copy_op = LifecycleOperationId::from_uuid(Uuid::from_u128(703)).unwrap();
        let copy_evidence = SensitiveOperationEvidence {
            actor: f.member,
            device_id: f.member_device,
            space_id: f.space,
            operation_id: copy_op,
            kind: SensitiveOperationKind::BeginTransferCopy,
            observed_at: at(-10),
            valid_until: at(290),
        };
        let readiness = RecipientCloudReadinessEvidence {
            space_id: f.space,
            recipient: f.member,
            state: RecipientCloudReadiness::Ready {
                available: ByteCount::new(1000),
                required: ByteCount::new(0),
            },
            observed_at: at(-10),
            valid_until: at(890),
        };
        space
            .begin_transfer_copy(&member_snap, copy_op, &copy_evidence, &readiness, at(0))
            .unwrap();
        for actor in [f.owner, f.member] {
            assert_eq!(
                do_reserve(&f, &space, &snap(&f, &space, actor), at(0)).err(),
                Some(UploadError::NotAuthorized)
            );
        }
    }

    #[test]
    fn reserve_bundle_validation_and_valid_combinations() {
        let f = fx();
        let space = lc_active(&f);
        let snapshot = snap(&f, &space, f.owner);
        let try_bundle = |b: UploadBundle| {
            SpaceItemUpload::reserve(
                &space,
                &snapshot,
                op(1),
                f.upload,
                f.item,
                f.destination,
                b,
                policy(),
                &quota(&f, at(0)),
                at(0),
            )
        };
        let invalid = [
            UploadBundle {
                original: None,
                optimized: None,
                preview: None,
            },
            UploadBundle {
                original: None,
                optimized: None,
                preview: verified(10).map(|v| v.actual_bytes),
            },
            UploadBundle {
                original: Some(ByteCount::ZERO),
                optimized: None,
                preview: None,
            },
            UploadBundle {
                original: Some(ByteCount::new(100)),
                optimized: None,
                preview: Some(ByteCount::ZERO),
            },
            UploadBundle {
                original: Some(ByteCount::new(u64::MAX)),
                optimized: Some(ByteCount::new(1)),
                preview: None,
            },
        ];
        for b in invalid {
            assert_eq!(try_bundle(b).err(), Some(UploadError::InvalidBundle));
        }
        let valid = [
            (Some(100), None, None),
            (None, Some(40), None),
            (Some(100), Some(40), None),
            (Some(100), None, Some(10)),
            (None, Some(40), Some(10)),
            (Some(100), Some(40), Some(10)),
        ];
        for (original, optimized, preview) in valid {
            let b = UploadBundle {
                original: original.map(ByteCount::new),
                optimized: optimized.map(ByteCount::new),
                preview: preview.map(ByteCount::new),
            };
            let (upload, _) = try_bundle(b).unwrap();
            assert_eq!(
                upload.quota_bytes().get(),
                original.unwrap_or(0) + optimized.unwrap_or(0) + preview.unwrap_or(0)
            );
        }
    }

    #[test]
    fn cto_window_cap_matrix_quota_snapshot_and_rehydrate() {
        // Ma trận trần CTO 900 qua entry thật reserve (cửa sổ
        // quota dài 310): 899/900 qua, 901/0/-1/i64::MAX
        // InvalidPolicy; struct-literal và gán lại trường pub đều
        // bị chặn.
        let f = fx();
        let space = lc_active(&f);
        let snapshot = snap(&f, &space, f.owner);
        let reserve_with = |policy_value: UploadPolicy, q: &UploadQuotaSnapshot| {
            SpaceItemUpload::reserve(
                &space,
                &snapshot,
                op(1),
                f.upload,
                f.item,
                f.destination,
                bundle(),
                policy_value,
                q,
                at(0),
            )
            .map(|_| ())
        };
        for cap in [899, 900] {
            assert!(
                reserve_with(
                    UploadPolicy {
                        max_evidence_window_secs: cap,
                        ..policy()
                    },
                    &quota(&f, at(0)),
                )
                .is_ok(),
                "cap={cap}"
            );
        }
        let mut pub_policy = UploadPolicy::cto();
        pub_policy.max_evidence_window_secs = 901;
        for policy_value in [
            UploadPolicy {
                max_evidence_window_secs: 901,
                ..policy()
            },
            UploadPolicy {
                max_evidence_window_secs: 0,
                ..policy()
            },
            UploadPolicy {
                max_evidence_window_secs: -1,
                ..policy()
            },
            UploadPolicy {
                max_evidence_window_secs: i64::MAX,
                ..policy()
            },
            pub_policy,
        ] {
            assert_eq!(
                reserve_with(policy_value, &quota(&f, at(0))),
                Err(UploadError::InvalidPolicy)
            );
        }
        // Ảnh chụp quota: độ dài đúng trần chính sách 900 qua,
        // 901 EvidenceExpired trước xét dung lượng (quota cũng
        // vượt mà lỗi cửa sổ thắng), gắn kết chủ/đích lệch thắng
        // độ dài, now = valid-1 qua, now = valid/observed > now
        // ngoài cửa sổ, tràn MIN..MAX không panic.
        let mut q = quota(&f, at(0));
        q.observed_at = at(0);
        q.valid_until = at(900);
        assert!(reserve_with(policy(), &q).is_ok());
        let mut q = quota(&f, at(0));
        q.observed_at = at(0);
        q.valid_until = at(901);
        q.used = ByteCount::new(1000);
        assert_eq!(
            reserve_with(policy(), &q),
            Err(UploadError::EvidenceExpired)
        );
        let mut q = quota(&f, at(0));
        q.owner = f.member;
        q.observed_at = at(0);
        q.valid_until = at(901);
        assert_eq!(
            reserve_with(policy(), &q),
            Err(UploadError::SnapshotMismatch)
        );
        let mut q = quota(&f, at(0));
        q.destination_owner = f.member;
        q.observed_at = at(0);
        q.valid_until = at(901);
        assert_eq!(
            reserve_with(policy(), &q),
            Err(UploadError::SnapshotMismatch)
        );
        // Trần chính sách chặt hơn (100) cũng áp độ dài quota.
        let mut q = quota(&f, at(0));
        q.observed_at = at(0);
        q.valid_until = at(101);
        assert_eq!(
            reserve_with(
                UploadPolicy {
                    max_evidence_window_secs: 100,
                    ..policy()
                },
                &q,
            ),
            Err(UploadError::EvidenceExpired)
        );
        let mut q = quota(&f, at(0));
        q.observed_at = at(0);
        q.valid_until = at(100);
        assert!(
            SpaceItemUpload::reserve(
                &space,
                &snapshot,
                op(1),
                f.upload,
                f.item,
                f.destination,
                bundle(),
                UploadPolicy {
                    max_evidence_window_secs: 100,
                    ..policy()
                },
                &q,
                at(99),
            )
            .is_ok()
        );
        for (observed, valid, now) in [(0, 100, 100), (1, 100, 0)] {
            let mut q = quota(&f, at(0));
            q.observed_at = at(observed);
            q.valid_until = at(valid);
            assert_eq!(
                SpaceItemUpload::reserve(
                    &space,
                    &snapshot,
                    op(1),
                    f.upload,
                    f.item,
                    f.destination,
                    bundle(),
                    policy(),
                    &q,
                    at(now),
                )
                .map(|_| ()),
                Err(UploadError::EvidenceExpired)
            );
        }
        let mut q = quota(&f, at(0));
        q.observed_at = UnixSeconds::new(i64::MIN);
        q.valid_until = UnixSeconds::new(i64::MAX);
        assert_eq!(
            reserve_with(policy(), &q),
            Err(UploadError::EvidenceExpired)
        );
        // Rehydrate: trần lưu 900 qua, 901 InvalidRecord sau hàng
        // rào; hàng rào lệch (kỳ vọng 900, bản ghi 901) là
        // SnapshotMismatch trước; cả hai phía 901 InvalidRecord.
        let upload = reserved(&f, &space, f.owner);
        let binding = expected(&upload);
        assert_eq!(binding.max_evidence_window_secs, 900);
        assert!(SpaceItemUpload::rehydrate(upload.to_record(), &binding, at(10)).is_ok());
        let mut record = upload.to_record();
        record.max_evidence_window_secs = 901;
        assert_eq!(
            SpaceItemUpload::rehydrate(record, &binding, at(10)).err(),
            Some(UploadError::SnapshotMismatch)
        );
        let mut binding901 = binding;
        binding901.max_evidence_window_secs = 901;
        let mut record = upload.to_record();
        record.max_evidence_window_secs = 901;
        assert_eq!(
            SpaceItemUpload::rehydrate(record, &binding901, at(10)).err(),
            Some(UploadError::InvalidRecord)
        );
    }

    /// QA bổ sung: cửa sổ ảnh chụp quota rỗng/đảo là
    /// `EvidenceExpired` (độ dài âm không lọt trần), trần chính
    /// sách nhỏ nhất 1 áp đúng biên 1/2, chính sách `i64::MIN`
    /// là `InvalidPolicy`.
    #[test]
    fn qa_quota_snapshot_empty_reversed_and_min_cap() {
        let f = fx();
        let space = lc_active(&f);
        let snapshot = snap(&f, &space, f.owner);
        let reserve_with = |policy_value: UploadPolicy, q: &UploadQuotaSnapshot, now: i64| {
            SpaceItemUpload::reserve(
                &space,
                &snapshot,
                op(1),
                f.upload,
                f.item,
                f.destination,
                bundle(),
                policy_value,
                q,
                at(now),
            )
            .map(|_| ())
        };
        for (observed, valid) in [(0, 0), (10, 5), (0, -900)] {
            let mut q = quota(&f, at(0));
            q.observed_at = at(observed);
            q.valid_until = at(valid);
            assert_eq!(
                reserve_with(policy(), &q, 0),
                Err(UploadError::EvidenceExpired),
                "observed={observed} valid={valid}"
            );
        }
        let min_cap = UploadPolicy {
            max_evidence_window_secs: 1,
            ..policy()
        };
        let mut q = quota(&f, at(0));
        q.observed_at = at(0);
        q.valid_until = at(1);
        assert!(reserve_with(min_cap, &q, 0).is_ok());
        q.valid_until = at(2);
        assert_eq!(
            reserve_with(min_cap, &q, 0),
            Err(UploadError::EvidenceExpired)
        );
        assert_eq!(
            reserve_with(
                UploadPolicy {
                    max_evidence_window_secs: i64::MIN,
                    ..policy()
                },
                &quota(&f, at(0)),
                0,
            ),
            Err(UploadError::InvalidPolicy)
        );
    }

    #[test]
    fn reserve_quota_provider_window_and_policy() {
        let f = fx();
        let space = lc_active(&f);
        let snapshot = snap(&f, &space, f.owner);
        let try_quota = |q: UploadQuotaSnapshot| {
            SpaceItemUpload::reserve(
                &space,
                &snapshot,
                op(1),
                f.upload,
                f.item,
                f.destination,
                bundle(),
                policy(),
                &q,
                at(0),
            )
        };
        // Vừa đúng hạn mức ứng dụng + provider.
        let mut q = quota(&f, at(0));
        q.used = ByteCount::new(800);
        q.reserved_other = ByteCount::new(50);
        q.provider_available = Some(ByteCount::new(TOTAL));
        assert!(try_quota(q).is_ok());
        // Vượt quota ứng dụng (kể cả do reserved_other).
        let mut q = quota(&f, at(0));
        q.reserved_other = ByteCount::new(851);
        assert_eq!(try_quota(q).err(), Some(UploadError::AppQuotaExceeded));
        // Provider biết nhưng không vừa (kể cả do provider_reserved_other).
        let mut q = quota(&f, at(0));
        q.provider_available = Some(ByteCount::new(200));
        q.provider_reserved_other = ByteCount::new(51);
        assert_eq!(
            try_quota(q).err(),
            Some(UploadError::ProviderCapacityExceeded)
        );
        // Cả hai cùng vượt: lỗi quota ứng dụng.
        let mut q = quota(&f, at(0));
        q.used = ByteCount::new(1000);
        q.provider_available = Some(ByteCount::new(0));
        assert_eq!(try_quota(q).err(), Some(UploadError::AppQuotaExceeded));
        // Provider chưa biết: vẫn đặt chỗ quota ứng dụng, không đặt chỗ
        // provider, hiệu ứng chỉ một.
        let mut q = quota(&f, at(0));
        q.provider_available = None;
        q.provider_reserved_other = ByteCount::new(u64::MAX);
        let (upload, outcome) = try_quota(q).unwrap();
        assert!(!upload.provider_reserved());
        assert_eq!(effects(outcome).len(), 1);
        // Quota của chủ khác, cửa sổ chưa bắt đầu/đã hết.
        let mut q = quota(&f, at(0));
        q.owner = f.member;
        assert_eq!(try_quota(q).err(), Some(UploadError::SnapshotMismatch));
        // Ảnh chụp gắn đích khác đích đặt chỗ, hoặc đích thuộc chủ
        // khác: từ chối dù quota đúng chủ.
        let mut q = quota(&f, at(0));
        q.destination = StorageConnectionId::from_uuid(Uuid::from_u128(501)).unwrap();
        assert_eq!(try_quota(q).err(), Some(UploadError::SnapshotMismatch));
        let mut q = quota(&f, at(0));
        q.destination_owner = f.member;
        assert_eq!(try_quota(q).err(), Some(UploadError::SnapshotMismatch));
        // Đích truyền vào khác đích của ảnh chụp cũng lệch.
        let result = SpaceItemUpload::reserve(
            &space,
            &snapshot,
            op(1),
            f.upload,
            f.item,
            StorageConnectionId::from_uuid(Uuid::from_u128(501)).unwrap(),
            bundle(),
            policy(),
            &quota(&f, at(0)),
            at(0),
        );
        assert_eq!(result.err(), Some(UploadError::SnapshotMismatch));
        let mut q = quota(&f, at(0));
        q.observed_at = at(1);
        assert_eq!(try_quota(q).err(), Some(UploadError::EvidenceExpired));
        let mut q = quota(&f, at(0));
        q.valid_until = at(0);
        assert_eq!(try_quota(q).err(), Some(UploadError::EvidenceExpired));
        // TTL không dương/vượt trần, trần không dương, trần cửa sổ
        // bằng chứng không dương: chính sách không hợp lệ. TTL cực lớn
        // vượt trần bị từ chối trước khi tính deadline (chống khóa
        // quota vô hạn).
        for policy in [
            UploadPolicy {
                reservation_ttl_secs: 0,
                ..policy()
            },
            UploadPolicy {
                reservation_ttl_secs: -1,
                ..policy()
            },
            UploadPolicy {
                reservation_ttl_secs: i64::MIN,
                ..policy()
            },
            UploadPolicy {
                reservation_ttl_secs: TTL + 1,
                ..policy()
            },
            UploadPolicy {
                reservation_ttl_secs: i64::MAX,
                ..policy()
            },
            UploadPolicy {
                max_reservation_ttl_secs: 0,
                ..policy()
            },
            UploadPolicy {
                max_reservation_ttl_secs: -1,
                ..policy()
            },
            UploadPolicy {
                max_evidence_window_secs: 0,
                ..policy()
            },
            UploadPolicy {
                max_evidence_window_secs: -1,
                ..policy()
            },
        ] {
            let result = SpaceItemUpload::reserve(
                &space,
                &snapshot,
                op(1),
                f.upload,
                f.item,
                f.destination,
                bundle(),
                policy,
                &quota(&f, at(0)),
                at(0),
            );
            assert_eq!(result.err(), Some(UploadError::InvalidPolicy));
        }
        // TTL đúng trần CTO nhưng deadline tràn vẫn là Overflow.
        let result = SpaceItemUpload::reserve(
            &space,
            &snapshot,
            op(1),
            f.upload,
            f.item,
            f.destination,
            bundle(),
            UploadPolicy {
                reservation_ttl_secs: 86_400,
                max_reservation_ttl_secs: 86_400,
                max_evidence_window_secs: MAX_EVIDENCE_WINDOW,
            },
            &quota(&f, at(0)),
            UnixSeconds::new(i64::MAX - 100),
        );
        assert_eq!(result.err(), Some(UploadError::Overflow));
    }

    #[test]
    fn commit_happy_effects_order_notify_sides_and_item() {
        let f = fx();
        let space = lc_active(&f);
        // Chủ tải, có thành viên: báo thành viên.
        let mut upload = reserved(&f, &space, f.owner);
        let (outcome, item) = upload
            .commit(
                &space,
                &snap(&f, &space, f.owner),
                op(2),
                &verification(&f, &upload, at(10)),
                at(10),
            )
            .unwrap();
        assert_eq!(
            effects(outcome),
            vec![
                UploadEffect::ConvertQuotaReservationToUsed {
                    owner: f.owner,
                    item_id: f.item,
                    bytes: ByteCount::new(TOTAL),
                },
                UploadEffect::ConvertProviderReservationToUsed {
                    destination: f.destination,
                    item_id: f.item,
                    bytes: ByteCount::new(TOTAL),
                },
                UploadEffect::PublishItem {
                    item_id: f.item,
                    added_by: f.owner,
                    quota_bytes: ByteCount::new(TOTAL),
                    epoch: Epoch::INITIAL,
                },
                UploadEffect::Audit(UploadAuditEvent {
                    kind: UploadAuditKind::ItemAdded,
                    space_id: f.space,
                    item_id: f.item,
                    actor: f.owner,
                    added_by: f.owner,
                    quota_bytes: ByteCount::new(TOTAL),
                    epoch: Epoch::INITIAL,
                    occurred_at: at(10),
                }),
                UploadEffect::Notify {
                    target: UploadNotifyTarget::Member,
                    kind: UploadAuditKind::ItemAdded,
                },
            ]
        );
        let item = item.unwrap();
        assert!(item.is_visible());
        assert_eq!(item.added_by(), f.owner);
        assert_eq!(item.quota_bytes(), ByteCount::new(TOTAL));
        assert_eq!(item.generation(), 0);
        assert_eq!(item.last_event_at(), at(10));
        assert_eq!(
            upload.state(),
            UploadState::Committed {
                committed_at: at(10)
            }
        );
        assert_eq!(upload.generation(), 1);
        assert_eq!(upload.last_event_at(), at(10));
        // Thành viên tải: báo chủ.
        let mut upload = reserved(&f, &space, f.member);
        let (outcome, item) = upload
            .commit(
                &space,
                &snap(&f, &space, f.member),
                op(2),
                &verification(&f, &upload, at(10)),
                at(10),
            )
            .unwrap();
        let member_effects = effects(outcome);
        assert!(member_effects.contains(&UploadEffect::Notify {
            target: UploadNotifyTarget::Owner,
            kind: UploadAuditKind::ItemAdded,
        }));
        assert_eq!(item.unwrap().added_by(), f.member);
        // Chủ chưa có thành viên: không thông báo.
        let draft = lc(&f, None);
        let mut upload = reserved(&f, &draft, f.owner);
        let (outcome, _) = upload
            .commit(
                &draft,
                &snap(&f, &draft, f.owner),
                op(2),
                &verification(&f, &upload, at(10)),
                at(10),
            )
            .unwrap();
        assert!(
            !effects(outcome)
                .iter()
                .any(|e| matches!(e, UploadEffect::Notify { .. }))
        );
    }

    #[test]
    fn commit_without_provider_reservation_skips_provider_effect() {
        let f = fx();
        let space = lc_active(&f);
        let mut q = quota(&f, at(0));
        q.provider_available = None;
        let (mut upload, _) = SpaceItemUpload::reserve(
            &space,
            &snap(&f, &space, f.owner),
            op(1),
            f.upload,
            f.item,
            f.destination,
            bundle(),
            policy(),
            &q,
            at(0),
        )
        .unwrap();
        let (outcome, _) = upload
            .commit(
                &space,
                &snap(&f, &space, f.owner),
                op(2),
                &verification(&f, &upload, at(10)),
                at(10),
            )
            .unwrap();
        assert!(
            !effects(outcome)
                .iter()
                .any(|e| matches!(e, UploadEffect::ConvertProviderReservationToUsed { .. }))
        );
    }

    #[test]
    fn commit_evidence_missing_extra_wrong_mismatch_unknown_swapped_window() {
        let f = fx();
        let space = lc_active(&f);
        let snapshot = snap(&f, &space, f.owner);
        let mut cases: Vec<UploadVerificationEvidence> = Vec::new();
        let base_upload = reserved(&f, &space, f.owner);
        let base = verification(&f, &base_upload, at(10));
        let mut e = base;
        e.preview = None;
        cases.push(e);
        let mut e = base;
        e.original = verified(99);
        cases.push(e);
        let mut e = base;
        e.optimized = Some(ObjectVerification {
            actual_bytes: ByteCount::new(40),
            integrity: ObjectIntegrity::Mismatch,
        });
        cases.push(e);
        let mut e = base;
        e.preview = Some(ObjectVerification {
            actual_bytes: ByteCount::new(10),
            integrity: ObjectIntegrity::Unknown,
        });
        cases.push(e);
        for mutate in [
            |e: &mut UploadVerificationEvidence| {
                e.space_id = SpaceId::from_uuid(Uuid::from_u128(101)).unwrap()
            },
            |e: &mut UploadVerificationEvidence| {
                e.upload_id = UploadId::from_uuid(Uuid::from_u128(301)).unwrap()
            },
            |e: &mut UploadVerificationEvidence| {
                e.item_id = ItemId::from_uuid(Uuid::from_u128(401)).unwrap()
            },
            |e: &mut UploadVerificationEvidence| {
                e.destination = StorageConnectionId::from_uuid(Uuid::from_u128(501)).unwrap()
            },
        ] {
            let mut e = base;
            mutate(&mut e);
            cases.push(e);
        }
        for evidence in cases {
            let mut upload = reserved(&f, &space, f.owner);
            assert_eq!(
                upload
                    .commit(&space, &snapshot, op(2), &evidence, at(10))
                    .err(),
                Some(UploadError::EvidenceMismatch)
            );
            // Lỗi không mutate, không ghi thao tác cuối.
            assert_eq!(upload.state(), UploadState::Reserved);
            assert_eq!(upload.generation(), 0);
            assert_eq!(upload.last_event_at(), at(0));
            assert_eq!(upload.last_operation(), None);
        }
        // Thừa loại so với bundle chỉ có gốc.
        let (mut upload, _) = SpaceItemUpload::reserve(
            &space,
            &snapshot,
            op(1),
            f.upload,
            f.item,
            f.destination,
            UploadBundle {
                original: Some(ByteCount::new(100)),
                optimized: None,
                preview: None,
            },
            policy(),
            &quota(&f, at(0)),
            at(0),
        )
        .unwrap();
        let mut e = verification(&f, &upload, at(10));
        e.preview = verified(10);
        assert_eq!(
            upload.commit(&space, &snapshot, op(2), &e, at(10)).err(),
            Some(UploadError::EvidenceMismatch)
        );
        // Cửa sổ: chưa bắt đầu / đúng valid_until / lệch kèm quá cửa sổ
        // vẫn là lệch bằng chứng.
        let mut upload = reserved(&f, &space, f.owner);
        let mut e = verification(&f, &upload, at(10));
        e.observed_at = at(11);
        assert_eq!(
            upload.commit(&space, &snapshot, op(2), &e, at(10)).err(),
            Some(UploadError::EvidenceExpired)
        );
        let mut e = verification(&f, &upload, at(10));
        e.valid_until = at(10);
        assert_eq!(
            upload.commit(&space, &snapshot, op(2), &e, at(10)).err(),
            Some(UploadError::EvidenceExpired)
        );
        let mut e = verification(&f, &upload, at(10));
        e.valid_until = at(10);
        e.original = verified(1);
        assert_eq!(
            upload.commit(&space, &snapshot, op(2), &e, at(10)).err(),
            Some(UploadError::EvidenceMismatch)
        );
        assert_eq!(upload.state(), UploadState::Reserved);
    }

    #[test]
    fn g4_reservation_commit_at_full_day_and_retry() {
        let f = fx();
        let space = lc_active(&f);
        for actor in [f.owner, f.member] {
            let snapshot = snap(&f, &space, actor);
            for second in [86_399, 86_400, 86_401] {
                let policy = UploadPolicy {
                    reservation_ttl_secs: 86_400,
                    max_reservation_ttl_secs: 86_400,
                    ..policy()
                };
                let (mut upload, _) = SpaceItemUpload::reserve(
                    &space,
                    &snapshot,
                    op(1),
                    f.upload,
                    f.item,
                    f.destination,
                    bundle(),
                    policy,
                    &quota(&f, at(0)),
                    at(0),
                )
                .unwrap();
                let now = at(second);
                let evidence = verification(&f, &upload, now);
                let result = upload.commit(&space, &snapshot, op(2), &evidence, now);
                if second < 86_400 {
                    assert!(matches!(
                        result,
                        Ok((UploadOutcome::Applied { .. }, Some(_)))
                    ));
                    assert!(matches!(
                        upload.commit(&space, &snapshot, op(2), &evidence, at(86_401)),
                        Ok((UploadOutcome::AlreadyApplied, None))
                    ));
                    assert_eq!(upload.state(), UploadState::Committed { committed_at: now });
                    assert_eq!(upload.generation(), 1);
                } else {
                    assert_eq!(result.err(), Some(UploadError::DeadlinePassed));
                    assert_eq!(upload.state(), UploadState::Reserved);
                    assert_eq!(upload.generation(), 0);
                    assert_eq!(upload.last_operation(), None);
                    assert_eq!(upload.last_event_at(), at(0));
                }
                assert_eq!(upload.deadline(), at(86_400));
                assert_eq!(upload.quota_bytes(), ByteCount::new(TOTAL));
            }
        }
    }

    #[test]
    fn commit_deadline_boundaries_and_state() {
        let f = fx();
        let space = lc_active(&f);
        let snapshot = snap(&f, &space, f.owner);
        // deadline - 1: được.
        let mut upload = reserved(&f, &space, f.owner);
        assert!(
            upload
                .commit(
                    &space,
                    &snapshot,
                    op(2),
                    &verification(&f, &upload, at(TTL - 1)),
                    at(TTL - 1),
                )
                .is_ok()
        );
        // Đúng deadline và sau: từ chối, ở lại Reserved không tự hủy.
        for now in [at(TTL), at(TTL + 1)] {
            let mut upload = reserved(&f, &space, f.owner);
            assert_eq!(
                upload
                    .commit(
                        &space,
                        &snapshot,
                        op(2),
                        &verification(&f, &upload, now),
                        now
                    )
                    .err(),
                Some(UploadError::DeadlinePassed)
            );
            assert_eq!(upload.state(), UploadState::Reserved);
            assert_eq!(upload.generation(), 0);
        }
        // Đã commit rồi commit thao tác mới: sai trạng thái.
        let mut upload = reserved(&f, &space, f.owner);
        upload
            .commit(
                &space,
                &snapshot,
                op(2),
                &verification(&f, &upload, at(10)),
                at(10),
            )
            .unwrap();
        assert_eq!(
            upload
                .commit(
                    &space,
                    &snapshot,
                    op(3),
                    &verification(&f, &upload, at(11)),
                    at(11),
                )
                .err(),
            Some(UploadError::InvalidState)
        );
        // Đồng hồ rollback.
        let mut upload = reserved(&f, &space, f.owner);
        assert_eq!(
            upload
                .commit(
                    &space,
                    &snapshot,
                    op(2),
                    &verification(&f, &upload, at(-1)),
                    at(-1),
                )
                .err(),
            Some(UploadError::ClockRollback)
        );
    }

    #[test]
    fn commit_fence_and_current_authorization() {
        let f = fx();
        let space = lc_active(&f);
        // Epoch/policy/chủ/đích/actor/device lệch hàng rào.
        let mut upload = reserved(&f, &space, f.member);
        let evidence = verification(&f, &upload, at(10));
        let mut s = snap(&f, &space, f.member);
        s.epoch = Epoch::from_raw(2).unwrap();
        assert_eq!(
            upload.commit(&space, &s, op(2), &evidence, at(10)).err(),
            Some(UploadError::SnapshotMismatch)
        );
        let mut s = snap(&f, &space, f.member);
        s.policy_version = PolicyVersion::new(2);
        assert_eq!(
            upload.commit(&space, &s, op(2), &evidence, at(10)).err(),
            Some(UploadError::SnapshotMismatch)
        );
        let mut s = snap(&f, &space, f.member);
        s.expected_owner = f.member;
        assert_eq!(
            upload.commit(&space, &s, op(2), &evidence, at(10)).err(),
            Some(UploadError::SnapshotMismatch)
        );
        // Chủ commit hộ upload của thành viên: actor lệch.
        assert_eq!(
            upload
                .commit(&space, &snap(&f, &space, f.owner), op(2), &evidence, at(10))
                .err(),
            Some(UploadError::SnapshotMismatch)
        );
        // Thiết bị khác của cùng người tải: device lệch.
        let mut s = snap(&f, &space, f.member);
        s.device_id = f.owner_device;
        assert_eq!(
            upload.commit(&space, &s, op(2), &evidence, at(10)).err(),
            Some(UploadError::SnapshotMismatch)
        );
        assert_eq!(upload.state(), UploadState::Reserved);
        // Rút can_add / khóa tài khoản / thu hồi thiết bị / mất tư cách:
        // ủy quyền hiện tại từ chối dù hàng rào định danh còn khớp.
        for mutate in [
            |s: &mut LifecycleSnapshot| s.member_permissions = NO_ADD,
            |s: &mut LifecycleSnapshot| s.account = AccountState::Inactive,
            |s: &mut LifecycleSnapshot| s.device = DeviceState::Revoked,
            |s: &mut LifecycleSnapshot| s.membership = MembershipState::NotMember,
            |s: &mut LifecycleSnapshot| s.device = DeviceState::Active(DeviceContext::Secondary),
        ] {
            let mut upload = reserved(&f, &space, f.member);
            let mut s = snap(&f, &space, f.member);
            mutate(&mut s);
            assert_eq!(
                upload
                    .commit(
                        &space,
                        &s,
                        op(2),
                        &verification(&f, &upload, at(10)),
                        at(10)
                    )
                    .err(),
                Some(UploadError::NotAuthorized)
            );
            assert_eq!(upload.state(), UploadState::Reserved);
        }
        // Vòng đời khóa sau đặt chỗ: hàng rào/ủy quyền đóng, không tự hủy.
        let mut locked = lc_active(&f);
        let mut upload = reserved(&f, &locked, f.owner);
        locked
            .set_security_lock(
                LifecycleOperationId::from_uuid(Uuid::from_u128(700)).unwrap(),
                at(1),
            )
            .unwrap();
        assert!(
            upload
                .commit(
                    &locked,
                    &snap(&f, &locked, f.owner),
                    op(2),
                    &verification(&f, &upload, at(10)),
                    at(10),
                )
                .is_err()
        );
        assert_eq!(upload.state(), UploadState::Reserved);
        assert_eq!(upload.generation(), 0);
    }

    #[test]
    fn cancel_by_actor_rules_and_effect() {
        let f = fx();
        let space = lc_active(&f);
        // Người tải hủy: chỉ xóa đối tượng tạm, quota chưa giải phóng.
        let mut upload = reserved(&f, &space, f.member);
        let outcome = upload
            .cancel_by_actor(&snap(&f, &space, f.member), op(2), at(10))
            .unwrap();
        assert_eq!(
            effects(outcome),
            vec![UploadEffect::DeleteTemporaryObjects {
                upload_id: f.upload,
                item_id: f.item,
                destination: f.destination,
                bundle: bundle(),
            }]
        );
        assert_eq!(
            upload.state(),
            UploadState::CleanupPending {
                cause: UploadCleanupCause::CancelledByActor,
                since: at(10),
            }
        );
        assert_eq!(upload.generation(), 1);
        // Rút can_add / mất tư cách thành viên vẫn hủy được (hướng dọn
        // dẹp), miễn tài khoản + thiết bị còn hoạt động.
        for mutate in [
            |s: &mut LifecycleSnapshot| s.member_permissions = NO_ADD,
            |s: &mut LifecycleSnapshot| s.membership = MembershipState::NotMember,
        ] {
            let mut upload = reserved(&f, &space, f.member);
            let mut s = snap(&f, &space, f.member);
            mutate(&mut s);
            assert!(upload.cancel_by_actor(&s, op(2), at(10)).is_ok());
        }
        // Chủ hủy hộ, thiết bị khác, space khác: lệch định danh.
        let mut upload = reserved(&f, &space, f.member);
        assert_eq!(
            upload
                .cancel_by_actor(&snap(&f, &space, f.owner), op(2), at(10))
                .err(),
            Some(UploadError::SnapshotMismatch)
        );
        let mut s = snap(&f, &space, f.member);
        s.device_id = f.owner_device;
        assert_eq!(
            upload.cancel_by_actor(&s, op(2), at(10)).err(),
            Some(UploadError::SnapshotMismatch)
        );
        // Tài khoản/thiết bị không hoạt động: từ chối.
        for mutate in [
            |s: &mut LifecycleSnapshot| s.account = AccountState::Inactive,
            |s: &mut LifecycleSnapshot| s.account = AccountState::Unknown,
            |s: &mut LifecycleSnapshot| s.device = DeviceState::Revoked,
            |s: &mut LifecycleSnapshot| s.device = DeviceState::Unknown,
        ] {
            let mut upload = reserved(&f, &space, f.member);
            let mut s = snap(&f, &space, f.member);
            mutate(&mut s);
            assert_eq!(
                upload.cancel_by_actor(&s, op(2), at(10)).err(),
                Some(UploadError::NotAuthorized)
            );
            assert_eq!(upload.state(), UploadState::Reserved);
        }
        // Đúng deadline: không hủy nữa (đường hết hạn xử lý).
        let mut upload = reserved(&f, &space, f.member);
        assert_eq!(
            upload
                .cancel_by_actor(&snap(&f, &space, f.member), op(2), at(TTL))
                .err(),
            Some(UploadError::DeadlinePassed)
        );
        // Đã commit: không hủy được.
        let mut upload = reserved(&f, &space, f.owner);
        upload
            .commit(
                &space,
                &snap(&f, &space, f.owner),
                op(2),
                &verification(&f, &upload, at(10)),
                at(10),
            )
            .unwrap();
        assert_eq!(
            upload
                .cancel_by_actor(&snap(&f, &space, f.owner), op(3), at(11))
                .err(),
            Some(UploadError::InvalidState)
        );
    }

    #[test]
    fn abort_by_system_causes_evidence_and_deadline() {
        let f = fx();
        let space = lc_active(&f);
        for (cause, cleanup) in [
            (
                UploadAbortCause::FenceChanged,
                UploadCleanupCause::FenceChanged,
            ),
            (
                UploadAbortCause::ProviderDefinitiveFailure,
                UploadCleanupCause::ProviderDefinitiveFailure,
            ),
        ] {
            let mut upload = reserved(&f, &space, f.owner);
            let outcome = upload
                .abort_by_system(&abort_ev(&f, &upload, cause, at(10)), op(2), at(10))
                .unwrap();
            let effects = effects(outcome);
            assert_eq!(effects.len(), 1);
            assert!(matches!(
                effects[0],
                UploadEffect::DeleteTemporaryObjects { .. }
            ));
            assert!(!has_release(&effects));
            assert_eq!(
                upload.state(),
                UploadState::CleanupPending {
                    cause: cleanup,
                    since: at(10),
                }
            );
        }
        // Tráo đối tượng kể cả quá cửa sổ: lệch bằng chứng; đúng đối
        // tượng quá cửa sổ: hết cửa sổ.
        let mut upload = reserved(&f, &space, f.owner);
        let mut e = abort_ev(&f, &upload, UploadAbortCause::FenceChanged, at(10));
        e.upload_id = UploadId::from_uuid(Uuid::from_u128(301)).unwrap();
        e.valid_until = at(10);
        assert_eq!(
            upload.abort_by_system(&e, op(2), at(10)).err(),
            Some(UploadError::EvidenceMismatch)
        );
        let mut e = abort_ev(&f, &upload, UploadAbortCause::FenceChanged, at(10));
        e.valid_until = at(10);
        assert_eq!(
            upload.abort_by_system(&e, op(2), at(10)).err(),
            Some(UploadError::EvidenceExpired)
        );
        let mut e = abort_ev(&f, &upload, UploadAbortCause::FenceChanged, at(10));
        e.observed_at = at(11);
        assert_eq!(
            upload.abort_by_system(&e, op(2), at(10)).err(),
            Some(UploadError::EvidenceExpired)
        );
        assert_eq!(upload.state(), UploadState::Reserved);
        // Đúng deadline: không hủy hệ thống nữa.
        assert_eq!(
            upload
                .abort_by_system(
                    &abort_ev(&f, &upload, UploadAbortCause::FenceChanged, at(TTL)),
                    op(2),
                    at(TTL),
                )
                .err(),
            Some(UploadError::DeadlinePassed)
        );
    }

    #[test]
    fn observe_time_expire_once_and_no_change_states() {
        let f = fx();
        let space = lc_active(&f);
        let mut upload = reserved(&f, &space, f.owner);
        assert_eq!(
            upload.observe_time(at(TTL - 1)).unwrap(),
            UploadOutcome::NoChange
        );
        assert_eq!(upload.generation(), 0);
        assert_eq!(upload.last_event_at(), at(0));
        let outcome = upload.observe_time(at(TTL)).unwrap();
        assert_eq!(effects(outcome).len(), 1);
        assert_eq!(
            upload.state(),
            UploadState::CleanupPending {
                cause: UploadCleanupCause::Expired,
                since: at(TTL),
            }
        );
        assert_eq!(upload.generation(), 1);
        assert_eq!(upload.last_operation(), None);
        // Lặp lại: NoChange, không phát lại, không tăng generation/mốc.
        assert_eq!(
            upload.observe_time(at(TTL + 100)).unwrap(),
            UploadOutcome::NoChange
        );
        assert_eq!(upload.generation(), 1);
        assert_eq!(upload.last_event_at(), at(TTL));
        // Rollback bị từ chối.
        assert_eq!(
            upload.observe_time(at(TTL - 1)).err(),
            Some(UploadError::ClockRollback)
        );
        // Committed/Closed quan sát là NoChange kể cả sau deadline.
        let mut upload = reserved(&f, &space, f.owner);
        upload
            .commit(
                &space,
                &snap(&f, &space, f.owner),
                op(2),
                &verification(&f, &upload, at(10)),
                at(10),
            )
            .unwrap();
        assert_eq!(
            upload.observe_time(at(TTL + 100)).unwrap(),
            UploadOutcome::NoChange
        );
        assert_eq!(upload.generation(), 1);
    }

    #[test]
    fn confirm_cleanup_releases_once_in_order() {
        let f = fx();
        let space = lc_active(&f);
        let mut upload = reserved(&f, &space, f.member);
        upload
            .cancel_by_actor(&snap(&f, &space, f.member), op(2), at(10))
            .unwrap();
        // Unknown/Incomplete và byte quan sát vượt tổng: từ chối, ở
        // lại chờ dọn. (Complete với byte quan sát 0/dưới tổng đóng
        // được: xem test riêng bên dưới.)
        for (outcome, deleted) in [
            (UploadCleanupOutcome::Unknown, TOTAL),
            (UploadCleanupOutcome::Unknown, 0),
            (UploadCleanupOutcome::Incomplete, TOTAL),
            (UploadCleanupOutcome::Incomplete, TOTAL - 1),
            (UploadCleanupOutcome::Complete, TOTAL + 1),
        ] {
            assert_eq!(
                upload
                    .confirm_cleanup(&cleanup_ev(&f, &upload, outcome, deleted), at(20))
                    .err(),
                Some(UploadError::EvidenceMismatch)
            );
            assert!(matches!(upload.state(), UploadState::CleanupPending { .. }));
            assert_eq!(upload.generation(), 1);
        }
        // Tráo đích/tệp: lệch bằng chứng.
        let mut e = cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, TOTAL);
        e.destination = StorageConnectionId::from_uuid(Uuid::from_u128(501)).unwrap();
        assert_eq!(
            upload.confirm_cleanup(&e, at(20)).err(),
            Some(UploadError::EvidenceMismatch)
        );
        // Complete đúng tổng: đóng, giải phóng quota rồi provider.
        let outcome = upload
            .confirm_cleanup(
                &cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, TOTAL),
                at(20),
            )
            .unwrap();
        assert_eq!(
            effects(outcome),
            vec![
                UploadEffect::ReleaseQuotaReservation {
                    owner: f.owner,
                    item_id: f.item,
                    bytes: ByteCount::new(TOTAL),
                },
                UploadEffect::ReleaseProviderReservation {
                    destination: f.destination,
                    item_id: f.item,
                    bytes: ByteCount::new(TOTAL),
                },
            ]
        );
        assert_eq!(
            upload.state(),
            UploadState::Closed {
                cause: UploadCleanupCause::CancelledByActor,
                cleanup_since: at(10),
                closed_at: at(20),
            }
        );
        assert_eq!(upload.generation(), 2);
        // Lặp bằng chứng khớp ở Closed: NoChange, không giải phóng lại.
        assert_eq!(
            upload
                .confirm_cleanup(
                    &cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, TOTAL),
                    at(30),
                )
                .unwrap(),
            UploadOutcome::NoChange
        );
        assert_eq!(upload.generation(), 2);
        assert_eq!(upload.last_event_at(), at(20));
        // Bằng chứng sai ở Closed vẫn bị từ chối: Incomplete lặp lại
        // và byte quan sát vượt tổng không thành NoChange.
        for (outcome, deleted) in [
            (UploadCleanupOutcome::Incomplete, TOTAL),
            (UploadCleanupOutcome::Unknown, TOTAL),
            (UploadCleanupOutcome::Complete, TOTAL + 1),
        ] {
            assert_eq!(
                upload
                    .confirm_cleanup(&cleanup_ev(&f, &upload, outcome, deleted), at(30))
                    .err(),
                Some(UploadError::EvidenceMismatch)
            );
            assert_eq!(upload.generation(), 2);
            assert_eq!(upload.last_event_at(), at(20));
        }
        // Reserved/Committed không xác nhận dọn được.
        let mut upload = reserved(&f, &space, f.owner);
        assert_eq!(
            upload
                .confirm_cleanup(
                    &cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, TOTAL),
                    at(10),
                )
                .err(),
            Some(UploadError::InvalidState)
        );
        upload
            .commit(
                &space,
                &snap(&f, &space, f.owner),
                op(2),
                &verification(&f, &upload, at(10)),
                at(10),
            )
            .unwrap();
        assert_eq!(
            upload
                .confirm_cleanup(
                    &cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, TOTAL),
                    at(11),
                )
                .err(),
            Some(UploadError::InvalidState)
        );
    }

    #[test]
    fn confirm_cleanup_without_provider_reservation_releases_quota_only() {
        let f = fx();
        let space = lc_active(&f);
        let mut q = quota(&f, at(0));
        q.provider_available = None;
        let (mut upload, _) = SpaceItemUpload::reserve(
            &space,
            &snap(&f, &space, f.owner),
            op(1),
            f.upload,
            f.item,
            f.destination,
            bundle(),
            policy(),
            &q,
            at(0),
        )
        .unwrap();
        upload.observe_time(at(TTL)).unwrap();
        let outcome = upload
            .confirm_cleanup(
                &cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, TOTAL),
                at(TTL + 10),
            )
            .unwrap();
        assert_eq!(effects(outcome).len(), 1);
        assert!(matches!(
            upload.state(),
            UploadState::Closed {
                cause: UploadCleanupCause::Expired,
                ..
            }
        ));
    }

    #[test]
    fn idempotency_replay_conflict_and_retry_after_failure() {
        let f = fx();
        let space = lc_active(&f);
        let snapshot = snap(&f, &space, f.owner);
        // Commit thất bại không ghi thao tác cuối: thử lại cùng định
        // danh với bằng chứng đúng thành công.
        let mut upload = reserved(&f, &space, f.owner);
        let mut bad = verification(&f, &upload, at(10));
        bad.original = verified(1);
        assert!(
            upload
                .commit(&space, &snapshot, op(2), &bad, at(10))
                .is_err()
        );
        let (outcome, item) = upload
            .commit(
                &space,
                &snapshot,
                op(2),
                &verification(&f, &upload, at(11)),
                at(11),
            )
            .unwrap();
        assert!(matches!(outcome, UploadOutcome::Applied { .. }));
        assert!(item.is_some());
        // Thử lại đúng commit với bằng chứng tươi (cửa sổ khác):
        // AlreadyApplied, không hiệu ứng, không sinh tệp, không tăng
        // generation — kể cả sau deadline.
        let (outcome, item) = upload
            .commit(
                &space,
                &snapshot,
                op(2),
                &verification(&f, &upload, at(TTL + 100)),
                at(TTL + 100),
            )
            .unwrap();
        assert_eq!(outcome, UploadOutcome::AlreadyApplied);
        assert!(item.is_none());
        assert_eq!(upload.generation(), 1);
        assert_eq!(upload.last_event_at(), at(11));
        // Cùng định danh khác tham số/loại: xung đột.
        let mut other = verification(&f, &upload, at(12));
        other.preview = verified(11);
        assert_eq!(
            upload
                .commit(&space, &snapshot, op(2), &other, at(12))
                .err(),
            Some(UploadError::OperationConflict)
        );
        assert_eq!(
            upload.cancel_by_actor(&snapshot, op(2), at(12)).err(),
            Some(UploadError::OperationConflict)
        );
        // Tái dùng định danh đặt chỗ: xung đột.
        let mut upload = reserved(&f, &space, f.owner);
        assert_eq!(
            upload
                .commit(
                    &space,
                    &snapshot,
                    op(1),
                    &verification(&f, &upload, at(10)),
                    at(10),
                )
                .err(),
            Some(UploadError::OperationConflict)
        );
        // Hủy: thử lại AlreadyApplied; cùng định danh hủy hệ thống khác
        // loại là xung đột.
        let mut upload = reserved(&f, &space, f.member);
        upload
            .cancel_by_actor(&snap(&f, &space, f.member), op(2), at(10))
            .unwrap();
        assert_eq!(
            upload
                .cancel_by_actor(&snap(&f, &space, f.member), op(2), at(11))
                .unwrap(),
            UploadOutcome::AlreadyApplied
        );
        assert_eq!(upload.generation(), 1);
        assert_eq!(
            upload
                .abort_by_system(
                    &abort_ev(&f, &upload, UploadAbortCause::FenceChanged, at(11)),
                    op(2),
                    at(11),
                )
                .err(),
            Some(UploadError::OperationConflict)
        );
        // Hủy hệ thống: thử lại cùng nguyên nhân AlreadyApplied, khác
        // nguyên nhân xung đột.
        let mut upload = reserved(&f, &space, f.owner);
        upload
            .abort_by_system(
                &abort_ev(&f, &upload, UploadAbortCause::FenceChanged, at(10)),
                op(2),
                at(10),
            )
            .unwrap();
        assert_eq!(
            upload
                .abort_by_system(
                    &abort_ev(&f, &upload, UploadAbortCause::FenceChanged, at(11)),
                    op(2),
                    at(11),
                )
                .unwrap(),
            UploadOutcome::AlreadyApplied
        );
        assert_eq!(
            upload
                .abort_by_system(
                    &abort_ev(
                        &f,
                        &upload,
                        UploadAbortCause::ProviderDefinitiveFailure,
                        at(11),
                    ),
                    op(2),
                    at(11),
                )
                .err(),
            Some(UploadError::OperationConflict)
        );
    }

    #[test]
    fn idempotency_replay_still_requires_fresh_authority_and_evidence() {
        let f = fx();
        let space = lc_active(&f);
        // Thử lại commit sau khi rút can_add: bị từ chối ở domain (sổ
        // idempotency tầng gọi trả kết cục đã ghi).
        let mut upload = reserved(&f, &space, f.member);
        upload
            .commit(
                &space,
                &snap(&f, &space, f.member),
                op(2),
                &verification(&f, &upload, at(10)),
                at(10),
            )
            .unwrap();
        let mut revoked = snap(&f, &space, f.member);
        revoked.member_permissions = NO_ADD;
        assert_eq!(
            upload
                .commit(
                    &space,
                    &revoked,
                    op(2),
                    &verification(&f, &upload, at(11)),
                    at(11),
                )
                .err(),
            Some(UploadError::NotAuthorized)
        );
        // Thử lại với bằng chứng quá cửa sổ: từ chối.
        let mut stale = verification(&f, &upload, at(11));
        stale.valid_until = at(11);
        assert_eq!(
            upload
                .commit(&space, &snap(&f, &space, f.member), op(2), &stale, at(11))
                .err(),
            Some(UploadError::EvidenceExpired)
        );
        // Thử lại hủy sau rút can_add vẫn AlreadyApplied (hủy không đòi
        // can_add), nhưng tài khoản không hoạt động thì từ chối.
        let mut upload = reserved(&f, &space, f.member);
        upload
            .cancel_by_actor(&snap(&f, &space, f.member), op(2), at(10))
            .unwrap();
        let mut s = snap(&f, &space, f.member);
        s.member_permissions = NO_ADD;
        assert_eq!(
            upload.cancel_by_actor(&s, op(2), at(11)).unwrap(),
            UploadOutcome::AlreadyApplied
        );
        let mut s = snap(&f, &space, f.member);
        s.account = AccountState::Inactive;
        assert_eq!(
            upload.cancel_by_actor(&s, op(2), at(11)).err(),
            Some(UploadError::NotAuthorized)
        );
    }

    fn expected(upload: &SpaceItemUpload) -> ExpectedUploadBinding {
        ExpectedUploadBinding {
            space_id: upload.space_id(),
            upload_id: upload.upload_id(),
            item_id: upload.item_id(),
            reserve_operation_id: upload.reserve_operation_id(),
            actor: upload.actor(),
            device_id: upload.device_id(),
            owner_at_reserve: upload.owner(),
            destination: upload.destination(),
            epoch: upload.epoch(),
            policy_version: upload.policy_version(),
            bundle: upload.bundle(),
            total: upload.quota_bytes(),
            provider_reserved: upload.provider_reserved(),
            reserved_at: upload.reserved_at(),
            deadline: upload.deadline(),
            max_evidence_window_secs: upload.max_evidence_window_secs(),
        }
    }

    /// Hàng rào lịch sử dựng từ giá trị đã biết lúc đặt chỗ (hàng chỉ
    /// mục đặt chỗ/sổ quota độc lập), không chép từ bản ghi upload.
    fn historical_binding(f: &Fx, actor: AccountId) -> ExpectedUploadBinding {
        ExpectedUploadBinding {
            space_id: f.space,
            upload_id: f.upload,
            item_id: f.item,
            // Định danh thao tác đặt chỗ của `do_reserve`/`reserved`.
            reserve_operation_id: op(1),
            actor,
            device_id: f.device_for(actor),
            owner_at_reserve: f.owner,
            destination: f.destination,
            epoch: Epoch::INITIAL,
            policy_version: PolicyVersion::new(1),
            bundle: bundle(),
            total: ByteCount::new(TOTAL),
            provider_reserved: true,
            reserved_at: at(0),
            deadline: at(TTL),
            max_evidence_window_secs: MAX_EVIDENCE_WINDOW,
        }
    }

    fn rehydrate_err(
        record: SpaceItemUploadRecord,
        expected: &ExpectedUploadBinding,
        now: UnixSeconds,
    ) -> Option<UploadError> {
        SpaceItemUpload::rehydrate(record, expected, now).err()
    }

    fn committed_upload(f: &Fx, space: &SpaceLifecycle) -> SpaceItemUpload {
        let mut upload = reserved(f, space, f.owner);
        upload
            .commit(
                space,
                &snap(f, space, f.owner),
                op(2),
                &verification(f, &upload, at(10)),
                at(10),
            )
            .unwrap();
        upload
    }

    fn cleanup_upload(
        f: &Fx,
        space: &SpaceLifecycle,
        cause: UploadCleanupCause,
    ) -> SpaceItemUpload {
        let mut upload = reserved(f, space, f.member);
        match cause {
            UploadCleanupCause::CancelledByActor => {
                upload
                    .cancel_by_actor(&snap(f, space, f.member), op(2), at(10))
                    .unwrap();
            }
            UploadCleanupCause::FenceChanged => {
                upload
                    .abort_by_system(
                        &abort_ev(f, &upload, UploadAbortCause::FenceChanged, at(10)),
                        op(2),
                        at(10),
                    )
                    .unwrap();
            }
            UploadCleanupCause::ProviderDefinitiveFailure => {
                upload
                    .abort_by_system(
                        &abort_ev(
                            f,
                            &upload,
                            UploadAbortCause::ProviderDefinitiveFailure,
                            at(10),
                        ),
                        op(2),
                        at(10),
                    )
                    .unwrap();
            }
            UploadCleanupCause::Expired => {
                upload.observe_time(at(TTL)).unwrap();
            }
        }
        upload
    }

    #[test]
    fn rehydrate_real_records_every_state() {
        let f = fx();
        let space = lc_active(&f);
        let mut uploads = vec![
            reserved(&f, &space, f.owner),
            committed_upload(&f, &space),
            cleanup_upload(&f, &space, UploadCleanupCause::CancelledByActor),
            cleanup_upload(&f, &space, UploadCleanupCause::FenceChanged),
            cleanup_upload(&f, &space, UploadCleanupCause::ProviderDefinitiveFailure),
            cleanup_upload(&f, &space, UploadCleanupCause::Expired),
        ];
        let mut closed = cleanup_upload(&f, &space, UploadCleanupCause::CancelledByActor);
        closed
            .confirm_cleanup(
                &cleanup_ev(&f, &closed, UploadCleanupOutcome::Complete, TOTAL),
                at(20),
            )
            .unwrap();
        uploads.push(closed);
        for upload in uploads {
            let binding = expected(&upload);
            let record = upload.to_record();
            // Getter bản ghi khớp aggregate.
            assert_eq!(record.state(), upload.state());
            assert_eq!(record.generation(), upload.generation());
            assert_eq!(record.bundle(), upload.bundle());
            let restored = SpaceItemUpload::rehydrate(record, &binding, at(TTL + 100)).unwrap();
            assert_eq!(restored.state(), upload.state());
            assert_eq!(restored.generation(), upload.generation());
            assert_eq!(restored.last_event_at(), upload.last_event_at());
            assert_eq!(restored.last_operation(), upload.last_operation());
            assert_eq!(restored.quota_bytes(), upload.quota_bytes());
            assert_eq!(restored.deadline(), upload.deadline());
        }
        // from_storage tường minh dựng cùng bản ghi.
        let upload = reserved(&f, &space, f.owner);
        let binding = expected(&upload);
        let record = SpaceItemUploadRecord::from_storage(
            upload.space_id(),
            upload.upload_id(),
            upload.item_id(),
            upload.actor(),
            upload.device_id(),
            upload.owner(),
            upload.destination(),
            upload.epoch(),
            upload.policy_version(),
            upload.bundle(),
            upload.quota_bytes(),
            upload.provider_reserved(),
            upload.reserved_at(),
            upload.deadline(),
            upload.state(),
            upload.generation(),
            upload.last_event_at(),
            upload.reserve_operation_id(),
            upload.last_operation(),
            upload.max_evidence_window_secs(),
        );
        assert!(SpaceItemUpload::rehydrate(record, &binding, at(0)).is_ok());
    }

    #[test]
    fn rehydrate_rejects_tampered_records() {
        let f = fx();
        let space = lc_active(&f);
        let invalid = Some(UploadError::InvalidRecord);
        // Bundle/tổng/deadline/mốc sự kiện/generation ở Reserved.
        let base = reserved(&f, &space, f.owner);
        let binding = expected(&base);
        for mutate in [
            |r: &mut SpaceItemUploadRecord| r.bundle.preview = None,
            |r: &mut SpaceItemUploadRecord| {
                r.bundle = UploadBundle {
                    original: None,
                    optimized: None,
                    preview: r.bundle.preview,
                }
            },
            |r: &mut SpaceItemUploadRecord| r.quota_bytes = ByteCount::new(TOTAL + 1),
            |r: &mut SpaceItemUploadRecord| r.deadline = r.reserved_at,
            |r: &mut SpaceItemUploadRecord| r.deadline = UnixSeconds::new(r.reserved_at.get() - 1),
            |r: &mut SpaceItemUploadRecord| r.generation = 1,
            |r: &mut SpaceItemUploadRecord| {
                r.last_event_at = UnixSeconds::new(r.reserved_at.get() + 1)
            },
            |r: &mut SpaceItemUploadRecord| {
                r.last_operation = Some(UploadLastOperation {
                    id: op(2),
                    kind: UploadOperationKind::CancelByActor,
                    actor: Some(account(1)),
                    parameters: UploadOperationParameters::CancelByActor,
                })
            },
        ] {
            let mut record = base.to_record();
            mutate(&mut record);
            // Tổng lệch hàng rào kỳ vọng là SnapshotMismatch, còn lại
            // InvalidRecord; cả hai đều từ chối.
            assert!(rehydrate_err(record, &binding, at(10)).is_some());
        }
        // now trước mốc sự kiện cuối.
        assert_eq!(rehydrate_err(base.to_record(), &binding, at(-1)), invalid);
        // Trần cửa sổ bằng chứng không dương bị từ chối kể cả khi hàng
        // rào lịch sử cũng khai cùng giá trị đó.
        let mut record = base.to_record();
        record.max_evidence_window_secs = 0;
        let mut binding_zero = binding;
        binding_zero.max_evidence_window_secs = 0;
        assert_eq!(rehydrate_err(record, &binding_zero, at(10)), invalid);
        // Committed: mốc commit tại/sau deadline, trước đặt chỗ,
        // generation sai, thao tác cuối thiếu/sai loại/chủ thể/tham số,
        // tái dùng định danh đặt chỗ.
        let base = committed_upload(&f, &space);
        let binding = expected(&base);
        for mutate in [
            |r: &mut SpaceItemUploadRecord| {
                r.state = UploadState::Committed {
                    committed_at: at(TTL),
                };
                r.last_event_at = at(TTL);
            },
            |r: &mut SpaceItemUploadRecord| {
                r.state = UploadState::Committed {
                    committed_at: at(-1),
                };
                r.last_event_at = at(-1);
            },
            |r: &mut SpaceItemUploadRecord| r.generation = 0,
            |r: &mut SpaceItemUploadRecord| r.generation = 2,
            |r: &mut SpaceItemUploadRecord| r.last_operation = None,
            |r: &mut SpaceItemUploadRecord| {
                if let Some(last) = &mut r.last_operation {
                    last.kind = UploadOperationKind::CancelByActor;
                }
            },
            |r: &mut SpaceItemUploadRecord| {
                if let Some(last) = &mut r.last_operation {
                    last.actor = Some(account(2));
                }
            },
            |r: &mut SpaceItemUploadRecord| {
                if let Some(last) = &mut r.last_operation {
                    last.actor = None;
                }
            },
            |r: &mut SpaceItemUploadRecord| {
                if let Some(last) = &mut r.last_operation {
                    last.parameters = UploadOperationParameters::Commit {
                        original: verified(100),
                        optimized: verified(40),
                        preview: None,
                    };
                }
            },
            |r: &mut SpaceItemUploadRecord| {
                if let Some(last) = &mut r.last_operation {
                    last.parameters = UploadOperationParameters::Commit {
                        original: Some(ObjectVerification {
                            actual_bytes: ByteCount::new(100),
                            integrity: ObjectIntegrity::Mismatch,
                        }),
                        optimized: verified(40),
                        preview: verified(10),
                    };
                }
            },
            |r: &mut SpaceItemUploadRecord| {
                if let Some(last) = &mut r.last_operation {
                    last.id = r.reserve_operation_id;
                }
            },
            |r: &mut SpaceItemUploadRecord| r.last_event_at = at(11),
        ] {
            let mut record = base.to_record();
            mutate(&mut record);
            assert_eq!(rehydrate_err(record, &binding, at(20)), invalid);
        }
        // CleanupPending từng nguyên nhân: mốc vào chờ dọn sai phía
        // deadline, thao tác cuối thiếu/thừa/sai nguyên nhân.
        for cause in [
            UploadCleanupCause::CancelledByActor,
            UploadCleanupCause::FenceChanged,
            UploadCleanupCause::ProviderDefinitiveFailure,
        ] {
            let base = cleanup_upload(&f, &space, cause);
            let binding = expected(&base);
            let mut record = base.to_record();
            record.state = UploadState::CleanupPending {
                cause,
                since: at(TTL),
            };
            record.last_event_at = at(TTL);
            assert_eq!(rehydrate_err(record, &binding, at(TTL)), invalid);
            let mut record = base.to_record();
            record.last_operation = None;
            assert_eq!(rehydrate_err(record, &binding, at(20)), invalid);
            let mut record = base.to_record();
            record.generation = 2;
            assert_eq!(rehydrate_err(record, &binding, at(20)), invalid);
        }
        // Hủy hệ thống nhưng tham số nguyên nhân khác trạng thái.
        let base = cleanup_upload(&f, &space, UploadCleanupCause::FenceChanged);
        let binding = expected(&base);
        let mut record = base.to_record();
        if let Some(last) = &mut record.last_operation {
            last.parameters = UploadOperationParameters::AbortBySystem {
                cause: UploadAbortCause::ProviderDefinitiveFailure,
            };
        }
        assert_eq!(rehydrate_err(record, &binding, at(20)), invalid);
        let mut record = base.to_record();
        if let Some(last) = &mut record.last_operation {
            last.actor = Some(f.owner);
        }
        assert_eq!(rehydrate_err(record, &binding, at(20)), invalid);
        // Hết hạn: mốc trước deadline, thao tác cuối thừa.
        let base = cleanup_upload(&f, &space, UploadCleanupCause::Expired);
        let binding = expected(&base);
        let mut record = base.to_record();
        record.state = UploadState::CleanupPending {
            cause: UploadCleanupCause::Expired,
            since: at(TTL - 1),
        };
        record.last_event_at = at(TTL - 1);
        assert_eq!(rehydrate_err(record, &binding, at(TTL)), invalid);
        let mut record = base.to_record();
        record.last_operation = Some(UploadLastOperation {
            id: op(2),
            kind: UploadOperationKind::CancelByActor,
            actor: Some(f.member),
            parameters: UploadOperationParameters::CancelByActor,
        });
        assert_eq!(rehydrate_err(record, &binding, at(TTL)), invalid);
        // Closed: đóng trước mốc chờ dọn, generation sai, mốc lệch.
        let mut closed = cleanup_upload(&f, &space, UploadCleanupCause::CancelledByActor);
        closed
            .confirm_cleanup(
                &cleanup_ev(&f, &closed, UploadCleanupOutcome::Complete, TOTAL),
                at(20),
            )
            .unwrap();
        let binding = expected(&closed);
        for mutate in [
            |r: &mut SpaceItemUploadRecord| {
                r.state = UploadState::Closed {
                    cause: UploadCleanupCause::CancelledByActor,
                    cleanup_since: at(10),
                    closed_at: at(9),
                };
                r.last_event_at = at(9);
            },
            |r: &mut SpaceItemUploadRecord| r.generation = 1,
            |r: &mut SpaceItemUploadRecord| r.generation = 3,
            |r: &mut SpaceItemUploadRecord| r.last_event_at = at(21),
            |r: &mut SpaceItemUploadRecord| r.last_operation = None,
        ] {
            let mut record = closed.to_record();
            mutate(&mut record);
            assert_eq!(rehydrate_err(record, &binding, at(30)), invalid);
        }
    }

    #[test]
    fn rehydrate_expected_binding_mismatch_each_field() {
        let f = fx();
        let space = lc_active(&f);
        let base = reserved(&f, &space, f.owner);
        let binding = expected(&base);
        for mutate in [
            |b: &mut ExpectedUploadBinding| {
                b.space_id = SpaceId::from_uuid(Uuid::from_u128(101)).unwrap()
            },
            |b: &mut ExpectedUploadBinding| {
                b.upload_id = UploadId::from_uuid(Uuid::from_u128(301)).unwrap()
            },
            |b: &mut ExpectedUploadBinding| {
                b.item_id = ItemId::from_uuid(Uuid::from_u128(401)).unwrap()
            },
            |b: &mut ExpectedUploadBinding| b.reserve_operation_id = op(99),
            |b: &mut ExpectedUploadBinding| b.actor = account(9),
            |b: &mut ExpectedUploadBinding| {
                b.device_id = DeviceId::from_uuid(Uuid::from_u128(299)).unwrap()
            },
            |b: &mut ExpectedUploadBinding| b.owner_at_reserve = account(9),
            |b: &mut ExpectedUploadBinding| {
                b.destination = StorageConnectionId::from_uuid(Uuid::from_u128(501)).unwrap()
            },
            |b: &mut ExpectedUploadBinding| b.epoch = Epoch::from_raw(2).unwrap(),
            |b: &mut ExpectedUploadBinding| b.policy_version = PolicyVersion::new(2),
            |b: &mut ExpectedUploadBinding| {
                // Cùng tổng, phân bổ bundle khác: vẫn lệch.
                b.bundle = UploadBundle {
                    original: Some(ByteCount::new(99)),
                    optimized: Some(ByteCount::new(41)),
                    preview: Some(ByteCount::new(10)),
                }
            },
            |b: &mut ExpectedUploadBinding| b.total = ByteCount::new(TOTAL + 1),
            |b: &mut ExpectedUploadBinding| b.provider_reserved = false,
            |b: &mut ExpectedUploadBinding| b.reserved_at = at(1),
            |b: &mut ExpectedUploadBinding| b.deadline = at(TTL + 1),
            |b: &mut ExpectedUploadBinding| b.max_evidence_window_secs += 1,
        ] {
            let mut wrong = binding;
            mutate(&mut wrong);
            assert_eq!(
                rehydrate_err(base.to_record(), &wrong, at(10)),
                Some(UploadError::SnapshotMismatch)
            );
        }
    }

    #[test]
    fn rehydrate_tampered_reserve_operation_id_only_blocks_cancel_with_original_reserve_op() {
        let f = fx();
        let space = lc_active(&f);
        // Nguyên vẹn: tái dùng định danh đặt chỗ gốc (op(1)) để hủy là
        // xung đột, trạng thái không đổi.
        let mut intact = reserved(&f, &space, f.owner);
        assert_eq!(intact.reserve_operation_id(), op(1));
        assert_eq!(
            intact
                .cancel_by_actor(&snap(&f, &space, f.owner), op(1), at(10))
                .err(),
            Some(UploadError::OperationConflict)
        );
        assert_eq!(intact.state(), UploadState::Reserved);
        // Chỉ sửa `reserve_operation_id` trong bản ghi: dựng lại bị
        // chặn SnapshotMismatch, nên không có aggregate nào để hủy
        // bằng định danh đặt chỗ gốc op(1) sau khi giả mạo.
        let binding = expected(&intact);
        let mut record = intact.to_record();
        record.reserve_operation_id = op(99);
        assert_eq!(
            rehydrate_err(record, &binding, at(10)),
            Some(UploadError::SnapshotMismatch)
        );
        // Chỉ sửa `reserve_operation_id` trong hàng rào kỳ vọng (hàng
        // chỉ mục đặt chỗ/sổ quota): cũng lệch, dựng lại bị chặn.
        let mut wrong_binding = binding;
        wrong_binding.reserve_operation_id = op(99);
        assert_eq!(
            rehydrate_err(intact.to_record(), &wrong_binding, at(10)),
            Some(UploadError::SnapshotMismatch)
        );
    }

    #[test]
    fn qa_debug_redacts_every_public_type_and_public_code_is_generic() {
        let f = fx();
        let space = lc_active(&f);
        let upload = reserved(&f, &space, f.owner);
        let debug_strings = [
            format!("{:?}", UploadObjectKind::Original),
            format!("{:?}", bundle()),
            format!("{:?}", policy()),
            format!("{:?}", quota(&f, at(0))),
            format!("{:?}", UploadCleanupCause::Expired),
            format!("{:?}", UploadAbortCause::FenceChanged),
            format!("{:?}", upload.state()),
            format!("{:?}", ObjectIntegrity::Verified),
            format!("{:?}", verified(100).unwrap()),
            format!("{:?}", verification(&f, &upload, at(10))),
            format!(
                "{:?}",
                abort_ev(&f, &upload, UploadAbortCause::FenceChanged, at(10))
            ),
            format!("{:?}", UploadCleanupOutcome::Complete),
            format!(
                "{:?}",
                UploadCleanupKinds {
                    original: true,
                    optimized: true,
                    preview: true,
                }
            ),
            format!(
                "{:?}",
                cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, TOTAL)
            ),
            format!("{:?}", UploadAuditKind::ItemAdded),
            format!(
                "{:?}",
                UploadAuditEvent {
                    kind: UploadAuditKind::ItemAdded,
                    space_id: f.space,
                    item_id: f.item,
                    actor: f.owner,
                    added_by: f.owner,
                    quota_bytes: ByteCount::new(TOTAL),
                    epoch: Epoch::INITIAL,
                    occurred_at: at(10),
                }
            ),
            format!(
                "{:?}",
                UploadLastOperation {
                    id: op(2),
                    kind: UploadOperationKind::CancelByActor,
                    actor: Some(f.owner),
                    parameters: UploadOperationParameters::CancelByActor,
                }
            ),
            format!("{:?}", UploadNotifyTarget::Owner),
            format!(
                "{:?}",
                UploadEffect::ReserveQuota {
                    owner: f.owner,
                    item_id: f.item,
                    bytes: ByteCount::new(TOTAL),
                }
            ),
            format!("{:?}", UploadOutcome::NoChange),
            format!("{:?}", UploadOperationKind::Commit),
            format!("{:?}", UploadOperationParameters::CancelByActor),
            format!("{:?}", expected(&upload)),
            format!("{:?}", UploadError::NotAuthorized),
            format!("{upload:?}"),
            format!("{:?}", upload.to_record()),
        ];
        for text in debug_strings {
            assert!(text.ends_with("(..)"), "{text}");
            assert!(!text.contains(&f.owner.to_string()), "{text}");
            assert!(!text.contains(&f.item.to_string()), "{text}");
            assert!(!text.contains("150"), "{text}");
        }
        for error in [
            UploadError::ClockRollback,
            UploadError::OperationConflict,
            UploadError::SnapshotMismatch,
            UploadError::NotAuthorized,
            UploadError::EvidenceMismatch,
            UploadError::EvidenceExpired,
            UploadError::InvalidState,
            UploadError::DeadlinePassed,
            UploadError::InvalidBundle,
            UploadError::InvalidPolicy,
            UploadError::AppQuotaExceeded,
            UploadError::ProviderCapacityExceeded,
            UploadError::Overflow,
            UploadError::InvalidRecord,
        ] {
            assert_eq!(error.public_code(), "space.upload_not_available");
            assert_eq!(format!("{error:?}"), "UploadError(..)");
        }
    }

    #[test]
    fn security_poc_two_reserves_on_stale_snapshot_need_caller_cas() {
        // Domain thuần không tự nguyên tử: hai đặt chỗ xét trên cùng
        // ảnh chụp quota cũ đều qua ở domain, nên tầng gọi BẮT BUỘC xét
        // + ghi đặt chỗ trong cùng giao dịch/CAS. Lần xét thứ hai trên
        // ảnh chụp đã cập nhật reserved_other bị chặn.
        let f = fx();
        let space = lc_active(&f);
        let snapshot = snap(&f, &space, f.owner);
        let mut q = quota(&f, at(0));
        q.limit = ByteCount::new(200);
        let reserve_with = |q: &UploadQuotaSnapshot, n: u128| {
            SpaceItemUpload::reserve(
                &space,
                &snapshot,
                op(n),
                UploadId::from_uuid(Uuid::from_u128(300 + n)).unwrap(),
                ItemId::from_uuid(Uuid::from_u128(400 + n)).unwrap(),
                f.destination,
                bundle(),
                policy(),
                q,
                at(0),
            )
        };
        assert!(reserve_with(&q, 1).is_ok());
        assert!(reserve_with(&q, 2).is_ok());
        q.reserved_other = ByteCount::new(TOTAL);
        assert_eq!(
            reserve_with(&q, 3).err(),
            Some(UploadError::AppQuotaExceeded)
        );
    }

    #[test]
    fn security_poc_commit_with_old_epoch_after_revocation_rejected() {
        let f = fx();
        let space = lc_active(&f);
        let mut upload = reserved(&f, &space, f.member);
        // Thu hồi thành viên xoay epoch + policy: vòng đời hiện tại ở
        // epoch 2, commit bằng hàng rào cũ bị chặn, không công bố.
        let revoked = SpaceLifecycle::new(
            f.space,
            f.owner,
            None,
            DeleteMode::Recovery24h,
            Epoch::from_raw(2).unwrap(),
            PolicyVersion::new(2),
            at(1),
        )
        .unwrap();
        assert_eq!(
            upload
                .commit(
                    &revoked,
                    &snap(&f, &revoked, f.member),
                    op(2),
                    &verification(&f, &upload, at(10)),
                    at(10),
                )
                .err(),
            Some(UploadError::SnapshotMismatch)
        );
        assert_eq!(upload.state(), UploadState::Reserved);
        assert_eq!(upload.generation(), 0);
    }

    #[test]
    fn security_poc_swapped_verification_evidence_rejected() {
        let f = fx();
        let space = lc_active(&f);
        let mut upload = reserved(&f, &space, f.owner);
        // Bằng chứng của upload khác (cùng bundle) không commit được
        // upload này.
        let mut evidence = verification(&f, &upload, at(10));
        evidence.upload_id = UploadId::from_uuid(Uuid::from_u128(999)).unwrap();
        assert_eq!(
            upload
                .commit(&space, &snap(&f, &space, f.owner), op(2), &evidence, at(10))
                .err(),
            Some(UploadError::EvidenceMismatch)
        );
        assert_eq!(upload.state(), UploadState::Reserved);
    }

    #[test]
    fn security_poc_no_release_before_cleanup_confirmation() {
        let f = fx();
        let space = lc_active(&f);
        let mut upload = reserved(&f, &space, f.owner);
        // Xác nhận dọn khi còn Reserved: từ chối, không giải phóng.
        assert_eq!(
            upload
                .confirm_cleanup(
                    &cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, TOTAL),
                    at(10),
                )
                .err(),
            Some(UploadError::InvalidState)
        );
        // Hủy chỉ phát xóa tạm, không giải phóng quota/provider.
        let outcome = upload
            .cancel_by_actor(&snap(&f, &space, f.owner), op(2), at(10))
            .unwrap();
        assert!(!has_release(&effects(outcome)));
        // Chờ dọn vẫn giữ quota: bằng chứng chưa Complete không đóng.
        assert_eq!(
            upload
                .confirm_cleanup(
                    &cleanup_ev(&f, &upload, UploadCleanupOutcome::Incomplete, TOTAL),
                    at(11),
                )
                .err(),
            Some(UploadError::EvidenceMismatch)
        );
        assert!(matches!(upload.state(), UploadState::CleanupPending { .. }));
    }

    #[test]
    fn security_poc_no_publish_audit_notify_before_verification() {
        let f = fx();
        let space = lc_active(&f);
        // Đặt chỗ không công bố/audit/thông báo.
        let (mut upload, outcome) =
            do_reserve(&f, &space, &snap(&f, &space, f.owner), at(0)).unwrap();
        assert!(!has_publish_or_notify(&effects(outcome)));
        // Commit bằng chứng chưa Verified: lỗi, vẫn Reserved.
        let mut evidence = verification(&f, &upload, at(10));
        evidence.original = Some(ObjectVerification {
            actual_bytes: ByteCount::new(100),
            integrity: ObjectIntegrity::Unknown,
        });
        assert!(
            upload
                .commit(&space, &snap(&f, &space, f.owner), op(2), &evidence, at(10))
                .is_err()
        );
        assert_eq!(upload.state(), UploadState::Reserved);
        // Hủy/hết hạn cũng không công bố/audit/thông báo.
        let outcome = upload
            .cancel_by_actor(&snap(&f, &space, f.owner), op(3), at(11))
            .unwrap();
        assert!(!has_publish_or_notify(&effects(outcome)));
        let mut upload = reserved(&f, &space, f.owner);
        let outcome = upload.observe_time(at(TTL)).unwrap();
        assert!(!has_publish_or_notify(&effects(outcome)));
    }

    #[test]
    fn qa_i64_and_u64_boundaries() {
        let f = fx();
        // Mốc thời gian gần i64::MIN và i64::MAX.
        for base in [i64::MIN, i64::MAX - 1000] {
            let space = SpaceLifecycle::new(
                f.space,
                f.owner,
                Some(f.member),
                DeleteMode::Recovery24h,
                Epoch::INITIAL,
                PolicyVersion::new(1),
                UnixSeconds::new(base),
            )
            .unwrap();
            let now = UnixSeconds::new(base);
            let mut q = quota(&f, now);
            q.observed_at = UnixSeconds::new(base.saturating_sub(10));
            q.valid_until = UnixSeconds::new(base.saturating_add(300));
            let (mut upload, _) = SpaceItemUpload::reserve(
                &space,
                &snap(&f, &space, f.owner),
                op(1),
                f.upload,
                f.item,
                f.destination,
                bundle(),
                UploadPolicy {
                    reservation_ttl_secs: 100,
                    max_reservation_ttl_secs: 100,
                    max_evidence_window_secs: MAX_EVIDENCE_WINDOW,
                },
                &q,
                now,
            )
            .unwrap();
            assert_eq!(upload.deadline().get(), base + 100);
            let commit_at = UnixSeconds::new(base + 50);
            let (outcome, item) = upload
                .commit(
                    &space,
                    &snap(&f, &space, f.owner),
                    op(2),
                    &verification(&f, &upload, commit_at),
                    commit_at,
                )
                .unwrap();
            assert!(matches!(outcome, UploadOutcome::Applied { .. }));
            assert!(item.is_some());
        }
        // Bundle/quota ở u64::MAX: đặt chỗ, hủy, dọn đúng tổng MAX.
        let space = lc_active(&f);
        let mut q = quota(&f, at(0));
        q.limit = ByteCount::new(u64::MAX);
        q.provider_available = Some(ByteCount::new(u64::MAX));
        let (mut upload, _) = SpaceItemUpload::reserve(
            &space,
            &snap(&f, &space, f.owner),
            op(1),
            f.upload,
            f.item,
            f.destination,
            UploadBundle {
                original: Some(ByteCount::new(u64::MAX)),
                optimized: None,
                preview: None,
            },
            policy(),
            &q,
            at(0),
        )
        .unwrap();
        assert_eq!(upload.quota_bytes().get(), u64::MAX);
        upload
            .cancel_by_actor(&snap(&f, &space, f.owner), op(2), at(10))
            .unwrap();
        let outcome = upload
            .confirm_cleanup(
                &cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, u64::MAX),
                at(20),
            )
            .unwrap();
        assert_eq!(effects(outcome).len(), 2);
        assert_eq!(upload.generation(), 2);
    }

    #[test]
    fn qa_generation_exact_sequence_and_no_change_never_advances() {
        let f = fx();
        let space = lc_active(&f);
        let mut upload = reserved(&f, &space, f.owner);
        assert_eq!(upload.generation(), 0);
        upload.observe_time(at(10)).unwrap();
        assert_eq!(upload.generation(), 0);
        assert_eq!(upload.last_event_at(), at(0));
        upload.observe_time(at(TTL)).unwrap();
        assert_eq!(upload.generation(), 1);
        upload.observe_time(at(TTL + 10)).unwrap();
        assert_eq!(upload.generation(), 1);
        upload
            .confirm_cleanup(
                &cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, TOTAL),
                at(TTL + 20),
            )
            .unwrap();
        assert_eq!(upload.generation(), 2);
        upload
            .confirm_cleanup(
                &cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, TOTAL),
                at(TTL + 30),
            )
            .unwrap();
        assert_eq!(upload.generation(), 2);
        assert_eq!(upload.last_event_at(), at(TTL + 20));
    }
    #[test]
    fn historical_binding_rehydrate_after_revocation_cancel_abort_expire_cleanup_once() {
        let f = fx();
        // Đặt chỗ khi còn là thành viên, chốt hàng rào lịch sử từ giá
        // trị lúc đặt chỗ, rồi thu hồi thật qua vòng đời (epoch +
        // policy xoay, thành viên trống).
        let make_revoked = || {
            let mut space = lc_active(&f);
            let upload = reserved(&f, &space, f.member);
            let binding = historical_binding(&f, f.member);
            let record = upload.to_record();
            space
                .observe_member_departure(lc_op(40), f.member, at(1))
                .unwrap();
            assert_ne!(space.epoch(), Epoch::INITIAL);
            assert_ne!(space.policy_version(), PolicyVersion::new(1));
            assert_eq!(space.member(), None);
            (space, record, binding)
        };

        // Giả mạo bản ghi so với hàng rào lịch sử độc lập: thiết bị,
        // phân bổ bundle (cùng tổng), provider_reserved, deadline,
        // reserved_at đều lệch.
        let (_, record, binding) = make_revoked();
        for mutate in [
            |r: &mut SpaceItemUploadRecord| {
                r.device_id = DeviceId::from_uuid(Uuid::from_u128(299)).unwrap()
            },
            |r: &mut SpaceItemUploadRecord| {
                r.bundle = UploadBundle {
                    original: Some(ByteCount::new(99)),
                    optimized: Some(ByteCount::new(41)),
                    preview: Some(ByteCount::new(10)),
                }
            },
            |r: &mut SpaceItemUploadRecord| r.provider_reserved = false,
            |r: &mut SpaceItemUploadRecord| r.deadline = at(TTL + 1),
            |r: &mut SpaceItemUploadRecord| r.reserved_at = at(1),
        ] {
            let mut tampered = SpaceItemUpload::rehydrate(
                SpaceItemUploadRecord::from_storage(
                    record.space_id(),
                    record.upload_id(),
                    record.item_id(),
                    record.actor(),
                    record.device_id(),
                    record.owner(),
                    record.destination(),
                    record.epoch(),
                    record.policy_version(),
                    record.bundle(),
                    record.quota_bytes(),
                    record.provider_reserved(),
                    record.reserved_at(),
                    record.deadline(),
                    record.state(),
                    record.generation(),
                    record.last_event_at(),
                    record.reserve_operation_id(),
                    record.last_operation(),
                    record.max_evidence_window_secs(),
                ),
                &binding,
                at(10),
            )
            .unwrap()
            .to_record();
            mutate(&mut tampered);
            assert_eq!(
                rehydrate_err(tampered, &binding, at(10)),
                Some(UploadError::SnapshotMismatch)
            );
        }

        // Đường hủy: dựng lại được dù hàng rào hiện tại đã đổi, commit
        // vẫn bị hàng rào hiện tại chặn, hủy + dọn (byte quan sát 0)
        // giải phóng đúng một lần.
        let (space, record, binding) = make_revoked();
        let mut upload = SpaceItemUpload::rehydrate(record, &binding, at(10)).unwrap();
        assert_eq!(
            upload
                .commit(
                    &space,
                    &departed_snapshot(&f, &space, f.member),
                    op(2),
                    &verification(&f, &upload, at(10)),
                    at(10),
                )
                .err(),
            Some(UploadError::SnapshotMismatch)
        );
        assert_eq!(upload.state(), UploadState::Reserved);
        let outcome = upload
            .cancel_by_actor(&departed_snapshot(&f, &space, f.member), op(2), at(10))
            .unwrap();
        assert_eq!(effects(outcome).len(), 1);
        let outcome = upload
            .confirm_cleanup(
                &cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, 0),
                at(20),
            )
            .unwrap();
        assert_eq!(effects(outcome).len(), 2);
        assert!(matches!(upload.state(), UploadState::Closed { .. }));
        assert_eq!(
            upload
                .confirm_cleanup(
                    &cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, TOTAL),
                    at(30),
                )
                .unwrap(),
            UploadOutcome::NoChange
        );

        // Đường hủy hệ thống sau thu hồi: dọn dở byte quan sát dưới
        // tổng vẫn đóng, giải phóng một lần.
        let (_space, record, binding) = make_revoked();
        let mut upload = SpaceItemUpload::rehydrate(record, &binding, at(10)).unwrap();
        upload
            .abort_by_system(
                &abort_ev(&f, &upload, UploadAbortCause::FenceChanged, at(10)),
                op(2),
                at(10),
            )
            .unwrap();
        let outcome = upload
            .confirm_cleanup(
                &cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, 37),
                at(20),
            )
            .unwrap();
        assert_eq!(effects(outcome).len(), 2);
        assert_eq!(
            upload
                .confirm_cleanup(
                    &cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, 37),
                    at(30),
                )
                .unwrap(),
            UploadOutcome::NoChange
        );
        assert_eq!(upload.generation(), 2);

        // Đường hết hạn sau thu hồi.
        let (_space, record, binding) = make_revoked();
        let mut upload = SpaceItemUpload::rehydrate(record, &binding, at(TTL)).unwrap();
        let outcome = upload.observe_time(at(TTL)).unwrap();
        assert_eq!(effects(outcome).len(), 1);
        assert_eq!(
            upload.state(),
            UploadState::CleanupPending {
                cause: UploadCleanupCause::Expired,
                since: at(TTL),
            }
        );
        let outcome = upload
            .confirm_cleanup(
                &cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, TOTAL),
                at(TTL + 10),
            )
            .unwrap();
        assert_eq!(effects(outcome).len(), 2);
        assert_eq!(
            upload
                .confirm_cleanup(
                    &cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, TOTAL),
                    at(TTL + 20),
                )
                .unwrap(),
            UploadOutcome::NoChange
        );
    }

    #[test]
    fn cancel_after_transfer_member_departure_deleted_and_secondary() {
        let f = fx();
        // Sau chuyển chủ: chủ mới hủy hộ bị từ chối, thiết bị phụ của
        // chính người tải bị từ chối (AC-30), thiết bị khác bị từ chối,
        // chủ cũ (người tải) trên máy chính hủy được dù không còn tư
        // cách/chủ hiện tại đã khác.
        let mut space = lc_active(&f);
        let upload = reserved(&f, &space, f.owner);
        let binding = historical_binding(&f, f.owner);
        let record = upload.to_record();
        transfer_to_member(&f, &mut space);
        let mut upload = SpaceItemUpload::rehydrate(record, &binding, at(10)).unwrap();
        assert_eq!(
            upload
                .cancel_by_actor(&snap(&f, &space, f.member), op(2), at(10))
                .err(),
            Some(UploadError::SnapshotMismatch)
        );
        let mut secondary = departed_snapshot(&f, &space, f.owner);
        secondary.device = DeviceState::Active(DeviceContext::Secondary);
        assert_eq!(
            upload.cancel_by_actor(&secondary, op(2), at(10)).err(),
            Some(UploadError::NotAuthorized)
        );
        let mut other_device = departed_snapshot(&f, &space, f.owner);
        other_device.device_id = f.member_device;
        assert_eq!(
            upload.cancel_by_actor(&other_device, op(2), at(10)).err(),
            Some(UploadError::SnapshotMismatch)
        );
        assert_eq!(upload.state(), UploadState::Reserved);
        assert!(
            upload
                .cancel_by_actor(&departed_snapshot(&f, &space, f.owner), op(2), at(10))
                .is_ok()
        );
        upload
            .confirm_cleanup(
                &cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, 0),
                at(20),
            )
            .unwrap();
        assert!(matches!(upload.state(), UploadState::Closed { .. }));

        // Sau thành viên rời: thiết bị phụ bị từ chối, máy chính hủy
        // được với ảnh chụp trung thực (NotMember, epoch/policy mới).
        let mut space = lc_active(&f);
        let upload = reserved(&f, &space, f.member);
        let binding = historical_binding(&f, f.member);
        let record = upload.to_record();
        space
            .observe_member_departure(lc_op(41), f.member, at(1))
            .unwrap();
        let mut upload = SpaceItemUpload::rehydrate(record, &binding, at(10)).unwrap();
        let mut secondary = departed_snapshot(&f, &space, f.member);
        secondary.device = DeviceState::Active(DeviceContext::Secondary);
        assert_eq!(
            upload.cancel_by_actor(&secondary, op(2), at(10)).err(),
            Some(UploadError::NotAuthorized)
        );
        assert!(
            upload
                .cancel_by_actor(&departed_snapshot(&f, &space, f.member), op(2), at(10))
                .is_ok()
        );

        // Space đã Deleted: vẫn hủy/dọn được trên máy chính, thiết bị
        // phụ vẫn bị từ chối.
        let mut space = SpaceLifecycle::new(
            f.space,
            f.owner,
            Some(f.member),
            DeleteMode::Immediate,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            at(0),
        )
        .unwrap();
        let upload = reserved(&f, &space, f.owner);
        let binding = historical_binding(&f, f.owner);
        let record = upload.to_record();
        delete_space_fully(&f, &mut space);
        let mut upload = SpaceItemUpload::rehydrate(record, &binding, at(10)).unwrap();
        let mut secondary = departed_snapshot(&f, &space, f.owner);
        secondary.device = DeviceState::Active(DeviceContext::Secondary);
        assert_eq!(
            upload.cancel_by_actor(&secondary, op(2), at(10)).err(),
            Some(UploadError::NotAuthorized)
        );
        assert!(
            upload
                .cancel_by_actor(&departed_snapshot(&f, &space, f.owner), op(2), at(10))
                .is_ok()
        );
        let outcome = upload
            .confirm_cleanup(
                &cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, 0),
                at(20),
            )
            .unwrap();
        assert_eq!(effects(outcome).len(), 2);
    }

    #[test]
    fn cleanup_complete_kinds_observed_bytes_rollback_and_closed_repeats() {
        let f = fx();
        let space = lc_active(&f);
        let pending = || {
            let mut upload = reserved(&f, &space, f.member);
            upload
                .cancel_by_actor(&snap(&f, &space, f.member), op(2), at(10))
                .unwrap();
            upload
        };
        // Thiếu loại, tráo gắn kết, Incomplete/Unknown, vượt tổng:
        // từ chối không mutate.
        let mut upload = pending();
        let mut cases: Vec<UploadCleanupEvidence> = Vec::new();
        let mut e = cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, 0);
        e.cleaned_kinds.preview = false;
        cases.push(e);
        let mut e = cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, 0);
        e.cleaned_kinds.original = false;
        cases.push(e);
        for mutate in [
            |e: &mut UploadCleanupEvidence| {
                e.space_id = SpaceId::from_uuid(Uuid::from_u128(101)).unwrap()
            },
            |e: &mut UploadCleanupEvidence| {
                e.upload_id = UploadId::from_uuid(Uuid::from_u128(301)).unwrap()
            },
            |e: &mut UploadCleanupEvidence| {
                e.item_id = ItemId::from_uuid(Uuid::from_u128(401)).unwrap()
            },
            |e: &mut UploadCleanupEvidence| {
                e.destination = StorageConnectionId::from_uuid(Uuid::from_u128(501)).unwrap()
            },
        ] {
            let mut e = cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, 0);
            mutate(&mut e);
            cases.push(e);
        }
        cases.push(cleanup_ev(&f, &upload, UploadCleanupOutcome::Incomplete, 0));
        cases.push(cleanup_ev(
            &f,
            &upload,
            UploadCleanupOutcome::Unknown,
            TOTAL,
        ));
        cases.push(cleanup_ev(
            &f,
            &upload,
            UploadCleanupOutcome::Complete,
            TOTAL + 1,
        ));
        for evidence in cases {
            assert_eq!(
                upload.confirm_cleanup(&evidence, at(20)).err(),
                Some(UploadError::EvidenceMismatch)
            );
            assert!(matches!(upload.state(), UploadState::CleanupPending { .. }));
            assert_eq!(upload.generation(), 1);
            assert_eq!(upload.last_event_at(), at(10));
        }
        // Thừa loại so với bundle chỉ có gốc.
        let (mut upload, _) = SpaceItemUpload::reserve(
            &space,
            &snap(&f, &space, f.owner),
            op(1),
            f.upload,
            f.item,
            f.destination,
            UploadBundle {
                original: Some(ByteCount::new(100)),
                optimized: None,
                preview: None,
            },
            policy(),
            &quota(&f, at(0)),
            at(0),
        )
        .unwrap();
        upload
            .cancel_by_actor(&snap(&f, &space, f.owner), op(2), at(10))
            .unwrap();
        let mut e = cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, 0);
        e.cleaned_kinds.preview = true;
        assert_eq!(
            upload.confirm_cleanup(&e, at(20)).err(),
            Some(UploadError::EvidenceMismatch)
        );
        // Đúng tập loại, byte quan sát 0: đóng.
        assert!(
            upload
                .confirm_cleanup(
                    &cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, 0),
                    at(20),
                )
                .is_ok()
        );
        // Tải dở: byte quan sát dưới tổng đóng được.
        let mut upload = pending();
        assert!(
            upload
                .confirm_cleanup(
                    &cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, TOTAL - 1),
                    at(20),
                )
                .is_ok()
        );
        // Rollback ở CleanupPending và ở Closed đều bị từ chối không
        // mutate; mốc bằng mốc sự kiện cuối thì đóng được.
        let mut upload = pending();
        assert_eq!(
            upload
                .confirm_cleanup(
                    &cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, 0),
                    at(9),
                )
                .err(),
            Some(UploadError::ClockRollback)
        );
        assert!(matches!(upload.state(), UploadState::CleanupPending { .. }));
        assert_eq!(upload.generation(), 1);
        upload
            .confirm_cleanup(
                &cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, 0),
                at(10),
            )
            .unwrap();
        assert_eq!(
            upload
                .confirm_cleanup(
                    &cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, 0),
                    at(9),
                )
                .err(),
            Some(UploadError::ClockRollback)
        );
        // Ở Closed: Complete khớp tập loại (byte quan sát khác trong
        // khoảng) là NoChange không giải phóng lại; thiếu loại/
        // Incomplete/tráo gắn kết vẫn bị từ chối.
        assert_eq!(
            upload
                .confirm_cleanup(
                    &cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, TOTAL),
                    at(20),
                )
                .unwrap(),
            UploadOutcome::NoChange
        );
        let mut e = cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, 0);
        e.cleaned_kinds.optimized = false;
        assert_eq!(
            upload.confirm_cleanup(&e, at(20)).err(),
            Some(UploadError::EvidenceMismatch)
        );
        assert_eq!(
            upload
                .confirm_cleanup(
                    &cleanup_ev(&f, &upload, UploadCleanupOutcome::Incomplete, 0),
                    at(20),
                )
                .err(),
            Some(UploadError::EvidenceMismatch)
        );
        let mut e = cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, 0);
        e.item_id = ItemId::from_uuid(Uuid::from_u128(401)).unwrap();
        assert_eq!(
            upload.confirm_cleanup(&e, at(20)).err(),
            Some(UploadError::EvidenceMismatch)
        );
        assert_eq!(upload.generation(), 2);
        assert_eq!(upload.last_event_at(), at(10));
    }

    #[test]
    fn evidence_before_reserve_and_window_longer_than_stored_cap_rejected() {
        let f = fx();
        let space = lc_active(&f);
        let snapshot = snap(&f, &space, f.owner);
        // Kiểm chứng quan sát trước mốc đặt chỗ, và cửa sổ dài hơn
        // trần đã lưu: từ chối không mutate.
        let mut upload = reserved(&f, &space, f.owner);
        let mut e = verification(&f, &upload, at(10));
        e.observed_at = at(-1);
        e.valid_until = at(300);
        assert_eq!(
            upload.commit(&space, &snapshot, op(2), &e, at(10)).err(),
            Some(UploadError::EvidenceExpired)
        );
        let mut e = verification(&f, &upload, at(10));
        e.observed_at = at(0);
        e.valid_until = at(MAX_EVIDENCE_WINDOW + 1);
        assert_eq!(
            upload.commit(&space, &snapshot, op(2), &e, at(10)).err(),
            Some(UploadError::EvidenceExpired)
        );
        assert_eq!(upload.state(), UploadState::Reserved);
        assert_eq!(upload.last_operation(), None);
        // Quan sát đúng mốc đặt chỗ, cửa sổ dài đúng trần: commit được.
        let mut e = verification(&f, &upload, at(10));
        e.observed_at = at(0);
        e.valid_until = at(MAX_EVIDENCE_WINDOW);
        assert!(upload.commit(&space, &snapshot, op(2), &e, at(10)).is_ok());
        // Hủy hệ thống: cùng hai cổng cửa sổ.
        let mut upload = reserved(&f, &space, f.owner);
        let mut e = abort_ev(&f, &upload, UploadAbortCause::FenceChanged, at(10));
        e.observed_at = at(-1);
        e.valid_until = at(300);
        assert_eq!(
            upload.abort_by_system(&e, op(2), at(10)).err(),
            Some(UploadError::EvidenceExpired)
        );
        let mut e = abort_ev(&f, &upload, UploadAbortCause::FenceChanged, at(10));
        e.observed_at = at(0);
        e.valid_until = at(MAX_EVIDENCE_WINDOW + 1);
        assert_eq!(
            upload.abort_by_system(&e, op(2), at(10)).err(),
            Some(UploadError::EvidenceExpired)
        );
        assert_eq!(upload.state(), UploadState::Reserved);
        let mut e = abort_ev(&f, &upload, UploadAbortCause::FenceChanged, at(10));
        e.observed_at = at(0);
        e.valid_until = at(MAX_EVIDENCE_WINDOW);
        assert!(upload.abort_by_system(&e, op(2), at(10)).is_ok());
    }

    #[test]
    fn reserve_commit_in_restricted_lifecycle_states() {
        let f = fx();
        // TransferPending / RecoveryHold / Locked(cloud): không ai đặt
        // chỗ hay commit được (hàng rào đã căn policy để cô lập cổng
        // ủy quyền theo trạng thái).
        for space in [
            transfer_pending_lc(&f),
            recovery_hold_lc(&f),
            locked_cloud_lc(&f),
        ] {
            assert_eq!(space.policy_version(), PolicyVersion::new(2));
            for actor in [f.owner, f.member] {
                assert_eq!(
                    do_reserve(&f, &space, &snap(&f, &space, actor), at(10)).err(),
                    Some(UploadError::NotAuthorized)
                );
                let mut upload = aligned_reserved(&f, actor);
                assert_eq!(
                    upload
                        .commit(
                            &space,
                            &snap(&f, &space, actor),
                            op(2),
                            &verification(&f, &upload, at(10)),
                            at(10),
                        )
                        .err(),
                    Some(UploadError::NotAuthorized)
                );
                assert_eq!(upload.state(), UploadState::Reserved);
                assert_eq!(upload.generation(), 0);
            }
        }
        // Đang chép chuyển chủ: ghi đóng băng, commit bị từ chối.
        let space = copying_lc(&f);
        assert_eq!(space.policy_version(), PolicyVersion::new(2));
        for actor in [f.owner, f.member] {
            assert_eq!(
                do_reserve(&f, &space, &snap(&f, &space, actor), at(10)).err(),
                Some(UploadError::NotAuthorized)
            );
            let mut upload = aligned_reserved(&f, actor);
            assert_eq!(
                upload
                    .commit(
                        &space,
                        &snap(&f, &space, actor),
                        op(2),
                        &verification(&f, &upload, at(10)),
                        at(10),
                    )
                    .err(),
                Some(UploadError::NotAuthorized)
            );
            assert_eq!(upload.state(), UploadState::Reserved);
        }
        // Hết hạn chờ gia hạn (hành vi thừa hưởng vòng đời, khóa lại):
        // thành viên không đặt chỗ/commit được; chủ vẫn đặt chỗ/commit
        // được và commit thông báo cho thành viên.
        let space = expired_lc(&f);
        assert_eq!(space.policy_version(), PolicyVersion::new(2));
        assert_eq!(
            do_reserve(&f, &space, &snap(&f, &space, f.member), at(10)).err(),
            Some(UploadError::NotAuthorized)
        );
        assert!(do_reserve(&f, &space, &snap(&f, &space, f.owner), at(10)).is_ok());
        let mut upload = aligned_reserved(&f, f.member);
        assert_eq!(
            upload
                .commit(
                    &space,
                    &snap(&f, &space, f.member),
                    op(2),
                    &verification(&f, &upload, at(10)),
                    at(10),
                )
                .err(),
            Some(UploadError::NotAuthorized)
        );
        assert_eq!(upload.state(), UploadState::Reserved);
        let mut upload = aligned_reserved(&f, f.owner);
        let (outcome, item) = upload
            .commit(
                &space,
                &snap(&f, &space, f.owner),
                op(2),
                &verification(&f, &upload, at(10)),
                at(10),
            )
            .unwrap();
        assert!(item.is_some());
        assert!(effects(outcome).contains(&UploadEffect::Notify {
            target: UploadNotifyTarget::Member,
            kind: UploadAuditKind::ItemAdded,
        }));
    }

    #[test]
    fn replay_cancel_abort_after_deadline_and_closed() {
        let f = fx();
        let space = lc_active(&f);
        // Hủy: thử lại sau deadline và sau Closed đều AlreadyApplied,
        // không hiệu ứng/generation mới; thiết bị phụ thử lại bị từ
        // chối ở cổng máy chính.
        let mut upload = reserved(&f, &space, f.member);
        upload
            .cancel_by_actor(&snap(&f, &space, f.member), op(2), at(10))
            .unwrap();
        assert_eq!(
            upload
                .cancel_by_actor(&snap(&f, &space, f.member), op(2), at(TTL + 100))
                .unwrap(),
            UploadOutcome::AlreadyApplied
        );
        assert_eq!(upload.generation(), 1);
        upload
            .confirm_cleanup(
                &cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, 0),
                at(TTL + 110),
            )
            .unwrap();
        assert_eq!(
            upload
                .cancel_by_actor(&snap(&f, &space, f.member), op(2), at(TTL + 120))
                .unwrap(),
            UploadOutcome::AlreadyApplied
        );
        assert_eq!(upload.generation(), 2);
        assert_eq!(upload.last_event_at(), at(TTL + 110));
        let mut secondary = snap(&f, &space, f.member);
        secondary.device = DeviceState::Active(DeviceContext::Secondary);
        assert_eq!(
            upload
                .cancel_by_actor(&secondary, op(2), at(TTL + 130))
                .err(),
            Some(UploadError::NotAuthorized)
        );
        // Hủy hệ thống: thử lại bằng chứng tươi sau deadline và sau
        // Closed đều AlreadyApplied.
        let mut upload = reserved(&f, &space, f.owner);
        upload
            .abort_by_system(
                &abort_ev(&f, &upload, UploadAbortCause::FenceChanged, at(10)),
                op(2),
                at(10),
            )
            .unwrap();
        assert_eq!(
            upload
                .abort_by_system(
                    &abort_ev(&f, &upload, UploadAbortCause::FenceChanged, at(TTL + 100)),
                    op(2),
                    at(TTL + 100),
                )
                .unwrap(),
            UploadOutcome::AlreadyApplied
        );
        assert_eq!(upload.generation(), 1);
        upload
            .confirm_cleanup(
                &cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, 0),
                at(TTL + 110),
            )
            .unwrap();
        assert_eq!(
            upload
                .abort_by_system(
                    &abort_ev(&f, &upload, UploadAbortCause::FenceChanged, at(TTL + 120)),
                    op(2),
                    at(TTL + 120),
                )
                .unwrap(),
            UploadOutcome::AlreadyApplied
        );
        assert_eq!(upload.generation(), 2);
        assert_eq!(upload.last_event_at(), at(TTL + 110));
    }

    #[test]
    fn reserve_replay_is_caller_contract_domain_does_not_dedupe() {
        // Hợp đồng tầng gọi: thử lại đặt chỗ cùng operation/upload/item
        // + cùng tham số phải trả bản ghi đã có mà không phát lại
        // ReserveQuota, khác tham số là xung đột, CSDL giữ duy nhất
        // vĩnh viễn. Domain thuần không khử trùng lặp và không có
        // AlreadyApplied cho đặt chỗ: hai lần gọi reserve trên cùng
        // ảnh chụp (kể cả cùng định danh, kể cả khác bundle) đều sinh
        // aggregate + hiệu ứng đặt chỗ, nên tầng gọi bắt buộc chặn thử
        // lại trước khi gọi reserve, trong cùng giao dịch/CAS.
        let f = fx();
        let space = lc_active(&f);
        let snapshot = snap(&f, &space, f.owner);
        let (first, first_outcome) = do_reserve(&f, &space, &snapshot, at(0)).unwrap();
        let (second, second_outcome) = do_reserve(&f, &space, &snapshot, at(0)).unwrap();
        assert_eq!(first.upload_id(), second.upload_id());
        assert_eq!(first.item_id(), second.item_id());
        assert_eq!(first.reserve_operation_id(), second.reserve_operation_id());
        for outcome in [first_outcome, second_outcome] {
            assert!(matches!(outcome, UploadOutcome::Applied { .. }));
            assert!(
                effects(outcome)
                    .iter()
                    .any(|e| matches!(e, UploadEffect::ReserveQuota { .. }))
            );
        }
        let (different, outcome) = SpaceItemUpload::reserve(
            &space,
            &snapshot,
            op(1),
            f.upload,
            f.item,
            f.destination,
            UploadBundle {
                original: Some(ByteCount::new(100)),
                optimized: None,
                preview: None,
            },
            policy(),
            &quota(&f, at(0)),
            at(0),
        )
        .unwrap();
        assert_eq!(different.quota_bytes(), ByteCount::new(100));
        assert!(matches!(outcome, UploadOutcome::Applied { .. }));
    }

    #[test]
    fn qa_state_matrix_new_operations_and_rollback_every_path() {
        let f = fx();
        let space = lc_active(&f);
        // Commit thao tác mới từ CleanupPending/Closed: sai trạng thái.
        let mut upload = reserved(&f, &space, f.owner);
        upload
            .cancel_by_actor(&snap(&f, &space, f.owner), op(2), at(10))
            .unwrap();
        assert_eq!(
            upload
                .commit(
                    &space,
                    &snap(&f, &space, f.owner),
                    op(3),
                    &verification(&f, &upload, at(11)),
                    at(11),
                )
                .err(),
            Some(UploadError::InvalidState)
        );
        // Hủy thao tác mới từ CleanupPending: sai trạng thái.
        assert_eq!(
            upload
                .cancel_by_actor(&snap(&f, &space, f.owner), op(3), at(11))
                .err(),
            Some(UploadError::InvalidState)
        );
        // Hủy hệ thống thao tác mới từ CleanupPending: sai trạng thái.
        assert_eq!(
            upload
                .abort_by_system(
                    &abort_ev(&f, &upload, UploadAbortCause::FenceChanged, at(11)),
                    op(3),
                    at(11),
                )
                .err(),
            Some(UploadError::InvalidState)
        );
        upload
            .confirm_cleanup(
                &cleanup_ev(&f, &upload, UploadCleanupOutcome::Complete, 0),
                at(20),
            )
            .unwrap();
        // Closed: commit/hủy/hủy hệ thống thao tác mới đều sai trạng
        // thái, quan sát thời gian là NoChange không tiến mốc.
        assert_eq!(
            upload
                .commit(
                    &space,
                    &snap(&f, &space, f.owner),
                    op(3),
                    &verification(&f, &upload, at(30)),
                    at(30),
                )
                .err(),
            Some(UploadError::InvalidState)
        );
        assert_eq!(
            upload
                .cancel_by_actor(&snap(&f, &space, f.owner), op(3), at(30))
                .err(),
            Some(UploadError::InvalidState)
        );
        assert_eq!(
            upload
                .abort_by_system(
                    &abort_ev(&f, &upload, UploadAbortCause::FenceChanged, at(30)),
                    op(3),
                    at(30),
                )
                .err(),
            Some(UploadError::InvalidState)
        );
        assert_eq!(
            upload.observe_time(at(TTL + 100)).unwrap(),
            UploadOutcome::NoChange
        );
        assert_eq!(upload.generation(), 2);
        assert_eq!(upload.last_event_at(), at(20));
        // Hủy hệ thống từ Committed: sai trạng thái.
        let mut upload = committed_upload(&f, &space);
        assert_eq!(
            upload
                .abort_by_system(
                    &abort_ev(&f, &upload, UploadAbortCause::FenceChanged, at(11)),
                    op(3),
                    at(11),
                )
                .err(),
            Some(UploadError::InvalidState)
        );
        // Rollback bị từ chối ở mọi đường, kể cả trạng thái NoChange.
        assert_eq!(
            upload.observe_time(at(9)).err(),
            Some(UploadError::ClockRollback)
        );
        let mut upload = reserved(&f, &space, f.owner);
        assert_eq!(
            upload
                .cancel_by_actor(&snap(&f, &space, f.owner), op(2), at(-1))
                .err(),
            Some(UploadError::ClockRollback)
        );
        assert_eq!(
            upload
                .abort_by_system(
                    &abort_ev(&f, &upload, UploadAbortCause::FenceChanged, at(0)),
                    op(2),
                    at(-1),
                )
                .err(),
            Some(UploadError::ClockRollback)
        );
        assert_eq!(upload.state(), UploadState::Reserved);
        assert_eq!(upload.last_operation(), None);
        // Hủy/hủy hệ thống tại deadline - 1 còn được.
        let mut upload = reserved(&f, &space, f.owner);
        assert!(
            upload
                .cancel_by_actor(&snap(&f, &space, f.owner), op(2), at(TTL - 1))
                .is_ok()
        );
        let mut upload = reserved(&f, &space, f.owner);
        assert!(
            upload
                .abort_by_system(
                    &abort_ev(&f, &upload, UploadAbortCause::FenceChanged, at(TTL - 1)),
                    op(2),
                    at(TTL - 1),
                )
                .is_ok()
        );
    }

    #[test]
    fn qa_check_order_precedence_across_operations() {
        let f = fx();
        let space = lc_active(&f);
        let snapshot = snap(&f, &space, f.owner);
        let reserve_with = |snapshot: &LifecycleSnapshot,
                            bundle: UploadBundle,
                            policy: UploadPolicy,
                            q: &UploadQuotaSnapshot| {
            SpaceItemUpload::reserve(
                &space,
                snapshot,
                op(1),
                f.upload,
                f.item,
                f.destination,
                bundle,
                policy,
                q,
                at(0),
            )
        };
        // Đặt chỗ: bundle → chính sách → tràn deadline → ủy quyền →
        // khớp quota → cửa sổ quota → dung lượng.
        let bad_bundle = UploadBundle {
            original: None,
            optimized: None,
            preview: Some(ByteCount::new(10)),
        };
        let bad_policy = UploadPolicy {
            reservation_ttl_secs: 0,
            ..policy()
        };
        assert_eq!(
            reserve_with(&snapshot, bad_bundle, bad_policy, &quota(&f, at(0))).err(),
            Some(UploadError::InvalidBundle)
        );
        assert_eq!(
            reserve_with(
                &snap(&f, &space, f.outsider),
                bundle(),
                bad_policy,
                &quota(&f, at(0))
            )
            .err(),
            Some(UploadError::InvalidPolicy)
        );
        let mut wrong_space = snapshot;
        wrong_space.space_id = SpaceId::from_uuid(Uuid::from_u128(101)).unwrap();
        assert_eq!(
            SpaceItemUpload::reserve(
                &space,
                &wrong_space,
                op(1),
                f.upload,
                f.item,
                f.destination,
                bundle(),
                UploadPolicy {
                    reservation_ttl_secs: 86_400,
                    max_reservation_ttl_secs: 86_400,
                    max_evidence_window_secs: MAX_EVIDENCE_WINDOW,
                },
                &quota(&f, at(0)),
                UnixSeconds::new(i64::MAX - 100),
            )
            .err(),
            Some(UploadError::Overflow)
        );
        let mut no_add = snap(&f, &space, f.member);
        no_add.member_permissions = NO_ADD;
        let mut q = quota(&f, at(0));
        q.owner = f.member;
        assert_eq!(
            reserve_with(&no_add, bundle(), policy(), &q).err(),
            Some(UploadError::NotAuthorized)
        );
        q.valid_until = at(0);
        assert_eq!(
            reserve_with(&snapshot, bundle(), policy(), &q).err(),
            Some(UploadError::SnapshotMismatch)
        );
        let mut q = quota(&f, at(0));
        q.valid_until = at(0);
        q.used = ByteCount::new(u64::MAX);
        assert_eq!(
            reserve_with(&snapshot, bundle(), policy(), &q).err(),
            Some(UploadError::EvidenceExpired)
        );
        // Commit: rollback → xung đột → hàng rào → ủy quyền → bằng
        // chứng → cửa sổ → trạng thái → deadline.
        let mut upload = committed_upload(&f, &space);
        assert_eq!(
            upload
                .commit(
                    &space,
                    &snapshot,
                    op(2),
                    &verification(&f, &upload, at(5)),
                    at(5),
                )
                .err(),
            Some(UploadError::ClockRollback)
        );
        let mut other = verification(&f, &upload, at(11));
        other.preview = verified(11);
        let mut fence_off = snapshot;
        fence_off.epoch = Epoch::from_raw(2).unwrap();
        assert_eq!(
            upload
                .commit(&space, &fence_off, op(2), &other, at(11))
                .err(),
            Some(UploadError::OperationConflict)
        );
        let mut upload = reserved(&f, &space, f.member);
        let mut s = snap(&f, &space, f.member);
        s.epoch = Epoch::from_raw(2).unwrap();
        s.member_permissions = NO_ADD;
        assert_eq!(
            upload
                .commit(
                    &space,
                    &s,
                    op(2),
                    &verification(&f, &upload, at(10)),
                    at(10)
                )
                .err(),
            Some(UploadError::SnapshotMismatch)
        );
        let mut s = snap(&f, &space, f.member);
        s.member_permissions = NO_ADD;
        let mut swapped = verification(&f, &upload, at(10));
        swapped.item_id = ItemId::from_uuid(Uuid::from_u128(401)).unwrap();
        assert_eq!(
            upload.commit(&space, &s, op(2), &swapped, at(10)).err(),
            Some(UploadError::NotAuthorized)
        );
        let mut upload = committed_upload(&f, &space);
        let mut stale = verification(&f, &upload, at(11));
        stale.valid_until = at(11);
        assert_eq!(
            upload
                .commit(&space, &snapshot, op(3), &stale, at(11))
                .err(),
            Some(UploadError::EvidenceExpired)
        );
        assert_eq!(
            upload
                .commit(
                    &space,
                    &snapshot,
                    op(3),
                    &verification(&f, &upload, at(TTL + 10)),
                    at(TTL + 10),
                )
                .err(),
            Some(UploadError::InvalidState)
        );
        // Hủy: xung đột (khác chủ thể) trước lệch định danh; lệch định
        // danh trước tài khoản không hoạt động.
        let mut upload = reserved(&f, &space, f.member);
        upload
            .cancel_by_actor(&snap(&f, &space, f.member), op(2), at(10))
            .unwrap();
        assert_eq!(
            upload.cancel_by_actor(&snapshot, op(2), at(11)).err(),
            Some(UploadError::OperationConflict)
        );
        let mut upload = reserved(&f, &space, f.member);
        let mut owner_inactive = snapshot;
        owner_inactive.account = AccountState::Inactive;
        assert_eq!(
            upload.cancel_by_actor(&owner_inactive, op(2), at(10)).err(),
            Some(UploadError::SnapshotMismatch)
        );
        // Hủy hệ thống: xung đột trước tráo bằng chứng; cửa sổ trước
        // trạng thái.
        let mut upload = reserved(&f, &space, f.owner);
        upload
            .abort_by_system(
                &abort_ev(&f, &upload, UploadAbortCause::FenceChanged, at(10)),
                op(2),
                at(10),
            )
            .unwrap();
        let mut swapped = abort_ev(
            &f,
            &upload,
            UploadAbortCause::ProviderDefinitiveFailure,
            at(11),
        );
        swapped.upload_id = UploadId::from_uuid(Uuid::from_u128(301)).unwrap();
        assert_eq!(
            upload.abort_by_system(&swapped, op(2), at(11)).err(),
            Some(UploadError::OperationConflict)
        );
        let mut stale = abort_ev(&f, &upload, UploadAbortCause::FenceChanged, at(11));
        stale.valid_until = at(11);
        assert_eq!(
            upload.abort_by_system(&stale, op(3), at(11)).err(),
            Some(UploadError::EvidenceExpired)
        );
        // Xác nhận dọn: bằng chứng sai ở Reserved là lệch bằng chứng,
        // không phải sai trạng thái.
        let mut upload = reserved(&f, &space, f.owner);
        assert_eq!(
            upload
                .confirm_cleanup(
                    &cleanup_ev(&f, &upload, UploadCleanupOutcome::Incomplete, 0),
                    at(10),
                )
                .err(),
            Some(UploadError::EvidenceMismatch)
        );
        assert_eq!(upload.state(), UploadState::Reserved);
    }

    #[test]
    fn qa_idempotency_actor_conflict_failed_ops_and_fresh_replay_gates() {
        let f = fx();
        let space = lc_active(&f);
        // Hủy/hủy hệ thống thất bại không tiêu hao định danh: thử lại
        // cùng định danh sau khi sửa nguyên nhân thành công.
        let mut upload = reserved(&f, &space, f.member);
        let mut secondary = snap(&f, &space, f.member);
        secondary.device = DeviceState::Active(DeviceContext::Secondary);
        assert!(upload.cancel_by_actor(&secondary, op(2), at(10)).is_err());
        assert!(
            upload
                .cancel_by_actor(&snap(&f, &space, f.member), op(2), at(11))
                .is_ok()
        );
        // Thử lại hủy bằng thiết bị khác: lệch định danh, không
        // AlreadyApplied.
        let mut wrong_device = snap(&f, &space, f.member);
        wrong_device.device_id = f.owner_device;
        assert_eq!(
            upload.cancel_by_actor(&wrong_device, op(2), at(12)).err(),
            Some(UploadError::SnapshotMismatch)
        );
        let mut upload = reserved(&f, &space, f.owner);
        let mut stale = abort_ev(&f, &upload, UploadAbortCause::FenceChanged, at(10));
        stale.valid_until = at(10);
        assert!(upload.abort_by_system(&stale, op(2), at(10)).is_err());
        assert!(
            upload
                .abort_by_system(
                    &abort_ev(&f, &upload, UploadAbortCause::FenceChanged, at(11)),
                    op(2),
                    at(11),
                )
                .is_ok()
        );
        // Thử lại hủy hệ thống bằng chứng quá cửa sổ/tráo đối tượng:
        // từ chối ở cổng bằng chứng tươi.
        let mut stale = abort_ev(&f, &upload, UploadAbortCause::FenceChanged, at(12));
        stale.valid_until = at(12);
        assert_eq!(
            upload.abort_by_system(&stale, op(2), at(12)).err(),
            Some(UploadError::EvidenceExpired)
        );
        let mut swapped = abort_ev(&f, &upload, UploadAbortCause::FenceChanged, at(12));
        swapped.item_id = ItemId::from_uuid(Uuid::from_u128(401)).unwrap();
        assert_eq!(
            upload.abort_by_system(&swapped, op(2), at(12)).err(),
            Some(UploadError::EvidenceMismatch)
        );
        assert_eq!(upload.generation(), 1);
        // Thử lại commit sau khi hàng rào epoch/policy đã đổi: hàng rào
        // hiện tại chặn, không AlreadyApplied, không mutate.
        let mut upload = reserved(&f, &space, f.member);
        upload
            .commit(
                &space,
                &snap(&f, &space, f.member),
                op(2),
                &verification(&f, &upload, at(10)),
                at(10),
            )
            .unwrap();
        let revoked = SpaceLifecycle::new(
            f.space,
            f.owner,
            None,
            DeleteMode::Recovery24h,
            Epoch::from_raw(2).unwrap(),
            PolicyVersion::new(2),
            at(1),
        )
        .unwrap();
        assert_eq!(
            upload
                .commit(
                    &revoked,
                    &snap(&f, &revoked, f.member),
                    op(2),
                    &verification(&f, &upload, at(11)),
                    at(11),
                )
                .err(),
            Some(UploadError::SnapshotMismatch)
        );
        assert_eq!(upload.generation(), 1);
        assert_eq!(upload.last_event_at(), at(10));
        // Thao tác khác thất bại ở giữa không ghi đè thao tác cuối:
        // thử lại commit gốc vẫn AlreadyApplied.
        assert_eq!(
            upload
                .cancel_by_actor(&snap(&f, &space, f.member), op(3), at(11))
                .err(),
            Some(UploadError::InvalidState)
        );
        let (outcome, item) = upload
            .commit(
                &space,
                &snap(&f, &space, f.member),
                op(2),
                &verification(&f, &upload, at(12)),
                at(12),
            )
            .unwrap();
        assert_eq!(outcome, UploadOutcome::AlreadyApplied);
        assert!(item.is_none());
    }

    #[test]
    fn qa_rehydrate_consistently_impossible_records_and_extreme_windows() {
        let f = fx();
        let space = lc_active(&f);
        let invalid = Some(UploadError::InvalidRecord);
        // Bản ghi và hàng rào lịch sử cùng khai một giá trị bất khả:
        // vẫn InvalidRecord, không chỉ lệch hàng rào.
        let base = reserved(&f, &space, f.owner);
        let binding = expected(&base);
        let mut record = base.to_record();
        record.deadline = at(0);
        let mut same = binding;
        same.deadline = at(0);
        assert_eq!(rehydrate_err(record, &same, at(10)), invalid);
        for (bad_bundle, total) in [
            (
                UploadBundle {
                    original: None,
                    optimized: None,
                    preview: Some(ByteCount::new(10)),
                },
                10,
            ),
            (
                UploadBundle {
                    original: Some(ByteCount::ZERO),
                    optimized: None,
                    preview: None,
                },
                0,
            ),
            (
                UploadBundle {
                    original: Some(ByteCount::new(u64::MAX)),
                    optimized: Some(ByteCount::new(1)),
                    preview: None,
                },
                u64::MAX,
            ),
        ] {
            let mut record = base.to_record();
            record.bundle = bad_bundle;
            record.quota_bytes = ByteCount::new(total);
            let mut same = binding;
            same.bundle = bad_bundle;
            same.total = ByteCount::new(total);
            assert_eq!(rehydrate_err(record, &same, at(10)), invalid);
        }
        let mut record = base.to_record();
        record.quota_bytes = ByteCount::new(TOTAL + 1);
        let mut same = binding;
        same.total = ByteCount::new(TOTAL + 1);
        assert_eq!(rehydrate_err(record, &same, at(10)), invalid);
        let mut record = base.to_record();
        record.max_evidence_window_secs = -5;
        let mut same = binding;
        same.max_evidence_window_secs = -5;
        assert_eq!(rehydrate_err(record, &same, at(10)), invalid);
        let mut record = base.to_record();
        record.generation = u64::MAX;
        assert_eq!(rehydrate_err(record, &binding, at(10)), invalid);
        // Closed hết hạn nhưng có thao tác cuối thừa; Closed hủy hệ
        // thống nhưng tham số nguyên nhân khác; chờ dọn hủy bởi người
        // tải nhưng chủ thể thao tác cuối khác.
        let mut closed = cleanup_upload(&f, &space, UploadCleanupCause::Expired);
        closed
            .confirm_cleanup(
                &cleanup_ev(&f, &closed, UploadCleanupOutcome::Complete, 0),
                at(TTL + 10),
            )
            .unwrap();
        let binding = expected(&closed);
        let mut record = closed.to_record();
        record.last_operation = Some(UploadLastOperation {
            id: op(2),
            kind: UploadOperationKind::CancelByActor,
            actor: Some(f.member),
            parameters: UploadOperationParameters::CancelByActor,
        });
        assert_eq!(rehydrate_err(record, &binding, at(TTL + 20)), invalid);
        let mut closed = cleanup_upload(&f, &space, UploadCleanupCause::FenceChanged);
        closed
            .confirm_cleanup(
                &cleanup_ev(&f, &closed, UploadCleanupOutcome::Complete, 0),
                at(20),
            )
            .unwrap();
        let binding = expected(&closed);
        let mut record = closed.to_record();
        if let Some(last) = &mut record.last_operation {
            last.parameters = UploadOperationParameters::AbortBySystem {
                cause: UploadAbortCause::ProviderDefinitiveFailure,
            };
        }
        assert_eq!(rehydrate_err(record, &binding, at(30)), invalid);
        let pending = cleanup_upload(&f, &space, UploadCleanupCause::CancelledByActor);
        let binding = expected(&pending);
        let mut record = pending.to_record();
        if let Some(last) = &mut record.last_operation {
            last.actor = Some(f.owner);
        }
        assert_eq!(rehydrate_err(record, &binding, at(20)), invalid);
        // Cửa sổ bằng chứng cực trị không tràn/panic: quan sát từ
        // i64::MIN tới i64::MAX vẫn chỉ là hết cửa sổ.
        let mut upload = reserved(&f, &space, f.owner);
        let mut e = verification(&f, &upload, at(10));
        e.observed_at = UnixSeconds::new(i64::MIN);
        e.valid_until = UnixSeconds::new(i64::MAX);
        assert_eq!(
            upload
                .commit(&space, &snap(&f, &space, f.owner), op(2), &e, at(10))
                .err(),
            Some(UploadError::EvidenceExpired)
        );
        // Quota/provider ở u64::MAX không tràn phép xét.
        let snapshot = snap(&f, &space, f.owner);
        let mut q = quota(&f, at(0));
        q.used = ByteCount::new(u64::MAX);
        q.limit = ByteCount::new(u64::MAX);
        assert_eq!(
            SpaceItemUpload::reserve(
                &space,
                &snapshot,
                op(1),
                f.upload,
                f.item,
                f.destination,
                bundle(),
                policy(),
                &q,
                at(0),
            )
            .err(),
            Some(UploadError::AppQuotaExceeded)
        );
        let mut q = quota(&f, at(0));
        q.provider_available = Some(ByteCount::ZERO);
        q.provider_reserved_other = ByteCount::new(u64::MAX);
        assert_eq!(
            SpaceItemUpload::reserve(
                &space,
                &snapshot,
                op(1),
                f.upload,
                f.item,
                f.destination,
                bundle(),
                policy(),
                &q,
                at(0),
            )
            .err(),
            Some(UploadError::ProviderCapacityExceeded)
        );
        // Bundle::total thuần: không kiểm hợp lệ, tràn là None.
        assert_eq!(
            UploadBundle {
                original: None,
                optimized: None,
                preview: Some(ByteCount::new(10)),
            }
            .total(),
            Some(ByteCount::new(10))
        );
        assert_eq!(
            UploadBundle {
                original: None,
                optimized: None,
                preview: None,
            }
            .total(),
            Some(ByteCount::ZERO)
        );
        assert_eq!(
            UploadBundle {
                original: Some(ByteCount::new(u64::MAX)),
                optimized: Some(ByteCount::new(1)),
                preview: None,
            }
            .total(),
            None
        );
        // Chính sách tối thiểu TTL/trần cửa sổ 1 giây và cửa sổ quota
        // [now, now+1): đặt chỗ + commit cùng mốc được.
        let mut q = quota(&f, at(0));
        q.observed_at = at(0);
        q.valid_until = at(1);
        let (mut upload, _) = SpaceItemUpload::reserve(
            &space,
            &snapshot,
            op(1),
            f.upload,
            f.item,
            f.destination,
            bundle(),
            UploadPolicy {
                reservation_ttl_secs: 1,
                max_reservation_ttl_secs: 1,
                max_evidence_window_secs: 1,
            },
            &q,
            at(0),
        )
        .unwrap();
        assert_eq!(upload.deadline(), at(1));
        let mut e = verification(&f, &upload, at(0));
        e.observed_at = at(0);
        e.valid_until = at(1);
        assert!(upload.commit(&space, &snapshot, op(2), &e, at(0)).is_ok());
    }
}
