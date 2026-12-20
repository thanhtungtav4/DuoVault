# ADR-0013: Thanh toán trong ứng dụng qua IAP/Play Billing với xác minh biên nhận phía server, chốt trước M4, giá và pháp lý do Smith quyết trước G6

- **Trạng thái:** Đề xuất (chốt trước M4; giá/pháp lý Smith quyết trước G6)
- **Ngày:** 2026-12-20
- **Liên quan:** [spec §10](../../spec/spec-ung-dung-ket-anh-video.md); [kế hoạch §3.4, §3.6, mốc M4](../plan/ke-hoach-trien-khai-va-cong-nghe.md); [data-map mục 3, 7, 8](../process/data-map.md); O11, O12

## Bối cảnh

MVP đã thống nhất có cơ chế gói trả phí; tăng dung lượng và cloud ứng dụng là lựa chọn trả phí, còn giá, hạn mức gói trả phí, khu vực, chu kỳ và tính năng trả phí ngoài dung lượng chưa chốt và thuộc Smith quyết trước G6 (spec §10, O11/O12). Kế hoạch đặt IAP + xác minh server ở mốc M4 cùng quota/downgrade. ADR này ghi hướng tích hợp thanh toán và các bất biến an toàn đã có nguồn, để M4 không xây trên giả định giá hay nhà cung cấp trung gian chưa chốt. Lệch mốc cần ghi rõ: kế hoạch §3.6 xếp thanh toán vào nhóm C chốt G5–G6; ADR này thu hẹp mốc chọn trực tiếp/trung gian về trước M4 vì M4 xây IAP + xác minh server — kế hoạch cần đồng bộ khi ADR được chấp nhận.

## Quyết định

Chỉ hướng và bất biến an toàn dưới đây được ghi nhận; ADR này không ghi mức giá, hạn mức trả phí, chu kỳ, khu vực, mã sản phẩm cửa hàng hay tính năng trả phí nào ngoài dung lượng.

- **Kênh mua:** thuê bao số mua trong ứng dụng về nguyên tắc phải qua In-App Purchase (App Store) / Google Play Billing (spec §10). Kế hoạch §3.6 ghi đề xuất mặc định gọi trực tiếp StoreKit 2 / Play Billing với server tự xác minh, phương án khác là dịch vụ trung gian RevenueCat — lựa chọn giữa hai hướng này chưa khóa, xem mục Chưa khóa.
- **Server xác minh biên nhận:** trạng thái gói được server xác minh từ biên nhận cửa hàng (App Store Server API / Play Developer API theo kế hoạch §3.4), không tin trạng thái gói do client tự khai. Client chỉ khởi tạo mua và gửi biên nhận; quyền gói chỉ đổi sau khi server xác minh.
- **Đồng bộ theo tài khoản:** trạng thái gói gắn với tài khoản ứng dụng và đồng bộ giữa iOS và Android cho cùng tài khoản (spec §10), không gắn riêng với một thiết bị hay một cửa hàng.
- **Ràng buộc biên nhận–tài khoản:** mỗi biên nhận cửa hàng ràng buộc đúng một tài khoản ứng dụng; định danh giao dịch gốc của một thuê bao chỉ thuộc duy nhất một tài khoản ứng dụng. Biên nhận hoặc định danh giao dịch gốc đã gắn với tài khoản khác bị từ chối, không cấp hay đồng bộ quyền gói cho tài khoản thứ hai. Cơ chế ràng buộc chưa khóa (mục Chưa khóa); bất biến một biên nhận/giao dịch gốc — một tài khoản này không chờ cơ chế đó.
- **Không lưu thẻ:** server không lưu dữ liệu thẻ (data-map mục 3); chỉ lưu trạng thái gói/thanh toán đã xác minh từ biên nhận cửa hàng ở dạng metadata. Thời hạn lưu hồ sơ thanh toán chưa chốt, chốt trước G6 theo pháp lý/thuế.
- **Webhook xác minh chữ ký/nguồn:** mọi webhook/thông báo cửa hàng (App Store Server Notifications, Google Play RTDN và webhook thanh toán nếu có) phải xác minh chữ ký/nguồn bằng bí mật/chứng chỉ xác minh giữ trong kho bí mật trước khi đổi trạng thái gói (data-map mục 8); không xác minh được thì không đổi trạng thái, vì giả thông báo mua hàng/hoàn tiền là đường nâng gói trái phép.
- **Quá hạn/downgrade không âm thầm xóa:** quá hạn thanh toán hoặc downgrade không âm thầm xóa dữ liệu; báo trạng thái, chặn thao tác vượt quota và có đường xử lý cho người dùng (spec §10). Vượt quota/suất sau downgrade áp dụng quy tắc đã chốt ở spec §10: không tự xóa/rời space, khóa thao tác làm tăng dung lượng/suất, vẫn cho xem/xóa/xuất.

## Chưa khóa

Các điểm sau **chưa khóa**; tiêu chí/bằng chứng cần để chốt ghi kèm:

- **Trực tiếp hay trung gian:** StoreKit 2/Play Billing gọi trực tiếp với server tự xác minh, hay qua RevenueCat — chưa chọn. Tiêu chí chọn: dữ liệu mua hàng bên thứ ba nhìn thấy (trực tiếp ít bên thứ ba hơn, kế hoạch §3.6), tốc độ triển khai với đội nhỏ, khả năng server tự xác minh biên nhận và webhook không phụ thuộc trung gian, chi phí dịch vụ trung gian (Smith quyết chi tiền), và hệ quả khi trung gian lỗi/ngừng dịch vụ đối với trạng thái gói đã bán. Chốt trước M4.
- **Cơ chế ràng buộc biên nhận–tài khoản:** cách gắn và kiểm chứng ràng buộc (trường định danh giao dịch gốc của từng cửa hàng, thời điểm gắn, khôi phục mua hàng/restore, chuyển tài khoản, hoàn tiền/chargeback, tài khoản bị xóa) chưa khóa. Bằng chứng cần: thiết kế cơ chế + kiểm thử âm biên nhận đã gắn tài khoản khác bị từ chối và restore/gửi lại sang tài khoản thứ hai không cấp quyền gói; chốt trước M4 cùng idempotency/đối soát.
- **Idempotency và đối soát:** khóa idempotency cho xử lý biên nhận/webhook, chống xử lý trùng khi cửa hàng gửi lại thông báo, và đối soát định kỳ trạng thái gói với cửa hàng chưa thiết kế. Bằng chứng cần: kiểm thử âm gửi trùng/đảo thứ tự thông báo mua–gia hạn–hoàn tiền không đổi trạng thái sai, và quy trình đối soát phát hiện lệch.
- **Ân hạn quá hạn (grace):** thời gian và quyền trong lúc quá hạn thanh toán chưa chốt số; chỉ bất biến không âm thầm xóa và chặn vượt quota đã chốt. Bằng chứng cần: chính sách cửa hàng theo thị trường, quyết định sản phẩm/giá của Smith trước G6, kiểm thử downgrade giữ dữ liệu.
- **Hoàn tiền, thuế, retention:** quy tắc hoàn tiền, thuế theo khu vực và thời hạn lưu hồ sơ thanh toán chưa chốt. Bằng chứng cần: tư vấn pháp lý/thuế và quyết định của Smith trước G6 (O11/O12); data-map mục 3/7 phải cập nhật bên nhận và thời hạn giữ trước khi công bố chính sách riêng tư.

## Phương án đã cân nhắc

- **StoreKit 2 / Play Billing trực tiếp, server tự xác minh:** ít bên thứ ba thấy dữ liệu mua hàng, trạng thái gói do server của ứng dụng quyết định từ biên nhận cửa hàng. Nhược: tự xây xác minh biên nhận, webhook, idempotency, đối soát cho hai cửa hàng và tự theo dõi thay đổi chính sách/API của từng cửa hàng (kế hoạch §3.4: không có thư viện chính thức cho Rust).
- **Qua RevenueCat:** nhanh hơn nếu đội nhỏ, một lớp trừu tượng cho hai cửa hàng. Nhược: thêm bên thứ ba thấy metadata mua hàng (phải bổ sung data-map và chính sách riêng tư), thêm chi phí và phụ thuộc vận hành; vẫn phải xác minh trạng thái phía server thay vì tin client/trung gian mù quáng.
- **Thanh toán ngoài cửa hàng cho thuê bao số:** tránh phí cửa hàng, nhưng trái nguyên tắc spec §10 và chính sách cửa hàng đối với thuê bao số mua trong ứng dụng; bị loại cho kênh trong ứng dụng.

## Hệ quả

- Dễ hơn: một trạng thái gói theo tài khoản dùng chung iOS/Android, server là nguồn quyết định quyền gói, không lưu thẻ nên giảm bề mặt dữ liệu thanh toán nhạy cảm.
- Khó hơn: phải xây và vận hành xác minh biên nhận + webhook + idempotency + đối soát cho hai cửa hàng (hoặc đánh giá trung gian), và xử lý quá hạn/downgrade mà không xóa dữ liệu người dùng.
- Việc phải làm thêm: chốt trực tiếp hay trung gian trước M4 theo tiêu chí ở trên; thiết kế cơ chế ràng buộc biên nhận–tài khoản, idempotency/đối soát và kiểm thử âm webhook giả/trùng/đảo thứ tự cùng biên nhận gắn tài khoản khác bị từ chối; Smith quyết giá/pháp lý/hoàn tiền/thuế/retention trước G6 và cập nhật data-map.
- Điều kiện xem lại: chính sách cửa hàng thay đổi kênh thanh toán bắt buộc; đội ngũ/chi phí khiến hướng trực tiếp không khả thi trước M4; hoặc pháp lý/thuế theo khu vực yêu cầu mô hình bán khác.

ADR này không tick/ký cổng nào, không tuyên bố AC nào đạt.
