# Thiết kế việc 8–9: vòng đời space, tài khoản và sao lưu

- **Trạng thái:** Nháp của Ember, 28/12/2026. Chưa được Smith duyệt, không tick cổng, không nâng AC.
- **Liên quan:** cto-decisions mục 3, 5, 7, 9, 12, 13; ADR-0016 (kho vé, thứ tự khóa hàng); ca tấn công/race việc 8–9 trong `ca-tan-cong-race-viec-6-7-8-9.md`.

Tài liệu này chỉ chốt các điểm cto-decisions còn để mở cho việc 8 (vòng đời space) và việc 9 (tài khoản, sao lưu). Số đã chốt (đóng tài khoản 30 ngày, đổi email chờ 72 giờ + cooldown 24 giờ + trần 3/30 ngày, tombstone 180 ngày, khôi phục 24 giờ, trần trạng thái `DeletePending`/`RecoveryHold` 30 ngày) không mở lại.

## 1. Worker: claim, lease, khôi phục 24 giờ

- Worker chỉ claim bằng CAS nguyên tử trên hàng việc kèm fence tăng đơn điệu; claim thua không làm gì. Lease claim ngắn (đề xuất 120 giây, gia hạn bằng CAS cùng fence), hết lease thì việc quay lại hàng đợi, fence cũ bị từ chối ở mọi bước ghi.
- Mọi hiệu ứng ngoài CSDL (xóa provider, gửi thông báo) đi qua outbox ghi cùng giao dịch với chuyển trạng thái; dispatch claim nguyên tử theo khóa idempotency, kết quả mơ hồ coi như đã làm, không tự làm lại bằng cùng khóa.
- `RecoveryHold`: cửa sổ khôi phục 24 giờ neo mốc vào trạng thái theo giờ CSDL, nửa mở. Trong cửa sổ, chủ khôi phục bằng reauth tươi trên máy chính; sau 24 giờ không tự mở lại, space/tài khoản đi tiếp đường xóa theo trần trạng thái 30 ngày. Đường thoát duy nhất sau 24 giờ là quyết định thủ công ghi nhật ký trước, hai người tách vai như thông báo cựu thành viên; không có người thứ hai thì không thoát (fail-closed).
- Worker không tự quyết nội dung: chỉ thực thi chuyển trạng thái đã ghi, kiểm fence và hạn tại thời điểm ghi, lệch thì dừng và ghi audit.

## 2. Chuyển chủ space

- Chỉ chủ hiện tại trên máy chính + reauth tươi khởi tạo; người nhận phải là thành viên hiện tại, xác nhận trên máy chính của họ + reauth. Lời chuyển hết hạn 72 giờ, một lời đang chờ cho mỗi space, hủy được bởi chủ, tự hủy khi người nhận rời/bị thu hồi hoặc space vào `Locked`.
- Chuyển chủ là một giao dịch: đổi chủ, bump `membership_version`, ghi audit hai phía, thông báo cả hai. Không đổi epoch chỉ vì chuyển chủ nếu thành viên không đổi; nếu kèm thu hồi thiết bị/thành viên thì theo quy tắc epoch hiện hành.
- Chủ cũ sau chuyển thành thành viên thường, không giữ quyền ẩn; suất space sở hữu tính lại trong cùng giao dịch, vượt suất thì từ chối chuyển.

## 3. Đóng tài khoản

- Đóng là chuyển trạng thái có cửa sổ hủy 30 ngày, không xóa ngay. Trong cửa sổ: phiên/vé/lease bị cắt, đăng nhập chỉ để hủy đóng bằng reauth tươi; email chưa thả, token chưa hủy tới mốc thả đã chốt.
- Space sở hữu: chủ phải chuyển chủ hoặc xóa space trước khi đóng hoàn tất; hết cửa sổ mà còn space sở hữu chưa xử lý thì space vào `DeletePending` theo quy tắc xóa, không tự chuyển cho thành viên.
- Purge sau cửa sổ theo thứ tự: cắt quyền truy cập → xóa đối tượng provider theo sổ đăng ký (ADR-0016) → xóa hàng CSDL theo retention → giữ chứng cứ tối thiểu tombstone/audit theo mục 13. Mỗi bước idempotent, worker lặp tới hết, bước sau không chạy khi bước trước chưa xác minh xong.

## 4. Đổi email

- Token xác nhận email mới: một lần dùng, hết hạn 24 giờ, gắn tài khoản + email đích + phiên khởi tạo; trình sai làm cháy token, xin token mới hủy token cũ. Email cũ nhận thông báo và quyền phòng thủ theo mục 5; mức xác thực phòng thủ qua email cũ còn residual CTO, chưa chốt thì phòng thủ chỉ đóng băng đổi email, không đổi được gì khác.
- Đổi email không đổi account ID, không thả email cũ cho tài khoản khác trong cooldown; mời/thông báo đang chờ gắn account ID, không gắn email.
- Trong cửa sổ chờ 72 giờ, các cấm đã chốt giữ nguyên (mời, passkey, mật khẩu két, đích sao lưu); upload chỉ vào space mình không phải thành viên theo mục 5.

## 5. Sao lưu (việc 9, phần còn mở)

- Sổ bản sao lưu ghi trước khi tải như sổ đối tượng ADR-0016; bản dở không tính vào sàn retention 2, purge bản cũ chỉ sau khi bản mới xác minh khôi phục được trên máy chính mới (kiểm G4).
- Pin tuyệt đối tối đa 30 ngày không gia hạn/pin lại để kéo dài; hết pin thì bản vào hàng purge trừ khi là bản duy nhất đạt sàn retention, khi đó cảnh báo chủ và giữ tới khi có bản thay thế xác minh.
- Xoay mật khẩu/khóa hoặc thu hồi thiết bị: bản sao lưu cũ mở được bằng vật liệu cũ phải bị purge hoặc mã hóa lại theo ma trận nghi lộ mục 7; không tuyên bố đã thu hồi khi bản cũ còn mở được.

## 6. Thứ tự khóa hàng

Mở rộng thứ tự ADR-0016 mục 5, không đổi thứ tự đã ghi: đầu sổ registry thiết bị → đầu sổ lớp trước theo thứ tự đóng tài khoản → đổi email → chuyển chủ/vòng đời space → sao lưu → upload → xóa tệp → đầu sổ vé theo `account_id` tăng dần → hàng vé/dấu → hàng sổ đối tượng theo object ID → audit/outbox sau cùng. Worker claim khóa hàng việc trước khi khóa bất kỳ đầu sổ nào, và không giữ khóa CSDL khi gọi provider; hiệu ứng ngoài qua outbox. Cần khóa ngược thứ tự thì rollback, làm giao dịch mới.

## Để Smith quyết

- Retention chứng cứ tối thiểu sau đóng tài khoản và căn cứ pháp lý (G6).
- Có cho phép đường thoát thủ công sau `RecoveryHold` 24 giờ hay xóa cứng không ngoại lệ (sản phẩm/pháp lý).
- Wording hiển thị cửa sổ hủy đóng 30 ngày và khôi phục 24 giờ (không hứa khôi phục sau hạn).
