# Demo Debug · Đối chiếu v2

Đọc theo số trong prototype và mockup-app. Các nhánh kết quả dùng lại hình và kiểu chữ của bước gốc. Journey quyết định dữ liệu và quyền bấm.

|V2|Màn Journey|Bố cục|Phần dùng chung|
|---|---|---|---|
|1,6,8,54|start bio unlock reauth|dial|Mặt két đồng tâm, lời dẫn, nút dưới|
|2,4,49|email password changeEmail both missing|field|Trường mẫu, mật khẩu che, thước độ dài|
|3|otp|digits|Sáu ô số|
|3,4,7,19,35,41,46,51,54|wrong weak skip denied noBackup offline lost blocked mismatch|warning|Dấu cảnh báo, hướng xử lý|
|5,54|key check|words|Tám ô tự xuống hàng|
|7,15–17,35,44,53|backup cloud mode policy onlinePolicy free recover paid changeBackup|options|Hàng lựa chọn và chú thích|
|9,10,20,21,39,52|vault pick add memberView auxView|grid|Ô ảnh vẽ, thời lượng, mặt két khi trống|
|11,36|importPhoto importVideo restore|progress|Tiến trình và chú thích|
|12,28,30|original addPhoto addVideo session renew|sheet|Bảng xác nhận sát đáy|
|13,22|photo video playing spacePhoto spaceVideo guestPhoto guestVideo auxPhoto auxVideo|viewer|Cảnh tràn ngang, thanh phát video|
|14,40|spaces|spaces|Bìa Space hoặc mặt két trống|
|17,20,23,25,27,45,46|review room manage receive member request confirm transfer waiting destination newOwner inherited|space|Thẻ thành viên, trạng thái và lưới nếu có|
|18|invite link|invite|Biểu tượng mời, liên kết mẫu|
|19,26,38|compare approve pair|code|Hai nhóm lớn đơn cách|
|24|log|timeline|Mốc hoạt động theo hàng|
|29,34,38,46,50|timedOut trash move succession delay|clock|Thời hạn mẫu dạng số giờ hoặc ngày|
|17,31–33,38,42,43,47,48|immediate incident report revoked leave revokeDevice delete close closing closed|danger|Huy hiệu đỏ, cảnh báo và xác nhận|
|37|settings|profile|Hồ sơ Mai, hàng cài đặt|
|37,38,52,53|privacy devices secondary secondarySpace secondaryDevice backups verifyBackup|list|Danh sách trạng thái và điều hướng|
|51|inbox secondaryInbox notice|messages|Hàng tin với dấu đọc|
|44|quota|quota|Vòng hạn mức Space, dung lượng theo gói|
|34,36,38,49,54|purge restored promoted changed match|status|Huy hiệu trạng thái và kết quả|

Thanh gốc dùng Két, Space và Cài đặt. Máy phụ chỉ có các lựa chọn của máy phụ. Mô phỏng tách cuối trang. Màu nền, bề mặt, ngọc, vàng và đỏ theo Theme và DuoVaultColors. Lề 20, thẻ bo 22, nút bo 18. Khi chữ lớn, nội dung và các nút cuộn cùng nhau. Không nhập dữ liệu thật, không chạy đồng hồ hay phát phim thật.

## Vòng duyệt X2b

Phạm vi ảnh duyệt gồm chào, OTP, khóa khôi phục, két khóa, két, xem ảnh,
danh sách Space, trong Space, quyền xem, mời, cài đặt và dung lượng.

Lưới mở ngay với 12 mục minh họa. Các ô minh họa mở trình xem cục bộ.
Các ảnh và video được nhập qua Journey vẫn dùng đúng lựa chọn và điều kiện
của luồng cũ. Có thể xem trạng thái trống qua nhãn **Dữ liệu mẫu**.
Thẻ Space minh họa xuất hiện trước khi tạo Space. Thẻ có thể mở sau khi tạo
vẫn do Journey cung cấp. Màn mời dùng biểu tượng liên kết với thời hạn mẫu.
Thanh dung lượng dùng số minh họa 1,8 / 5 GiB và chỉ nằm trong demo.

Nút Nhập và Thêm từ két nằm sát đáy ở cỡ chữ thường. Với cỡ chữ trợ năng,
các nút cuộn cùng nội dung. Android chụp cây giao diện bằng instrumentation
trong cửa sổ giữ FLAG_SECURE. iOS chụp bằng XCTest trên thiết bị được giao.

## Vòng hai X2c

- Quyền xem có lựa chọn mặc định theo thời hạn 24 giờ. Chọn thẻ chỉ đổi
  lựa chọn hiển thị. Tiếp tục dùng đúng lựa chọn Journey cũ.
- Danh sách Space minh họa có một Space sở hữu và hai Space tham gia. Trang
  dung lượng dùng cùng số liệu mẫu. Lưới minh họa dùng 12 mục.
- Trình xem giữ tên và ngày trên ảnh. Bốn nút công cụ thiếu đích ở Journey
  hiện thông báo trong app. Mã trang mời chỉ là hình vẽ và dùng liên kết .invalid.
- Các nhóm còn lại dùng cùng thẻ, biểu tượng, hàng trạng thái, mốc thời hạn,
  nút cảnh báo và khu vực mô phỏng. Bảng ở trên vẫn xác định bố cục cho 103 màn.
- Smoke iOS két thử cần ký cục bộ Simulator với `CODE_SIGN_IDENTITY=-`.
  Bài kiểm tạo thư mục và mục Keychain riêng theo UUID của lần chạy, giữ cùng
  UUID qua lần mở app kế tiếp. Bộ kiểm tra tạo két, nhập và mở lại ảnh giữ nguyên.
