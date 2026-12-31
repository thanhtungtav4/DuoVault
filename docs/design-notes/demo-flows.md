# DuetVault · đối chiếu trước khi làm việc X

Mốc c086004, đối chiếu flow-audit và prototype v2 với đặc tả 1.20.
Chỉ xét đường dữ liệu mẫu trong RAM. Két thử, OTP và peer dev là đường riêng.

|Luồng|Màn|iOS|Android|Còn thiếu ở cả hai|
|---|---|---|---|---|
|A Khởi tạo|1–8,54|Cổng khóa|Cổng khóa|Email, OTP, mật khẩu, khóa mẫu, kiểm tra, sinh trắc, sao lưu|
|B Nhập|9–12|Danh sách tĩnh|Danh sách tĩnh|Chọn, tiến độ, bản gốc|
|C Xem|13|Chưa|Chưa|Trình xem|
|D Space|14–17,20,22–24|Danh sách, chi tiết|Danh sách, chi tiết|Tạo, cloud, quyền, xem, quản lý, nhật ký|
|E Thêm|21|Chưa|Chưa|Chọn từ két|
|F Mời|18–19|Chưa|Chưa|Mời, duyệt mã|
|G Vào|25–26|Chưa|Chưa|Nhận và đối chiếu|
|H Cùng online|27–28|Chưa|Chưa|Yêu cầu và duyệt phiên|
|I Hạn|29–30|Nhãn|Nhãn|Hết hạn, gia hạn|
|J Chụp|31–32|Lớp che|FLAG_SECURE|Sự kiện và xử lý của chủ|
|K Rời|33|Chưa|Chưa|Xác nhận|
|L Đổi máy|35–36,38|Chưa|Chưa|Ghép, khôi phục|
|M Chuyển chủ|45–46|Chưa|Chưa|Tự nguyện và khi đóng tài khoản|
|N Đóng|47–48|Chưa|Chưa|Rà soát, xác nhận, kết thúc|
|O Email|49–50|Chưa|Chưa|Hai đường xác thực|
|P Gói|44|Quota tĩnh|Quota tĩnh|Gói, giới hạn|
|Q Thông báo|51|Chưa|Chưa|Tin cậy, đọc, chặn OTP|
|R Máy phụ|52|Chưa|Chưa|Chỉ xem|
|S Sao lưu|7,53|Chưa|Chưa|Đích, kiểm tra|
|Riêng tư|37|Cài đặt|Cài đặt|Xác thực thay đổi|
|Trống|39–40|Chip|Chip|Gắn hành động|
|Lỗi|41|Chip|Chip|Thử lại|
|Thu hồi|42|Chưa|Chưa|Đóng nội dung|
|Xóa|43,34|Chưa|Chưa|Xác nhận, giữ 24 giờ và khôi phục|
