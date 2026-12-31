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

## Dùng bản Debug

Chọn **Dữ liệu mẫu · Bắt đầu** tại màn khóa. Bấm **Tạo két** để đi từ đầu
hoặc **Mở két có sẵn** để vào thẳng két trống. Các nút OTP dev, két thử và
khung demo cũ vẫn độc lập. Nút **Khóa** kết thúc phiên. Không dùng thông tin thật.

- Nhập ảnh hoặc video trước khi chọn Space → Tạo Space → Thêm từ két.
  Chọn chế độ khi tạo. Với thời hạn 24 giờ, An có thể mô phỏng hết hạn.
  Với Cùng online, An gửi yêu cầu và Mai duyệt từng phiên.
- Mời An, chuyển vai trên chính thiết bị đang cầm và đối chiếu mã.
  Chọn sai để xem nhánh từ chối. Muốn thử chuyển chủ, quay về vai Mai
  rồi chọn Quản lý. Nhánh 7 ngày chỉ có sau khi Mai đóng tài khoản khi còn An.
- Vào Cài đặt từ két để thử ghép máy, sao lưu, kiểm tra khóa, thông báo,
  hạn mức, đổi email và đóng tài khoản. Cuộn khi dùng cỡ chữ lớn.
- Bấm **Dữ liệu mẫu** trên đầu bất kỳ màn nào trong hành trình để chuyển qua
  trống, đang tải, lỗi, nội dung. **Thử lại** khôi phục cùng bước.
- Không có phiên đồng bộ giữa hai máy. Đồng hồ, ảnh minh họa, phát video,
  mã, xác thực, thao tác cloud và sự kiện chụp đều là mô phỏng.
  Thay đổi trạng thái xóa lịch sử điều hướng để không mở lại xác nhận cũ.

## Bảo trì

Hai app đọc cùng tài nguyên tiếng Việt `design/demo/Journey.tsv` trong Debug.
Mỗi dòng gồm mã màn, tiêu đề, mô tả và các lựa chọn, ngăn bởi tab.
Dấu `|` tách đoạn. Đoạn `?điều_kiện=nội_dung` chỉ hiện khi thỏa điều kiện.
Mỗi lựa chọn có dạng `nhãn:đích:điều_kiện:thay_đổi`. Hai trường cuối tùy chọn.
Các cờ cách nhau bằng dấu phẩy, tiền tố `!` yêu cầu cờ vắng mặt hoặc gỡ cờ,
`reset` xóa toàn bộ cờ. Dòng `# start …` là đường đi cho unit test.

`design/demo-tests/JourneySmoke.txt` chỉ đóng gói trong target UI test.
Mỗi dòng bắt đầu từ màn chào, với từng bước chọn nút khả dụng đầu tiên
dẫn tới mã màn tương ứng. XCUITest giữ attachment theo tên màn.
Android chỉ kết xuất cây giao diện mẫu khi chạy instrumentation với
`-e demoShots yes`, giữ FLAG_SECURE. Tránh chạy connectedAndroidTest khi có
nhiều máy. Chỉ định serial trực tiếp với adb và UUID khi dùng xcodebuild.
Kiểm tra hai artifact Release bằng `tools/mobile/check_release_artifact.py`.
