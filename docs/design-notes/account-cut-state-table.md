# Bảng trạng thái nghĩa vụ thu hồi tài khoản 9A

Đây là hợp đồng làm việc cho fixture, chưa phải bằng chứng triển khai hoàn chỉnh. Nguồn được xác định bằng tài khoản, loại nguồn và mã thao tác. Thế hệ, epoch, thời điểm và cutoff được lưu bất biến theo nguồn. Mỗi nguồn được xử lý độc lập.

| Trạng thái | Điều kiện | Hành vi |
|---|---|---|
| Đang chờ | Nguồn khóa, đóng hoặc mở đã commit và tạo nghĩa vụ | Từ chối cấp quyền mới cho tài khoản liên quan. Không mở khóa khi còn nghĩa vụ chưa giải quyết. |
| Đang xử lý | Worker nhận nguồn đang chờ và tiến hành từng lô có giới hạn | Lưu tiến độ bền; sau restart tiếp tục từ nguồn gốc. Không sửa cutoff hay tạo bằng chứng giả. |
| Đã giải quyết bằng dấu | Sổ vé ghi dấu thu hồi thật gắn đúng nguồn và cutoff | Lưu kết quả có thể đối chiếu. Xác nhận lại chỉ trả kết quả cũ và không cắt vé mới. |
| Đã giải quyết bằng hết hạn | Có biên nhận đúng nguồn sau khi kiểm tra điều kiện kết thúc, hết hạn và cửa sổ liên quan | Lưu biên nhận bất biến. Không tạo dấu thu hồi hoặc thay cutoff. |
| Cách ly | Không phân loại được kết quả hoặc bằng chứng không nhất quán | Giữ từ chối, ghi cảnh báo bền và ngừng thử lại vô hạn. Lỗi chung 55000 không là bằng chứng giải quyết. |

Chỉ khi mọi nghĩa vụ liên quan đã được giải quyết mới có thể xét mở khóa theo các điều kiện bảo vệ và thời gian chờ 24 giờ hiện hành. Không có bước này trong phạm vi triển khai hiện tại.

Migration 0052 tạo nguồn `account_unlock` khi epoch đổi sang unlocked và 0062 tạo nghĩa vụ cho mọi nguồn. Worker phải xử lý cả nguồn `account_unlock`, có tiến độ bền và cách ly khi cần. Không tự coi nguồn này đã giải quyết hoặc bỏ nghĩa vụ. Cho đến khi nguồn được xử lý, điều kiện pending tiếp tục từ chối cấp vé mới. Không triển khai luồng mở khóa trong lát cắt này.

Khi nâng cấp có lịch sử cũ mà thiếu cutoff đáng tin cậy, giữ hành vi từ chối của 0062 và chuyển cho người có thẩm quyền xem xét. Không suy ra cutoff hoặc tạo biên nhận thay thế. Owner guard là lát cắt riêng được Smith duyệt cho dữ liệu giả theo bước 6A.
