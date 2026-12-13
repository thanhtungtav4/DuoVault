# Rà soát luồng màn hình so với spec v1.16

Đã có 15 màn. Bảng dưới liệt kê luồng trong spec chưa có màn, chia theo mức ưu tiên.

## Ưu tiên 1 — luồng chính, thiếu thì không demo trọn được

| # | Luồng | Màn cần thêm | Spec |
|---|---|---|---|
| A | Bắt đầu dùng app | Chào mừng → nhập email → OTP (đã có) → tạo mật khẩu két (báo mật khẩu yếu) → khóa khôi phục (đã có) → bật Face ID → bật sao lưu (cho bỏ qua) | FR-01 |
| B | Nhập vào két | Chọn ảnh/video từ thư viện → đang mã hóa → hỏi xóa bản gốc trong thư viện máy | FR-03 |
| C | Xem trong két | Xem ảnh/video toàn màn hình trong két (khác space: có xuất, có chia sẻ vào space) | FR-03 |
| D | Nội dung space | Lưới nội dung của space (hiện đang nhảy thẳng vào video) | FR-07 |
| E | Thêm từ két vào space | Chọn mục trong két → xác nhận dung lượng/quota → tải lên | FR-07 |
| F | Gửi lời mời | Sau khi tạo space: chia sẻ link/QR, đếm hạn 72 giờ, hủy lời mời | FR-04, FR-05 |
| G | Người được mời | Mở link → xem điều kiện (chủ xóa được tệp, quota của chủ) → tham gia → xác minh mã → chờ chủ cấp khóa | FR-05, FR-06 |
| H | Chế độ Cùng online | Thành viên gửi yêu cầu xem → chủ nhận và chấp thuận/từ chối → đang chờ chủ online | FR-08 |
| I | Hết hạn | Thành viên thấy “đã hết hạn”; chủ gia hạn hoặc xóa | FR-08 |
| J | Chủ xử lý vụ chụp màn hình | Thông báo cho chủ → xem chi tiết → mở lại hoặc thu hồi | FR-10 |
| K | Rời space | Thành viên rời, chọn giữ/xóa tệp mình đã thêm | FR-06 |
| L | Mất máy | Máy mới: đăng nhập → mở két bằng sao lưu + mật khẩu hoặc khóa khôi phục | FR-02, FR-13 |

## Ưu tiên 2 — nên có trước khi đưa cho người dùng thử

| # | Luồng | Spec |
|---|---|---|
| M | Chuyển chủ space (7 ngày chờ chấp nhận) | FR-15 |
| N | Xóa tài khoản (cảnh báo, xóa nền 30 ngày) | FR-15 |
| O | Đổi email (cần thiết bị tin cậy hoặc khóa khôi phục) | FR-02b |
| P | Gói và nâng cấp (giới hạn 3 space, 5 GB, cloud ứng dụng) | §10 |
| Q | Trung tâm thông báo | §11 |
| R | Thiết bị không phải máy chính (chỉ xem space, không thấy két) | FR-02a |
| S | Quản lý sao lưu (bản sao lưu, khôi phục thử) | FR-13 |

## Trạng thái phụ cần thiết kế

- Trống: két chưa có gì, chưa có space.
- Lỗi: mất mạng khi đang xem, cloud của chủ lỗi/hết dung lượng, chủ ngắt kết nối cloud (§13).
- Thu hồi khi đang xem: nội dung đóng ngay, giải thích lý do.
- Xóa space (xác nhận, nêu rõ có 24 giờ hay xóa ngay).
