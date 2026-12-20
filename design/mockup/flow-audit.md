# Rà soát luồng màn hình so với spec v1.20

Mockup hiện có **44 màn** (`design/tools/build_mockup.py` là nguồn; `mockup-app.html` và
`prototype.html` sinh từ đó). Tên công khai **DuetVault** (chưa tra cứu thương hiệu chính thức —
mockup nội bộ), dữ liệu giả, giá trả phí O11/O12 chưa chốt nên chỉ để placeholder
“Chưa công bố giá”, không tick gate nào.

## Ưu tiên 1 — luồng chính: 12/12 đã có màn

| # | Luồng | Màn | Spec | Trạng thái |
|---|---|---|---|---|
| A | Bắt đầu dùng app | 1–7 | FR-01 | Đã có |
| B | Nhập vào két | 10–12 | FR-03 | Đã có |
| C | Xem trong két | 13 | FR-03 | Đã có |
| D | Nội dung space | 20 | FR-07 | Đã có |
| E | Thêm từ két vào space | 21 | FR-07 | Đã có |
| F | Gửi lời mời | 18 | FR-04, FR-05 | Đã có |
| G | Người được mời | 25–26 | FR-05, FR-06 | Đã có |
| H | Chế độ Cùng online | 27–28 | FR-08 | Đã có |
| I | Hết hạn | 29–30 | FR-08 | Đã có |
| J | Chủ xử lý vụ chụp màn hình | 31–32 | FR-10 | Đã có |
| K | Rời space | 33 | FR-06 | Đã có |
| L | Mất máy / máy mới | 35–36, 38 | FR-02, FR-13 | Đã có |

## Ưu tiên 2 — trước khi đưa cho người dùng thử: 1/7 đã có màn

| # | Luồng | Màn | Spec | Trạng thái |
|---|---|---|---|---|
| M | Chuyển chủ space (7 ngày chờ chấp nhận) | — (mới có nút ở 23) | FR-15 | **Còn nợ** |
| N | Xóa tài khoản (cảnh báo, xóa nền 30 ngày) | — | FR-15 | **Còn nợ** |
| O | Đổi email (thiết bị tin cậy / khóa khôi phục, chờ 72 giờ) | — | FR-02b | **Còn nợ** |
| P | Gói và quota (5 GiB, owned 1 / joined 3, trần thành viên 1,25 GiB, cloud ứng dụng trả phí, giá placeholder) | 44 | §10 | Đã có |
| Q | Trung tâm thông báo | — | §11 | **Còn nợ** |
| R | Thiết bị không phải máy chính (chỉ xem space, không thấy két) | — | FR-02a | **Còn nợ** |
| S | Quản lý sao lưu (bản sao lưu, khôi phục thử) | 7, 36 mới là bật/khôi phục | FR-13 | **Còn nợ** màn quản lý |

## Trạng thái phụ: 4/4 đã có màn

| Trạng thái | Màn |
|---|---|
| Trống: két chưa có gì / chưa có space | 39 / 40 |
| Lỗi: mất mạng, cloud của chủ lỗi/ngắt kết nối | 41 |
| Thu hồi khi đang xem: nội dung đóng, giải thích độ trễ thu hồi | 42 |
| Xóa space: xác nhận, nêu rõ giữ 24 giờ hay xóa ngay | 43 (cơ chế đã cấu hình khi tạo; nối 43 → 34, xóa cần xác thực lại máy chính) |

## Đồng bộ spec 1.20 / quyết định CTO (20/12/2026)

- Tên DuetVault; link mời dùng host spec chốt `app.duetvault.nttung.dev` (path `/i/…` là giả định mockup, chưa mua `duetvault.com`).
- Quota **5 GiB** = 5.368.709.120 byte ciphertext sau đệm cho tổng space sở hữu;
  suất free owned 1 / joined 3; trần đóng góp thành viên 1,25 GiB.
- Nhật ký: chủ xem 90 ngày, thành viên chỉ từ lúc tham gia.
- Thu hồi: không quảng bá “tức thời” — chặn cấp quyền mới ngay, vé cũ tối đa 90 giây,
  phiên khóa trong 5 phút; nội dung đã xem/lưu trước không thu hồi được.
- Giữ nguyên các số đúng sẵn: mời 72 giờ dùng 1 lần, khôi phục 24 giờ, OTP 10 phút.

## Còn nợ cho phần sau

M, N, O, Q, R, S (6 luồng, ước ~7–8 màn) và màn kiểm tra lại khóa khôi phục (màn 37 đang ghi “Chưa kiểm tra”) — chạm số CTO nhạy (chuyển chủ 7 ngày,
xóa tài khoản 30 ngày, đổi email chờ 72 giờ, cựu thành viên không nhận thông báo mặc định,
thêm thiết bị tối đa 10 và 3 lần/24 giờ) nên làm một phần riêng, append cuối danh sách màn
để không lệch `data-go`.
