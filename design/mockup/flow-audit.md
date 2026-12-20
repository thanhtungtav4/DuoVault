# Rà soát luồng màn hình so với spec v1.20

Mockup hiện có **54 màn** (`design/tools/build_mockup.py` là nguồn; `mockup-app.html` và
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

## Ưu tiên 2 — trước khi đưa cho người dùng thử: 7/7 đã có màn

| # | Luồng | Màn | Spec | Trạng thái |
|---|---|---|---|---|
| M | Chuyển chủ space (45 tự nguyện: chờ chấp nhận/cloud, hủy được, không hạn 7 ngày, nút gửi là demo trong màn; 46 hạn 7 ngày chỉ khi chủ cũ đã đóng tài khoản, vào từ 51/47, không từ 45) | 45–46 | FR-15 | Đã có |
| N | Xóa tài khoản (rà soát, đóng ngay, xóa nền tối đa 30 ngày từ closed_at, email cách ly + terminal) | 47–48 | FR-15 | Đã có |
| O | Đổi email (49 chọn đường: còn email cũ chỉ máy chính + reauth + OTP hai phía, hiệu lực ngay, không sang 50; mất email cũ mới sang 50 chờ 72 giờ) | 49–50 | FR-02b | Đã có |
| P | Gói và quota (5 GiB, owned 1 / joined 3, trần thành viên 1,25 GiB, cloud ứng dụng trả phí, giá placeholder) | 44 | §10 | Đã có |
| Q | Trung tâm thông báo (chỉ thiết bị tin cậy, OTP-only bị chặn; email không ghi hạn chót, hạn chỉ trong app thiết bị tin cậy) | 51 | §11 | Đã có |
| R | Thiết bị phụ (dock Space/Thông báo/Thiết bị, không tab Két/quản trị; chỉ xem space) | 52 | FR-02a | Đã có |
| S | Quản lý sao lưu (bản theo miền lỗi/pin/xác minh gần nhất; máy hiện tại chỉ kiểm tra thử không ghi đè, đổi đích là trạng thái demo trong 53) | 53 (7, 35–36 là bật/khôi phục máy mới) | FR-13 | Đã có |

Màn 54 kiểm tra lại khóa khôi phục (reauth/mở két máy chính trước nhập, 8 nhóm như màn 5,
đối chiếu trên máy, demo khớp/không khớp) nối từ dòng Khóa khôi phục ở màn 37 (trạng thái
minh họa “khớp lúc kiểm tra”); màn 37 cũng có hàng chip demo Đổi email (49) / Xóa tài khoản
(47) / Thông báo (51). Toggle/nút quản trị ở màn 23/37 là minh họa chưa bấm đổi: đổi thật cần
xác nhận + reauth máy chính gắn thao tác và đích; toggle Face ID cần xác thực.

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
  phiên khóa trong 5 phút, byte hậu-thu-hồi tối đa 256 MiB/thiết bị/space; nội dung đã
  xem/lưu trước không thu hồi được; space Locked thì vé cũ không phục vụ byte mới (0 byte mới).
- Giữ nguyên các số đúng sẵn: mời 72 giờ dùng 1 lần, khôi phục 24 giờ, OTP 10 phút.

## Residual thật

- Giới hạn số lần thử/cooldown kiểm tra lại khóa khôi phục (màn 54) chưa chốt — ghi residual
  ngay trên màn 54, mockup không bịa số và chưa khẳng định mức chống dò khóa.
- Cựu thành viên: chỉ gửi khi khớp một dòng bảng quy tắc đóng; minh họa màn 51 chưa có dòng
  khớp nên không gửi. Đường ops phê duyệt interim fail-closed (chưa đủ điều kiện/tách người
  phê duyệt thì không gửi) — residual chốt ở G1.
- Giá/hạn mức gói trả phí O11/O12 chưa chốt (Smith) — màn 44 chỉ để placeholder “Chưa công bố giá”.
- Tên DuetVault chưa tra cứu/đăng ký thương hiệu chính thức; chưa mua `duetvault.com`;
  path link mời `/i/…` là giả định mockup.
- Mockup là hình giữ chỗ nội bộ, dữ liệu giả; không tick gate nào và không phải bằng chứng code đã đạt spec.
