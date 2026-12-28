# App hai người: luồng màn hình và trạng thái lỗi — việc 10

- **Trạng thái:** Nháp của Ember, 28/12/2026. Chưa được Smith duyệt, không tick cổng, không nâng AC. Câu hiển thị là đề xuất, chưa phải cam kết sản phẩm/pháp lý.
- **Nguyên tắc câu chữ:** không hứa quá khả năng. Thu hồi không tức thì tuyệt đối (vé đọc đã cấp ân hạn trong trần, tải mới chặn ≤90 giây theo CTO mục 14); nội dung người kia đã xem/tải không thu hồi được; mất mạng thì không xem nội dung chưa có trên máy; thiết bị phụ bị hạn chế thao tác nhạy cảm. Mọi lỗi quyền/không tồn tại hiển thị generic, không lộ space/đối tượng/thành viên có tồn tại hay không.
- **AC** ghi theo ma trận truy vết; trạng thái chưa có AC phủ hết ghi mục CTO/ADR tương ứng.

## Luồng chính

```text
Mời ──▶ Chờ xác nhận ──▶ Đang cùng xem (Cùng online) ──▶ Thoát/mất hiện diện ──▶ Đã khóa phiên xem
  │            │                    │  ▲
  │            ▼                    ▼  │ vào lại = phiên mới
  │      Lời mời hết hạn/hủy    Tải lên / Xem ──▶ Lỗi mạng/provider ──▶ Thử lại trong hạn
  ▼
Bị thu hồi / Space hết hạn / Locked ──▶ Chỉ còn thông báo generic, không nội dung
```

## Bảng trạng thái

| # | Trạng thái/màn hình | Vào khi | Ra khi | Câu tiếng Việt hiển thị | AC |
|---|---|---|---|---|---|
| 1 | Tạo lời mời (chủ) | Chủ chọn mời, reauth nếu cần | Gửi lời mời / hủy | "Lời mời có hiệu lực 72 giờ và chỉ dùng được một lần. Chỉ gửi cho đúng người bạn muốn chia sẻ." | AC-04, AC-63 |
| 2 | Chờ xác nhận (chủ) | Đã gửi lời mời | Người kia xác nhận / hết hạn / chủ hủy | "Đang chờ xác nhận. Người kia chưa xem được gì cho tới khi xác nhận xong." | AC-04 |
| 3 | Nhận lời mời (người được mời) | Mở lời mời còn hạn | Xác nhận / từ chối | "Bạn được mời vào một không gian chia sẻ hai người. Xác nhận xong bạn mới xem được nội dung trong đó." | AC-04, AC-24 |
| 4 | Lời mời hết hạn/đã dùng/đã hủy | Quá 72 giờ, dùng lần hai, lời mời cũ, chủ đã hủy | Xin lời mời mới | "Lời mời này không còn dùng được. Hãy xin người mời gửi lời mời mới." (không nói lý do cụ thể) | AC-63 |
| 5 | Vượt suất space miễn phí | Nhận lời mời thứ 4 khi gói miễn phí | Nâng gói / rời space khác | "Gói miễn phí chỉ tham gia được số không gian giới hạn. Nâng gói hoặc rời một không gian khác để tiếp tục." | AC-24, AC-18 |
| 6 | Xác nhận thiết bị/khóa | Vào space lần đầu trên thiết bị | Đối chiếu xong / hủy | "Hãy đối chiếu mã trên hai máy. Chỉ xác nhận khi hai mã giống hệt nhau." | AC-28, AC-67 |
| 7 | Đang cùng xem (Cùng online) | Cả hai hiện diện, lease còn hạn | Thoát / mất hiện diện / hết lease | "Đang cùng xem. Phiên xem sẽ khóa khi một bên thoát hoặc mất kết nối quá hạn." | AC-21 |
| 8 | Người kia thoát/mất mạng | Hiện diện của người kia mất | Vào lại phiên mới / khóa phiên | "Người kia đã thoát hoặc mất kết nối. Phiên xem sẽ khóa trong ít phút; nội dung đã xem không thu hồi lại được." | AC-21 |
| 9 | Phiên xem đã khóa | Hết ân hạn sau thoát, lease hết | Vào lại Cùng online | "Phiên xem đã khóa. Vào lại cùng lúc với người kia để xem tiếp." | AC-21, AC-07 |
| 10 | Tải lên đang chạy | Chọn ảnh/video thêm vào space | Xong / lỗi / hủy | "Đang tải lên. Đừng tắt ứng dụng cho tới khi xong; ảnh gốc trên máy bạn không bị xóa." | AC-05, AC-53 |
| 11 | Tải lên bị ngắt | Mất mạng/app bị tắt giữa chừng | Thử lại / hủy | "Tải lên bị ngắt và chưa hoàn tất. Thử lại khi có mạng; bản chưa hoàn tất không hiện cho người kia." | AC-13, AC-53 |
| 12 | Gần đầy/hết dung lượng | Quota 5 GiB gần đầy hoặc đầy | Xóa bớt / nâng gói | "Không gian sắp hết dung lượng. Xóa bớt nội dung hoặc nâng gói để tải thêm." | AC-12 |
| 13 | Ảnh có vị trí GPS | Thêm ảnh có GPS, cài đặt mặc định | Tải lên / giữ vị trí theo lựa chọn | "Ảnh này có thông tin vị trí. Bản chia sẻ mặc định sẽ bỏ vị trí; bản trong két của bạn giữ nguyên." | AC-06, AC-68 |
| 14 | Đang xem ảnh/video | Mở nội dung, vé/lease còn hạn | Đóng / hết hạn / bị thu hồi | Không câu chữ thường trực; watermark theo cài đặt. Tua video lớn có thể chờ tải từng khúc. | AC-39, AC-43, AC-64 |
| 15 | Mất mạng đang xem | Mạng đứt khi đang xem | Nối lại trong hạn / hết lease | "Mất kết nối. Nội dung chưa tải về máy sẽ không xem được cho tới khi có mạng lại." | AC-07 |
| 16 | Bị thu hồi khi đang online | Chủ thu hồi/xóa thành viên | Về danh sách space | "Bạn không còn quyền vào không gian này. Nội dung đã xem trước đó không thu hồi lại được." (không hứa xóa khỏi máy người kia) | AC-23, AC-37, AC-66 |
| 17 | Bị thu hồi khi offline, mở lại app | Thu hồi lúc máy offline, sau đó mở app | Về danh sách space | "Quyền vào không gian này đã kết thúc. Kết nối mạng để cập nhật trạng thái mới nhất." | AC-44 |
| 18 | Space hết hạn theo thời hạn | Tới hạn space đặt trước | Chủ gia hạn/tạo mới | "Không gian này đã hết thời hạn chia sẻ." | AC-22 |
| 19 | Space bị khóa nghi lộ (Locked) | Nghi lộ khóa, space vào Locked | Xử lý xong theo quy trình | "Không gian tạm khóa để bảo vệ nội dung. Việc mở lại cần hoàn tất kiểm tra an toàn, không tự mở theo thời gian." | CTO mục 7/14, AC-37 |
| 20 | Thiết bị phụ mở app | Đăng nhập thiết bị tin cậy phụ | Chuyển máy chính / thao tác thường | "Đây là thiết bị phụ. Một số thao tác nhạy cảm chỉ làm được trên máy chính." | AC-30, AC-29 |
| 21 | Thiết bị mới chưa tin cậy (OTP-only) | OTP đúng trên máy lạ | Đăng ký thiết bị tin cậy | "Máy này chưa được xác nhận là máy của bạn nên chỉ dùng được giới hạn. Xác nhận từ máy chính để dùng đầy đủ." | AC-02, AC-28, AC-51 |
| 22 | Tự rời space | Thành viên chọn rời | Rời xong / hủy | "Rời không gian này? Bạn sẽ không xem được nội dung trong đó nữa. Nội dung người kia đã xem không thu hồi lại được." Kèm lựa chọn xóa tệp mình đã thêm. | AC-60 |
| 23 | Chủ xóa thành viên | Chủ chọn xóa | Xác nhận / hủy | "Xóa người này khỏi không gian? Họ sẽ không tải thêm nội dung mới được nữa; nội dung họ đã xem hoặc đã tải về máy họ thì không thu hồi lại được." | AC-66, AC-37 |
| 24 | Chủ xóa tệp thành viên thêm | Chủ chọn xóa tệp | Xong / lỗi | "Xóa tệp này khỏi không gian? Người kia có thể đã xem tệp này trước đó." | AC-40 |
| 25 | Lỗi provider/server | Provider 429/503, server gián đoạn | Thử lại sau | "Dịch vụ lưu trữ đang bận hoặc gián đoạn. Thử lại sau ít phút; nội dung của bạn chưa bị thay đổi." | AC-54, AC-55 |
| 26 | Dữ liệu không xác minh được | Manifest/ciphertext lệch, fork | Đóng băng, liên hệ hỗ trợ | "Không xác minh được dữ liệu của không gian này nên đã tạm dừng thay đổi để tránh mất dữ liệu." | AC-52, AC-19 |
| 27 | Chụp màn hình khi đang xem | Phát hiện sự kiện chụp (nơi hệ điều hành cho biết) | Tiếp tục xem | "Ảnh chụp màn hình có thể đã được lưu trên máy này. Ứng dụng không ngăn được mọi cách chụp lại màn hình." | AC-08, AC-20 |
| 28 | App cũ gặp định dạng mới | Dưới phiên bản tối thiểu | Cập nhật app | "Cần cập nhật ứng dụng để mở không gian này." | AC-58 |

## Quy tắc chuyển trạng thái bắt buộc

- Vào lại Cùng online luôn là phiên mới (trạng thái 9 → 7), không hồi sinh phiên/vé cũ (ca 7.11).
- Bị thu hồi (16/17), hết hạn (18), Locked (19) thắng mọi trạng thái xem/tải lên đang chạy: dừng cấp mới, stream thuộc bound đã chốt, không hiển thị nội dung mới. Câu chữ không nói "đã xóa khỏi máy người kia" và không hứa thời điểm chính xác hơn bound ≤90 giây cho tải mới.
- Mất mạng (15) không kéo dài lease: nối lại sau hạn lease phải xét lại quyền (ca 7.14), câu chữ không hứa xem offline nội dung chưa tải.
- Thiết bị phụ (20) và OTP-only (21) không hiện nút thao tác nhạy cảm thay vì hiện rồi báo lỗi; lỗi generic khi bị chặn.
- Mọi trạng thái lỗi quyền dùng cùng một câu generic theo nhóm (4, 16, 17), không phân biệt không tồn tại/bị thu hồi/sai người nhận.
- Tải lên chưa commit (11) không hiện cho người kia; thử lại không nhân đôi mục (ca 6.11).
