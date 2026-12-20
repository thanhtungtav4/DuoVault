# Ma trận truy vết tiêu chí nghiệm thu (AC)

Sinh từ spec §17 bằng `python3 tools/docs/gen_ac_matrix.py`; mốc lấy theo kế hoạch §5.
Cột Issue, Test, Trạng thái điền tay và được giữ lại khi chạy lại script.

- **Issue:** số issue GitHub thực hiện AC (ví dụ `#12`).
- **Test:** đường dẫn tới test tự động kiểm chứng AC.
- **Trạng thái:** `—` chưa bắt đầu · `đang làm` · `có test` · `đạt` (chạy đạt trên bản build của mốc).

Cổng G4 yêu cầu mọi dòng ở trạng thái `đạt`.

| AC | Mốc | Tình huống | Issue | Test | Trạng thái |
|---|---|---|---|---|---|
| AC-01 | M1 | Nhập tệp rồi lỗi giữa chừng |  |  | — |
| AC-02 | M1 | OTP đúng trên máy lạ không có khóa |  |  | — |
| AC-03 | M1 | Quên mật khẩu, còn thiết bị sinh trắc học tin cậy |  |  | — |
| AC-04 | M2 | Mời nhầm tài khoản/khóa |  |  | — |
| AC-05 | M2 | Xóa ảnh gốc sau khi chia sẻ |  |  | — |
| AC-06 | M2 | Thêm ảnh có tọa độ GPS |  |  | — |
| AC-07 | M2 | Mất mạng đang xem |  |  | — |
| AC-08 | M3 | Phát hiện sự kiện chụp khi đang xem |  |  | — |
| AC-09 | M3 | Thiết bị không xác định bảo vệ |  |  | — |
| AC-10 | M3 | Thành viên được cấp quyền xóa space |  |  | — |
| AC-11 | M3 | Xóa khi server/provider offline |  |  | — |
| AC-12 | M2 | 5 GiB quota gần đầy |  |  | — |
| AC-13 | M2 | Upload video bị ngắt |  |  | — |
| AC-14 | M3 | Đổi provider khi nguồn không còn đọc được |  |  | — |
| AC-15 | M3 | Chuyển chủ vượt gói |  |  | — |
| AC-16 | M3 | Xóa tài khoản có space không thể chuyển |  |  | — |
| AC-17 | M3 | Xóa space có khôi phục |  |  | — |
| AC-18 | M4 | Người miễn phí và paid fallback |  |  | — |
| AC-19 | M2 | Dữ liệu mã hóa bị sửa/cắt cụt |  |  | — |
| AC-20 | M3 | App switcher, thông báo và watermark |  |  | — |
| AC-21 | M2 | Chế độ Cùng online, một bên thoát/mất mạng |  |  | — |
| AC-22 | M2 | Space theo thời hạn đến hạn |  |  | — |
| AC-23 | M3 | Thu hồi thành viên rồi thêm nội dung mới |  |  | — |
| AC-24 | M4 | Người miễn phí nhận lời mời thứ 4 |  |  | — |
| AC-25 | M1 | Thêm/đổi sinh trắc học trong hệ điều hành |  |  | — |
| AC-26 | M1 | Khôi phục két từ sao lưu trên máy mới |  |  | — |
| AC-27 | M3 | Chuyển chủ thành công |  |  | — |
| AC-28 | M4 | Đăng nhập thiết bị mới |  |  | — |
| AC-29 | M4 | Đặt máy mới làm máy chính khi máy cũ còn hoạt động |  |  | — |
| AC-30 | M4 | Thiết bị tin cậy phụ mở ứng dụng |  |  | — |
| AC-31 | M4 | Chuyển két trực tiếp giữa hai máy (gồm iOS↔Android) |  |  | — |
| AC-32 | M4 | Chuyển trực tiếp bị ngắt hoặc máy mới thiếu bộ nhớ |  |  | — |
| AC-33 | M4 | Không kết nối cục bộ được, chuyển qua relay |  |  | — |
| AC-34 | M4 | Người dùng gói miễn phí chuyển két lớn qua relay |  |  | — |
| AC-35 | M4 | Chuyển két bằng lưu tạm, máy mới nhận sau |  |  | — |
| AC-36 | M2 | Thành viên không có tài khoản Google/Microsoft xem space trên Drive/OneDrive của chủ |  |  | — |
| AC-37 | M2 | Chủ thu hồi thành viên/space hết hạn khi thành viên online, đồng thời có yêu cầu cấp vé/lease xếp hàng, commit upload đang bay và 4 stream đọc chậm (slow-stream) đã tiêu thụ vé trickle vắt qua thu hồi (F1/F2/F9/F10/B3/B4); riêng ca `Locked` nghi lộ/khóa tài khoản vé cũ còn hạn |  |  | — |
| AC-38 | M3 | Chủ thu hồi quyền ứng dụng trong trang cài đặt của provider |  |  | — |
| AC-39 | M2 | Tua video lớn qua proxy |  |  | — |
| AC-40 | M3 | Chủ xóa tệp do thành viên thêm |  |  | — |
| AC-41 | M3 | Xóa tài khoản khi provider lỗi |  |  | — |
| AC-42 | M3 | Người dùng thu hồi quyền ứng dụng ở provider sau khi đóng tài khoản |  |  | — |
| AC-43 | M2 | Xem lại video đã xem trong space |  |  | — |
| AC-44 | M2 | Bị thu hồi khi máy thành viên đang offline |  |  | — |
| AC-45 | M2 | Chủ tắt bộ đệm cho space |  |  | — |
| AC-46 | M3 | Đổi email khi còn email cũ |  |  | — |
| AC-47 | M3 | Đổi email khi mất email cũ |  |  | — |
| AC-48 | M3 | Thành viên space đổi email |  |  | — |
| AC-49 | M3 | Chủ xóa tài khoản, chọn chuyển space, thành viên chưa kết nối cloud |  |  | — |
| AC-50 | M3 | Chủ chuyển chủ tự nguyện khi thành viên chưa kết nối cloud |  |  | — |
| AC-51 | M1 | Kẻ chiếm email đăng nhập trên máy lạ |  |  | — |
| AC-52 | M2 | Server/provider trả danh mục cũ, thiếu tệp, tráo tệp hai space, fork/split-view, máy mới không neo hoặc neo từ sao lưu cũ, chủ được yêu cầu xác nhận phá hủy (F4/B1/B5) |  |  | — |
| AC-53 | M2 | Ứng dụng bị tắt hoặc mất mạng giữa lúc tải lên space |  |  | — |
| AC-54 | M4 | Provider trả lỗi hạn mức (429/503) hàng loạt |  |  | — |
| AC-55 | M4 | Server/proxy gián đoạn |  |  | — |
| AC-56 | M1 | Máy hết pin hoặc ứng dụng bị tắt khi đang ghi két hoặc nâng cấp dữ liệu cục bộ |  |  | — |
| AC-57 | M3 | Token cloud của chủ bắt đầu lỗi làm mới |  |  | — |
| AC-58 | M4 | Ứng dụng cũ gặp định dạng mới hoặc dưới phiên bản tối thiểu |  |  | — |
| AC-59 | M1 | Sao lưu két bị ngắt giữa chừng |  |  | — |
| AC-60 | M3 | Thành viên tự rời và chọn “xóa các tệp tôi đã thêm” |  |  | — |
| AC-61 | M3 | Chủ khôi phục space sau khi thành viên yêu cầu xóa; có thông báo space đang chờ và đề xuất gửi thủ công cho cựu thành viên (F5/B2) |  |  | — |
| AC-62 | M3 | Yêu cầu xóa gửi từ máy offline; provider lỗi khi hết 24 giờ |  |  | — |
| AC-63 | M2 | Dùng lời mời quá 72 giờ, dùng lần thứ hai, hoặc dùng lời mời cũ sau khi đã tạo lời mời mới |  |  | — |
| AC-64 | M3 | Watermark khi xem ảnh/video |  |  | — |
| AC-65 | M2 | Server hoặc provider cắt bớt, đảo thứ tự, ghép khúc của tệp, hoặc tráo tệp sang space khác |  |  | — |
| AC-66 | M3 | Xóa thành viên rồi chủ thêm tệp mới |  |  | — |
| AC-67 | M2 | Kiểm tra định dạng bọc khóa space và gói ghép cặp |  |  | — |
| AC-68 | M2 | Chia sẻ ảnh có GPS vào space với cài đặt mặc định |  |  | — |
| AC-69 | M1 | Xem ảnh/video, rồi kiểm tra thư mục tạm và log của app |  |  | — |

## Phụ lục B1–B6

Định nghĩa chuẩn ở [cto-decisions-2026-12-20.md](cto-decisions-2026-12-20.md) mục 16, phụ lục traceability B1–B6: B1 xác nhận neo đối chiếu (AC-52), B2 subscription/push token (AC-61), B3 in-flight/slow-stream bound (AC-37), B4 actor status trong giao dịch (AC-37 và mọi enum nhạy cảm), B5 bằng chứng fork/`Frozen` (AC-52), B6 VMK → F3 (FR-13). Phụ lục này chỉ trỏ về định nghĩa CTO, không tạo trạng thái đạt/tick cổng.
