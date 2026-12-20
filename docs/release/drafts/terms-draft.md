# Điều khoản sử dụng DuetVault (nháp)

> **NHÁP CHƯA HIỆU LỰC — KHÔNG CÔNG BỐ.** Đây là bản nháp nội bộ, **không phải tư vấn pháp lý** và chưa phải điều khoản chính thức. Pháp nhân, thị trường, giá/gói, hoàn tiền, trách nhiệm pháp lý và mọi nội dung chi tiền/phát hành phải được **Smith duyệt** cùng tư vấn pháp lý trước khi công bố. Nháp này **không tick bất kỳ ô cổng nào** (xem [gates.md](../../process/gates.md) G6). Chỉ mục và điều kiện gỡ nháp: [../README.md](../README.md).

- **Đơn vị cung cấp:** [SMITH/PHÁP LÝ CHỐT: pháp nhân vận hành DuetVault, địa chỉ liên hệ]
- **Thị trường/luật áp dụng:** [SMITH/PHÁP LÝ CHỐT: thị trường phát hành, luật áp dụng, cơ chế giải quyết tranh chấp, tuổi tối thiểu]
- **Ngày hiệu lực/phiên bản:** [SMITH/PHÁP LÝ CHỐT: ngày hiệu lực và số phiên bản khi công bố]

## 1. Dịch vụ

DuetVault cung cấp két ảnh/video cá nhân trên một máy chính và space chia sẻ cho hai tài khoản, với nội dung mã hóa trên thiết bị trước khi tải lên. Máy chủ xử lý metadata vận hành (tài khoản, thiết bị, quan hệ thành viên, thời điểm, kích thước, trạng thái quyền) nhưng không nhận bản rõ nội dung hay khóa giải mã đọc được. Chi tiết dữ liệu: [nháp chính sách riêng tư](privacy-policy-draft.md).

Giới hạn bảo vệ là một phần của dịch vụ và người dùng cần hiểu trước khi chia sẻ:

- Người đã được cấp quyền xem có thể chụp/ghi màn hình, quay bằng máy khác hoặc sao chép nội dung/khóa đã nhận; chống chụp chỉ theo khả năng hệ điều hành và không ngăn được mọi cách sao chép.
- Thu hồi quyền chặn cấp quyền truy cập mới ngay khi máy chủ ghi nhận; vé đọc đã cấp còn sống tối đa 90 giây, byte còn phục vụ tối đa 256 MiB/thiết bị/space (tối đa 1,25 GiB/tài khoản), phiên xem khóa trong tối đa 5 phút. Thu hồi không lấy lại được nội dung đã sao chép; xoay khóa bảo vệ nội dung thêm sau thu hồi.
- Thiết bị đã mở khóa bị chiếm quyền, mã độc có quyền cao, hoặc mật khẩu két yếu nằm ngoài khả năng bảo vệ của mã hóa.
- Mất cả ba đường mở khóa (khóa phần cứng + sinh trắc học, mật khẩu két, khóa khôi phục) thì dữ liệu két không khôi phục được. Email/OTP và passkey chỉ xác thực tài khoản, không mở được két thay mật khẩu két/khóa khôi phục. Hỗ trợ không thể khôi phục dữ liệu trong trường hợp này và không bao giờ yêu cầu mật khẩu két, khóa khôi phục hay mã OTP của người dùng.

## 2. Tài khoản, thiết bị và trách nhiệm người dùng

- Người dùng chịu trách nhiệm bảo vệ email, thiết bị, mật khẩu két và khóa khôi phục của mình; cất khóa khôi phục độc lập, không tải bản không bảo vệ lên cloud.
- Tối đa 10 thiết bị tin cậy/tài khoản; thêm thiết bị chỉ qua máy chính phê duyệt kèm xác thực lại hoặc đường khôi phục. Két chỉ nằm trên một máy chính; chuyển máy chính theo quy trình ghép cặp của ứng dụng.
- Thao tác nhạy cảm yêu cầu xác thực lại (reauth) theo ma trận thiết bị/phương thức, OTP đơn thuần không đủ cho bất kỳ thao tác nào trong nhóm này:
  - **Phần lớn thao tác chỉ trên máy chính + reauth:** xóa tài khoản/space/tệp, thu hồi thành viên, đổi cấu hình space, chuyển chủ, ngắt/kết nối cloud, chuyển két, tắt sao lưu, thêm thiết bị, đổi đích sao lưu.
  - **Xuất két (`ExportVault`):** chỉ máy chính + mật khẩu két; sinh trắc học đơn thuần không đủ.
  - **Đổi email (`ChangeEmail`) khi còn email cũ:** chỉ máy chính + reauth + mã OTP ở cả hai phía (email cũ và email mới); mất máy chính thì đi đường khôi phục, mất email cũ thì theo quy trình chờ đổi email trong ứng dụng.
  - **Thu hồi thiết bị (`RevokeDevice`):** thực hiện được từ mọi thiết bị tin cậy + reauth (không bắt buộc máy chính), để người dùng khóa máy mất từ thiết bị còn lại.
- Người dùng chỉ chia sẻ nội dung mình có quyền chia sẻ và chịu trách nhiệm về nội dung mình đưa vào két/space. [SMITH/PHÁP LÝ CHỐT: cam kết nội dung, nội dung bị cấm, cơ chế chặn/báo cáo và xử lý vi phạm theo thị trường phát hành]. Vì nội dung được mã hóa đầu cuối, dịch vụ không đọc được nội dung két/space và **không hứa quét, kiểm duyệt hay phát hiện nội dung** trong két/space; biện pháp xử lý (nếu có) chỉ dựa trên báo cáo, metadata vận hành và quy định pháp lý đã chốt ở placeholder trên.

## 3. Gói, quota và suất

- Gói miễn phí: dung lượng space 5 GiB = 5.368.709.120 byte ciphertext sau đệm (gồm bản gốc, bản tối ưu, ảnh thu nhỏ và phần thành viên thêm); suất sở hữu (owned) 1 space, suất tham gia (joined) 3 space. Đặt chỗ dung lượng tính ngay, TTL 24 giờ; thành viên không phải chủ đóng góp tối đa 25% quota của space. Két cá nhân, sao lưu két, dữ liệu chuyển két không tính vào quota space.
- Cloud ứng dụng chỉ dành cho gói trả phí. Giá, hạn mức, tính năng trả phí, bảo trì space bị khóa vượt gói trên cloud ứng dụng (O11), hoàn tiền và thuế theo khu vực (O12): [SMITH/PHÁP LÝ CHỐT: giá/gói/hoàn tiền/thuế O11–O12]. Nháp này không nêu bất kỳ mức giá, chính sách hoàn tiền hay cam kết mức dịch vụ nào.
- Vượt quota/suất: dịch vụ không tự xóa dữ liệu; chặn thao tác làm tăng dung lượng/suất, vẫn cho xem/xóa/xuất của mình. Space vượt suất bị khóa xử lý trong 7 ngày và tiếp tục khóa, giữ nguyên dữ liệu, tới khi người dùng xử lý (nâng gói, rời, chuyển chủ hoặc xóa theo lựa chọn của họ).
- Thuê bao mua qua App Store/Google Play do cửa hàng quản lý thanh toán và gia hạn. **Đóng tài khoản DuetVault không tự hủy thuê bao phía cửa hàng và không hứa hoàn tiền**; người dùng cần tự quản lý/hủy thuê bao trong tài khoản cửa hàng của mình. [SMITH/PHÁP LÝ CHỐT: nội dung cảnh báo thuê bao hiển thị khi đóng tài khoản và chính sách hoàn tiền cuối cùng].

## 4. Cloud cá nhân, sao lưu và tính khả dụng

- Khi dùng cloud cá nhân (Google Drive/OneDrive cho space, iCloud dự kiến cho sao lưu két), dung lượng và điều khoản của provider đó thuộc tài khoản của chủ; chủ tự thu hồi quyền tại provider được, khi đó space khóa do mất kết nối cloud. Chủ xóa tệp trực tiếp trên cloud thì hệ thống đánh dấu thiếu tệp khi đối soát.
- Sao lưu két giữ tối thiểu 2 bản hoàn chỉnh (cấu hình 2–5, mặc định 2, cộng 1 bản đang ghi); kiểm tra hằng ngày khi có Wi-Fi và đang sạc, không hứa chạy nền đúng giờ do giới hạn hệ điều hành.
- Két vẫn dùng ngoại tuyến khi máy chủ gián đoạn; space cần máy chủ/provider để cấp quyền truy cập mới. Mục tiêu nội bộ sao lưu máy chủ RPO ≤15 phút/RTO ≤4 giờ là mục tiêu vận hành để diễn tập, **không phải cam kết mức dịch vụ (SLA)** và không tạo quyền bồi thường. [SMITH/PHÁP LÝ CHỐT: có cam kết khả dụng/SLA công khai hay không, điều kiện bảo trì và thông báo gián đoạn].

## 5. Xóa, chuyển chủ và đóng tài khoản

- Xóa nội dung/space: xóa ngay hoặc recovery hold 24 giờ rồi xóa nền tới khi provider xác nhận; trạng thái chờ xóa/giữ tối đa 30 ngày kèm đường thoát kiểm toán; chưa có xác nhận của provider thì không tuyên bố đã xóa. Xóa áp dụng trong phạm vi hệ thống kiểm soát; không hứa xóa khỏi bản sao người khác đã giữ hay sao lưu trên cloud cá nhân do người dùng tự quản.
- Chuyển chủ có hai trường hợp khác nhau:
  - **Tự nguyện khi chủ còn tài khoản:** space vẫn ở trạng thái Active và dùng bình thường trong lúc chờ; yêu cầu chuyển chờ tới khi thành viên kết nối cloud phù hợp rồi mới chép dữ liệu, chủ cũ vẫn là chủ và **hủy yêu cầu được bất cứ lúc nào**; trường hợp này **không có hạn 7 ngày**, không bị đưa vào trạng thái chỉ xem và không bị xóa vì chờ lâu.
  - **Khi chủ đóng tài khoản:** space đang chờ chuyển chủ vào trạng thái chỉ xem (không thêm/xóa nội dung, không đổi cấu hình) tối đa **7 ngày** để thành viên kết nối cloud; hết hạn mà chưa hoàn tất thì space bị xóa theo quy trình đã công bố trên màn hình xác nhận đóng tài khoản, không có thời gian khôi phục (recovery hold). Hạn 7 ngày, trạng thái chỉ xem và việc xóa khi hết hạn **chỉ áp dụng cho trường hợp chủ đóng tài khoản này**.
- Đóng tài khoản: đóng ngay khi xác nhận, **không mở lại được**; thu hồi phiên/thiết bị/push, hủy thông báo/lời mời đang chờ; xóa nền tối đa 30 ngày; email cách ly 30 ngày, chỉ thả khi hết cách ly và xóa đã terminal; đăng ký lại là tài khoản mới hoàn toàn. Người dùng chọn giữ hay xóa sao lưu két trên cloud cá nhân của mình (một số provider chỉ thiết bị của người dùng xóa được).
- Nhật ký và thời hạn giữ: nhật ký space 90 ngày, bảo mật 365 ngày, giao thông báo terminal 90 ngày, tombstone 180 ngày, checkpoint ≥365 ngày. Cựu thành viên mặc định không nhận thông báo space và không xem nhật ký space.

## 6. Tạm khóa, chấm dứt và thay đổi điều khoản

[SMITH/PHÁP LÝ CHỐT: điều kiện tạm khóa/chấm dứt tài khoản do vi phạm, quy trình thông báo/khiếu nại, hệ quả lên dữ liệu và thời hạn xuất dữ liệu trước chấm dứt]. Lưu ý kỹ thuật: trạng thái Locked/Frozen vì nghi lộ khóa hoặc bằng chứng fork là biện pháp bảo vệ dữ liệu, không phải hình phạt; điều kiện mở lại theo quy trình xác minh trong ứng dụng.

[SMITH/PHÁP LÝ CHỐT: cách thông báo thay đổi điều khoản/giá, thời điểm áp dụng, quyền chấm dứt khi không đồng ý].

## 7. Trách nhiệm và giới hạn

[SMITH/PHÁP LÝ CHỐT: giới hạn trách nhiệm, loại trừ bảo đảm, bồi thường, bất khả kháng theo luật áp dụng]. Nội dung chốt phải nhất quán với giới hạn kỹ thuật ở mục 1 và 4: không hứa ngăn mọi sao chép, không hứa khôi phục khi mất mọi đường mở khóa, không hứa mức khả dụng ngoài nội dung Smith/pháp lý duyệt.

## 8. Nguồn đối chiếu của nháp

[Spec 1.20](../../../spec/spec-ung-dung-ket-anh-video.md) §4, §9–§12; [quyết định CTO 20/12/2026](../../process/cto-decisions-2026-12-20.md) mục 3, 9, 12, 15 (O11/O12 và pháp lý thuộc Smith); [data-map.md](../../process/data-map.md); [threat-model.md](../../process/threat-model.md).
