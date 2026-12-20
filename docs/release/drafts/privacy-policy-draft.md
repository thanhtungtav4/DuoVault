# Chính sách riêng tư DuetVault (nháp)

> **NHÁP CHƯA HIỆU LỰC — KHÔNG CÔNG BỐ.** Đây là bản nháp nội bộ, **không phải tư vấn pháp lý** và chưa phải chính sách riêng tư chính thức. Pháp nhân, thị trường, căn cứ pháp lý và mọi nội dung chi tiền/phát hành phải được **Smith duyệt** cùng tư vấn pháp lý trước khi công bố. Nháp này **không tick bất kỳ ô cổng nào** (xem [gates.md](../../process/gates.md) G6). Chỉ mục và điều kiện gỡ nháp: [../README.md](../README.md).

- **Đơn vị vận hành:** [SMITH/PHÁP LÝ CHỐT: pháp nhân vận hành DuetVault, địa chỉ liên hệ]
- **Liên hệ về riêng tư:** [SMITH/PHÁP LÝ CHỐT: email/kênh liên hệ riêng tư]
- **Thị trường và luật áp dụng:** [SMITH/PHÁP LÝ CHỐT: thị trường phát hành, luật bảo vệ dữ liệu áp dụng, tuổi tối thiểu]
- **Ngày hiệu lực/phiên bản:** [SMITH/PHÁP LÝ CHỐT: ngày hiệu lực và số phiên bản khi công bố]

## 1. Cách đọc chính sách này

DuetVault là ứng dụng két ảnh/video cá nhân và space chia sẻ hai người. Nội dung ảnh/video, ảnh thu nhỏ, tên tệp, chú thích và EXIF được mã hóa trên thiết bị trước khi rời máy; máy chủ và nhà cung cấp lưu trữ chỉ nhận bản đã mã hóa (ciphertext) mà họ không có khóa giải mã. Đồng thời, để vận hành tài khoản, quyền truy cập và thông báo, hệ thống vẫn xử lý một số dữ liệu vận hành đọc được (metadata) như email, định danh tài khoản/thiết bị, quan hệ thành viên, thời điểm và kích thước. Chính sách này liệt kê cụ thể từng loại ở mục 3–5 thay vì khẳng định bao trùm về mức độ "không biết" của hệ thống.

Giới hạn cần biết trước khi chia sẻ (spec §4.1): người đã được cấp quyền xem có thể chụp/ghi màn hình hoặc quay bằng máy khác; thu hồi quyền chặn cấp quyền truy cập mới ngay khi máy chủ ghi nhận, nhưng vé đọc đã cấp trước đó còn sống tối đa 90 giây với tối đa 256 MiB byte còn được phục vụ cho mỗi thiết bị/space (tối đa 1,25 GiB/tài khoản), và phiên xem khóa trong tối đa 5 phút. Thu hồi không lấy lại được nội dung hay khóa mà người xem đã sao chép. Chống chụp chỉ hoạt động theo khả năng của hệ điều hành và không ngăn được mọi cách sao chép.

## 2. Dữ liệu trên thiết bị của bạn

Đối chiếu [data-map.md](../../process/data-map.md) mục 1:

- Ảnh/video trong két và bản trong space lưu trên máy dưới dạng ciphertext; bản rõ chỉ tồn tại trong bộ nhớ khi xem/phát, không ghi ra đĩa kể cả tệp tạm.
- Tên tệp, ngày chụp, album, chú thích, EXIF (gồm GPS trong két) được mã hóa bằng khóa siêu dữ liệu riêng. Khi đưa nội dung vào space, GPS được gỡ mặc định; chỉ giữ khi người thêm chủ động chọn.
- Mật khẩu két và khóa khôi phục không được lưu dạng đọc được trên máy hay máy chủ và không gửi lên máy chủ. Mất cả ba đường mở khóa (khóa phần cứng + sinh trắc học, mật khẩu két, khóa khôi phục) thì dữ liệu két không khôi phục được; đăng nhập bằng email/OTP đơn thuần không mở được két.
- Bộ đệm nội dung space đã xem lưu ciphertext, mặc định tối đa 2 GiB/thiết bị, chỉnh/tắt được, xóa theo LRU, sau 7 ngày không xem, hoặc khi mất quyền/đăng xuất/thiết bị bị thu hồi.
- Tệp chờ tải lên nằm trên máy dưới dạng ciphertext; yêu cầu xóa tạo khi ngoại tuyến (offline) là metadata trên máy ở trạng thái chờ gửi, hủy được, và bị xóa sau khi tải lên/xác nhận xong hoặc khi người dùng hủy (data-map mục 1).
- Refresh token sao lưu két (token OAuth của thiết bị) chỉ lưu trong Keychain/Keystore của máy chính; sao lưu đi thẳng từ máy chính lên cloud cá nhân của người dùng, **không qua máy chủ** (kể cả proxy) và token này không gửi lên máy chủ cho việc sao lưu; thu hồi khi ngắt kết nối cloud trên thiết bị.
- Log/báo lỗi trên app chỉ chứa mã lỗi, độ trễ, kích thước đã đệm, phiên bản và ID nội bộ đã lọc; không chứa khóa, token, tên tệp, EXIF, vị trí, email hay ảnh chụp màn hình. Thời hạn lưu log app: [SMITH/PHÁP LÝ CHỐT: thời hạn lưu log app, chốt trước G6].

## 3. Dữ liệu máy chủ xử lý

Đối chiếu data-map mục 3–6. Máy chủ không nhận bản rõ nội dung hay khóa giải mã đọc được, nhưng xử lý các metadata sau:

| Nhóm dữ liệu | Nội dung | Thời hạn chính |
|---|---|---|
| Tài khoản | ID, email, trạng thái, gói, quota/suất | Đóng tài khoản: xem mục 7 |
| Thiết bị | ID, khóa công khai, trạng thái tin cậy, máy chính của két; tối đa 10 thiết bị tin cậy | Thu hồi khi báo mất/đăng xuất/đóng tài khoản |
| Space/thành viên | Quan hệ chia sẻ, vai trò, quyền, chính sách, thời hạn, epoch hiện tại, mã watermark theo space | Theo vòng đời space; recovery hold 24 giờ, trạng thái chờ xóa/giữ tối đa 30 ngày |
| Lời mời | Thẻ/băm của mã mời (không lưu mã rõ), hạn 72 giờ, dùng một lần | Hết hạn/dùng xong thì vô hiệu |
| Khóa đã bọc, manifest | Khóa space đã bọc cho thiết bị; **cấu hình khóa bọc của két và VMK (khóa chủ két) đã bọc** — máy chủ chỉ lưu bản đã bọc và cấu hình bọc, không có VMK dạng đọc được, mật khẩu két hay khóa khôi phục; phần manifest máy chủ thấy gồm ID tệp, kích thước đã đệm, mã băm, epoch, chữ ký thiết bị | Theo vòng đời space/két; neo/checkpoint giữ ≥365 ngày |
| SpaceItem/tham chiếu đối tượng | ID item, người thêm, epoch, phiên bản định dạng, kích thước sau đệm, tham chiếu đối tượng phía provider (file ID/đường dẫn ngẫu nhiên) của bản gốc/bản tối ưu/gói ảnh thu nhỏ; không lưu tên/vị trí dạng đọc được nếu không cần | Theo vòng đời item/space; xóa nền tới khi provider xác nhận |
| Sổ operation/device directive | Metadata sổ thao tác và chỉ thị thiết bị kèm hash-chain/HMAC, tombstone và checkpoint; trần operation 200.000/tài khoản và 200.000/space, device directive 50.000 | Purge hằng ngày chỉ nhật ký/giao thông báo terminal/tombstone hết hạn, không áp operation ledger; tombstone 180 ngày, epoch/checkpoint ≥365 ngày |
| Job/workflow nền | Tác vụ tải lên hai pha, đối soát, xóa nền, chuyển chủ, thông báo, thanh toán: khóa idempotency và trạng thái từng đối tượng | Xóa nền ≤30 ngày; token chỉ-xóa giữ tới khi xóa terminal hoặc quyết định giữ theo pháp lý |
| Chứng cứ tối thiểu khi space Deleted | Chứng cứ tối thiểu dạng HMAC phía tài khoản bị ảnh hưởng, không kèm tên hay ID ổn định tái dùng | Nhật ký xóa cùng space khi Deleted; thời hạn giữ chứng cứ tối thiểu: [SMITH/PHÁP LÝ CHỐT: thời hạn giữ chứng cứ tối thiểu sau Deleted, chốt trước G6] |
| Nhật ký | Sự kiện space/tài khoản (không ghi từng lượt xem, không tên tệp) | Nhật ký space 90 ngày, nhật ký bảo mật 365 ngày, giao thông báo terminal 90 ngày, tombstone 180 ngày |
| Truy cập API/đăng nhập | Địa chỉ IP và thời điểm truy cập API/đăng nhập, gồm IP của yêu cầu OTP dùng cho trần OTP theo IP (≤20 challenge/giờ, độc lập với trần theo email/tài khoản/thiết bị) và chống lạm dụng/điều tra bảo mật; không ghi nội dung két/space | [SMITH/PHÁP LÝ CHỐT: thời hạn lưu IP/thời điểm truy cập API/đăng nhập] |
| Lease/vé truy cập | Vé ≤90 giây, một lần dùng, gắn thiết bị/space/đối tượng; lease/phiên khóa ≤5 phút | Hết hạn theo vé/lease |
| Metadata proxy | Ai đọc đối tượng nào, khi nào, dung lượng bao nhiêu; không lưu thành nhật ký từng lượt xem, log vận hành chỉ dạng gộp hoặc thời hạn ngắn | [SMITH/PHÁP LÝ CHỐT: thời hạn lưu metadata truy cập proxy] |
| Metadata relay chuyển két | Tài khoản, cặp thiết bị, địa chỉ IP, thời điểm, dung lượng, trạng thái phiên chuyển két; không ghi tên tệp hay nội dung | [SMITH/PHÁP LÝ CHỐT: thời hạn lưu metadata relay] |
| OTP/phiên/passkey | Thẻ/băm của mã OTP (10 phút, 5 lần thử), thẻ phiên, credential ID + khóa công khai passkey | OTP hết hạn 10 phút; phiên/passkey thu hồi khi đăng xuất/báo mất/đóng tài khoản; [SMITH/PHÁP LÝ CHỐT: thời hạn giữ credential passkey sau khi thu hồi và thời hạn hết hạn phiên đăng nhập] |
| Push/thông báo | Push token thiết bị; đăng ký thông báo theo space gắn membership | Push token xóa khi đăng xuất/thu hồi/đóng tài khoản/token chết; đăng ký theo space hủy khi rời/bị thu hồi |
| Gói/thanh toán | Trạng thái gói xác minh từ biên nhận App Store/Google Play; không lưu dữ liệu thẻ | [SMITH/PHÁP LÝ CHỐT: thời hạn lưu hồ sơ thanh toán theo pháp lý/thuế] |
| Sao lưu cơ sở dữ liệu máy chủ | Bản sao mã hóa của dữ liệu tài khoản/thành viên/khóa đã bọc/manifest | [SMITH/PHÁP LÝ CHỐT: thời hạn giữ bản sao lưu CSDL]; mục tiêu nội bộ RPO ≤15 phút/RTO ≤4 giờ, không phải cam kết mức dịch vụ |

Token kết nối cloud của chủ space được lưu dạng mã hóa trong thành phần token-broker riêng; chỉ thành phần đó giải mã được bằng khóa trong kho bí mật, không có API xuất token ra ngoài (data-map mục 4). Proxy truyền ciphertext theo luồng, không lưu ciphertext sau phiên truyền; metadata truy cập của proxy và metadata relay (tài khoản/cặp thiết bị/IP/thời điểm/dung lượng/trạng thái) liệt kê ở hai dòng riêng trong bảng trên, thời hạn lưu của từng loại còn là placeholder chờ chốt trong chính các dòng đó. Relay chuyển két chỉ thấy ciphertext của kênh ghép cặp; bản lưu tạm khi chuyển két có TTL 7 ngày và bị xóa khi nhận đủ/hủy/hết hạn/thu hồi.

## 4. Cloud cá nhân và cloud ứng dụng — provider nhìn thấy gì

Đối chiếu data-map mục 2. Hai loại cloud khác nhau:

- **Cloud cá nhân của chủ** (Google Drive/OneDrive cho space; iCloud dự kiến cho sao lưu két — kết luận từng provider ở cổng G1): đối tượng ciphertext có tên ngẫu nhiên và kích thước đã đệm. Provider nhìn thấy tên đối tượng ngẫu nhiên, kích thước sau đệm, thời điểm tải lên/đọc và việc truy cập đến từ máy chủ ứng dụng (hoặc từ thiết bị của chủ với sao lưu két); provider không thấy nội dung, không thấy danh tính thành viên. Provider biết tài khoản của chính chủ và phạm vi quyền OAuth đã cấp (chỉ thư mục/tệp do ứng dụng tạo); thành viên không thấy email/tài khoản cloud của chủ. Chủ có thể tự thu hồi quyền tại provider; khi đó space chuyển trạng thái khóa do mất kết nối cloud.
- **Cloud ứng dụng** (lưu trữ do dịch vụ vận hành, dành cho gói trả phí): provider nhìn thấy tương tự như trên. Nhà cung cấp và vùng lưu trữ: [SMITH/PHÁP LÝ CHỐT: nhà cung cấp/vùng lưu trữ cloud ứng dụng và vùng relay — hiện là đề xuất, chưa chốt]. Thời gian giữ space bị khóa vượt gói trên cloud ứng dụng thuộc O11: [SMITH/PHÁP LÝ CHỐT: bảo trì space bị khóa trên cloud ứng dụng (O11)].

Sao lưu két trên cloud cá nhân giữ tối thiểu 2 bản hoàn chỉnh (cấu hình 2–5, mặc định 2, cộng 1 bản đang ghi); bản pin giữ tối đa 30 ngày tuyệt đối, không gia hạn. Khi đóng tài khoản, người dùng chọn giữ hay xóa bản sao lưu két của mình; một số provider (iCloud) chỉ thiết bị của người dùng mới xóa được.

## 5. Bên nhận phụ

Đối chiếu data-map mục 7–8. Chỉ trường trong danh sách cho phép (allowlist) mới được gửi cho từng bên; ngoài allowlist là không gửi.

| Bên nhận | Dữ liệu nhận | Trạng thái chốt |
|---|---|---|
| Dịch vụ email (OTP, thông báo bảo mật) | Địa chỉ nhận, mã OTP/thông báo theo mẫu cố định, loại sự kiện + ID nội bộ; không tracking/pixel, không ảnh/tên tệp/tên space/tên thành viên | [SMITH/PHÁP LÝ CHỐT: nhà cung cấp email — OCI Email Delivery/Postmark là đề xuất] |
| APNs/FCM | Push token, mã loại thông báo + ID nội bộ; không ảnh/tên tệp/tên space/tên thành viên; push TTL 24 giờ | Theo nền tảng iOS/Android |
| App Store/Google Play | Biên nhận mua hàng phía cửa hàng | Chi tiết chốt trước G6 (O12) |
| Sentry/quan sát lỗi | Mã lỗi, độ trễ, ID nội bộ, phiên bản — đã lọc | [SMITH/PHÁP LÝ CHỐT: có dùng Sentry/OpenTelemetry hay không, nhà cung cấp/vùng/thời hạn giữ — hiện là đề xuất] |
| Grafana Cloud (số đo/log/truy vết) | Số đo và trường log/truy vết trong allowlist; nhãn không chứa định danh người dùng/space nếu chưa đánh giá | [SMITH/PHÁP LÝ CHỐT: có dùng Grafana Cloud hay không, gói/vùng/thời hạn giữ — hiện là đề xuất] |
| Kho bí mật (OCI Vault/KMS) | Khóa giải mã refresh token và bí mật vận hành, tách theo môi trường | [SMITH/PHÁP LÝ CHỐT: kho bí mật production — OCI Vault/KMS là đề xuất cho giai đoạn đầu] |
| Phân tích sản phẩm | Chưa quyết định; nếu dùng bên thứ ba sẽ bổ sung vào chính sách này trước khi bật | [SMITH/PHÁP LÝ CHỐT: có dùng phân tích sản phẩm của bên thứ ba hay không] |

Cựu thành viên (đã rời/bị thu hồi khỏi space) **mặc định không nhận thông báo của space đó**; đăng ký thông báo theo space bị hủy khi rời/bị thu hồi và thông báo đang chờ bị hủy, trừ sự kiện bảo mật của chính tài khoản họ. Ngoại lệ gửi cho cựu thành viên chỉ khi khớp bảng quy tắc đóng đã duyệt hoặc quyết định thủ công ghi nhật ký trước khi gửi, với payload chỉ gồm loại sự kiện + ID một lần không tái dùng; hạn giữ email và căn cứ pháp lý của ngoại lệ: [SMITH/PHÁP LÝ CHỐT: hạn giữ email cựu thành viên và căn cứ pháp lý, chốt ở G6].

## 6. Quota, suất và cách tính dung lượng

Gói miễn phí: dung lượng space 5 GiB = 5.368.709.120 byte ciphertext sau đệm; suất sở hữu (owned) 1 space, suất tham gia (joined) 3 space. Đặt chỗ dung lượng tính ngay vào quota với TTL 24 giờ; mỗi thành viên không phải chủ đóng góp tối đa 25% quota của space. Két cá nhân, sao lưu két và dữ liệu chuyển két không tính vào quota space. Giá và hạn mức gói trả phí: [SMITH/PHÁP LÝ CHỐT: giá/gói trả phí O11–O12]. Vượt quota/suất không tự xóa dữ liệu; hệ thống chặn ghi/tạo thêm và giữ dữ liệu tới khi người dùng xử lý.

## 7. Xóa, đóng tài khoản và thời hạn giữ

- Xóa nội dung/space: xóa ngay hoặc giữ recovery hold 24 giờ rồi xóa nền tới khi provider xác nhận; trạng thái chờ xóa/giữ tối đa 30 ngày kèm đường thoát kiểm toán. Chỉ tuyên bố đã xóa khi provider xác nhận từng mục; phần chưa xác nhận được nêu rõ. Xóa trong phạm vi hệ thống kiểm soát không đồng nghĩa xóa khỏi bản sao người khác đã giữ, sao lưu trên cloud cá nhân do người dùng tự quản, hay mọi dấu vết vật lý trên bộ nhớ flash.
- Đóng tài khoản: tài khoản đóng ngay khi xác nhận và **không mở lại được**; phiên/thiết bị/push bị thu hồi, thông báo/lời mời đang chờ bị hủy theo ID tài khoản. Xóa nền hoàn tất trong tối đa 30 ngày; token chỉ-xóa được giữ dạng mã hóa tới khi xóa terminal hoặc có quyết định giữ theo pháp lý. Space đang chờ chuyển chủ **vì chủ đóng tài khoản** giữ trạng thái chỉ xem tối đa 7 ngày, hết hạn thì xóa; chuyển chủ tự nguyện khi chủ còn tài khoản thì space vẫn Active, dùng bình thường và chủ hủy được, không có hạn 7 ngày. Email bị cách ly 30 ngày và chỉ được thả khi đồng thời hết cách ly và xóa đã terminal; đăng ký lại sau đó là tài khoản hoàn toàn mới.
- Nhật ký: space 90 ngày (chủ xem 90 ngày; thành viên hiện tại chỉ từ lúc tham gia lần hiện tại; cựu thành viên không xem), bảo mật 365 ngày, giao thông báo terminal 90 ngày, tombstone 180 ngày, epoch/checkpoint ≥365 ngày. Retention theo luật nếu khác: [SMITH/PHÁP LÝ CHỐT: retention pháp lý và căn cứ xử lý từng nhóm dữ liệu].

## 8. Quyền của người dùng và thay đổi chính sách

[SMITH/PHÁP LÝ CHỐT: quyền truy cập/chỉnh sửa/xóa/xuất dữ liệu, cách thực hiện, thời hạn phản hồi, cơ chế khiếu nại theo thị trường phát hành]. Lưu ý kỹ thuật cần phản ánh trung thực khi chốt: hệ thống không đọc được nội dung két/space nên không xuất được bản rõ thay người dùng; xuất dữ liệu thực hiện trên thiết bị đã mở khóa.

[SMITH/PHÁP LÝ CHỐT: cách thông báo thay đổi chính sách, thời điểm áp dụng, xử lý khi người dùng không đồng ý].

## 9. Nguồn đối chiếu của nháp

[Spec 1.20](../../../spec/spec-ung-dung-ket-anh-video.md) §4, §9–§11, §14.2; [quyết định CTO 20/12/2026](../../process/cto-decisions-2026-12-20.md); [data-map.md](../../process/data-map.md) mục 1–9 (mục 9 liệt kê điểm chưa chốt phải đóng trước khi công bố); [threat-model.md](../../process/threat-model.md). Danh mục metadata thực tế, thời hạn lưu và bên nhận cuối cùng phải chốt và khớp bản công bố trước G6 (spec §4.2).
