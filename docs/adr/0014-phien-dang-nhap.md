# ADR-0014: Phiên đăng nhập email OTP dùng token mờ, mức OTP-only, không tin thiết bị do máy khách khai

- **Trạng thái:** Đề xuất (chờ chủ dự án quyết các câu Q1–Q12; phần pepper/thẻ/entropy chỉ chốt được ở G2)
- **Ngày:** 2026-12-25
- **Liên quan:** spec §4.4, FR-01, FR-02, AC-02, AC-28, AC-51; [CTO-AUTH-01, CTO-EMAIL-01, D11](../process/cto-decisions-2026-12-20.md); TM-004; B-S3; ADR-0003, 0004, 0006, 0008, 0009; cách làm ở [design note lát dọc đăng nhập](../design-notes/login-vertical-slice.md)

## Bối cảnh

Cần lát đầu tiên chạy thật từ app tới PostgreSQL: nhập email → mã OTP → phiên → một request đã xác thực → đăng xuất. Hiện trạng đã kiểm trong repo:

- Logic OTP/đăng nhập/phiên/đăng xuất chỉ chạy trong bộ nhớ ở `backend/app/src`; HTTP chỉ có `GET /v1/health`.
- Schema có `account_otp_defences` (0022), nhưng **không** có bảng phiên, bảng thẻ mã OTP, bảng bộ đếm tần suất, hay bảng nối địa chỉ email với danh tính. `account_email_changes.current_identity_id` (0012) chỉ là UUID mờ; chú thích của 0012 ghi rõ chưa bảng nào sở hữu danh tính đó.
- `AuthenticatedScope` không có **mức phiên**: phiên OTP và phiên thiết bị tin cậy hiện trông giống hệt nhau.
- Code CSDL, HTTP, mail và mạng di động đều chưa có; chưa có crate băm hay CSDL nào trong workspace.

ADR này không đặt số chính sách mới. Chỗ thiếu số được liệt kê thành câu hỏi.

## Quyết định (đề xuất)

“Đã khóa” nghĩa là quyết định CTO/tài liệu bắt buộc đã định, ADR chỉ áp dụng.

### 1. Dạng thông tin xác thực phiên

| Phương án | Nhận xét |
|---|---|
| **A. Token mờ 256 bit ngẫu nhiên, server chỉ lưu thẻ HMAC (đề xuất)** | Thu hồi có hiệu lực ngay ở request kế tiếp; lộ CSDL không dùng lại được phiên; mỗi request tốn một lần đọc CSDL |
| B. Token ký (JWT/PASETO) | Không cần đọc CSDL, nhưng muốn thu hồi ngay vẫn phải đọc; kéo quyết định thuật toán ký lên trước G1/G2 |
| C. Cookie `__Host-` cho cả app native | Theo sát chữ của D11, nhưng thêm kho cookie và CSRF mà app native không cần |

App native gửi `Authorization: Bearer <token>`; server **không** phát `Set-Cookie`. Quy tắc `__Host-`, `Secure`, `Path=/`, cấm `Domain` (D11; security-rules §5.12) chỉ có nghĩa với trình duyệt và giữ nguyên cho máy khách web nếu có. App native giữ cùng ý định bằng cách: chỉ gửi token tới đúng một host API theo môi trường, chỉ qua TLS (trừ dev cục bộ), không theo chuyển hướng, không đặt token trong URL.

**Đã khóa:** lưu thẻ, không lưu token rõ (data-map mục 3, dòng session). **Chưa khóa:** D11 không nói app native có dùng cookie không; cần xác nhận (Q2).

### 2. Nơi giữ token trên máy

- **iOS:** Keychain, `WhenUnlockedThisDeviceOnly`, không đồng bộ iCloud. Keychain còn lại sau khi gỡ app, nên lần chạy đầu sau cài phải xóa mục cũ.
- **Android:** khóa AES không xuất được trong Android Keystore bọc token; bản đã bọc nằm trong bộ nhớ riêng của app, loại khỏi sao lưu (`allowBackup=false` đã có).
- Token không vào log, UserDefaults/SharedPreferences dạng rõ, hay báo lỗi.

Không yêu cầu sinh trắc cho token OTP-only: nó không mở được két. Chưa quy tắc nào khóa chi tiết này.

### 3. Thời hạn, xoay, thu hồi

- Một token, một hạn tuyệt đối theo giờ server, không gia hạn khi dùng. Hết hạn thì đăng nhập lại.
- Chưa làm refresh token. Xoay refresh và phát hiện dùng lại (điểm mở ở data-map) đi cùng phiên ký khóa thiết bị sau này.
- Thu hồi trong lát này: đăng xuất đúng phiên đang trình. Bảng phải ghi được lý do thu hồi khác để lát sau nối: thu hồi thiết bị, khóa/đóng tài khoản, đổi email.
- Phiên ghi `email_identity_id`, vì CTO-EMAIL-01 (“Sau khi đổi xong”) bắt buộc thu hồi phiên gắn email cũ.

**Thiếu số:** tuổi phiên và trần phiên mỗi tài khoản **không có** trong CTO doc; code hiện từ chối tự đặt. Cấm mượn `MAX_SESSION_SECS` vì đó là phiên xem nội dung. Cấu hình bắt buộc phải khai; thiếu thì server không khởi động (Q3).

### 4. Gắn thiết bị và giới hạn của phiên OTP-only

Kẻ chiếm email có thể đăng nhập OTP rồi khai `device_id` của máy chính nạn nhân. Nếu server tin giá trị đó, phiên sẽ gắn vào một thiết bị tin cậy. Vì vậy:

- Server **tự cấp `device_id` mới** cho mỗi lần đăng nhập OTP. Request không có trường `device_id`. Máy khách chỉ gửi `installation_id` ngẫu nhiên để đếm tần suất; nó không chứng minh gì.
- Phiên mang mức đóng, lát này chỉ có `otp_only`. `AuthenticatedScope` thêm mức; mọi thao tác hiện có phải từ chối `otp_only` cho tới khi được cho phép từng cái.
- Danh sách **cho phép** trong lát này: xem tình trạng phiên của chính mình và đăng xuất. Mọi thứ khác bị từ chối, gồm: metadata space, nhật ký, thiết bị, cấp khóa, vé/lease, thao tác nhạy cảm.

**Đã khóa:** OTP không đủ cho thao tác nhạy cảm/cấp khóa (CTO-AUTH-01 “Reauth”); OTP-only không xem nhật ký (CTO-LOG-01); OTP không thêm thiết bị (CTO-DEVICE-01). **Chưa khóa:** định nghĩa đầy đủ “mức thấp” (TM-004). Đề xuất trên chỉ là mức tối thiểu cho lát này, không phải định nghĩa cuối (Q4).

### 5. Lưu danh tính email

| Phương án | Nhận xét |
|---|---|
| **A. Chỉ lưu thẻ HMAC của email đã chuẩn hóa (đề xuất cho lát này)** | Đăng nhập chỉ cần tra và gửi mã tới địa chỉ vừa nhập, nên chưa cần đọc lại email. Xoay khóa thẻ phải chờ người dùng đăng nhập lại |
| B. Thẻ + email mã hóa ở cột riêng | Cần khi gửi thông báo bảo mật; thêm khóa và thuật toán trước G2 |
| C. Email rõ, chỉ mục duy nhất | Đơn giản nhất; lộ CSDL là lộ toàn bộ danh sách email |

Bảng nối `identity_id` với thẻ. Tài khoản tìm qua `account_email_changes.current_identity_id` sẵn có, nên không có hai nơi cùng nói “email hiện tại là gì”, và email cũ tự hết đăng nhập được sau khi đổi.

Chuẩn hóa đề xuất: bỏ khoảng trắng đầu/cuối; chỉ nhận phần trước `@` là ASCII; đổi cả địa chỉ sang chữ thường; tên miền đưa về dạng IDNA; **không** bỏ dấu chấm hay phần `+tag`. Mã gửi tới dạng đã chuẩn hóa. Đổi quy tắc sau khi có tài khoản thật sẽ khó, nên phải chốt trước PR schema (Q5). Lát thông báo bảo mật sẽ buộc chọn B hoặc C.

### 6. Pepper và mã OTP trước G2

- Thẻ OTP, token, email và khóa bộ đếm dùng HMAC-SHA-256 từ thư viện, mỗi mục đích một khóa riêng, kèm phiên bản khóa. So sánh thẻ bằng hàm thời gian hằng.
- Khóa nằm ngoài CSDL, ngoài repo. Dev: mở rộng `infra/scripts/dev.sh` để sinh ngẫu nhiên vào `.env` (đã bị Git bỏ qua; script hiện chỉ nhận đúng một biến). Thiếu khóa, khóa ngắn, hoặc trùng nhau thì server không khởi động.
- Mọi thẻ tạo trước G2 là **dùng rồi bỏ**: khi G2 chốt, xóa phiên/challenge, tạo lại dữ liệu giả, không viết đường chuyển đổi.
- Mã 6 chữ số chỉ xuất hiện ở mockup (màn đăng ký), không ở CTO doc hay spec. Dùng tạm cho dữ liệu giả; G2 quyết. Số cần đưa vào G2: trần đã chốt cho đoán bền vững 25 lần/giờ/tài khoản, với 6 chữ số là khoảng **0,06% mỗi ngày, gần 20% mỗi năm** cho một tài khoản bị nhắm liên tục.

**Đã khóa:** pepper ngoài CSDL và so sánh hằng thời gian là yêu cầu B-S3, chốt ở G2. **Vướng:** security-rules §1.3 cấm backend gọi crate mật mã trực tiếp, trong khi `core` chưa có hàm HMAC (Q6).

### 7. Giới hạn tần suất bền vững

Lưu trên PostgreSQL, một hàng mỗi (trục, khóa) chứa các mốc còn trong cửa sổ, cập nhật dưới khóa hàng. Cách này sống qua khởi động lại và dùng chung giữa nhiều instance. **Đã khóa:** không Redis giai đoạn này (ADR-0004); phát hành OTP ≤5/giờ theo email, thiết bị, tài khoản và ≤20/giờ theo IP (CTO-AUTH-01 “OTP”). Lần đếm commit **trước** và không hoàn lại khi bước sau lỗi, giữ đúng hợp đồng hiện có.

**Khoảng trống:** CTO doc nói trần đăng nhập 20/60 **không** đếm lần kiểm mã OTP, còn security-rules §5.13 đòi mọi endpoint không cần xác thực phải có rate limit. Kết quả là đường kiểm mã chưa có trần theo nguồn (Q7).

### 8. Dò email và thời gian phản hồi

- Xin mã luôn trả cùng một `202`, cùng cấu trúc và hạn, dù email có tài khoản, không có, bị chạm trần hay gửi mail lỗi.
- Mail gửi **sau** khi đã trả lời, để thời gian SMTP không lộ kết quả.
- Email lạ vẫn đi qua bộ đếm và ghi một hàng giả cùng kích thước. Đo phân bố thời gian hai nhánh; không tuyên bố “thời gian hằng”.
- Kiểm mã sai, hết hạn, mã lạ, bị chạm trần: cùng `otp.not_available`.

**Đã khóa:** spec §4.4 và security-rules §5.13. **Còn lại, chấp nhận:** kẻ biết email nạn nhân có thể dùng hết 5 mã/giờ và làm nạn nhân không xin được mã. Trần đó do CTO chốt; ADR không đổi.

### 9. Gửi mail

- **Dev:** chỉ Mailpit, qua mạng Docker riêng chỉ có `app` và `mailpit`.
- **Staging:** mặc định không gửi. Lát này **không** viết bộ gửi staging; dùng sink cục bộ cho tới khi có allowlist đủ người duyệt, hạn, trần số địa chỉ, tiêu đề `[STAGING]` và nhà cung cấp giới hạn được From/người nhận (**đã khóa** ở D11/H8/F8).
- **Production:** không có bộ gửi; môi trường `production` từ chối khởi động.
- Mã OTP không ghi vào outbox, vì outbox sẽ lưu mã rõ. App gửi từ bộ nhớ sau commit; tiến trình chết giữa chừng thì mất thư và người dùng xin lại sau 60 giây.

## Câu hỏi chủ dự án cần quyết

| # | Câu hỏi | Đề xuất | Chặn |
|---|---|---|---|
| Q1 | Cho làm trước G0/G1/G2 bằng dữ liệu giả, theo Axum + sqlx? | Có cho dev cục bộ, ghi chấp nhận rủi ro; không coi là kết luận S11 | Tất cả |
| Q2 | App native dùng bearer, cookie chỉ cho web? | Có | Phiên, HTTP |
| Q3 | Tuổi phiên OTP-only, trần phiên mỗi tài khoản? | CTO cấp số; ưu tiên ngắn | Chạy phiên |
| Q4 | OTP-only chỉ xem tình trạng phiên và đăng xuất? | Có cho lát này | Phiên, HTTP |
| Q5 | Chỉ lưu thẻ email; quy tắc chuẩn hóa ở mục 5? | Có | Schema email |
| Q6 | HMAC đặt ở đâu? | Hàm hẹp trong `core`, tách khỏi binding di động | Mọi thẻ |
| Q7 | Trần theo nguồn cho kiểm mã OTP? | Đếm chung hạng mục đăng nhập 20/60, sửa dòng CTO | Mở route |
| Q8 | Chấp nhận PR schema vượt 400 dòng, hay dùng mẫu migration gọn? | Mẫu gọn cho bảng tạm | PR schema |
| Q9 | Làm app iOS/Android ngay hay chờ S8/S9? | Backend trước, app sau khi S8 đạt | PR di động |
| Q10 | Gộp IPv6 theo tiền tố nào? | CTO cấp số; dev IPv4 chưa cần | Staging |
| Q11 | Đăng nhập máy lạ có gửi cảnh báo không? | Có, ở lát sau, trước người thử ngoài đội | Staging nhiều người |
| Q12 | Giữ hàng phiên/yêu cầu đã hết hạn bao lâu? | CTO cấp số; dev xóa thủ công | Staging |

## Phương án đã cân nhắc

Ngoài bảng ở mục 1 và 5:

- **Chờ khóa thiết bị rồi mới làm phiên:** đúng security-rules §5.1 hơn, nhưng dời toàn bộ đường HTTP–CSDL sau ADR G1/G2. Đề xuất làm phiên yếu nhưng gần như không có quyền.
- **Làm tạo tài khoản cùng lúc:** genesis cần nghi thức két và khóa thiết bị, và CTO-AUTH-01 (“Rate-limit genesis”) đang chặn mở HTTP. Lát này dùng tài khoản giả đã tạo sẵn.

## Hệ quả

- Có một đường thật để kiểm kết nối, giao dịch, thu hồi và chống dò trước khi thêm quyền.
- Người dùng đăng nhập xong gần như chưa làm được gì; đây là bằng chứng kỹ thuật, chưa phải tính năng phát hành.
- Phiên chưa ký bằng khóa thiết bị, nên token bị lấy cắp dùng được tới khi hết hạn hoặc bị thu hồi. Chấp nhận được chỉ vì mức `otp_only` không có quyền và dữ liệu là giả.
- Đi trước G0 (chưa ký), G1 (S8, S9, S11, staging) và G2 (B-S3). Không tick ô cổng nào và không nâng AC.
- Xem lại khi: ADR khóa thiết bị/B-S2 chốt, S11 chọn framework, G2 chốt B-S3, có máy khách web, hoặc cần gửi mail bảo mật.
