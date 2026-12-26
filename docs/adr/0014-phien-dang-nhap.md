# ADR-0014: Phiên đăng nhập email OTP dùng token mờ, mức OTP-only, không tin thiết bị do máy khách khai

- **Trạng thái:** Chấp nhận có điều kiện (chủ dự án, 25/12/2026) — chỉ cho dev cục bộ với dữ liệu giả; điều kiện phải viết ADR thay thế ở mục Hệ quả, câu còn mở ở mục Quyết định của chủ dự án
- **Ngày:** 2026-12-25
- **Liên quan:** spec §4.4, FR-01, FR-02, AC-02, AC-28, AC-51; [CTO-AUTH-01, CTO-EMAIL-01, D11](../process/cto-decisions-2026-12-20.md); TM-004; B-S3; ADR-0003, 0004, 0006, 0008, 0009; cách làm ở [design note lát dọc đăng nhập](../design-notes/login-vertical-slice.md)

## Bối cảnh

Cần lát đầu tiên chạy thật từ app tới PostgreSQL: nhập email → mã OTP → phiên → một request đã xác thực → đăng xuất. Hiện trạng đã kiểm trong repo:

- Logic OTP/đăng nhập/phiên/đăng xuất chỉ chạy trong bộ nhớ ở `backend/app/src`; HTTP chỉ có `GET /v1/health` và `GET /v1/ready`.
- Schema có `account_otp_defences` (0022), nhưng **không** có bảng phiên, bảng thẻ mã OTP, bảng bộ đếm tần suất, hay bảng nối địa chỉ email với danh tính. `account_email_changes.current_identity_id` (0012) chỉ là UUID mờ; chú thích của 0012 ghi rõ chưa bảng nào sở hữu danh tính đó.
- `AuthenticatedScope` không có **mức phiên**: phiên OTP và phiên thiết bị tin cậy hiện trông giống hệt nhau.
- App đã nối PostgreSQL bằng role ít quyền `duetvault_app` qua `backend/postgres` (sqlx, PR #23, #24). Chưa có route nghiệp vụ, code gửi mail, mạng di động hay crate băm trong workspace.

Số chính sách mới duy nhất do ADR này ghi là tuổi phiên và trần phiên ở mục 3, theo quyết định của chủ dự án. Chỗ còn thiếu số nằm trong bảng câu còn mở.

## Quyết định

“Đã khóa” nghĩa là quyết định CTO/tài liệu bắt buộc đã định, ADR chỉ áp dụng. “Chủ dự án duyệt” nghĩa là quyết định ngày 25/12/2026, chưa có trong CTO doc.

### 1. Dạng thông tin xác thực phiên

| Phương án | Nhận xét |
|---|---|
| **A. Token mờ 256 bit ngẫu nhiên, server chỉ lưu thẻ HMAC (chọn)** | Thu hồi có hiệu lực ngay ở request kế tiếp; lộ CSDL không dùng lại được phiên; mỗi request tốn một lần đọc CSDL |
| B. Token ký (JWT/PASETO) | Không cần đọc CSDL, nhưng muốn thu hồi ngay vẫn phải đọc; kéo quyết định thuật toán ký lên trước G1/G2 |
| C. Cookie `__Host-` cho cả app native | Theo sát chữ của D11, nhưng thêm kho cookie và CSRF mà app native không cần |

App native gửi `Authorization: Bearer <token>`; server **không** phát `Set-Cookie`. Quy tắc `__Host-`, `Secure`, `Path=/`, cấm `Domain` (D11; security-rules §5.12) chỉ có nghĩa với trình duyệt và giữ nguyên cho máy khách web nếu có. App native giữ cùng ý định bằng cách: chỉ gửi token tới đúng một host API theo môi trường, chỉ qua TLS (trừ dev cục bộ), không theo chuyển hướng, không đặt token trong URL.

**Đã khóa:** lưu thẻ, không lưu token rõ (data-map mục 3, dòng session). **Chủ dự án duyệt (Q2):** app native dùng header `Authorization`, không dùng cookie; D11 không nói rõ điểm này.

### 2. Nơi giữ token trên máy

- **iOS:** Keychain, `WhenUnlockedThisDeviceOnly`, không đồng bộ iCloud. Keychain còn lại sau khi gỡ app, nên lần chạy đầu sau cài phải xóa mục cũ.
- **Android:** khóa AES không xuất được trong Android Keystore bọc token; bản đã bọc nằm trong bộ nhớ riêng của app, loại khỏi sao lưu (`allowBackup=false` đã có).
- Token không vào log, UserDefaults/SharedPreferences dạng rõ, hay báo lỗi.

Không yêu cầu sinh trắc cho token OTP-only: nó không mở được két. Chưa quy tắc nào khóa chi tiết này.

### 3. Thời hạn, xoay, thu hồi

- Một token, sống **7 ngày** kể từ lúc cấp, theo giờ server. Đây là hạn tuyệt đối: dùng phiên không kéo dài hạn, và không có hạn nhàn rỗi riêng. Hết hạn thì đăng nhập lại.
- Tối đa **5 phiên đang hoạt động mỗi tài khoản**. “Đang hoạt động” là chưa thu hồi và chưa hết hạn; kiểm trong cùng giao dịch tạo phiên, dưới khóa hàng tài khoản. `SessionLedger` trong bộ nhớ hiện đếm cả phiên đã thu hồi nhưng chưa hết hạn, nên không chép nguyên cách đếm đó.
- Chưa làm refresh token. Xoay refresh và phát hiện dùng lại (điểm mở ở data-map) đi cùng phiên ký khóa thiết bị sau này.
- Thu hồi trong lát này: đăng xuất đúng phiên đang trình. Bảng phải ghi được lý do thu hồi khác để lát sau nối: thu hồi thiết bị, khóa/đóng tài khoản, đổi email.
- Phiên ghi `email_identity_id`, vì CTO-EMAIL-01 (“Sau khi đổi xong”) bắt buộc thu hồi phiên gắn email cũ.

**Chủ dự án duyệt (Q3):** hai số 7 ngày và 5 phiên là số của chủ dự án, **không** phải số trong CTO doc; cần thêm dòng CTO. Code đặt thành hằng có tên, dẫn về ADR này. Cấm mượn `MAX_SESSION_SECS` vì đó là phiên xem nội dung. **Chủ dự án duyệt (Q13, 26/12/2026):** đủ 5 phiên thì lần đăng nhập đúng mã kế tiếp thu hồi phiên đang hoạt động có `issued_at` sớm nhất (trùng giờ thì `session_id` nhỏ nhất), lý do `session_limit`, trong cùng giao dịch tạo phiên mới. Mã sai không bao giờ thu hồi phiên nào. Rủi ro chấp nhận: kẻ chiếm được email đẩy được phiên của chủ ra; phải xét lại khi phiên có quyền hơn `otp_only`.

### 4. Gắn thiết bị và giới hạn của phiên OTP-only

Kẻ chiếm email có thể đăng nhập OTP rồi khai `device_id` của máy chính nạn nhân. Nếu server tin giá trị đó, phiên sẽ gắn vào một thiết bị tin cậy. Vì vậy:

- Server **tự cấp `device_id` mới** cho mỗi lần đăng nhập OTP. Request không có trường `device_id`. Máy khách chỉ gửi `installation_id` ngẫu nhiên để đếm tần suất; nó không chứng minh gì.
- Phiên mang mức đóng, lát này chỉ có `otp_only`. `AuthenticatedScope` thêm mức; mọi thao tác hiện có phải từ chối `otp_only` cho tới khi được cho phép từng cái.
- Danh sách **cho phép** trong lát này: xem tình trạng phiên của chính mình và đăng xuất. Mọi thứ khác bị từ chối, gồm: metadata space, nhật ký, thiết bị, cấp khóa, vé/lease, thao tác nhạy cảm.

**Đã khóa:** OTP không đủ cho thao tác nhạy cảm/cấp khóa (CTO-AUTH-01 “Reauth”); OTP-only không xem nhật ký (CTO-LOG-01); OTP không thêm thiết bị (CTO-DEVICE-01). **Chủ dự án duyệt (Q4):** danh sách cho phép ở trên và việc server luôn tự cấp `device_id`. Đây là mức tối thiểu cho lát này; định nghĩa đầy đủ “mức thấp” (TM-004) vẫn chưa có.

### 5. Lưu danh tính email

| Phương án | Nhận xét |
|---|---|
| **A. Chỉ lưu thẻ HMAC của email đã chuẩn hóa (chọn)** | Đăng nhập chỉ cần tra và gửi mã tới địa chỉ vừa nhập, nên chưa cần đọc lại email. Xoay khóa thẻ phải chờ người dùng đăng nhập lại |
| B. Thẻ + email mã hóa ở cột riêng | Cần khi gửi thông báo bảo mật; thêm khóa và thuật toán trước G2 |
| C. Email rõ, chỉ mục duy nhất | Đơn giản nhất; lộ CSDL là lộ toàn bộ danh sách email |

Bảng nối `identity_id` với thẻ. Tài khoản tìm qua `account_email_changes.current_identity_id` sẵn có, nên không có hai nơi cùng nói “email hiện tại là gì”, và email cũ tự hết đăng nhập được sau khi đổi.

**Chủ dự án duyệt (Q5):** chỉ lưu thẻ; đổi cả địa chỉ sang chữ thường; giữ nguyên dấu chấm và phần `+tag`. Chi tiết kỹ thuật đi kèm, do người duyệt PR kiểm: ngoài đổi chữ thường, server **từ chối chứ không sửa hộ** (khoảng trắng đầu/cuối do app cắt trước khi gửi); cả hai phía `@` chỉ nhận ASCII, tên miền quốc tế phải ở dạng `xn--…`, vì đổi sang IDNA phụ thuộc phiên bản bảng Unicode. Mã gửi tới dạng đã chuẩn hóa. Đổi quy tắc sau khi có tài khoản thật sẽ khó. Lát thông báo bảo mật sẽ buộc xét lại B hoặc C.

### 6. Pepper và mã OTP trước G2

- Thẻ OTP, token, email và khóa bộ đếm dùng HMAC-SHA-256 từ thư viện, mỗi mục đích một khóa riêng, kèm phiên bản khóa. So sánh thẻ bằng hàm thời gian hằng.
- Khóa nằm ngoài CSDL, ngoài repo. Dev: mở rộng `infra/scripts/dev.sh` để sinh ngẫu nhiên vào `infra/compose/.env.dev` (đã bị Git bỏ qua); bộ kiểm của script chỉ nhận danh sách biến đóng nên phải thêm biến khóa vào đó. Tên biến và phiên bản khóa ghi rõ là chỉ cho dev. Thiếu khóa, khóa ngắn, hoặc trùng nhau thì server không khởi động.
- Mọi thẻ tạo trước G2 là **dùng rồi bỏ**: khi G2 chốt, xóa phiên/challenge, tạo lại dữ liệu giả, không viết đường chuyển đổi.
- Mã 6 chữ số chỉ xuất hiện ở mockup (màn đăng ký), không ở CTO doc hay spec. Dùng tạm như giá trị **chỉ cho dev**, đặt tên hằng nói rõ điều đó; G2 quyết. Số cần đưa vào G2: trần đã chốt cho đoán bền vững 25 lần/giờ/tài khoản, với 6 chữ số là khoảng **0,06% mỗi ngày, gần 20% mỗi năm** cho một tài khoản bị nhắm liên tục.

**Đã khóa:** pepper ngoài CSDL và so sánh hằng thời gian là yêu cầu B-S3, chốt ở G2. **Chủ dự án duyệt (Q6):** hàm HMAC nằm trong `core` (crate riêng `core/server-digest`), chỉ server dùng, không xuất ra binding di động; nhờ vậy backend không gọi crate mật mã trực tiếp (security-rules §1.3). **Còn mở, chốt ở G2:** độ dài mã và pepper.

### 7. Giới hạn tần suất bền vững

Lưu trên PostgreSQL, một hàng mỗi (trục, khóa) chứa các mốc còn trong cửa sổ, cập nhật dưới khóa hàng. Cách này sống qua khởi động lại và dùng chung giữa nhiều instance. **Đã khóa:** không Redis giai đoạn này (ADR-0004); phát hành OTP ≤5/giờ theo email, thiết bị, tài khoản và ≤20/giờ theo IP (CTO-AUTH-01 “OTP”). Lần đếm commit **trước** và không hoàn lại khi bước sau lỗi, giữ đúng hợp đồng hiện có.

**Khoảng trống:** CTO doc nói trần đăng nhập 20/60 **không** đếm lần kiểm mã OTP, còn security-rules §5.13 đòi mọi endpoint không cần xác thực phải có rate limit. **Chủ dự án duyệt (Q7):** kiểm mã OTP tối đa 20 lần/giờ theo thiết bị và 60 lần/giờ theo IP. Quyết định này trái chữ “không đếm” hiện có, nên cần sửa dòng CTO. Trục thiết bị dùng `installation_id` do máy khách khai, đổi được tùy ý; trần IP và trần đoán theo tài khoản mới là lớp chặn chính.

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

## Quyết định của chủ dự án

### Đã quyết ngày 25/12/2026 (Q13: 26/12/2026)

| # | Quyết định | Ghi chú |
|---|---|---|
| Q1 | Được làm trước G0/G1 theo Axum + PostgreSQL, chỉ cục bộ, chỉ dữ liệu giả | Chấp nhận rủi ro: S11 chọn Laravel Rust thì viết lại lớp route. Không phải kết luận S11 |
| Q2 | Token mờ ngẫu nhiên trong header `Authorization` | Duyệt theo gói |
| Q3 | Phiên sống 7 ngày, tối đa 5 phiên đang hoạt động mỗi tài khoản | Số của chủ dự án; **cần dòng CTO** |
| Q4 | Phiên OTP-only chỉ xem tình trạng của chính nó và đăng xuất; server luôn cấp `device_id` | Duyệt theo gói |
| Q5 | Chỉ lưu thẻ có khóa của email; chữ thường; giữ dấu chấm và `+tag` | |
| Q6 | HMAC trong `core`, chỉ server, không có trong binding di động | Duyệt theo gói |
| Q7 | Kiểm mã tối đa 20 lần/giờ/thiết bị, 60 lần/giờ/IP | Duyệt theo gói; **cần dòng CTO** |
| Q9 | Backend trước, app sau | Duyệt theo gói |
| Q13 | Đã đủ 5 phiên thì **đăng xuất phiên cũ nhất** rồi cho đăng nhập mới | Chủ dự án chọn ngày 26/12/2026; **cần dòng CTO** |

CTO doc, spec và `gates.md` chưa được sửa theo bảng này. `gates.md` đòi ghi chấp nhận rủi ro ngay dưới ô liên quan; dòng đó cho Q1 cũng chưa có.

### Còn mở

| # | Câu hỏi | Trong lúc chờ | Chặn |
|---|---|---|---|
| Q8 | PR schema dùng mẫu migration gọn hay mẫu cũ vượt 400 dòng? | **Giả định làm việc:** mẫu gọn. Chủ dự án chưa được hỏi riêng câu này | Không chặn; đổi ý thì nên trước PR schema đầu tiên |
| Q10 | Gộp IPv6 theo tiền tố nào? | Dev chỉ IPv4 | Staging |
| Q11 | Đăng nhập máy lạ có gửi cảnh báo không? | Không gửi; ghi là khoảng trống | Người thử ngoài đội |
| Q12 | Giữ hàng phiên/yêu cầu đã hết hạn bao lâu? | Dev xóa thủ công | Staging |
| G2 | Độ dài mã OTP; pepper (nơi giữ, xoay) | Mã 6 chữ số và khóa sinh tại máy, ghi rõ **chỉ cho dev** | Staging, người thử ngoài đội |

## Phương án đã cân nhắc

Ngoài bảng ở mục 1 và 5:

- **Chờ khóa thiết bị rồi mới làm phiên:** đúng security-rules §5.1 hơn, nhưng dời toàn bộ đường HTTP–CSDL sau ADR G1/G2. Chọn làm phiên yếu nhưng gần như không có quyền.
- **Làm tạo tài khoản cùng lúc:** genesis cần nghi thức két và khóa thiết bị, và CTO-AUTH-01 (“Rate-limit genesis”) đang chặn mở HTTP. Lát này dùng tài khoản giả đã tạo sẵn.

## Hệ quả

- Có một đường thật để kiểm kết nối, giao dịch, thu hồi và chống dò trước khi thêm quyền.
- Người dùng đăng nhập xong gần như chưa làm được gì; đây là bằng chứng kỹ thuật, chưa phải tính năng phát hành.
- Phiên chưa ký bằng khóa thiết bị, nên token bị lấy cắp dùng được tới khi bị thu hồi hoặc hết hạn, tối đa 7 ngày. Chấp nhận được chỉ vì mức `otp_only` không có quyền và dữ liệu là giả.
- Đi trước G0 (chưa ký) và G1 (S8, S9, S11, staging) theo Q1. G2 (B-S3) **không** được miễn: phần đó chỉ dùng giá trị dev. Không tick ô cổng nào và không nâng AC.
- **Điều kiện phải viết ADR thay thế:**
  - S11 chọn Laravel Rust: viết lại lớp route (rủi ro đã chấp nhận ở Q1) và xét lại mục 1, 7.
  - ADR khóa thiết bị/B-S2 chốt: phiên phải ký bằng khóa thiết bị, xét lại mục 1–4.
  - G2 chốt B-S3 khác mục 5 hoặc 6.
  - Muốn chạy ngoài dev cục bộ, hoặc với dữ liệu không phải dữ liệu giả.
  - Có máy khách web, hoặc cần gửi mail bảo mật (mục 1, 5).
