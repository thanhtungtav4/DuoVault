# Design note: Lát dọc đăng nhập OTP từ app tới PostgreSQL

- **Issue/Epic:** chưa tạo
- **Tác giả:** Dev (bản đề xuất)
- **Người duyệt:** chủ dự án; Tech Lead; 2 người duyệt cho phần xác thực/schema, trong đó 1 người bảo mật (CONTRIBUTING §5)
- **Trạng thái:** Nháp; hướng đi được chủ dự án duyệt ngày 25/12/2026, chỉ cho dev cục bộ với dữ liệu giả
- **Liên quan:** [ADR-0014](../adr/0014-phien-dang-nhap.md) (lý do, quyết định của chủ dự án và câu còn mở); FR-01, FR-02, AC-02, AC-28, AC-51; [CTO-AUTH-01](../process/cto-decisions-2026-12-20.md)

Tên bảng, route và trường dưới đây là đề xuất. Phần schema đã có bản chi tiết ở design note của slice 0033 (nhánh `feat/login-schema`); chỗ nào lệch thì bản đó đúng.

## Vấn đề

App đã nối PostgreSQL nhưng mới có `/v1/health` và `/v1/ready`; chưa có đường nghiệp vụ nào từ máy khách qua HTTP tới CSDL. Lát này làm đúng một đường: **xin mã → kiểm mã → phiên → xem tình trạng phiên → đăng xuất**, bằng tài khoản giả tạo sẵn.

Ngoài phạm vi: tạo tài khoản, passkey, thiết bị tin cậy, khóa thiết bị, refresh token, két, space, thông báo bảo mật, staging, production.

## Đề xuất

### Route HTTP

JSON, `snake_case`, thân lỗi `{"error":{"code","message","retryable"}}` theo `backend/contracts`. Mọi phản hồi có `Cache-Control: no-store`. Không trả `Retry-After`. Trường lạ bị từ chối. Trần thân: xin mã 1024 byte, kiểm mã 512 byte, hai route `/v1/session` không nhận thân. `expires_at` và `server_time` là số nguyên giây Unix (UTC).

| Route | Request | Thành công | Lỗi |
|---|---|---|---|
| `POST /v1/auth/otp/requests` | `{"email","installation_id"}` | `202` `{"login_request","expires_in_seconds":600,"resend_after_seconds":60}` | `400`, `413`, `503` |
| `POST /v1/auth/otp/verifications` | `{"login_request","code","installation_id"}` | `200` `{"session_token","session":{"level":"otp_only","expires_at"}}` | `404 otp.not_available`, `400`, `413`, `503` |
| `GET /v1/session` | header `Authorization: Bearer …` | `200` `{"level":"otp_only","expires_at","server_time"}` | `404 auth.not_available`, `413`, `503` |
| `DELETE /v1/session` | header `Authorization: Bearer …` | `204`, lặp lại vẫn `204` | `404 auth.not_available` chỉ khi thiếu/sai dạng header, `413`, `503` |

- Mã lỗi: `400 request.invalid`, `413 request.too_large`, `503 service.unavailable`. Registry hiện tại đủ dùng, **không thêm mã**. Phiên sai trả `404`, không phải `401`, vì contracts khóa mọi `*_not_available` ở `404`.
- `202` giống hệt nhau cho: đã gửi, email lạ, chạm trần, còn trong 60 giây, tài khoản bị khóa/đóng. UI ghi “Nếu email này có tài khoản, mã sẽ tới trong ít phút”.
- `login_request` là chuỗi ngẫu nhiên mờ 256 bit, **không** phải `challenge_id`: hợp đồng ở `otp_challenge_issue_endpoint.rs` cấm trả hay nhận `challenge_id` từ máy khách.
- `installation_id` là UUID ngẫu nhiên app tự sinh, chỉ dùng cho trục “thiết bị” của cả xin mã và kiểm mã (Q7). Thiếu thì `400`; cấm thay bằng giá trị chung.
- Hai lời gọi xin mã là hai lần đếm. Mất phản hồi của bước kiểm mã thì mã đã dùng; người dùng xin mã mới, phiên mồ côi vẫn chiếm một trong 5 chỗ tới khi hết hạn sau 7 ngày hoặc bị đẩy ra vì là phiên cũ nhất (Q13).

### Bảng cần thêm

Cả bốn bảng nằm trong một migration `0033_email_otp_login.sql`. Mốc giờ là giờ CSDL, tròn giây. Chỉ vai trò `duetvault_app` có quyền; worker không có.

| Bảng | Cột chính | Khóa và ràng buộc | Lưu giữ |
|---|---|---|---|
| `email_identities` | `identity_id uuid`, `lookup_tag bytea(32)`, `tag_key_version int` | PK `identity_id`; UNIQUE (`tag_key_version`,`lookup_tag`); phiên bản khóa ghim ở 1; không có email rõ | Theo tài khoản; cách ly 30 ngày sau đóng (CTO-CLOSE-01) thuộc lát đóng tài khoản |
| `otp_login_requests` | `request_tag`, `account_id?`, `challenge_id?`, `email_identity_id?`, `code_tag`, `tag_key_version`, `expires_at` | PK `request_tag`; hàng bất biến, mã đã dùng hay chưa chỉ đọc từ `account_otp_defences`; ba cột `?` cùng có hoặc cùng trống; UNIQUE `challenge_id`; `expires_at` = tạo + 600 giây | Vô dụng sau 10 phút; hạn xóa là Q12 |
| `account_auth_sessions` | `session_id`, `account_id`, `slot`, `device_id`, `email_identity_id`, `level`, `token_tag`, `tag_key_version`, `issued_at`, `expires_at`, `revoked_at?`, `revoke_reason?` | PK `session_id`; UNIQUE `token_tag`; UNIQUE (`account_id`,`slot`) trên phiên chưa thu hồi, `slot` 1–5 nên không thể có phiên thứ 6; FK `account_id`; `level` chỉ `otp_only`; `expires_at` = `issued_at` + 7 ngày, không được sửa; hai cột thu hồi cùng có/cùng trống; chỉ được chuyển từ sống sang thu hồi | Tới `expires_at`; xóa sau đó là Q12 |
| `auth_rate_limits` | `axis`, `key_tag`, `hits timestamptz[]`, `last_hit_at` | PK (`axis`,`key_tag`); `axis` là danh sách đóng, tách trục xin mã và trục kiểm mã; số mốc không vượt trần trục | Xóa được khi mốc mới nhất quá 1 giờ |

- Hàng email lạ trong `otp_login_requests` mang `code_tag` ngẫu nhiên và không lưu email.
- `device_id` **không** có FK tới sổ thiết bị: đây là ID mới do server cấp, chưa phải thiết bị tin cậy.
- `account_otp_defences` (0022) dùng nguyên. 0022 cố ý không lưu thẻ mã, nên thẻ nằm ở `otp_login_requests`.
- `leases.session_id` là phiên **xem nội dung**, không phải phiên đăng nhập; không nối hai thứ này.

### Cập nhật triển khai dev (27/12/2026)

Mô tả giao dịch bên dưới là thiết kế ban đầu. Bản triển khai dùng quyết
định sau đó của Ember được duyệt theo ủy quyền CTO: admission rate riêng
commit trước rồi mới xử lý nghiệp vụ; kiểm OTP thực sự chia **hai giao
dịch** nữa. Giao dịch đầu kiểm khả năng ghi audit và lưu in-flight trước khi
so mã, commit; giao dịch sau so mã, ghi kết quả/audit/hiệu ứng bắt buộc và
cấp phiên nếu đúng, cùng commit. Lỗi giao dịch sau không cấp token; lượt
in-flight hết hạn tính một lần sai. Hàng giả so thẻ giả, không tạo phiên;
audit đầy trước cấp vé in-flight không tăng số lần sai; lượt rate đã commit
không hoàn lại. Giao dịch phát hành gửi bằng
queue hữu hạn sau khi response acceptance được chuyển cho HTTP transport,
không phải sau TCP ACK của thiết bị; mất thư thì dùng cooldown hiện có.
Các khóa, mã OTP và Mailpit chỉ cho dev, không chốt crypto.

Đọc phiên/logout cũng phải admission commit riêng: 0036 thêm hai trục
IP (120/phút) và HMAC token (30/phút), cửa sổ half-open, generic 503 kể cả
logout không được nhận. IP chỉ từ peer Caddy cố định và header được ghi
đè trên mạng login nội bộ. Theo Q10 OTP dùng IPv4; đọc phiên/logout hỗ trợ
IPv6 /64 và quy IPv4-mapped về IPv4. Không mở route staging/production.
Xem hướng dẫn vận hành ở [infra README](../../infra/README.md); không nâng
AC/gate chỉ vì có route.

### Giao dịch

**Xin mã**
1. Kiểm dạng, chuẩn hóa email, tính thẻ, không chạm CSDL.
2. **Tx1:** khóa hàng của ba trục theo thứ tự cố định IP, thiết bị, email, kiểm cả ba, ghi cả ba hoặc không ghi trục nào, commit. Chạm trần: trả `202`, không sang Tx2.
3. **Tx2:** tra thẻ → danh tính → tài khoản; đọc trạng thái đóng, khóa đầu sổ khóa tài khoản rồi đầu sổ OTP (đúng thứ tự khóa đã ghi ở 0022); gọi `issue`; ghi đầu sổ, hàng ref, rồi `otp_login_requests` (có khóa ngoại tới ref); commit. Email lạ hoặc tài khoản không dùng được: chỉ ghi hàng giả.
4. Trả `202`, **rồi mới** gửi mail, và chỉ khi kết cục là `Issued`. Gửi lỗi: đếm chỉ số, không đổi phản hồi.

**Kiểm mã**
1. Đếm trần 20/giờ theo thiết bị và 60/giờ theo IP (Q7) trong giao dịch riêng, commit trước. Chạm trần: `otp.not_available`.
2. **Tx:** đọc thường `otp_login_requests` (không khóa hàng, app không có quyền `UPDATE`), khóa đầu sổ khóa tài khoản rồi đầu sổ OTP, đọc lại email hiện tại; `begin_verification`; so thẻ hằng thời gian (email lạ cũng so một lần); `record_outcome`.
3. Mã **sai**: vẫn phải **commit** để số lần sai tăng. Rollback ở đây là lỗi bảo mật, cho đoán vô hạn.
4. Mã đúng: cùng giao dịch, ghi đã dùng vào đầu sổ OTP, đánh dấu `expired` các phiên quá hạn, tìm `slot` trống (dưới khóa tài khoản; đủ 5 thì thu hồi phiên cũ nhất với lý do `session_limit`, theo Q13), cấp `device_id`/`session_id`/token, ghi phiên. Bước nào lỗi thì rollback cả khối và không có token nào ra ngoài.

**Request đã xác thực:** tìm phiên theo thẻ token; kiểm chưa thu hồi, còn hạn, tài khoản chưa khóa/đóng; tạo scope mang `otp_only`. Không cache, không gia hạn.

**Đăng xuất:** một `UPDATE` đúng phiên đang trình. Phiên đã hết hạn hoặc thu hồi vẫn trả `204`.

Tài khoản **đang khóa hoặc đã đóng**, hay **thiếu đầu sổ khóa**, bị xử lý như không đăng nhập được. 0020 quy định thiếu đầu sổ là “không biết”, không phải “đang mở”.

### Module Rust hiện có

| Module | Xử lý |
|---|---|
| `domain::otp_passkey_defence`, `cto_policy` | Dùng nguyên quy tắc. `AccountOtpDefence::rehydrate` đang `pub(crate)`, app không đọc lại được từ CSDL; phải mở theo quy trình “re-widen” ở doc `lib.rs` |
| `otp_challenge_issue_endpoint`, `login_attempt_endpoint` | Giữ thứ tự và ca kiểm; thay phần thực thi, vì chúng gắn chặt với limiter `Mutex` đồng bộ |
| `login_session_endpoint`, `logout_session_endpoint` | Giữ hợp đồng lỗi chung và idempotent; thay kho bằng SQL |
| `session_registry` | Là chuẩn đối chiếu hành vi; bản trong bộ nhớ còn phục vụ các endpoint fake khác |
| `otp_challenge_rate_limiter`, `login_attempt_rate_limiter` | Giữ hằng và ngữ nghĩa cửa sổ; thay kho bằng PostgreSQL |
| `auth_scope` | Thêm mức phiên; mọi endpoint hiện có từ chối `otp_only` |
| `device_registry*`, `caller_guard` | Không dùng trong lát này |

Kho PostgreSQL mới đặt trong `backend/postgres`, crate CSDL mà chỉ `app` dùng. Phần nghiệp vụ mới không phụ thuộc Axum để S11 vẫn đổi được framework; chỉ lớp route biết Axum.

### Phần giả và cách chặn lọt ra production

| Phần giả | Hàng rào |
|---|---|
| Gửi mail qua Mailpit | Chỉ nhận đích Mailpit cố định khi `APP_ENV=dev`; không có chế độ mặc định; không có code gửi mail khác |
| Khóa HMAC dev | Sinh ngẫu nhiên cho từng máy; thiếu/ngắn/trùng thì không khởi động |
| Tài khoản giả | Binary/lệnh seed riêng, không nằm trong image; chỉ địa chỉ `@example.test`; đi qua `plan_account_creation` để đủ đầu sổ |
| Route đăng nhập | Tắt mặc định; `APP_ENV` là enum đóng, thiếu là lỗi; `production` **và** `staging` từ chối bật cho tới khi có thay đổi được duyệt |
| HTTP không TLS từ app | Chỉ cấu hình debug, chỉ loopback/máy giả lập; bản release từ chối |

CI cần một ca chạy đúng image phát hành với `APP_ENV=production` + bật route và đòi thoát lỗi, cùng một ca quét image không có lệnh seed.

App kết nối bằng `duetvault_app` và từ chối khởi động nếu role có đặc quyền (PR #23, #24), nên phân quyền của 0019 có hiệu lực. Kết nối CSDL chưa có TLS: chỉ hợp với mạng nội bộ của Compose.

## Bảo mật và riêng tư

- Server thấy email trong bộ nhớ khi xử lý và gửi mail; CSDL chỉ có thẻ. Mail provider thấy email và mã.
- Không log: email, mã, token, `login_request`, `installation_id`, IP, thân request, tham số SQL. Tắt log câu lệnh của thư viện CSDL.
- IP chỉ lấy từ Caddy tin cậy; header do máy khách tự gửi bị bỏ. IPv6 chờ Q10.
- Không cookie nên không có CSRF; không bật CORS.
- **Khoảng trống biết trước:** không cảnh báo khi đăng nhập máy lạ, không audit đăng nhập, bearer chưa ký bằng khóa thiết bị.
- **Hiệu ứng OTP phải ghi, không được bỏ:** CTO-AUTH-01 buộc audit + thông báo khi đốt challenge, và audit khi mã đúng sau lần sai. 0025 đã có cột/kind cho cả hai. Lát này ghi các hàng đó cùng giao dịch với đầu sổ OTP; việc **gửi** thông báo để lát sau.

### Nợ production: giao OTP bền sau commit (27/12/2026, Ember duyệt #69)

Luồng dev local #69 chỉ giao Mailpit từ bộ nhớ qua queue hữu hạn sau
response acceptance. Nếu client ngắt trước khi body được chuyển cho HTTP
transport, queue đầy hoặc process chết, thư có thể mất; vẫn giữ cooldown
60 giây. Lỗi hợp đồng đầu vào bị từ chối trước sàn thời gian; các nhánh
xác thực hợp lệ có sàn đã đo local, không phải chứng minh không có oracle
trong production. Dev E2E không chứng minh giao mail bền.

**Hạng mục M1 production còn mở, trước khi cho người dùng thật:** thiết kế
outbox/giao nhận bền gắn với giao dịch phát hành OTP, tách khỏi outbox thông
báo audit/burn hiện có. Không ghi mã OTP rõ, khóa, bearer, email rõ hoặc
payload có thể đọc lại vào outbox, log hay bằng chứng vận hành. ADR-0014
cấm lưu mã rõ; chưa chọn cách giữ/khôi phục dữ liệu giao, key lifecycle
hay giao thức provider. Cần Ember duyệt design note và thẩm định G2 độc
lập trước khi chọn phương án, không sửa ADR hoặc nới quy tắc ngầm ở đây.

Tiêu chí chứng minh bằng dữ liệu giả và DB/worker thật:

- Phát hành và bản ghi giao bền cùng commit hoặc cùng rollback, crash
  sau commit trước dispatch/restart không làm mất ý định; không bù rate,
  không tự phát mã mới hoặc kéo dài TTL khi retry.
- Worker xác thực giới hạn claim/lease/version; concurrent claim và
  expired/reclaimed được kiểm; mã đã bị thay thế, hết hạn, đốt, email đổi
  hoặc tài khoản khóa/đóng thì chặn giao muộn theo chính sách đã duyệt.
- Ca lỗi provider/ack không chắc chắn, worker crash trước/sau send,
  retry/dead-letter, idempotency và duplicate email được quy định rõ;
  không tuyên bố exactly-once qua mạng nếu provider không bảo đảm.
- Không log hoặc lưu mã rõ; chứng minh xóa hết vật liệu tạm theo TTL,
  xoay/thu hồi khóa và giới hạn quyền đọc; giữ generic response, cooldown
  và chống enumeration. Kiểm thử chỉ đích giả, không gửi bên ngoài.

Mail provider/allowlist/staging và test egress thật vẫn chờ quyền của
Smith và cổng tương ứng. Không tick gate/AC, không chốt crypto, không
mở route production vì hạng mục này.

### Các cổng mà lát này đi trước

| Cổng | Đi trước điều gì |
|---|---|
| G0 | Chưa ký. Ô Docker Compose toàn backend đã có [bằng chứng chạy thật](../process/g0-docker-evidence-2026-12-20.md) (mục 11, PR #26) nhưng chưa tick |
| G1 | ADR-0003 (S11: Laravel Rust hay Axum), ADR-0004, ADR-0002/0008 (S8/S9), ADR khóa thiết bị/B-S2, thiết kế domain/cookie, staging VPS |
| G2 | B-S3 (pepper, thuật toán thẻ, entropy OTP), danh sách thư viện của ADR-0006 |

Quy tắc hiện hành để code spike ở nhánh `spike/…` và không merge vào `main` (CONTRIBUTING §2). Chủ dự án đã chấp nhận rủi ro đi trước G0/G1 (Q1, ghi ở ADR-0014), chỉ cho chạy cục bộ với dữ liệu giả. `gates.md` còn đòi ghi dòng chấp nhận ngay dưới ô liên quan; dòng đó chưa có, cần thêm trước khi merge code của lát này. G2 không được miễn: độ dài mã và pepper chỉ dùng giá trị dev. Rủi ro này không bao giờ mở đường cho dữ liệu thật (D12).

### Cần thêm dòng CTO

- **Q3:** tuổi phiên 7 ngày, tối đa 5 phiên đang hoạt động mỗi tài khoản. Số của chủ dự án, chưa có trong CTO doc.
- **Q7:** kiểm mã OTP tối đa 20 lần/giờ/thiết bị và 60 lần/giờ/IP. Dòng 112 hiện nói “không đếm”.

### Mâu thuẫn tài liệu cần chủ dự án biết

Chỉ ghi nhận, không sửa ở đây. Số dòng theo commit `e76e8ce`; các tệp được dẫn không đổi tới `9dc17f5`.

| # | Chỗ lệch | Hệ quả |
|---|---|---|
| M1 | CTO doc dòng 112: trần đăng nhập “không đếm” kiểm mã OTP ↔ security-rules dòng 66 (§5.13): mọi endpoint không xác thực phải có rate limit | Đã quyết ở Q7; CTO doc chưa sửa |
| M2 | CTO doc dòng 68 (D11) nói “cookie phiên” chung ↔ kế hoạch dòng 392: app di động dùng phiên ký khóa thiết bị thay cookie | Đã quyết ở Q2: header `Authorization`; tài liệu chưa đồng bộ |
| M3 | security-rules dòng 54 (§5.1): mọi request app phải ký bằng khóa thiết bị ↔ cùng dòng: khóa chỉ là ứng viên, chốt G1/G2 | Lát này không đạt §5.1; chỉ chạy cục bộ theo Q1 |
| M4 | security-rules dòng 57 (§5.4): mã mới hủy mã cũ khi trùng “tài khoản/email + mục đích + **đích**” ↔ CTO doc dòng 108, 110: trùng tài khoản + mục đích, **kể cả khác email đích** | Theo CTO, là nguồn thắng; cần sửa security-rules |
| M5 | Spec dòng 665, 688 (AC-28, AC-51): cảnh báo khi **đăng nhập** máy lạ ↔ spec dòng 464: chỉ ba sự kiện **đăng ký** thiết bị | Đăng nhập OTP không đăng ký thiết bị thì không có cảnh báo; Q11 |
| M6 | security-rules dòng 11 (§1.3): backend không gọi crate mật mã ↔ data-map dòng 112: pepper chỉ dịch vụ auth của app dùng; `core` chưa có HMAC | Đã quyết ở Q6: đặt trong `core`, chỉ server |
| M7 | CTO doc dòng 110 và đầu tệp 0022: “chưa áp PostgreSQL thật” ↔ `docs/verification/pg17-disposable-apply.md`: đã áp sạch | Chữ cũ, không chặn |

## Phương án khác

- **Nối thẳng các endpoint trong bộ nhớ ra HTTP:** nhanh, nhưng mất phiên/bộ đếm khi khởi động lại, đúng thứ code đang cấm mở HTTP.
- **Một giao dịch cho cả đếm và phát hành:** ít vòng CSDL hơn, nhưng lỗi ở bước sau sẽ hoàn lại lượt đếm.
- **Outbox cho mail OTP:** bền hơn, nhưng phải lưu mã rõ hoặc suy mã từ khóa; để G2 xét.

## Kế hoạch chia việc

Mỗi PR nhắm ≤400 dòng. Route chỉ mở ở PR 12, khi mọi hàng rào đã có.

| PR | Nội dung | Cần trước |
|---|---|---|
| 1 | `contracts`: kiểu request/response, trần, ca từ chối. Kho chưa có tệp OpenAPI nên bảng route nằm ở tài liệu module | — |
| 2 | Hàm HMAC/ngẫu nhiên/so sánh hằng thời gian + vector (security-rules §1.10 đòi vector qua trên Rust, iOS, Android; hàm này chỉ server dùng theo Q6, nên người duyệt bảo mật xác nhận chỉ cần vector trên Rust) | — |
| 3 | Cấu hình đóng `APP_ENV`, nạp khóa, từ chối khởi động | 2 |
| 4a | Trình chạy migration thật cho Compose: làm ở nhánh `feat/migration-executor`. Không làm lại ở lát này | — |
| 4b | Dev: mạng riêng `app`+`mailpit`, `dev.sh` nhận thêm biến khóa. Phần role `duetvault_app` đã xong ở #23 | 3 |
| 5 | Schema: bốn bảng trong một migration 0033, mẫu gọn; tăng `EXPECTED_MIGRATION_VERSION` và `EXPECTED_SCHEMA_SHA256` trong `backend/postgres/src/schema.rs` | 4a (giả định Q8) |
| 6 | Kho rate limit PostgreSQL trong `backend/postgres`. Pool sqlx có giới hạn đã xong ở #24 | 5 |
| 7a–7c | Kho OTP trên 0022: đọc + mở `rehydrate`; ghi đầu sổ/ref; ghi audit + thông báo OTP theo 0025 | 6 |
| 8 | Bộ gửi mail Mailpit | 3, 4b |
| 9 | Nghiệp vụ xin mã, gồm hàm sinh mã số không lệch xác suất trong `core/server-digest` | 2, 5, 7c, 8 |
| 10 | Mức phiên trong `AuthenticatedScope`, kho phiên, đọc phiên, đăng xuất | 5, 6 |
| 11 | Nghiệp vụ kiểm mã + tạo phiên; lệnh seed tài khoản giả (tách 11a/11b nếu dài) | 9, 10 |
| 12 | Route sau cờ tắt mặc định; ca CI cho image phát hành; test đầu-cuối trên Compose | 1, 4a, 11 |
| 13 | Lõi di động: gọi API đăng nhập qua `core` (ADR-0008) | 12, S8 |
| 14, 15 | iOS: Keychain + màn đăng nhập; Android: Keystore + màn đăng nhập | 13, S9 |

**Trung thực về cỡ PR schema:** theo mẫu hiện tại thì PR 5 **không** vừa 400 dòng, kể cả khi tách mỗi bảng một PR. Bản nhỏ nhất từ 0020 trở đi là 0024 với 1.177 dòng SQL, chưa kể phần ghim trong `check_static.py`; riêng khối kiểm đầu tệp của 0020–0024 đã 183–196 dòng. **Giả định làm việc (Q8):** dùng mẫu gọn (CHECK + quyền + kiểm đầu tệp ngắn, ít trigger). Chủ dự án chưa được hỏi riêng câu này; nếu không đồng ý thì giữ mẫu cũ và chấp nhận PR lớn.

Mốc trình diễn sớm nhất là PR 12, bằng `curl` + Mailpit. App chỉ có ở PR 14–15, sau backend (Q9).

## Kiểm thử

Test tích hợp chạy trên PostgreSQL 17 thật, dữ liệu giả, đồng hồ điều khiển được ở tầng nghiệp vụ.

**Đường chính:** xin mã → đọc Mailpit → kiểm mã → `GET /v1/session` → đăng xuất → cùng token bị từ chối; lặp lại sau khi khởi động lại app để chứng minh phiên và bộ đếm bền.

**Ca âm bắt buộc:**

- Mã: sai 5 lần thì đốt, mã đúng lần 6 vẫn bị từ chối; số lần sai còn nguyên sau khi app khởi động lại; hết hạn đúng giây 600; dùng lại mã; mã cũ sau khi có mã mới; mã của yêu cầu/tài khoản khác.
- Song song: hai request cùng mã đúng chỉ tạo một phiên; nhiều mã sai đồng thời không vượt 5; hai instance app dùng chung trần.
- Trần: từng trục email/thiết bị/tài khoản 5, IP 20; kiểm mã 20 theo thiết bị, 60 theo IP; xoay trục khác không lách được; lỗi ở Tx2 không hoàn lượt; header IP giả bị bỏ.
- Dò email: thân, header, mã trạng thái của `202` giống nhau ở mọi nhánh; tắt SMTP không đổi phản hồi; đo phân bố thời gian email có/không có tài khoản.
- Phiên: còn dùng được ngay trước mốc 7 ngày, bị từ chối đúng mốc; dùng liên tục không kéo dài hạn; tài khoản có 5 phiên đang hoạt động thì lần đăng nhập nữa không bao giờ tạo ra phiên thứ 6 hoạt động, kể cả khi đăng nhập song song; phiên đã thu hồi hoặc hết hạn không chiếm chỗ; token sai một bit, hết hạn, đã thu hồi, sai dạng; dòng CSDL không chứa token/mã/email; đăng xuất không chạm phiên khác; tài khoản bị khóa giữa chừng mất phiên ở request kế.
- Mức: gửi `device_id` của máy chính bị `400`; phiên `otp_only` bị **mọi** endpoint nghiệp vụ hiện có từ chối (AC-02, AC-51 phía server).
- Vận hành: thiếu khóa/`APP_ENV`, SMTP lạ, `production`/`staging` + bật route đều không khởi động; mất CSDL trả `503` giống nhau; log và lỗi không chứa giá trị mồi.
- Di động: token không nằm trong tệp rõ hay bản sao lưu; cài lại iOS không dùng lại token cũ; không theo chuyển hướng sang host khác.

Kết quả lát này không tự nâng AC hay tick cổng nào.
