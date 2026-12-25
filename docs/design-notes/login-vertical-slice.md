# Design note: Lát dọc đăng nhập OTP từ app tới PostgreSQL

- **Issue/Epic:** chưa tạo
- **Tác giả:** Dev (bản đề xuất)
- **Người duyệt:** chủ dự án; Tech Lead; 2 người duyệt cho phần xác thực/schema, trong đó 1 người bảo mật (CONTRIBUTING §5)
- **Trạng thái:** Nháp
- **Liên quan:** [ADR-0014](../adr/0014-phien-dang-nhap.md) (lý do và Q1–Q12); FR-01, FR-02, AC-02, AC-28, AC-51; [CTO-AUTH-01](../process/cto-decisions-2026-12-20.md)

Tên bảng, route và trường dưới đây là đề xuất. Chưa có code hay migration nào kèm theo.

## Vấn đề

Chưa có đường nào đi từ app qua HTTP tới PostgreSQL. Lát này làm đúng một đường: **xin mã → kiểm mã → phiên → xem tình trạng phiên → đăng xuất**, bằng tài khoản giả tạo sẵn.

Ngoài phạm vi: tạo tài khoản, passkey, thiết bị tin cậy, khóa thiết bị, refresh token, két, space, thông báo bảo mật, staging, production.

## Đề xuất

### Route HTTP

JSON, `snake_case`, thân lỗi `{"error":{"code","message","retryable"}}` theo `backend/contracts`. Mọi phản hồi có `Cache-Control: no-store`. Không trả `Retry-After`. Trường lạ bị từ chối. Trần thân request do Tech Lead chọn ở PR 1.

| Route | Request | Thành công | Lỗi |
|---|---|---|---|
| `POST /v1/auth/otp/requests` | `{"email","installation_id"}` | `202` `{"login_request","expires_in_seconds":600,"resend_after_seconds":60}` | `400`, `413`, `503` |
| `POST /v1/auth/otp/verifications` | `{"login_request","code"}` | `200` `{"session_token","session":{"level":"otp_only","expires_at"}}` | `404 otp.not_available`, `400`, `413`, `503` |
| `GET /v1/session` | header `Authorization: Bearer …` | `200` `{"level":"otp_only","expires_at","server_time"}` | `404 auth.not_available`, `503` |
| `DELETE /v1/session` | header `Authorization: Bearer …` | `204`, lặp lại vẫn `204` | `404 auth.not_available` chỉ khi thiếu/sai dạng header, `503` |

- Mã lỗi: `400 request.invalid`, `413 request.too_large`, `503 service.unavailable`. Registry hiện tại đủ dùng, **không thêm mã**. Phiên sai trả `404`, không phải `401`, vì contracts khóa mọi `*_not_available` ở `404`.
- `202` giống hệt nhau cho: đã gửi, email lạ, chạm trần, còn trong 60 giây, tài khoản bị khóa/đóng. UI ghi “Nếu email này có tài khoản, mã sẽ tới trong ít phút”.
- `login_request` là chuỗi ngẫu nhiên mờ 256 bit, **không** phải `challenge_id`: hợp đồng ở `otp_challenge_issue_endpoint.rs` cấm trả hay nhận `challenge_id` từ máy khách.
- `installation_id` là UUID ngẫu nhiên app tự sinh, chỉ dùng cho trục “thiết bị”. Thiếu thì `400`; cấm thay bằng giá trị chung.
- Hai lời gọi xin mã là hai lần đếm. Mất phản hồi của bước kiểm mã thì mã đã dùng; người dùng xin mã mới, phiên mồ côi tự hết hạn.

### Bảng cần thêm

Mọi bảng có `created_at`, `updated_at` (chỉ ghi khi khác nghĩa). Mốc giờ là giờ CSDL, tròn giây. Chỉ vai trò `duetvault_app` có quyền; worker không có.

| Bảng | Cột chính | Khóa và ràng buộc | Lưu giữ |
|---|---|---|---|
| `email_identities` | `identity_id uuid`, `lookup_tag bytea(32)`, `tag_key_version int` | PK `identity_id`; UNIQUE (`tag_key_version`,`lookup_tag`); không có email rõ | Theo tài khoản; cách ly 30 ngày sau đóng (CTO-CLOSE-01) thuộc lát đóng tài khoản |
| `otp_login_requests` | `request_tag`, `account_id?`, `challenge_id?`, `email_identity_id?`, `code_tag`, `tag_key_version`, `expires_at`, `consumed_at?` | PK `request_tag`; ba cột `?` đầu cùng có hoặc cùng trống; UNIQUE `challenge_id`; `expires_at` = tạo + 600 giây | Vô dụng sau 10 phút; hạn xóa là Q12 |
| `account_auth_sessions` | `session_id`, `account_id`, `device_id`, `email_identity_id`, `level`, `token_tag`, `tag_key_version`, `issued_at`, `expires_at`, `revoked_at?`, `revoke_reason?` | PK `session_id`; UNIQUE `token_tag`; FK `account_id`; `level` chỉ `otp_only`; hai cột thu hồi cùng có/cùng trống; chỉ được chuyển từ sống sang thu hồi | Tới `expires_at`; xóa sau đó là Q12 |
| `auth_rate_limits` | `axis`, `key_tag`, `hits timestamptz[]` | PK (`axis`,`key_tag`); `axis` đóng; số mốc không vượt trần trục | Xóa được khi mốc mới nhất quá 1 giờ |

- Hàng email lạ trong `otp_login_requests` mang `code_tag` ngẫu nhiên và không lưu email.
- `device_id` **không** có FK tới sổ thiết bị: đây là ID mới do server cấp, chưa phải thiết bị tin cậy.
- `account_otp_defences` (0022) dùng nguyên. 0022 cố ý không lưu thẻ mã, nên thẻ nằm ở `otp_login_requests`.
- `leases.session_id` là phiên **xem nội dung**, không phải phiên đăng nhập; không nối hai thứ này.

### Giao dịch

**Xin mã**
1. Kiểm dạng, chuẩn hóa email, tính thẻ, không chạm CSDL.
2. **Tx1:** khóa hàng của ba trục email/thiết bị/IP theo một thứ tự cố định, kiểm cả ba, ghi cả ba hoặc không ghi trục nào, commit. Chạm trần: trả `202`, không sang Tx2.
3. **Tx2:** tra thẻ → danh tính → tài khoản; đọc trạng thái đóng, khóa đầu sổ khóa tài khoản rồi đầu sổ OTP (đúng thứ tự khóa đã ghi ở 0022); gọi `issue`; ghi đầu sổ, hàng ref và `otp_login_requests`; commit. Email lạ hoặc tài khoản không dùng được: chỉ ghi hàng giả.
4. Trả `202`, **rồi mới** gửi mail, và chỉ khi kết cục là `Issued`. Gửi lỗi: đếm chỉ số, không đổi phản hồi.

**Kiểm mã**
1. Đếm trần theo nguồn trong giao dịch riêng (chờ Q7).
2. **Tx:** khóa `otp_login_requests`, khóa tài khoản, đầu sổ OTP; `begin_verification`; so thẻ hằng thời gian (email lạ cũng so một lần); `record_outcome`.
3. Mã **sai**: vẫn phải **commit** để số lần sai tăng. Rollback ở đây là lỗi bảo mật, cho đoán vô hạn.
4. Mã đúng: cùng giao dịch, đánh dấu đã dùng, đếm phiên còn sống so với trần, cấp `device_id`/`session_id`/token, ghi phiên. Bước nào lỗi thì rollback cả khối và không có token nào ra ngoài.

**Request đã xác thực:** tìm phiên theo thẻ token; kiểm chưa thu hồi, còn hạn, tài khoản chưa khóa/đóng; tạo scope mang `otp_only`. Không cache.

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

Phần nghiệp vụ mới không phụ thuộc Axum để S11 vẫn đổi được framework; chỉ lớp route biết Axum.

### Phần giả và cách chặn lọt ra production

| Phần giả | Hàng rào |
|---|---|
| Gửi mail qua Mailpit | Chỉ nhận đích Mailpit cố định khi `APP_ENV=dev`; không có chế độ mặc định; không có code gửi mail khác |
| Khóa HMAC dev | Sinh ngẫu nhiên cho từng máy; thiếu/ngắn/trùng thì không khởi động |
| Tài khoản giả | Binary/lệnh seed riêng, không nằm trong image; chỉ địa chỉ `@example.test`; đi qua `plan_account_creation` để đủ đầu sổ |
| Route đăng nhập | Tắt mặc định; `APP_ENV` là enum đóng, thiếu là lỗi; `production` **và** `staging` từ chối bật cho tới khi có thay đổi được duyệt |
| HTTP không TLS từ app | Chỉ cấu hình debug, chỉ loopback/máy giả lập; bản release từ chối |

CI cần một ca chạy đúng image phát hành với `APP_ENV=production` + bật route và đòi thoát lỗi, cùng một ca quét image không có lệnh seed.

App phải kết nối bằng `duetvault_app`. Compose hiện truyền tài khoản `duovault`, là superuser do image `postgres` tạo, nên bỏ qua toàn bộ phân quyền của 0019.

## Bảo mật và riêng tư

- Server thấy email trong bộ nhớ khi xử lý và gửi mail; CSDL chỉ có thẻ. Mail provider thấy email và mã.
- Không log: email, mã, token, `login_request`, `installation_id`, IP, thân request, tham số SQL. Tắt log câu lệnh của thư viện CSDL.
- IP chỉ lấy từ Caddy tin cậy; header do máy khách tự gửi bị bỏ. IPv6 chờ Q10.
- Không cookie nên không có CSRF; không bật CORS.
- **Khoảng trống biết trước:** không cảnh báo khi đăng nhập máy lạ, không audit đăng nhập, bearer chưa ký bằng khóa thiết bị.
- **Hiệu ứng OTP phải ghi, không được bỏ:** CTO-AUTH-01 buộc audit + thông báo khi đốt challenge, và audit khi mã đúng sau lần sai. 0025 đã có cột/kind cho cả hai. Lát này ghi các hàng đó cùng giao dịch với đầu sổ OTP; việc **gửi** thông báo để lát sau.

### Các cổng mà lát này đi trước

| Cổng | Đi trước điều gì |
|---|---|
| G0 | Chưa ký; ô Docker Compose toàn backend chưa tick |
| G1 | ADR-0003 (S11: Laravel Rust hay Axum), ADR-0004, ADR-0002/0008 (S8/S9), ADR khóa thiết bị/B-S2, thiết kế domain/cookie, staging VPS |
| G2 | B-S3 (pepper, thuật toán thẻ, entropy OTP), danh sách thư viện của ADR-0006 |

Quy tắc hiện hành để code spike ở nhánh `spike/…` và không merge vào `main` (CONTRIBUTING §2). Muốn merge các PR dưới đây phải có quyết định chấp nhận rủi ro bằng văn bản theo `gates.md`. Rủi ro này không bao giờ mở đường cho dữ liệu thật (D12).

### Mâu thuẫn tài liệu cần chủ dự án biết

Chỉ ghi nhận, không sửa ở đây. Số dòng theo commit `e76e8ce`.

| # | Chỗ lệch | Hệ quả |
|---|---|---|
| M1 | CTO doc dòng 112: trần đăng nhập “không đếm” kiểm mã OTP ↔ security-rules dòng 66 (§5.13): mọi endpoint không xác thực phải có rate limit | Q7 |
| M2 | CTO doc dòng 68 (D11) nói “cookie phiên” chung ↔ kế hoạch dòng 392: app di động dùng phiên ký khóa thiết bị thay cookie | Q2 |
| M3 | security-rules dòng 54 (§5.1): mọi request app phải ký bằng khóa thiết bị ↔ cùng dòng: khóa chỉ là ứng viên, chốt G1/G2 | Lát này không đạt §5.1; cần chấp nhận ở Q1 |
| M4 | security-rules dòng 57 (§5.4): mã mới hủy mã cũ khi trùng “tài khoản/email + mục đích + **đích**” ↔ CTO doc dòng 108, 110: trùng tài khoản + mục đích, **kể cả khác email đích** | Theo CTO, là nguồn thắng; cần sửa security-rules |
| M5 | Spec dòng 665, 688 (AC-28, AC-51): cảnh báo khi **đăng nhập** máy lạ ↔ spec dòng 464: chỉ ba sự kiện **đăng ký** thiết bị | Đăng nhập OTP không đăng ký thiết bị thì không có cảnh báo; Q11 |
| M6 | security-rules dòng 11 (§1.3): backend không gọi crate mật mã ↔ data-map dòng 112: pepper chỉ dịch vụ auth của app dùng; `core` chưa có HMAC | Q6 |
| M7 | CTO doc dòng 110 và đầu tệp 0022: “chưa áp PostgreSQL thật” ↔ `docs/verification/pg17-disposable-apply.md`: đã áp sạch | Chữ cũ, không chặn |

## Phương án khác

- **Nối thẳng các endpoint trong bộ nhớ ra HTTP:** nhanh, nhưng mất phiên/bộ đếm khi khởi động lại, đúng thứ code đang cấm mở HTTP.
- **Một giao dịch cho cả đếm và phát hành:** ít vòng CSDL hơn, nhưng lỗi ở bước sau sẽ hoàn lại lượt đếm.
- **Outbox cho mail OTP:** bền hơn, nhưng phải lưu mã rõ hoặc suy mã từ khóa; để G2 xét.

## Kế hoạch chia việc

Mỗi PR nhắm ≤400 dòng. Route chỉ mở ở PR 12, khi mọi hàng rào đã có.

| PR | Nội dung | Cần trước |
|---|---|---|
| 1 | `contracts`: kiểu request/response, trần, mô tả OpenAPI, ca từ chối | Q2, Q4 |
| 2 | Hàm HMAC/ngẫu nhiên/so sánh hằng thời gian + vector (security-rules §1.10 đòi vector qua trên Rust, iOS, Android; ngoại lệ phía server phải nằm trong quyết định Q6) | Q6 |
| 3 | Cấu hình đóng `APP_ENV`, nạp khóa, từ chối khởi động | 2, Q3 |
| 4a | Dev: trình chạy migration **thật** cho Compose. `migration_runner.py` hiện chỉ lập kế hoạch, không kết nối CSDL; chỉ harness `tools/db/test_pg17.py` áp được, trên container dùng một lần | Q1 |
| 4b | Dev: app kết nối bằng `duetvault_app`, mạng `app`+`mailpit`, `dev.sh` nhận thêm biến khóa | 4a |
| 5a–5d | Schema: `email_identities`; `otp_login_requests`; `account_auth_sessions`; `auth_rate_limits` (mỗi bảng một PR) | Q5, Q8 |
| 6 | Kết nối sqlx có timeout/giới hạn, kho rate limit PostgreSQL | 3, 4b, 5d |
| 7a–7c | Kho OTP trên 0022: đọc + mở `rehydrate`; ghi đầu sổ/ref; ghi audit + thông báo OTP theo 0025 | 6 |
| 8 | Bộ gửi mail Mailpit | 3, 4b |
| 9 | Nghiệp vụ xin mã | 2, 5a, 5b, 7c, 8 |
| 10 | Mức phiên trong `AuthenticatedScope`, kho phiên, đọc phiên, đăng xuất | 5c, 6 |
| 11 | Nghiệp vụ kiểm mã + tạo phiên; lệnh seed tài khoản giả (tách 11a/11b nếu dài) | 9, 10, Q7 |
| 12 | Route sau cờ tắt mặc định; ca CI cho image phát hành; test đầu-cuối | 1, 11 |
| 13 | Lõi di động: gọi API đăng nhập qua `core` (ADR-0008) | 12, S8, Q9 |
| 14, 15 | iOS: Keychain + màn đăng nhập; Android: Keystore + màn đăng nhập | 13, S9 |

**Trung thực về cỡ PR schema:** theo mẫu hiện tại thì 5a–5d **không** vừa 400 dòng. Bản nhỏ nhất từ 0020 trở đi là 0024 với 1.177 dòng SQL, chưa kể phần ghim trong `check_static.py`; riêng khối kiểm đầu tệp của 0020–0024 đã 183–196 dòng. Q8 chọn: mẫu gọn (CHECK + quyền + kiểm đầu tệp ngắn, ít trigger), hoặc giữ mẫu cũ và chấp nhận PR lớn.

Mốc trình diễn sớm nhất là PR 12, bằng `curl` + Mailpit. App chỉ có ở PR 14–15.

## Kiểm thử

Test tích hợp chạy trên PostgreSQL 17 thật, dữ liệu giả, đồng hồ điều khiển được ở tầng nghiệp vụ.

**Đường chính:** xin mã → đọc Mailpit → kiểm mã → `GET /v1/session` → đăng xuất → cùng token bị từ chối; lặp lại sau khi khởi động lại app để chứng minh phiên và bộ đếm bền.

**Ca âm bắt buộc:**

- Mã: sai 5 lần thì đốt, mã đúng lần 6 vẫn bị từ chối; số lần sai còn nguyên sau khi app khởi động lại; hết hạn đúng giây 600; dùng lại mã; mã cũ sau khi có mã mới; mã của yêu cầu/tài khoản khác.
- Song song: hai request cùng mã đúng chỉ tạo một phiên; nhiều mã sai đồng thời không vượt 5; hai instance app dùng chung trần.
- Trần: từng trục email/thiết bị/tài khoản 5, IP 20; xoay trục khác không lách được; lỗi ở Tx2 không hoàn lượt; header IP giả bị bỏ.
- Dò email: thân, header, mã trạng thái của `202` giống nhau ở mọi nhánh; tắt SMTP không đổi phản hồi; đo phân bố thời gian email có/không có tài khoản.
- Phiên: token sai một bit, hết hạn, đã thu hồi, sai dạng; dòng CSDL không chứa token/mã/email; đăng xuất không chạm phiên khác; tài khoản bị khóa giữa chừng mất phiên ở request kế.
- Mức: gửi `device_id` của máy chính bị `400`; phiên `otp_only` bị **mọi** endpoint nghiệp vụ hiện có từ chối (AC-02, AC-51 phía server).
- Vận hành: thiếu khóa/`APP_ENV`, SMTP lạ, `production`/`staging` + bật route đều không khởi động; mất CSDL trả `503` giống nhau; log và lỗi không chứa giá trị mồi.
- Di động: token không nằm trong tệp rõ hay bản sao lưu; cài lại iOS không dùng lại token cũ; không theo chuyển hướng sang host khác.

Kết quả lát này không tự nâng AC hay tick cổng nào.
