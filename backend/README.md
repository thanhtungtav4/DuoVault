# backend — workspace Cargo phía server

| Crate | Vai trò |
|---|---|
| `domain/` | Quy tắc nghiệp vụ thuần (space, quyền, epoch, lease). Không phụ thuộc framework. |
| `contracts/` | Kiểu dùng chung: lỗi API, vé truy cập, health, request/response đăng nhập OTP. |
| `runtime/` | Khung chạy dịch vụ HTTP: tracing, `BIND_ADDR`, `/v1/health`, `/v1/ready` (khi dịch vụ gắn), tắt êm khi SIGTERM. |
| `postgres/` | Lớp truy cập PostgreSQL của app: pool có trần, cổng role ít quyền, readiness, kho. Chỉ `app` dùng. |
| `app/` | API nghiệp vụ cho app di động. Khung Axum tạm; spike S11 quyết định Laravel Rust hay Axum (ADR-0003). |
| `token-broker/` | Giữ và dùng refresh token của provider (OCI Vault). Không public ra Internet. |
| `proxy/` | Luồng ciphertext space, range request, upload hai pha. |
| `relay/` | Chuyển két thời gian thực, lưu tạm 7 ngày. |

Hướng phụ thuộc: `app`, `token-broker`, `proxy`, `relay` → `runtime`, `domain`, `contracts`. `app` → `postgres` → `domain`. `domain` không phụ thuộc crate nào khác trong backend.

```bash
cargo test --workspace
APP_ENV=dev DATABASE_URL='postgres://duetvault_app:…@127.0.0.1:5432/<db>?sslmode=disable' BIND_ADDR=127.0.0.1:8080 cargo run -p duovault-app
curl http://127.0.0.1:8080/v1/health   # process còn sống, không hỏi CSDL
curl http://127.0.0.1:8080/v1/ready    # CSDL trả lời và đúng mức migration; không thì 503
```

## Môi trường và đăng nhập của `app`

App đọc các biến này một lần lúc khởi động; sai thì thoát, thông báo chỉ nêu tên biến.

| Biến | Giá trị |
|---|---|
| `APP_ENV` | Bắt buộc: `dev`, `staging` hoặc `production`. Compose gốc mặc định `production`, bản dev ghi `dev`. |
| `LOGIN_ENABLED` | `true` hoặc `false`; không đặt là `false`. `staging` và `production` từ chối `true` (ADR-0014). |
| `DEV_DIGEST_KEY_EMAIL_LOOKUP`, `DEV_DIGEST_KEY_OTP_CODE`, `DEV_DIGEST_KEY_SESSION_TOKEN`, `DEV_DIGEST_KEY_LOGIN_REQUEST`, `DEV_DIGEST_KEY_RATE_LIMIT` | Chỉ đọc, và bắt buộc đủ năm, khi đăng nhập bật. Dạng `<phiên bản>:<64 ký tự hex>`, ví dụ phần sau sinh bằng `openssl rand -hex 32`. Không được trùng nhau. |

Hiện **chưa có route đăng nhập nào**: bật cờ chỉ làm app kiểm khóa lúc khởi động.

- Riêng `DEV_DIGEST_KEY_EMAIL_LOOKUP` **phải version 1** để khớp
  `email_identities.tag_key_version` pin của schema 0033. Version khác bị từ
  chối lúc khởi động (lỗi chỉ nêu tên biến và yêu cầu tĩnh, không giá trị).
  Bốn tag khác vẫn có miền phiên bản như hiện tại; đây không phải cơ chế
  xoay khóa. Xoay lookup key thật cần keyring/lookup và thay pin CSDL cùng
  một slice đã duyệt, giữ tính duy nhất identity trong chuyển tiếp.
- Ngoại lệ có điều kiện: khi facade cần khóa, `DigestKey` server được phép
  giữ trong RAM suốt đời process **chỉ tại dev** khi đăng nhập bật, dữ liệu
  giả, trước quyết định B-S3/G2 về nơi giữ khóa. Hiện chưa có route: startup
  kiểm cấu hình rồi drop khóa ngay. Zeroize khi hủy không bảo đảm xóa mọi bản sao stack/env,
  core dump hoặc swap. Staging/production hiện luôn từ chối bật đăng nhập;
  trước khi mở, secret store (OCI Vault theo quy tắc vận hành) và kiểm
  soát dump/swap phải được thẩm định G2. Không mở ngoại lệ cho khóa két.


## CSDL của `app`

- `DATABASE_URL` bắt buộc, phải ghi rõ user, host, database; chỉ nhận thêm `sslmode`. Bản build chưa có TLS, bắt buộc ghi rõ `?sslmode=disable` **chỉ trong mạng dev nội bộ tin cậy**. Thiếu mode, `allow`/`prefer`, mode trùng hoặc `require`/`verify-*` đều bị từ chối; không fallback plaintext. TLS thật vẫn là phần việc trước môi trường ngoài mạng dev.
- App không khởi động nếu role không phải `duetvault_app`, hoặc role đó là superuser, có `BYPASSRLS`, sở hữu object, là thành viên role khác, có CREATE/TEMP database, CREATE schema hay USAGE schema ngoài app (trừ schema hệ thống). Mọi kết nối mới và readiness trên kết nối đã mở kiểm lại role. Không ép đúng migration ngay lúc connect.
- `duetvault_app` không đọc được `migration.applied_migrations` (0019), nên `/v1/ready` so fingerprint cấu trúc app cùng ACL database/schema/relation/column/function/type ở namespace ngoài hệ thống, default ACL và RLS policy (kể cả đang tắt RLS). Dùng role names và quyền chuẩn hóa, không OID hay tên DB. Hàng sổ migration và migration audit-only không đổi catalog vẫn ngoài phạm vi. ACL drift chi tiết làm readiness 503, không ép schema đúng phiên bản lúc startup.
- Test tích hợp cần chương trình PostgreSQL 17 (không cần Docker); không có thì `cargo test` báo các test đó là `ignored`:

  ```bash
  python3 backend/postgres/tests/run_pg17.py --bindir /đường/dẫn/pg17/bin
  ```

- Nếu máy không có PG17 native, `python3 tools/db/test_pg17.py --postgres-tests` chạy integration Rust bằng PG17 disposable, bind cổng localhost ngẫu nhiên có SCRAM fake và tự dọn, không cổng host 5432. `--ready-drift-only` chỉ chạy ca drift HTTP. Runner mặc định không có host port; integration dùng cluster chung nên chạy tuần tự để ACL plant không ảnh hưởng ca khác.
- Thêm migration: tăng `EXPECTED_MIGRATION_VERSION` trong `postgres/src/schema.rs`, chạy lệnh trên, lần đỏ của `application_role_connects_and_the_migrated_schema_is_ready` in ra giá trị mới cho `EXPECTED_SCHEMA_SHA256`.

Chạy cả cụm bằng Docker Compose: xem `infra/README.md`.

### Gửi mail OTP dev (ADR-0014)

Bộ gửi chỉ dùng `mailpit:1025` khi `APP_ENV=dev`, đăng nhập bật và người nhận đã chuẩn hóa kết thúc bằng `@example.test`. Nếu đặt `DEV_MAILPIT_ADDRESS` trong môi trường process app, chỉ chấp nhận đúng địa chỉ cố định đó, không dùng để chọn đích. Không có relay tùy chỉnh, credential, fallback hoặc retry; cả lần kết nối và gửi có hạn 5 giây, lỗi chung không in địa chỉ, mã hay nội dung phản hồi SMTP. Chưa nối route HTTP; lát đăng nhập tiếp theo chỉ được gửi sau khi commit phát hành và trả phản hồi chấp nhận. Smoke SMTP hiện có từ host vào Compose **không** chứng minh app gửi OTP.

Kiểm transport bằng Mailpit disposable (image `axllent/mailpit:v1.35.1`, không relay, SMTP publish cổng ngẫu nhiên chỉ `127.0.0.1`):

```sh
DUETVAULT_TEST_MAILPIT_PORT="$LOCAL_SMTP_PORT" cargo test -p duovault-app --locked --lib dev_mailpit::tests::smtp_exchange_against_disposable_mailpit -- --ignored --exact
```

Gán `LOCAL_SMTP_PORT` từ cổng SMTP loopback thực tế của container thử. Dùng Mailpit API loopback xác nhận đúng một thư giả từ test, rồi dọn container thử riêng. Test này kiểm SMTP trên TCP thật, chưa chứng minh DNS trong mạng Compose hay route đăng nhập gửi thư sau HTTP response.
