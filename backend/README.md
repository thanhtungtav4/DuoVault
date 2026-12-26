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
APP_ENV=dev DATABASE_URL=postgres://duetvault_app:…@127.0.0.1:5432/<db> BIND_ADDR=127.0.0.1:8080 cargo run -p duovault-app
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

- `DATABASE_URL` bắt buộc, phải ghi rõ user, host, database; chỉ nhận thêm `sslmode`. Bản build chưa có TLS nên `sslmode=require`/`verify-*` bị từ chối, còn mặc định là **không mã hóa**: chỉ dùng trong mạng nội bộ tin cậy.
- App không khởi động nếu role không phải `duetvault_app`, hoặc role đó là superuser, có `BYPASSRLS`, sở hữu object, hay là thành viên role khác. Mọi kết nối mới của pool cũng qua kiểm này.
- `duetvault_app` không đọc được `migration.applied_migrations` (0019), nên `/v1/ready` so dấu vân tay catalog của schema `app`. Nó không thấy grant, nội dung sổ migration, hay migration chỉ kiểm toán không đổi catalog.
- Test tích hợp cần chương trình PostgreSQL 17 (không cần Docker); không có thì `cargo test` báo các test đó là `ignored`:

  ```bash
  python3 backend/postgres/tests/run_pg17.py --bindir /đường/dẫn/pg17/bin
  ```

- Thêm migration: tăng `EXPECTED_MIGRATION_VERSION` trong `postgres/src/schema.rs`, chạy lệnh trên, lần đỏ của `application_role_connects_and_the_migrated_schema_is_ready` in ra giá trị mới cho `EXPECTED_SCHEMA_SHA256`.

Chạy cả cụm bằng Docker Compose: xem `infra/README.md`.
