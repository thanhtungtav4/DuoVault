# backend — workspace Cargo phía server

| Crate | Vai trò |
|---|---|
| `domain/` | Quy tắc nghiệp vụ thuần (space, quyền, epoch, lease). Không phụ thuộc framework. |
| `contracts/` | Kiểu dùng chung: lỗi API, vé truy cập, health. |
| `runtime/` | Khung chạy dịch vụ HTTP: tracing, `BIND_ADDR`, `/v1/health`, tắt êm khi SIGTERM. |
| `app/` | API nghiệp vụ cho app di động. Khung Axum tạm; spike S11 quyết định Laravel Rust hay Axum (ADR-0003). |
| `token-broker/` | Giữ và dùng refresh token của provider (OCI Vault). Không public ra Internet. |
| `proxy/` | Luồng ciphertext space, range request, upload hai pha. |
| `relay/` | Chuyển két thời gian thực, lưu tạm 7 ngày. |

Hướng phụ thuộc: `app`, `token-broker`, `proxy`, `relay` → `runtime`, `domain`, `contracts`. `domain` không phụ thuộc crate nào khác trong backend.

```bash
cargo test --workspace
BIND_ADDR=127.0.0.1:8080 cargo run -p duovault-app
curl http://127.0.0.1:8080/v1/health
```

Chạy cả cụm bằng Docker Compose: xem `infra/README.md`.
