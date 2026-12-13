# ADR-0006: Bộ thuật toán và thư viện mật mã

- **Trạng thái:** Đề xuất (chốt ở G2 sau thẩm định mật mã độc lập)
- **Ngày:** 2026-12-13
- **Liên quan:** spec §4.3a, AC-65…AC-69, R18; kế hoạch §3.1, §5 GĐ2

## Bối cảnh

Ảnh/video riêng tư cần bí mật lâu dài, kể cả trước kẻ thu thập dữ liệu hôm nay để giải mã bằng máy tính lượng tử sau này. Video lớn cần tua được.

## Quyết định

| Việc | Lựa chọn |
|---|---|
| Nội dung | STREAM với XChaCha20-Poly1305 hoặc AES-256-GCM, khúc cố định (64 KiB–1 MiB, chốt G3), AAD gồm phiên bản, mã thuật toán, ID tệp, ID két/space, epoch |
| Cây khóa | DEK riêng mỗi tệp; VMK bọc độc lập 3 đường (khóa phần cứng, Argon2id, khóa khôi phục); khóa siêu dữ liệu riêng; khóa space theo epoch |
| Mật khẩu → khóa | Argon2id, salt 16 byte, tham số đo ở G3 |
| Bọc khóa cho thiết bị/thành viên | HPKE (RFC 9180) với KEM lai X25519 + ML-KEM-768 (ví dụ X-Wing) |
| Ký | Ed25519; định dạng chừa chỗ chữ ký lai Ed25519 + ML-DSA-65 |
| Ghép cặp chuyển két | Noise với PSK từ QR, trộn bí mật ML-KEM |
| Đường truyền | TLS 1.3, X25519MLKEM768 nơi hỗ trợ, ghim khóa có pin dự phòng |
| Siêu dữ liệu | Đệm kích thước kiểu Padmé; gỡ GPS mặc định trong space |

Thư viện ứng viên: `aws-lc-rs`, `libcrux` (ML-KEM), RustCrypto (`chacha20poly1305`, `aes-gcm`, `argon2`, `ed25519-dalek`), `hpke-rs`, `snow`; `zeroize`/`secrecy` cho bí mật trong bộ nhớ. Danh sách chốt sau G2.

## Phương án đã cân nhắc

- **Chỉ X25519 (không hậu lượng tử):** đơn giản hơn nhưng không bảo vệ trước thu thập để giải mã sau.
- **libsodium secretstream:** tốt, nhưng không có seek trực tiếp cho video lớn theo cách cần.

## Hệ quả

- Mọi định dạng mang số phiên bản và mã thuật toán để đổi thuật toán mà không phá dữ liệu cũ.
- Bắt buộc vector kiểm thử, fuzz, mô hình Tamarin/ProVerif cho ghép cặp và cấp khóa space, kiểm toán hai lần (G2, G5).
- Quy tắc viết code ở `docs/standards/security-rules.md`.
