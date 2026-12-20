# ADR-0006: Bộ thuật toán và thư viện mật mã

- **Trạng thái:** Đề xuất (chốt ở G2 sau thẩm định mật mã độc lập)
- **Ngày:** 2026-12-13 (sửa 2026-12-13: chọn AES-256-GCM làm thuật toán nội dung chính vì hiệu năng)
- **Liên quan:** spec §4.3a, §4.4, AC-65…AC-69, R18; kế hoạch §3.1, §5 GĐ2; quyết định CTO 20/12/2026 (ký vé/khóa thiết bị là ứng viên, không khóa crypto trước G2)

## Bối cảnh

Ảnh/video riêng tư cần bí mật lâu dài, kể cả trước kẻ thu thập dữ liệu hôm nay để giải mã bằng máy tính lượng tử sau này. Video lớn cần tua được.

Dự án ưu tiên hiệu năng: mã hóa/giải mã video vài GB trên điện thoại phải nhanh và ít tốn pin. Mọi iPhone, phần lớn điện thoại Android tầm trung trở lên và CPU Ampere (ARMv8) của VPS đều có lệnh tăng tốc AES trong phần cứng; khi có lệnh này, AES-GCM thường nhanh hơn ChaCha20-Poly1305 và tốn ít năng lượng hơn. Máy Android đời thấp không có lệnh AES thì ngược lại.

## Quyết định

| Việc | Lựa chọn |
|---|---|
| Nội dung | STREAM với **AES-256-GCM làm thuật toán chính**; **XChaCha20-Poly1305 làm dự phòng** khi máy mã hóa không có lệnh AES phần cứng. Khúc cố định (64 KiB–1 MiB, chốt G3); nonce mỗi khúc = tiền tố ngẫu nhiên của tệp + số thứ tự khúc + cờ khúc cuối; AAD gồm phiên bản, mã thuật toán, ID tệp, ID két/space, epoch |
| Cây khóa | DEK riêng mỗi tệp; VMK bọc độc lập 3 đường (khóa phần cứng, Argon2id, khóa khôi phục); khóa siêu dữ liệu riêng; khóa space theo epoch |
| Mật khẩu → khóa | Argon2id, salt 16 byte, tham số đo ở G3 |
| Bọc khóa cho thiết bị/thành viên | HPKE (RFC 9180) với KEM lai X25519 + ML-KEM-768 (ví dụ X-Wing) |
| Ký manifest/gói chuyển két | **Ed25519 là đề xuất G2** (chưa khóa); định dạng chừa chỗ chữ ký lai Ed25519 + ML-DSA-65 |
| Ký vé truy cập | **Ed25519/PASETO là ứng viên**, chưa chọn; chốt bằng ADR ở G1 theo chính sách vé spec §4.4, không bắt buộc Ed25519 |
| Khóa thiết bị / proof-of-possession | **P-256 là ứng viên**, chốt ở G1/G2 cùng định dạng vé, canonical payload và replay cache theo thiết bị |
| Ghép cặp chuyển két | Noise với PSK từ QR, trộn bí mật ML-KEM |
| Đường truyền | Mức TLS tối thiểu chưa chốt (ứng viên: chỉ TLS 1.3, hoặc TLS 1.2+); chốt kèm kiểm thử tương thích provider/thiết bị ở G1 và thẩm định G2. Trong lúc chờ: không kết nối nào dưới TLS 1.2, ưu tiên TLS 1.3 + trao đổi khóa lai X25519MLKEM768 nơi nền tảng/provider hỗ trợ, ghim khóa có pin dự phòng. Tiêu chí chốt: tương thích provider (Drive/OneDrive, cloud ứng dụng) và thiết bị ở mức hệ điều hành tối thiểu, hỗ trợ trao đổi khóa lai X25519MLKEM768 và ghim khóa có pin dự phòng, hành vi khi provider/thiết bị không đạt mức chọn, và kết luận thẩm định G2; không hạ xuống dưới TLS 1.2 trong bất kỳ trường hợp nào. |
| Siêu dữ liệu | Đệm kích thước kiểu Padmé; gỡ GPS mặc định trong space |

Thư viện ứng viên: `aws-lc-rs` (ưu tiên cho AES-GCM: có tăng tốc phần cứng ARMv8 và đường dự phòng thời gian hằng), `libcrux` (ML-KEM), RustCrypto (`chacha20poly1305`, `aes-gcm`, `argon2`, `ed25519-dalek`), `hpke-rs`, `snow`; `zeroize`/`secrecy` cho bí mật trong bộ nhớ. Danh sách chốt sau G2.

**Cách chọn thuật toán nội dung**

- Máy **mã hóa** chọn thuật toán lúc tạo tệp: có lệnh AES phần cứng → AES-256-GCM; không có → XChaCha20-Poly1305. Mã thuật toán ghi trong phần đầu tệp và nằm trong AAD.
- Mọi máy **giải mã** được cả hai thuật toán. Máy không có lệnh AES vẫn mở được tệp AES-GCM (chậm hơn, qua cài đặt phần mềm thời gian hằng của thư viện).
- Phát hiện lệnh AES dựa vào thư viện (`aws-lc-rs` tự dò CPU), không tự đọc thanh ghi CPU.

## Phương án đã cân nhắc

- **XChaCha20-Poly1305 làm chính** (bản trước của ADR này để ngỏ): nonce 192-bit cho biên an toàn rộng hơn và nhanh trên máy không có lệnh AES, nhưng chậm hơn và tốn pin hơn trên đa số máy mục tiêu có lệnh AES.
- **Tink Streaming AEAD (AES-GCM-HKDF):** có seek sẵn, nhưng không có bản Rust chính thức; cân nhắc lại nếu thư viện STREAM trên Rust không đạt ở G2.

- **Chỉ X25519 (không hậu lượng tử):** đơn giản hơn nhưng không bảo vệ trước thu thập để giải mã sau.
- **libsodium secretstream:** tốt, nhưng không có seek trực tiếp cho video lớn theo cách cần.

## Hệ quả

- **Một DEK chỉ mã hóa một bản rõ.** Sửa, nén lại hay tạo phiên bản mới của tệp đều sinh DEK mới; CẤM mã hóa lại nội dung khác bằng DEK cũ. Với GCM, dùng lại cặp khóa + nonce làm lộ dữ liệu và cho phép giả mạo, nên quy tắc này là bắt buộc (ghi trong `docs/standards/security-rules.md`).
- Mỗi DEK mã hóa không quá 2^32 khúc; với khúc ≥ 64 KiB, giới hạn này vượt xa kích thước tệp tối đa.
- Benchmark G3 đo cả hai thuật toán trên máy tầm trung đại diện và một máy Android không có lệnh AES; nếu kết quả đảo ngược giả định, sửa ADR này trước G2.
- Mọi định dạng mang số phiên bản và mã thuật toán để đổi thuật toán mà không phá dữ liệu cũ.
- Bắt buộc vector kiểm thử, fuzz, mô hình Tamarin/ProVerif cho ghép cặp và cấp khóa space, kiểm toán hai lần (G2, G5).
- Nghi lộ VMK/khóa bọc: VMK/khóa bọc nghi lộ áp F3 xoay epoch/DEK + mã hóa lại, cấm chỉ bọc lại trừ chứng minh G2 DEK không thể đã mở (quyết định CTO mục 7/14); ADR này không khóa thuật toán/chứng minh trước G2.
- Quy tắc viết code ở `docs/standards/security-rules.md`.
