# Quy tắc bảo mật và mật mã khi viết code

Các quy tắc ở đây là **bắt buộc** và ưu tiên hơn [coding-standards.md](coding-standards.md). Thiết kế gốc nằm ở spec §4 (đặc biệt §4.3a); tài liệu này biến thiết kế đó thành luật cho người viết code và người review. Thiết kế mật mã đang ở mức *[Đề xuất]*, chốt ở cổng G2 sau thẩm định độc lập.

Vi phạm quy tắc “PHẢI/CẤM” là lý do đủ để từ chối PR.

## 1. Mật mã

1. **CẤM tự cài đặt thuật toán** (mã hóa, băm, KDF, chữ ký, KEM, giao thức). Chỉ dùng thư viện trong danh sách được duyệt ở ADR-0006 (ví dụ `aws-lc-rs`, `libcrux`, RustCrypto, `hpke-rs`, `snow`). Thêm thư viện mới cần ADR.
2. **CẤM tự ghép chế độ mã hóa.** Nội dung dùng STREAM qua thư viện có sẵn; không tự tạo nonce, tự cắt khúc, tự nối tag.
3. **Toàn bộ mật mã nằm trong `core/`.** App Swift/Kotlin và backend chỉ gọi API cấp cao của lõi (`encrypt_file`, `wrap_key_for_member`…); không gọi CryptoKit, `javax.crypto` hay crate mật mã trực tiếp, trừ thao tác với khóa phần cứng (Secure Enclave / Keystore) qua lớp bọc đã review.
4. **Ngẫu nhiên** chỉ lấy từ CSPRNG của hệ điều hành qua thư viện (`getrandom`/`OsRng`). CẤM `rand::thread_rng` cho khóa, `Math.random`, `arc4random_uniform` cho bí mật.
5. **So sánh bí mật** (tag, token, mã OTP, hash) dùng hàm thời gian hằng (`subtle::ConstantTimeEq` hoặc tương đương).
6. **Một DEK chỉ mã hóa một bản rõ.** Sửa, nén lại hay tạo phiên bản mới của tệp đều sinh DEK mới. CẤM mã hóa lại nội dung khác bằng DEK cũ (với AES-GCM, dùng lại khóa + nonce làm lộ dữ liệu). Nonce khúc chỉ do thư viện STREAM sinh (ADR-0006).
7. **Dữ liệu liên kết (AAD)** mỗi khúc PHẢI gồm phiên bản định dạng, mã thuật toán, ID tệp, ID két/space, epoch (spec §4.3a).
8. **Mọi định dạng có số phiên bản và mã thuật toán.** Trình đọc từ chối phiên bản lạ và mã thuật toán không nằm trong danh sách cho phép; không “thử giải mã đại”.
9. **Đổi định dạng là thay đổi phá tương thích:** cần vector kiểm thử mới, giữ khả năng đọc dữ liệu cũ, 2 người duyệt (CONTRIBUTING §5), và cập nhật đặc tả định dạng.
10. **Vector kiểm thử** cho mọi primitive và định dạng nằm trong `core/test-vectors/`, chạy trên Rust, iOS và Android. Không merge thay đổi mật mã nếu vector chưa qua trên cả ba.
11. **Fuzz** mọi parser định dạng (tệp, manifest, gói sao lưu, gói chuyển két, vé). Lỗi fuzz tìm được thành test hồi quy.

## 2. Khóa và bí mật trong bộ nhớ

1. Kiểu chứa khóa PHẢI bọc trong `secrecy::SecretBox`/`Zeroizing` (Rust); không `Clone`, không `Debug`/`Display` in ra giá trị, không `Serialize` ngoài hàm bọc khóa chính thức.
2. Giữ bí mật trong bộ nhớ ngắn nhất có thể; xóa (zeroize) ngay khi dùng xong và khi két bị khóa.
3. Bí mật vượt qua FFI sang Swift/Kotlin chỉ khi bắt buộc (ví dụ khóa khôi phục hiển thị một lần); bên app xóa bộ đệm sau khi dùng.
4. **CẤM ghi bản rõ ra đĩa**, kể cả tệp tạm, cache ảnh thu nhỏ, cache trình phát. Trình phát nhận khúc đã giải mã trong bộ nhớ.
5. Khóa phần cứng: dùng Secure Enclave / Android Keystore (ưu tiên StrongBox), yêu cầu sinh trắc học, mất hiệu lực khi thêm sinh trắc học mới (spec §4.3a).

## 3. Server không bao giờ thấy bản rõ

1. Backend, `proxy`, `relay` chỉ xử lý ciphertext và siêu dữ liệu tối thiểu. CẤM thêm endpoint nhận ảnh/video rõ, khóa két, mật khẩu két, khóa khôi phục.
2. CẤM xử lý nội dung phía server (nén, tạo ảnh thu nhỏ, nhận diện). Mọi việc đó làm trên máy (ADR-0007).
3. Tên đối tượng trên cloud là ngẫu nhiên; kích thước đã được đệm (Padmé) trước khi mã hóa.
4. Refresh token của provider chỉ `token-broker` giải mã được (khóa trong OCI Vault). CẤM API trả refresh token ra ngoài; CẤM ghi token vào log hay CSDL dạng rõ.

## 4. Log, metric, báo lỗi

CẤM đưa vào log, trace, metric, Sentry, analytics:

- khóa, nonce, token, mã OTP, mật khẩu, khóa khôi phục, chữ ký, vé truy cập;
- tên tệp, chú thích, album, EXIF, vị trí, ảnh chụp màn hình;
- email, số điện thoại, tên hiển thị (dùng ID nội bộ ngẫu nhiên thay thế);
- nội dung request/response body.

Được phép: ID nội bộ, mã lỗi, độ trễ, kích thước đã đệm, phiên bản app/định dạng.

- Bộ lọc dữ liệu của Sentry/OpenTelemetry PHẢI bật ở cả app và server, và có test (AC-69).
- Quan hệ chia sẻ và thời điểm truy cập là dữ liệu nhạy cảm: lưu theo thời hạn trong data map (spec §4.2).

## 5. Xác thực, phiên, quyền

1. Mọi yêu cầu API từ app được ký bằng khóa thiết bị (P-256) và có chống phát lại (spec §4.4).
2. Kiểm tra quyền **ở server** cho mọi thao tác, dựa trên ma trận quyền trong `domain`; app chỉ ẩn nút, không thay thế kiểm tra.
3. Thao tác nhạy cảm (đổi email, xóa tài khoản, chuyển chủ, xuất két, thêm thiết bị) yêu cầu xác thực lại.
4. Vé truy cập (`contracts`) ngắn hạn, ký Ed25519, gắn với thiết bị và phạm vi cụ thể; dịch vụ nhận vé kiểm tra chữ ký, hạn, phạm vi trước khi làm gì khác.
5. Rate limit cho OTP, đăng nhập, lời mời, mọi endpoint không cần xác thực.

## 6. Phụ thuộc và chuỗi cung ứng

- Ghim phiên bản (`Cargo.lock`, `Package.resolved`, Gradle version catalog + lockfile).
- `cargo deny`, `cargo audit`, Dependabot bật cho mọi hệ sinh thái; SBOM (Syft) cho mỗi bản phát hành.
- Phụ thuộc mới trong `core/` hoặc `token-broker/` cần người duyệt bảo mật.
- Build phát hành chỉ từ CI, có ký; không phát hành từ máy cá nhân.

## 7. Bí mật của dự án

- CẤM commit bí mật: khóa API, chứng chỉ, khóa ký app, `.env`, tệp cấu hình chứa mật khẩu. `.gitignore` đã chặn `.env`; dùng `.env.example` với giá trị giả.
- Bí mật vận hành ở OCI Vault; khóa ký app ở GitHub Environments có duyệt.
- Dữ liệu thử là dữ liệu giả. CẤM dùng ảnh, email, số điện thoại thật của bất kỳ ai trong test, mockup, ảnh chụp màn hình PR.
- Lỡ commit bí mật: thu hồi/xoay khóa ngay rồi mới dọn lịch sử — xóa commit không làm khóa an toàn trở lại.

## 8. Checklist review cho PR có ảnh hưởng bảo mật

- [ ] Không tự cài đặt hay tự ghép primitive.
- [ ] Bí mật được bọc, không in ra, được xóa sau khi dùng.
- [ ] Không có đường ghi bản rõ ra đĩa hay gửi lên server.
- [ ] Log/trace/báo lỗi không chứa dữ liệu ở mục 4.
- [ ] Định dạng có phiên bản; trình đọc từ chối đầu vào lạ; có vector và fuzz.
- [ ] Quyền được kiểm ở server; thao tác nhạy cảm có xác thực lại.
- [ ] Phụ thuộc mới đã được duyệt và ghim.
