# Vector kiểm thử

Vector cho mọi primitive và định dạng (spec §4.3, §14.1; security-rules §1.10). Cùng một bộ vector chạy trên Rust, iOS và Android.

Chưa có vector định dạng: được thêm cùng đặc tả định dạng v1 ở Giai đoạn 2 (cổng G2).

## Chỉ server, chỉ chạy trên Rust

Hàm băm có khóa của server không có trong bản di động (ADR-0014, Q6), nên hai tệp này không chạy trên iOS/Android. Người duyệt bảo mật cần xác nhận ngoại lệ này với security-rules §1.10.

| Tệp | Nội dung |
|---|---|
| `rfc4231-hmac-sha256.json` | Bảy ca HMAC-SHA-256 của RFC 4231 §4; ca 5 cắt còn 128 bit |
| `server-digest-v1.json` | Cách tách miền và ghép trường của `core/server-digest`, tính độc lập bằng `hmac` của Python. Khóa là mẫu đếm, không dùng ở đâu khác |
