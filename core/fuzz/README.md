# Kiểm đầu vào ứng viên G2, dữ liệu giả

**Đây chưa phải kết quả coverage-guided fuzz.** Bốn target (`parser`, `unseal`,
`manifest`, `rollback`) dùng chung hàm với bài thử stable Rust trong
`vault-crypto/tests/fuzz_seed_replay.rs`. Không dùng thiết bị, dịch vụ, dữ liệu
hay khóa thật. Chạy chỉ tại Mac, không chuyển source ra máy khác.

```bash
bash tools/core/replay_fuzz_seeds.sh
```

Lệnh sinh 28 seed từ vector giả đã có, đối chiếu byte với seed Rust, chạy seed
và ba mutation giới hạn/seed, kiểm graph rollback hữu hạn (0–2 links), offline
với `Cargo.lock` hiện hành và một build job; tự dọn corpus tạm của nó. Không cài
nightly, không chạy ASan hay engine. Các kiểm xác thực chỉ đòi từ chối biến đổi
một bit của ciphertext/chữ ký mẫu xác định, không giả định mọi byte khác mẫu đều
không hợp lệ. Password parser luôn nhận header nhưng chỉ chạy KDF với cost của
vector giả đã biết; không tạo tải KDF tùy ý. Graph dùng oracle độc lập cho
sequence/parent link, scope và epoch floor; không mô hình lưu bền trên thiết bị.

`Cargo.toml.candidate` và bốn wrapper `fuzz_targets/` là **đề xuất** cho
cargo-fuzz (libfuzzer-sys 0.4.10), chưa kích hoạt crate fuzz: không có lockfile
riêng đã xác minh vì engine và dependency chưa có trong cache Mac. Không đổi
đuôi `.candidate` hoặc chạy tải dependency nếu chưa review ADR-0017, pin
nightly/tool engine/lock tương thích, kiểm dung lượng đủ và có quyết định chạy
local. Không thêm engine vào workspace app, CI hay `Cargo.lock` chính. Khi được
phép và đủ nguồn lực, chạy bounded time/RSS/disk trên corpus giả, ghi exact
seed/runs/coverage/crashes/sanitizer, giữ artifact riêng và dọn phần do lần chạy
đó tạo. Không lấy compile hoặc replay thay cho coverage-guided fuzz; không tick G2.
