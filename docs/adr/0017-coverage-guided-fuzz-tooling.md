# ADR-0017: Tooling coverage-guided fuzz độc lập, chỉ dữ liệu giả

- **Trạng thái:** Đề xuất, chưa phê duyệt dependency/toolchain mới.
- **Ngày:** 2026-12-28
- **Liên quan:** ADR-0006, ADR-0011, spec §4.3a, G2, [kiểm chứng ứng viên](../design-notes/g2-candidate-verification.md).

## Bối cảnh

Property/corpus và vector Rust đã chạy được; G2 còn yêu cầu fuzz có dẫn hướng độ
phủ cho mọi trình đọc. Tool fuzz không phải primitive mật mã, không được lọt vào
app, backend hay artifact phát hành. Mac chưa có nightly/cargo-fuzz/libfuzzer-sys
trong cache; chủ dự án chỉ cho kiểm cục bộ có giới hạn thời gian/dung lượng, không
chuyển source sang cloud. Không chốt thuật toán, định dạng hay G2 theo ADR này.

## Đề xuất cần review

Dùng cargo-fuzz/libFuzzer với target test-only độc lập (`core/fuzz`), chung hàm
với seed replay stable Rust. Đề xuất direct pin `libfuzzer-sys = 0.4.10`; phải
kiểm version engine/toolchain tương thích, nguồn chính thức, checksum và lockfile
riêng đầy đủ trước khi kích hoạt manifest. Đánh giá ASan trên Mac, chạy ngắn,
dữ liệu giả, trần RSS/disk và lưu nhận xét, không gửi corpus/crash ra ngoài.
Không thêm workflow tự cài đặt, dependency production hoặc chạy cloud.

Các lựa chọn: giữ property/corpus hiện tại để CI nhẹ; bổ sung engine local khi
được review; không đưa engine vào workspace app. Property/replay đã chạy được
nhưng không thay kỳ vọng coverage-guided. Không dùng tool chưa khóa để tuyên bố
đạt. Nếu chưa đủ nguồn lực, dừng ở evidence thật và ghi chặn.

## Hệ quả

Giữ `Cargo.toml.candidate` chưa kích hoạt khi thiếu lock/engine và bốn wrapper
riêng; root lock/gates/AC không đổi. Trước khi chạy engine thật cần review
phạm vi/versions/lock/SHA, kiểm prefix/target/corpus riêng có thể dọn, đo giới
hạn nguồn lực trong khoảng được chủ dự án cho phép; test mọi parser và ghi cả
kết quả incomplete. Xem [harness](../../core/fuzz/README.md).
