# ADR-0017: Tooling coverage-guided fuzz độc lập, chỉ dữ liệu giả

- **Trạng thái:** Đề xuất. Smith cho làm fuzz ngày 29/12/2026; chờ review chéo trước khi chấp nhận.
- **Ngày:** 2026-12-29
- **Liên quan:** ADR-0006, ADR-0011, spec §4.3a, G2, [kiểm chứng ứng viên](../design-notes/g2-candidate-verification.md).

## Bối cảnh

G2 yêu cầu fuzz mọi trình đọc định dạng. Bài thử property và corpus trong CI không
có dẫn hướng độ phủ. Công cụ fuzz không được lọt vào app, backend hay bản phát hành.

## Quyết định đề xuất

- Dùng libFuzzer qua `libfuzzer-sys` ghim đúng 0.4.13. `core/fuzz` là workspace riêng nên đồ
  thị phụ thuộc của app và backend không đổi.
- Phiên bản thư viện lấy từ `Cargo.lock` chính mỗi lần chạy; script dừng nếu cargo chọn
  bản khác, để fuzz luôn kiểm đúng mã mà app dùng.
- Dùng đúng Rust 1.90 của repo. Cờ đo độ phủ (`sancov-module`) chạy được trên bản
  ổn định, nên không cần nightly hay `cargo-fuzz`.
- Không chạy ASan: ASan cần nightly, còn lõi cấm `unsafe`. Thứ cần bắt là panic, tràn
  số, cấp phát quá mức và nhận nhầm dữ liệu bị sửa; bản dựng fuzz bật
  `debug-assertions` và `overflow-checks`.
- Chạy bằng tay trên Mac. Không thêm workflow, không gửi corpus hay ca lỗi ra ngoài.

## Phương án khác

- `cargo-fuzz` + nightly: thêm một toolchain chỉ để có ASan. Xem lại khi cần kiểm mã
  `unsafe` trong thư viện phụ thuộc.
- Chỉ giữ property test: nhẹ, nhưng không đủ yêu cầu G2.

## Hệ quả

Hai gói phụ của libFuzzer (`arbitrary`, `jobserver`) không khóa trong repo; chấp nhận vì
chỉ chạy bằng tay trên máy phát triển với dữ liệu giả.
