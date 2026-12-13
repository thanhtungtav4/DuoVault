# ADR-0002: Lõi Rust dùng chung qua UniFFI, app native Swift/Kotlin

- **Trạng thái:** Đề xuất (chốt ở G1 sau spike S8, S9)
- **Ngày:** 2026-12-13
- **Liên quan:** kế hoạch §1, §3.1–3.3; spec §4.3, §14.1

## Bối cảnh

Định dạng mã hóa, manifest, giao thức ghép cặp và máy trạng thái phải giống hệt nhau trên iOS và Android, có vector kiểm thử chung. Các phần khó nhất (phát video giải mã theo luồng, Secure Enclave/Keystore, chống chụp, chạy nền, mạng cục bộ) phụ thuộc sâu vào nền tảng.

## Quyết định

- Một lõi **Rust** chứa mật mã, định dạng, manifest, máy trạng thái; xuất sang Swift/Kotlin bằng **UniFFI**.
- App **Swift + SwiftUI** (iOS 16+) và **Kotlin + Jetpack Compose** (Android 10+).

## Phương án đã cân nhắc

- **Flutter + lõi Rust (flutter_rust_bridge):** tiết kiệm UI nhưng trình phát, chống chụp, khóa phần cứng, chạy nền vẫn phải viết native; thêm một lớp cầu nối. So sánh thực tế ở S9.
- **Viết mật mã riêng trên mỗi nền tảng:** hai bản cài đặt, khó giữ khớp, gấp đôi phạm vi kiểm toán.

## Hệ quả

- Cần kỹ sư Rust cho lõi; build lõi cho mọi kiến trúc trong CI (XCFramework, `cargo-ndk`).
- Kích thước binary và thời gian build đo ở S8.
- Nếu S9 chọn Flutter: viết ADR thay thế, giữ nguyên lõi Rust.
