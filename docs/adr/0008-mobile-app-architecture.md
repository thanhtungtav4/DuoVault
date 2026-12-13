# ADR-0008: Kiến trúc trong app di động

- **Trạng thái:** Chấp nhận có điều kiện (G0, 13/12/2026) — áp dụng cho đường native; điều kiện ở mục Hệ quả
- **Ngày:** 2026-12-13
- **Liên quan:** kế hoạch §3.6 nhóm A

## Bối cảnh

Cần một kiến trúc ít phụ thuộc ngoài, dễ kiểm toán, phù hợp khuyến nghị chính thức của từng nền tảng.

## Quyết định

- **iOS:** SwiftUI, MVVM, Swift Concurrency; DI bằng khởi tạo thủ công. ViewModel dùng `ObservableObject` vì iOS 16 chưa có Observation (`@Observable` cần iOS 17); chuyển sang Observation khi nâng mức tối thiểu lên iOS 17.
- **Android:** Jetpack Compose + MVVM, Coroutines/Flow, Hilt.
- **Mạng:** lõi Rust làm API thường (`reqwest` + `rustls`); tải lên/tải về lớn và chạy nền dùng API hệ điều hành (background `URLSession`, WorkManager) trên tệp **đã mã hóa**.
- **Binding:** `uniffi-bindgen`, XCFramework (iOS), `cargo-ndk` (Android); phát hành nội bộ dạng Swift Package và AAR.

## Phương án đã cân nhắc

- **The Composable Architecture (iOS):** chặt chẽ, nhưng thêm phụ thuộc lớn.
- **Koin (Android):** nhẹ hơn Hilt, ít kiểm tra lúc build.
- **Mọi mạng qua lõi Rust:** iOS chỉ cho chạy nền đáng tin qua `URLSession`.

## Hệ quả

- **Điều kiện của việc chấp nhận (quyết định D8 ở G0):** ADR-0002 (native hay Flutter) chỉ chốt ở G1 sau spike S8/S9. Nếu S9 kết luận Flutter + lõi Rust tốt hơn rõ rệt trên S4/S5, viết ADR mới thay thế ADR này. Rủi ro đã chấp nhận: UI viết trong G1 có thể phải bỏ; giới hạn bằng cách chỉ viết UI tối thiểu cho spike tới khi G1 khóa stack. Lõi Rust không bị ảnh hưởng vì dùng chung cho cả hai hướng.

- Hai codebase UI riêng; chia sẻ token thiết kế từ mockup v2.
- Tệp chờ tải lên luôn là ciphertext trên đĩa.
