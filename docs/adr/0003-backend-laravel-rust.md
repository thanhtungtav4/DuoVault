# ADR-0003: Backend Laravel Rust, nghiệp vụ trong crate `domain` độc lập framework

- **Trạng thái:** Đề xuất (chốt ở G1 sau spike S11)
- **Ngày:** 2026-12-13
- **Liên quan:** kế hoạch §1, §3.4, §7; spike S11

## Bối cảnh

Muốn một ngôn ngữ cho lõi trên máy và toàn bộ server để dùng chung crate định dạng/vé và vector kiểm thử. Laravel Rust cung cấp sẵn routing, model kiểu tĩnh, policy, queue, workflow bền nhiều ngày, broadcasting, feature flag — nhưng đang ở phiên bản beta 0.x.

## Quyết định

- App nghiệp vụ (`backend/app`) dùng **Laravel Rust**, ghim phiên bản chính xác.
- Quy tắc nghiệp vụ (space, quyền, lease, trạng thái) nằm trong **`backend/domain`**, không phụ thuộc framework.
- `token-broker`, `proxy`, `relay` là binary Rust riêng (axum + tokio) trong cùng workspace.

## Phương án đã cân nhắc

- **Axum + sqlx + `apalis`:** ổn định hơn, nhưng tự viết nhiều hơn. Là **đường lùi** nếu S11 không đạt; chi phí chuyển thấp nhờ `domain` độc lập.
- **Laravel PHP + dịch vụ Rust** (kế hoạch v1.1): hệ sinh thái chín, nhưng hai ngôn ngữ, không dùng chung kiểu với lõi.

## Hệ quả

- Rủi ro breaking change của framework beta: theo dõi bản phát hành, nâng cấp có chủ đích.
- Phải tự viết: OTP không mật khẩu, passkey (`webauthn-rs`), chữ ký thiết bị P-256, push APNs/FCM, xác minh thanh toán.
- Xem lại nếu S11 thấy lỗi bảo mật trong auth/session hoặc dự án ngừng phản hồi.
