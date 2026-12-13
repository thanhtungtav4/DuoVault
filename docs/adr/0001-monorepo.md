# ADR-0001: Một monorepo cho toàn dự án

- **Trạng thái:** Chấp nhận
- **Ngày:** 2026-12-13
- **Liên quan:** kế hoạch §4, §5 GĐ0

## Bối cảnh

Lõi Rust, app iOS/Android và backend dùng chung định dạng tệp, manifest, vé truy cập và vector kiểm thử. Thay đổi định dạng phải đi cùng lúc ở mọi nơi.

## Quyết định

Một repo `DuoVault` chứa `spec/`, `docs/`, `design/`, `core/`, `ios/`, `android/`, `backend/` (workspace Cargo), `infra/`, `tools/`. Một PR có thể đổi định dạng và mọi bên dùng nó cùng lúc.

## Phương án đã cân nhắc

- **Nhiều repo (core, ios, android, backend):** tách quyền truy cập dễ hơn, nhưng đổi định dạng phải phối hợp nhiều PR và phát hành phiên bản lõi trung gian; dễ lệch vector kiểm thử.

## Hệ quả

- CI phải chỉ chạy phần bị ảnh hưởng (lọc theo đường dẫn) để không chậm.
- CODEOWNERS theo thư mục để kéo đúng người review.
- Xem lại nếu đội lớn tới mức cần phân quyền repo theo nhóm.
