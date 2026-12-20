# ADR-0003: Backend Laravel Rust, nghiệp vụ trong crate `domain` độc lập framework

- **Trạng thái:** Đề xuất (chốt ở G1 sau spike S11)
- **Ngày:** 2026-12-13 (sửa 2026-12-13: thêm phân tích hiệu năng và tiêu chí đổi sang Axum)
- **Liên quan:** kế hoạch §1, §3.4, §7; spike S11

## Bối cảnh

Muốn một ngôn ngữ cho lõi trên máy và toàn bộ server để dùng chung crate định dạng/vé và vector kiểm thử. Laravel Rust cung cấp sẵn routing, model kiểu tĩnh, policy, queue, workflow bền nhiều ngày, broadcasting, feature flag — nhưng đang ở phiên bản beta 0.x.

**Hiệu năng không phải lý do để chọn giữa Laravel Rust và Axum.** Laravel Rust chạy trên chính Axum/Tokio, nên tốc độ xử lý request và mức dùng RAM của hai lựa chọn gần như ngang nhau. Đường dữ liệu nặng (luồng video, chuyển két) đi qua `proxy` và `relay`, vốn là Axum/hyper thuần và không dùng Laravel Rust. API nghiệp vụ (tài khoản, space, quyền, lease) có lưu lượng nhỏ, không phải nút thắt.

Khác biệt thật nằm ở **tốc độ viết code** (Laravel Rust có sẵn queue, workflow, policy, broadcasting) và **độ ổn định** (Laravel Rust đang beta 0.x, Axum đã ổn định và được dùng rộng rãi).

## Quyết định

- App nghiệp vụ (`backend/app`) dùng **Laravel Rust**, ghim phiên bản chính xác.
- Quy tắc nghiệp vụ (space, quyền, lease, trạng thái) nằm trong **`backend/domain`**, không phụ thuộc framework.
- `token-broker`, `proxy`, `relay` là binary Rust riêng (axum + tokio + hyper) trong cùng workspace, **không** phụ thuộc Laravel Rust, để đường dữ liệu nặng nhất luôn trên nền ổn định và tối ưu được trực tiếp.

**Đổi sang Axum + sqlx + `apalis` ngay khi gặp một trong các điều kiện sau** (ở S11 hoặc bất kỳ lúc nào trước G5):

1. Phát hiện lỗi bảo mật trong auth, session, mã hóa hoặc xử lý request của framework mà dự án upstream chưa sửa trong thời hạn chấp nhận được.
2. Workflow nhiều ngày hoặc queue driver database mất/lặp job khi deploy giữa chừng hoặc khởi động lại.
3. Một lần nâng cấp phiên bản buộc sửa quá ~2 ngày công, hoặc phải ghim bản cũ có lỗi đã biết.
4. Dự án upstream ngừng phát hành hoặc không phản hồi issue nghiêm trọng trong khoảng 1 tháng.
5. Benchmark G3 cho thấy lớp framework (không phải CSDL hay mạng) chiếm phần đáng kể độ trễ API.

## Phương án đã cân nhắc

- **Axum + sqlx + `apalis`:** hiệu năng tương đương, ổn định hơn, nhưng tự viết nhiều hơn (workflow bền nhiều ngày, policy, broadcasting). Là **đường lùi** nếu S11 không đạt; chi phí chuyển thấp nhờ `domain` độc lập.
- **Laravel PHP + dịch vụ Rust** (kế hoạch v1.1): hệ sinh thái chín, nhưng hai ngôn ngữ, không dùng chung kiểu với lõi.

## Hệ quả

- Rủi ro breaking change của framework beta: theo dõi bản phát hành, nâng cấp có chủ đích.
- Phải tự viết: OTP không mật khẩu, passkey (`webauthn-rs`), chữ ký thiết bị P-256 (ứng viên, chưa chốt — chốt ADR G1/G2), push APNs/FCM, xác minh thanh toán.
- Xem lại nếu S11 thấy lỗi bảo mật trong auth/session hoặc dự án ngừng phản hồi.
