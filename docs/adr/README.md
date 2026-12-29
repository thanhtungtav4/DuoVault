# Sổ quyết định kiến trúc (ADR)

Mỗi quyết định kiến trúc quan trọng được ghi thành một tệp `NNNN-ten-ngan.md` theo [mẫu](0000-template.md). ADR trả lời “vì sao chọn vậy” để người sau không phải đoán hay tranh luận lại.

## Khi nào cần ADR

- Chọn hoặc đổi ngôn ngữ, framework, thư viện mật mã, CSDL, nhà cung cấp hạ tầng.
- Đổi ranh giới giữa các thành phần, hướng phụ thuộc, định dạng dữ liệu dùng chung.
- Kết luận của một spike (S1–S11) dẫn tới chốt hoặc loại một phương án.

## Trạng thái

- **Đề xuất** — đã có hướng, chờ cổng (G0–G6) hoặc spike xác nhận.
- **Chấp nhận** — đang có hiệu lực.
- **Chấp nhận có điều kiện** — đang có hiệu lực, nhưng ghi rõ điều kiện khiến phải viết ADR thay thế.
- **Thay thế bởi ADR-NNNN** — không còn hiệu lực; giữ nguyên tệp, không xóa.

Không sửa nội dung một ADR đã Chấp nhận; muốn đổi thì viết ADR mới và đánh dấu ADR cũ là bị thay thế.

## Danh sách

| ADR | Quyết định | Trạng thái | Chốt ở |
|---|---|---|---|
| [0001](0001-monorepo.md) | Một monorepo cho lõi, app, backend, infra, tài liệu | Chấp nhận | G0 |
| [0002](0002-rust-core-native-apps.md) | Lõi Rust + UniFFI, app native Swift/Kotlin | Đề xuất | G1 (S8, S9) |
| [0003](0003-backend-laravel-rust.md) | Backend Laravel Rust (hiệu năng ngang Axum); đổi sang Axum theo 5 điều kiện; proxy/relay luôn Axum thuần | Đề xuất | G1 (S11) |
| [0004](0004-postgres-queue-no-redis.md) | PostgreSQL cho dữ liệu, queue và workflow; chưa dùng Redis | Đề xuất | G1/G3 |
| [0005](0005-oci-singapore-arm.md) | Oracle Cloud Singapore, một VPS ARM giai đoạn đầu | Chấp nhận, thay thế một phần bởi ADR-0009 | G0 |
| [0006](0006-crypto-primitives.md) | Bộ thuật toán và thư viện mật mã; AES-256-GCM chính, XChaCha20 dự phòng | Đề xuất | G2 |
| [0007](0007-server-never-sees-plaintext.md) | Server không bao giờ thấy bản rõ; xử lý nội dung trên máy | Chấp nhận | — |
| [0008](0008-mobile-app-architecture.md) | Kiến trúc trong app: MVVM (SwiftUI, Compose + Hilt) | Chấp nhận có điều kiện (đường native, chờ S9) | G0 |
| [0009](0009-moi-truong-domain-cach-ly.md) | Môi trường, domain và cách ly dữ liệu thật (D9–D12): Docker cục bộ G0, VPS staging đầu G1, production compartment riêng trước beta thật | Chấp nhận theo CTO, thay thế một phần ADR-0005 | G0/G1, trước beta thật |
| [0010](0010-ve-truy-cap-b-s2.md) | Vé truy cập B-S2 theo chính sách CTO-BS2-01, định dạng và thuật toán chốt ở G1 sau S10, thẩm định ở G2 | Đề xuất | G1 (S10), thẩm định G2 |
| [0011](0011-dinh-dang-v1.md) | Đặc tả định dạng v1 là điều kiện chốt ở G2, không khóa thuật toán hay byte-layout trước thẩm định | Đề xuất | G2 |
| [0012](0012-cloud-ung-dung.md) | Cloud ứng dụng chỉ cho gói trả phí qua broker/proxy, kiến trúc chốt trước M2/beta thật, nhà cung cấp và chi phí do Smith quyết trước G6 | Đề xuất | Trước M2/beta thật; nhà cung cấp/chi phí trước G6 (Smith) |
| [0013](0013-thanh-toan-trong-ung-dung.md) | Thanh toán trong ứng dụng qua IAP/Play Billing với xác minh biên nhận phía server, chốt trước M4, giá và pháp lý do Smith quyết trước G6 | Đề xuất | Trước M4; giá/pháp lý trước G6 (Smith) |
| [0014](0014-phien-dang-nhap.md) | Phiên đăng nhập email OTP: token mờ lưu thẻ HMAC, mức OTP-only, server tự cấp `device_id`; phiên 7 ngày, tối đa 5 phiên | Chấp nhận có điều kiện (chỉ dev cục bộ, dữ liệu giả; còn mở Q8, Q10–Q12) | G1 (S11, khóa thiết bị); pepper/entropy G2 (B-S3) |
| [0015](0015-uniffi-kotlin-jna.md) | Kotlin gọi lõi Rust qua UniFFI và JNA 5.19.1, trước mắt chỉ trong bản Debug của két thử | Đề xuất | Đưa vào Release: ADR mới sau G2 |
| [0017](0017-coverage-guided-fuzz-tooling.md) | Fuzz có dẫn hướng độ phủ bằng libFuzzer trên Rust ổn định, workspace riêng, chỉ dữ liệu giả | Đề xuất | G2 |
| [0018](0018-staging-tam-amd64.md) | Staging tạm AMD64 ngoài OCI, artifact kiểm digest qua SSH; không registry backend | Đề xuất | Smith duyệt sau rehearsal native |
| [0019](0019-kiem-lai-vector-trong-ci.md) | CI chạy lại bộ sinh vector mật mã bằng gói Python ghim mã băm | Đề xuất | G2 |
| [0020](0020-vault-trust-record.md) | Mốc DVTR và xoay thế hệ két cá nhân | Đề xuất | G2 |
