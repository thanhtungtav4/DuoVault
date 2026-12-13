# Checklist các cổng G0–G6

Định nghĩa đầy đủ của từng cổng ở spec §19; thời lượng và đầu ra ở kế hoạch §5. Mỗi cổng là một GitHub Milestone. Cổng chỉ qua khi mọi ô dưới đây được đánh dấu và người ký ghi tên, ngày vào cuối mục.

Một ô không đạt nhưng vẫn muốn đi tiếp → ghi quyết định chấp nhận rủi ro bằng văn bản (ai quyết, vì sao, khi nào xử lý) ngay dưới ô đó.

## G0 — Duyệt yêu cầu

- [x] Chủ sản phẩm duyệt các mục [Đề xuất] của spec hiện hành và các điểm mở ở spec §18.1 theo hạn chốt. *(13/12/2026, spec 1.17, quyết định D1–D7)*
- [ ] Có data map sơ bộ và mô hình đe dọa dạng bảng.
- [ ] Có danh sách thiết bị thử.
- [x] ADR-0001, 0005, 0007 Chấp nhận; ADR-0008 (kiến trúc app) chốt. *(13/12/2026: ADR-0008 chấp nhận có điều kiện, quyết định D8)*
  - Rủi ro chấp nhận: nếu spike S9 chọn Flutter, UI viết trong G1 phải bỏ; chỉ viết UI tối thiểu cho spike tới khi G1 khóa stack. Người quyết định: chủ dự án.
- [ ] Monorepo, CI và môi trường dev/staging trên VPS chạy được.
- [ ] Backlog spike S1–S11 có đủ câu hỏi, timebox, tiêu chí đạt/loại.

Ký duyệt: ____________________ Ngày: __________

## G1 — Prototype kỹ thuật

- [ ] Báo cáo spike S1–S11 nằm trong `docs/spikes/`.
- [ ] Ma trận iOS→iOS, Android→Android, iOS↔Android cho từng provider (spec §19 G1).
- [ ] Đã khóa stack: native hay Flutter (ADR-0002), Laravel Rust hay Axum (ADR-0003) — chuyển trạng thái ADR.
- [ ] Đã chốt O8, O13 (và O7 nếu đủ dữ liệu).
- [ ] Rủi ro R2, R16 có kết luận.

Ký duyệt: ____________________ Ngày: __________

## G2 — Prototype mật mã và khôi phục

- [ ] Đặc tả định dạng v1 (tệp, manifest, sao lưu, gói chuyển két, bọc khóa, ghép cặp) được duyệt.
- [ ] Vector kiểm thử trong `core/test-vectors/` chạy trên Rust, iOS, Android.
- [ ] Mô hình Tamarin/ProVerif cho ghép cặp, cấp khóa space, đổi epoch.
- [ ] Fuzz trình đọc mọi định dạng đã chạy, lỗi tìm được đã sửa.
- [ ] Thẩm định mật mã độc lập lần 1 xong; phát hiện nghiêm trọng/cao đã xử lý.
- [ ] ADR-0006 chuyển sang Chấp nhận.

Ký duyệt: ____________________ Ngày: __________

## G3 — Benchmark

- [ ] Đã chọn máy tầm trung đại diện và các mức mạng.
- [ ] Đo: mở két, lưới ảnh, khung hình đầu, tua, pin/nhiệt/RAM, chuyển két, độ trễ proxy theo vùng (P50/P95).
- [ ] Chốt O9, O10, kích thước khúc mã hóa, tham số Argon2id.
- [ ] Dự toán chi phí băng thông proxy/relay; quyết định có cần Redis (ADR-0004).

Ký duyệt: ____________________ Ngày: __________

## G4 — Kiểm thử nghiệp vụ

- [ ] [Ma trận truy vết](ac-traceability.md): AC-01…AC-69 đều có test và đạt.
- [ ] Kiểm thử tải, truy cập đồng thời, retry.
- [ ] Tiêm lỗi: provider 429/503, mất vùng, ngắt mạng, tắt app giữa chừng.
- [ ] Nâng cấp từ bản app cũ.
- [ ] Diễn tập khôi phục CSDL server đạt RPO/RTO mục tiêu.

Ký duyệt: ____________________ Ngày: __________

## G5 — Kiểm toán độc lập

- [ ] Kiểm toán app iOS/Android, backend, token broker, proxy, mật mã (lần 2, trên code), chuỗi cung ứng.
- [ ] Lỗ hổng nghiêm trọng/cao đã sửa và kiểm tra lại, hoặc có quyết định phát hành bằng văn bản của chủ sản phẩm và chuyên gia bảo mật.
- [ ] SBOM cho bản phát hành.

Ký duyệt: ____________________ Ngày: __________

## G6 — Phát hành

- [ ] Chính sách riêng tư, điều khoản, tư vấn pháp lý (R15), cơ chế chặn/báo cáo.
- [ ] Chốt O11, O12 (giá, gói).
- [ ] Trang trạng thái chạy trên hạ tầng tách biệt; cơ chế buộc cập nhật; playbook sự cố.
- [ ] Hỗ trợ khách hàng có mẫu trả lời “quên mật khẩu, mất khóa”.
- [ ] Kế hoạch beta kín → phát hành theo tỷ lệ, theo dõi SLO.

Ký duyệt: ____________________ Ngày: __________
