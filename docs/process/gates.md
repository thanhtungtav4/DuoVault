# Checklist các cổng G0–G6

Định nghĩa đầy đủ của từng cổng ở spec §19; thời lượng và đầu ra ở kế hoạch §5. Mỗi cổng là một GitHub Milestone. Cổng chỉ qua khi mọi ô dưới đây được đánh dấu và người ký ghi tên, ngày vào cuối mục.

Một ô không đạt nhưng vẫn muốn đi tiếp → ghi quyết định chấp nhận rủi ro bằng văn bản (ai quyết, vì sao, khi nào xử lý) ngay dưới ô đó.

## Ranh giới thành phần (tóm tắt, không thay ADR)

- **`core` (Rust):** mật mã, định dạng tệp/manifest/sao lưu, cây khóa; dùng chung cho iOS, Android và phía server khi cần đọc trường không mã hóa của manifest. Không chứa logic nghiệp vụ/quyền. Trích: kế hoạch §2–§3.3, [ADR-0002](../adr/0002-rust-core-native-apps.md), [ADR-0006](../adr/0006-crypto-primitives.md), [ADR-0007](../adr/0007-server-never-sees-plaintext.md).
- **Mobile (iOS/Android):** UI, vòng đời app, API hệ điều hành (phát video, chạy nền, sinh trắc học, Keychain/Keystore), gọi `core` qua binding. Kiến trúc app native là chấp nhận có điều kiện (D8), stack chỉ khóa ở G1 sau S8/S9. Trích: [ADR-0008](../adr/0008-mobile-app-architecture.md), [ADR-0002](../adr/0002-rust-core-native-apps.md).
- **`backend`:** app nghiệp vụ giữ mọi quyết định quyền; `token-broker` duy nhất chạm refresh token; `proxy`/`relay` chỉ thực thi vé hợp lệ, không tự quyết quyền. Kiểu dùng chung ở crate `contracts`. Trích: kế hoạch §3.4, [ADR-0003](../adr/0003-backend-laravel-rust.md), [ADR-0004](../adr/0004-postgres-queue-no-redis.md), [ADR-0005](../adr/0005-oci-singapore-arm.md).
- Ranh giới trên là tóm tắt để đọc checklist; khi mâu thuẫn, ADR/spec/plan gốc thắng và điểm mâu thuẫn ghi thành mục chờ thống nhất, không tự sửa tại đây.

## G0 — Duyệt yêu cầu

- [x] Chủ sản phẩm duyệt các mục [Đề xuất] của spec hiện hành và các điểm mở ở spec §18.1 theo hạn chốt. *(13/12/2026, spec 1.17, quyết định D1–D7; bản làm lại [g0-decisions-needed.md](g0-decisions-needed.md) 19/12/2026 — nội dung từng mã D1–D7 thất lạc, chờ Smith xác nhận lại)*
- [x] Có data map sơ bộ và mô hình đe dọa dạng bảng. *([data-map.md](data-map.md), [threat-model.md](threat-model.md) TM-001…TM-009, bản làm lại 19/12/2026)*
- [x] Có danh sách thiết bị thử. *([test-devices.md](test-devices.md), bản làm lại 19/12/2026; còn thiếu máy Android thật theo O9, bổ sung trước S4–S7)*
- [x] ADR-0001, 0005, 0007 Chấp nhận; ADR-0008 (kiến trúc app) chốt. *(13/12/2026: ADR-0008 chấp nhận có điều kiện, quyết định D8)*
  - Rủi ro chấp nhận: nếu spike S9 chọn Flutter, UI viết trong G1 phải bỏ; chỉ viết UI tối thiểu cho spike tới khi G1 khóa stack. Người quyết định: chủ dự án.
- [ ] Monorepo, CI và môi trường dev/staging trên VPS chạy được.
  - Chưa đánh dấu: chưa chứng minh được chạy trên máy này, VPS đang hoãn (D10) và domain chưa chọn (D11) — xem [g0-decisions-needed.md](g0-decisions-needed.md) mục 4. Không phải quyết định chấp nhận rủi ro; ô này chờ bằng chứng chạy thật.
  - **Xung đột chưa thống nhất:** kế hoạch Giai đoạn 0 yêu cầu dựng VPS OCI cho dev/staging và [ADR-0005](../adr/0005-oci-singapore-arm.md) (Chấp nhận cho dev, staging, beta kín) giả định một VPS Singapore chạy Docker Compose, trong khi D10 hoãn VPS và D11 chưa chọn domain. Chưa rõ D10/D11 hoãn tới khi nào/điều kiện gì, nên chưa kết luận được ô này sai tiêu chí hay chỉ chưa tới hạn.
- [x] Backlog spike S1–S11 có đủ câu hỏi, timebox, tiêu chí đạt/loại. *([spike-backlog.md](spike-backlog.md), bản làm lại 19/12/2026; timebox là đề xuất chờ Smith duyệt trước khi chạy — tick này chỉ khẳng định backlog tồn tại, chưa phải duyệt timebox/lịch chạy, và **chưa khẳng định tiêu chí bảo mật của các spike đã đủ** cho tới khi danh sách kiểm thử âm tối thiểu B-S4 (S1/S2/S6/S8/S9/S10/S11 trong [spike-backlog.md](spike-backlog.md)) được duyệt cùng timebox)*

### Chưa đủ điều kiện ký G0 (chờ PO quyết)

Tick ô D1–D7 và tick backlog spike **chưa đủ để ký G0**: nội dung từng mã D1–D7 còn thất lạc chờ Smith xác nhận lại, timebox spike và danh sách kiểm thử âm B-S4 chưa được duyệt (tick backlog chỉ khẳng định backlog tồn tại, chưa khẳng định tiêu chí bảo mật đủ), các điểm mở bắt buộc B-S1–B-S3 đã ghi nhận với hạn chốt G1/G2 trong [threat-model.md](threat-model.md)/[data-map.md](data-map.md) nhưng chưa chốt thiết kế, và ô monorepo/CI/VPS ở trên chưa đạt. Ba đường xử lý ô VPS dưới đây là **đề xuất chờ PO (Smith) chọn một**, tài liệu này không tự chọn thay:

1. **Hoãn ký G0** tới khi VPS dev/staging dựng và chứng minh chạy được (kèm domain nếu tiêu chí giữ nguyên); ghi rõ mốc/điều kiện hết hoãn của D10 và thời điểm chọn domain của D11.
2. **Waiver của PO kèm hạn:** ký G0 với quyết định chấp nhận rủi ro bằng văn bản cho ô VPS, ghi ai quyết, vì sao, hạn xử lý cụ thể và hệ quả nếu quá hạn (ví dụ spike nào bị chặn khi chưa có VPS/domain).
3. **Sửa tiêu chí ô này thành Docker cục bộ theo D9:** thay yêu cầu "dev/staging trên VPS" bằng bằng chứng monorepo/CI/Docker cục bộ chạy được, đồng thời ghi rõ phần nào của kế hoạch Giai đoạn 0 và [ADR-0005](../adr/0005-oci-singapore-arm.md) bị hoãn/đổi theo và cổng nào kiểm chứng lại trên VPS.

Trước khi PO chọn một trong ba đường và các ô còn lại đạt (hoặc có waiver tương ứng), ô ký dưới đây để trống.

Ký duyệt: ____________________ Ngày: __________

## G1 — Prototype kỹ thuật

- [ ] Báo cáo spike S1–S11 nằm trong `docs/spikes/`.
- [ ] Ma trận iOS→iOS, Android→Android, iOS↔Android cho từng provider (spec §19 G1).
- [ ] Đã khóa stack: native hay Flutter (ADR-0002), Laravel Rust hay Axum (ADR-0003) — chuyển trạng thái ADR.
- [ ] [ADR-0004](../adr/0004-postgres-queue-no-redis.md) (PostgreSQL cho queue/workflow, chưa Redis) được xác nhận ở G1 dựa trên kết quả queue/workflow của spike S11 (không mất/lặp job khi deploy/khởi động lại giữa chừng); tải queue đo tiếp ở G3. **Ai xác nhận: chờ PO chỉ định** (ví dụ Tech Lead xác nhận kỹ thuật, PO duyệt) — chưa ghi tên/vai trò chốt tại đây.
- [ ] Đã chốt O8, O13 (và O7 nếu đủ dữ liệu).
  - **Hạn O8 chờ thống nhất spec/gates:** spec §18.1 ghi O8 hạn G1/G2, checklist này đang ghi chốt ở G1. Chưa tự sửa spec hay tự dời hạn; PO/Lead thống nhất một hạn duy nhất trước khi G1 bắt đầu, dựa trên kết quả S10.
- [ ] Rủi ro R2, R16 có kết luận.
- [ ] Báo cáo spike ghi kết quả từng ca kiểm thử âm đăng ký trước B-S4 (S1/S2/S6/S8/S9/S10/S11); ca âm nào cho truy cập/thao tác được đã ghi thành phát hiện chặn kèm hệ quả, không tính là đạt.
- [ ] Ba điểm mở B-S2 đã chốt hoặc có hạn chốt G2 rõ ràng: epoch-fence khi commit upload epoch cũ sau xoay epoch, giới hạn prefetch vé + cách đo độ trễ thu hồi tối đa gồm vé đã cấp, proof-of-possession gắn vé với thiết bị (AC-23, AC-66; xem [threat-model.md](threat-model.md) mục B-S2).
- [ ] Broker-side authorization và khả năng xóa của proxy đã chốt thiết kế: broker tự kiểm tra ủy quyền từng thao tác, vé đọc không thành quyền xóa (xem [threat-model.md](threat-model.md) mục điểm không chặn).

Ký duyệt: ____________________ Ngày: __________

## G2 — Prototype mật mã và khôi phục

- [ ] Đặc tả định dạng v1 (tệp, manifest, sao lưu, gói chuyển két, bọc khóa, ghép cặp) được duyệt.
- [ ] Vector kiểm thử trong `core/test-vectors/` chạy trên Rust, iOS, Android.
- [ ] Mô hình Tamarin/ProVerif cho ghép cặp, cấp khóa space, đổi epoch.
- [ ] Fuzz trình đọc mọi định dạng đã chạy, lỗi tìm được đã sửa.
- [ ] Thẩm định mật mã độc lập lần 1 xong; phát hiện nghiêm trọng/cao đã xử lý.
- [ ] ADR-0006 chuyển sang Chấp nhận.
- [ ] B-S1 đã chốt trong đặc tả/mô hình: neo tin cậy phiên bản manifest cho máy mới/cài lại/khôi phục sao lưu, ràng buộc chữ ký với quyền người ký + epoch + policy-version, xử lý fork/split-view và đầu độc phiên bản, giới hạn rollback còn lại ghi rõ; AC-52 có ca máy mới và ca split-view (xem [threat-model.md](threat-model.md) mục B-S1).
- [ ] B-S3 đã chốt: thẻ OTP/mã mời/session dùng HMAC pepper ngoài CSDL + so sánh hằng thời gian, entropy tối thiểu mã mời đã đặt số, và danh mục bí mật vận hành ở [data-map.md](data-map.md) mục 8 (khóa ký app/CI secrets, mTLS app–broker, credential CSDL riêng từng dịch vụ, Object Storage, `APP_KEY`/session framework, webhook cửa hàng) có nơi giữ/người dùng/xoay khóa.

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
- [ ] Định nghĩa mức phiên OTP đã chốt và bộ kiểm thử IDOR bao phủ phiên chỉ-OTP, thành viên sai quyền, tài khoản khác truy cập space/đối tượng không thuộc về mình.
- [ ] Kiểm thử race quota/lời mời/máy chính: thao tác đồng thời tranh chấp cho kết quả xác định (một thắng, một bị từ chối rõ ràng), không vượt quota/dùng lại lời mời/hai máy chính cùng lúc.

Ký duyệt: ____________________ Ngày: __________

## G5 — Kiểm toán độc lập

- [ ] Kiểm toán app iOS/Android, backend, token broker, proxy, **relay**, mật mã (lần 2, trên code), chuỗi cung ứng.
- [ ] Kiểm toán đường **cloud/provider và OAuth**: phạm vi quyền, vòng đời refresh/access token (gồm proxy cầm access token nếu chọn đường đó ở G1/G2), xét duyệt OAuth của provider, xóa/thu hồi phía provider.
- [ ] Kiểm toán **metadata**: danh mục metadata thực tế so với [data-map.md](data-map.md), log/analytics/push không lộ nội dung hay quan hệ chia sẻ ngoài mức đã công bố; payload Grafana Cloud/push/email/Sentry đúng allowlist ở [data-map.md](data-map.md) mục 7.
- [ ] Lỗ hổng nghiêm trọng/cao đã sửa và kiểm tra lại, hoặc có quyết định phát hành bằng văn bản của chủ sản phẩm và chuyên gia bảo mật.
- [ ] SBOM cho bản phát hành.

Ký duyệt: ____________________ Ngày: __________

## G6 — Phát hành

- [ ] Chính sách riêng tư, điều khoản, tư vấn pháp lý (R15), cơ chế chặn/báo cáo.
- [ ] Chốt O11, O12 (giá, gói).
- [ ] Trang trạng thái chạy trên hạ tầng tách biệt; cơ chế buộc cập nhật; playbook sự cố.
- [ ] Hỗ trợ khách hàng có mẫu trả lời “quên mật khẩu, mất khóa”.
- [ ] Kế hoạch beta kín → phát hành theo tỷ lệ, theo dõi SLO.
- [ ] Trước beta có người dùng thật: đồng vị trí một VPS (app/broker/proxy/relay/CSDL cùng máy, TM-006) đã có chấp nhận rủi ro bằng văn bản kèm hạn tách máy, hoặc đã tách token-broker/proxy/relay; biện pháp chống Sybil/lạm dụng relay đã chốt và kiểm chứng.

Ký duyệt: ____________________ Ngày: __________
