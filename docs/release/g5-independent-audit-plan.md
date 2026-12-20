# Kế hoạch kiểm toán độc lập G5 DuetVault (nháp)

> **NHÁP CHƯA HIỆU LỰC — KHÔNG CÔNG BỐ.** Đây là kế hoạch nháp nội bộ, **không phải tư vấn pháp lý**, chưa chọn đơn vị kiểm toán và chưa cam kết ngân sách/lịch. Đơn vị kiểm toán, ngân sách, điều khoản hợp đồng và việc phát hành phải được **Smith duyệt** (chi tiền/pháp lý/phát hành thuộc Smith). Kế hoạch này **không tick ô G5 nào** trong [gates.md](../process/gates.md); cổng chỉ qua khi có bằng chứng và chữ ký theo vai. Chỉ mục: [README.md](README.md).

- **Đơn vị kiểm toán:** [SMITH/PHÁP LÝ CHỐT: đơn vị kiểm toán độc lập, tiêu chí độc lập/xung đột lợi ích]
- **Ngân sách và lịch:** [SMITH/PHÁP LÝ CHỐT: ngân sách kiểm toán, mốc bắt đầu/kết thúc, điều khoản thanh toán]
- **Công bố kết quả:** [SMITH/PHÁP LÝ CHỐT: có công bố tóm tắt kiểm toán hay không, phạm vi và người duyệt công bố]

## 1. Mục tiêu và nguyên tắc

Kiểm toán độc lập lần 2 trên code thật (lần 1 là thẩm định thiết kế mật mã ở G2), khớp phạm vi G5 trong [gates.md](../process/gates.md) và spec §19. Nguyên tắc:

- Kiểm toán trên bản dựng/ứng cử viên phát hành xác định (commit, bản dựng iOS/Android, cấu hình hạ tầng), không kiểm toán trên mô tả.
- Chỉ dữ liệu giả trong môi trường kiểm toán; không đưa dữ liệu người dùng thật, secret production hay khóa thật cho đơn vị kiểm toán. Quyền truy cập cấp tối thiểu, có hạn, thu hồi sau kiểm toán.
- Phát hiện nghiêm trọng/cao phải sửa và **kiểm tra lại (re-test)**; hoặc có quyết định phát hành bằng văn bản của Smith và chuyên gia bảo mật ghi rõ rủi ro còn lại. Không tự hạ mức nghiêm trọng để qua cổng.
- Kết quả kiểm toán không tự tick cổng; Ember CTO ký phần kỹ thuật, Smith xác nhận phần chi tiền/pháp lý/phát hành.

## 2. Phạm vi kiểm toán

| # | Hạng mục (khớp gates G5) | Nội dung kiểm tra tối thiểu | Bằng chứng đầu ra |
|---|---|---|---|
| 1 | App iOS/Android, backend, token-broker, proxy, **relay**, mật mã trên code, chuỗi cung ứng | Rà soát code và kiểm thử xâm nhập các ranh giới: app↔core, app nghiệp vụ, token-broker (duy nhất chạm refresh token), proxy thực thi vé, relay chuyển két/lưu tạm; định dạng tệp/manifest/sao lưu, cây khóa, epoch, ghép cặp | Báo cáo phát hiện theo mức, bản dựng đã kiểm, phạm vi loại trừ nếu có |
| 2 | Đường **cloud/provider và OAuth** | Phạm vi quyền OAuth (chỉ thư mục/tệp ứng dụng tạo), vòng đời refresh/access token gồm ca proxy cầm access token nếu chọn đường đó ở G1/G2 (phạm vi token phủ mọi tệp ứng dụng của chủ, gồm sao lưu két), xét duyệt OAuth của provider, xóa/thu hồi phía provider; nếu bật URL tải ngắn hạn của provider phải chứng minh URL cấp trước Locked/Frozen vô hiệu tại thời điểm fetch, không chứng minh được thì cấm URL provider, bắt buộc qua proxy | Kết luận từng provider (Drive/OneDrive/iCloud theo vai trò), kiểm thử âm thu hồi/xóa |
| 3 | **Metadata** và allowlist payload | Đối chiếu danh mục metadata thực tế với [data-map.md](../process/data-map.md) mục 1–9; log/analytics/push/email không lộ nội dung hay quan hệ chia sẻ ngoài mức đã công bố; payload Grafana Cloud/push/email/Sentry đúng allowlist ở data-map mục 7 (nhà cung cấp chưa chốt là đề xuất: [SMITH/PHÁP LÝ CHỐT: nhà cung cấp email/Sentry/Grafana/OCI-KMS/vùng relay-cloud ứng dụng trước kiểm toán]) | Bảng đối chiếu metadata, mẫu payload thực tế đã lọc |
| 4 | Vé/lease/thu hồi và tuyến tính hóa | Vé ≤90 giây một lần dùng ≤64 MiB, trần 4 outstanding/thiết bị/space + 20/tài khoản + cấp 60/phút, byte hậu-thu-hồi ≤256 MiB/thiết bị/space và ≤1,25 GiB/tài khoản gồm slow-stream/in-flight, lease/phiên khóa ≤5 phút, PoP/replay, fence mọi commit, grant tiêu thụ nguyên tử, race thu hồi-cấp vé/commit/phá hủy cả hai thứ tự, Locked nghi lộ không phục vụ byte mới qua proxy+relay, Frozen chặn ghi nhưng cho thu hồi/xóa khẩn cấp | Kiểm thử âm F1/F2/F9/F10 và H1–H8 trên code thật |
| 5 | Domain/compartment | Cookie `__Host-` host-only cấm `Domain`, RP ID đúng host production tách staging, email sender tách môi trường, CAA/DNSSEC/registrar lock+MFA, không bản ghi DNS treo tới IP đã thả; credential/CI/IAM staging không chạm production, host/kernel production riêng, DNS/observability/admin riêng theo D12; diễn tập phát hiện dữ liệu thật trong staging, khóa và di trú/xóa | Biên bản diễn tập, ảnh chụp cấu hình DNS/IAM đã lọc secret |
| 6 | DMARC/staging mail | DMARC đích `p=reject; sp=reject; pct=100; aspf=s; adkim=s` kèm `psd=n; sp=reject; np=reject` và bản ghi riêng từng subdomain gửi, DKIM `d=`/envelope khớp From, SPF `-all`; DMARC lỏng/pct<100 chặn beta thật; staging mặc định không gửi, allowlist còn hạn, tiêu đề bắt đầu `[STAGING]`, cấm OTP/thông báo thật, credential giới hạn From/người nhận hoặc fail-closed không gửi ra ngoài | Kiểm thử âm F7/F8, kết quả kiểm tra DNS tại thời điểm kiểm toán |
| 7 | Vật liệu vận hành và xoay khóa | Khóa ký vé, credential cloud-broker/KMS, pepper HMAC ngoài CSDL, khóa ký biên nhận commit, khóa ký app/CI secrets và credential tài khoản nhà phát triển, mTLS, credential CSDL từng dịch vụ, Object Storage, `APP_KEY`, webhook cửa hàng, khóa mã hóa sao lưu CSDL, khóa riêng TLS/tài khoản ACME, OAuth client secret, credential email/DKIM, push credential (APNs/FCM) (data-map mục 8): nơi giữ, quyền dùng, xoay/thu hồi khi nghi lộ, proxy **và relay** từ chối `kid` cũ sau cutover, thu hồi phiên/token liên quan | Kiểm thử âm F10, quy trình xoay đã diễn tập |
| 8 | Sổ/nhật ký/tombstone | Trần operation/directive/nhật ký, hạn mức phụ, cảnh báo 80%, checkpoint/compaction/archival không đứt hash-chain, làn khẩn cấp 5% trên code thật (trạng thái hiện tại theo quyết định CTO mục 10 dòng 271/408: làn khẩn cấp 5% đã thực thi ở hai operation ledger domain (thường dừng `cap - reserve`, khẩn cấp tới `cap`), chưa checkpoint/compaction/archival/hạn mức phụ/trần byte/fail-mode nhật ký bảo mật/tombstone HMAC/nối production; chạm `cap` thật mới chặn mọi ghi), purge đúng phạm vi, tombstone HMAC khóa riêng 180 ngày, checkpoint ≥365 ngày | Kiểm thử đầy sổ/làn khẩn cấp/purge trên code thật |
| 9 | **SBOM** cho bản phát hành | SBOM của app, backend và thành phần bên thứ ba trong bản phát hành; đối chiếu giấy phép và lỗ hổng đã biết; quy trình cập nhật SBOM mỗi bản | Tệp SBOM gắn với bản dựng đã kiểm |
| 10 | Cựu thành viên và thông báo | Mặc định không gửi thông báo space cho cựu thành viên; ngoại lệ theo bảng quy tắc đóng/quyết định thủ công tách người phê duyệt, ID một lần, kiểm membership lúc dispatch, hủy pending khi rời/thu hồi, subscription space khác push token thiết bị/tài khoản | Kiểm thử âm F5/H4 |

## 3. Điều kiện tiên quyết trước khi mời kiểm toán

- [ ] G2 thẩm định mật mã lần 1 xong, phát hiện nghiêm trọng/cao đã xử lý; đặc tả định dạng và vector kiểm thử đóng băng cho bản kiểm toán.
- [ ] G4 kiểm thử nghiệp vụ đạt, gồm kiểm thử âm chính sách CTO và H1–H8/F1–F11; ma trận truy vết AC-01…AC-69 có bằng chứng.
- [ ] Production compartment riêng theo D12 đã dựng cho beta thật; staging chỉ dữ liệu giả. Kiểm toán không dùng dữ liệu thật.
- [ ] Data-map cập nhật thành danh mục metadata thực tế; nhà cung cấp phụ (email/Sentry/Grafana/OCI-KMS/vùng relay-cloud ứng dụng) đã chốt hoặc ghi rõ là chưa dùng.
- [ ] Smith duyệt đơn vị, ngân sách, hợp đồng/NDA và quyền truy cập cấp cho kiểm toán: [SMITH/PHÁP LÝ CHỐT: điều khoản hợp đồng kiểm toán, NDA, xử lý dữ liệu trong quá trình kiểm toán].

Các ô trên là điều kiện chuẩn bị của kế hoạch nháp này, không phải ô cổng và không thay checklist [gates.md](../process/gates.md).

## 4. Quy trình xử lý phát hiện

1. Phân loại mức nghiêm trọng cùng đơn vị kiểm toán; ghi nhận mọi phát hiện vào sổ theo dõi nội bộ, không sửa báo cáo gốc.
2. Phát hiện nghiêm trọng/cao: sửa, bổ sung kiểm thử hồi quy/kiểm thử âm, mời **kiểm tra lại** đúng phạm vi đã sửa; chỉ đóng khi re-test đạt.
3. Phát hiện không sửa trước phát hành: cần quyết định phát hành bằng văn bản của Smith và chuyên gia bảo mật, ghi rủi ro còn lại, biện pháp giảm thiểu và hạn xử lý; quyết định này không waiver cách ly dữ liệu thật D12.
4. Sau kiểm toán: thu hồi quyền truy cập của đơn vị kiểm toán, xoay credential đã cấp nếu có, lưu báo cáo và bằng chứng re-test theo [SMITH/PHÁP LÝ CHỐT: nơi lưu và thời hạn giữ báo cáo kiểm toán].
5. Cập nhật threat-model/data-map/spec nếu kiểm toán làm thay đổi giả định; lệch số liệu sửa cả hai nguồn trong cùng PR.

## 5. Nguồn đối chiếu

[gates.md](../process/gates.md) G5; [spec 1.20](../../spec/spec-ung-dung-ket-anh-video.md) §4.4, §19; [quyết định CTO 20/12/2026](../process/cto-decisions-2026-12-20.md); [data-map.md](../process/data-map.md); [threat-model.md](../process/threat-model.md).
