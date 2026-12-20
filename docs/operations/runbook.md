# Runbook vận hành DuetVault (nháp)

> **NHÁP CHƯA HIỆU LỰC — KHÔNG CÔNG BỐ.** Đây là runbook nháp nội bộ, **không phải tư vấn pháp lý** và chưa phải quy trình vận hành chính thức cho người dùng thật. Mở beta thật, chi tiền hạ tầng và phát hành phải được **Smith duyệt**; runbook này **không tick ô cổng nào** trong [gates.md](../process/gates.md). Chỉ mục tài liệu phát hành: [../release/README.md](../release/README.md). Playbook sự cố đi kèm: [incident-playbooks.md](incident-playbooks.md).

## 1. Nguyên tắc vận hành

- **Môi trường và dữ liệu (D12):** dev/staging/beta kín chỉ dùng **dữ liệu giả/tài khoản thử**. Beta có người dùng thật/dữ liệu thật là **production**, bất kể gọi tên là beta: phải tách compartment riêng (cloud account/project, IAM, mạng/VPC/firewall, backup vault + khóa sao lưu, CI/credential triển khai, CSDL, secret, khóa ký vé, OAuth client, bucket, email/push, DNS zone/delegation, observability/log sink/alert, admin/break-glass) và host/kernel riêng **trước khi mở, không waiver** bằng chấp nhận rủi ro một VPS. Smith quyết mở beta thật/chi tiền nhưng không waiver cách ly dữ liệu thật.
- **Không secret/PII trong vận hành thường:** không ghi secret, token, khóa, mật khẩu, OTP, tên tệp, EXIF, email người dùng hay nội dung vào repo, image, log, ticket hay kênh chat. Log chỉ trường trong allowlist (mã lỗi, độ trễ, ID nội bộ, phiên bản). Khi cần bằng chứng sự cố, lọc secret/PII trước khi lưu/chia sẻ.
- **Server không thấy bản rõ:** vận hành không có đường đọc nội dung két/space; mọi thao tác hỗ trợ/khôi phục phải tôn trọng giới hạn này, không hứa khôi phục dữ liệu khi người dùng mất mọi đường mở khóa.
- **Cảnh báo trạng thái code (chuẩn: quyết định CTO mục 10, dòng 271/408):** làn khẩn cấp 5% đã thực thi ở hai operation ledger domain (ghi thường dừng ở `cap - reserve`, kind khẩn cấp ghi tới `cap`); chưa checkpoint/compaction/archival, hạn mức phụ, trần byte/bản ghi, fail-mode nhật ký bảo mật, tombstone HMAC khóa riêng và chưa nối production; operation ledger bất biến vĩnh viễn (không purge/TTL/eviction), chạm `cap` thật mới chặn mọi ghi mới. Phần còn lại của chính sách sổ/nhật ký vẫn là **chính sách đích**; chỉ nối production sau khi triển khai và kiểm chứng bằng kiểm thử trên code thật từng cơ chế (gates G4). Runbook không được trích chính sách đích như thể code đã đạt.
- **Số chuẩn vận hành:** free 5 GiB = 5.368.709.120 byte, owned 1/joined 3, trần phụ thành viên 25%, đặt chỗ TTL 24 giờ, vé ≤90 giây, byte hậu-thu-hồi ≤256 MiB/thiết bị/space và ≤1,25 GiB/tài khoản, lease/phiên khóa ≤5 phút, recovery hold 24 giờ/trần trạng thái 30 ngày, đóng tài khoản ngay không mở lại/xóa nền ≤30 ngày, chuyển chủ chờ ≤7 ngày, email cách ly 30 ngày, nhật ký space 90/bảo mật 365/giao terminal 90/tombstone 180/checkpoint ≥365 ngày. RPO ≤15 phút/RTO ≤4 giờ là **mục tiêu nội bộ** để diễn tập, không phải SLA công bố.

## 2. Môi trường

| Môi trường | Hạ tầng | Dữ liệu | Domain |
|---|---|---|---|
| Dev cục bộ (G0, D9) | Docker Compose toàn backend: PostgreSQL, app, token-broker, proxy, relay, reverse proxy | Chỉ dữ liệu giả | Cục bộ |
| Staging (đầu G1, D10) | Một VPS Singapore cho dev/staging/beta kín | Chỉ dữ liệu giả/tài khoản thử | `staging-api.duetvault.nttung.dev`, `staging-app.duetvault.nttung.dev`, sender `staging-mail.duetvault.nttung.dev` |
| Production (trước beta thật, D12) | Compartment riêng + host/kernel riêng, tách khỏi staging mọi chiều ở mục 1 | Dữ liệu thật khi Smith duyệt mở | `api.duetvault.nttung.dev`, `app.duetvault.nttung.dev`, sender `mail.duetvault.nttung.dev`; registrable domain riêng: [SMITH/PHÁP LÝ CHỐT: registrable domain production] |

Nhà cung cấp hạ tầng/vùng và kho bí mật hiện là đề xuất (OCI Singapore/KMS theo ADR-0005/0009 cho giai đoạn đầu), chưa phải lựa chọn production cuối: [SMITH/PHÁP LÝ CHỐT: nhà cung cấp/vùng production, kho bí mật, email/Sentry/Grafana và ngân sách]. Credential/CI/IAM staging không đọc/triển khai được production; kiểm chứng bằng kiểm thử âm, không chỉ bằng cấu hình khai báo.

Staging mail mặc định **không gửi**: chỉ allowlist địa chỉ thử được duyệt còn hạn (người duyệt, hạn tối đa, trần số địa chỉ, cấm forward/shared), tiêu đề bắt đầu `[STAGING]`, chỉ OTP tài khoản giả, cấm OTP/thông báo thật, trần tần suất và nhật ký gửi; credential phải giới hạn From/người nhận, không giới hạn được thì không gửi ra ngoài trừ quyết định rủi ro tường minh còn hạn + xoay vòng ngắn + cảnh báo, thiếu điều kiện thì fail-closed.

## 3. Triển khai và thay đổi

1. Mọi thay đổi qua PR, CI xanh, kiểm thử âm liên quan đạt; thay đổi số liệu/chính sách đồng bộ spec + quyết định CTO trong cùng PR khi lệch.
2. Triển khai staging trước, smoke test, rồi mới production; không triển khai thẳng production từ máy cá nhân. [SMITH/PHÁP LÝ CHỐT: người phê duyệt triển khai production và cửa sổ bảo trì].
3. Migration CSDL có đường lùi hoặc kế hoạch khôi phục; sao lưu trước migration rủi ro; không chạy migration phá hủy trên production khi chưa diễn tập khôi phục.
4. Xoay secret theo lịch và ngay khi nghi lộ (xem [incident-playbooks.md](incident-playbooks.md)); secret tách theo môi trường, không dùng chung DKIM/credential gửi/khóa ký vé giữa staging và production.
5. Gỡ host/IP: gỡ bản ghi DNS/delegation trước, chờ hết TTL/xác minh không còn phân giải, rồi mới thả IP/hosting (chống subdomain takeover). DNS production bật CAA, DNSSEC, registrar lock+MFA.
6. Bản phát hành app kèm SBOM; cơ chế buộc cập nhật khi bản cũ không an toàn: [SMITH/PHÁP LÝ CHỐT: chính sách buộc cập nhật và hỗ trợ phiên bản cũ].

## 4. Giám sát và kiểm tra định kỳ

- Sức khỏe dịch vụ: app, token-broker, proxy, relay, CSDL, hàng đợi/job (upload hai pha, đối soát, xóa nền, chuyển chủ, thông báo), sao lưu CSDL theo mục tiêu nội bộ RPO ≤15 phút/RTO ≤4 giờ, diễn tập khôi phục định kỳ và ghi kết quả.
- Hàng đợi xóa nền/chuyển chủ: cảnh báo mục sắp chạm trần 30 ngày (xóa nền, DeletePending/RecoveryHold) và 7 ngày (chuyển chủ chờ); quá hạn chưa terminal là sự cố leo thang, không tuyên bố đã xóa.
- Sổ/nhật ký: cảnh báo ở 80% trần; checkpoint/compaction/archival trước khi đầy; purge hằng ngày chỉ nhật ký/giao terminal/tombstone hết hạn, không áp operation ledger. Nhớ cảnh báo mục 1: làn khẩn cấp mới thực thi ở hai operation ledger domain, các cơ chế còn lại (checkpoint/compaction/archival, hạn mức phụ, trần byte, fail-mode nhật ký bảo mật, tombstone HMAC) chưa có và chưa nối production; chạm `cap` thật mới chặn mọi ghi.
- Email bảo mật: retry tối đa 8 lần/72 giờ, claim 60 giây, backoff 1 phút nhân đôi trần 6 giờ jitter ±20%; dead-letter là cảnh báo bảo mật. DMARC ramp tới `p=reject; pct=100` trước beta thật, không phát hành thật khi pct<100.
- Quét dữ liệu thật trong staging định kỳ (cổng D12); phát hiện thì khóa staging ngay theo playbook.
- Trang trạng thái chạy trên hạ tầng tách biệt: [SMITH/PHÁP LÝ CHỐT: kênh trang trạng thái và người cập nhật]. SLI/SLO đo ở G3; không công bố SLA khi Smith chưa duyệt.

## 5. Hỗ trợ người dùng

- **Không bao giờ xin** mật khẩu két, khóa khôi phục, mã OTP, passkey hay token của người dùng, kể cả khi người dùng tự nguyện gửi: yêu cầu họ không gửi, không dùng các giá trị đó, và hướng dẫn xoay/thu hồi nếu đã lộ.
- Quên mật khẩu két/mất khóa: giải thích ba đường mở khóa (sinh trắc học trên thiết bị tin cậy, mật khẩu két, khóa khôi phục); mất cả ba thì dữ liệu két không khôi phục được, email/OTP/passkey không thay thế được. Không hứa khôi phục, không hứa xóa khỏi bản sao ngoài kiểm soát.
- Mất máy: hướng dẫn thu hồi thiết bị từ thiết bị tin cậy khác, đổi mật khẩu két/xoay khóa khôi phục nếu nghi lộ, kiểm tra nhật ký tài khoản; nói rõ nội dung thiết bị đã nhận không thu hồi lại được.
- Đóng tài khoản: cảnh báo đóng ngay không mở lại, xóa nền ≤30 ngày, email cách ly 30 ngày, và **đóng tài khoản không tự hủy thuê bao App Store/Google Play** — người dùng tự quản lý thuê bao phía cửa hàng.
- Mẫu trả lời và kênh hỗ trợ: [SMITH/PHÁP LÝ CHỐT: kênh hỗ trợ, thời hạn phản hồi, mẫu trả lời quên mật khẩu/mất khóa chính thức]. Ticket hỗ trợ không chứa secret/PII không cần thiết; dữ liệu thật không sao chép vào staging để gỡ lỗi.

## 6. Nguồn đối chiếu

[Quyết định CTO 20/12/2026](../process/cto-decisions-2026-12-20.md) mục 2, 10, 15; [gates.md](../process/gates.md); [data-map.md](../process/data-map.md); [threat-model.md](../process/threat-model.md); [spec 1.20](../../spec/spec-ung-dung-ket-anh-video.md) §12.1, §14.2.
