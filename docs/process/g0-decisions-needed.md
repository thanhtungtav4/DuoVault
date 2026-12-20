# Quyết định G0 D1–D12

- **Ngày duyệt gốc:** 13/12/2026 (chủ sản phẩm duyệt toàn bộ D1–D12).
- **Trạng thái tệp này:** bản làm lại ngày 19/12/2026 trên máy Muse. Bản gốc do Codex lập trên máy Mac ngày 13–14/12/2026 không có trên GitHub (nhánh `codex/g0-readiness` nhắc trong commit `6e6e3e4` không tồn tại trong repo này), nên nội dung dưới đây chỉ khôi phục từ bằng chứng còn lại.
- **Quy tắc khôi phục:** mục nào không có bằng chứng thì ghi rõ đã duyệt nhưng nội dung gốc thất lạc. Không suy diễn, không gán nội dung cho một mã D khi bằng chứng chỉ nói về cả nhóm.
- **Cập nhật 20/12/2026:** Smith ủy quyền Ember làm CTO quyết định cốt lõi kỹ thuật/chính sách sản phẩm. CTO đã **ban hành lại theo nhóm** nội dung D1–D7 (CTO-G0-01) và chốt D9–D12 cùng các chính sách liên quan trong [cto-decisions-2026-12-20.md](cto-decisions-2026-12-20.md) — nguồn sự thật hiện hành. Ban hành lại **không gán ngược** nội dung cho từng mã D1–D7 và không khẳng định đã khôi phục bản gốc. Quyết định kỹ thuật không còn chờ Smith; Smith giữ **chi tiền, pháp lý và phát hành** (mục 5). Tên công khai mới là **DuetVault** (Smith chọn 20/12/2026, thay DuoVault trùng đối thủ XTI Co.; kiểm nhanh chưa thấy app dùng, tra cứu/đăng ký thương hiệu chính thức trước phát hành thuộc Smith/pháp lý); **DuoVault giữ làm codename nội bộ/tên repo hiện tại**, không đổi tên repo/package trong phần này.
- **Liên quan:** spec §18.1, §19 (G0), §21 bản 1.17; [gates.md](gates.md); [cto-decisions-2026-12-20.md](cto-decisions-2026-12-20.md); [ADR-0008](../adr/0008-mobile-app-architecture.md).

> Tệp này ghi lại quyết định để đối chiếu khi ký G0; nó không phải chữ ký duyệt G0. **Chưa ký G0:** ô Docker cục bộ/CI trong [gates.md](gates.md) chưa có bằng chứng nên chưa tick, timebox spike + kiểm thử âm B-S4 chưa duyệt. Khi bằng chứng đạt, **Ember CTO ký phần kỹ thuật** của G0; Smith xác nhận phần chi tiền/pháp lý/phát hành.

## 1. Bảng tổng hợp

| Mã | Nội dung khôi phục được | Mức khôi phục | Bằng chứng |
|---|---|---|---|
| D1–D7 | Đã duyệt 13/12/2026, nội dung gốc theo mã thất lạc; CTO ban hành lại theo nhóm 20/12/2026 (CTO-G0-01), không gán ngược | Chỉ biết thuộc nhóm D1–D7 (mục 2) | [gates.md](gates.md) ô G0 thứ nhất; spec §21 bản 1.17 |
| D8 | ADR-0008 (kiến trúc app) chấp nhận có điều kiện cho đường native | Khôi phục đầy đủ (mục 3) | [ADR-0008](../adr/0008-mobile-app-architecture.md); [gates.md](gates.md) |
| D9 | Docker Compose cục bộ toàn backend, dữ liệu giả, bằng chứng dựng sạch/health/migration/API tối thiểu/CI | CTO chốt 20/12/2026 (mục 4) | [cto-decisions-2026-12-20.md](cto-decisions-2026-12-20.md) mục 2 |
| D10 | VPS hoãn tới đầu G1; staging VPS + smoke trước kết luận S6/S10/spike server thật; mua VPS Smith quyết | CTO chốt 20/12/2026 (mục 4) | Như D9 |
| D11 | `duetvault.nttung.dev` (`api.`/`app.`/`staging-api.`/`staging-app.`/`mail.`/`staging-mail.`); cookie/RP ID/sender tách môi trường, CAA/DNSSEC/registrar lock, gỡ DNS trước thả IP; trước beta thật cân nhắc registrable domain riêng (chi tiết mục 4) | CTO chốt 20/12/2026 (mục 4) | Như D9 |
| D12 | Beta dữ liệu giả/tài khoản thử = staging; beta người dùng thật/dữ liệu thật = production, compartment riêng trước khi mở, không waiver một VPS; cổng phát hiện dữ liệu thật trong staging (chi tiết mục 4) | CTO chốt 20/12/2026 (mục 4) | Như D9 |

## 2. D1–D7: nội dung gốc theo mã thất lạc; CTO ban hành lại theo nhóm (CTO-G0-01)

Bằng chứng trong repo chỉ xác định **phạm vi chung** của nhóm D1–D7, không xác định mã nào ứng với nội dung nào:

- [gates.md](gates.md) ghi nhóm D1–D7 là: chủ sản phẩm duyệt các mục [Đề xuất] của spec hiện hành và các điểm mở ở spec §18.1 theo hạn chốt (13/12/2026, spec 1.17).
- Spec §21 bản 1.17 ghi: duyệt các mục [Đề xuất] làm cơ sở cho prototype G1; mục có hạn G1–G6 vẫn mở tới cổng đó; và tóm tắt cách xử lý O7–O13 ở §18.1 như bảng dưới.

| Điểm mở | Cách xử lý đã ghi trong spec 1.17 (§18.1, §21) | Hạn chốt còn lại |
|---|---|---|
| O7 — Loại két khỏi sao lưu hệ điều hành | Tạm chốt: loại két khỏi sao lưu và chuyển máy của hệ điều hành ngay từ prototype; khôi phục chỉ qua sao lưu mã hóa của ứng dụng (FR-13) và chuyển két (FR-02a) | Xác nhận ở G2 |
| O8 — Thời lượng lease, sai lệch đồng hồ | CTO chốt chính sách: lease 5 phút, làm mới khi còn 50%, giờ server quyết hạn, dung sai ±2 phút chỉ hiển thị/cảnh báo, mất kết nối quá hạn lease thì khóa xem; S10 kiểm chứng | Chốt ở **G1** (CTO-G0-01); spec §18.1 còn ghi G1/G2 — điểm lệch cần đồng bộ, xem [cto-decisions-2026-12-20.md](cto-decisions-2026-12-20.md) mục 16 |
| O9 — Phiên bản hệ điều hành tối thiểu, máy kiểm thử | Tạm dùng: iOS 16+, Android 10 (API 29)+; bổ sung ít nhất một máy Android thật tầm trung trước các spike cần phần cứng (S4–S7) | G3 |
| O10 — Ngưỡng P50/P95, SLO, RPO/RTO | CTO đã chốt cho sao lưu server: RPO ≤ 15 phút, RTO ≤ 4 giờ (cto-decisions mục 1); P50/P95 và SLO đo ở G3, không công bố cam kết trước G6 | G3 |
| O11 — Quota, bảo trì space bị khóa trên cloud ứng dụng | Cách đếm quota/suất CTO chốt ngay (byte canonical, free 5 GiB); giá/gói để Smith | Cách đếm: hiệu lực ngay; giá: trước G6 |
| O12 — Giá, hạn mức, khu vực, tính năng trả phí | Giá để Smith quyết; cách đếm hạn mức chốt ngay theo CTO-QUOTA-01/CTO-SLOT-01 | Trước G6 (giá) |
| O13 — Provider nào đạt theo hướng B | Google Drive và OneDrive là provider chính; iCloud dùng cho sao lưu két | Kết luận G1 theo spike S1–S3 |

**Trạng thái sau 20/12/2026:** nội dung gốc từng mã D1–D7 vẫn thất lạc và **không ai được trích một mã D1–D7 riêng lẻ như một quyết định cụ thể**. Cơ sở làm việc hiện hành là CTO-G0-01 ban hành lại theo nhóm trong [cto-decisions-2026-12-20.md](cto-decisions-2026-12-20.md) mục 1; không còn chờ Smith xác nhận kỹ thuật cho nhóm này.

## 3. D8: ADR-0008 chấp nhận có điều kiện

Khôi phục đầy đủ từ [ADR-0008](../adr/0008-mobile-app-architecture.md) (trạng thái: Chấp nhận có điều kiện, G0, 13/12/2026):

- Kiến trúc app cho **đường native**: iOS SwiftUI + MVVM + Swift Concurrency, DI bằng khởi tạo thủ công; Android Jetpack Compose + MVVM, Coroutines/Flow, Hilt; lõi Rust làm API thường, tải lớn/chạy nền dùng API hệ điều hành trên tệp đã mã hóa; binding bằng `uniffi-bindgen`, XCFramework, `cargo-ndk`.
- **Điều kiện:** ADR-0002 (native hay Flutter) chỉ chốt ở G1 sau spike S8/S9. Nếu S9 kết luận Flutter + lõi Rust tốt hơn rõ rệt trên S4/S5 thì viết ADR mới thay thế ADR-0008.
- **Rủi ro đã chấp nhận:** UI viết trong G1 có thể phải bỏ; giới hạn bằng cách chỉ viết UI tối thiểu cho spike tới khi G1 khóa stack. Lõi Rust không bị ảnh hưởng vì dùng chung cho cả hai hướng.

## 4. D9–D12: CTO chốt 20/12/2026 (CTO-INFRA-01)

Phần Smith cung cấp lại 19/12/2026 (Docker cục bộ, VPS hoãn, domain chưa chọn, cách ly hai môi trường) nay được CTO chốt chi tiết trong [cto-decisions-2026-12-20.md](cto-decisions-2026-12-20.md) mục 2. Tóm tắt:

### D9 — Docker cục bộ

- Docker Compose cục bộ chạy **toàn bộ backend**: PostgreSQL, app, token-broker, proxy, relay, reverse proxy. Chỉ dữ liệu giả.
- Bằng chứng đạt cho G0: dựng sạch từ đầu, health check xanh, migration chạy, API tối thiểu gọi được, CI xanh. Tiêu chí ô monorepo/CI trong [gates.md](gates.md) đã đổi theo D9; ô vẫn chưa tick cho tới khi có bằng chứng.

### D10 — VPS hoãn tới đầu G1

- Hoãn dựng VPS tới **đầu G1**; trước khi kết luận S6, S10 hoặc spike server thật nào phải có **staging VPS + smoke test** đạt (kiểm chứng ghi ở [gates.md](gates.md) mục G1).
- [ADR-0005](../adr/0005-oci-singapore-arm.md) giữ hướng một VPS Singapore cho dev/staging/beta kín dữ liệu giả/tài khoản thử, **không** làm production công khai. **Mua VPS do Smith quyết/chi.**
- Lệch còn lại: plan Giai đoạn 0 và ADR-0005 giả định VPS sớm hơn D9/D10 — ghi ở danh sách đồng bộ mục 16 của tệp quyết định CTO, cần Reviewer xử lý.

### D11 — Domain

- Tên công khai **DuetVault**; subdomain `duetvault.nttung.dev`, với `api.duetvault.nttung.dev`, `app.duetvault.nttung.dev`, `staging-api.duetvault.nttung.dev`, `staging-app.duetvault.nttung.dev` (host staging/RP ID staging), `mail.duetvault.nttung.dev`, `staging-mail.duetvault.nttung.dev` (sender staging). DuoVault chỉ là codename nội bộ/tên repo hiện tại.
- Cookie production host-only `__Host-`, cấm `Domain` cha; RP ID đúng host production, tách staging; sender subdomain riêng từng môi trường với SPF/DKIM/DMARC strict (`aspf=s; adkim=s`); CAA/DNSSEC/registrar lock; gỡ DNS trước khi thả IP chống takeover.
- Trước beta thật cân nhắc registrable domain production riêng; mua domain/thương hiệu thuộc Smith (mục 5).

### D12 — Cách ly môi trường

- **Định nghĩa:** beta kín dùng dữ liệu giả/tài khoản thử thuộc **staging**; beta có người dùng thật/dữ liệu thật thuộc **production** bất kể tên gọi. Dev cục bộ / staging VPS tách / production **compartment riêng trước khi mở beta thật**: cloud account/project + IAM + mạng + backup + CI credential riêng, production có host/kernel riêng; tách thêm DNS, observability, admin, cơ sở dữ liệu, secret, khóa ký vé, OAuth client, bucket, email gửi, push credential, log và dữ liệu.
- Cổng phát hiện dữ liệu thật trong staging: phát hiện thì khóa staging, di trú dữ liệu thật về production qua đường được duyệt hoặc xóa có xác minh, xoay credential có thể đã lộ, rà soát trước khi mở lại.
- **Không waiver D12 bằng chấp nhận rủi ro một VPS cho dữ liệu thật:** đường waiver cũ ở mục 6 dưới đây và gates G6 đã bị CTO thu hẹp — chấp nhận rủi ro đồng vị trí chỉ cho beta kín dữ liệu giả/tài khoản thử. Smith quyết mở beta thật/chi tiền nhưng không waiver cách ly dữ liệu thật.

## 5. Việc còn thuộc Smith (chi tiền / pháp lý / phát hành)

Quyết định kỹ thuật/chính sách sản phẩm mặc định đã chuyển cho Ember CTO (20/12/2026) và ghi trong [cto-decisions-2026-12-20.md](cto-decisions-2026-12-20.md). Smith giữ:

1. **Chi tiền:** mua VPS/băng thông, cloud ứng dụng, phí store/developer, máy thật kiểm thử, email/push/observability, kiểm toán độc lập, ngân sách.
2. **Pháp lý:** tra cứu/đăng ký thương hiệu **DuetVault** chính thức trước phát hành (kiểm nhanh chưa thấy app dùng; DuoVault trùng đối thủ XTI Co. nên chỉ giữ làm codename nội bộ/tên repo), điều khoản/riêng tư, R15, GDPR/ND13, chặn/báo cáo, retention theo luật, giá/gói/hoàn tiền/thuế khu vực (gồm giá O11/O12).
3. **Phát hành:** beta kín/công khai, dữ liệu thật, DNS production, đứng tên developer/OAuth, chấp nhận rủi ro sau kiểm toán, custody khóa ký gắn pháp lý.
4. Xác nhận phần chi tiền/pháp lý/phát hành khi ký G0; phần kỹ thuật do Ember CTO ký khi bằng chứng đạt (xem [gates.md](gates.md)). **Hiện chưa ký G0** vì ô Docker cục bộ/CI chưa có bằng chứng và timebox spike + kiểm thử âm B-S4 chưa duyệt.

## 6. Điểm chặn bảo mật B-S1–B-S4 và điểm không chặn — điểm mở/điều kiện có hạn

Bổ sung 19/12/2026 theo rà soát Security Bug Hunter; cập nhật 20/12/2026: chính sách B-S2 đã được CTO chốt ở [cto-decisions-2026-12-20.md](cto-decisions-2026-12-20.md) mục 14 (định dạng/thuật toán vẫn chưa khóa, ADR G1, thẩm định G2), cùng các khóa ngữ nghĩa bảo mật còn lại ở mục 2–13 của tệp đó (domain/compartment, quota/suất, OTP/assertion/grant, đổi email, thiết bị, sao lưu, chuyển két, đóng tài khoản, sổ/tombstone, thông báo/nhật ký) với kiểm thử âm tương ứng ở cổng kiểm chứng từng mục và [gates.md](gates.md). Mục này không thay chữ ký G0.

| Mã | Nội dung | Ghi ở đâu | Hạn chốt / điều kiện |
|---|---|---|---|
| B-S1 | Manifest rollback/split-view/đầu độc phiên bản: neo tin cậy phiên bản cho máy mới/cài lại/khôi phục sao lưu, ràng buộc chữ ký với quyền + epoch + policy-version, xử lý fork/split-view, giới hạn còn lại; giảm thiểu rollback hiện tại chưa đủ, liên hệ AC-52 | [threat-model.md](threat-model.md) TM-007 + mục B-S1; [data-map.md](data-map.md) mục 3; [gates.md](gates.md) G2 | Bắt buộc chốt ở G2 (đặc tả/mô hình); Ember CTO ghi nhận điểm mở khi ký G0 (dòng "PO ghi nhận" cũ đã đồng bộ thẩm quyền CTO 20/12/2026) |
| B-S2 | Chính sách CTO đã chốt 20/12/2026: lease 5 phút, vé ≤90 giây một lần dùng gắn space/đối tượng/thao tác/khoảng byte/thiết bị/epoch/policy, khoảng ≤64 MiB, trần server-enforced 4 vé outstanding/thiết bị/space mọi thao tác + 20 vé/tài khoản + cấp 60 vé/phút/tài khoản (bound 10 thiết bị), byte hậu-thu-hồi ≤256 MiB/thiết bị/space, vé xóa/ghi đè kiểm online epoch/policy/membership/manifest hoặc CAS manifest bắt buộc, fence mọi commit (`epoch`/`policy_version`/`membership_version`/`manifest_version`), cách ly epoch cũ TTL ≤7 ngày tính quota chỉ promote sau mã hóa lại DEK mới trên thiết bị tin cậy + xác minh, PoP canonical payload ràng buộc ticket/method/space/object/range/body hash/audience/thời điểm-challenge + replay cache theo thiết bị; chưa khóa định dạng/thuật toán ký, khóa thiết bị | [cto-decisions-2026-12-20.md](cto-decisions-2026-12-20.md) mục 14; [threat-model.md](threat-model.md) mục B-S2; [gates.md](gates.md) G1 | ADR ở G1, thẩm định G2, kiểm thử âm bắt buộc |
| B-S3 | Pepper/bí mật: HMAC pepper ngoài CSDL + so sánh hằng thời gian cho thẻ OTP/lời mời (và session/refresh token app), entropy tối thiểu mã mời chưa đặt số; danh mục bí mật vận hành mở rộng (khóa ký app/CI secrets, mTLS app–broker, credential CSDL riêng, Object Storage, `APP_KEY`/session framework, webhook cửa hàng) | [data-map.md](data-map.md) mục 3 và mục 8; [gates.md](gates.md) G2 | Thuật toán thẻ + entropy chốt ở G2; nơi giữ/xoay bí mật chốt trước beta |
| B-S4 | Kiểm thử âm đăng ký trước tối thiểu cho S1/S2 (token liệt kê/xóa sao lưu/space khác, sau thu hồi, IDOR đối tượng chủ khác), S6 (chen ghép cặp, sai tài khoản, replay relay, máy khác tải lưu tạm, xóa thật hết hạn), S10 (độ trễ thu hồi gồm vé, đồng hồ lùi, replay lease), S11 (phạm vi đọc auth/session/mã hóa đăng ký trước), S8 (bí mật FFI/panic/fuzz), S9 (tiêu chí bảo mật riêng không bù trừ điểm rubric) | [spike-backlog.md](spike-backlog.md) từng spike; [gates.md](gates.md) G0/G1 | Danh sách kiểm thử âm duyệt cùng timebox trước khi chạy spike; tick backlog ở G0 chỉ khẳng định backlog tồn tại |

Điểm không chặn, ghi thành điểm mở/điều kiện (kỹ thuật do CTO chốt theo hạn; phần chi tiền/pháp lý/phát hành chờ Smith):

| Điểm mở | Ghi ở đâu | Điều kiện/hạn đề xuất |
|---|---|---|
| Đồng vị trí một VPS (app/broker/proxy/relay/CSDL cùng máy) và chấp nhận rủi ro beta | [threat-model.md](threat-model.md) TM-006; [gates.md](gates.md) G6; [cto-decisions-2026-12-20.md](cto-decisions-2026-12-20.md) mục 2, 16 | Đường waiver cũ đã bị CTO thu hẹp (D12): chấp nhận rủi ro đồng vị trí một VPS **chỉ** cho beta kín dữ liệu giả/tài khoản thử (staging); trước beta người dùng thật/dữ liệu thật (= production) bắt buộc **tách compartment đầy đủ** (cloud account/project + IAM + mạng + backup + CI credential, host/kernel riêng production, DNS/observability/admin riêng) và cổng phát hiện dữ liệu thật trong staging + khóa/di trú phải đạt, không waiver bằng chấp nhận rủi ro |
| Định nghĩa mức phiên OTP và kiểm thử IDOR | [threat-model.md](threat-model.md) TM-004; [gates.md](gates.md) G4 | Định nghĩa trước G4, IDOR kiểm chứng ở G4 |
| Broker-side authorization và khả năng xóa của proxy | [threat-model.md](threat-model.md) mục điểm không chặn; [gates.md](gates.md) G1 | Chốt thiết kế ở G1 cùng đường proxy/token |
| Race quota/lời mời/máy chính; Sybil relay | [threat-model.md](threat-model.md) mục điểm không chặn; [spike-backlog.md](spike-backlog.md) S6; [gates.md](gates.md) G4/G6 | Race kiểm chứng ở G4; chống Sybil relay chốt trước beta |
| Grafana Cloud và allowlist payload push/email/Sentry | [data-map.md](data-map.md) mục 7; [gates.md](gates.md) G5 | Allowlist chốt trước beta, kiểm chứng ở G5, công bố trước G6 |
| Xóa vật lý relay khi Object Storage có versioning | [data-map.md](data-map.md) mục 6; [spike-backlog.md](spike-backlog.md) S6 | Kiểm thử âm ở S6, xác minh xóa thật trước beta |
| Tài khoản thử Apple/Google tách khỏi cá nhân; xóa máy sau spike | [test-devices.md](test-devices.md); [spike-backlog.md](spike-backlog.md) | Điều kiện trước spike đầu tiên cần tài khoản/máy đó; Smith quyết phần chi tiền/pháp lý (người đứng tên tài khoản, mua/thuê máy chuyên dụng) |
