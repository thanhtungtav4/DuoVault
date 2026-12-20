# ADR-0009: Môi trường, domain và cách ly dữ liệu thật (D9–D12)

- **Trạng thái:** Chấp nhận theo quyết định CTO 20/12/2026 ([CTO-INFRA-01](../process/cto-decisions-2026-12-20.md), mục 2)
- **Ngày:** 2026-12-20
- **Thay thế một phần:** [ADR-0005](0005-oci-singapore-arm.md) — phần thời điểm dựng VPS, phạm vi một VPS, domain và cách ly môi trường. Phần còn lại của ADR-0005 (hướng Oracle Cloud Singapore, một VPS ARM cho dev/staging/beta kín dữ liệu giả, Docker Compose, image `linux/arm64`) vẫn còn hiệu lực trong phạm vi dưới đây.
- **Liên quan:** spec §4.4, §19; kế hoạch §3.5, §3.7, §5; [gates.md](../process/gates.md); [threat-model.md](../process/threat-model.md) TM-006/TM-009; [data-map.md](../process/data-map.md)

## Bối cảnh

Tên công khai là **DuetVault** (Smith chọn 20/12/2026); DuoVault chỉ còn là codename nội bộ và tên repo hiện tại. ADR-0005 và kế hoạch cũ giả định dựng một VPS sớm và để ngỏ đường chấp nhận rủi ro đồng vị trí một VPS trước beta. Quyết định CTO D9–D12 thu hẹp đường đó: G0 không nên chờ mua/dựng VPS, spike server thật phải có staging VPS thật trước khi kết luận, và dữ liệu thật không được nằm chung máy/compartment với staging.

## Quyết định

### D9 — Docker cục bộ cho G0

Docker Compose cục bộ chạy **toàn bộ backend**: PostgreSQL, app, token-broker, proxy, relay, reverse proxy. Chỉ dữ liệu giả. Bằng chứng đạt: dựng sạch từ đầu, health check xanh, migration chạy, API tối thiểu gọi được, CI xanh. Đây là tiêu chí thay cho “dev/staging trên VPS” ở G0; đồng bộ tài liệu không tự tick ô cổng hay ký G0.

### D10 — VPS hoãn tới đầu G1

Hoãn dựng VPS tới **đầu G1**; trước khi kết luận S6, S10 hoặc bất kỳ spike server thật nào phải có **staging trên VPS + smoke test** đạt. Một VPS Singapore (ADR-0005) chỉ dùng cho **dev/staging/beta kín dữ liệu giả/tài khoản thử**, không làm production công khai và không chứa dữ liệu thật. Mua VPS do Smith quyết/chi.

### D11 — Domain, cookie, RP ID, email gửi, DNS

- Domain: `duetvault.nttung.dev`, với `api.duetvault.nttung.dev`, `app.duetvault.nttung.dev`, `staging-api.duetvault.nttung.dev`, `staging-app.duetvault.nttung.dev` (host staging, RP ID staging), `mail.duetvault.nttung.dev` (sender production), `staging-mail.duetvault.nttung.dev` (sender staging).
- Cookie phiên production là **host-only, tên có tiền tố `__Host-`, `Secure`, `Path=/`, cấm thuộc tính `Domain`** (kể cả domain cha `nttung.dev`/`duetvault.nttung.dev`) để subdomain khác không đặt/đọc được cookie production.
- **RP ID passkey bằng đúng host production** (`app.duetvault.nttung.dev`); staging dùng RP ID đúng host staging riêng (`staging-app.duetvault.nttung.dev`), credential staging không dùng được ở production và ngược lại.
- Email gửi dùng **subdomain riêng từng môi trường** (production `mail.duetvault.nttung.dev`, staging `staging-mail.duetvault.nttung.dev`), mỗi môi trường SPF/DKIM selector riêng, credential/DKIM riêng; **DMARC đích (H8)** `_dmarc.duetvault.nttung.dev` với `p=reject; sp=reject; pct=100; aspf=s; adkim=s` cho `mail.` và `staging-mail.`, From khớp đúng subdomain gửi; ramp `p=none` đo alignment → `p=quarantine` pct tăng dần → trước beta thật `p=reject; pct=100`; **không phát hành thật khi `pct<100`**; `rua` về hộp vận hành riêng, không `ruf`; kiểm DMARC domain cha `nttung.dev` (`sp=` ảnh hưởng subdomain) trước khi siết; domain production thuộc Smith; không dùng chung khóa DKIM/credential gửi giữa các môi trường. **DMARC từng subdomain gửi (F7):** `_dmarc.mail.duetvault.nttung.dev` và `_dmarc.staging-mail.duetvault.nttung.dev` đích `p=reject; pct=100; aspf=s; adkim=s`; **bắt buộc** `_dmarc.duetvault.nttung.dev` `psd=n; sp=reject; np=reject` **trước beta thật**, chưa đạt thì chặn mở beta thật; DKIM `d=`/envelope MAIL FROM khớp đúng subdomain From, SPF kết thúc `-all`; domain cha lỏng hoặc receiver legacy/tree-walk không làm lỏng chính sách subdomain gửi.
- **Staging mail (H8):** mặc định **không gửi**; chỉ allowlist địa chỉ thử được duyệt còn hạn, `[STAGING]` ở tiêu đề + thân, cấm OTP/thông báo thật cho người dùng thật, credential/DKIM riêng, trần tần suất, nhật ký gửi, dữ liệu giả D12. Cookie cả production và staging `__Host-` host-only cấm `Domain`. Allowlist ghi người duyệt/hạn tối đa từng địa chỉ/trần số địa chỉ, cấm forward/shared mailbox, chỉ OTP tài khoản giả staging, tiêu đề bắt đầu `[STAGING]`, credential provider phải giới hạn From/người nhận; không giới hạn được thì mặc định không gửi ra ngoài (chỉ sink cục bộ), ngoại lệ chỉ với quyết định rủi ro tường minh ghi trước + xoay vòng credential ngắn + cảnh báo bất thường đang hoạt động, thiếu/hết hạn thì fail-closed dừng gửi; xoay/thu hồi DKIM selector (F8).
- DNS production bật **CAA** (chỉ CA được duyệt), **DNSSEC**, registrar **lock + MFA**; khi gỡ một host/IP phải **gỡ bản ghi DNS/delegation trước, chờ hết TTL/xác minh không còn phân giải, rồi mới thả IP/hosting** để chống subdomain takeover.
- Trước beta thật phải ghi quyết định việc dùng **registrable domain production riêng** thay cho subdomain của `nttung.dev` (rủi ro domain cha, thương hiệu, cookie/RP ID); mua domain và tra cứu/đăng ký thương hiệu DuetVault thuộc Smith/pháp lý, nhưng không mở beta thật khi chưa ghi quyết định này.

### D12 — Cách ly môi trường, không waiver dữ liệu thật

- **Định nghĩa:** beta kín dùng **dữ liệu giả/tài khoản thử** thuộc **staging**; beta có **người dùng thật/dữ liệu thật** thuộc **production**, bất kể gọi tên là beta kín hay beta công khai.
- **Compartment** nghĩa là tách đồng thời: cloud account/project riêng, IAM identity/role riêng, mạng/VPC/firewall riêng, backup vault + khóa sao lưu riêng, CI environment + credential triển khai riêng; production còn phải có **host và kernel riêng** (không chỉ container/VM dùng chung host với staging). Tách riêng thêm từng môi trường: cơ sở dữ liệu, secret, khóa ký vé, OAuth client, bucket, email gửi, push credential, **DNS zone/delegation, observability project/log sink/alert và quyền admin/break-glass**. Bí mật/dữ liệu dev/staging không được chạm production; credential/CI của staging không triển khai hay đọc được production.
- **Cổng phát hiện dữ liệu thật trong staging:** quét/phân loại định kỳ và cảnh báo khi staging chứa dữ liệu thật (kể cả bản sao production dùng để gỡ lỗi — bị cấm); khi phát hiện phải **khóa staging ngay** (thu hồi phiên/credential liên quan, giữ bằng chứng), rồi **di trú dữ liệu thật về production qua đường được duyệt hoặc xóa có xác minh**, xoay credential có thể đã lộ, và chỉ mở lại sau rà soát sự cố.
- **Không waiver D12 bằng chấp nhận rủi ro một VPS cho dữ liệu thật:** chấp nhận rủi ro đồng vị trí một VPS chỉ áp cho beta kín dữ liệu giả/tài khoản thử (staging); trước beta thật bắt buộc tách máy/compartment như trên. Smith quyết mở beta thật và chi tiền, nhưng quyết định đó không waiver cách ly dữ liệu thật.

## Phương án đã cân nhắc

- **Dựng VPS ngay ở G0:** bị loại vì G0 không nên chờ mua/dựng VPS và domain production; bằng chứng Docker cục bộ đủ cho tiêu chí G0, staging VPS thật vẫn bắt buộc đầu G1 trước kết luận spike server thật.
- **Waiver một VPS cho beta người dùng thật bằng văn bản chấp nhận rủi ro:** bị loại bởi D12; đồng vị trí app/token-broker/proxy/relay/CSDL trên một máy khiến chiếm máy là chạm mọi thành phần cùng lúc, cách ly tiến trình/container không đủ cho dữ liệu thật.
- **Cookie đặt `Domain` ở domain cha / RP ID dùng chung staging–production / sender dùng chung:** bị loại vì subdomain khác hoặc môi trường thấp hơn có thể đặt/đọc cookie, dùng credential chéo môi trường hoặc gửi email mạo danh alignment lỏng.

## Hệ quả

- Kế hoạch §3.7 một VPS là bố trí **staging từ đầu G1**, không phải production; lộ trình mở rộng phải tách production compartment + host/kernel riêng trước beta thật.
- Kiểm thử âm bắt buộc: cookie đặt `Domain` cha bị từ chối/không gửi sang host khác; passkey staging không xác thực được ở production và ngược lại; email staging dùng DKIM/SPF production hoặc alignment lỏng bị DMARC strict từ chối; DMARC lỏng hơn đích `p=reject; sp=reject; pct=100; aspf=s; adkim=s` hoặc `pct<100` bị chặn mở beta thật; staging gửi ngoài allowlist còn hạn/thiếu `[STAGING]`/gửi OTP-thông báo thật bị từ chối; bản ghi DNS treo tới IP đã thả bị cổng gỡ hạ tầng chặn; credential/CI/IAM staging không đọc/triển khai được production; dữ liệu thật giả lập (canary) trong staging bị phát hiện, khóa và di trú/xóa theo quy trình trước khi mở lại. Proxy và relay từ chối `kid` khóa ký vé cũ sau cutover khi xoay khóa (F10). Thêm F7/F8: domain cha lỏng vẫn bị DMARC subdomain gửi chặn, receiver legacy/tree-walk không thấy chính sách subdomain thì chưa đạt, DKIM d=/envelope lệch From hoặc SPF không `-all` bị chặn; staging forward/shared, allowlist hết hạn/vượt trần, OTP tài khoản thật, tiêu đề không bắt đầu `[STAGING]`, credential ngoài giới hạn bị chặn + cảnh báo; thiếu `psd=n; sp=reject; np=reject` chặn mở beta thật; credential staging không giới hạn được mà gửi ra ngoài không quyết định rủi ro còn hạn + xoay vòng ngắn + cảnh báo bị chặn fail-closed.
- Chi tiền mua VPS/domain, tra cứu/đăng ký thương hiệu và mở beta thật thuộc Smith; quyết định kỹ thuật/cách ly trong ADR này do Ember CTO ghi nhận và không bị waiver bởi quyết định chi tiền/mở beta.
