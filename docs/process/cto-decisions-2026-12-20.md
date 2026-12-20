# Quyết định CTO DuoVault — 20/12/2026

- **Ngày/người ban hành:** 20/12/2026, Ember với vai CTO được Smith ủy quyền quyết định cốt lõi kỹ thuật/chính sách sản phẩm.
- **Trạng thái:** nguồn sự thật cho các quyết định kỹ thuật/chính sách sản phẩm ghi trong tệp này kể từ ngày ban hành. Tệp này **không phải chữ ký duyệt G0**, không tự tick ô cổng nào chưa có bằng chứng, và không thay thế việc đồng bộ spec/ADR/plan/threat-model/data-map/spike/code — các điểm lệch cần đồng bộ ghi ở mục 16 để Reviewer/Security xử lý.
- **Tên sản phẩm:** tên công khai mới do Smith chọn 20/12/2026 là **DuetVault**, thay tên DuoVault trùng đối thủ XTI Co.; kiểm tra nhanh chưa thấy app nào dùng DuetVault, nhưng **tra cứu/đăng ký thương hiệu chính thức trước phát hành thuộc Smith/pháp lý** (mục 15). **DuoVault giữ làm codename nội bộ và tên repo hiện tại**; phần quyết định này không đổi tên repo/package.
- **Phạm vi/thẩm quyền:** chỉ dùng dữ liệu giả trong dev/staging/spike; không sao chép sản phẩm của đối thủ (gồm XTI Co. DuoVault) — chỉ học bài học thị trường ở mức khái quát và tự thiết kế. Ember CTO quyết định kỹ thuật và chính sách sản phẩm mặc định; **chi tiền, cam kết pháp lý và phát hành cho người dùng thật vẫn thuộc Smith** (mục 15).

## Bảng mã quyết định

| Mã | Chủ đề | Mục |
|---|---|---|
| CTO-G0-01 | Ban hành lại theo nhóm nội dung D1–D7 đã thất lạc theo từng mã; O7–O13; D8 | 1 |
| CTO-INFRA-01 | D9–D12: Docker cục bộ, VPS hoãn tới đầu G1, domain, cách ly môi trường | 2 |
| CTO-QUOTA-01 | Quota byte canonical, cách tính ciphertext, đặt chỗ, di chuyển, vượt quota | 3 |
| CTO-AUTH-01 | Reauth, OTP, assertion, grant nhạy cảm, giờ server | 4 |
| CTO-EMAIL-01 | Đổi email (còn email cũ / mất email cũ) | 5 |
| CTO-DEVICE-01 | Thêm thiết bị, trần thiết bị tin cậy, tạo space | 6 |
| CTO-BACKUP-01 | Sao lưu két: sàn bản, pin, kiểm tra, đổi đích, khôi phục | 7 |
| CTO-TRANSFER-01 | Chuyển két: ghép cặp, relay, lưu tạm, promote | 8 |
| CTO-CLOSE-01 | Đóng tài khoản, chuyển quyền chờ, xóa nền, cách ly email | 9 |
| CTO-LEDGER-01 | Trần sổ/nhật ký/tombstone, làn khẩn cấp khi đầy | 10 |
| CTO-NOTIFY-01 | Thông báo: kênh theo loại sự kiện, retry, payload | 11 |
| CTO-SLOT-01 | Suất space free (owned/joined), cách đếm, vượt suất | 12 |
| CTO-LOG-01 | Quyền xem nhật ký, retention tối thiểu hóa | 13 |
| CTO-BS2-01 | B-S2: lease, vé, prefetch, epoch-fence, proof-of-possession | 14 |
| CTO-OWNER-01 | Việc để Smith: chi tiền, pháp lý, phát hành | 15 |
| CTO-SYNC-01 | Danh sách đồng bộ/lệch cần Reviewer/Security | 16 |

Mỗi mục dưới đây ghi đủ: mã, giá trị quyết định, lý do, phạm vi, cổng kiểm chứng và điều kiện xem lại.

---

## 1. CTO-G0-01 — Ban hành lại theo nhóm D1–D7; O7–O13; D8

| Trường | Nội dung |
|---|---|
| Giá trị | D1–D7 đã duyệt 13/12/2026 nhưng **nội dung gốc theo từng mã đã thất lạc**; CTO **ban hành lại theo nhóm** ngày 20/12/2026, **không gán ngược** nội dung cho từng mã D1–D7. Nội dung nhóm ở bảng dưới. |
| Lý do | Không suy diễn/không bịa khôi phục; cần một cơ sở quyết định rõ ràng, có chủ sở hữu hiện tại, để G1 tiến hành mà không chờ xác nhận kỹ thuật từ Smith. |
| Phạm vi | Các mục [Đề xuất] của spec và điểm mở O7–O13 (spec §18.1); D8 giữ nguyên trạng thái chấp nhận có điều kiện. |
| Cổng kiểm chứng | G1 (O8, O13, ADR-0002 sau S8/S9), G2 (O7 xác nhận, B-S3), G3 (O9, O10), trước G6 (giá O11/O12 do Smith). |
| Điều kiện xem lại | Kết quả spike mâu thuẫn giả định; bằng chứng mới về nội dung gốc D1–D7 (khi đó ghi bổ sung, không viết lại lịch sử); quyết định giá/pháp lý của Smith chạm O11/O12. |

| Hạng mục | Giá trị quyết định |
|---|---|
| Cơ sở G1 | Các mục [Đề xuất] của spec bản 1.17 là cơ sở cho prototype G1; mục có hạn chốt G1–G6 vẫn mở tới cổng đó, không coi là đã chốt sớm. |
| O7 — Sao lưu hệ điều hành | Loại két khỏi sao lưu/chuyển máy của hệ điều hành ngay từ prototype; khôi phục chỉ qua sao lưu mã hóa của ứng dụng và chuyển két. Xác nhận ở G2. |
| O8 — Lease, sai lệch đồng hồ | Lease 5 phút, làm mới khi còn 50% thời lượng, tính theo **giờ server**; dung sai đồng hồ máy ±2 phút **chỉ để hiển thị/cảnh báo**, không kéo dài hạn (mục 4, 14). Chốt ở **G1** dựa trên S10. |
| O9 — Hệ điều hành tối thiểu, máy thử | iOS 16+, Android 10 (API 29)+; bổ sung ít nhất một máy Android thật tầm trung trước các spike cần phần cứng S4–S7. Chốt ở G3. |
| O10 — RPO/RTO, SLO | Sao lưu server: RPO ≤ 15 phút, RTO ≤ 4 giờ. P50/P95 và SLO đo ở G3; **không cam kết công khai trước G6**. |
| O11/O12 — Quota, giá | **Giá/gói để Smith quyết** (mục 15); **cách đếm quota và suất chốt ngay** theo mục 3 và 12, không chờ giá. |
| O13 — Provider hướng B | Google Drive và OneDrive là provider chính; iCloud dùng cho **sao lưu két** (không giả định đạt vai trò provider space). Kết luận ở G1 theo spike S1–S3. |
| D8 — Kiến trúc app | Native **chấp nhận có điều kiện** (ADR-0008); ADR-0002 (native hay Flutter) chỉ chốt ở G1 sau spike S8/S9. UI G1 giữ tối thiểu tới khi khóa stack. |

## 2. CTO-INFRA-01 — D9–D12: hạ tầng và môi trường

| Trường | Nội dung |
|---|---|
| Giá trị | Bảng dưới (D9, D10, D11, D12). |
| Lý do | G0 không nên chờ mua/dựng VPS và domain production; bằng chứng Docker cục bộ đủ cho tiêu chí G0, nhưng spike server thật phải có staging VPS thật trước khi kết luận. |
| Phạm vi | Môi trường dev/staging/production; chỉ dữ liệu giả ngoài production; mua VPS/domain trả phí thuộc Smith (mục 15). |
| Cổng kiểm chứng | G0: bằng chứng Docker cục bộ. Đầu G1: staging VPS + smoke trước kết luận S6/S10/spike server thật. Trước beta thật: production máy riêng. Kiểm thử âm bắt buộc: cookie đặt `Domain` cha bị từ chối/không gửi sang host khác; passkey staging không xác thực được ở production (và ngược lại); email staging dùng DKIM/SPF production hoặc alignment lỏng bị DMARC strict từ chối; bản ghi DNS treo tới IP đã thả bị cổng gỡ hạ tầng chặn; credential/CI/IAM staging không đọc/triển khai được production; dữ liệu thật giả lập (canary) trong staging bị phát hiện, khóa và di trú/xóa theo quy trình trước khi mở lại. |
| Điều kiện xem lại | Spike cho thấy Docker cục bộ không đại diện được hành vi server; chi phí/giới hạn VPS Singapore không đạt; Smith chọn domain production khác khi phát hành. |

| Mã | Giá trị quyết định |
|---|---|
| D9 — Docker cục bộ | Docker Compose cục bộ chạy **toàn bộ backend**: PostgreSQL, app, token-broker, proxy, relay, reverse proxy. Chỉ dữ liệu giả. Bằng chứng đạt: dựng sạch từ đầu, health check xanh, migration chạy, API tối thiểu gọi được, CI xanh. Đây là tiêu chí thay cho "dev/staging trên VPS" ở G0 (xem [gates.md](gates.md)). |
| D10 — VPS hoãn tới đầu G1 | Hoãn dựng VPS tới **đầu G1**; trước khi kết luận S6, S10 hoặc bất kỳ spike server thật nào phải có **staging trên VPS + smoke test** đạt. ADR-0005 giữ hướng **một VPS Singapore cho dev/staging/beta kín dữ liệu giả/tài khoản thử**, **không** dùng làm production công khai và không chứa dữ liệu thật. **Mua VPS do Smith quyết/chi** (mục 15). |
| D11 — Domain | Dùng `duetvault.nttung.dev`; subdomain dưới nó: `api.duetvault.nttung.dev`, `app.duetvault.nttung.dev`, `staging-api.duetvault.nttung.dev`, `mail.duetvault.nttung.dev`. **Cookie phiên production là host-only, tên có tiền tố `__Host-`, `Secure`, `Path=/`, cấm thuộc tính `Domain` (kể cả domain cha `nttung.dev`/`duetvault.nttung.dev`)** để subdomain khác không đặt/đọc được cookie production. **RP ID passkey bằng đúng host production** (`app.duetvault.nttung.dev`); staging dùng RP ID đúng host staging riêng, credential staging không dùng được ở production và ngược lại. **Email gửi dùng subdomain riêng từng môi trường** (production `mail.duetvault.nttung.dev`, staging subdomain gửi riêng), mỗi môi trường có SPF/DKIM selector riêng và DMARC **strict alignment `aspf=s; adkim=s`**; không dùng chung khóa DKIM/credential gửi giữa các môi trường. DNS production bật **CAA** (chỉ CA được duyệt), **DNSSEC**, registrar **lock + MFA**; khi gỡ một host/IP phải **gỡ bản ghi DNS/delegation trước, chờ hết TTL/xác minh không còn phân giải, rồi mới thả IP/hosting** để chống subdomain takeover. **Trước beta thật** phải cân nhắc lại việc dùng **registrable domain production riêng** thay cho subdomain của `nttung.dev` (rủi ro domain cha, thương hiệu, cookie/RP ID); mua domain và thương hiệu thuộc **Smith** (mục 15), nhưng không mở beta thật khi chưa ghi quyết định này. |
| D12 — Cách ly môi trường | **Định nghĩa:** beta kín dùng **dữ liệu giả/tài khoản thử** thuộc **staging**; beta có **người dùng thật/dữ liệu thật** thuộc **production**, bất kể gọi tên là beta kín hay beta công khai. **Compartment nghĩa là tách đồng thời:** cloud account/project riêng, IAM identity/role riêng, mạng/VPC/firewall riêng, backup vault + khóa sao lưu riêng, CI environment + credential triển khai riêng; production còn phải có **host và kernel riêng** (không chỉ container/VM dùng chung host với staging). Tách riêng thêm từng môi trường: cơ sở dữ liệu, secret, khóa ký vé, OAuth client, bucket, email gửi, push credential, **DNS zone/delegation, observability project/log sink/alert và quyền admin/break-glass**. Bí mật/dữ liệu dev/staging không được chạm production; credential/CI của staging không triển khai hay đọc được production. **Cổng phát hiện dữ liệu thật trong staging:** quét/phân loại định kỳ và cảnh báo khi staging chứa dữ liệu thật (kể cả bản sao production dùng để gỡ lỗi — bị cấm); khi phát hiện phải **khóa staging ngay** (thu hồi phiên/credential liên quan, giữ bằng chứng), rồi **di trú dữ liệu thật về production qua đường được duyệt hoặc xóa có xác minh**, xoay credential có thể đã lộ, và chỉ mở lại sau rà soát sự cố. **Không waiver D12 bằng chấp nhận rủi ro một VPS cho dữ liệu thật:** đường waiver cũ (gates G6, g0-decisions-needed mục 6, threat-model/plan/ADR-0005) bị CTO **thu hẹp** — chấp nhận rủi ro đồng vị trí một VPS chỉ áp cho beta kín dữ liệu giả/tài khoản thử (staging); trước beta thật bắt buộc tách máy/compartment như trên. Smith quyết **mở beta thật và chi tiền**, nhưng quyết định đó **không** waiver cách ly dữ liệu thật. |

## 3. CTO-QUOTA-01 — Quota dung lượng

| Trường | Nội dung |
|---|---|
| Giá trị | Bảng dưới. Đơn vị canonical là **byte**; mọi so sánh quota thực hiện trên byte. |
| Lý do | Tránh lệch GB/GiB giữa UI, spec và code; tính trên ciphertext thực lưu để quota khớp dung lượng provider thật. |
| Phạm vi | Space trên cloud cá nhân và cloud ứng dụng; gói free và (khi Smith chốt giá) gói trả phí dùng cùng cách đếm. |
| Cổng kiểm chứng | G1: spike provider đo ciphertext thực; G4: kiểm thử race đặt chỗ/commit/xóa/di chuyển và vượt quota. Kiểm thử âm bắt buộc: commit bằng đặt chỗ quá TTL 24 giờ; thành viên vượt trần phụ 25% bằng nhiều upload/đặt chỗ nhỏ; cách ly epoch cũ không tính quota hoặc promote không mã hóa lại; `DeletePending`/`RecoveryHold` treo quá 30 ngày không đường thoát kiểm toán. |
| Điều kiện xem lại | Provider đổi cách tính dung lượng; số liệu G3 cho thấy buffer không đủ/thừa; Smith chốt gói giá khác (chỉ đổi hạn mức, không đổi cách đếm nếu không có quyết định mới). |

| Hạng mục | Giá trị quyết định |
|---|---|
| Đơn vị canonical | **Byte**. Gói free: **5 GiB = 5.368.709.120 byte ciphertext**. Buffer an toàn **2 GiB/thiết bị** chính là **bộ đệm nội dung đã xem của FR-09a** (không phải một buffer riêng, không phải hạn mức cộng thêm cho người dùng): mặc định **2 GiB**, **chỉnh/tắt được theo FR-09a**, xóa **LRU và sau 7 ngày** không xem, và xóa khi mất quyền/chủ tắt bộ đệm/đăng xuất/thu hồi thiết bị theo FR-09a. UI hiển thị GiB, màn chi tiết hiển thị thêm số byte chính xác. |
| Tính vào quota | Ciphertext **sau đệm** của: bản gốc, bản tối ưu, thumbnail, và phần dung lượng do thành viên thêm vào space. |
| Không tính vào quota | Két cá nhân, bản sao lưu két, dữ liệu relay, dữ liệu lưu tạm khi chuyển két. |
| Đặt chỗ (reservation) | Đặt chỗ **tính ngay** vào quota khi tạo, **TTL 24 giờ** kể từ lúc tạo (giờ server), không tự gia hạn ngầm; hủy hoặc hết hạn đặt chỗ thì giải phóng quota. Commit sau khi đặt chỗ hết hạn bị từ chối và phải đặt chỗ lại theo quota hiện tại. Commit lặp (retry/idempotent) **không tính đôi**. |
| Hạn mức phụ thành viên | Mỗi thành viên không phải chủ bị trần **≤25% quota của space** cho tổng ciphertext mình đóng góp + đặt chỗ đang giữ của mình (gói free 5 GiB ⇒ ≤1,25 GiB/thành viên). Chủ space không nâng trần này cho một thành viên bằng cấu hình thường; vượt trần thì chặn ghi mới của thành viên đó, không xóa dữ liệu đã có. |
| Cách ly epoch cũ | Ciphertext upload thuộc epoch cũ bị cách ly (mục 14) tính **100%** vào quota space trong suốt TTL cách ly ≤7 ngày; không đọc được bởi thành viên và chỉ được promote sau mã hóa lại bằng DEK mới trên thiết bị tin cậy + xác minh (mục 14). |
| Xóa | Chỉ giải phóng quota khi **provider xác nhận đã xóa** hoặc đối soát (reconciliation) xác nhận không còn đối tượng. |
| Recovery hold | Space ở trạng thái recovery hold tính **100%** dung lượng tới khi xác nhận xóa xong. `DeletePending` và `RecoveryHold` đều có **hạn tối đa 30 ngày**: trong hạn phải đi tới một đường thoát có kiểm toán — xóa terminal, khôi phục về Active bằng reauth của chủ, hoặc leo thang xử lý thủ công có ghi nhật ký kiểm toán (ai quyết, lý do, bằng chứng provider). Quá 30 ngày mà provider chưa xác nhận xóa thì space vẫn khóa, không tuyên bố đã xóa, không tự mở lại và không tự xóa dữ liệu; việc leo thang/kiểm toán tiếp tục tới khi terminal. |
| Bản sao di chuyển | Không tính trùng nếu: cùng chủ, cùng space, **một lần chạy** di chuyển tại một thời điểm, đóng băng ghi trong lúc di chuyển, TTL **7 ngày**. Vẫn phải kiểm tra dung lượng trống của provider đích. Hết hạn hoặc thất bại: xóa bản sao di chuyển và tính lại quota. |
| Provider không rõ dung lượng trống | Cloud cá nhân: cho đặt chỗ theo quota ứng dụng + cảnh báo người dùng; **biết chắc thiếu** dung lượng thì chặn. Cloud ứng dụng: **fail-closed** (không rõ thì chặn ghi mới). |
| Vượt quota | **Không tự xóa** dữ liệu. Chặn thao tác làm tăng dung lượng; vẫn cho xem, xóa, xuất và khôi phục. |

## 4. CTO-AUTH-01 — Reauth, OTP, assertion, grant

| Trường | Nội dung |
|---|---|
| Giá trị | Bảng dưới. **Giờ server quyết định mọi thời hạn**; dung sai ±2 phút không kéo dài hạn nào. |
| Lý do | Thao tác nhạy cảm/cấp khóa phải gắn đúng người–thiết bị–đích và hết hạn nhanh; OTP là yếu tố yếu hơn, không đủ cho cấp khóa. |
| Phạm vi | Mọi thao tác nhạy cảm (spec §4.4), đăng nhập/xác minh bằng OTP, assertion từ provider/cloud, grant nhạy cảm, chờ xác nhận thành viên. |
| Cổng kiểm chứng | G2: pepper/entropy (B-S3) và mô hình; G4: kiểm thử âm reauth/OTP/assertion hết hạn, replay, dùng sai đích. Kiểm thử âm bắt buộc thêm: xoay IP/thiết bị/email để lách từng trần OTP độc lập và trần toàn cục 5 challenge/giờ theo email/tài khoản; dùng mã OTP cũ sau khi challenge mới phát hành; assertion/grant dùng sai account/device/operation/target/audience, replay nonce, hoặc dùng grant sau khi reauth hết hạn/bị thu hồi. |
| Điều kiện xem lại | Thẩm định G2/G5 yêu cầu ngắn hơn; số liệu lạm dụng OTP; provider đổi thời hạn assertion. |

| Hạng mục | Giá trị quyết định |
|---|---|
| Reauth | Hiệu lực **5 phút**, gắn với **tài khoản + thiết bị + thao tác + đích**, dùng **một lần**, **không batch nhiều đích** trong một lần reauth. Thực hiện bằng thiết bị tin cậy + mật khẩu két hoặc sinh trắc học. **OTP không đủ** cho thao tác nhạy cảm hoặc cấp khóa. **Ngoại lệ:** khởi tạo đổi email khi **mất email cũ** (mục 5) **sinh trắc học không đủ** — bắt buộc thiết bị tin cậy + **mật khẩu két** (không thay bằng sinh trắc) hoặc **khóa khôi phục**, cộng OTP email mới (AC-47/FR-02b). |
| OTP | Mã hiệu lực **10 phút**, tối đa **5 lần thử**, gửi lại sau **60 giây**. **Trần độc lập từng chiều** (chạm một trần là chặn, đổi chiều khác không lách được): **email đích ≤5 challenge/giờ**, **tài khoản ≤5 challenge/giờ** (trần toàn cục theo email và theo tài khoản), thiết bị ≤5 challenge/giờ, IP ≤20 challenge/giờ. **Challenge mới hủy challenge cũ** cùng tài khoản/email + mục đích + đích: mã cũ lập tức vô hiệu, không song song hai mã còn hiệu lực. Assertion sau OTP hiệu lực ≤ **10 phút**. Pepper và entropy chốt ở **G2 (B-S3)**. |
| Assertion provider/cloud | Hiệu lực ≤ **15 phút**, ràng buộc đồng thời **account + device + operation + target + audience** (dịch vụ/môi trường nhận) **+ nonce**, dùng **một lần**; sai bất kỳ trường nào hoặc replay nonce đều từ chối. |
| Grant nhạy cảm | Hiệu lực ≤ **5 phút**, ràng buộc đồng thời **account + device + operation + target + audience + nonce**, dùng **một lần**, và **kế thừa reauth đã sinh ra nó**: không sống lâu hơn reauth, không mạnh hơn phương thức/mức đảm bảo của reauth, không mở rộng thao tác/đích; reauth hết hạn/bị thu hồi thì grant vô hiệu ngay. |
| Chờ xác nhận thành viên | Tối đa **72 giờ** kể từ khi tiêu hao lời mời; quá hạn thì trạng thái chờ hết hiệu lực (suất joined xử lý theo mục 12). |
| Ma trận reauth | Ma trận đầy đủ **thao tác × thiết bị × phương thức** để **G1 chốt trọn**; hiện code đóng **9 thao tác chỉ máy chính** là **mặc định tạm fail-closed**, chưa phải ma trận cuối — không suy ra thao tác/thiết bị/phương thức ngoài 9 thao tác đó đã được phép. |
| Đồng hồ | Giờ server là chuẩn hết hạn cho lease, vé, OTP, assertion, grant, TTL. Lệch đồng hồ máy ±2 phút chỉ ảnh hưởng hiển thị/cảnh báo, **không kéo dài** bất kỳ hạn nào. |

## 5. CTO-EMAIL-01 — Đổi email

| Trường | Nội dung |
|---|---|
| Giá trị | Bảng dưới. Quyết định này **rộng hơn FR-02b hiện hành**, khớp hướng AC-47; **cần đồng bộ spec** (mục 16) trước khi coi là đã triển khai. |
| Lý do | Email là kênh khôi phục/thông báo bảo mật; mất email cũ là tình huống dễ chiếm tài khoản nên cần thời gian chờ và chặn thao tác nhạy cảm, nhưng không khóa toàn bộ việc dùng bình thường. |
| Phạm vi | Đổi email tài khoản trong cả hai trường hợp còn/mất email cũ; hệ quả lên phiên, passkey, thiết bị, khóa, gói. |
| Cổng kiểm chứng | G4: kiểm thử hai đường đổi email, danh sách chặn/cho phép, hủy đổi, thu hồi phiên email cũ; AC-47. Kiểm thử âm bắt buộc: thiết bị khởi tạo thực hiện thao tác bị chặn; thiết bị tin cậy khác/email cũ bị chặn hủy/thu hồi phòng thủ (phải cho phép); mời/chia sẻ/xác nhận thành viên, thêm/xóa passkey, đổi mật khẩu két/khóa khôi phục, đổi đích sao lưu trong lúc chờ; upload vào space có thành viên hoặc mời vào space tạo trong lúc chờ; khởi tạo lại trong cooldown 24 giờ hoặc lần thứ 4 trong 30 ngày. |
| Điều kiện xem lại | Đồng bộ spec cho kết quả khác; pháp lý/điều khoản yêu cầu khác; số liệu lạm dụng đường mất email cũ. |

| Hạng mục | Giá trị quyết định |
|---|---|
| Còn email cũ | OTP **hai phía** (email cũ + email mới) + reauth (mục 4); hiệu lực **ngay** khi hoàn tất. |
| Mất email cũ — điều kiện khởi tạo | Chỉ khởi tạo được từ **thiết bị tin cậy + mật khẩu két** (**sinh trắc học không đủ**, không thay mật khẩu két) **hoặc khóa khôi phục**, cộng **OTP email mới** (AC-47/FR-02b). Thiếu một trong các yếu tố này thì không tạo được yêu cầu đổi email. |
| Mất email cũ — thời gian chờ | Chờ **72 giờ** mới hiệu lực. Thông báo tới email cũ, email mới và các thiết bị. Yêu cầu gắn với **thiết bị/phiên khởi tạo**; chặn thao tác nhạy cảm áp theo thiết bị/phiên đó (hàng dưới), trong khi **thiết bị tin cậy khác và email cũ vẫn giữ quyền phòng thủ**: hủy yêu cầu đổi email, thu hồi phiên/thiết bị/thành viên và khóa tài khoản — các hành động phòng thủ này không bị chặn bởi trạng thái chờ. |
| Chặn trong lúc chờ 72 giờ | Từ **thiết bị/phiên khởi tạo**: thêm thiết bị; xuất két; xóa tài khoản/space/tệp; đổi cấu hình space; chuyển chủ; chuyển két/promote; ngắt hoặc kết nối mới cloud; đổi OAuth scope; tắt sao lưu; đổi email lần nữa. **Toàn tài khoản** (mọi thiết bị, trừ phòng thủ hủy/thu hồi ở hàng trên): **mời/chia sẻ, thêm hoặc xác nhận thành viên; thêm/xóa passkey; đổi mật khẩu két hoặc khóa khôi phục; đổi đích sao lưu**. |
| Vẫn cho phép trong lúc chờ | Xem nội dung; tạo space trên máy chính và upload **chỉ vào space không có thành viên nào khác** nếu còn quota, **chỉ từ máy chính**, và **không mời ai vào space đó trong lúc chờ**; upload vào space có thành viên khác bị cấm trong lúc chờ (thiết bị phụ không upload); hủy yêu cầu đổi email và thu hồi phòng thủ theo hàng trên. |
| Khởi tạo lại sau hủy | Sau khi một yêu cầu đổi email bị hủy, **cooldown 24 giờ** mới được khởi tạo lại, và trần **3 lần khởi tạo/30 ngày/tài khoản** (tính cả lần bị hủy/hết hạn/hoàn tất). |
| Sau khi đổi xong | Thu hồi phiên gắn với email cũ. Giữ nguyên passkey, thiết bị, khóa và gói theo **account ID** (không theo email). Email cũ **không** dùng để đăng nhập và **không** nhận lời mời nữa. |

## 6. CTO-DEVICE-01 — Thiết bị và tạo space

| Trường | Nội dung |
|---|---|
| Giá trị | Bảng dưới. |
| Lý do | Cấp khóa cho thiết bị mới là điểm chiếm tài khoản nguy hiểm nhất; chỉ thiết bị tin cậy hiện hữu (hoặc đường khôi phục) mới được phê duyệt. |
| Phạm vi | Thêm thiết bị, trần thiết bị tin cậy, quyền tạo space và quyền quản trị thành viên theo loại thiết bị. |
| Cổng kiểm chứng | G4: kiểm thử âm thêm thiết bị bằng OTP/passkey đơn thuần, pending hết hạn/dùng lại, trần 10; G2: mô hình cấp khóa. Kiểm thử âm bắt buộc thêm: thiết bị phụ phê duyệt thêm thiết bị; fingerprint hoặc nền tảng không khớp vẫn cấp khóa; thêm thiết bị lần thứ 4 trong 24 giờ; không cảnh báo khi chạm 2/3 lần trong 24 giờ. |
| Điều kiện xem lại | Thẩm định yêu cầu phê duyệt chặt hơn; nhu cầu thực tế vượt trần 10 thiết bị. |

| Hạng mục | Giá trị quyết định |
|---|---|
| Thêm thiết bị | Chỉ **máy chính phê duyệt + reauth 5 phút**, hoặc đi đường **khôi phục**; thiết bị phụ/thiết bị tin cậy không phải máy chính không phê duyệt được. OTP/passkey chỉ **xác thực**, **không cấp khóa**. Trước khi phê duyệt, hai máy hiển thị để người dùng **đối chiếu fingerprint khóa công khai của thiết bị mới + nền tảng** (hệ điều hành/model/phiên bản app); lệch bất kỳ trường nào thì hủy pending. Thông báo email + push khi thêm thiết bị (mục 11). |
| Pending thêm thiết bị | Hiệu lực **15 phút**, dùng **một lần**, gắn với account + khóa công khai/fingerprint + nền tảng của thiết bị mới. |
| Tần suất thêm thiết bị | Tối đa **3 lần thêm thiết bị thành công/24 giờ/tài khoản**; **cảnh báo gần trần** khi đã thêm 2 lần trong 24 giờ (thông báo email + push tới máy chính) và chặn lần thứ 4 tới khi hết cửa sổ. Đường khôi phục cũng tính vào trần này. |
| Trần thiết bị tin cậy | Tối đa **10** thiết bị tin cậy/tài khoản. |
| Tạo space | Chỉ **máy chính** (MVP). Két phải đang mở, người dùng xác nhận đích lưu và quota; két đang khóa thì mở khóa trước. |
| Thiết bị phụ | **Không** tạo space, **không** thu hồi thành viên, **không** xác nhận thành viên. Xác nhận/thu hồi thành viên chỉ máy chính của chủ space. |

## 7. CTO-BACKUP-01 — Sao lưu két

| Trường | Nội dung |
|---|---|
| Giá trị | Bảng dưới. |
| Lý do | Sao lưu là đường khôi phục duy nhất khi mất máy (O7 loại sao lưu hệ điều hành); sàn bản hoàn chỉnh tránh mất bản cuối khi ghi dở. |
| Phạm vi | Sao lưu két mã hóa của ứng dụng (FR-13), gồm đổi đích, tắt sao lưu, khôi phục/promote. |
| Cổng kiểm chứng | G2: định dạng sao lưu + khôi phục; G4: kiểm thử đổi đích, pin, bản ghi dở, khôi phục trên máy chính mới. Kiểm thử âm bắt buộc: đổi đích không reauth/không thông báo; hai bản cùng miền lỗi mà không cảnh báo một miền; gia hạn/pin lại để kéo pin quá 30 ngày; bản sao lưu cũ còn mở được bằng mật khẩu/khóa cũ sau xoay mật khẩu/khóa hoặc sau thu hồi thiết bị. |
| Điều kiện xem lại | Giới hạn nền của iOS/Android thay đổi; provider sao lưu đổi điều khoản; thẩm định yêu cầu sàn cao hơn. |

| Hạng mục | Giá trị quyết định |
|---|---|
| Sàn bản hoàn chỉnh | Luôn giữ tối thiểu **2 bản hoàn chỉnh** đã xác minh. Cấu hình được **2–5** bản, mặc định **2**, cộng **1 bản đang ghi**. Không xóa bản hoàn chỉnh cuối cùng trước khi bản mới được xác minh. Sàn 2 bản tính theo **miền lỗi độc lập** (khác provider/tài khoản lưu trữ hoặc một bản cục bộ + một bản cloud): hai bản cùng một miền lỗi vẫn tính đủ số lượng nhưng giao diện phải **cảnh báo rõ chỉ có một miền lỗi** và không tuyên bố chịu được mất provider/tài khoản đó. |
| Pin bản | Pin một bản tối đa **30 ngày tuyệt đối** kể từ lúc pin; **không gia hạn**, pin lại cùng bản không đặt lại đồng hồ. Hết 30 ngày bản pin trở lại vòng đời thường/purge theo chính sách. Pin **không phá sàn** 2 bản hoàn chỉnh. |
| Kiểm tra hằng ngày | Kiểm tra sao lưu hằng ngày khi có Wi-Fi và đang sạc; **không hứa** chạy nền đúng giờ (giới hạn hệ điều hành). |
| Tắt sao lưu | Cần reauth (mục 4); thông báo bảo mật (mục 11). |
| Đổi đích sao lưu | Cần **reauth** (mục 4) và **thông báo** email + push tới thiết bị tin cậy. Không xóa bản ở đích cũ cho tới khi đích mới có ≥ **1 bản** hoàn chỉnh; chỉ coi đổi đích **xong** khi đích mới đạt sàn **2 bản** theo miền lỗi ở trên. Trong lúc chờ đổi email, đổi đích sao lưu bị cấm (mục 5). |
| Xoay mật khẩu/khóa, thu hồi thiết bị | Khi đổi mật khẩu két, xoay khóa khôi phục/khóa bọc sao lưu, hoặc thu hồi thiết bị có thể đã chạm bản sao lưu: bản cũ phải **purge hoặc mã hóa lại/bọc lại khóa mới và xác minh**; không giữ bản cũ mở được bằng mật khẩu/khóa cũ. Xoay theo kế hoạch: tạo đủ sàn bản mới đã xác minh trước rồi mới purge bản cũ. Nghi ngờ lộ/thiết bị mất: purge/bọc lại ngay cả khi tạm thời dưới sàn, kèm cảnh báo rõ khoảng trống sàn. |
| Khôi phục/promote | Chỉ trên **máy chính mới**; mật khẩu két/khóa khôi phục đi **đường riêng**, không qua OTP/email đơn thuần. |

## 8. CTO-TRANSFER-01 — Chuyển két

| Trường | Nội dung |
|---|---|
| Giá trị | Bảng dưới. |
| Lý do | Chuyển két là đường cấp toàn bộ khóa sang máy mới; cần cửa sổ ngắn, một lần, và nguồn vẫn là chính cho tới promote để tránh hai máy cùng ghi. |
| Phạm vi | Ghép cặp chuyển két, relay realtime, lưu tạm (store-and-forward), promote bản đích. |
| Cổng kiểm chứng | G1: spike S6 (gồm kiểm thử âm B-S4); G4: hết hạn TTL, hủy, thu hồi, báo mất, chờ đổi email. Kiểm thử âm bắt buộc: promote không xác thực tươi mật khẩu/sinh trắc, không thông báo máy nguồn, có hiệu lực trước khi hết cửa sổ hủy 24 giờ, hoặc hủy trong cửa sổ mà vẫn promote; gói/relay/lưu tạm vượt trần byte theo két, phiên relay thứ 4 trong 24 giờ, phiên lưu tạm thứ 4 trong 30 ngày; bản đích còn sống quá tổng cửa sổ 7 + 7 ngày. |
| Điều kiện xem lại | S6 cho thấy relay/lưu tạm không đạt xóa thật hoặc chống replay; chi phí lưu tạm vượt dự toán G3. |

| Hạng mục | Giá trị quyết định |
|---|---|
| Ghép cặp | Hiệu lực **15 phút**, dùng **một lần**. |
| Relay realtime | Phiên relay tối đa **24 giờ**; được tiếp tục phần đã xác minh trong hạn đó. Trần chống lạm dụng/Sybil: tối đa **3 phiên relay/24 giờ/tài khoản**, tổng byte một phiên ≤ trần gói ở hàng dưới cộng tối đa 10% cho retry phần đã xác minh; vượt trần thì dừng phiên và báo lý do chống lạm dụng, không tính vào quota space. |
| Trần kích thước gói | Gói chuyển két (relay và lưu tạm) tối đa bằng **dung lượng ciphertext của két đã khai báo lúc ghép cặp + 5% + 16 MiB** phụ trội đóng gói; server từ chối phần vượt trần và không nhận gói không khai báo trước dung lượng. Trần này theo kích thước két thật, không phải hạn mức gói trả phí. |
| Lưu tạm | TTL **7 ngày kể từ khi tải lên xong**; **một phiên/tài khoản**; **không gia hạn**; tối đa **3 phiên lưu tạm/30 ngày/tài khoản** và byte lưu tạm ≤ trần gói ở trên. Xóa khi: máy đích nhận đủ, hủy, hết hạn, thu hồi, hoặc báo mất. |
| Promote | Áp dụng mọi kênh chuyển két. Trạng thái ReceivedVerified phải **khởi tạo promote trong 7 ngày** kể từ khi xác minh nhận đủ; hết hạn thì **xóa bản đích**. Khởi tạo promote cần **xác thực tươi bằng mật khẩu két hoặc sinh trắc học** trên máy đích (reauth 5 phút gắn thao tác/đích, mục 4), **thông báo tới máy nguồn** (push, cộng email khi hoàn tất/hết hạn theo mục 11) và mở **cửa sổ hủy 24 giờ trước khi promote có hiệu lực**: trong 24 giờ đó máy nguồn/thiết bị tin cậy khác hủy được; **promote bị chậm có chủ đích 24 giờ**, máy đích chưa thành máy chính và máy nguồn vẫn là máy chính cho tới khi cửa sổ hủy kết thúc không bị hủy. Để giữ tổng cửa sổ đích, promote phải khởi tạo chậm nhất **24 giờ trước mốc hết 7 ngày ReceivedVerified**; khởi tạo muộn hơn bị từ chối và bản đích bị xóa ở mốc 7 ngày. **Tổng cửa sổ đích tối đa là 7 + 7 ngày** (7 ngày lưu tạm kể từ tải lên xong + 7 ngày ReceivedVerified gồm cửa sổ hủy 24 giờ), không cộng thêm. |
| Đổi kênh/ghi đè | **Không** đổi kênh giữa chừng, **không** ghi đè phiên đang chạy; muốn đổi thì hủy và tạo phiên mới. |
| Đang chờ đổi email | Chặn confirm/promote (mục 5); TTL vẫn chạy và phải cảnh báo người dùng về hạn còn lại. |

## 9. CTO-CLOSE-01 — Đóng tài khoản

| Trường | Nội dung |
|---|---|
| Giá trị | Bảng dưới. |
| Lý do | Đóng tài khoản phải dứt khoát và xóa thật trong hạn công bố; đồng thời tránh mạo danh bằng email vừa đóng và tránh hứa hẹn hoàn tiền ngoài thẩm quyền. |
| Phạm vi | Đóng tài khoản, space chuyển quyền đang chờ, xóa nền, email kết quả, đăng ký lại bằng email cũ, thuê bao. |
| Cổng kiểm chứng | G4: kiểm thử đóng/thu hồi/xóa nền/hết hạn chuyển quyền; G5/G6: đối soát xóa phía provider và nội dung email kết quả. Kiểm thử âm bắt buộc: thả email trước xóa terminal hoặc trong legal hold; hủy token xóa trước terminal khiến không xóa tiếp được; token còn dùng được ngoài phạm vi chỉ-xóa hoặc sau terminal; thông báo/lời mời của account ID cũ giao cho tài khoản mới cùng email. |
| Điều kiện xem lại | Pháp lý (R15/GDPR/ND13) yêu cầu retention/xóa khác — Smith/pháp lý quyết (mục 15); chính sách store thay đổi. |

| Hạng mục | Giá trị quyết định |
|---|---|
| Đóng ngay | Tài khoản đóng **ngay** khi xác nhận: thu hồi phiên/thiết bị/push, chặn truy cập space, **không mở lại** được. |
| Chuyển quyền đang chờ | Space đang chờ chuyển chủ: pending tối đa **7 ngày**, trong lúc chờ chỉ xem — không thêm/xóa/đổi. Hết hạn thì xóa space, **không** recovery hold. |
| Xóa nền | Hoàn tất ≤ **30 ngày** kể từ `closed_at`, **không gia hạn** hạn xóa. **Thả email và hủy token là hai việc tách riêng:** token provider cần cho xóa được giữ dạng mã hóa, phạm vi chỉ-xóa, **tới khi xóa terminal** (provider xác nhận từng mục) hoặc tới khi có quyết định **legal hold** chuyển việc giữ token/email sang chế độ pháp lý; token không bị hủy chỉ vì chạm mốc 30 ngày khi xóa chưa terminal, nhưng quá 30 ngày chưa terminal là vi phạm hạn xóa phải leo thang và email vẫn không được thả. Khi xóa terminal: thu hồi/hủy token và xác minh. |
| Email kết quả | Chỉ nói "đã xóa xong" khi **provider xác nhận từng mục**; nếu thất bại phải nêu rõ phần **chưa xóa** và cách người dùng tự xóa. |
| Cách ly email | Email bị cách ly **30 ngày** sau đóng và **chỉ được thả khi đồng thời đã hết cách ly và xóa đã terminal**; nếu có legal hold thì email giữ theo hold, không thả tự động. Sau khi thả, đăng ký lại là tài khoản **hoàn toàn mới**: ID mới, không nối quan hệ/lời mời cũ. |
| Thông báo/lời mời đang chờ | Thông báo và lời mời phân giải theo **account ID**, không theo email tại thời điểm giao; khi đóng tài khoản, mọi thông báo/lời mời đang chờ của account ID đó bị **hủy**. Tài khoản mới đăng ký lại bằng cùng email không nhận/không chấp nhận được thông báo hay lời mời của account ID cũ. |
| Thuê bao | **Không hứa** hủy/hoàn tiền; cảnh báo người dùng về quản lý thuê bao phía store. Giá/gói/hoàn thuộc Smith/pháp lý (mục 15). |

## 10. CTO-LEDGER-01 — Trần sổ, nhật ký, tombstone

| Trường | Nội dung |
|---|---|
| Giá trị | Bảng dưới. |
| Lý do | Sổ/nhật ký không được phình vô hạn, nhưng đầy sổ không được chặn thao tác khẩn cấp bảo mật hay evict bản ghi chưa hết retention. |
| Phạm vi | Operation log, device directive, nhật ký space, nhật ký bảo mật, giao thông báo terminal, tombstone. |
| Cổng kiểm chứng | G2: hash-chain; G4: kiểm thử đầy sổ, làn khẩn cấp, purge; **chưa nối production trước khi kiểm chứng làn khẩn cấp trên code thật**. Kiểm thử âm bắt buộc: một tác nhân/loại sự kiện làm đầy sổ và ăn làn khẩn cấp; bản ghi vượt trần byte; compaction/archival làm đứt hash-chain hoặc giải phóng trước xác minh checkpoint; sự kiện bảo mật thật bị bỏ khi nhật ký đầy/archival lỗi; tombstone kiểm chứng được bằng khóa cơ sở dữ liệu thay vì khóa HMAC riêng, hoặc epoch/checkpoint bị purge cùng lúc/trước tombstone. |
| Điều kiện xem lại | Số liệu tải G3/G4 cho thấy trần chạm thường xuyên; pháp lý yêu cầu retention khác (mục 13, 15). |

| Hạng mục | Giá trị quyết định |
|---|---|
| Trần bản ghi | Operation theo account: **200.000**. Operation theo space: **200.000**. Device directive: **50.000**. Nhật ký space: **90 ngày**, trần **50.000**. Nhật ký bảo mật: **365 ngày**, trần **50.000**. Giao thông báo terminal: **90 ngày**. Tombstone băm: **180 ngày** rồi purge. Trần byte mỗi bản ghi: operation/nhật ký bảo mật **≤4 KiB**, nhật ký space/device directive **≤2 KiB**; bản ghi vượt trần bị từ chối hoặc rút gọn theo schema cố định, không lưu payload tự do. |
| Hạn mức phụ | Trong phần dung lượng thường (ngoài làn khẩn cấp 5%), không một **tác nhân** (account/device/member) nào chiếm quá **10%** trần của một sổ và không một **loại sự kiện** thường nào chiếm quá **25%**; chạm hạn mức phụ thì chặn/rút gọn sự kiện thường của tác nhân/loại đó trước, không để một nguồn làm đầy sổ của mọi người và không ăn vào làn khẩn cấp. |
| Checkpoint/compaction/archival | Trước khi đầy: cảnh báo ở **80%**, đồng thời chạy **checkpoint hash-chain** (mốc gốc chuỗi đã ký/xác minh), **compaction** các operation đã bị thay thế và **archival** đoạn sổ đã niêm phong sang lưu trữ append-only/WORM; chỉ giải phóng dung lượng chính sau khi xác minh chuỗi liên tục từ checkpoint tới đầu chuỗi hiện tại. Archival/compaction giữ bằng chứng toàn vẹn, không phải xóa lịch sử lặng lẽ và không evict bản ghi chưa hết retention. |
| Khi gần đầy/đầy (chính sách đích) | Dành **5%** dung lượng làm **làn khẩn cấp** cho: thu hồi, xóa, đóng tài khoản, wipe, hủy đổi email, sự kiện bảo mật. **Không evict** bản ghi chưa hết retention. Khi đầy thật: sự kiện thường trả lỗi rõ ràng, cho thử lại sau purge/archival. **Nhật ký bảo mật không ngừng ghi sự kiện bảo mật thật khi đầy:** sự kiện thật đi làn khẩn cấp và tràn sang archival append-only; nếu cả hai không ghi được thì chặn thao tác nhạy cảm không khẩn cấp (fail-closed), còn hành động phòng thủ (thu hồi/đóng/wipe/hủy đổi email) vẫn thực thi và ghi bản ghi khẩn cấp ký số vào hàng đợi bền để nạp lại, kèm cảnh báo vận hành — không âm thầm bỏ sự kiện. Đây là **chính sách đích**, không phải hành vi code hiện tại (hàng cuối mục này). |
| Purge | Chạy ít nhất **hằng ngày**, theo giờ server. Purge áp cho **nhật ký** (space/bảo mật hết retention), **giao thông báo terminal** và **tombstone** hết hạn; **không áp cho operation ledger** (operation ledger chỉ checkpoint/compaction/archival như trên). |
| Toàn vẹn | Hash-chain cho sổ/nhật ký chốt ở **G2**. Tombstone dùng **HMAC bằng khóa riêng** tách khỏi khóa/pepper cơ sở dữ liệu, có phiên bản khóa để xoay khóa; **epoch và checkpoint** liên quan giữ **≥365 ngày**, tức **lâu hơn tombstone 180 ngày**, để kiểm tra rollback/exact-retry còn mốc sau khi tombstone bị purge. |
| Giới hạn khẳng định — code hiện tại | **Code hiện tại KHÔNG hỗ trợ làn khẩn cấp** và chưa được khẳng định hỗ trợ checkpoint/compaction/archival, hạn mức phụ, trần byte/bản ghi hay tombstone HMAC khóa riêng ở trên. Operation ledger hiện là **bất biến vĩnh viễn**: không purge, không TTL, không eviction; khi đầy, nó **chặn mọi ghi kể cả thao tác khẩn cấp** (thu hồi/xóa/đóng tài khoản/wipe/hủy đổi email/sự kiện bảo mật). Các cơ chế trên là quyết định chính sách đích; **chỉ nối production sau khi** triển khai và **kiểm chứng bằng kiểm thử** trên code thật từng cơ chế, gồm thao tác/sự kiện bảo mật khẩn cấp ghi được khi sổ đầy. |

## 11. CTO-NOTIFY-01 — Thông báo

| Trường | Nội dung |
|---|---|
| Giá trị | Bảng dưới (payload tối thiểu hóa ở hàng Riêng tư payload). |
| Lý do | Sự kiện bảo mật phải tới được người dùng qua kênh ngoài app; nội dung thông báo không được lộ metadata nhạy cảm qua push/email. |
| Phạm vi | Email + push + nhật ký cho mọi loại sự kiện liệt kê; retry/claim/dead-letter cho email bảo mật. |
| Cổng kiểm chứng | G4: kiểm thử kênh theo sự kiện, retry/backoff, dead-letter; G5: allowlist payload push/email (data-map mục 7). Kiểm thử âm bắt buộc: cựu thành viên nhận thông báo space không có nghĩa vụ an toàn/pháp lý cụ thể; thông báo cựu thành viên chứa ID ổn định tái dùng/tương quan được hoặc dùng ID đó để truy cập space. |
| Điều kiện xem lại | Provider push/email đổi giới hạn; pháp lý/điều khoản yêu cầu kênh khác; số liệu dead-letter cao. |

| Loại sự kiện | Kênh |
|---|---|
| Bảo mật: thiết bị mới, đổi email, khôi phục, đóng tài khoản, thu hồi, ngắt cloud, tắt sao lưu | Email + push tới thiết bị tin cậy + nhật ký |
| Sao lưu thất bại | Push máy chính; thêm email khi **3 lần liên tục** thất bại hoặc **> 7 ngày** không có bản sao lưu mới |
| Mời, thành viên rời/bị thu hồi, đổi cấu hình, chụp màn hình | Push thành viên hiện tại + nhật ký; **không** email |
| Xóa/khôi phục space, chuyển chủ, sắp xóa do đóng tài khoản | Push + email + nhật ký |
| Nội dung mới trong space | Push các thành viên còn lại, **tắt được theo từng space**; không email, không thông báo lượt xem |
| Chuyển két | Push hai máy; email khi hoàn tất hoặc hết hạn |

| Hạng mục | Giá trị quyết định |
|---|---|
| Push TTL | **24 giờ**. |
| Email bảo mật — retry | Tối đa **8 lần thử / 72 giờ**; claim **60 giây**; backoff bắt đầu **1 phút**, nhân đôi, trần **6 giờ**, jitter **±20%**. Hết tuổi: trạng thái Expired/dead-letter + cảnh báo bảo mật. |
| Riêng tư payload | Không tracking/pixel. Payload chỉ loại sự kiện + ID nội bộ; không ảnh, tên tệp, tên space, tên thành viên. Riêng cựu thành viên dùng ID thông báo một lần theo hàng ngoại lệ dưới đây, không ID ổn định tái dùng. |
| Tắt thông báo | Tắt được thông báo nội dung mới; **không** tắt được email bảo mật cốt lõi. |
| Người nhận | Không gửi thông báo của space cho thành viên cũ (đã rời/bị thu hồi), **trừ ngoại lệ kết thúc quan hệ** ở hàng dưới. |
| Ngoại lệ cựu thành viên | Cựu thành viên **chỉ** nhận thông báo khi có **nghĩa vụ an toàn hoặc pháp lý cụ thể** gắn với việc kết thúc quan hệ (ví dụ sắp xóa space do đóng tài khoản, chuyển chủ làm thay đổi trách nhiệm dữ liệu của họ, khôi phục space mà họ đã bị loại thành viên theo AC-61 khi việc khôi phục chạm dữ liệu/nghĩa vụ của họ); không có nghĩa vụ cụ thể thì không gửi. Thông báo dùng **ID thông báo một lần, không chứa ID ổn định tái dùng được** của space/account/thành viên, không cho phép tương quan các thông báo hay dùng lại để truy cập; payload tối thiểu chỉ loại sự kiện + ID một lần đó. |

## 12. CTO-SLOT-01 — Suất space gói free

| Trường | Nội dung |
|---|---|
| Giá trị | Free: **owned 1, joined 3**. Cách đếm ở bảng dưới; giá/gói trả phí để Smith (mục 15). |
| Lý do | Cách đếm phải chốt ngay để code/kiểm thử không phụ thuộc quyết định giá; tránh kẽ hở giữ suất bằng trạng thái trung gian. |
| Phạm vi | Space sở hữu (owned) và space tham gia (joined) của tài khoản free; gói trả phí dùng cùng cách đếm, khác hạn mức. |
| Cổng kiểm chứng | G4: kiểm thử chuyển trạng thái tính/thôi tính suất, chuyển chủ đang chờ, vượt suất. Kiểm thử âm bắt buộc: người được mời tự rút pending mà suất không giải phóng ngay hoặc lời mời dùng lại được; quá 7 ngày vượt suất mà dữ liệu bị tự xóa/tự rời hoặc khóa bị gỡ khi chưa xử lý; `DeletePending`/`RecoveryHold` quá 30 ngày không đường thoát kiểm toán. |
| Điều kiện xem lại | Smith chốt gói giá khác; số liệu lạm dụng suất qua trạng thái trung gian. |

| Hạng mục | Giá trị quyết định |
|---|---|
| Owned tính suất khi space ở trạng thái | Draft, Invited, Active, Locked, RecoveryHold, DeletePending; và space **nhận chuyển chủ từ lúc chấp nhận** (giữ suất). Thôi tính khi Deleted hoàn tất hoặc chuyển chủ hoàn tất. Chuyển chủ đang chờ: **cả hai phía đều tính** suất. |
| Joined tính suất | Từ khi **tiêu hao lời mời** (kể cả đang chờ xác nhận) và suốt thời gian là thành viên. Lời mời chưa nhận **không** tính. Thôi tính khi rời, bị thu hồi, hoặc space Deleted hoàn tất. **Người được mời tự rút khỏi trạng thái chờ xác nhận** được bất cứ lúc nào và suất joined được **giải phóng ngay**; lời mời đã tiêu hao không dùng lại được. |
| Ánh xạ trạng thái code | `DraftOrInvited` trong code **gộp** hai trạng thái Draft và Invited ở bảng trên — cả hai đều tính suất owned. `DeletePending` ở bảng trên tương ứng `DeletePendingLocal`/`DeletePendingProvider` trong code — đều tính suất owned cho tới khi Deleted hoàn tất. |
| Vượt suất | **Không tự xóa/rời** space. Chặn tạo/nhận thêm space. Khóa xử lý trong **7 ngày** và giữ nguyên dữ liệu trong thời gian đó; **sau 7 ngày vẫn vượt suất thì tiếp tục khóa** các thao tác làm tăng suất/ghi mới và **giữ nguyên dữ liệu, không tự xóa**, tới khi người dùng xử lý xong (nâng gói, rời, chuyển chủ hoặc xóa theo lựa chọn của họ). Xem/xuất/xóa dữ liệu của mình vẫn được phép trong lúc khóa. `DeletePending`/`RecoveryHold` tính suất owned và có hạn tối đa 30 ngày + đường thoát kiểm toán theo mục 3. |

## 13. CTO-LOG-01 — Quyền xem nhật ký và retention

| Trường | Nội dung |
|---|---|
| Giá trị | Bảng dưới. Retention theo hướng **tối thiểu hóa**; yêu cầu luật khác do Smith/pháp lý chốt trước G6. |
| Lý do | Nhật ký là metadata quan hệ nhạy cảm; thành viên cũ không còn quyền xem, kể cả giai đoạn từng là thành viên. |
| Phạm vi | Nhật ký space, nhật ký tài khoản/bảo mật, hệ quả khi space Deleted, tombstone. |
| Cổng kiểm chứng | G4: kiểm thử quyền xem (chủ/thành viên hiện tại/cũ, OTP-only); G5: đối chiếu data-map; G6: pháp lý retention. Kiểm thử âm bắt buộc: thành viên mới xem sự kiện trước `joined_at`; thành viên cũ xem nhật ký; chứng cứ xóa space chứa tên/ID ổn định tái dùng hoặc bị xóa mất phía tài khoản bị ảnh hưởng. |
| Điều kiện xem lại | Pháp lý (R15/GDPR/ND13) yêu cầu retention/truy cập khác; thẩm định metadata G5. |

| Hạng mục | Giá trị quyết định |
|---|---|
| Nhật ký space | Chủ xem được **90 ngày**; thành viên **hiện tại** chỉ xem được sự kiện **từ lúc mình tham gia** (`joined_at`) trở đi, trong trần 90 ngày — không xem lịch sử trước khi tham gia. Không ghi lượt xem, không tên tệp. Thành viên cũ **không** xem được, kể cả phần thời gian từng là thành viên. |
| Nhật ký tài khoản | Chỉ chủ tài khoản trên thiết bị tin cậy; phiên **OTP-only bị chặn**. |
| Space Deleted | Xóa nhật ký cùng space; tombstone băm giữ **180 ngày** (mục 10). **Chứng cứ tối thiểu phía tài khoản bị ảnh hưởng** (chủ và thành viên tại thời điểm xóa) giữ trong nhật ký tài khoản của từng người: chỉ loại sự kiện, thời điểm, trạng thái xóa terminal/chưa terminal và tham chiếu HMAC một chiều — không tên space/tệp/thành viên, không ID space ổn định tái dùng được. |
| Retention | Tối thiểu hóa theo các trần ở mục 10; nếu luật yêu cầu khác, Smith/pháp lý quyết trước G6 (mục 15). |

## 14. CTO-BS2-01 — B-S2: lease, vé, epoch, proof-of-possession

| Trường | Nội dung |
|---|---|
| Giá trị | Bảng dưới. Đây là **chính sách/ranh giới**; định dạng và thuật toán cụ thể **chưa khóa** (xem hàng cuối). |
| Lý do | Thu hồi quyền phải có độ trễ tối đa đo được và vé bị sao chép sang máy khác phải vô dụng; không quảng bá "thu hồi tức thời" khi vé/lease còn sống. |
| Phạm vi | Lease xem, vé đọc/ghi qua broker/proxy, prefetch, commit upload theo epoch, proof-of-possession. |
| Cổng kiểm chứng | ADR ở **G1**, thẩm định ở **G2**, kiểm thử âm ở G1/G4 (danh sách cuối mục). |
| Điều kiện xem lại | Spike S10/S11 hoặc thẩm định G2 cho thấy độ trễ/hiệu năng không đạt; thuật toán ký được chọn khác ứng viên hiện tại. |

| Hạng mục | Giá trị quyết định |
|---|---|
| Lease | **5 phút**, làm mới khi còn 50%, giờ server quyết hạn (mục 1, 4). |
| Vé | Hiệu lực ≤ **90 giây**; gắn với space, đối tượng, thao tác, khoảng byte, thiết bị, epoch, policy. Vé **một lần dùng**: dùng xong hoặc hết hạn là vô hiệu, retry phải xin vé mới. Vé đọc **không** dùng để ghi/xóa. |
| Khoảng byte | Mỗi vé tối đa **64 MiB**, khớp ranh giới khúc mã hóa. |
| Trần vé outstanding | **Server thực thi (server-enforced) cho mọi thao tác** — đọc, ghi, xóa, prefetch — tối đa **4 vé outstanding/thiết bị/space** tại mọi thời điểm, không chỉ prefetch; cộng trần tài khoản **≤20 vé outstanding/tài khoản** và **cấp mới ≤60 vé/phút/tài khoản**. Bound theo trần thiết bị: tối đa **10 thiết bị tin cậy/tài khoản** (mục 6) nên trần 4/thiết bị/space cho tối đa lý thuyết 40 vé/space, nhưng trần 20 vé/tài khoản là trần chặt hơn và thắng. Prefetch chỉ cho đối tượng đang xem + đoạn kế tiếp và tính vào các trần này. |
| Độ trễ thu hồi | Tải mới bị chặn ≤ **90 giây** sau thu hồi (vé đã cấp hết hạn); phiên xem khóa khi refresh lease thất bại, ≤ **5 phút**. **Không quảng bá thu hồi tức thời.** Số ≤90 giây này **đứng vững** vì proxy không kiểm thu hồi online từng request đọc (hàng Proof-of-possession). Trần byte tích lũy hậu-thu-hồi: sau thời điểm thu hồi, tổng byte proxy còn phục vụ bằng vé đã cấp trước thu hồi tối đa **256 MiB/thiết bị/space** (4 vé × 64 MiB); proxy đếm byte đã phục vụ sau thu hồi và cắt khi chạm trần, kể cả khi vé còn hạn. |
| Vé phá hủy | Vé **xóa/ghi đè** (và thao tác phá hủy tương đương) không được thực thi chỉ bằng vé đã cấp trước đó: tại thời điểm thực thi, broker/proxy phải **kiểm online** epoch + policy + membership + manifest hiện tại, **hoặc** commit phải qua **CAS manifest bắt buộc** với fence ở hàng dưới; không kiểm được online/CAS thất bại thì **fail-closed**, không xóa/ghi đè. Ngoại lệ này chỉ áp cho thao tác phá hủy, không đổi ngữ nghĩa vé đọc ≤90 giây ở trên. |
| Fence mọi commit | **Mọi commit** (upload, ghi đè, xóa, đổi metadata/manifest) dùng CAS theo bộ fence **(`epoch`, `policy_version`, `membership_version`, `manifest_version`)** kỳ vọng; bất kỳ thành phần nào lệch tại thời điểm commit thì commit bị từ chối hoặc đưa vào cách ly, không trộn một phần vào trạng thái mới. |
| Cách ly epoch cũ | Upload thuộc epoch cũ bị **từ chối** hoặc **cách ly** với **TTL ≤7 ngày**, tính quota theo mục 3, không thành viên nào đọc được. Chỉ được **promote** khỏi cách ly sau khi một **thiết bị tin cậy mã hóa lại bằng DEK mới** và **xác minh** toàn vẹn/manifest, rồi commit dưới fence hiện tại; hết TTL chưa promote thì xóa bản cách ly. Không promote nguyên trạng ciphertext epoch cũ. |
| Broker/proxy | Broker **tự kiểm** chủ/space/đối tượng/thao tác/đích cho từng vé, không tin client. Vé đọc qua proxy **không** thành quyền xóa. |
| Proof-of-possession | Mỗi request/range phải chứng minh giữ **khóa thiết bị** bằng chữ ký trên **canonical payload** (mã hóa xác định, có domain separation + phiên bản) ràng buộc đồng thời: **ticket ID, method, space, object, range byte, body hash** (hash của thân rỗng cho request không thân), **audience** (proxy/broker + môi trường), và **thời điểm + challenge** của server. Server giữ **replay cache theo thiết bị** (khóa theo thiết bị + ticket ID + challenge/nonce) ít nhất tới khi vé hết hạn theo giờ server; replay hoặc sai bất kỳ trường nào đều từ chối. Vé sao chép sang máy khác bị **từ chối**. **Ngữ nghĩa đã chọn:** PoP **chỉ** chứng minh giữ khóa thiết bị + ràng buộc payload/chống replay; proxy **KHÔNG kiểm thu hồi online từng request đọc** — vé đọc còn hạn của thiết bị/thành viên vừa bị thu hồi vẫn dùng được tới khi hết hạn ≤90 giây trong trần byte hậu-thu-hồi 256 MiB, và đó là cơ sở của số độ trễ tải mới ≤90 giây. Thao tác phá hủy là ngoại lệ kiểm online/CAS ở hàng Vé phá hủy. Kiểm thu hồi online từng request đọc ở proxy là **phương án G1/G2** chưa chọn; nếu chọn thì phải **sửa số độ trễ** thu hồi và ghi **hệ quả hiệu năng/điểm lỗi** (proxy phụ thuộc dịch vụ kiểm thu hồi, hành vi khi dịch vụ đó lỗi/chậm) — ghi ở mục 16. |
| Thu hồi | Chặn cấp vé/lease mới **ngay**; vé đọc cũ còn sống ≤ 90 giây, tối đa 256 MiB byte phục vụ hậu-thu-hồi/thiết bị/space, và **không** bị kiểm thu hồi online từng request đọc ở proxy (PoP chỉ chứng minh giữ khóa + ràng buộc payload/chống replay). Vé phá hủy cũ không tự thực thi được nếu kiểm online/CAS tại thời điểm thực thi không đạt. Sau ≤90 giây, tải mới bị chặn vì không còn vé hợp lệ. |
| Chưa khóa | Định dạng/thuật toán ký vé (Ed25519/PASETO là **ứng viên**, chưa chọn); cách proof-of-possession; loại khóa thiết bị (P-256 là ứng viên); replay cache/nonce/clock/hiệu năng; xoay khóa, thu hồi hàng loạt, hành vi khi proxy mất kết nối. |
| Kiểm thử âm bắt buộc | Vé hết hạn/dùng lại lần hai; vé đọc đem ghi/xóa; khoảng byte vượt 64 MiB/lệch khúc; vượt 4 vé outstanding/thiết bị/space ở bất kỳ thao tác nào (không chỉ prefetch), vượt 20 vé outstanding/tài khoản hoặc cấp quá 60 vé/phút/tài khoản, gồm ca 10 thiết bị cùng xin vé; tải sau thu hồi quá 90 giây hoặc quá 256 MiB byte hậu-thu-hồi/thiết bị/space; vé xóa/ghi đè cấp trước thu hồi/đổi epoch/policy/membership/manifest vẫn thực thi khi kiểm online/CAS phải chặn, và khi dịch vụ kiểm online không truy cập được; commit lệch từng thành phần của fence (`epoch`/`policy_version`/`membership_version`/`manifest_version`); cách ly quá TTL 7 ngày, không tính quota, hoặc promote không mã hóa lại DEK mới/xác minh trên thiết bị tin cậy; vé sao chép sang máy khác; PoP sai/thiếu từng trường canonical payload (ticket ID/method/space/object/range/body hash/audience/thời điểm-challenge), replay request/challenge trong replay cache theo thiết bị; đồng hồ máy lùi/tiến; broker bị lừa về chủ/space/đích; proxy dùng vé đọc để xóa. |

## 15. CTO-OWNER-01 — Việc để Smith quyết

| Trường | Nội dung |
|---|---|
| Giá trị | Bảng dưới. Ember CTO **không** tự quyết các việc này; kỹ thuật chuẩn bị phương án/số liệu để Smith quyết. |
| Lý do | Chi tiền, cam kết pháp lý và phát hành cho người dùng thật thuộc chủ sản phẩm; quyết định kỹ thuật không thay thế được. |
| Phạm vi | Mọi khoản chi, vấn đề pháp lý/thương hiệu, mốc phát hành và chấp nhận rủi ro còn lại. |
| Cổng kiểm chứng | Trước khi chi/ký/phát hành tương ứng; pháp lý và giá chốt trước G6; mua VPS trước đầu G1 (mục 2). |
| Điều kiện xem lại | Smith ủy quyền thêm bằng văn bản cho từng việc cụ thể. |

| Nhóm | Việc để Smith |
|---|---|
| Chi tiền | Mua VPS và băng thông; cloud ứng dụng; phí store/developer; máy thật kiểm thử; dịch vụ email/push/observability; kiểm toán độc lập; ngân sách tổng thể. |
| Pháp lý | Tên công khai **DuetVault** (Smith chọn 20/12/2026, thay DuoVault trùng sản phẩm XTI Co.; DuoVault chỉ còn là codename nội bộ/tên repo): **tra cứu và đăng ký thương hiệu DuetVault chính thức trước phát hành** — kiểm tra nhanh chưa thấy app dùng không thay tra cứu chính thức. Điều khoản sử dụng/chính sách riêng tư; R15; GDPR/ND13; cơ chế chặn/báo cáo nội dung; retention theo luật; giá/gói/hoàn tiền/thuế theo khu vực. |
| Phát hành | Mở beta kín/công khai; cho dữ liệu thật vào hệ thống; DNS production; đứng tên tài khoản developer/OAuth; chấp nhận rủi ro còn lại sau kiểm toán; custody khóa ký gắn với trách nhiệm pháp lý. Smith quyết mở beta thật/chi tiền, nhưng **không waiver cách ly dữ liệu thật theo D12** (mục 2): beta người dùng thật/dữ liệu thật là production và cần máy/compartment riêng trước khi mở. |

## 16. CTO-SYNC-01 — Danh sách đồng bộ/lệch cần Reviewer/Security

| Trường | Nội dung |
|---|---|---|
| Giá trị | Bảng dưới là danh sách lệch đã biết giữa quyết định CTO này và spec/ADR/plan/code hiện hành. Cột trạng thái ghi kết quả **đợt đồng bộ docs 20/12/2026 (spec 1.18, plan 1.7, ADR-0009)**; mục ghi đóng mức docs không có nghĩa code/mockup đã khớp hay cổng đã tick/ký. |
| Lý do | Ghi lệch tường minh để không ai trích quyết định CTO như thể spec/code đã khớp. |
| Phạm vi | Spec, ADR, plan, threat-model, data-map, spike backlog, code hiện tại trên main. |
| Cổng kiểm chứng | Reviewer/Security xử lý từng mục trước cổng ghi kèm; mục không ghi cổng thì trước khi triển khai tính năng liên quan. |
| Điều kiện xem lại | Mỗi mục đóng khi tài liệu/code đã sửa và có bằng chứng kiểm thử/review; phát hiện lệch mới bổ sung vào bảng. |

| # | Điểm lệch / việc đồng bộ | Trạng thái đồng bộ docs 20/12/2026 |
|---|---|---|
| 1 | AC-37 (chặn ngay khi thu hồi) so với vé sống ≤ 90 giây và lease 5 phút (mục 14): sửa AC hoặc diễn đạt độ trễ tối đa, không quảng bá tức thời. | **Đóng hẳn mức docs** (spec 1.18 §4.1/FR-09/AC-37, threat TM-003): chặn cấp mới ngay, vé đọc cũ ≤90 giây, byte hậu-thu-hồi ≤256 MiB, phiên khóa ≤5 phút, cấm quảng bá tức thời. Code/kiểm thử còn theo cổng. |
| 2 | AC-47 so với FR-02b: quyết định đổi email mục 5 rộng hơn FR-02b; đồng bộ spec theo AC-47/mục 5. | **Đóng phần docs** (FR-02b/AC-47 trọn mục 5). Code/kiểm thử còn theo cổng. **Residual CTO quyết sau:** mức xác thực yêu cầu cho quyền phòng thủ qua email cũ trong lúc chờ đổi email chưa chốt — không suy ra email cũ đơn thuần đủ cho mọi hành động phòng thủ. |
| 3 | Security-rules về reauth so với enum thao tác nhạy cảm §4.4: thống nhất danh sách thao tác và điều kiện reauth (mục 4). | **Đóng một phần:** số reauth/OTP/assertion/grant đã vào spec §4.4/§14.2 và security-rules §5; còn ma trận reauth đầy đủ chốt G1 (tạm 9 thao tác chỉ máy chính) và nối code/kiểm thử. |
| 4 | TLS 1.3 so với TLS 1.2+: chưa chọn mức tối thiểu; chốt kèm kiểm thử tương thích provider/thiết bị. | **Đóng một phần:** một câu TLS thống nhất ở spec §4.3a/§4.4, ADR-0006, plan §3.1, threat TM-008 kèm tiêu chí chốt; mức tối thiểu vẫn chưa chốt, chốt G1/G2. |
| 5 | Đổi GB → GiB làm hạn mức free tăng ~7,4% so với cách ghi GB cũ (mục 3): đồng bộ UI, AC-12 và data-map; còn thiếu đồng bộ **spec §10, FR-04, §14.2, FR-09a** (gồm buffer bộ đệm 2 GiB) và code `quota.rs`: hằng `FREE_STORAGE_GB`, trạng thái `Undecided` (recovery hold/bản sao di chuyển — CTO đã chốt tính 100%/miễn tính trùng có điều kiện ở mục 3), và **đếm suất** còn ghi chờ Smith trong khi cách đếm suất đã chốt ở mục 12 (chỉ giá/gói chờ Smith). | **Đóng phần docs:** 5 GiB byte canonical, buffer 2 GiB, đặt chỗ/trần phụ/recovery/di chuyển/suất đã vào spec §10/FR-04/FR-09a/§14.2/AC-12, data-map và ma trận AC; còn code `quota.rs`/UI triển khai và kiểm thử. **Residual CTO quyết sau/kiểm chứng:** RecoveryHold 24 giờ cửa sổ khôi phục so với trần trạng thái 30 ngày — spec đã tách rõ hai mốc (trần 30 ngày không kéo dài cửa sổ khôi phục), chính sách đường thoát sau 24 giờ tới 30 ngày còn kiểm chứng. |
| 6 | Spec §14.2 **bảng tham số vận hành thiếu các số CTO** đã chốt (reauth, OTP, assertion, ledger, notification — mục 4, 10, 11): nếu §14.2 giữ bộ số riêng thì nguy cơ **hai nguồn sự thật**; đồng bộ §14.2 về cùng các số này hoặc trỏ về tệp quyết định CTO, không để hai bảng số song song. | **Đóng hẳn mức docs:** spec §14.2 thành bảng chỉ mục cột nguồn mã CTO, quy tắc lệch CTO thắng sửa cả hai cùng PR. |
| 7 | ADR-0005 và plan giả định VPS sớm so với D9/D10 (Docker cục bộ ở G0, VPS đầu G1): cập nhật ADR/plan hoặc ghi waiver có hạn. | **Đóng phần docs, không overclaim:** ADR-0009 (Chấp nhận theo CTO, thay thế một phần ADR-0005), plan 1.7 Docker cục bộ G0/VPS staging đầu G1, và thân ADR-0005 đã gắn qualifier staging dữ liệu giả/beta thật (người dùng thật/dữ liệu thật bất kể kín/công khai) kèm ghi bị ADR-0009 thay thế một phần; còn dựng staging VPS thật + smoke đầu G1 (Smith mua/chi) và kiểm chứng môi trường — chưa có bằng chứng hạ tầng, không tick cổng. |
| 8 | ADR-0006 thuật toán mật mã: chốt ở G2, chưa khóa trước thẩm định. | **Để lại:** ADR-0006 giữ Đề xuất, chốt G2; đợt này chỉ đồng bộ câu TLS và tách ứng viên ký vé/khóa thiết bị, không khóa crypto. |
| 9 | Vé ký: **security-rules §5.4 ghi vé ký Ed25519 là bắt buộc**, trong khi mục 14 coi Ed25519/PASETO chỉ là **ứng viên chưa chọn**; **plan** ghi vé sống **vài phút** và **proxy không truy vấn CSDL** nghiệp vụ, so với vé **≤90 giây** + PoP từng request/range (mục 14). Đồng bộ security-rules/plan theo ADR G1 hoặc sửa mục 14 bằng quyết định mới — không để ba nguồn lệch nhau. | **Đóng một phần mức docs:** Ed25519 tách ba chỗ (manifest/gói đề xuất G2, vé ứng viên ADR G1, khóa thiết bị P-256 ứng viên G1/G2), security-rules §5 bỏ bắt buộc Ed25519 vé, plan bỏ thời hạn vé cũ và sửa ngữ nghĩa proxy đọc/destructive/đếm byte; replay cache theo thiết bị + bộ đếm byte hậu-thu-hồi 256 MiB là trạng thái dùng chung nguyên tử giữa mọi instance/vùng proxy (hoặc vé gắn một instance/vùng, instance khác từ chối), ngoài hai trạng thái đó proxy không lưu trạng thái nghiệp vụ khác, đã ghi spec §4.4/§12.1, plan, threat TM-009; định dạng vé chờ ADR G1, code/kiểm thử chưa khớp — đóng một phần docs, chưa đóng triển khai. **Residual cần bổ sung quyết định CTO (chưa có trong thân mục 1–15, không tự ban hành tại đây):** (H1) thời điểm/điều kiện kích hoạt đếm byte hậu-thu-hồi; (H2) giao dịch tiêu thụ vé nguyên tử (tiêu thụ vé + replay cache + bộ đếm byte trong cùng một giao dịch/trạng thái dùng chung nguyên tử giữa instance/vùng proxy — thân CTO mục 14 chưa chứa nguyên tử dùng chung này, spec/plan/threat ghi trước quyết định); (H3) tuyến tính hóa vé phá hủy so với thu hồi/đổi epoch/policy/membership/manifest đồng thời. |
| 10 | B-S1 (manifest rollback/split-view) và B-S3 (pepper/entropy) chưa giải; hạn chốt G2. | **Để lại:** B-S1/B-S3 chưa giải, hạn chốt G2. |
| 11 | Sổ đầy + làn khẩn cấp (mục 10): **code hiện tại KHÔNG hỗ trợ làn khẩn cấp**, chưa khẳng định hỗ trợ checkpoint/compaction/archival hash-chain, hạn mức phụ tác nhân/loại sự kiện, trần byte/bản ghi, fail-mode nhật ký bảo mật hay tombstone HMAC khóa riêng + epoch/checkpoint giữ ≥365 ngày; operation ledger bất biến vĩnh viễn (không purge/TTL/eviction), đầy là chặn mọi ghi kể cả khẩn cấp; purge chỉ áp nhật ký/giao thông báo terminal/tombstone, không áp operation ledger. Chỉ nối production sau khi triển khai + kiểm chứng bằng kiểm thử từng cơ chế. | **Đóng một phần:** chính sách đích + cảnh báo code hiện tại KHÔNG hỗ trợ làn khẩn cấp/đầy chặn mọi ghi/chưa nối production đã vào spec §4.4/§14.2, plan, threat, data-map, security-rules; còn triển khai + kiểm chứng từng cơ chế trên code thật. |
| 12 | Retention tombstone 180 ngày so với yêu cầu exact-retry và R15: đối chiếu pháp lý/kỹ thuật trước G6. | **Đóng một phần:** tombstone 180 ngày/epoch-checkpoint ≥365 ngày/chứng cứ tối thiểu đã vào docs; còn đối chiếu pháp lý/exact-retry trước G6. |
| 13 | Miễn tính trùng bản sao di chuyển (mục 3) có nguy cơ lạm dụng giữ dung lượng: cần kiểm thử âm và giới hạn tần suất. | **Đóng một phần:** điều kiện miễn tính trùng + kiểm thử âm đã ghi; tần suất di chuyển chưa đặt số (không bịa số), còn chốt/kiểm chứng trước triển khai. |
| 14 | Email tái đăng ký sau cách ly 30 ngày (mục 9) có nguy cơ mạo danh chủ cũ: cần cảnh báo/điều khoản và kiểm thử. | **Đóng một phần:** cách ly email 30 ngày chỉ thả khi hết cách ly và xóa terminal + hủy thông báo/lời mời theo account ID đã vào docs; còn cảnh báo/điều khoản pháp lý và kiểm thử mạo danh. |
| 15 | Thông báo (mục 11): allowlist payload, danh sách người nhận và ức chế (suppression) chưa đồng bộ với data-map/code; riêng **ngoại lệ cựu thành viên** đã thu hẹp: chỉ nghĩa vụ an toàn/pháp lý cụ thể, ID một lần không ổn định tái dùng — các tài liệu/code (`FormerRecipientNotice`, AC-61) còn ghi ba trường hợp gửi mặc định hoặc payload ID nội bộ ổn định phải đồng bộ theo mục 11/13. | **Đóng phần docs:** kênh/retry/payload/cựu thành viên ID một lần đã đồng bộ spec §11/§14.2 và data-map, gồm sửa các chỗ còn gửi mặc định cho cựu thành viên ở FR-14, H5, R6 và bảng kênh §11 (xóa/khôi phục/chuyển chủ chỉ thành viên hiện tại mặc định); còn code (`FormerRecipientNotice`), allowlist/suppression và kiểm chứng G4/G5 — chưa khẳng định code đã khớp. **Residual cần bổ sung quyết định CTO:** (H4) tiêu chí cụ thể thế nào là nghĩa vụ an toàn/pháp lý đủ điều kiện gửi cho cựu thành viên (ví dụ trong spec không mặc định đủ điều kiện; cần nghĩa vụ cụ thể ghi nhật ký quyết định từng ca — thân CTO mục 11 chưa chứa tiêu chí này); mốc `joined_at` khi tham gia lại (spec ghi mốc mới của lần tham gia hiện tại, thân CTO mục 13 chưa chứa ngữ nghĩa tham gia lại này). |
| 16 | Spike: timebox, danh sách kiểm thử âm B-S4, rubric S9 và code spike trên main **chưa được phê duyệt**; tick backlog ở G0 chỉ khẳng định backlog tồn tại. | **Đóng một phần:** thẩm quyền CTO và kiểm thử âm S6/S10 đã đồng bộ spike-backlog, thân văn S11 đã thay diễn đạt chờ PO/Smith=PO cũ thành Ember CTO/Tech Lead duyệt/ghi nhận (không sửa kết luận spike); timebox/B-S4/rubric S9 vẫn chưa duyệt, để lại Ember CTO/Tech Lead duyệt trước khi chạy, code spike trên main chưa xử lý trong đợt docs. |
| 17 | Chuyển két `vault_transfer`: trạng thái `ReceivedVerified` trong code **không hết hạn theo đồng hồ**, trong khi mục 8 chốt khởi tạo promote trong 7 ngày (chậm nhất 24 giờ trước mốc hết hạn), xác thực tươi + thông báo nguồn + cửa sổ hủy 24 giờ, tổng cửa sổ đích 7 + 7 ngày, trần gói theo két và trần tần suất relay/lưu tạm — spec còn ghi relay/lưu tạm miễn phí không giới hạn dung lượng (AC-34) nên phải đồng bộ diễn đạt chống lạm dụng; nguồn ở trạng thái `Revoked` vẫn confirm/promote được theo **AC-35**, cần phân biệt rõ **nguồn mất** với **đích mất** (hệ quả hủy/xóa/promote khác nhau) khi đồng bộ code/spec theo mục 8. | **Đóng phần docs:** chuyển két trần gói/tần suất/promote/tổng 7+7 ngày/nguồn-đích mất-thu hồi đã vào spec FR-02a/AC-34/AC-35/§14.2, plan, data-map; còn code `ReceivedVerified` hết hạn/promote/trần và kiểm thử. **Residual CTO quyết sau:** trần gói chuyển két theo dung lượng ciphertext két tự khai lúc ghép cặp — cách xác minh/chống khai khống dung lượng tự khai chưa chốt. |
| 18 | Người duyệt PO/Smith còn ghi ở **spike-backlog, threat-model, test-devices** chưa đồng bộ thẩm quyền CTO: kỹ thuật do Ember CTO duyệt/ghi nhận, Smith chỉ chi tiền/pháp lý/phát hành (mục 15). | **Đóng phần docs:** thẩm quyền CTO (kỹ thuật/chính sách) vs Smith (chi tiền/pháp lý/phát hành) đã đồng bộ spike-backlog, threat-model, test-devices, spec, plan, README/CONTRIBUTING và thân văn S11; còn rà soát các tài liệu ngoài đợt này nếu phát hiện diễn đạt PO cũ. |
| 19 | Code domain còn các **điểm chờ Smith** và **tham số tầng gọi** (caller-supplied) chưa nối giá trị CTO vào cấu hình: cần nối các giá trị mục 3, 4, 10, 11, 12, 14 vào cấu hình và cập nhật doc-comment tương ứng — gồm enum thao tác nhạy cảm/hạn chế **4 thao tác** trong sensitive_action, tập sự kiện/retry của notification, quota/lease/audit — để code không còn ghi "chờ Smith" cho quyết định kỹ thuật đã chốt. | **Để lại:** đợt docs không chạm code; còn nối giá trị CTO vào cấu hình/doc-comment và gỡ điểm chờ kỹ thuật trong code ở đợt code riêng. |
| 20 | PoP/kiểm thu hồi online (mục 14): ngữ nghĩa đã chọn là PoP chứng minh giữ khóa thiết bị trên canonical payload ràng buộc ticket/method/space/object/range/body hash/audience/thời điểm-challenge + replay cache theo thiết bị; proxy không kiểm thu hồi online từng request **đọc**, độ trễ tải mới ≤90 giây và trần byte hậu-thu-hồi 256 MiB/thiết bị/space đứng vững. Vé xóa/ghi đè là ngoại lệ bắt buộc kiểm online epoch/policy/membership/manifest hoặc CAS manifest. Kiểm thu hồi online từng request đọc là phương án G1/G2; nếu chọn phải sửa số độ trễ thu hồi và ghi hệ quả hiệu năng/điểm lỗi của proxy phụ thuộc dịch vụ kiểm thu hồi. Trần vé outstanding 4/thiết bị/space + 20/tài khoản + cấp 60/phút/tài khoản, vé một lần dùng, fence mọi commit và cách ly epoch cũ cần đồng bộ spec/code/kiểm thử. | **Đóng phần docs:** PoP canonical payload/replay cache, vé đọc không kiểm thu hồi online, vé phá hủy kiểm online/CAS, trần vé, fence và cách ly epoch đã vào spec/plan/threat/data-map/security-rules; replay cache + bộ đếm byte hậu-thu-hồi là trạng thái dùng chung nguyên tử giữa instance/vùng proxy (hoặc vé gắn một instance/vùng) và URL tải ngắn hạn provider chỉ được dùng khi đạt mọi bất biến vé/PoP §4.4 + kiểm toán xác nhận, không đạt bắt buộc qua proxy (FR-11); còn ADR G1 định dạng/khóa/replay, code và kiểm thử âm — chưa khẳng định triển khai. **Residual cần bổ sung quyết định CTO (chưa có trong thân mục 1–15):** (H1) kích hoạt đếm byte hậu-thu-hồi; (H2) giao dịch tiêu thụ vé nguyên tử và trạng thái dùng chung nguyên tử replay/đếm byte giữa instance/vùng proxy (thân CTO mục 14 chưa chứa nguyên tử dùng chung); (H3) tuyến tính hóa vé phá hủy; (H5) purge/đổi DEK trong ca nghi lộ khóa/thiết bị; (H6) neo sequence (sequence anchor) cho sổ/manifest chống rollback. Không tự ban hành các ngữ nghĩa này trong spec. |
| 21 | Waiver D12 (mục 2): đường waiver cũ ở gates G6/g0-decisions-needed mục 6/threat-model/plan/ADR-0005 (chấp nhận rủi ro một VPS trước beta người dùng thật) đã bị CTO **thu hẹp** — chỉ còn cho beta kín dữ liệu giả/tài khoản thử (staging); beta thật/dữ liệu thật là production, tách máy/compartment trước khi mở, không waiver bằng chấp nhận rủi ro. Đồng bộ các tài liệu còn ghi đường waiver cũ. | **Đóng phần docs:** waiver D12 thu hẹp đã đồng bộ ADR-0009, plan, spec §4.4, threat TM-006/TM-009, data-map và thân ADR-0005 (qualifier staging dữ liệu giả, beta thật bất kể kín/công khai, ghi bị ADR-0009 thay thế một phần); gates/g0-decisions đã có sẵn nội dung này. Còn kiểm chứng compartment/host-kernel riêng + cổng phát hiện dữ liệu thật trong staging trước beta thật — chưa có bằng chứng hạ tầng. |
| 22 | Ma trận reauth (mục 4): G1 chốt trọn thao tác × thiết bị × phương thức; code hiện đóng 9 thao tác chỉ máy chính là mặc định tạm fail-closed — đồng bộ security-rules/spec §4.4/code khi ma trận G1 chốt. | **Đóng một phần:** ma trận tạm 9 thao tác chỉ máy chính fail-closed đã liệt kê đủ enum (`DeleteAccount`, `DeleteSpace`, `DeleteItem`, `RevokeMember`, `ChangeSpaceConfiguration`, `TransferOwnership`, `DisconnectCloud`, `TransferVault`, `DisableBackup`) ở spec §4.4 và security-rules §5; còn ma trận đầy đủ thao tác × thiết bị × phương thức chốt G1 rồi đồng bộ code. **Residual cần bổ sung quyết định CTO:** thân CTO mục 4 chỉ nói 9 thao tác chỉ máy chính, chưa liệt kê 9 enum đó (danh sách enum lấy từ code hiện tại); (H7) `RevokeDevice` và `ChangeEmail` còn email cũ hiện được phép mọi thiết bị tin cậy theo code, còn kết nối cloud mới, đổi đích sao lưu, thêm thiết bị và xuất két chưa có enum/cổng trong `sensitive_action.rs` — ma trận G1 phải chốt các thao tác này, không suy ra đã được phép. |
| 23 | Tên/domain: tên công khai **DuetVault**, DuoVault là codename nội bộ/tên repo, subdomain `duetvault.nttung.dev` (mục 2, 15); spec/ADR/plan/code/package và tài liệu ngoài ba tệp quyết định này còn tên/domain cũ chưa đồng bộ, không đổi tên repo/package trong phần này. Tra cứu/đăng ký thương hiệu DuetVault chính thức trước phát hành thuộc Smith/pháp lý. Cookie `__Host-` host-only, RP ID đúng host, sender subdomain riêng môi trường SPF/DKIM/DMARC strict, CAA/DNSSEC/registrar lock và gỡ DNS trước thả IP cần đồng bộ hạ tầng/spec. | **Đóng một phần:** tên DuetVault/domain/cookie/RP ID/sender/CAA/DNSSEC/gỡ DNS đã đồng bộ spec/plan/ADR-0009/threat/data-map/README/CONTRIBUTING; còn mockup/code/package chưa đồng bộ, tra cứu thương hiệu và domain production thuộc Smith/pháp lý. Host staging đã đặt tên `staging-app.duetvault.nttung.dev` (RP ID staging) và `staging-mail.duetvault.nttung.dev` (sender staging) trong ADR-0009/spec §4.4/plan/data-map. **Residual cần bổ sung quyết định CTO:** host staging `staging-app.`/`staging-mail.` và policy `p=` của DMARC chưa có trong thân CTO mục 2 (thân chỉ ghi staging RP ID đúng host riêng, sender staging subdomain riêng, strict alignment `aspf=s; adkim=s`); (H8) phải bổ sung `p=quarantine/reject` kèm `sp=`/`pct=` nếu dùng và xác định domain áp DMARC trước beta thật, strict alignment một mình chưa đủ; cookie staging `__Host-` host-only cấm `Domain` như production đã ghi spec/security-rules, còn staging mail chỉ gửi allowlist địa chỉ thử + đánh dấu staging là **cần CTO chốt trước beta thật**, chưa khẳng định là chính sách đã chốt; không tự chốt giá trị trong đợt docs này. |
| 24 | Chính sách H/M còn lại chưa đồng bộ spec/code: OTP trần độc lập + challenge mới hủy cũ và assertion/grant ràng buộc/kế thừa reauth (mục 4); đổi email chặn theo thiết bị/phiên khởi tạo + phòng thủ + cooldown/trần + cấm mời/passkey/mật khẩu két/đích sao lưu + upload chỉ space không thành viên (mục 5); thêm thiết bị chỉ máy chính/khôi phục + fingerprint/nền tảng + trần 3/24 giờ (mục 6); sao lưu miền lỗi/pin tuyệt đối/purge-mã hóa lại (mục 7); đóng tài khoản tách thả email/hủy token + hủy thông báo/lời mời theo account ID (mục 9); đặt chỗ TTL 24 giờ, trần phụ thành viên 25%, tự rút pending, `DeletePending`/`RecoveryHold` tối đa 30 ngày, vượt suất sau 7 ngày giữ khóa dữ liệu (mục 3, 12); nhật ký thành viên từ lúc tham gia + chứng cứ tối thiểu khi space xóa (mục 13); compartment D12 đầy đủ + cổng phát hiện dữ liệu thật trong staging (mục 2). Mỗi mục chỉ coi là triển khai khi spec/code sửa và kiểm thử âm tương ứng đạt. | **Đóng phần docs:** spec là nơi đầy đủ cho chính sách H/M (spec §4.4, FR-02/02b, FR-13, FR-15, §10, §11, §14.2); tài liệu còn lại (plan, threat, data-map, security-rules, gates) chỉ tóm tắt và trỏ về spec/quyết định CTO, lệch thì **CTO thắng** (một thứ tự thắng duy nhất, khớp spec dòng 5) và sửa cả hai cùng PR. Còn code và kiểm thử âm từng mục theo cổng. **Residual để CTO quyết sau (chưa chốt, không tự suy):** (a) trần gói chuyển két theo dung lượng két tự khai — xác minh/chống khai khống chưa chốt (xem #17); (b) mức xác thực cho quyền phòng thủ qua email cũ (xem #2); (c) token chỉ-xóa là allowlist thao tác ở broker, không phải scope provider — spec FR-15 đã ghi rõ, kiểm chứng scope thật/hệ quả còn mở; (d) RecoveryHold 24 giờ cửa sổ khôi phục so với trần trạng thái 30 ngày — spec đã tách rõ hai mốc, đường thoát sau 24 giờ tới 30 ngày còn kiểm chứng (xem #5); (e) pin/purge sao lưu và `joined_at` tham gia lại trong data-map/spec là tóm tắt trỏ spec, ngữ nghĩa purge/đổi DEK ca nghi lộ (H5) và neo sequence (H6) chưa có trong thân CTO mục 1–15, cần bổ sung quyết định CTO (xem #15, #20). |
