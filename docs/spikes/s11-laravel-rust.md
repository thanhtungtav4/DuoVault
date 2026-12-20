# Spike S11: Laravel Rust (beta) có đủ tin cậy cho OTP, passkey, workflow, queue, WebSocket của backend DuoVault không?

> **Ghi chú thẩm quyền (20/12/2026):** thẩm quyền kỹ thuật đã chuyển Ember CTO/Tech Lead theo [CTO mục 15/16](../process/cto-decisions-2026-12-20.md) — timebox/B-S4/commit spike là quyết định kỹ thuật CTO duyệt/ghi nhận, Smith chỉ chi tiền/pháp lý/phát hành; đợt đồng bộ docs 20/12/2026 chỉ thay diễn đạt thẩm quyền PO cũ bên dưới thành Ember CTO/Tech Lead, không sửa bằng chứng/kết luận spike.

> **Trạng thái: CHƯA ĐẠT — CHƯA KẾT LUẬN ADR.**
> Báo cáo này ghi lại bốn lát **logic thuần** (OTP, S11a, S11b, S11c) đã làm
> trong crate `spikes/s11` với dữ liệu giả và trait giả lập. **Chưa thử
> Laravel Rust thật**: chưa dựng OTP/passkey/workflow/queue/WebSocket trên
> framework, chưa có Docker/PostgreSQL/Reverb/email OTP/WebAuthn–P-256 thật/
> socket thật, và **chưa đọc mã auth/session/mã hóa của framework**. Vì vậy
> báo cáo này **không** kết luận Laravel Rust đạt, **không** xác nhận
> [ADR-0003](../adr/0003-backend-laravel-rust.md) hay
> [ADR-0004](../adr/0004-postgres-queue-no-redis.md), **không** khẳng định
> cổng G1 đủ điều kiện và **không** khẳng định bất kỳ phần nào
> production-ready. Cả hai ADR giữ nguyên trạng thái **Đề xuất**. Spike
> cũng **chưa bị loại**: chưa có bằng chứng nào chạm tiêu chí loại; kết
> luận đúng hiện tại là *chưa đạt, chưa loại, cần thêm dữ liệu*.

- **Issue:** chưa được cấp (không bịa số issue; Ember CTO/Tech Lead cấp khi duyệt việc tiếp theo).
- **Người làm:** vai Dev backend Rust trong mô hình làm việc tại thời điểm viết (thẩm quyền kỹ thuật đã chuyển Ember CTO/Tech Lead 20/12/2026, xem ghi chú đầu báo cáo),
  Ember = Lead (Lead chạy kiểm tra fmt/clippy/test; Tech Lead nghiệm thu
  phạm vi báo cáo này). Backlog ghi Owner là vai trò "Kỹ sư backend Rust",
  chưa gán người cụ thể — báo cáo không bịa tên người làm.
- **Timebox:** đề xuất 7 ngày theo [spike-backlog.md](../process/spike-backlog.md)
  mục S11. **Chưa có bằng chứng Ember CTO/Tech Lead đã duyệt timebox này**, và chi tiết
  B-S4 trong báo cáo này cũng chưa được duyệt cùng timebox; theo backlog,
  timebox chỉ bắt đầu tính sau khi Ember CTO/Tech Lead duyệt, nên báo cáo không ghi ngày
  bắt đầu/hạn.
- **Liên quan:** [spike-backlog.md](../process/spike-backlog.md) mục S11;
  [ADR-0003](../adr/0003-backend-laravel-rust.md) (backend Laravel Rust, chốt
  ở G1 sau S11); [ADR-0004](../adr/0004-postgres-queue-no-redis.md)
  (PostgreSQL queue/workflow, xác nhận ở G1 dựa trên S11, đo tải ở G3);
  [gates.md](../process/gates.md) cổng G1; ADR-0006 (nguyên thủy mật mã,
  implementation thật cho tagger/verifier); spec FR-01, AC-02, §4.4, §13
  (OTP/phiên/thông báo chung); kế hoạch §5 Giai đoạn 1.
- **Nhánh code thử:** **không có** nhánh `spike/s11-…`. Bốn lát logic nằm ở
  commit **local trên `main`** theo đúng thứ tự chuỗi: `a02b6af` (OTP) →
  `cfd4674` (khôi phục bộ tài liệu G0, G0 chưa ký) → `29f67f2` (S11a) →
  `409b775` (S11b) → `3ac4cab` (S11c); tức lát OTP có trước commit khôi
  phục tài liệu G0. Điều này xung đột với quy tắc
  spike trong backlog và CONTRIBUTING (code spike ở nhánh `spike/…`, không
  merge vào `main`, thay đổi qua Pull Request). Push đang bị chặn (remote
  HTTPS) và số phận các commit này — riêng `a02b6af` đã ghi chờ duyệt trong
  backlog — **chờ Ember CTO/Tech Lead quyết** (giữ, chuyển nhánh, hay hoàn tác); báo cáo này
  không tự quyết và không commit/push thêm.

## Câu hỏi

Câu hỏi gốc trong backlog mục S11 được tách nhỏ để trả lời từng phần:

1. OTP không mật khẩu có dựng và chạy được trên Laravel Rust thật (kể cả
   gửi mã qua email giả lập, rate limit/cooldown, phiên gắn thiết bị)
   đúng spec FR-01/AC-02/§4.4/§13 không?
2. Passkey WebAuthn thật và chữ ký thiết bị P-256 có tích hợp được trên
   framework (phân tích CBOR/attestation/authenticatorData/clientDataJSON
   gốc, kiểm chữ ký thật) không?
3. Một workflow xóa nền ngủ dài có sống qua deploy/khởi động lại giữa
   chừng mà không mất hay lặp job không?
4. Queue driver database trên PostgreSQL thật, dưới tải, có mất/lặp job
   khi deploy giữa chừng không (đầu vào xác nhận ADR-0004 ở G1)?
5. WebSocket qua Reverb thật có cưỡng chế được xác thực kênh riêng, thu
   hồi phiên/thiết bị và đóng socket thật không?
6. Đọc mã phần auth/session/mã hóa/request pipeline của framework trong
   phạm vi đăng ký B-S4 có phát hiện lỗi bảo mật chặn (blocking) nào
   không?
7. Tần suất breaking change và độ phản hồi của dự án upstream có chấp
   nhận được không (gồm chi phí một lần nâng cấp phiên bản)?

## Tiêu chí đạt / loại (viết trước khi bắt đầu)

Tiêu chí dưới đây trích từ backlog mục S11 và điều kiện đổi sang Axum của
ADR-0003. **Giới hạn hồi tố:** bốn lát logic thuần đã chạy *trước khi*
timebox và danh sách B-S4 chi tiết được Ember CTO/Tech Lead duyệt, nên phần đăng ký trong
báo cáo này là đăng ký hồi tố cho phần đã làm, không phải "viết trước khi
bắt đầu" đúng nghĩa cho các lát đó; kết quả logic thuần vì vậy chỉ là bằng
chứng chuẩn bị, không tự nó thỏa tiêu chí đạt. Phần thử framework thật
phải được Ember CTO/Tech Lead duyệt timebox + B-S4 (ánh xạ crate/file/hàm) **trước khi
chạy** mới tính vào kết luận đạt/loại.

| Tiêu chí | Đạt khi | Loại khi |
|---|---|---|
| Luồng OTP/passkey/chữ ký thiết bị/workflow/queue/WebSocket chạy được | Các luồng trên chạy trên Laravel Rust thật (PostgreSQL/Reverb/email giả lập/WebAuthn thật), không chỉ logic thuần | Không dựng được, hoặc phải vòng qua framework ở phần cốt lõi tới mức mất lợi ích chọn framework |
| Workflow/queue không mất hay lặp job khi deploy giữa chừng | Workflow ngủ dài + queue driver database sống qua deploy/khởi động lại/SIGKILL giữa chừng, không mất/lặp job ngoài ngữ nghĩa đã ghi (at-least-once + dedupe downstream) | Workflow nhiều ngày hoặc queue driver database mất/lặp job khi deploy giữa chừng hoặc khởi động lại (điều kiện đổi Axum số 2 của ADR-0003) |
| Không phát hiện lỗi bảo mật chặn trong phạm vi đã đọc/thử | Đọc mã + kiểm thử âm B-S4 trong phạm vi đăng ký không phát hiện lỗi chặn; kết luận chỉ áp dụng trong phạm vi đã đọc/đã thử đó | Lỗi bảo mật trong auth/session/mã hóa/xử lý request của framework mà upstream chưa sửa trong thời hạn chấp nhận được (điều kiện đổi Axum số 1) |
| Nâng cấp phiên bản khả thi | Ghim được phiên bản chính xác; một lần nâng cấp không buộc sửa quá ~2 ngày công và không phải ghim bản cũ có lỗi đã biết | Nâng cấp buộc sửa quá ~2 ngày công hoặc phải ghim bản cũ có lỗi đã biết (điều kiện đổi Axum số 3) |
| Upstream còn sống và phản hồi | Dự án còn phát hành và phản hồi issue nghiêm trọng trong khoảng 1 tháng | Upstream ngừng phát hành hoặc không phản hồi issue nghiêm trọng trong khoảng 1 tháng (điều kiện đổi Axum số 4) |
| Lớp framework không chiếm phần đáng kể độ trễ API | Spike chỉ đo và ghi số; ngưỡng chốt ở G3 (backlog: spike không tự đặt ngưỡng hiệu năng) | Benchmark G3 cho thấy lớp framework chiếm phần đáng kể độ trễ API (điều kiện đổi Axum số 5) |

Nếu đạt: giữ Laravel Rust, ghim phiên bản chính xác, tiếp tục theo dõi
upstream sau G1 (breaking change, lỗi bảo mật mới, tải queue thật ở G3 —
điều kiện còn mở trong backlog). Nếu loại: chuyển Axum + sqlx + `apalis`,
giữ crate `domain` độc lập framework.

## Cách thử

**Đã thử (bốn lát logic thuần, dữ liệu giả, không dịch vụ thật):** crate
`duovault-spike-s11` trong [`spikes/s11`](../../spikes/s11/README.md),
logic trạng thái qua `&mut self` một tiến trình, mọi phụ thuộc ngoài
(entropy, đồng hồ, tagger HMAC, verifier passkey/chữ ký, authority kênh)
tiêm qua trait và thay bằng fake trong test. **Môi trường:** Linux trên
máy Muse (x86_64), một tiến trình, không thiết bị thật, không mạng,
không dịch vụ thật, toàn bộ dữ liệu giả. Toolchain theo ghim trong repo:
`rust-toolchain.toml` channel `1.90.0`, `Cargo.toml` `rust-version =
"1.90"`, edition 2024; khi sửa báo cáo này đã kiểm bằng lệnh thực tế
`rustc 1.90.0` / `cargo 1.90.0` trên máy đó. Kiểm chứng bằng unit test +
doctest `compile_fail` cho đóng gói trường/không giả mạo được, gồm các PoC
bảo mật `security_poc_*`: PoC đã sửa thì đảo kỳ vọng thành từ chối và giữ
tên test; PoC giới hạn giữ nguyên khẳng định chặn production. Bằng chứng
chạy lại khi sửa báo cáo này: `cargo test --package duovault-spike-s11`
cho **213 unit test + 18 doctest xanh**. Báo cáo không ghi tổng số test
toàn workspace, vì con số đó phụ thuộc trạng thái cây làm việc tại thời
điểm chạy và không tái lập được chỉ từ các commit đã ghi ở trên.

**Chưa thử:** Laravel Rust thật ở bất kỳ dạng nào. Cụ thể chưa có: ứng
dụng/framework chạy thật, Docker, PostgreSQL thật, Reverb/socket thật,
email OTP (kể cả giả lập qua framework), WebAuthn/P-256 thật, đọc mã
framework, đo tải/timing đầu-cuối, nâng cấp phiên bản thử, khảo sát
upstream. **Không có nguồn Laravel Rust ở local để đọc:** không có crate
laravel/reverb trong `~/.cargo/registry`, không có thư mục vendor, crate
spike không khai dependency framework nào (chỉ `thiserror` dùng chung
workspace), và phiên bản chính xác của framework chưa được ghim hay ghi
nhận trong repo.
Mọi khẳng định về framework trong báo cáo này vì vậy đều ở trạng thái
chưa chứng minh/chưa đánh giá, không suy từ tài liệu ngoài repo.

## Kết quả

Chi tiết từng lát, giới hạn và cổng chặn production nằm trong
[`spikes/s11/README.md`](../../spikes/s11/README.md); dưới đây là tóm tắt
trung thực theo bốn mức: đã chứng minh (logic thuần) / PoC giới hạn còn
giữ / chưa chứng minh / cổng production.

### Lát OTP — commit local `a02b6af`

- **Đã chứng minh (logic thuần):** challenge mã 6 số từ entropy tiêm vào
  (rejection sampling), chỉ lưu thẻ gắn challenge + tài khoản, hết hạn
  5 phút (đúng mốc là hết), tối đa 5 lần thử rồi khóa, mã dùng một lần,
  challenge mới thay thế challenge active cùng tài khoản qua chỉ mục
  O(1), so sánh thẻ thời gian hằng, mọi nhánh lỗi verify tính đúng một
  thẻ (trừ ngoại lệ đã ghi khi mã đúng mà đồng hồ qua hạn lúc tính thẻ
  token), xác thực đúng tiêu thụ challenge và cấp token phiên
  `trusted_device = false` trong cùng lời gọi, trường riêng tư không lật
  được từ ngoài module (doctest `compile_fail`).
- **PoC giới hạn còn giữ:** chưa rate limit/cooldown nên trần 5 lần thử
  một mình vô nghĩa (xin challenge mới là có thêm lượt đoán, kèm DoS
  supersede/dồn email); token phiên là bearer vô hạn, không thu hồi,
  không gắn thiết bị; store phình không trần, không dọn hết hạn; trait
  tagger/random/clock không niêm phong (implementation hằng vẫn qua).
- **Chưa chứng minh:** OTP trên Laravel Rust thật, gửi email, rate limit
  theo tài khoản + IP, ánh xạ lỗi nội bộ thành thông báo chung §13 ở lớp
  API, đo timing đầu-cuối, giao dịch CSDL đa tiến trình, gắn `purpose`
  cho challenge.
- **Cổng production:** bảng "Cổng chặn production" trong README của crate
  (rate limit/cooldown, hạn/thu hồi phiên + cưỡng chế
  `trusted_device = false` phía server, purpose, dọn store + giao dịch
  CSDL, implementation tagger/random/clock đã duyệt ADR-0006, ánh xạ lỗi
  + đo timing). Chưa cổng nào được gỡ.

### Lát S11a passkey + chữ ký thiết bị — commit local `29f67f2`

- **Đã chứng minh (logic thuần):** ceremony gắn issuer/rp/purpose/phiên
  khởi tạo/epoch thu hồi; đăng ký đầu tiên chỉ bằng token một lần gắn
  tài khoản + epoch + hạn cứng tại commit; thu hồi cắt proof/ceremony/
  phiên qua registry dùng chung mô phỏng một giao dịch CSDL; credential
  ID/khoá canonical duy nhất xuyên tài khoản, trần credential/thiết bị/
  phiên, BE bất biến + BS chỉ khi BE, bộ đếm chữ ký chống clone theo quy
  tắc đã ghi; ghi danh thiết bị bằng PoP, `trusted` mặc định `false` chỉ
  promote tường minh; nonce yêu cầu + payload ký canonical có golden
  vector và test đột biến từng trường; verifier/tagger gọi đúng số lần
  quy định kể cả nhánh không tồn tại/thu hồi (malformed thì 0 lần).
  17 PoC Security vòng trước đã đảo kỳ vọng thành từ chối.
- **PoC giới hạn còn giữ:** verifier/tagger hằng `Ok` vẫn qua khi claims
  khớp trạng thái; farming ceremony usernameless và store phình không
  trần; canonical hoá khoá mới là giả định byte (bỏ byte 0 hai đầu),
  danh sách public suffix cho rp_id là danh sách nhỏ của spike.
- **Chưa chứng minh:** WebAuthn thật (CBOR/attestation/authenticatorData/
  clientDataJSON gốc, rpIdHash, flags, chữ ký P-256 thật), thư viện đã
  duyệt ADR-0006, một CSDL nguyên tử đa tiến trình (token/credential/
  ceremony còn cục bộ từng instance), rate limit tài khoản + IP, chính
  sách UV/promotion FR-02/counter-clone/khôi phục sau thu hồi toàn bộ
  (đều chờ Ember CTO/Tech Lead chốt).
- **Cổng production:** các mục S11a trong bảng cổng của README crate
  (WebAuthn/P-256 thật, CSDL nguyên tử, rate limit, TTL phiên/UV,
  promotion, counter-clone, khôi phục, parse khoá thật + Public Suffix
  List thật, thông số trần, dọn store, ánh xạ lỗi + timing). Chưa cổng
  nào được gỡ.

### Lát S11b queue/workflow — commit local `409b775`

- **Đã chứng minh (logic thuần):** ngữ nghĩa **at-least-once**, không
  exactly-once; claim/lease/fencing, checkpoint từng phase, replay cùng
  ordinal + cùng `execution_key` ổn định sau mất ack/hết lease, ba cửa sổ
  crash (trước hiệu ứng, sau hiệu ứng trước ack, sau checkpoint) test
  bằng fake downstream ledger dedupe; enqueue idempotent theo phạm vi
  `(account, kind, key)` + fingerprint, payload/plan đóng không nhét
  được JSON/email/token/plaintext; attempt/backoff/dead-letter, cancel
  cắt claim đang bay, signal đúng loại/tài khoản; snapshot/restore kiểm
  tra bất biến fail-closed và mô phỏng restart bỏ claim đang leased.
- **PoC giới hạn còn giữ:** effectively-once chỉ khi downstream dedupe
  theo `execution_key` — downstream không idempotent vẫn nhân đôi hiệu
  ứng; hai instance không chia sẻ store cùng claim trùng; snapshot
  `Clone` restore hai bản là fork hai nhánh; dead-letter không purge làm
  đầy store; heartbeat không có trần tổng thời gian lease; restore bỏ
  lease không tính attempt (replay ngoài `max_attempts`); `execution_key`
  dạng canonical chứa ref dạng rõ; zombie receipt khi JobId tái dùng sau
  purge.
- **Chưa chứng minh:** queue driver database trên PostgreSQL thật, worker
  thật bị SIGKILL/deploy giữa chừng, workflow ngủ dài nhiều ngày trên
  framework, tải thật, xác thực worker/quyền enqueue-claim-signal-cancel
  ở lớp API, audit/outbox bền.
- **Cổng production:** các mục S11b trong bảng cổng của README crate
  (CSDL nguyên tử + CAS/version chống clone-fork, dedupe từng handler,
  xác thực worker + rate limit, thông số production + trần heartbeat +
  quy trình dead-letter, lease bền qua restart tính attempt, HMAC cho
  `execution_key`, JobId không tái dùng). Chưa cổng nào được gỡ.

### Lát S11c WebSocket invalidation hint — commit local `3ac4cab`

- **Đã chứng minh (logic thuần):** kênh chỉ gửi hint đóng (version,
  sequence, loại sự kiện, space slug tuỳ chọn, epoch/policy/lease, mã lý
  do), không payload/plaintext, encode canonical có golden vector; binding
  phía server không nhận `connection_id`/tên kênh từ client, frame client
  đóng (Subscribe/Unsubscribe/Ping); authority gọi đúng số lần quy định
  (malformed 0 lần), revalidate fail-closed theo chu kỳ; thu hồi ghi fence
  epoch/policy trước fanout, đúng một terminal, không event sau Closing;
  publish đúng đích, dedupe/coalesce không xuyên terminal, backpressure
  ghi gap + `ResyncRequired`; reconnect luôn auth lại + resync, không
  replay subscription cũ, thu hồi khi offline vẫn chặn binding cũ qua
  fence.
- **PoC giới hạn còn giữ:** authority hằng `Ok` vẫn cấp binding/grant;
  hai instance không chia sẻ store không thấy thu hồi/fence của nhau;
  **adapter bỏ `CloseDirective` thì socket thật vẫn mở** ở lớp vận
  chuyển dù service đã Closing/reap; fence/tombstone/dedupe/cursor/audit
  chỉ trong bộ nhớ theo TTL, trần đầy phải evict dedupe/tombstone hoặc
  báo không-ghi-được.
- **Chưa chứng minh:** socket/TLS/origin/CSWSH/subprotocol thật, Reverb/
  Laravel broadcasting, pub-sub đa tiến trình, write timeout/slow
  consumer ở adapter, handshake gắn cookie/token/chữ ký thiết bị thật,
  đo timing/tải.
- **Cổng production:** các mục S11c trong bảng cổng của README crate
  (adapter Reverb production bắt buộc đóng socket, authority trong biên
  tin cậy đọc store nguyên tử, store/fence/pub-sub dùng chung + cursor
  wire có xác thực, thông số trần/rate/TTL + rate IP/handshake). Chưa
  cổng nào được gỡ.

### Đăng ký phạm vi đọc mã và kiểm thử âm B-S4

Backlog yêu cầu: trước khi chạy S11 phải đăng ký phạm vi đọc mã phần
auth/session/mã hóa (module/tệp/hàm), duyệt cùng timebox; báo cáo ghi phạm
vi đã đọc thật so với đăng ký; kết luận "không phát hiện lỗi bảo mật chặn"
chỉ áp dụng trong phạm vi đã đọc/đã thử. Vì chưa có nguồn framework ở
local, đăng ký dưới đây ở mức **năng lực** (12 nhóm, gồm nhóm
passkey/chữ ký thiết bị riêng và nhóm 12 race/đồng thời xuyên suốt);
phạm vi invite/quota ghi tường minh ngay sau bảng. Khi Ember CTO/Tech Lead cấp nguồn
đóng băng (xem Việc tiếp theo), mỗi dòng phải được ánh xạ thành crate/file/hàm cụ
thể và Ember CTO/Tech Lead duyệt lại trước khi đọc/chạy phần framework thật. **Kết quả
hiện tại của mọi dòng: chưa đọc mã, chưa chạy kiểm thử âm trên
framework.** Các PoC logic thuần trong `spikes/s11` không thay thế được
kiểm thử âm trên framework thật. Một ca âm cho kết quả "truy cập/thao tác
được" là phát hiện chặn, không tính là đạt, và phải ghi hệ quả cho phương
án đang thử.

| Năng lực | Phạm vi đọc mã đăng ký (ánh xạ crate/file/hàm khi có nguồn đóng băng) | Kiểm thử âm tối thiểu | Kết quả hiện tại |
|---|---|---|---|
| Auth/OTP | Luồng đăng nhập/OTP của framework và phần tự viết: tạo/xác minh mã, băm/HMAC mã, hết hạn, giới hạn thử, gửi mail; dạng lưu thẻ OTP đối chiếu yêu cầu B-S3 trong [data-map.md](../process/data-map.md) (thẻ HMAC, pepper ngoài CSDL, so sánh hằng thời gian) | Đoán mã quá trần qua xin mã mới; replay mã đã dùng/hết hạn; supersede mã nạn nhân; lộ email tồn tại qua lỗi/thời gian; mã/token xuất hiện trong log; **dump CSDL** (gồm bản sao lưu CSDL) tìm mã OTP dạng rõ dùng lại được, hoặc pepper/khoá HMAC nằm trong CSDL/cùng bản sao lưu với thẻ — thấy một trong hai là phát hiện chặn; so sánh thẻ không hằng thời gian nếu kiểm được (đọc mã đường so sánh và/hoặc đo timing phân biệt được tiền tố thẻ đúng/sai); race verify/reissue/consume: xem nhóm 12 | Chưa đọc, chưa chạy |
| Passkey/chữ ký thiết bị | WebAuthn đăng ký/xác thực của framework, phần tự viết và thư viện theo ADR-0006: parse CBOR `attestationObject`/`authenticatorData`/`clientDataJSON` gốc, kiểm `rpIdHash`/origin/challenge/type, flags UP/UV/BE/BS, bộ đếm chữ ký, credential ID/khoá công khai canonical, attestation statement, chữ ký assertion P-256, trạng thái ceremony gắn phiên/tài khoản/purpose/epoch thu hồi; chữ ký thiết bị: PoP khi ghi danh, nonce, payload ký canonical gắn thiết bị/phiên/method/path/hash body/hạn, verifier | Attestation/assertion giả (chữ ký sai, khoá lạ, CBOR malformed); `rpIdHash` sai; origin sai; challenge/type sai hoặc hết hạn; replay assertion (challenge cũ/đã dùng); bộ đếm không tăng/lùi (dấu hiệu clone); bỏ UV khi chính sách yêu cầu hoặc flags giả; ceremony của phiên/tài khoản khác, credential của tài khoản khác; chữ ký thiết bị replay; chữ ký chéo thiết bị, chéo phiên; đổi method/path/body sau khi ký; nonce cũ/đã dùng; **enumeration/timing usernameless passkey:** luồng discoverable/usernameless không được lộ tài khoản/credential có tồn tại hay không qua mã lỗi, nội dung lỗi, trường `allowCredentials`/gợi ý trả về hay thời gian phản hồi phân biệt được giữa tài khoản có passkey, tài khoản không có passkey và tài khoản không tồn tại; race finish ceremony: xem nhóm 12 | Chưa đọc, chưa chạy (mới có logic thuần S11a với verifier giả) |
| Session/token/cookie/CSRF/proxy | Cấp/làm mới/thu hồi session và refresh token, thuộc tính cookie, CSRF token, tin cậy header proxy (`X-Forwarded-*`); dạng lưu thẻ session/refresh token đối chiếu B-S3 trong [data-map.md](../process/data-map.md) (chỉ lưu thẻ HMAC, pepper ngoài CSDL, so sánh hằng thời gian) | Dùng lại token đã thu hồi/làm mới; session fixation; cookie thiếu HttpOnly/Secure/SameSite; CSRF trên thao tác đổi trạng thái; giả header proxy để vượt rate limit/IP; **dump CSDL** (gồm bản sao lưu) tìm session token/refresh token dạng rõ dùng lại được, hoặc pepper/khoá ký session/`APP_KEY` nằm trong CSDL/cùng bản sao lưu với thẻ — thấy một trong hai là phát hiện chặn; so sánh thẻ token không hằng thời gian nếu kiểm được (đọc mã và/hoặc đo timing); race refresh rotation/thu hồi: xem nhóm 12 | Chưa đọc, chưa chạy |
| Phân quyền/IDOR | Policy/gate/middleware phân quyền, kiểm tra sở hữu tài nguyên theo tài khoản/space | Truy cập/sửa/xóa tài nguyên của tài khoản khác bằng ID đoán được (IDOR); bỏ qua policy qua route phụ; leo quyền qua tham số client tự khai; **existence-oracle:** ID tài nguyên/space/tài khoản không tồn tại và ID tồn tại nhưng không có quyền không được phân biệt được qua mã trạng thái, nội dung/kích thước lỗi hay thời gian phản hồi (dò được sự tồn tại là phát hiện chặn) | Chưa đọc, chưa chạy |
| Crypto/secrets | Băm/HMAC/mã hóa framework dùng, quản lý bí mật/khoá ứng dụng, sinh ngẫu nhiên, so sánh thời gian hằng; nơi giữ pepper/khoá đối chiếu B-S3 và danh mục bí mật vận hành trong [data-map.md](../process/data-map.md) (pepper HMAC ngoài CSDL, khoá tách khỏi bản sao lưu) | Khoá/bí mật mặc định hoặc lộ trong repo/log/lỗi; IV/nonce tái dùng; so sánh token/thẻ không hằng thời gian nếu kiểm được (đọc mã đường so sánh và/hoặc đo timing phân biệt được tiền tố đúng/sai); xoay khoá làm hỏng dữ liệu cũ không kiểm soát; **dump CSDL** (gồm bản sao lưu) tìm OTP/session/refresh/invite token dạng rõ, và pepper/khoá HMAC/khoá ký session nằm trong CSDL hoặc cùng bản sao lưu với dữ liệu nó bảo vệ — lộ riêng dump mà dùng lại/dò offline được là phát hiện chặn, đúng hệ quả B-S3 đã ghi trong data-map | Chưa đọc, chưa chạy |
| Request pipeline | Routing, middleware thứ tự, parse body/header, giới hạn kích thước, xử lý lỗi, rate limit mặc định | Body/header quá khổ gây DoS; lỗi lộ stack trace/bí mật; middleware auth bị bỏ qua qua đường dẫn biến thể (mã hóa, `//`, dot-segment); method override ngoài ý muốn | Chưa đọc, chưa chạy |
| Queue/workflow SIGKILL/deploy | Queue driver database, workflow bền: claim/lease/ack, retry/backoff, dead-letter, serialize job, khôi phục sau restart; xác thực danh tính worker và kiểm tra epoch/policy tại thời điểm chạy job | SIGKILL worker giữa hiệu ứng và ack; deploy/restart giữa workflow ngủ dài; job payload chứa plaintext/bí mật; client tự enqueue/signal/cancel job của tài khoản khác; flood dead-letter; job của tài khoản/space đã thu hồi, hoặc epoch/policy đã lệch so với lúc enqueue, vẫn gây hiệu ứng khi worker chạy (phải bị từ chối/bỏ qua không hiệu ứng tại thời điểm thực thi, không chỉ lúc enqueue); worker không xác thực (không credential/sai danh tính) vẫn claim/ack/nack được job; race claim/ack/nack/signal/cancel: xem nhóm 12 | Chưa đọc, chưa chạy (mới có logic thuần S11b) |
| Broadcasting/Reverb | Kênh riêng/presence, xác thực đăng ký kênh, thu hồi, giới hạn kết nối; handshake WebSocket: kiểm tra `Origin`, cookie phiên và thuộc tính SameSite trong ngữ cảnh chéo site | Đăng ký kênh riêng của tài khoản/space khác; giữ kết nối sau thu hồi phiên/thiết bị; client tự khai tên kênh/identity; flood kết nối/subscribe trước auth; **CSWSH:** handshake từ origin giả/không thuộc allowlist, hoặc trang chéo site mượn cookie phiên của nạn nhân (cookie tự gửi kèm handshake chéo site), vẫn mở được socket/đăng ký được kênh riêng; **đo độ trễ thu hồi tối đa** từ lúc server ghi nhận thu hồi phiên/thiết bị/space tới lúc socket thật đóng và hint ngừng phát, gồm chu kỳ revalidate và trường hợp client offline rồi reconnect bằng binding cũ — ghi số đo xấu nhất quan sát được, không chỉ ca online thuận lợi; race subscribe với thu hồi/hết hạn: xem nhóm 12 | Chưa đọc, chưa chạy (mới có logic thuần S11c) |
| Mail/log | Gửi mail OTP, template mail, ghi log request/lỗi/job | Mã OTP/token/plaintext trong log hoặc mail sai người nhận; header injection qua địa chỉ; log chứa bí mật khi lỗi | Chưa đọc, chưa chạy |
| Dependency/supply chain | Cây dependency của framework và crate tự thêm: phiên bản, checksum, advisory, license, script build | Dependency có advisory nghiêm trọng chưa vá; phiên bản không ghim trôi theo thời gian; build script/dependency lạ chạm mạng/bí mật | Chưa đọc, chưa chạy (chưa có nguồn để kiểm) |
| Upstream | Lịch sử phát hành/changelog, issue bảo mật, độ phản hồi, chính sách hỗ trợ phiên bản beta | Breaking change không ghi chú; issue nghiêm trọng không phản hồi khoảng 1 tháng; bản vá bảo mật chỉ ở bản mới buộc nâng cấp lớn | Chưa đánh giá (chưa có snapshot nguồn) |
| Race/đồng thời xuyên suốt (nhóm 12) | Mọi đường ghi trạng thái dùng chung của các nhóm trên trên CSDL/framework thật: giao dịch, khóa/CAS/version, ràng buộc duy nhất, fencing/epoch tại commit — ánh xạ crate/file/hàm từng đường khi có nguồn đóng băng, Ember CTO/Tech Lead duyệt cùng B-S4 như mọi nhóm khác. Kỳ vọng chung mọi ca: đúng một bên thắng, bên còn lại bị từ chối rõ ràng, không nhân đôi hiệu ứng/trạng thái sống | **Auth/OTP:** verify cùng một mã đồng thời hai lần không cấp hai phiên (một thắng, một bị từ chối); reissue/supersede đua consume mã cũ không để cả mã cũ lẫn mã mới cùng dùng được, và consume đua hết hạn/khóa do quá số lần thử không cấp phiên sau mốc khóa. **Passkey/chữ ký thiết bị:** finish cùng ceremony đồng thời (đăng ký/xác thực, gồm hai phiên của cùng/khác tài khoản) không nhân đôi credential, thiết bị tin cậy hay phiên; promote/thu hồi đua finish không để trạng thái tin cậy sống sót sau thu hồi. **Session:** refresh rotation đồng thời bằng cùng refresh token không tạo hai chuỗi token sống (một chuỗi thắng, chuỗi còn lại bị từ chối/thu hồi theo chính sách đã ghi); thu hồi phiên/thiết bị đua dùng token không để yêu cầu sau mốc thu hồi vẫn qua. **Queue/workflow:** hai worker claim cùng job chỉ một worker giữ lease hiệu lực; ack/nack/signal/cancel đua nhau (gồm ack sau cancel, signal sau dead-letter, cancel đua checkpoint) cho đúng một kết cục xác định, không hiệu ứng đôi và không hồi sinh job đã kết thúc. **Broadcasting:** subscribe đua thu hồi/hết hạn phiên/thiết bị/space không để binding/kênh sống sót sau mốc thu hồi, và không phát hint cho binding đã bị fence | Chưa đọc, chưa chạy |

**Phạm vi invite/quota — trong hay ngoài S11 (ghi tường minh, không để
trống):**

- **Invite (lời mời): có điều kiện trong S11.** Backlog mục S11 không nêu
  luồng lời mời; nhưng nếu mã mời dùng cơ chế auth/session/crypto của
  framework đang thử (thẻ HMAC + pepper ngoài CSDL theo B-S3 trong
  [data-map.md](../process/data-map.md), phiên đăng nhập khi nhận lời
  mời), phần cơ chế đó thuộc S11 và phải thêm kiểm thử âm: replay mã mời
  đã dùng, mã mời hết hạn (72 giờ theo
  [threat-model.md](../process/threat-model.md) TM-005), race hai người
  nhận cùng dùng một mã mời (một thắng, một bị từ chối rõ ràng), và dò mã
  mời (online qua rate limit/lỗi/thời gian, offline từ dump CSDL như ca
  dump ở nhóm Auth/Crypto). Trước khi chạy phần framework thật, Ember CTO/Tech Lead
  phải xác nhận bằng văn bản lời mời có dùng cơ chế framework đó hay
  không; nếu không dùng, ghi rõ invite ngoài S11 trong báo cáo bổ sung.
  Dù thuộc hay không thuộc S11, kiểm thử race lời mời ở mức nghiệp vụ đầy
  đủ vẫn thuộc cổng G4 theo [gates.md](../process/gates.md) và
  [threat-model.md](../process/threat-model.md) (mục race quota/lời
  mời/máy chính) — S11 không thay G4.
- **Quota race: ngoài S11.** Hai thao tác đồng thời cùng chạm quota
  không được vượt quota là kiểm thử đồng thời ở **cổng G4** theo
  [gates.md](../process/gates.md) và [threat-model.md](../process/threat-model.md);
  [spike-backlog.md](../process/spike-backlog.md) không gán quota race cho
  spike nào, nên báo cáo này không tự gán nó vào S11 hay spike khác. Nếu
  Ember CTO/Tech Lead muốn kéo quota race vào một spike, phải chỉ định spike/gate đó
  bằng văn bản trước khi chạy; cho tới khi có chỉ định khác, nơi kiểm
  chứng là G4.

### Đối chiếu tiêu chí với bằng chứng hiện có

| Tiêu chí | Bằng chứng hiện có | Đánh giá |
|---|---|---|
| Luồng OTP/passkey/chữ ký thiết bị/workflow/queue/WebSocket chạy được | Logic thuần bốn lát xanh 213 unit + 18 doctest trong `spikes/s11`; chưa chạy trên Laravel Rust/PostgreSQL/Reverb/email/WebAuthn thật | Chưa đạt |
| Workflow/queue không mất hay lặp job khi deploy giữa chừng | S11b chứng minh at-least-once + effectively-once *nếu* downstream dedupe theo `execution_key`, ở mô hình một tiến trình/snapshot bộ nhớ; chưa SIGKILL/deploy/worker thật | Chưa đạt, chưa loại |
| Không phát hiện lỗi bảo mật chặn trong phạm vi đã đọc/thử | Phạm vi đã đọc của framework: rỗng (chưa có nguồn local); kiểm thử âm B-S4 trên framework: chưa chạy | Chưa đánh giá được |
| Nâng cấp phiên bản khả thi | Chưa ghim/ghi nhận phiên bản chính xác nào trong repo; chưa thử nâng cấp | Chưa đánh giá được |
| Upstream còn sống và phản hồi | Chưa khảo sát changelog/issue/advisory upstream | Chưa đánh giá được |
| Lớp framework không chiếm phần đáng kể độ trễ API | Chưa đo; ngưỡng chốt ở G3 theo backlog | Chưa đánh giá được |

## Kết luận

Trả lời từng câu hỏi, với nhãn mức bằng chứng:

1. OTP trên Laravel Rust thật: **Chưa chứng minh** (có bằng chứng logic
   thuần cho máy trạng thái OTP, nhưng chưa framework/email/rate limit).
2. Passkey WebAuthn thật + chữ ký thiết bị P-256 trên framework: **Chưa
   chứng minh** (có bằng chứng logic thuần cho ceremony/epoch/thu hồi với
   verifier giả; chưa CBOR/attestation/chữ ký thật).
3. Workflow xóa nền ngủ dài qua deploy/khởi động lại: **Chưa chứng minh**
   (có bằng chứng logic thuần cho checkpoint/replay at-least-once; chưa
   workflow framework, chưa deploy/SIGKILL thật).
4. Queue driver database PostgreSQL dưới tải, deploy giữa chừng: **Chưa
   chứng minh** (chưa PostgreSQL/worker/tải thật; effectively-once còn
   phụ thuộc dedupe downstream).
5. WebSocket/Reverb thật với thu hồi và đóng socket: **Chưa chứng minh**
   (có bằng chứng logic thuần cho hint/fence/terminal; adapter bỏ
   `CloseDirective` thì socket vẫn mở — PoC giới hạn còn giữ).
6. Lỗi bảo mật chặn trong phạm vi đọc mã B-S4: **Chưa đánh giá** (chưa đọc
   dòng mã framework nào; phạm vi đã đọc là rỗng nên không kết luận
   "không phát hiện lỗi" được).
7. Breaking change/độ phản hồi upstream: **Chưa đánh giá**.

**Tổng: chưa đạt, chưa loại, cần thêm dữ liệu.** Không tiêu chí đạt nào
được thỏa bằng bằng chứng hiện có, và cũng chưa có bằng chứng chạm tiêu
chí loại (chưa gặp điều kiện đổi sang Axum nào — nhưng cũng chưa thử để
có thể gặp). Quyết định kéo theo: **ADR-0003 và ADR-0004 giữ nguyên trạng
thái Đề xuất**; báo cáo này không chuyển trạng thái ADR, không xác nhận
ADR-0004 cho G1, không ký cổng nào. Bốn lát logic thuần có giá trị chuẩn
bị (máy trạng thái, PoC, cổng production đã liệt kê) nhưng không thay thế
được việc thử framework thật.

## Việc tiếp theo

Không bịa issue; các việc sau chờ Ember CTO/Tech Lead quyết/ghi nhận và cấp issue khi duyệt:

1. **Ember CTO/Tech Lead quyết số phận commit/push:** bốn commit lát logic đang local trên
   `main`, xung đột quy tắc nhánh spike/PR của backlog và CONTRIBUTING,
   push bị chặn qua HTTPS; riêng `a02b6af` đã ghi chờ duyệt. Ember CTO/Tech Lead quyết giữ,
   chuyển sang nhánh `spike/s11-…`, hay hoàn tác, và đường push hợp lệ.
2. **Ember CTO/Tech Lead duyệt timebox + B-S4 chi tiết:** timebox đề xuất 7 ngày và bảng
   đăng ký B-S4 ở trên (12 nhóm) phải được duyệt, đồng thời ánh xạ từng
   năng lực thành crate/file/hàm cụ thể và xác nhận bằng văn bản phạm vi
   invite/quota ghi sau bảng (invite có dùng cơ chế auth/session/crypto
   của framework hay không), **trước khi** chạy phần framework thật.
3. **Ember CTO/Tech Lead cấp/phê duyệt nguồn đóng băng để thử:** crate/phiên bản/checksum
   của Laravel Rust (hoặc repo + tag/SHA), `Cargo.lock` + features +
   dependency đi kèm, snapshot changelog/advisory/issue kèm ngày chụp,
   digest image PostgreSQL/Reverb/Docker, cách giả lập mail, phạm vi
   WebAuthn/P-256 theo ADR-0006, và toolchain/OS chạy thử. Không có
   nguồn đóng băng thì không đọc mã, không kết luận bảo mật, không ghim
   phiên bản.
4. **Chạy framework thật theo đăng ký đã duyệt:** dựng OTP (email giả
   lập), passkey/chữ ký thiết bị thật, workflow ngủ dài + deploy/SIGKILL
   giữa chừng, queue driver database trên PostgreSQL, WebSocket/Reverb
   thật; chạy đủ kiểm thử âm B-S4 và ghi kết quả từng ca vào báo cáo bổ
   sung; đo và ghi số (ngưỡng hiệu năng chốt ở G3).
5. Sau khi có bằng chứng framework thật mới xét kết luận đạt/loại cho
   S11, chuyển trạng thái ADR-0003 và xác nhận ADR-0004 ở G1 theo
   [gates.md](../process/gates.md); các cổng chặn production trong
   [`spikes/s11/README.md`](../../spikes/s11/README.md) vẫn áp dụng cho
   từng lát khi đưa vào dịch vụ thật.
