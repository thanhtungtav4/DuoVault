# Spike S10: Lease và sai lệch đồng hồ cho Cùng online có kiểm chứng được chính sách O8/B-S2 không?

> **Trạng thái: CHƯA ĐẠT — MỚI LOGIC THUẦN/GIẢ LẬP.**
> Báo cáo này ghi harness **giả lập xác định** (đồng hồ giả, dữ liệu
> giả, không mạng) trong crate `spikes/s10`, dùng lại
> `backend/domain/src/lease.rs`, `backend/domain/src/access_ticket.rs`
> và `backend/proxy/src/transfer_guard.rs` hiện có. **Chưa staging
> VPS, chưa thiết bị thật, chưa mạng thật**, chưa provider/Docker,
> PoP chỉ là trait + fake khớp exact (không chọn thuật toán ký vé,
> không khóa crypto G2). Mọi con số dưới đây là số **giả lập** trên
> logic thuần, không phải số đo hệ thống thật. Báo cáo **không** kết
> luận O8/B-S2, **không** tick gate nào, và spike cũng **chưa bị
> loại**: chưa có bằng chứng chạm tiêu chí loại ở mức logic thuần.
> Kết luận duy nhất ở mục Kết luận.
>
> **Bổ sung 20/12/2026:** residual F1–F10 dưới đây đã được CTO
> quyết và xử lý ở **tầng gọi thuần** (`backend/app/src/
> caller_guard.rs` + hằng số `cto_policy.rs`, quyết định ở
> `cto-decisions-2026-12-20.md` mục 14 bổ sung), trừ F5 là số
> đo thật còn thiếu. Xử lý tầng gọi thuần **không** đổi trạng
> thái spike: vẫn chưa staging VPS/thiết bị/mạng thật, chưa
> nối router/proxy/broker/DB, không tick gate, không khóa
> crypto. Trạng thái từng residual ở mục "Trạng thái xử lý
> residual ở tầng gọi thuần" sau danh sách phát hiện.

- **Issue:** chưa được cấp (không bịa số issue; Lead/CTO cấp khi duyệt
  việc tiếp theo).
- **Người làm:** vai Dev trong mô hình làm việc của dự án (brief Tech
  Lead đã duyệt phạm vi giả lập logic thuần ngày 20/12/2026); Lead
  nghiệm thu/commit sau vòng vai. Báo cáo không bịa tên người làm.
- **Timebox:** backlog đề xuất 3 ngày cho spike S10 đầy đủ (gồm
  staging VPS + thiết bị). Đợt này chỉ chạy lát giả lập logic thuần
  trong phạm vi brief; phần staging/thiết bị/mạng thật của timebox
  **chưa chạy**, nên báo cáo không ghi spike đã dùng hết hay đạt
  timebox.
- **Liên quan:** [spike-backlog.md](../process/spike-backlog.md) mục
  S10; quyết định CTO O8 + CTO-BS2-01 trong
  [cto-decisions-2026-12-20.md](../process/cto-decisions-2026-12-20.md);
  spec FR-08, AC-21, AC-37; hằng số chính sách ở
  `backend/domain/src/cto_policy.rs`.
- **Nhánh code thử:** **không có** nhánh `spike/s10-…`. Harness nằm
  trong cây làm việc trên `main` (HEAD `f806fc3` khi bắt đầu, chưa
  commit tại thời điểm viết báo cáo này) như tiền lệ S11. Điều này
  **lệch quy trình**: backlog và CONTRIBUTING yêu cầu code spike ở
  nhánh `spike/…`, không merge vào `main`. Sai lệch này **chờ CTO
  quyết** (giữ trên main, chuyển nhánh, hay hoàn tác); báo cáo không
  tự quyết.

## Câu hỏi

1. Timeline thu hồi xấu nhất có nằm trong trần đã chốt không: lease
   cấp tại t0, làm mới khi còn 50%, thu hồi ngay sau khi prefetch đủ
   4 vé outstanding — vé cuối hết dùng ≤ 90 giây, phiên khóa ≤ 5
   phút, byte hậu-thu-hồi ≤ 256 MiB/thiết bị/space?
2. Đồng hồ máy lệch −10/−2/0/+2/+10 phút có làm đổi hạn theo giờ
   server không; ngoài dung sai ±2 phút có gắn cờ/xử lý rõ không;
   trong dung sai có khóa nhầm không?
3. Các ca âm B-S4 mức logic có bị từ chối đúng kỳ vọng không: replay
   vé, dùng lần hai, chéo thiết bị, lease/vé hết hạn, vé outstanding
   thứ 5, trần 20 vé outstanding/tài khoản, cấp quá 60 vé/phút/tài
   khoản, thu hồi thiết bị khi đang xem/đã prefetch, range > 64 MiB,
   prefetch ngoài đối tượng đang xem + đoạn kế, đột biến từng trường
   canonical PoP, vé phá hủy cấp trước thu hồi/đổi epoch?
4. Slow-stream qua deadline vé có bị cắt 0 byte tại/sau deadline và
   in-flight có tính vào trần outstanding không?
5. Cùng online khi một bên thoát/mất hiện diện: refresh có bị từ
   chối, lease cũ có kết thúc, có cấp vé mới được không?

## Tiêu chí đạt / loại (viết trước khi bắt đầu)

Tiêu chí trích từ backlog mục S10. Lát giả lập này chỉ kiểm được
phần logic thuần của tiêu chí; đạt đầy đủ đòi số đo staging
VPS/thiết bị/mạng thật nên **không thể** kết luận đạt từ báo cáo này.

| Tiêu chí | Đạt khi | Loại khi |
|---|---|---|
| Thu hồi/hết hạn dừng xem đúng chính sách | Chặn cấp mới ngay, vé đọc cũ ≤ 90 giây, byte hậu-thu-hồi ≤ 256 MiB/thiết bị/space, phiên khóa ≤ 5 phút (số đo thật ở staging/thiết bị) | Giả thuyết gây khóa nhầm hoặc để xem quá lâu sau khi mất điều kiện |
| Đồng hồ máy lệch | Trong dung sai ±2 phút không khóa nhầm và không kéo dài hạn; ngoài dung sai bị xử lý rõ ràng; hạn luôn theo giờ server | Lệch đồng hồ kéo dài quyền xem quá hạn server hoặc khóa nhầm ngoài chính sách |
| Ca âm B-S4 | Mọi ca âm bị từ chối đúng kỳ vọng, ghi kết quả từng ca | Một ca âm cho kết quả "truy cập được" là phát hiện chặn, không tính là đạt, không sửa chính sách để test xanh |

## Cách thử

- Harness: crate `spikes/s10` (`duovault-spike-s10`), chạy bằng
  `cargo test -p duovault-spike-s10`, gồm ba tệp test:
  `tests/s10_scenarios.rs` (42 test kịch bản năm nhóm ca),
  `tests/s10_security_hunt.rs` (17 test vòng Security Bug Hunter:
  12 test khóa biên B-S4 + 5 test ghi nhận residual F6–F10) và
  `tests/s10_qa_boundaries.rs` (4 test biên vòng Tester/QA). Đồng hồ
  server giả chỉ tiến theo kịch bản (độ phân giải giây, mốc giả t0), định danh/digest giả
  sinh xác định từ bộ đếm, không mạng, không đồng hồ hệ thống.
- Dùng lại nguyên trạng `lease.rs` (cấp/làm mới/thu hồi/
  `authorize_lease_request`), `access_ticket.rs` (cấp/tiêu thụ/hoàn
  tất/dấu thu hồi/đặt chỗ byte hậu-thu-hồi) và `transfer_guard.rs`
  (canh phiên truyền, deadline). Harness chỉ đóng vai tầng gọi: ảnh
  chụp thẩm quyền phía server, thu hồi lease + đánh dấu thu hồi vé
  trong cùng một bước giả lập, mint khẳng định PoP sau fake verifier
  khớp exact. Tính nguyên tử/CAS/DB thật không được mô phỏng.
- Hằng số chính sách chỉ từ `cto_policy.rs` qua
  `LeasePolicy::cto_with` / `AccessTicketPolicy::cto` (lease 300
  giây, làm mới khi còn 150 giây, vé 90 giây, range ≤ 64 MiB,
  outstanding ≤ 4/thiết bị/space và ≤ 20/tài khoản, cấp ≤ 60
  vé/phút/tài khoản, byte hậu-thu-hồi ≤ 256 MiB/thiết bị/space và
  ≤ 20 × 64 MiB/tài khoản). Hai tham số chưa chốt là đầu vào giả lập
  tường minh (`ScenarioInputs`): thời lượng phiên tối đa 3.600 giây
  giả lập (phần còn lại của O8) và dung sai đồng hồ ±120 giây theo
  quyết định CTO O8 — **chưa có hằng số dung sai trong
  `cto_policy.rs`** (phát hiện F2 dưới đây).
- PoP: trait `PopVerifier` + `FakeExactPopVerifier` so khớp exact
  từng trường canonical. Không thuật toán ký, không khóa thiết bị
  thật; ca đột biến chạy ở cả tầng fake verifier lẫn tầng domain
  (khẳng định mang trường đã đột biến phải bị domain từ chối).

## Kết quả

63 test tất cả xanh tại thời điểm viết (số **giả lập**): 42 test
kịch bản năm nhóm ca + 17 test vòng Security (12 khóa biên B-S4 +
5 ghi nhận residual) + 4 test biên vòng Tester/QA. Kết quả từng
nhóm ca:

### Nhóm 1 — Timeline thu hồi xấu nhất (3 test)

- Lease cấp t0: hạn t0+300 giây, mốc làm mới t0+150 (còn 50%). Làm
  mới đúng t0+150: lease mới hạn t0+450. Prefetch 4 vé × 64 MiB cùng
  giây, thu hồi thành viên ngay sau đó cùng giây (xấu nhất theo độ
  phân giải giây của domain; dưới giây thật chưa đo).
- Phiên khóa: lease `Revoked` ngay tại bước thu hồi (0 giây giả lập,
  vì harness thu hồi lease cùng bước với dấu vé theo hợp đồng tầng
  gọi của domain — độ trễ lan truyền thật chưa đo). Trần cấu trúc nếu
  chỉ phát hiện qua hết hạn: TTL lease 300 giây = 5 phút. Request sau
  thu hồi bị từ chối `AlreadyTerminated`; cấp vé mới sau dấu bị từ
  chối `RevocationBlocked` kể cả ảnh chụp còn hợp lệ.
- Vé cuối: hạn = thu hồi + 90 giây đúng trần; tiêu thụ tại hạn − 1
  giây được (ân hạn đọc), tại đúng hạn bị từ chối
  `TicketNotAvailable`. Độ trễ thu hồi của vé cuối: 90 giây giả lập.
- Byte hậu-thu-hồi: tiêu thụ cả 4 vé sau thu hồi đặt chỗ đúng
  256 MiB/thiết bị/space (4 × 64 MiB), không vượt trần; byte phục vụ
  qua `transfer_guard` (3 vé trọn + 1 MiB vé cuối trước deadline,
  0 byte tại deadline) không vượt đặt chỗ.
- Đường phát hiện qua làm mới: ảnh chụp mất tư cách thành viên tại
  mốc làm mới bị từ chối `NotMember` và lease cũ kết thúc ngay trong
  lần xét đó, không sống tới hạn.

### Nhóm 2 — Lệch đồng hồ máy (2 test, 5 mức lệch)

- Ở cả 5 mức −600/−120/0/+120/+600 giây: hạn lease (t0+300) và mốc
  làm mới (t0+150) theo giờ server **không đổi**; hạn vé (90 giây)
  cũng được kiểm ở đủ cả 5 mức lệch, tiêu thụ tại hạn server − 1
  giây được, tại đúng hạn server bị từ chối.
- Trong dung sai (−120/0/+120): không gắn cờ, không khóa nhầm. Ngoài
  dung sai (−600/+600): gắn cờ `Flagged` để hiển thị/cảnh báo; hạn
  vẫn theo giờ server — đồng hồ máy chậm không kéo dài quyền xem
  (request tại đúng hạn server bị từ chối `Expired`), đồng hồ máy
  nhanh không khóa nhầm trước hạn (request tại hạn − 1 giây vẫn
  được, làm mới đúng mốc server vẫn được).
- Làm mới quá sớm theo giờ server bị từ chối `TooEarly` kể cả khi
  đồng hồ máy nhanh +10 phút.

### Nhóm 3 — Ca âm B-S4 mức logic (29 test)

Không ca âm nào cho kết quả "truy cập được" ở tầng domain, trừ hai
ghi nhận ranh giới F3/F4 dưới đây (không phải truy cập trái phép,
nhưng là phần domain không tự thực thi). Chi tiết:

- Replay vé: cùng payload dưới thao tác khác bị từ chối
  `AlreadyConsumed`; thử lại exact cùng thao tác nhận
  `AlreadyApplied` không hiệu ứng byte mới. Dùng lần hai sau hoàn
  tất: `AlreadyConsumed`. Replay challenge cùng thiết bị trên vé
  khác: `ChallengeReplay`; challenge mới thì vé dùng được.
- Chéo thiết bị: PoP mang `device_id` khác bị từ chối
  `AssertionMismatch`, vé giữ nguyên dùng được bởi đúng thiết bị.
- Hết hạn: request/làm mới tại hạn lease bị từ chối `Expired` (lease
  ghi `Expired` tường minh, không hồi sinh); cấp vé khi phiên
  Expired/Revoked/Unknown đều `NotAuthorized`; tiêu thụ vé tại hạn
  vé `TicketNotAvailable`.
- Vé outstanding thứ 5: `OutstandingLimit`; tiêu thụ một vé
  (in-flight) không giải phóng slot, hoàn tất mới giải phóng.
- Range 64 MiB + 1 byte: `InvalidBinding`; đúng 64 MiB cấp được.
- Prefetch: đúng đối tượng + đoạn kế cấp được; đối tượng khác/đoạn
  sau đoạn kế/tràn biên đoạn kế bị guard **tầng gọi** của harness từ
  chối (xem F3); `Prefetch` cho `Write` bị domain từ chối
  `InvalidBinding`.
- Đột biến PoP: 18 test đột biến từng trường ở tầng domain (ticket/
  account/device/space/item/operation/method/range/body digest/
  audience digest/membership version/epoch/policy version/object
  version/ciphertext digest/observed_at trước lúc cấp/valid_until
  không sau now/cửa sổ vượt TTL vé) đều `AssertionMismatch`, vé giữ
  `Issued` và dùng được sau đó. Ở tầng fake verifier, đột biến cả 18
  trường canonical (gồm challenge) đều không mint khẳng định.
- Vé phá hủy: vé Delete/Overwrite cấp trước thu hồi thành viên tiêu
  thụ sau dấu bị `RevocationBlocked` (ân hạn chỉ cho Read); đổi epoch
  sau cấp vé làm khẳng định phá hủy lệch fence bị
  `AssertionMismatch`; khóa space cắt ngay vé Delete (`Revoked`,
  tiêu thụ sau đó `TicketNotAvailable`); thiếu khẳng định phá hủy
  cho Delete và trình khẳng định phá hủy cho Read đều
  `AssertionMismatch`; lệch từng thành phần trong 5 thành phần fence
  phá hủy đều bị từ chối.

### Nhóm 4 — Slow-stream qua deadline vé (3 test)

- Chunk chậm tại +30/+60/+89 giây được cấp phép (tổng 3 MiB giả
  lập); tại deadline (+90) `DeadlineReached` với **0 byte**, phiên
  terminal; sau deadline `AlreadyTerminal`, chunk 0 cũng không giữ
  phiên sống. Báo `finish Completed` sau deadline bị domain ghi
  abort `Deadline` kèm hiệu ứng `AbortTransfer`.
- In-flight tính vào trần: vé chậm đang truyền giữ slot outstanding
  (cấp thêm 3 vé là đủ trần 4, vé thứ 5 `OutstandingLimit` dù vé
  chậm mới phục vụ 1 MiB); qua deadline slot hết theo thời gian và
  `observe_time` abort in-flight.
- Permit cắt đúng phần còn lại của range vé; đồng hồ server lùi
  trong phiên truyền bị từ chối `ClockRollback` fail-closed.

### Nhóm 5 — Cùng online mất hiện diện (5 test)

- Cả ba biến thể (cả hai app online / cả hai trong space / chủ phê
  duyệt phiên) × hai trạng thái mất hiện diện (`NotSatisfied`/
  `Unknown`): làm mới bị từ chối `PresenceNotSatisfied`/
  `PresenceUnknown`, lease cũ kết thúc `Ended(PresenceUnavailable)`
  ngay, làm mới lại sau đó `AlreadyTerminated` kể cả hiện diện trở
  lại, không cấp vé mới được (phiên không còn Active →
  `NotAuthorized`).
- Mất hiện diện phát hiện ở request (FR-11) cũng kết thúc lease
  ngay, không chờ làm mới.
- Phê duyệt của chủ cắt hạn lease theo `valid_until` của phê duyệt
  (120 giây giả lập thay vì 300); qua hạn phê duyệt/lease thì làm
  mới bị từ chối và lease `Expired`.
- Phía kia đổi tài khoản khi hàng rào không đổi: trôi lệch cấu hình
  `ConfigurationDrift`, lease kết thúc; phía kia đổi thiết bị khi
  hàng rào không đổi vẫn làm mới được.
- Chặn cấp vé mới sau mất hiện diện là **residual ảnh chụp phiên
  tầng gọi** (phát hiện F6): aggregate vé chỉ xét ảnh chụp phiên
  tầng gọi truyền; ảnh chụp suy đúng từ lease đã kết thúc thì chặn
  (`NotAuthorized`), ảnh chụp cũ còn `Active` thì domain vẫn cấp.
  Năm nhóm ca ở đây dùng ảnh chụp suy đúng nên kết quả "không cấp vé
  mới được" là kết quả của hợp đồng tầng gọi, không phải bất biến
  domain tự thực thi.

### Vòng Security — 12 test khóa biên B-S4 (`s10_security_hunt.rs`)

B-S4 mức logic nay phủ thêm trần 20 vé/tài khoản, trần cấp
60/phút/tài khoản và thu hồi thiết bị, cùng các biên liên quan. Mọi
ca đều bị từ chối/giữ đúng trần kỳ vọng, không ca nào cho truy cập
trái phép ở tầng domain:

- Trần 20 outstanding/tài khoản: 5 thiết bị × 4 vé/thiết bị/space
  chạm trần; vé thứ 21 trên thiết bị thứ sáu (slot thiết bị/space
  còn trống) bị `OutstandingLimit` — không lách trần bằng nhân thiết
  bị. Trần cấp 60/phút/tài khoản: cấp + tiêu thụ + hoàn tất 60 vé
  cùng giây, vé thứ 61 bị `IssueRateLimit` dù outstanding đã giải
  phóng; cửa sổ trượt nửa mở (now − 60, now] còn chặn tại +59 giây,
  cấp lại được tại +60 giây.
- Thu hồi thiết bị khi đã prefetch: vé đọc cấp trước còn ân hạn kèm
  đặt chỗ hậu-thu-hồi toàn khoảng, vé thiết bị khác không bị chạm
  (không đặt chỗ), cấp mới cho thiết bị bị thu hồi bị
  `RevocationBlocked`, thiết bị khác cấp tiếp được; vé phá hủy của
  thiết bị bị thu hồi không có ân hạn. Khóa tài khoản cắt ngay
  in-flight (`Aborted`) và vé `Issued` (`Revoked`), không ân hạn đọc;
  mở khóa không hồi sinh vé đã cắt nhưng cấp vé mới lại được. Dấu
  thu hồi ghi muộn (commit nguồn trước giờ ghi dấu) bị từ chối
  fail-closed `InvalidBinding`, không dấu nào được ghi.
- Đột biến phần trình (range/method/audience, kể cả PoP khớp phần
  trình đã đột biến) đều `AssertionMismatch`, vé giữ `Issued` và
  dùng được sau đó. Khẳng định phá hủy với bất kỳ trục kiểm online
  nào không Active (tài khoản/thành viên/thiết bị/phiên, kể cả
  `Unknown`, 8 biến thể) đều fail-closed dù fence khớp exact. Chéo
  tài khoản: binding mang tài khoản khác bị `SnapshotMismatch` khi
  cấp, sao chép vé sang aggregate tài khoản khác tiêu thụ bị
  `TicketNotAvailable`, vé gốc vẫn dùng được đúng tài khoản.
- Lease chéo chủ thể (thiết bị/tài khoản/space khác): làm mới và
  request đều `SubjectMismatch`, lease gốc giữ `Active` và làm mới
  được sau đó (không tự DoS phiên hợp lệ). Hạn tuyệt đối phiên chặn
  trên chuỗi làm mới: hạn lease bị cắt đúng hạn tuyệt đối, nới
  `max_session` ở chính sách lúc làm mới không kéo dài được, chạm
  hạn tuyệt đối phiên kết thúc `Ended(SessionDeadlineReached)`.
- Đồng hồ máy đổi chiều giữa lease (−10 → +10 → −10 phút) không đổi
  mốc làm mới/hạn server; biên dung sai đúng ±120 giây trong dung
  sai, ±121 giây gắn cờ. Vé cấp tại hạn lease − 1 giây còn dùng tới
  hạn vé của nó (≤ 90 giây từ lúc cấp) dù lease đã `Expired`, không
  hơn — cùng lớp ân hạn F1 nhưng lease hết hạn tự nhiên.

### Vòng Tester/QA — 4 test biên (`s10_qa_boundaries.rs`)

- Xấu nhất phạm vi tài khoản: 20 vé tối đa (5 thiết bị × 4) prefetch
  rồi thu hồi thành viên, tiêu thụ cả 20 trong ân hạn đọc: đặt chỗ
  hậu-thu-hồi chạm đúng trần tài khoản 20 × 64 MiB và mỗi khóa
  thiết bị/space đúng 256 MiB, không vượt phạm vi nào.
- Slot outstanding phạm vi tài khoản: tiêu thụ một vé (in-flight)
  chưa giải phóng slot (vé thứ 21 vẫn `OutstandingLimit`), hoàn tất
  mới giải phóng.
- Biên cửa sổ bằng chứng hiện diện khi làm mới (bổ trợ F9):
  `valid_until == now` bị `PresenceEvidenceStale`;
  `valid_until == now + 1` làm mới được nhưng hạn lease bị cắt đúng
  `valid_until`.
- Phiên truyền: chunk 0 byte trước deadline bị `InvalidChunk` và
  không kết thúc phiên; phục vụ trọn range thì terminal, chunk tiếp
  theo `AlreadyTerminal` kể cả trước deadline vé.

### Phát hiện ghi nhận (không sửa chính sách để test xanh)

- **F1 — Vé cấp trước mất hiện diện Cùng online còn dùng tới hạn
  vé.** Mất hiện diện kết thúc lease và chặn cấp vé mới, nhưng vé đọc
  đã cấp trước đó vẫn tiêu thụ được tới hạn vé (≤ 90 giây giả lập)
  nếu tầng gọi không đánh dấu thu hồi. Domain không có dấu thu hồi
  riêng cho "thoát Cùng online". Đây là truy cập tiếp trong trần vé
  đã cấp, tương tự ân hạn thu hồi thành viên, nhưng chính sách có
  chủ đích ân hạn ở ca thoát Cùng online hay phải đánh dấu
  Member/Device khi thoát là **quyết định CTO còn mở** — harness ghi
  nhận bằng test tường minh, không tự sửa chính sách.
- **F2 — Dung sai đồng hồ ±2 phút và thời lượng phiên tối đa chưa có
  hằng số trong `cto_policy.rs`.** Harness nhận cả hai làm đầu vào
  giả lập; chốt O8 cần đưa dung sai vào nguồn hằng số duy nhất (hoặc
  ghi rõ nó chỉ là tham số hiển thị phía client) và chốt thời lượng
  phiên tối đa.
- **F3 — Giới hạn prefetch theo đối tượng/đoạn là residual tầng
  gọi.** Domain chỉ chặn `Prefetch` ngoài `Read` và tính vào trần;
  "đối tượng đang xem + đoạn kế tiếp" do tầng gọi chốt (doc
  `access_ticket`). Guard trong harness mô phỏng tầng gọi đó, không
  phải bằng chứng domain tự thực thi; khi nối proxy thật phải có
  kiểm chứng riêng ở tầng gọi.
- **F4 — Challenge đúng-đã-cấp thuộc tầng xác minh.** Domain chỉ
  chặn replay challenge đã tiêu thụ; một challenge mới chưa dùng là
  hợp lệ ở tầng domain. Tính "đúng challenge server đã cấp cho lần
  trình này" nằm ở tầng xác minh PoP phía server (fake khớp exact
  trong harness), chờ ADR G1/G2 cho cơ chế thật.
- **F5 — Số 0 giây khóa phiên là giả định hợp đồng tầng gọi.**
  Harness thu hồi lease cùng bước với dấu vé; độ trễ lan truyền thu
  hồi thật (DB, fanout, proxy abort, replica) chưa đo. Trần cấu
  trúc logic thuần là 300 giây (TTL lease) cho phiên và 90 giây cho
  vé cuối, ở độ phân giải giây.
- **F6 — Cấp vé mới sau mất hiện diện phụ thuộc ảnh chụp phiên tầng
  gọi.** F1 ghi vé cấp trước mất hiện diện còn dùng ≤ 90 giây; chặn
  cấp vé **mới** sau mất hiện diện không nằm trong aggregate vé:
  domain chỉ xét ảnh chụp phiên tầng gọi truyền. Ảnh chụp suy đúng
  từ lease đã kết thúc (kèm `authorize_lease_request` theo hợp đồng
  domain) thì `NotAuthorized`; ảnh chụp phiên cũ còn `Active` thì
  domain vẫn cấp vé mới sau khi lease đã kết thúc vì mất hiện diện.
  Tầng gọi thật phải suy trạng thái phiên từ lease hiện hành mỗi lần
  cấp, không cache ảnh chụp `Active`.
- **F7 — Relabel prefetch→interactive và đối tượng lạ qua được
  domain (siết F3).** Giới hạn prefetch theo đối tượng + đoạn kế chỉ
  có nghĩa nếu tầng gọi tự suy `purpose`/đối tượng đang xem phía
  server: cùng khoảng ngoài đoạn kế, nhãn `Prefetch` bị guard tầng
  gọi chặn nhưng nhãn `Interactive` được domain cấp và tiêu thụ; đối
  tượng khác đối tượng đang xem cũng vậy. Domain không biết đối
  tượng nào thuộc space/đang xem — broker/tầng gọi phải chốt, không
  tin nhãn máy khách khai.
- **F8 — Body digest kỳ vọng thuộc tầng xác minh (siết F4).**
  Binding vé không chứa body digest kỳ vọng nên domain chỉ kiểm
  phần trình khớp PoP: đột biến nhất quán cả hai được domain chấp
  nhận. Fake verifier so với payload kỳ vọng của server thì từ
  chối. Giá trị kỳ vọng (challenge + body digest) là residual tầng
  xác minh, domain không tự thực thi.
- **F9 — Bằng chứng hiện diện không có trần tuổi ở domain.** Domain
  không chặn tuổi/độ dài cửa sổ bằng chứng Cùng online: bằng chứng
  quan sát tại t0 với `valid_until` rất xa (t0 + 100.000 giây giả
  lập) vẫn thỏa làm mới/request hàng trăm giây sau; hạn lease bị
  cắt bởi `valid_until` nhưng `valid_until` tự nó không có trần
  domain. Độ tươi bằng chứng (heartbeat ngắn, ảnh chụp mới mỗi
  request) là residual tầng gọi. Biên đầu cuối cửa sổ thì domain có
  thực thi (test QA: `valid_until == now` bị
  `PresenceEvidenceStale`).
  *Chú thích bổ sung 21/12/2026:* đoạn trên là lịch sử tại thời điểm
  spike. Từ commit `6083771`, domain tự thực thi trần cửa sổ bằng
  chứng trong `backend/domain/src/lease.rs` (hằng số định nghĩa ở
  `backend/domain/src/cto_policy.rs`): đồng hiện diện
  `CO_PRESENCE_EVIDENCE_MAX_WINDOW_SECS` 60 giây (quá trần bị từ chối
  `PresenceEvidenceWindowTooLong`), phê duyệt chủ
  `OWNER_APPROVAL_EVIDENCE_MAX_WINDOW_SECS` 300 giây, và
  `Lease::rehydrate` cũng kiểm độ dài cửa sổ. Guard tầng gọi thuần
  (`backend/app/src/caller_guard.rs`, từ commit `90334a9`) vẫn còn
  nguyên, không bị xóa/nới — hai lớp cùng tồn tại.
- **F10 — Permit slow-stream là thời điểm cấp phép, không phải giao
  byte.** Guard cấp phép trọn range 64 MiB tại deadline − 1 giây và
  phiên terminal `Completed` ngay; "0 byte tại/sau deadline" của
  nhóm 4 là thời điểm cấp phép. Byte thật giao qua socket sau
  deadline hay không phụ thuộc tầng gọi cắt socket/chọn kích thước
  chunk — guard không còn tham gia sau permit cuối. Tuyên bố
  slow-stream ở staging phải đo byte giao thật, không chỉ permit.

### Trạng thái xử lý residual ở tầng gọi thuần (bổ sung 20/12/2026)

CTO đã quyết các residual trên và logic thuần tầng gọi đã thực thi trong `backend/app/src/caller_guard.rs` (test biên/âm dữ liệu giả trong cùng module), hằng số ở `backend/domain/src/cto_policy.rs`. Module **chưa nối** router/proxy/broker/DB nên đây là bằng chứng logic thuần, không phải kiểm chứng tầng gọi thật hay staging:

- **F1/F6 — đã xử lý tầng gọi thuần:** thoát/mất hiện diện Cùng online sinh kế hoạch đánh dấu thu hồi phạm vi `Member` trên đúng space (domain chưa có phạm vi riêng cho Cùng online; `Member` là hẹp nhất đúng ngữ nghĩa ân hạn — `Device` chặn vĩnh viễn theo thiết bị trên mọi space, `Account`/`SpaceLocked` cắt ngay trái ân hạn). Vé đọc cũ chỉ ân hạn trong trần đặt chỗ byte H1, vé phá hủy cũ bị chặn, cấp vé mới bị chặn; mở lại cấp vé đòi bump `epoch`/`membership_version` qua fence của dấu khi vào lại, phạm vi riêng cho Cùng online là residual ADR G1. Trạng thái phiên cấp vé suy từ lease hiện hành + `authorize_lease_request` mỗi lần cấp, không cache `Active`. Mất hiện diện chỉ phát hiện tại/sau `expires_at` (domain trả `Expired` trước khi xét hiện diện) đi đường recovery hẹp: vẫn sinh kế hoạch dấu `Member` ghi đặt chỗ H1 chỉ khi ảnh chụp hiện diện tường minh `NotSatisfied`/`Unknown`, lease Cùng online đã `Expired`, đúng chủ thể/fence; hết hạn tự nhiên (`NotRequired`/bằng chứng hợp lệ kể cả cũ ngoài cửa sổ) không ghi dấu, và `plan_co_online_exit` không bằng chứng vẫn từ chối `Expired` (recovery tường minh là `plan_expired_co_online_exit`).
- **F2 — đã xử lý:** `CLOCK_SKEW_TOLERANCE_SECS = 120` (chỉ hiển thị/cảnh báo) và `MAX_SESSION_SECS = 3600` (trần cứng `LeasePolicy::new`, `LeasePolicy::cto()` dùng hằng, `cto_with` giữ cho phiên ngắn hơn) trong `cto_policy.rs`. Đầu vào giả lập của harness trùng các số này.
- **F3/F7 — đã xử lý tầng gọi thuần:** server tự suy mục đích từ vị trí khoảng byte, nhãn máy khách không có tác dụng — `Interactive` chỉ đoạn hiện tại của đối tượng đang xem, `Prefetch` chỉ đoạn kế tiếp liền sau, đối tượng khác/đoạn xa/tràn biên đoạn bị từ chối bất kể nhãn.
- **F4/F8 — đã xử lý tầng gọi thuần:** sổ kỳ vọng challenge + body digest theo tài khoản, một lần dùng, khớp exact mọi trục, cửa sổ ≤ TTL vé 90 giây, trình sai/hết hạn cũng cháy mục. Không mint khẳng định crypto; cơ chế PoP/ký vé thật vẫn chờ ADR G1/G2 và sổ thật phải nhất quán mạnh theo audience/instance.
- **F5 — chưa xử lý, là số đo thật còn thiếu:** độ trễ lan truyền thu hồi (DB, fanout, proxy abort, replica) chưa đo; không bịa số thay thế. Đo ở staging trước khi kết luận O8/B-S2.
- **F9 — đã xử lý ở domain + tầng gọi thuần:** domain tự thực thi trần cửa sổ bằng chứng từ commit `6083771` (`backend/domain/src/lease.rs` thực thi, hằng số ở `backend/domain/src/cto_policy.rs`: đồng hiện diện `CO_PRESENCE_EVIDENCE_MAX_WINDOW_SECS` ≤60 giây, phê duyệt chủ `OWNER_APPROVAL_EVIDENCE_MAX_WINDOW_SECS` ≤300 giây, quá trần bị từ chối `PresenceEvidenceWindowTooLong` (đồng hiện diện) / `OwnerApprovalWindowTooLong` (phê duyệt chủ), rehydrate kiểm độ dài); guard tầng gọi thuần từ `90334a9` giữ nguyên, không xóa/nới. Hạn lease Cùng online bị cắt bởi `valid_until` nên làm mới đòi bằng chứng mới.
- **F10 — đã xử lý tầng gọi thuần một phần:** permit chunk trần 1 MiB, co theo ngân sách deadline theo tốc độ tối thiểu tầng gọi khai, xét lại deadline mỗi chunk, tại/sau deadline 0 byte. Byte giao thật qua socket sau deadline vẫn là residual tầng gọi cắt socket + đo staging.

## Kết luận

**Chưa đạt — mới logic thuần/giả lập; chưa staging VPS, thiết bị,
mạng thật; chưa kết luận O8/B-S2.**

- Residual F1–F10 đã có quyết định CTO và logic thuần tầng gọi
  (trừ F5 là số đo thật còn thiếu, F10 còn phần byte socket
  thật), nhưng chưa nối tầng gọi thật và chưa staging nên
  không đổi kết luận chưa đạt ở trên.
- Ở mức logic thuần/giả lập, năm nhóm ca đều cho kết quả đúng kỳ
  vọng của chính sách đã chốt (trần 90 giây/256 MiB/5 phút, giờ
  server quyết định hạn, ca âm bị từ chối, slow-stream cắt tại
  deadline, mất hiện diện kết thúc lease; vòng Security khóa thêm
  trần 20 vé/tài khoản, 60/phút và thu hồi thiết bị), kèm mười phát
  hiện F1–F10 ở trên. Đây là bằng chứng chuẩn bị, không phải số đo hệ
  thống thật.
- Đếm spike: báo cáo S1–S10 từ 0/10 lên **1/10 inconclusive** (S10
  có báo cáo này; S11 nằm ngoài khoảng đếm S1–S10). Đạt/loại vẫn
  **0/10**. Gate tick thêm: **0**.
- Không ADR nào đổi trạng thái từ báo cáo này; O8/B-S2 chốt ở G1 dựa
  trên S10 đầy đủ, thẩm định G2.

## Việc tiếp theo

1. CTO quyết sai lệch quy trình nhánh spike (harness trên `main` như
   tiền lệ S11: giữ, chuyển nhánh `spike/…`, hay hoàn tác). F1 đã
   quyết: đánh dấu thu hồi `Member` khi thoát Cùng online (mục
   trạng thái residual ở trên).
2. Dung sai đồng hồ ±120 giây và phiên tối đa 3.600 giây đã vào
   `cto_policy.rs` (F2); chốt O8 vẫn chờ S10 đầy đủ ở G1.
3. Chạy S10 đầy đủ trên staging VPS + thiết bị thật + mạng thật
   (gồm độ trễ lan truyền thu hồi, đồng hồ máy thật lệch, slow-stream
   qua proxy thật đo byte giao thật theo F10, prefetch guard ở tầng
   gọi thật) trước khi kết luận O8/B-S2 ở G1. Khi nối tầng gọi thật,
   kiểm chứng riêng các residual F6–F9: suy ảnh chụp phiên từ lease
   hiện hành mỗi lần cấp vé, chốt `purpose`/đối tượng phía server,
   giá trị kỳ vọng challenge + body digest ở tầng xác minh. Riêng
   F9, trần cửa sổ bằng chứng đã thực thi ở domain + tầng gọi thuần
   (xem chú thích 21/12/2026 ở phát hiện F9); residual còn lại chỉ
   là tầng gọi thật suy bằng chứng từ bản ghi server/heartbeat thật
   và đo trên staging.
4. Cơ chế PoP/ký vé thật chờ ADR G1/G2; khi có, chạy lại ca đột biến
   canonical trên cơ chế thật thay fake khớp exact.
