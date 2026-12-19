# Spike S11 — lát OTP + S11a passkey/chữ ký thiết bị + S11b queue/workflow + S11c WebSocket invalidation hint (logic thuần)

Crate `duovault-spike-s11` kiểm chứng **logic trạng thái** cho spike S11
(Laravel Rust beta: OTP, passkey, workflow, queue, WebSocket — xem
`docs/spikes/README.md`). Module `otp` là lát OTP; module `passkey` +
`device` là lát **S11a** (passkey và chữ ký thiết bị); module `queue` là lát
**S11b** (queue/workflow); module `websocket` là lát **S11c** (kênh
invalidation hint đóng, không socket/Reverb/JSON/nội dung két).

Tham chiếu spec (`spec/spec-ung-dung-ket-anh-video.md`): **FR-01** (nhập email,
xác nhận OTP khi tạo tài khoản), **AC-02** (OTP đúng trên máy lạ không cấp
khoá), **§4.4** (giới hạn lạm dụng OTP/đăng nhập; phiên gắn khoá thiết bị, token
ngắn hạn; không lộ email tồn tại qua lỗi hay thời gian phản hồi), **§13** (OTP
sai/hết hạn ở API chưa xác thực chỉ trả thông báo chung).

## Phạm vi đã làm — lát OTP

- Tạo challenge: mã 6 số lấy từ nguồn ngẫu nhiên tiêm vào (loại bỏ thiên lệch
  modulo bằng rejection sampling), chỉ lưu **thẻ** (tag) gắn với challenge +
  tài khoản, không lưu mã gốc. `AccountId` là ID nội bộ chặt `[a-z0-9_-]{1,64}`
  (không email/alias hoa-thường/khoảng trắng/zero-width — bị từ chối, không âm
  thầm chuẩn hoá; `Debug` che giá trị). Lớp gọi phải ánh xạ email về ID nội bộ
  chuẩn hoá trước khi gọi.
- Hết hạn sau 5 phút (đúng mốc hết hạn là đã hết hạn). Đồng hồ được **đọc lại**
  sau khi rút entropy cấp phiên và ngay trước khi tiêu thụ challenge, nên
  entropy chậm đẩy qua hạn thì bị từ chối `Expired`, không cấp phiên.
- So sánh thẻ thời gian hằng, tối đa 5 lần thử (lần sai thứ 5 khoá challenge),
  mã dùng đúng một lần; tạo challenge mới thay thế challenge đang active của
  cùng tài khoản qua chỉ mục theo tài khoản (O(1), không quét toàn store).
  Mã sai định dạng (malformed) không tính lần thử.
- Mọi nhánh lỗi của verify/authenticate tính đúng một thẻ (thẻ giả khi không
  có bản ghi/trạng thái cuối/hết hạn/malformed) để số lần tính thẻ không phân
  biệt được trạng thái; ngoại lệ duy nhất là `Expired` khi mã đã đúng và đồng
  hồ qua hạn đúng lúc tính thẻ token (2 thẻ: mã + token), không phải oracle
  đoán mã vì mã đã đúng; lỗi nội bộ vẫn phân biệt nên API chưa xác thực **phải**
  ánh xạ thành một thông báo chung (§13) và không lộ `attempts_remaining`.
- Xác thực đúng thì tiêu thụ challenge và cấp token phiên trong cùng một lời
  gọi `&mut self`; store chỉ lưu thẻ của token, `trusted_device = false`.
  `IssuedChallenge`/`IssuedSession`/`SessionInfo` đóng gói trường riêng tư +
  getter (có doctest `compile_fail` chứng minh code ngoài module không dựng/
  lật được `trusted_device`). ID/token toàn 0 từ nguồn entropy bị loại/rút
  lại, hết trần rút thì fail-closed.
- Không server, không email thật, không dịch vụ ngoài: việc gửi mã (email) và
  vận chuyển token là của lớp gọi. Dữ liệu test là dữ liệu giả.

## Phạm vi đã làm — lát S11a passkey + chữ ký thiết bị

- **Audience/purpose/phiên khởi tạo/epoch (mọi ceremony + bằng chứng)**:
  ceremony và `PasskeyAuthentication` đều mang `issuer_id` (service id chặt),
  `rp_id`, mục đích duy nhất (`SessionIssue`/`CredentialEnrollment`/
  `DeviceEnrollment`, khai tại begin xác thực; đăng ký cấp bằng chứng
  `SessionIssue`), `InitiatingSessionId` của phiên phía server khởi tạo, và
  ảnh chụp epoch thu hồi tài khoản + credential. Finish phải trình đúng
  phiên khởi tạo (cầm `ceremony_id` + challenge gửi xuống client là chưa
  đủ); begin đăng ký thêm/ghi danh phải cùng phiên khởi tạo với bằng chứng;
  bằng chứng chỉ tiêu thụ cho đúng mục đích của nó (bằng chứng đăng nhập
  không trồng credential/ghi danh được), đúng issuer/rp và epoch khớp
  registry hiện tại tại mọi đường tiêu thụ và tại commit finish.
- **Thu hồi cắt proof + ceremony + phiên**: `PasskeyService` là nguồn sự
  thật credential; `RevocationRegistry` dùng chung (`Arc<Mutex<_>>` trong
  spike, mô phỏng **một giao dịch CSDL** ở production) được tiêm vào cả hai
  service và là nguồn sự thật xuyên instance passkey cùng issuer/rp cho
  ever-registered/credential ID/khoá công khai canonical/trần
  credential/tài khoản/epoch — instance thứ hai với store cục bộ trống
  không mở lại Initial, không hồi sinh credential ID/khoá đã thu hồi
  (`register_credential` fail-closed, không ghi đè/reset epoch).
  `revoke_credential`/`revoke_credentials_for_account` tăng epoch,
  đốt mọi ceremony đang chờ của tài khoản ở phía passkey và huỷ token
  Initial chưa dùng của tài khoản; phía thiết bị quét
  áp dụng thu hồi ở đầu mỗi thao tác `&mut` (đốt ceremony ghi danh, thu hồi
  phiên epoch cũ) và kiểm registry tại commit mọi đường tiêu thụ/xác thực
  nên không đường nào qua được epoch cũ. `revoke_account`/
  `revoke_sessions_for_account`/`revoke_sessions_for_credential` phía thiết
  bị cũng đốt ceremony ghi danh liên quan.
- **Đăng ký đầu tiên chỉ bằng token một lần**: token tạo tài khoản do tầng
  trên cấp (`issue_initial_registration_token`, TTL 60..=3600 giây), gắn
  đúng một tài khoản, dùng đúng một lần, service chỉ lưu **thẻ** (context
  gồm domain/issuer/rp/token ID/tài khoản) kèm **epoch thu hồi tài khoản
  tại lúc cấp**. Epoch token kiểm ở cả begin lẫn commit; thu hồi tài khoản
  huỷ token chưa dùng nên token cấp trước thu hồi không trồng được
  credential sau thu hồi (kể cả thu hồi ở instance khác cùng registry, cắt
  tại commit). **Hạn token là hạn cứng kiểm tại commit finish**: token hết
  hạn sau begin (TTL token có thể ngắn hơn TTL ceremony) bị từ chối dù
  ceremony còn hạn. Tài khoản từng có credential (kể cả đã thu hồi toàn
  bộ, kể cả đăng ký qua instance khác cùng registry — ever-registered
  truy vấn registry cho cấp token/begin/commit) không cấp/dùng được token
  — không còn credential active không tự mở Initial; khôi phục sau thu hồi
  toàn bộ là luồng riêng chờ PO (cổng dưới).
- **Passkey** (`passkey`): ceremony 128 bit + challenge 32 byte, TTL 5 phút
  (đúng mốc hết hạn là đã hết, `checked_add` fail-closed, toàn 0/trùng rút
  lại trần 64). Begin hỏng entropy/đồng hồ không supersede ceremony cũ;
  supersede cùng `(account, kind)` qua chỉ mục O(1); usernameless không
  supersede. Claims malformed cấu trúc không tiêu thụ ceremony, không gọi
  verifier; cấu trúc hợp lệ thì ceremony bị đốt **trước**
  verifier/entropy/đồng hồ (panic của implementation tiêm vào không làm
  ceremony dùng lại được), verifier gọi đúng 1 lần (bản ghi giả khi không
  tồn tại/thu hồi/không khớp), đồng hồ đọc lại sau verifier và sau entropy,
  `authenticated_at` là mốc commit. Credential ID duy nhất toàn cục
  1..=1024 byte, khoá công khai 1..=1024 và **duy nhất xuyên tài khoản**
  theo dạng canonical giả định (bỏ byte 0 hai đầu; parse P-256 thật là cổng
  dưới), trần 16 credential/tài khoản (hằng spike), nhiều
  credential/tài khoản, tài khoản lấy từ bản ghi, alg allowlist chỉ ES256,
  usernameless chỉ discoverable, **BE bất biến, BS chỉ khi BE** (vi phạm bị
  từ chối ở đăng ký và xác thực), `Debug` che credential ID/khoá/challenge/
  chữ ký kể cả bản ghi nội bộ. rp_id là host thường ≥2 nhãn, không public
  suffix phổ biến (danh sách nhỏ của spike) và không địa chỉ IP; origin
  `https://host[:port]` khớp tuyệt đối, danh sách origin rỗng không dựng
  được service, `begin_authentication` với tài khoản đúng định dạng luôn
  dựng ceremony. **UV=true là điều kiện cấp bằng chứng — giả định chờ PO
  chốt.** Bộ đếm chữ ký: `0->0` giữ 0, `0->n>0` và `n>0->m>n` cập nhật,
  `n>0->m<=n` kể cả `MAX->MAX` từ chối + tăng anomaly + không tự thu hồi;
  chỉ cập nhật cùng commit cấp bằng chứng, lỗi entropy giữ nguyên bộ đếm;
  ngưỡng anomaly/đường thoát khi kẹt MAX chờ PO (cổng dưới).
- **Thiết bị + phiên** (`device`): ghi danh khoá thiết bị bằng PoP trên
  payload canonical (gồm `service_id` + `rp_id`) trong ceremony 5 phút, mở
  bằng bằng chứng mục đích `DeviceEnrollment` còn tươi (tiêu thụ theo
  `move`; không biến thể phiên OTP). Khoá trùng chéo tài khoản theo dạng
  canonical giả định (kể cả đã thu hồi, kể cả biến thể thêm byte 0) bị từ
  chối; trần 16 thiết bị/tài khoản. `trusted` mặc định `false`, không tự
  nâng bởi passkey UV/chữ ký/OTP, chỉ promote tường minh, hạ cấp/thu hồi
  hiệu lực yêu cầu kế tiếp qua bản ghi hiện tại. Phiên gắn thiết bị chỉ cấp
  từ bằng chứng mục đích `SessionIssue` cùng tài khoản với thiết bị, trần
  32 phiên active/tài khoản; token 32 byte chỉ lưu thẻ domain
  `duovault-spike-s11/device-session-token/v1` (context gồm service_id/rp),
  TTL cấu hình tiêm kiểm biên 60..=3600 giây; chữ ký thiết bị đơn thuần
  không đúc phiên. Entropy/tagger chậm không kéo dài bằng chứng: đồng hồ
  đọc lại tại commit cấp phiên/cấp nonce, kiểm lại độ tươi/epoch/thiết bị,
  `issued_at`/hạn tính từ mốc commit. Thu hồi phiên/tài khoản/credential/
  thiết bị + nonce/ceremony liên quan qua chỉ mục, không quét toàn store
  (trừ quét áp dụng thu hồi registry). Nonce yêu cầu 5 phút, chỉ phiên
  active gắn thiết bị có token khớp mới cấp được, trần pending/phiên 32
  (hằng spike), đốt **trước** tagger/verifier/đồng hồ với quy tắc malformed
  như ceremony. Payload ký canonical tiền tố độ dài `u64` LE +
  domain/version, byte hiện diện cho `Option`, discriminant cho enum: ghi
  danh `duovault-spike-s11/device-enrollment/v1` (service, rp, ceremony,
  challenge, account, alg, public_key); yêu cầu
  `duovault-spike-s11/device-request/v1` (service_id, account, session,
  device, nonce_id, nonce, method, path_and_query `/` ASCII ≤2048 không
  fragment/space/control, **không `//`, dot-segment kể cả mã hoá,
  `%2f`/`%5c`/`%2e` trong path**, content_type `Option` ≤128, body ≤1MiB
  nguyên văn — giới hạn spike). Có golden vector + test đột biến từng trường
  + nhập nhằng ranh giới. `VerifiedRequest` mang **body + content_type đã
  ký** cùng method/path; `Debug` của `VerifiedRequest`/`SignedRequestParts`
  che query và chỉ hiện độ dài body; bản ghi nội bộ (thiết bị/phiên/nonce/
  ceremony/credential) `Debug` che byte khoá/nonce/challenge/token tag.
  `service_id` hợp lệ chặt `[a-z0-9._-]{1,64}` không dấu phân cách ở hai
  đầu/liên tiếp. Trait `PasskeyVerifier`/`DeviceSignatureVerifier` tiêm
  vào, chữ ký 1..=512 byte; mỗi finish/xác minh cấu trúc hợp lệ đúng 1
  verifier + yêu cầu thiết bị đúng 1 thẻ token kể cả not found/thu hồi/
  không khớp (đếm bằng fake), malformed 0 verifier/0 thẻ. Lỗi nội bộ phân
  biệt — API **phải** gộp thành thông báo chung.
- Dữ liệu test là dữ liệu giả; fake verifier/signer chỉ trong `cfg(test)` và
  **không phải mật mã**. 15 PoC Security của vòng chặn trước (thu hồi cắt
  proof/ceremony, Initial mở lại, proof khác service/rp, bearer ceremony,
  panic verifier, trùng khoá/encoding, path/Debug, entropy chậm) và 2 PoC
  vòng nghiệm thu lại (token Initial cấp trước thu hồi tài khoản vẫn trồng
  credential; instance passkey thứ hai cùng registry hồi sinh credential đã
  thu hồi/ghi đè epoch) đã **đảo kỳ vọng thành từ chối** và giữ nguyên tên
  test; PoC hoãn (verifier/tagger hằng, farming usernameless, store phình)
  giữ nguyên khẳng định chặn production.

## Phạm vi đã làm — lát S11b queue/workflow

- **Ngữ nghĩa at-least-once, không exactly-once**: `QueueService` qua
  `&mut self`, không handler callback. Lớp gọi `claim` một phase `Work`, tự
  gây hiệu ứng bên ngoài với `execution_key` ổn định của claim, rồi
  `complete_phase` (checkpoint/ack), `fail_phase` (nack) hoặc `release`
  (deploy). Worker bị SIGKILL/mất ack thì lease hết hạn và phase replay cùng
  ordinal + cùng `execution_key`; effectively-once chỉ khi downstream dedupe
  theo `execution_key` (hoặc hiệu ứng idempotent theo khoá đó) và checkpoint
  phase đã xong không claim lại. Ba cửa sổ crash được test bằng fake
  downstream ledger dedupe: crash trước hiệu ứng, sau hiệu ứng trước ack, và
  sau checkpoint. Downstream không idempotent vẫn nhân đôi hiệu ứng (PoC
  giới hạn giữ nguyên khẳng định).
- **Payload đóng, plan đóng**: `JobPayload` chỉ gồm tham chiếu slug
  `[a-z0-9_-]{1,64}` (`subject`/`object_ref`/`token_ref`, `Debug` che) +
  `subject_epoch`/`policy_version`; không có trường `Vec`/`String` tự do nên
  không nhét được JSON/email/token/plaintext (doctest `compile_fail`).
  `JobKind`/`PhaseKind`/`SignalKind` là enum đóng; `PhaseSpec` gồm
  `Work`/`Sleep`/`WaitSignal`, plan 1..=32 phase, sleep 1 giây..=31 ngày
  kiểm checked. Worker phải đối chiếu epoch/policy còn khớp trước hiệu ứng.
- **Enqueue idempotent**: ID job 16 byte ngẫu nhiên (toàn 0/trùng rút lại trần
  64), phạm vi idempotency `(account, kind, key)` với key
  `[a-z0-9._-]{16,128}` (`Debug` che, placeholder/sentinel bị từ chối).
  Fingerprint gồm version/payload/plan/deadline tương đối, **không** gồm
  delay: trùng đúng trả `Existing` không tốn rate/entropy, không bị trần
  store chặn và không bị validate delay chặn (retry trùng với delay
  `>= deadline_after` hay vượt trần delay vẫn `Existing`; validate delay
  chỉ áp cho job mới/conflict); khác fingerprint là conflict nhưng vẫn qua
  rate limit trước nên hết rate thì không lộ conflict (chống oracle dò
  khoá). Tombstone terminal giữ theo retention; enqueue job mới reap toàn
  bộ queue + purge tombstone quá retention trước khi kiểm trần store và
  dọn mục rate theo tài khoản hết cửa sổ. `execution_key` suy ra canonical
  length-prefix từng trường con từ `(account, kind, key, ordinal,
  phase_kind)` **cộng fingerprint version + toàn bộ payload (ref kèm byte
  hiện diện, epoch, policy) + toàn bộ plan**: hai instance cùng fingerprint
  cùng khoá để downstream dedupe, nhưng incarnation dùng lại khoá sau purge
  với payload/epoch/version/plan khác cho khoá khác nên không bị dedupe
  nhầm thành hiệu ứng cũ (delay/deadline tương đối không nằm trong khoá),
  `Debug` che.
- **Claim/lease/fencing**: đồng hồ đọc đúng một lần mỗi claim, reap
  lease/deadline/sleep trước khi chọn, FIFO `(available_at, created_seq)`,
  worker chỉ claim version trong khoảng hỗ trợ (worker cũ không claim job
  mới), trần in-flight toàn cục/tài khoản/loại với bỏ qua tài khoản/loại chạm
  trần, fencing tăng checked (cạn tại `u64::MAX - 1`: claim bỏ qua job cạn
  fencing như job chạm trần, không chặn job khác, không tái dùng fencing),
  lease `min(now+lease, deadline)`, `delivery_count` tăng mỗi claim. Đúng
  mốc hết lease là đã hết; heartbeat chỉ cho biên nhận khớp fencing chưa
  hết lease và **không có trần tổng** heartbeat/tổng thời gian lease ở lát
  này (worker còn sống giữ job tới deadline nếu có, vô hạn nếu không —
  cổng production dưới); ack/nack/heartbeat/release sau hết lease hoặc
  fencing zombie đều `StaleLease`. `complete_phase` gọi lại cùng biên nhận
  trả `AlreadyRecorded`; `fail_phase` chỉ nhớ lần thất bại **gần nhất**:
  gọi lại đúng biên nhận + đúng mã của lần cuối trả `AlreadyRecorded`, lần
  thất bại cũ đã bị thay thế hoặc cùng biên nhận khác mã là `StaleLease`
  (zombie cùng phase khác fencing vẫn stale). `release` áp backoff ngắn và
  trần release theo phase, vượt trần tính như một lần thất bại. Cancel tăng
  fencing, cắt claim đang bay và signal về sau (hợp tác: không hoàn tác
  hiệu ứng đã gây). Signal đúng loại/đúng tài khoản tiến đúng một phase;
  khoá sự kiện signal có phạm vi **theo job** (cùng khoá cho job khác là sự
  kiện độc lập), đã tiêu thụ cho chính job đó thì giao lại trả
  `AlreadyRecorded`. Reap theo trình tự thời gian xảy ra, không theo lúc
  reap muộn: sleep xong **trước** deadline thì phần đã hoàn thành được giữ
  (chuỗi sleep tính từ từng mốc wake, job completed có `terminal_at` bằng
  wake cuối và retention tính từ wake; sleep xong đúng tại deadline thì
  deadline thắng), lease hết hạn trước deadline tính thất bại tại mốc hết
  lease (dead-letter tại mốc đó không bị ghi đè), rồi deadline cứng mới cắt
  phần còn lại thành `Expired` tại đúng mốc deadline dù leased/sleeping/
  waiting, ack muộn không completed.
- **Attempt/backoff/dead-letter**: đếm riêng `delivery_count`,
  `failed_attempts`, `total_attempts` (giao đã kết thúc bằng checkpoint hoặc
  thất bại; release không tính). Lease hết hạn tính thất bại đúng một lần
  cho epoch lease đó. `max_attempts` 1..=20 cho một phase; `FailureCode` enum
  đóng, biến thể permanent dead-letter ngay, hết lượt cũng dead-letter với
  mã thất bại, không message tự do, không purge/hồi sinh dead-letter.
  Backoff mũ checked, jitter tiêm qua trait và bị kẹp, Retry-After tôn trọng
  tới trần backoff. Delay được tính **trước** mọi mutate của lần thất bại
  (kể cả `last_failure`/reset bộ đếm release ghi sau), nên jitter panic ở
  mọi đường `fail_phase`/`release` vượt trần/reap lease hết hạn đều để job
  nguyên lease/fencing/attempt cũ — không kẹt `Leased` mất hạn lease,
  snapshot vẫn restore được và gọi lại ghi đúng một lần.
- **Snapshot/restore/restart**: snapshot giữ jobs/idempotency/seq/fencing/
  lease/checkpoint/sleep/signal đã tiêu thụ/deadline/attempt/dead-letter/
  rate/high-water đồng hồ; `Debug` chỉ hiện số lượng. Restore kiểm tra
  fail-closed mọi bất biến khả thi (deadline đúng
  `created_at + deadline_after`, `phase_failed_attempts = max_attempts` chỉ
  ở dead-letter, fencing không chạm `u64::MAX`, seq/available/terminal/
  waiting/wake/lease theo trạng thái, signal key đã tiêu thụ đúng số phase
  chờ đã qua, `total = failed + checkpoint`, rate/event đúng hình dạng;
  snapshot hỏng không dựng service một phần) và bỏ claim đang leased
  (restart): job về `Ready` claim lại cùng phase/khoá, fencing tăng.
  Snapshot là `Clone` chỉ để test/lưu trữ: clone rồi restore hai bản là
  **fork** hai service độc lập cùng claim cùng `execution_key`, checkpoint/
  fencing hai nhánh không hoà giải được — phải coi snapshot như bản ghi
  dùng một lần trong store nguyên tử có CAS/version (cổng dưới). Đồng hồ âm
  bị từ chối; high-water giữ thời gian hiệu dụng
  không lùi nên đồng hồ lùi không kéo lease/cửa sổ rate/deadline; cộng thời
  gian đều checked/saturating về hướng an toàn.
- **Cấu hình/trần/rate/purge**: mặc định spike lease 30 giây (biên
  5..=3600), attempts 5, backoff 5/3600 giây, phases 32, tổng job 10000,
  mỗi tài khoản 100, in-flight 64/8/16, rate 60 mỗi tài khoản + 600 toàn cục
  mỗi 60 giây, retention 7 ngày, delay/sleep tối đa 31 ngày; mọi trường kiểm
  biên khi dựng service/restore. Purge terminal quá retention theo lô, trừ
  dead-letter (enqueue job mới cũng tự reap + purge trước trần store);
  dead-letter vẫn tính vào trần store. Event là allowlist đóng
  (loại event/ID job/ordinal/mã thất bại/thời điểm, `Debug` che ID), lỗi
  không echo đầu vào, `Debug` của request/payload/claim/snapshot/event/error
  không chứa sentinel/khoá/tham chiếu/biên nhận. Dữ liệu test là dữ liệu giả.

## Phạm vi đã làm — lát S11c WebSocket invalidation hint

- **Chỉ hint, không nội dung**: `WebSocketChannelService` qua `&mut self`,
  không mở socket, không Reverb/framework, không JSON, không dependency mới.
  Khung ra đóng `OutboundFrame` trường riêng tư gồm version 1, sequence theo
  connection từ 1, `EventKind`, space slug tuỳ chọn, epoch/policy/lease hiệu
  lực, thời điểm và `ReasonCode`; không `String` tự do/`Vec`/`Map`/payload/
  plaintext (doctest `compile_fail`). `encode_frame` canonical big-endian có
  golden vector, dài nhất 109 byte với slug 64 byte, dưới trần 256. Client
  nhận hint rồi đọc lại trạng thái qua API đã xác thực; audit ring trong bộ
  nhớ chỉ giữ kind/sequence/time/count và `Debug` che ID/space/account.
- **Binding phía server, frame client đóng**: adapter giữ
  `ConnectionHandle` biên nhận riêng tư theo socket và **không nhận
  `connection_id`/tên kênh từ client**. `ClientFrame` chỉ có
  `Subscribe { space: SpaceRef }`, `Unsubscribe { subscription_id }`, `Ping`;
  không account/session/device/connection/channel/event/payload.
  `SpaceRef`/`CredentialRef` là slug chặt, từ chối email/tên kênh
  `private-`/`presence-`/`channel-`/placeholder. Một connection gắn đúng một
  device session trong `BindingSnapshot`; snapshot/grant trường riêng tư,
  constructor `pub(crate)`, biên nhận/cursor không giả mạo được ngoài crate
  (doctest `compile_fail`). Connection/subscription ID 16 byte ngẫu nhiên,
  toàn 0/trùng rút lại trần 64, `Debug` che.
- **Authority đúng số lần**: `ChannelAuthority` có
  `authenticate`/`authorize_space`/`revalidate`/`revalidate_space`.
  Malformed không gọi authority; thao tác hợp lệ tương ứng gọi đúng một lần
  (connect rate/cap kiểm sau authenticate; subscribe rate/cap kiểm sau
  authorize), ngoại lệ thứ tự: subscribe khi revalidate đã quá hạn gọi
  `revalidate` (+ `revalidate_space` từng subscription hiện tại) **trước**
  `authorize_space`, bị từ chối thì authorize không chạy trên binding cũ.
  Connect kiểm session expiry đúng mốc là hết, epoch/policy fence, trần
  tổng/account/device/session và hạn `min(session_expiry, now + TTL)`.
  Subscribe chỉ nhận grant đúng binding + space + hạn grant/lease +
  epoch/policy fence; subscribe trùng reauthorize đúng một lần, cập nhật
  nếu được cấp lại, đóng subscription nếu bị từ chối/không khả dụng/không
  khớp; subscribe trùng chạm rate limit không áp grant tươi vừa authorize
  và không giữ grant/lease cũ đã hết hạn (đóng terminal hết hạn), grant cũ
  còn hạn mới giữ nguyên. Unsubscribe ID của connection khác/không tồn tại
  cùng lỗi generic, không đóng của nạn nhân. Ping cách tối thiểu 1 giây,
  ping too-soon bị rate-limit **trước** revalidate (không gọi authority,
  không kích hoạt revalidate lệch rate), không kéo dài
  session/lease/grant/connection expiry.
- **Revalidate fail-closed**: tick/ping/poll/subscribe khi tới chu kỳ 60
  giây (subscribe: trước authorize) đặt trạng
  thái `Revalidating` trước trait, revalidate binding rồi từng space.
  Authority từ chối/không khả dụng, snapshot khác identity, epoch/policy lùi
  hoặc session hết hạn đều đóng connection; grant space bị từ chối/không khớp
  chỉ đóng subscription. Panic connect không tạo connection; panic
  revalidate/authorize trùng chuyển Closing/đóng subscription rồi panic lan
  ra, không giao hint đang chờ. Đồng hồ đọc đúng một lần mỗi thao tác công
  khai, âm bị từ chối, high-water không lùi, cộng thời gian checked.
- **Thu hồi có fence trước thông báo**: API phía server
  `revoke_session`/`supersede_session`/`revoke_device`/`revoke_account`/
  `revoke_credential` đóng connection đúng đích;
  `revoke_space`/`expire_space`/`lock_space`/`delete_space`/`expire_lease`
  chỉ đóng subscription đúng space/lease; `shutdown` đóng mọi connection.
  Fence epoch/policy/lease ghi trước fanout, mọi đích chuyển `Closing` và
  hàng đợi bị chiếm bởi đúng một terminal; sau Closing không event/client
  frame khác, grace 30 giây rồi tick reap dù adapter bỏ `CloseDirective`.
  Hợp đồng epoch/policy: giá trị thu hồi là giá trị **sau xoay**;
  binding/grant **bằng** fence được coi là tươi và được nhận, chỉ nhỏ hơn
  fence mới stale/bị đóng — caller phải tăng epoch khi thu hồi identity
  cũ. Fence hợp nhất **componentwise-max** epoch và policy: một thành phần
  tiến còn thành phần kia lùi vẫn `Recorded` và giữ max của cả hai (lệch
  hai chiều đều không hạ fence), không thành phần nào tiến thì
  `StaleRejected`, đúng bằng cả hai + cùng kind là `AlreadyRecorded`
  không sequence/terminal hai. Sự kiện cũ/trùng bị stale/dedupe, lease
  renewed sau thu hồi không hồi sinh subscription đã đóng — chỉ subscribe
  grant tươi bằng/vượt fence mới tạo subscription ID mới. Tick đóng
  connection hết hạn/idle 120 giây và subscription hết grant/lease;
  publish sự kiện space cũng expire đích đã hết lease/grant **trước**
  (đóng terminal hết hạn, không gia hạn/giao hint cho đích đó) nên lease
  renewed sau mốc hết hạn không hồi sinh subscription dù tick chưa chạy.
- **Publish nonterminal đúng đích**: `publish` chỉ nhận policy/epoch/lease
  expiring/lease renewed/co-online/resync đóng, không nhận revoke/payload.
  Sự kiện space (lease expiring/renewed/co-online) expire subscription
  đích đã hết lease/grant trước khi xét fence/dedupe/giao hint.
  Co-online có **fence epoch riêng theo space** (không dùng chung fence
  space/lease, không so `event_epoch` presence với epoch fence
  space/lease, không chặn grant/resubscribe): epoch nhỏ hơn hoặc bằng
  epoch co-online đã ghi bị `StaleRejected`, kể cả sự kiện cũ tới muộn
  sau khi khung mới hơn đã giao; fence không ghi được vì trần đầy toàn
  fence trả `FenceNotRecorded` và không publish.
  Policy/epoch cũ hơn binding/fence bị stale, sự kiện trùng dedupe, hint
  cùng kind/space đang chờ được coalesce — trừ khi có terminal space
  chắn sau khung ứng viên (terminal cùng space với hint theo space; mọi
  terminal space với hint toàn cục `space=None`, gồm `ResyncRequired`
  từ `request_resync`/gap backpressure và policy/epoch): khi đó không
  coalesce xuyên terminal mà enqueue khung mới ở cuối hàng đợi sau
  terminal với sequence mới (hint/resync của subscription mới không
  giao trước terminal đóng subscription cũ; hàng đợi đầy thì gap và
  resync backpressure cũng vào sau terminal khi poll giải phóng chỗ).
  Fence/dedupe không ghi được vì
  trần đầy toàn fence trả `FenceNotRecorded`/`DedupeNotRecorded` và không
  publish/mutate binding/grant (không bỏ dedupe im lặng rồi publish như đã
  ghi); fence + dedupe của một publish giữ chỗ nguyên tử theo trần, không
  evict một phần rồi mới fail. Hàng đợi đầy ghi gap; poll giao
  destructive theo batch trần rồi chèn `ResyncRequired` sequence mới cho
  backpressure. Sequence checked, `u64::MAX` giữ riêng cho terminal duy nhất
  khi cạn sequence.
- **Reconnect không replay**: connect/reconnect luôn auth lại, khung đầu
  sequence 1 là `ResyncRequired` kèm epoch/policy; subscription cũ không tự
  hồi sinh, phải subscribe lại. `ResumeCursor` mờ dùng một lần gắn
  account/device/credential/instance/sequence đã giao, chỉ chứng minh gap;
  cursor của binding khác, đã dùng, hết hạn hoặc restart service bị generic.
  Thu hồi khi offline ghi fence nên reconnect binding cũ bị từ chối dù
  authority trả Ok, kể cả sau tick cleanup dedupe/tombstone hết hạn mà
  fence chưa hết; binding tươi bằng/vượt fence (sau xoay) mới vào được.
- **Cấu hình/trần/rate**: mặc định hard cap tổng 4096, account 32, device 8,
  session 2, subscription/connection 16, queue 64 (tối thiểu 2: queue
  < 2 bị cấu hình từ chối vì không chứa được `ResyncRequired` + terminal
  space, tránh nuốt terminal không resync), poll batch 32, audit 1024,
  tombstone/fence/dedupe 10000, TTL 900 giây, revalidate 60 giây, idle 120
  giây, grace 30 giây, connect rate 600/60 giây/account sau auth, subscribe
  rate 60/60 giây/connection, ping cách 1 giây. Chạm trần
  connection/subscription từ chối mới, không evict connection/subscription
  đang sống. Riêng trần tombstone/fence/dedupe có ưu tiên ghi phía server
  **fence > dedupe > tombstone**: fence/dedupe đầy thì dọn hết hạn trước,
  rồi evict dedupe cũ nhất, rồi tombstone cũ nhất để lấy chỗ, **không bao
  giờ evict fence còn hạn** và không báo `Recorded` khi không ghi được —
  đầy toàn fence thì `FenceNotRecorded` (đích đang sống vẫn đóng, caller
  retry sau cleanup/ghi store bền) hoặc `DedupeNotRecorded` (không
  publish/mutate). Cập nhật fence đã có tại chỗ không tốn slot. Connect/
  disconnect phía client không evict: connect đầy trần bị từ chối tới
  cleanup, tombstone disconnect đầy bị bỏ và cursor thành generic invalid
  fail-closed. Tick dọn tombstone/fence/dedupe/rate hết hạn và audit quá
  trần. Lỗi nội bộ phân biệt cho test/vận hành,
  adapter phải gộp mọi lỗi thành `channel_unavailable`. Dữ liệu test là dữ
  liệu giả.

## Giới hạn — chưa chứng minh được ở lát này (chặn production)

- **Chưa có rate limit/cooldown**: trần 5 lần thử **một mình là vô nghĩa** —
  xin challenge mới ngay lập tức là có thêm 5 lần đoán, lặp vô hạn (PoC
  `security_poc_unlimited_reissue_...` giữ nguyên khẳng định này). Kèm theo
  DoS supersede: ai gọi được tạo challenge cho tài khoản nạn nhân cũng vô
  hiệu mã hợp lệ của nạn nhân (và dồn email nếu lớp gọi gửi mã). Production
  cần trần tích luỹ theo tài khoản **và** IP, cooldown giữa các lần gửi lại,
  trần tổng số lần đoán theo cửa sổ thời gian (§4.4) — **thông số do Lead/PO
  chốt riêng**, lát này không tự đặt.
- **Phiên là bearer vô hạn**: token không hết hạn, không thu hồi, không gắn
  thiết bị, đăng nhập mới không vô hiệu phiên cũ (PoC
  `security_poc_session_token_never_expires_...` giữ nguyên). Token lộ là
  dùng được mãi ở máy khác. Lớp gọi **phải cưỡng chế** hệ quả
  `trusted_device = false`: phiên OTP này một mình không cấp khoá két, không
  cho thao tác nhạy cảm/phá hủy (AC-02, §4.4) — server kiểm tra, không chỉ
  ứng dụng. Hạn token/thu hồi/gắn khoá thiết bị P-256/ký yêu cầu là lát
  phiên production (TM-004), thông số chốt riêng.
- **Chỉ mục đích đăng nhập, chưa có `purpose`**: challenge không gắn mục đích
  (đăng nhập/đổi email/step-up), thiết bị, IP hay ngữ cảnh phiên. Không được
  tái dùng lát này cho mục đích khác khi chưa thiết kế gắn purpose vào ngữ
  cảnh thẻ và chính sách riêng cho từng mục đích.
- **Store phình không trần**: supersede đã O(1) nhờ chỉ mục, nhưng challenge/
  phiên hết hạn không bao giờ bị dọn và không có trần số bản ghi (PoC
  `security_poc_store_grows_unbounded_...` giữ nguyên phần này); chỉ mục theo
  tài khoản cũng tăng theo số tài khoản. Cần dọn hết hạn + trần + rate limit
  ở lát lưu trữ backend. Tính nguyên tử mới ở mô hình **một tiến trình**
  (`&mut self`); nhiều tiến trình/CSDL thật cần cập nhật có điều kiện
  `consumed = false AND attempts < 5` trong cùng giao dịch với tạo phiên —
  chưa chứng minh.
- **Trait tiêm vào yếu**: `Tagger`/`RandomSource`/`Clock` không bị niêm
  phong; implementation hằng số vẫn biên dịch và cho mọi mã/token qua (PoC
  `security_poc_constant_tagger_...` giữ nguyên). Chỉ implementation
  **ADR-0006 đã duyệt** mới được tiêm vào dịch vụ thật: HMAC bằng khoá bí mật
  phía server qua thư viện được duyệt, khoá tách theo môi trường, có
  key-version để xoay khoá; CSPRNG hệ điều hành có kiểm tra sức khoẻ; đồng hồ
  server đáng tin (spike S10 — đồng hồ lùi kéo dài tuổi challenge). Spike
  không tự cài đặt mật mã (security-rules §1); fake trong test không phải
  HMAC, tuyệt đối không dùng ngoài test. So sánh thời gian hằng ở đây là vòng
  XOR trên thẻ 32 byte; sản phẩm dùng `subtle::ConstantTimeEq` hoặc tương
  đương đã duyệt (§1.5) và đo lại thời gian đầu-cuối ở lớp API (kể cả độ dài
  ngữ cảnh thẻ giả so với thật). Zeroize là best-effort; sản phẩm dùng
  `secrecy`/`Zeroizing` (§2).
- **S11a chưa có WebAuthn thật**: claims là dữ liệu đã phân tích do lớp gọi
  trình ra; chưa phân tích CBOR/attestation/authenticatorData/clientDataJSON
  gốc, chưa kiểm attestation statement, rpIdHash, flags gốc hay chữ ký P-256
  thật. Verifier hằng `Ok` vẫn qua được khi claims khớp trạng thái (PoC
  `security_poc_constant_verifier_...` cả hai module) — chỉ implementation
  WebAuthn/P-256 đã duyệt (ADR-0006) mới được tiêm vào dịch vụ thật, và lớp gọi
  sản phẩm phải phân tích từ byte gốc, không tin claims client tự khai. Tương tự
  tagger hằng làm token sai qua được (PoC trong `device`).
- **S11a store một tiến trình, hai store ceremony riêng** (passkey/thiết bị):
  trình ceremony chéo store bị từ chối như không tồn tại. Hai instance
  passkey cùng registry chia sẻ ever-registered/epoch/credential ID/khoá
  canonical/trần qua registry, nhưng bản ghi token Initial, credential
  (khoá/counter/cờ), ceremony vẫn cục bộ từng instance: token cấp ở
  instance này không dùng được ở instance kia, credential đăng ký ở
  instance này không xác thực/thu hồi đơn lẻ được ở instance kia (hướng
  fail-closed, nhưng chưa phải một store). Sản phẩm cần một CSDL nguyên tử
  cho đốt ceremony + cập nhật counter + lưu credential/thiết bị/phiên/
  nonce/token Initial (epoch + hạn cứng + ever-registered trong cùng giao
  dịch) và thu hồi chéo passkey↔phiên; chưa chứng minh đa tiến trình. Store phình không trần (tombstone ceremony/credential/thiết bị/
  phiên/nonce, challenge đã thấy) và farming ceremony usernameless tích lũy
  không supersede (PoC `security_poc_usernameless_ceremony_farming_...`,
  `security_poc_store_grows_unbounded_...`) — cần rate limit theo tài khoản+IP,
  trần store và dọn hết hạn.
- **S11a chính sách còn treo**: UV=true bắt buộc cấp bằng chứng là giả định chờ
  PO; BE bất biến + BS⇒BE đã cưỡng chế nhưng passkey đồng bộ có được tin như
  khoá phần cứng không vẫn chưa chốt; promotion thiết bị (FR-02) chưa chốt
  ai/điều kiện nào được promote; counter clone chỉ tăng anomaly, chưa chốt
  ngưỡng khóa/thu hồi và đường thoát khi credential kẹt ở `MAX`; TTL/refresh/
  thu hồi phiên và hạn bằng chứng passkey (spike tự đặt 5 phút) cần Lead/PO
  chốt; token tạo tài khoản một lần do tầng trên cấp — spike không kiểm chứng
  được người gọi `issue_initial_registration_token` (production không được lộ
  hàm này ra API chưa xác thực) và **khôi phục sau thu hồi toàn bộ credential
  là luồng riêng chờ PO**, chưa có trong lát này. Trần credential/thiết bị/
  phiên mỗi tài khoản (16/16/32), body ký tối đa 1MiB và trần nonce pending 32
  là hằng spike. Chuẩn hoá khoá mới ở mức byte canonical giả định (bỏ byte 0
  hai đầu): parse P-256 thật (nén/không nén/SPKI/COSE, điểm trên đường cong)
  và Public Suffix List thật cho rp_id là cổng production; danh sách public
  suffix trong spike chỉ là danh sách nhỏ phổ biến.
- **S11b một tiến trình, hai instance không chia sẻ store claim trùng**:
  tính nguyên tử mới ở mô hình `&mut self`; hai `QueueService` độc lập cùng
  enqueue một khoá idempotency sẽ cùng claim cùng `execution_key` và cùng
  checkpoint được (PoC `security_poc_two_instances_without_shared_store_...`
  giữ nguyên khẳng định). Production cần một CSDL nguyên tử duy nhất
  (PostgreSQL theo ADR-0004): claim/checkpoint/fencing bằng cập nhật có điều
  kiện trong một giao dịch, chỉ mục theo `(status, available_at, created_seq)`
  và phạm vi idempotency, không quét toàn store như spike (claim/reap/đếm
  trần theo tài khoản hiện O(n) trên trần 10000 job). Snapshot trong bộ nhớ
  chỉ mô phỏng lưu bền/restart, chưa phải định dạng lưu trữ thật, chưa có
  migration cấu hình/version snapshot ngoài kiểm tra fail-closed; snapshot
  `Clone` được nên restore hai bản clone là fork hai nhánh sống song song
  cùng claim cùng `execution_key` — production phải cưỡng chế snapshot/bản
  ghi queue dùng một lần bằng CAS/version trong CSDL nguyên tử, không để
  hai nhánh cùng checkpoint.
- **S11b effectively-once phụ thuộc downstream**: queue chỉ hứa
  at-least-once. Downstream không dedupe theo `execution_key` (hoặc hiệu ứng
  không idempotent theo khoá đó) sẽ nhân đôi hiệu ứng khi replay sau crash
  trước ack (PoC `security_poc_non_idempotent_downstream_...` giữ nguyên).
  Từng handler production phải chứng minh dedupe/idempotency theo
  `execution_key`, kiểm `subject_epoch`/`policy_version` trước hiệu ứng, và
  xử lý cancel hợp tác (hiệu ứng đã gây trước cancel không tự hoàn tác).
  Chưa có xác thực worker: biên nhận claim là bearer trong tiến trình,
  production phải gắn danh tính worker đã xác thực + quyền theo kind/version
  và không để client tự enqueue/signal/cancel job của tài khoản khác (lát này
  chỉ cưỡng chế phạm vi tài khoản trong logic, chưa có lớp API/auth).
- **S11b thông số và vận hành còn treo**: lease/attempts/backoff/trần
  store/in-flight/rate/retention/delay/sleep là mặc định spike chờ Lead/PO
  chốt theo tải thật, gồm **trần tổng heartbeat/tổng thời gian lease** cho
  một lần giao (hiện không có: worker heartbeat mãi giữ job vô hạn khi job
  không có deadline, chặn phase và chiếm suất in-flight); dead-letter
  không purge nên flood dead-letter sẽ lấp
  trần store và chặn enqueue mới (PoC `security_poc_deadletter_flood_...`:
  hành vi fail-closed có chủ đích, nhưng production cần quy trình điều
  tra/xử lý dead-letter, cảnh báo và chính sách lưu trữ dài hạn thay vì để
  store đầy). Event trong bộ nhớ có trần và bỏ event cũ nhất khi đầy, không
  phải audit/outbox bền. Rate limit mới ở enqueue (cửa sổ cố định theo tài
  khoản + toàn cục), chưa có rate theo IP/worker cho claim/signal/cancel,
  chưa đo timing đầu-cuối lớp API.
- **S11c chưa có vận chuyển thật**: chưa socket/TLS/origin/CSWSH/subprotocol,
  chưa Reverb/Laravel, chưa Redis/pub-sub, chưa write timeout/slow-consumer
  ở adapter, chưa đo timing đầu-cuối. `CredentialRef` chỉ là tham chiếu slug
  phía server cho handshake đã xác thực; production adapter phải tự kiểm
  cookie/token/chữ ký thiết bị và không để client tự chọn tham chiếu/binding.
  Snapshot constructor `pub(crate)` nghĩa là authority implementation phải nằm
  trong biên tin cậy của crate/server; tích hợp authority ngoài crate cần
  thiết kế constructor niêm phong riêng, không mở public cho client giả mạo.
- **S11c authority hằng Ok và hai instance không chia sẻ store**: authority
  hằng `Ok` vẫn cấp binding/grant (PoC
  `security_poc_constant_authority_ok_...` giữ nguyên), hai
  `WebSocketChannelService` độc lập không thấy thu hồi/fence của nhau (PoC
  `security_poc_two_instances_without_shared_store_...` giữ nguyên), adapter
  bỏ `CloseDirective` thì socket thật vẫn mở ở lớp vận chuyển dù service đã
  Closing/reap (PoC `security_poc_adapter_ignoring_close_directive_...` giữ
  nguyên). Production cần authority đọc store phiên/thiết bị/space nguyên tử,
  một store/fence/pub-sub dùng chung đa tiến trình và adapter bắt buộc đóng
  socket, có timeout ghi và giới hạn bộ đệm phía socket.
- **S11c fence/tombstone/cursor/audit chỉ trong bộ nhớ**: fence/tombstone/
  dedupe giữ theo TTL connection 900 giây rồi tick dọn; sau đó authority phải
  tự từ chối binding/grant cũ, nếu authority stale thì thu hồi offline có thể
  bị quên. Khi trần đầy, dedupe/tombstone cũ nhất bị evict sớm để nhường
  fence/dedupe mới (sự kiện dedupe đã evict có thể publish lại thành hint
  trùng/coalesce, cursor của tombstone đã evict thành generic invalid);
  đầy toàn fence thì fence/dedupe mới báo không-ghi-được và caller phải
  retry sau cleanup — production cần store fence bền thay vì trần bộ nhớ. Cursor chưa có mã hoá wire/xác thực HMAC hay CAS dùng một lần
  trong store; restart làm cursor cũ invalid theo hướng fail-closed nhưng
  hàng đợi hint trong bộ nhớ cũng mất và client phải resync. Audit ring bỏ
  bản ghi cũ nhất khi đầy, không phải audit/outbox bền. Revalidate 60 giây
  nghĩa là thay đổi chỉ authority biết có thể chậm tới chu kỳ này nếu server
  không gọi API revoke/publish chủ động. Co-online chỉ gửi trạng thái đóng
  không danh tính/count, nhưng timing presence vẫn cần chính sách riêng.
  Thông số trần/rate/TTL/idle/grace là mặc định spike chờ Lead/PO chốt theo
  tải thật; rate hiện theo account/connection sau authority, chưa có rate
  IP/handshake trước auth để chống flood authority.
- Mốc hết hạn challenge tính từ lúc bắt đầu `issue_challenge`; entropy rút
  mã/ID chậm bất thường làm TTL hiệu dụng ngắn lại (hướng an toàn) nhưng có
  thể trả challenge gần/sau hạn — ngữ nghĩa mốc phát hành chốt ở lát backend.

## Cổng chặn production

Không mục nào dưới đây được bỏ qua khi đưa logic này vào dịch vụ thật; mỗi
mục có chủ sở hữu và lát xử lý, Security Reviewer nghiệm thu lại bằng PoC
tương ứng (đảo kỳ vọng khi sửa, không xoá test).

| Mục hoãn | Chủ sở hữu | Lát xử lý |
|---|---|---|
| Rate limit/cooldown/trần tích luỹ tài khoản+IP, chống DoS supersede + dồn email (thông số Lead/PO chốt) | Lead/PO chốt số, Dev backend | Lát backend auth production, trước khi mở endpoint OTP |
| Hạn/thu hồi phiên, gắn khoá thiết bị, vô hiệu phiên cũ, cưỡng chế `trusted_device=false` phía server | Lead/PO chốt số, Dev backend | Lát phiên production (TM-004, §4.4) |
| Gắn `purpose`/ngữ cảnh vào challenge, chính sách từng mục đích | Lead (thiết kế), Dev backend | Trước khi dùng OTP ngoài đăng nhập |
| Dọn hết hạn, trần store, giao dịch CSDL đa tiến trình | Dev backend | Lát lưu trữ backend production |
| Implementation Tagger/Random/Clock đã duyệt, key-version/môi trường, `subtle`, `secrecy` | ADR-0006/G2, Dev backend | Lát mật mã production |
| Ánh xạ lỗi nội bộ → thông báo chung (§13), đo thời gian đầu-cuối API | Dev API, Security Reviewer đo lại | Lát API chưa xác thực |
| WebAuthn/attestation/P-256 thật: phân tích CBOR/authenticatorData/clientDataJSON gốc, kiểm attestation + chữ ký, thư viện đã duyệt ADR-0006 | ADR-0006/G2, Dev backend, Security Reviewer nghiệm thu | Lát mật mã production, trước khi mở endpoint passkey/thiết bị |
| CSDL nguyên tử một store cho ceremony/credential/thiết bị/phiên/nonce/token Initial, giao dịch đốt ceremony + counter + ever-registered/epoch token/hạn cứng token + thu hồi chéo passkey↔phiên, đa tiến trình (registry bộ nhớ hiện chỉ mô phỏng; store token/credential/ceremony còn cục bộ từng instance) | Dev backend | Lát lưu trữ backend production |
| Rate limit passkey/thiết bị theo tài khoản+IP, chống farming usernameless + DoS supersede ceremony (thông số Lead/PO chốt) | Lead/PO chốt số, Dev backend | Lát backend auth production |
| TTL/refresh/thu hồi phiên gắn thiết bị, hạn bằng chứng passkey, UV bắt buộc hay không (giả định spike chờ PO) | Lead/PO chốt, Dev backend | Lát phiên production (TM-004, §4.4) |
| Promotion thiết bị FR-02: ai/điều kiện được nâng trusted, step-up, audit | PO/Lead chốt chính sách, Dev backend | Trước khi bật trusted cho thao tác nhạy cảm |
| Chính sách counter-clone (ngưỡng anomaly, khóa/thu hồi, đường thoát credential kẹt ở MAX) và mức tin cậy BE/BS/passkey đồng bộ | Lead/PO chốt, Security Reviewer | Lát chính sách credential production |
| Luồng khôi phục sau thu hồi toàn bộ credential (không tự mở Initial) + xác thực người gọi cấp token tạo tài khoản một lần, không lộ ra API chưa xác thực | PO/Lead chốt luồng, Dev backend | Trước khi mở đăng ký/khôi phục production |
| Parse/chuẩn hoá khoá P-256 thật (nén/không nén/SPKI/COSE, điểm trên đường cong) thay canonical byte giả định; Public Suffix List thật cho rp_id thay danh sách nhỏ | ADR-0006/G2, Dev backend, Security Reviewer | Lát mật mã production |
| Thông số trần credential/thiết bị/phiên mỗi tài khoản (hằng spike 16/16/32) | Lead/PO chốt số, Dev backend | Lát backend auth production |
| Dọn store S11a (tombstone/challenge đã thấy), trần bản ghi, chống store phình/farming (PoC giữ nguyên) | Dev backend | Lát lưu trữ backend production |
| Ánh xạ lỗi nội bộ S11a → thông báo chung (§13), đo timing đầu-cuối gồm bản ghi giả/verifier | Dev API, Security Reviewer đo lại | Lát API chưa xác thực |
| CSDL nguyên tử một store cho queue/workflow (PostgreSQL ADR-0004): claim/checkpoint/fencing/idempotency/rate trong một giao dịch, chỉ mục FIFO + phạm vi idempotency thay quét O(n), đa tiến trình/worker, định dạng lưu bền + migration snapshot/cấu hình, snapshot/bản ghi dùng một lần bằng CAS/version chống clone-fork hai nhánh (hai instance không chia sẻ store claim trùng — PoC giữ nguyên) | Dev backend, Security Reviewer nghiệm thu | Lát lưu trữ backend production, trước khi chạy worker thật |
| Dedupe/idempotency downstream theo `execution_key` cho từng handler, kiểm `subject_epoch`/`policy_version` trước hiệu ứng, cancel hợp tác (downstream không idempotent nhân đôi hiệu ứng — PoC giữ nguyên) | Lead (thiết kế handler), Dev backend, Security Reviewer | Trước khi bật từng loại job production |
| Xác thực worker + quyền enqueue/claim/signal/cancel theo tài khoản/kind/version ở lớp API, rate limit claim/signal/cancel theo IP/worker, ánh xạ lỗi queue → thông báo chung + đo timing | Dev API/backend, Security Reviewer đo lại | Lát API/worker production |
| Thông số queue production: lease/attempts/backoff/trần store/in-flight/rate/retention/delay/sleep/deadline + trần tổng heartbeat/tổng thời gian lease một lần giao (hiện không có trần tổng; mặc định spike), quy trình điều tra/xử lý dead-letter + cảnh báo + lưu trữ dài hạn (dead-letter không purge làm đầy store — PoC giữ nguyên), audit/outbox bền thay event bộ nhớ có trần | Lead/PO chốt số, Dev backend/vận hành | Lát backend queue production, đo tải ở G3 |
| Lease queue bền qua restart trong CSDL nguyên tử: lần giao bị bỏ rơi khi crash-restart trước hết lease phải tính attempt hoặc có trần delivery riêng, không replay vô hạn ngoài max_attempts (PoC restore replay giữ nguyên) | Dev backend, Security Reviewer | Lát lưu trữ backend production |
| `execution_key` suy ra thẻ HMAC độ dài cố định bằng khoá đã duyệt ADR-0006 thay canonical plaintext chứa account/subject/object/token ref + idempotency key ở kho dedupe downstream (PoC giữ nguyên) | ADR-0006/G2, Dev backend | Lát mật mã production, trước khi downstream lưu khoá |
| JobId không bao giờ tái dùng và/hoặc biên nhận claim bind fingerprint/execution_key/version/phase, chống zombie receipt checkpoint incarnation mới sau purge (PoC giữ nguyên) | Dev backend, Security Reviewer | Lát lưu trữ backend production |
| Adapter WebSocket/Reverb production: TLS/origin/CSWSH/subprotocol, handshake gắn cookie/token/chữ ký thiết bị không tin `CredentialRef`/space client tự khai, đóng socket theo `CloseDirective`, write timeout/slow-consumer/bộ đệm socket, ánh xạ mọi lỗi thành `channel_unavailable` + đo timing | Lead (thiết kế), Dev backend/API, Security Reviewer nghiệm thu | Lát tích hợp WebSocket production, trước khi mở kênh thật |
| Authority S11c production trong biên tin cậy server đọc store phiên/thiết bị/credential/space/lease nguyên tử; constructor snapshot niêm phong cho tích hợp ngoài crate mà client không giả mạo được; authority hằng Ok bị cấm (PoC giữ nguyên) | Lead/Dev backend, Security Reviewer | Lát backend auth/space production |
| Store/fence/pub-sub S11c dùng chung đa tiến trình (PostgreSQL/Redis theo ADR), thu hồi chéo instance, fence/tombstone bền hơn TTL bộ nhớ, cursor wire có xác thực + dùng một lần bằng CAS, audit/outbox bền thay ring bộ nhớ (hai instance không chia sẻ store — PoC giữ nguyên) | Dev backend, Security Reviewer nghiệm thu | Lát lưu trữ/pub-sub production, trước khi chạy nhiều máy |
| Thông số S11c production: trần connection/account/device/session/subscription/queue/batch/audit/tombstone, TTL/revalidate/idle/grace, connect/subscribe/ping rate gồm rate IP/handshake trước auth, chính sách co-online/presence và độ trễ revalidate tối đa | Lead/PO chốt số, Dev backend/vận hành | Lát backend WebSocket production, đo tải ở G3 |
| Tích hợp Laravel ↔ Rust (B-S4): vận chuyển ceremony/claims/token/nonce, đồng hồ + entropy phía server, biên dịch vụ ký | Lead (thiết kế), Dev backend | Lát tích hợp B-S4 |

## Chạy test

```sh
cargo fmt --package duovault-spike-s11
cargo clippy --package duovault-spike-s11 --all-targets -- -D warnings
cargo test --package duovault-spike-s11
```

213 test unit (55 OTP gồm 9 `security_poc_*`, 37 passkey, 31 device, 50 queue
gồm 3 cửa sổ crash với fake downstream ledger dedupe, incarnation sau purge
khác fingerprint khác `execution_key`, jitter panic ở fail/release/reap
không kẹt job, sleep xong trước deadline completed tại wake khi reap muộn,
snapshot bất biến khả thi, 12 `security_poc_*`
S11b kỳ vọng từ chối — zombie fencing, oracle chéo tài khoản, sentinel,
cancel fence, clock rollback, snapshot hỏng, version không hỗ trợ, signal
trùng, dead-letter flood, restore replay bỏ lease không tính attempt, execution_key chứa ref dạng rõ, zombie receipt incarnation tái dùng JobId — và 2 PoC giới hạn giữ nguyên khẳng định chặn
production: downstream không idempotent nhân đôi hiệu ứng, hai instance
không chia sẻ store cùng claim; 17 PoC Security S11a đã đảo kỳ vọng thành từ
chối, PoC hoãn giữ nguyên khẳng định chặn production; 40 websocket gồm
golden encode/audit/Debug, authority count, fanout thu hồi chọn lọc,
cleanup tick, fence trần đầy evict dedupe/tombstone + thu hồi offline qua
cleanup reconnect binding cũ bị từ chối/binding bằng fence được nhận,
fence/dedupe đầy toàn fence báo `FenceNotRecorded`/`DedupeNotRecorded`
không publish/mutate + giữ chỗ fence/dedupe nguyên tử, fence
componentwise-max lệch hai chiều, subscribe quá hạn revalidate trước
authorize + ping too-soon không revalidate, subscribe trùng rate-limit
đóng grant/lease hết hạn, 18 `security_poc_*` S11c kỳ vọng từ chối —
giả mạo
binding/channel/publish, malformed 0 authority/hợp lệ đúng 1, subscribe
trùng reauthorize bị từ chối + unsubscribe chéo generic, terminal đúng một
lần/không event sau Closing, stale epoch/policy/lease renewed sau thu hồi,
revalidate denied/unavailable/panic fail-closed, backpressure gap/resync +
terminal chiếm hàng đợi, cursor khác/restart/thu hồi offline không replay,
trần/rate/ping/idle/expiry không evict/không kéo hạn, fence trần đầy evict
dedupe/tombstone + fence/dedupe không ghi được khi đầy toàn fence, lease
renewed sau hết hạn lease/grant trước tick đóng terminal không hồi sinh,
co-online epoch stale (kể cả bằng epoch đã ghi) bị `StaleRejected` theo
fence riêng từng space, coalesce không xuyên terminal space
(co-online/lease renewed sau resubscribe enqueue khung mới sau terminal,
sự kiện tiếp coalesce vào khung sau terminal; `ResyncRequired`
`space=None` từ `request_resync` và gap backpressure cũng bị mọi
terminal space chắn, enqueue mới sau terminal), co-online không bị fence
epoch space không liên quan chặn, queue cap 1 bị cấu hình từ chối/queue 2 terminal
bị bỏ kèm resync — và 3 PoC giới hạn giữ
nguyên khẳng định chặn production: authority hằng Ok, hai instance không
chia sẻ store, adapter bỏ `CloseDirective`) + 18 doctest
`compile_fail` cho đóng gói trường/giả mạo/dùng lại bằng chứng/lật trusted/
đổi phiên OTP thành phiên thiết bị/payload queue đóng không nhét được
plaintext/frame client không khai connection/channel/event/payload,
snapshot/biên nhận/cursor websocket không giả mạo, khung ra không nhét
String/plaintext và `publish` không nhận revoke.
