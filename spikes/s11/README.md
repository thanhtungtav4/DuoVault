# Spike S11 — lát OTP + S11a passkey/chữ ký thiết bị (logic thuần)

Crate `duovault-spike-s11` kiểm chứng **logic trạng thái** cho spike S11
(Laravel Rust beta: OTP, passkey, workflow, queue, WebSocket — xem
`docs/spikes/README.md`). Module `otp` là lát OTP; module `passkey` +
`device` là lát **S11a** (passkey và chữ ký thiết bị). Các module `queue`,
`websocket` được để chỗ cho các phần sau và **chưa** được viết.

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
| Tích hợp Laravel ↔ Rust (B-S4): vận chuyển ceremony/claims/token/nonce, đồng hồ + entropy phía server, biên dịch vụ ký | Lead (thiết kế), Dev backend | Lát tích hợp B-S4 |

## Chạy test

```sh
cargo fmt --package duovault-spike-s11
cargo clippy --package duovault-spike-s11 --all-targets -- -D warnings
cargo test --package duovault-spike-s11
```

123 test unit (55 OTP gồm 9 `security_poc_*`, 37 passkey, 31 device; 17 PoC
Security S11a đã đảo kỳ vọng thành từ chối, PoC hoãn giữ nguyên khẳng định
chặn production) + 8 doctest
`compile_fail` cho đóng gói trường/giả mạo/dùng lại bằng chứng/lật trusted/
đổi phiên OTP thành phiên thiết bị.
