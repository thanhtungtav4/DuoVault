# Spike S11 — lát OTP (logic thuần)

Crate `duovault-spike-s11` kiểm chứng **logic trạng thái** của OTP cho spike S11
(Laravel Rust beta: OTP, passkey, workflow, queue, WebSocket — xem
`docs/spikes/README.md`). Phần này **chỉ** làm module `otp`; các module
`passkey`, `queue`, `websocket` được để chỗ cho các phần sau và **chưa** được viết.

Tham chiếu spec (`spec/spec-ung-dung-ket-anh-video.md`): **FR-01** (nhập email,
xác nhận OTP khi tạo tài khoản), **AC-02** (OTP đúng trên máy lạ không cấp
khoá), **§4.4** (giới hạn lạm dụng OTP/đăng nhập; phiên gắn khoá thiết bị, token
ngắn hạn; không lộ email tồn tại qua lỗi hay thời gian phản hồi), **§13** (OTP
sai/hết hạn ở API chưa xác thực chỉ trả thông báo chung).

## Phạm vi đã làm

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

## Chạy test

```sh
cargo fmt --package duovault-spike-s11
cargo clippy --package duovault-spike-s11 --all-targets -- -D warnings
cargo test --package duovault-spike-s11
```

55 test unit (gồm 9 `security_poc_*`: 5 đã đảo kỳ vọng an toàn sau vòng
Refactor, 4 giữ nguyên khẳng định hành vi hoãn/chặn production) + 3 doctest
`compile_fail` cho đóng gói trường.
