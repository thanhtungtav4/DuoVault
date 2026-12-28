# Design note: Schema đăng nhập email OTP (slice 0033)

- **Issue/Epic:** lát dọc đăng nhập OTP, PR 5a–5d gộp thành một migration
- **Tác giả:** Dev
- **Người duyệt:** Tech Lead; 2 người duyệt cho schema/xác thực, trong đó 1 người bảo mật (CONTRIBUTING §5)
- **Trạng thái:** Nháp
- **Liên quan:** ADR-0014 và design note “Lát dọc đăng nhập OTP” (nhánh `docs/auth-session-proposal`); [0012](postgres-schema-account-email-change.md), [0020](postgres-schema-account-lock.md), [0022](postgres-schema-account-otp-defence.md), [roles/grants](postgres-schema-roles-grants.md)

Chỉ dùng với dữ liệu giả. Không tick cổng nào, không nâng AC, không chốt mật mã (B-S3 ở G2).

## Vấn đề

Đăng nhập OTP cần bốn thứ CSDL chưa có: thẻ email, thẻ mã của mỗi lần xin mã, phiên đăng nhập, bộ đếm tần suất sống qua khởi động lại.

## Đề xuất

`backend/db/migrations/0033_email_otp_login.sql`: bốn bảng, một hàm trigger, theo mẫu gọn. Ràng buộc nằm ở kiểu, `CHECK`, `FOREIGN KEY`, `UNIQUE` và quyền theo cột.

| Bảng | Bảo đảm chính | Quyền của `duetvault_app` |
|---|---|---|
| `email_identities` | Thẻ 32 byte, không trùng; khóa thẻ chỉ có phiên bản 1 | `SELECT`, `INSERT` |
| `otp_login_requests` | Hàng thật trỏ đúng challenge của đúng tài khoản, mỗi challenge một hàng; hàng giả trống cả ba cột; sống 600 giây | `SELECT`, `INSERT`, `DELETE` |
| `account_auth_sessions` | Tối đa 5 phiên chưa thu hồi mỗi tài khoản; sống đúng 7 ngày; chỉ `otp_only`; đã thu hồi thì không sống lại | `SELECT`, `INSERT`, `DELETE`, `UPDATE (revoked_at, revoke_reason)` |
| `auth_rate_limits` | 5 trục đóng, số mốc không vượt trần (xin mã: email 5, thiết bị 5, IP 20; kiểm mã: thiết bị 20, IP 60) | `SELECT`, `INSERT`, `DELETE`, `UPDATE (hits, last_hit_at)` |

`duetvault_worker` và `PUBLIC` không có quyền nào. Trần 5 mã/giờ theo **tài khoản** đã do 0022 giữ nên không lặp lại ở đây.

Trigger `guard_account_auth_sessions` chỉ giữ điều ràng buộc không nói được: phiên mới phải cấp theo giờ CSDL và gắn đúng email hiện tại của tài khoản; phiên đã thu hồi không sửa được; chỉ xóa được phiên đã hết hạn.

### Khác bản thiết kế, và lý do

1. **Bỏ `consumed_at`.** 0022 đã giữ “mã còn dùng được không” dưới khóa hàng. Cờ thứ hai có thể lệch, lại cần quyền `UPDATE` và thêm trigger để không ai xóa cờ. Bỏ đi thì hàng yêu cầu bất biến. **App không được `SELECT … FOR UPDATE` bảng này** (thiếu quyền `UPDATE`); chỉ đọc thường.
2. **Thứ tự khóa.** Bản thiết kế khóa hàng yêu cầu trước, tài khoản sau, ngược với lúc xin mã. Giờ hàng yêu cầu không cần khóa.
3. **`email_identities` không có `account_id` là đúng, không phải thiếu.** Tài khoản tìm qua `account_email_changes.current_identity_id` (đã `UNIQUE`). Thêm cột sẽ có hai nơi cùng nói email hiện tại là gì.
4. **Khóa thẻ email ghim ở phiên bản 1.** Hai phiên bản khóa cho cùng một email ra hai thẻ khác nhau, nên `UNIQUE (phiên bản, thẻ)` không chặn được một email mở hai danh tính. Migration đưa khóa thứ hai vào phải giải bài này trước. Các bảng khác dùng giá trị ngẫu nhiên nên không bị.
5. **Trần 5 phiên bằng `slot` 1–5** và chỉ mục duy nhất trên phiên chưa thu hồi. Đếm bằng `count(*)` chỉ đúng khi mọi đường ghi đều nhớ khóa tài khoản; chỉ mục đúng ở mọi mức cô lập.
6. **`last_hit_at`** thêm vào bảng bộ đếm để tìm hàng chết bằng chỉ mục.
7. **Lý do thu hồi `expired`** để phiên hết hạn trả chỗ mà không phải xóa hàng; thời gian giữ (Q12) vẫn để mở.

### Câu lệnh app cần chạy

Thời gian luôn là `now := date_trunc('second', clock_timestamp())` của CSDL. Bản chạy được của các lệnh này nằm ở `tools/db/login_checks.py` (`login`, `hit`, `check_cleanup`).

**Đếm tần suất** (giao dịch riêng, commit trước). Mỗi trục một `INSERT … ON CONFLICT (axis, key_tag) DO UPDATE … WHERE <số mốc trong 1 giờ> < trần RETURNING`. Trục nào không trả hàng là chạm trần: `ROLLBACK` cả giao dịch, nên không trục nào bị tính. Thứ tự trục phải giống nhau ở mọi nơi: IP, thiết bị, email.

**Thứ tự khóa**, nối tiếp thứ tự đã ghi ở 0022:

1. `account_locks`, rồi `account_otp_defences` và ref của nó;
2. `account_email_changes` (trigger lấy khóa chia sẻ khi thêm phiên);
3. `otp_login_requests`, rồi `account_auth_sessions`;
4. audit, outbox, thông báo, sổ thao tác.

Xin mã phải ghi ref của 0022 trước hàng yêu cầu, vì có khóa ngoại. Sau khi khóa ở bước 1, đọc lại `current_identity_id`: email có thể đã đổi từ lúc tra thẻ.

**Tạo phiên**, trong cùng giao dịch với việc dùng mã:

1. Phiên của tài khoản đã quá hạn mà chưa thu hồi: đặt `revoked_at = now`, `revoke_reason = 'expired'`.
2. Tìm `slot` trống nhỏ nhất từ 1 đến 5.
3. Có chỗ thì `INSERT`. **Q13 (chủ dự án chốt 26/12/2026):** chỉ khi mã đúng, nếu vẫn đủ 5 phiên sống thì thu hồi phiên có `issued_at` sớm nhất (`session_id` nhỏ nhất khi trùng giờ) với lý do `session_limit`, rồi thêm phiên mới vào chỗ đó. Cả hai bước nằm trong giao dịch đã khóa tài khoản và ghi kết quả kiểm mã; lỗi câu lệnh hay DB rollback tại commit thì hoàn cả khối. Nếu mất phản hồi commit, kết quả chưa biết và không trả token ra ngoài. Mã sai, hết hạn hoặc chạm trần không được thu hồi phiên.

Lỗi `uq_account_auth_sessions_live_slot` nghĩa là có đường ghi quên khóa tài khoản; coi là lỗi, thử lại cả giao dịch.

**Đổi email** (lát sau): sửa `account_email_changes` trước, thu hồi phiên sau, trong cùng giao dịch. Làm ngược lại thì phiên của email cũ có thể lọt vào giữa.

**Dọn hàng.** Người chưa đăng nhập tạo được hàng, nên app phải dọn; worker không có quyền. Sau mỗi lần ghi, trong giao dịch riêng, xóa một lô nhỏ hàng chết (ví dụ 100), nhiều hơn số vừa thêm:

- `otp_login_requests` theo `expires_at`; `auth_rate_limits` theo `last_hit_at` quá 1 giờ; `account_auth_sessions` theo `expires_at`, khi Q12 cho phép.
- Phiên và bộ đếm: chọn lô bằng `FOR UPDATE SKIP LOCKED`. Yêu cầu: chỉ chạy khi `pg_try_advisory_xact_lock(33, 1)` trả đúng, để hai lượt dọn không khóa chéo nhau.

**Lát kho dọn OTP.** `PgStore::cleanup_expired_otp_login_requests` dùng một giao dịch READ COMMITTED riêng, cùng advisory lock (33, 1) với dọn bộ đếm; không đợi khóa nếu lượt khác đang giữ. Lấy một mốc đồng hồ CSDL, xóa tối đa 100 request hết hạn theo thứ tự `expires_at, request_tag`, chia hai lô tối đa 50 decoy và 50 bound để không chen hết chỗ của nhau. Không sửa quyền của bảng request bất biến (SELECT/INSERT/DELETE, không UPDATE). Decoy không có tham chiếu tài khoản; bound chỉ xem và khóa head defence đã tồn tại bằng FOR UPDATE SKIP LOCKED, rồi dùng câu lệnh READ COMMITTED mới dưới khóa kiểm lại không có lượt in-flight gắn đúng challenge ở cả năm mục đích trước khi xóa request. Không cấp thêm quyền app hay quyền dọn cho worker; không lấy row lock bằng SELECT trên request. Plain snapshot “không in-flight” không đủ vì Tx1 có thể đang commit admission; giữ lại khi head thiếu/đang bị khóa hoặc attempt còn in-flight. Writer sau khóa mới lấy giờ server nên không mở admission mới cho challenge đã hết hạn. Không xóa defence, reference, audit, phiên hay trả lại bộ đếm. Request bound đang lưu cho attempt bỏ dở vẫn cần observe/complete hết hạn theo luồng sẵn có trước khi đủ điều kiện dọn; không khẳng định tồn tối đa mọi hàng khi account không còn hoạt động hoặc có dữ liệu bất thường. Dọn rate-limit và dọn request là thao tác kho độc lập, chưa nối lịch/service chạy sau mỗi ghi ở lát này; cần đo timing và chọn orchestration không ảnh hưởng lời đáp OTP. Q12 giữ phiên vẫn chưa chốt.

Khi mọi lượt dọn được nối đầy đủ, mục tiêu số hàng đi theo lưu lượng gần nhất; batch cap/khóa chỉ là điều kiện cần, không tự chứng minh tồn tối đa. Mỗi IP tạo được nhiều nhất 20 hàng yêu cầu và khoảng 100 hàng bộ đếm mỗi giờ. Dev OTP hiện chỉ nhận IPv4 (kể cả IPv4-mapped); rate-limit đọc phiên/đăng xuất dùng IPv6 /64 theo quyết định riêng. Lát dọn này không thay chính sách Q10.

## Bảo mật và riêng tư

- CSDL không có email, mã, token, `installation_id` hay IP; chỉ có thẻ HMAC, khóa nằm ngoài CSDL. Mã 6 số dễ dò nếu lộ cả thẻ lẫn khóa. `code_tag` phải gồm cả giá trị `login_request`, để hai mã giống nhau không ra cùng thẻ.
- `created_at` và `hits` cho biết khi nào một thẻ hoạt động. Hàng giả phân biệt được với hàng thật khi đọc thẳng CSDL.
- `device_id` là ID mới do server cấp, mỗi phiên một ID, chưa phải thiết bị tin cậy.
- CSDL **không** tự kiểm: tài khoản đang khóa/đóng, mã có đúng không, challenge có phải loại `sign_in` không. App phải kiểm; khóa/đóng còn phải kiểm ở mỗi request.
- Lộ quyền `duetvault_app` thì kẻ tấn công xóa được bộ đếm và thêm được phiên. Đây là giới hạn chung của vai trò này.

## Phương án khác

- **Trigger đếm phiên:** cần khóa tài khoản trong trigger và hỏng ở mức cô lập cao; `slot` đơn giản hơn.
- **Mỗi lượt đếm một hàng:** dễ dọn hơn nhưng phải khóa riêng để đếm đúng.
- **Mẫu dài như 0020–0032:** khoảng 1.200–3.700 dòng cho mỗi file. Preflight 0033 không kiểm lại thuộc tính vai trò, sổ từng tên file hay hình bảng cũ; việc đó dựa vào executor và chuỗi đã duyệt.

## Kiểm thử

- `tools/db/login_checks.py`, chạy trong `tools/db/test_pg17.py` trên PostgreSQL 17 thật: ca từ chối cho mọi ràng buộc, quyền đúng từng cột, đăng nhập song song có và không có khóa, hai cách xử lý phiên thứ 6 mà schema cho phép, đổi email đang chạy, bộ đếm song song, dọn hàng, 7 plant preflight.
- Test Rust `backend/postgres/tests/pg17/session_store.rs` trong lượt `--postgres-tests`: kho phiên theo Q13, hết hạn trả chỗ, thu hồi phiên cũ nhất, rollback khi INSERT lỗi, kiểm phiên cho tài khoản bị khóa/đóng và đăng xuất lặp lại. Luồng API kiểm mã thật vẫn thuộc lát L6/L7.
- `backend/db/check_static.py`: suite 0033; ca đột biến nào cũng phải bị bắt bởi kiểm khác ngoài hash.
- Migration sau 0033 ghim khóa ngoại của `account_otp_defence_refs` phải tính thêm hai trigger nội bộ do khóa ngoại mới tạo ra.
