# Design note: PostgreSQL schema tư cách thành viên space (slice 0007)

- **Issue/Epic:** DuetVault backend persistence, slice tư cách
  thành viên space (`space_membership`)
- **Tác giả:** Dev (phần schema space membership)
- **Người duyệt:** Tech Lead (đã duyệt thu hẹp slice này đúng cụm
  tư cách thành viên, brief slice 0007); Reviewer / Security Bug
  Hunter / Tester duyệt tiếp trong vòng vai
- **Trạng thái:** Nháp
- **Liên quan:** design note slice 0001
  (`postgres-schema-foundation.md`, giao thức CAS/giao dịch/thứ
  tự khóa và quy ước schema dùng lại; bảng `spaces`,
  `space_invites`, `accounts` và `app.guard_fail` của slice đó
  là tiền điều kiện), design note slice 0005/0006 (mẫu đầu sổ
  theo space, validator deferred, lớp khóa 4c/4d), domain
  `membership` (`SpaceMembershipRecord`, `CurrentMember`,
  `LastDeparture`, `MembershipOperationFingerprint` 4 kind,
  `DepartureCause` 7 giá trị, `SystemDepartureCause` 4 giá trị,
  `LeaveChoice`, `ExpectedMembershipBinding`), domain
  `lifecycle` (ảnh chụp chủ/pha/epoch/`policy_version`), domain
  `invite` (tiêu hao `Pending` rồi kết cục `Accepted`), domain
  `sensitive_action` (`ReauthenticationMethod` cho grant thu
  hồi), `cto_policy` (`AUTH_ASSERTION_WINDOW_SECS = 300`)

> **Giới hạn bằng chứng.** Đây là nháp thiết kế kèm một file SQL
> nháp (`backend/db/migrations/0007_space_membership.sql`).
> Chưa có DB thật, chưa chạy container, SQL chưa được
> PostgreSQL parse hay áp dụng, và tài liệu này **không phải
> bằng chứng G0/G1**, không tick gate nào. Mọi khẳng định "DB
> bảo đảm X" dưới đây nghĩa là "schema nháp được viết để bảo
> đảm X khi được áp dụng đúng sau slice 0001", chưa được chứng
> minh trên PostgreSQL 17 thật.

## Vấn đề

Domain `membership` đã chốt aggregate tư cách thành viên duy
nhất của space hai người: genesis rỗng, hoàn tất tham gia qua
lời mời đã tiêu hao `Pending`, thu hồi qua grant §4.4, tự rời
giữ/rút tệp, và rời hệ thống theo đúng bốn nguyên nhân đóng;
bản ghi nhớ thành viên hiện tại, lần rời gần nhất và fingerprint
thao tác cuối kèm hàng rào base/expected. Nhưng chưa nơi nào
lưu trữ nó: chủ space, pha vòng đời và hàng rào sống nằm ở hàng
`spaces` slice 0001, lời mời ở `space_invites`, còn ai đang là
thành viên, vào bằng lời mời/lần thử nào, bí danh watermark mờ
nào đang gán và lần rời gần nhất vì nguyên nhân gì thì chưa có
bảng. Domain thuần không thực thi được tính nguyên tử, CAS hay
chống dùng lại dấu vết lần rời dưới ghi đồng thời; slice này
ánh xạ đúng aggregate đó, không hơn: không vòng đời/cấu hình
space, không suất tham gia/quota, không khóa/QR hay gắn kết
khóa thật, không audit/thông báo, không bí danh watermark thật
(chỉ định danh mờ), không cột
policy/assertion/grant/secret/plaintext/token/email/PII.

## Đề xuất

### Phạm vi slice

Một bảng mới trong schema `app`, **không ALTER nào** (không
chạm bảng của slice 0001–0006), một file SQL thuần PostgreSQL
17, `BEGIN … COMMIT`, không role/grant/runner/dependency, áp
dụng chỉ sau slice 0001 (cần `app.accounts`, `app.spaces`,
`app.space_invites` và `app.guard_fail`; slice 0002–0006 không
phải tiền điều kiện của SQL này, chỉ là các lớp khóa kề trước
trong giao thức ghi):

| Đối tượng | Vai trò trong slice |
| --- | --- |
| `space_memberships` | Một hàng mỗi space, trải phẳng `SpaceMembershipRecord`: `space_id` PK + FK tới `spaces`, `generation` 1..1000000000, `last_event_at` (đồng thời là mốc ghi thao tác cuối; **không** `updated_at`, không cột `recorded_at` riêng), tuple thành viên hiện tại all-or-none (`current_account_id` FK tới `accounts`, `current_joined_at`, `current_watermark_alias_id`, `current_invite_id`, `current_join_attempt_id`), tuple lần rời gần nhất all-or-none (`last_departure_account_id` FK, bí danh/lời mời/lần thử, `last_departure_cause` đóng 7 giá trị, `last_departure_at`), và trục thao tác cuối trải phẳng theo fingerprint 4 kind (dưới). |

Chủ space, pha vòng đời, epoch và `policy_version` sống
**không** lưu ở đây: chúng thuộc hàng `spaces`/vòng đời và chỉ
được đối chiếu qua guard/validator, đúng như domain không lưu
chúng trong aggregate. Không cột đếm suất đã tham gia và không
trần joined nào trong bảng này: suất thuộc sổ quota/tầng gọi,
bảng này chỉ trả lời ai đang là thành viên của đúng space này.
Thiết bị, lời mời, lần thử tham gia và bí danh watermark là
định danh UUID mờ **không FK**: tuple lời mời được guard kiểm
lại trên `space_invites` (space/người tiêu hao/lần thử/kết cục),
còn sổ thiết bị slice 0002 và sổ bí danh (chưa có slice) không
phải tiền điều kiện; FK thiết bị cũng không chứng minh được
thiết bị còn active/chính tại thời điểm thao tác.

Genesis là INSERT trực tiếp trạng thái rỗng của domain:
`generation = 1`, không thành viên, không lần rời, không thao
tác cuối, `last_event_at` bằng mốc tạo space, trong cùng bundle
tạo space. Chỉ giữ **một** lần rời gần nhất như domain; lịch sử
đầy đủ thuộc audit/sổ tầng gọi.

### Bảng truy vết 4 kind fingerprint

Trục thao tác cuối trải phẳng `MembershipOperationFingerprint`.
Mọi kind mang trục lõi: id thao tác, tài khoản chủ (tiền
chuyển), tài khoản thành viên, thiết bị hành động (của chủ ở
join/revoke, của thành viên ở leave/system_departure), lời
mời, lần thử, bí danh, và hàng rào base/expected
(epoch 1..4294967295, `policy_version` 1..1000000000). Kết cục
đã ghi suy từ kind, không cột outcome riêng. Ba trục theo kind
là all-or-none hai chiều bằng `num_nonnulls`:

| Kind | Trục riêng bắt buộc | Trục riêng cấm | Hàng rào | Trạng thái sau ghi |
| --- | --- | --- | --- | --- |
| `join` | — | method, choice, system cause | expected epoch = base, expected policy = base + 1 | current = tuple thành viên, `current_joined_at = last_event_at`, departure giữ nguyên |
| `revoke` | `last_operation_reauth_method` ∈ {`vault_password`, `biometric_current_set`} | choice, system cause | cả hai +1 | current rỗng, departure = tuple vừa rời, cause `revoked` |
| `leave` | `last_operation_leave_choice` ∈ {`keep_items`, `withdraw_own_items`} | method, system cause | cả hai +1 | current rỗng, cause `left_keep_items`/`left_withdraw_own_items` theo choice |
| `system_departure` | choice như leave + `last_operation_system_cause` ∈ {`space_recovered_after_deletion`, `ownership_transfer_committed`, `member_account_closed`, `space_deleted`} | method | cả hai +1 | current rỗng, cause `system_<system_cause>` |

Rút tệp trên rời hệ thống chỉ thuộc `member_account_closed`
(chọn tiền rời như tự rời); ba nguyên nhân hệ thống còn lại bắt
buộc `keep_items`. Chủ khác thành viên trên mọi fingerprint.
Phương thức xác thực lại chỉ tồn tại dạng literal trong CHECK
của trục method: không cột grant/assertion nào lưu bằng chứng,
cửa sổ bằng chứng (trần 300 giây CTO) thuộc domain/tầng gọi.

Nguyên nhân lần rời đóng 7 giá trị: `revoked`,
`left_keep_items`, `left_withdraw_own_items`,
`system_space_recovered_after_deletion`,
`system_ownership_transfer_committed`,
`system_member_account_closed`, `system_space_deleted` — đúng
năm đường loại thành viên của domain, với rời hệ thống tách
bốn nguyên nhân.

### Unique trọng tài và index

- PK `space_id` — một hàng tư cách thành viên mỗi space, nên
  "tối đa một thành viên hiện tại" là cấu trúc, không phải
  kiểm đếm.
- Unique partial `current_invite_id` khi không null và unique
  partial `last_departure_invite_id` khi không null — một lời
  mời là lần tham gia hiện tại của tối đa một space và lần rời
  gần nhất của tối đa một space; guard đã buộc tuple lời mời
  đúng space, hai unique này là trọng tài đồng thời xuyên
  space.
- Index partial (`current_account_id`, `space_id`) khi có
  thành viên hiện tại — quét "tài khoản đang là thành viên ở
  space nào" cho đếm lại điều kiện tham gia/quota phía tầng
  gọi. Không unique trên bí danh/lần thử/id thao tác: chống
  dùng lại bí danh/lời mời/lần thử của lần rời gần nhất là
  CHECK trong hàng, còn khử trùng thao tác vĩnh viễn thuộc sổ
  tầng gọi. Chưa EXPLAIN (không DB thật): index là dự kiến,
  chi phí ghi chưa đo.

Unique là trọng tài cuối dưới đồng thời; không upsert ở đâu cả.
Xung đột unique là lỗi PostgreSQL riêng (SQLSTATE/tên
constraint/`DETAIL` riêng), **không** phải lỗi guard generic
qua `app.guard_fail` — như vi phạm FK/CHECK. Tầng gọi rollback,
map các lỗi constraint đó sang mã generic phía ngoài, redact
tên constraint/SQLSTATE/`DETAIL`/định danh khỏi API/log, rồi
phân loại lại trong giao dịch mới (thử lại exact, xung đột,
hay lỗi thật) bằng sổ khử trùng vĩnh viễn của nó.

### Quy ước dùng lại từ slice 0001/0003–0006

UUID do ứng dụng cấp tường minh, cấm UUID nil mọi trục định
danh; mốc `timestamptz` giây nguyên; tập đóng là `text` +
CHECK; FK đều `ON DELETE RESTRICT ON UPDATE NO ACTION`; guard
raise một thông điệp generic qua `app.guard_fail`, không
`DETAIL`, không giá trị hàng; cấm cột
secret/plaintext/token/email/PII/name/digest/attestation/
assertion/push/public/path/policy/grant (checker quét từ cấm
trên code đã strip comment/string; literal method trong CHECK
là string duy nhất mang tên phương thức, checker khẳng định nó
chỉ xuất hiện đúng một lần dạng literal và không bao giờ là
định danh); không role/grant/RLS, không runner, không
`DEFAULT` nào — mọi giá trị do tầng gọi cấp. Cửa sổ đồng hồ DB
[−300 giây, +60 giây] tại đúng hai điểm: mốc genesis và mỗi
mốc chuyển trạng thái ghi mới, chống backdate/future-date một
lần tham gia hay rời; giao dịch chờ quá cửa sổ phải fail và thử
lại mốc tươi, kết cục không-ghi (thử lại exact) không bị ảnh
hưởng.

## Guard trong DB (M-B1..M-B6)

### M-B1 — Genesis, CAS, bốn chuyển đóng, cấm DELETE

- INSERT chỉ genesis rỗng `generation = 1`, mọi trục
  current/departure/thao tác null, `last_event_at` trong cửa
  sổ đồng hồ và bằng đúng `spaces.created_at` đọc dưới
  `FOR SHARE`: genesis muộn cho space tạo ngoài cửa sổ không
  backdate/fresh-date được; backfill là slice riêng thay guard
  tường minh. DELETE bị cấm mọi trạng thái — hàng tư cách
  thành viên sống cùng space, kể cả sau rời hệ thống
  `space_deleted` (dấu vết đó đóng mọi lần tham gia sau).
- UPDATE là CAS đúng +1 `generation`; `space_id` bất biến;
  `last_event_at` không lùi và trong cửa sổ đồng hồ; luôn ghi
  một thao tác và id thao tác phải mới so thao tác đã ghi
  trước, nên ghi không-đổi (NoChange) và phát lại thao tác
  cuối đều fail tại đây — thử lại exact là kết cục không-ghi
  của tầng gọi, không bao giờ tới UPDATE này.
- Đúng một trong bốn chuyển đóng: `join` chỉ từ current rỗng,
  cài tuple current mà CHECK buộc khớp fingerprint, giữ tuple
  departure từng trục (nên dấu vết lần rời tiếp tục chặn dùng
  lại bí danh/lời mời/lần thử và, sau `system_space_deleted`,
  chặn mọi join); ba kind rời chỉ từ current hiện hữu, xóa
  current và ghi đúng tuple đó thành departure mới tại
  `last_event_at`, cause suy từ kind/choice/system cause theo
  CHECK chứ không phải trục tự do. Trục ngoài chuyển bất biến;
  không hình dạng nào khác qua được.

### M-B2 — Tiền điều kiện trên hàng space và tuple lời mời

Mỗi UPDATE đọc hàng `spaces` dưới `FOR SHARE` (chuyển vòng đời
hay chuyển chủ đồng thời tuần tự hóa với lần ghi này) và bắt:

- Chủ liên tục: chủ sống bằng chủ ghi trên fingerprint, ngoại
  lệ duy nhất `system_departure`/
  `ownership_transfer_committed` thì chủ sống là thành viên
  vừa rời (chủ ghi là chủ cũ tiền chuyển). Hệ quả giao thức:
  bundle chuyển chủ phải áp dụng đổi chủ trên hàng `spaces`
  **trước** khi ghi rời hệ thống trên hàng membership, cùng
  giao dịch (xem thứ tự khóa).
- Hàng rào sống đạt ít nhất hàng rào expected của thao tác
  ghi (epoch và `policy_version` đều `>=` expected). DB chỉ
  chứng minh chiều phủ định: hàng rào sống chưa đạt expected
  thì lần ghi/commit này bị chặn. Đạt `>=` expected **không**
  tự chứng minh chuyển vòng đời của bundle đã xảy ra, đúng
  pha hay đúng nguyên nhân — hàng rào có thể đã cao từ trước;
  áp dụng chuyển vòng đời lên hàng space trước lần ghi
  membership là nghĩa vụ giao thức tầng gọi, đối chiếu bằng
  ảnh chụp vòng đời/`rehydrate`. Hàng rào sống tiến xa hơn
  expected vẫn hợp lệ (đổi cấu hình/xoay epoch sau đó), đúng
  neo lịch sử của domain; hàng rào base không đối chiếu được
  với trạng thái tiền chuyển từ DB này (residual).
- Tuple lời mời tồn tại đúng space, đúng người tiêu hao là
  thành viên ghi, đúng lần thử, kết cục `pending` hoặc
  `accepted` lúc ghi: `pending` chỉ trong lúc bundle join chưa
  ghi kết cục `accepted` lên hàng lời mời (ghi sau hàng
  membership theo thứ tự khóa), validator deferred chứng minh
  `accepted` tại commit. Trục chủ phát hành lời mời cố ý không
  kiểm ở đây (brief chốt đúng bốn trục trên; residual).

### M-B3 — Giao thức ghi và thứ tự khóa

Một giao dịch cho mỗi bundle thao tác: aggregate nguồn
(vòng đời + membership) + lời mời + cấu hình + suất quota +
audit/outbox + sổ khử trùng; một phía lỗi hủy toàn bộ. Phải
phân biệt **đầu sổ** với **mục sổ**: đầu sổ của các lớp
1 (thao tác account), 2 (thao tác space), 4 (thiết bị/chỉ
thị), 4b (nhật ký account), 4c (nhật ký space) và 4d (quota)
— những sổ bundle chạm tới — khóa/ghi theo thứ tự lớp đó
**trước** lớp 5; còn mục audit, mục outbox và mục sổ thao
tác (khử trùng) chỉ ghi **sau** lớp 5, không khóa đầu sổ lần
đầu ở bước ghi mục đó. Trong lớp 5 (aggregate nguồn):
**hàng `spaces` trước** (khóa + áp dụng chuyển vòng đời/hàng
rào/đổi chủ), **hàng `space_memberships` thứ hai** (CAS +1),
**hàng `space_invites` thứ ba** (ghi kết cục `accepted` sau
join; tiêu hao `pending` đã xảy ra ở giao dịch tiêu hao
trước đó), rồi mới tới các mục audit/outbox/sổ thao tác ở
trên. Guard dựa vào thứ tự này: M-B2 đọc chủ/hàng rào sống
hiện tại dưới `FOR SHARE`, chỉ chặn khi hàng rào chưa đạt
expected (không suy ra chuyển vòng đời đã xảy ra), và chấp
nhận kết cục lời mời còn `pending` lúc ghi membership;
validator M-B5 kiểm lại trạng thái tại commit. Nhiều chuyển trong một giao dịch lặp cặp
CAS theo thứ tự hiệu ứng. Thử lại exact không ghi gì cả: tầng
gọi nhận diện bằng fingerprint/sổ khử trùng và kiểm thẩm quyền
hiện tại + bằng chứng tươi phía domain, DB không có đường ghi
thử lại. Genesis nằm trong bundle tạo space cùng giao dịch
(space, vòng đời, ô lời mời, cấu hình, hàng membership rỗng).

### M-B4 — Ma trận CHECK đóng

- All-or-none từng tuple bằng `num_nonnulls`: current 0/5,
  departure 0/6, trục lõi thao tác 0 khi kind null và đủ 11 khi
  có kind; ba trục theo kind hai chiều như bảng truy vết, gồm
  rút tệp hệ thống chỉ ở đóng tài khoản.
- Hàng rào fingerprint: chủ ≠ thành viên, miền epoch/policy,
  join giữ epoch + policy +1, rời cả hai +1 — mọi đẳng thức
  kèm `num_nonnulls` nên trục null không lọt qua CHECK NULL.
- Sàn `generation` theo hình dạng: genesis rỗng đúng 1 không
  thao tác, current-only ≥ 2, departure-only ≥ 3, cả hai ≥ 4;
  tổ hợp hiện diện current/departure/thao tác nào khác đều
  bất hợp lệ. Sàn chỉ chứng minh số lần ghi tối thiểu, không
  chứng minh toàn bộ lịch sử — như `rehydrate` domain.
- Trạng thái phản ánh thao tác cuối exact tuple: join là
  current khớp thành viên/bí danh/lời mời/lần thử và
  `current_joined_at = last_event_at`; mỗi kind rời là
  departure khớp tuple + cause đúng ánh xạ kind/choice/system
  cause và `last_departure_at = last_event_at`, current rỗng.
- Current cạnh departure: bí danh/lời mời/lần thử đều khác vô
  điều kiện kể cả người khác, `last_departure_at <=
  current_joined_at`, cause khác `system_space_deleted`, và
  cùng tài khoản thì cause không thuộc
  {`system_member_account_closed`,
  `system_ownership_transfer_committed`}. Mọi mốc tuple
  `<= last_event_at`, giây nguyên, UUID non-nil.

### M-B5 — Validator deferred tại commit

Constraint trigger deferred trên `space_memberships`
(INSERT/UPDATE; DELETE đã bị guard cấm) đọc lại trạng thái sắp
commit và bắt: chủ liên tục với thao tác đã ghi (ngoại lệ
chuyển chủ như M-B2), hàng rào sống `>=` expected trên cả hai
trục, current khác chủ sống, lời mời của current **và** của
departure (khi hiện diện) đều `accepted` exact đúng
space/tài khoản/lần thử, và trạng thái phản ánh thao tác cuối
exact tuple (genesis: `generation = 1`, current/departure
rỗng). Chạy tại commit sau toàn bundle nên join không ghi kết
cục `accepted`, hay hàng rào sống tại commit chưa đạt
expected, đều không commit được; hàng rào đạt expected vẫn
không chứng minh chuyển vòng đời của bundle đã xảy ra
(M-B2). Validator một mình không
phải toàn bộ `rehydrate` domain: lịch sử sau lần rời đã ghi do
guard chuyển trạng thái bảo đảm lúc ghi và không quét lại ở
đây; validator + guard + CHECK cùng nhau mới phản chiếu trạng
thái commit. Trigger chỉ nằm trên bảng membership nên space
không có hàng membership, và chuyển chủ chỉ ghi hàng `spaces`
mà không ghi membership, đều vô hình ở đây: space ⇒ membership
và bundle chuyển chủ đầy đủ là nghĩa vụ giao dịch tầng gọi
(residual).

### M-B6 — Quy ước slice

Lỗi guard generic một mã qua `app.guard_fail`, không `DETAIL`,
không phân biệt space không tồn tại, tuple sai hay chuyển bị
cấm ở tầng DB; mã công khai duy nhất
`space.membership_not_available` do domain/tầng gọi quyết, DB
không suy mã công khai từ lỗi. Vi phạm unique/FK/CHECK là lỗi
PostgreSQL riêng, không phải lỗi guard generic đó: tầng gọi
map chúng sang mã generic phía ngoài và redact tên
constraint/SQLSTATE/`DETAIL`/định danh khỏi API/log. Không
`DEFAULT`, không role/grant/RLS, không runner, không cột cấm
như mục quy ước;
literal phương thức xác thực lại chỉ trong CHECK trục method.
Guard không chống role có quyền cao/tắt trigger — role/grant/
RLS thuộc slice sau kèm DB thật.

## Nghĩa vụ tầng gọi

DB chỉ là hàng rào ghi/commit; mọi thẩm quyền vẫn do domain +
tầng gọi quyết trong cùng giao dịch/CAS, suy từ DB/server,
không bao giờ từ request:

- **Vòng đời và ảnh chụp:** pha, khóa bảo mật/cloud, hạn mức,
  nghĩa vụ xóa nguồn, ủy quyền `RevokeOrConfigure`/`Leave`/
  `WithdrawOwnItemsOnLeave`, nguyên nhân hệ thống khớp pha
  tiền chuyển, trạng thái tài khoản/thiết bị (active, máy
  chính, đã thu hồi) theo từng đường — DB không lưu pha/trạng
  thái nào trong số này và không kiểm chúng. Hàng rào base của
  fingerprint phải bằng hàng rào tiền chuyển thật; DB chỉ chặn
  khi hàng rào sống chưa đạt expected, không chứng minh bundle
  đã chuyển vòng đời.
- **Bằng chứng:** khẳng định cấp khóa chỉ mint sau xác minh
  server thật (cơ chế G2), grant thu hồi §4.4 exact đích suy từ
  grant, cửa sổ bằng chứng ≤ 300 giây chứa `now` phía server;
  DB không lưu và không kiểm bằng chứng nào. Đường rời hệ
  thống đóng tài khoản là nội bộ tin cậy, cấm endpoint người
  dùng gọi trực tiếp.
- **Lời mời và suất:** tiêu hao lời mời `Pending` đúng ứng
  viên/lần thử trước join, ghi `Accepted` sau hàng membership
  cùng giao dịch; đếm lại điều kiện tham gia và tiêu/giải
  phóng đúng một suất joined trong cùng giao dịch đó (DB
  không có trần joined, đếm ngoài giao dịch là hai join đồng
  thời cùng qua hạn mức).
- **Bí danh:** sinh bằng CSPRNG, duy nhất toàn lịch sử space,
  không tái dùng sau bất kỳ lần rời nào; DB chỉ chặn dùng lại
  dấu vết lần rời gần nhất, lịch sử xa hơn thuộc sổ tầng gọi.
  Sinh/hiển thị mã watermark thật là FR-10/G2.
- **Hiệu ứng cùng giao dịch, đúng thứ tự domain:** quan sát
  vòng đời join/rời và kiểm hàng rào kết quả exact expected;
  đồng bộ `member_joined_at` của cấu hình (`Some(joined_at)`
  khi join, `None` mọi lần rời); rút tệp qua `item_deletion`
  nguyên nhân `WithdrawOnLeave` trên ảnh chụp tiền rời **trước**
  quan sát rời vòng đời và, ở đóng tài khoản rút tệp, trước khi
  đóng tài khoản/thu hồi thiết bị; vô hiệu gắn kết khóa ở epoch
  tiền xoay; audit/thông báo/epoch chỉ phát từ chuyển vòng đời
  đúng một lần, outbox chốt người nhận tại thời điểm sự kiện.
  Một phía lỗi hủy toàn giao dịch, không ghi membership đã đổi
  trong bộ nhớ.
- **Khử trùng vĩnh viễn A-B-A:** `(account_id, operation UUID)`
  họ Membership trên sổ thao tác tài khoản (join/leave ở sổ
  thành viên, revoke ở sổ chủ, tiêu hao
  `SensitiveOperationId` cùng UUID lần đầu) và
  `(space_id, operation UUID)` họ `MembershipSystemDeparture`
  trên sổ space; tra trước thao tác, ghi sau kết cục cùng giao
  dịch. DB chỉ nhận diện id thao tác cuối khác id trước; thử
  lại exact còn là thao tác cuối trình bằng chứng/grant tươi
  nhận `AlreadyApplied` không ghi, không tiêu hao lại. Bị từ
  chối không tiêu hao id nhưng bằng chứng đã trình bị cháy.
- **Genesis và bundle:** space ⇒ hàng membership genesis cùng
  bundle tạo space; bundle chuyển chủ/khôi phục/xóa/đóng tài
  khoản phải ghi rời hệ thống membership cùng giao dịch với
  chuyển vòng đời nguyên nhân — DB không tự suy được từ hàng
  `spaces`. Backfill space có trước 0007 chưa thiết kế.
- **Vận hành:** rate-limit endpoint hoàn tất tham gia/thu hồi/
  rời/nộp bằng chứng; không cache aggregate qua request,
  `rehydrate` đối chiếu hàng rào kỳ vọng độc lập trong giao
  dịch; `Debug`/lỗi đã che, cấm đưa ra API/log — gồm map lỗi
  unique/FK/CHECK (lỗi PostgreSQL riêng) sang mã generic và
  redact tên constraint/SQLSTATE/`DETAIL`/định danh; quyền xem
  tư cách thành viên thuộc tầng gọi.

## Bảo mật và riêng tư

Bảng chỉ chứa định danh mờ, kind/cause đóng, hàng rào và mốc:
không khóa, không mã watermark thật, không nội dung/tên tệp,
không email/PII. Quan hệ chủ–thành viên, nhịp join/rời và dấu
vết lời mời vẫn là metadata nhạy cảm nên quyền xem, redact
log/`DETAIL` và role/grant/RLS thuộc slice sau. Lỗi guard
generic một mã: gắn kết sai, space không tồn tại và chuyển bị
cấm không phân biệt được ở tầng DB, khớp mã công khai duy nhất
của domain; vi phạm unique/FK/CHECK là lỗi PostgreSQL riêng
nên tầng gọi phải map sang mã generic đó và redact tên
constraint/SQLSTATE/`DETAIL`/định danh, không để chúng thành
oracle phân biệt. Khóa `FOR SHARE` hàng space + validator deferred
chống ghi membership lệch chủ/hàng rào dưới chuyển chủ đồng
thời; unique partial lời mời chống một lời mời neo hai space;
CHECK chống dùng lại dấu vết lần rời gần nhất kể cả đổi người
tham gia. Guard không chống role quyền cao, và DB không chứng
minh được bằng chứng cấp khóa/grant đã mint đúng — mint sai ở
tầng gọi vẫn là tham gia/thu hồi giả, Security kiểm call-site
khi nối thật.

## Phương án khác

- **FK lời mời/thiết bị/bí danh:** chặt hơn nhưng kéo sổ thiết
  bị 0002 và bảng bí danh chưa tồn tại thành tiền điều kiện,
  trái brief áp dụng chỉ sau 0001; FK lời mời đơn trục cũng
  không buộc đúng space/người tiêu hao/lần thử/kết cục như
  kiểm tuple của guard. Đã chọn định danh mờ + kiểm tuple +
  unique partial.
- **Bảng lịch sử lần rời:** truy vết đầy đủ nhưng domain chỉ
  giữ lần rời gần nhất và lịch sử thuộc audit; thêm bảng lịch
  sử nhân đôi nghĩa vụ ghi và bề mặt riêng tư. Đã chọn một
  hàng trải phẳng đúng record.
- **Lưu chủ/pha/hàng rào sống trên hàng membership:** đọc một
  hàng nhưng nhân đôi thẩm quyền vòng đời và tự mâu thuẫn khi
  lệch. Đã chọn đối chiếu hàng `spaces` qua guard/validator.
- **Cột `recorded_at`/outcome riêng:** trùng `last_event_at`
  và kind theo bất biến domain, thêm trục phải giữ exact. Đã
  chọn suy từ hai trục đó.
- **Unique bí danh/lần thử/id thao tác toàn cục:** chặn dùng
  lại mạnh hơn nhưng vượt domain (bí danh duy nhất theo lịch
  sử space thuộc sổ tầng gọi, id thao tác khử trùng theo khóa
  tài khoản/space ở sổ riêng, hai space có thể trùng UUID thao
  tác hợp lệ ở hai sổ khác nhau). Đã chọn đúng unique lời mời
  theo brief.

## Ánh xạ còn lại → phần sau

Vòng đời/cấu hình space (pha, `member_joined_at`, quyền thành
viên), suất joined/quota wiring, khóa/QR và gắn kết khóa
(G2), vé/lease (B-S2), sinh/hiển thị watermark (FR-10),
audit/thông báo wiring cho hiệu ứng membership, đóng tài
khoản đầy đủ, danh tính/xác thực, mục/upload, cloud/backup/
transfer, role/grant/RLS, migration runner + lịch sử, backfill
membership cho space có trước 0007. Bảng ánh xạ đầy đủ ở các
design note trước.

## Kế hoạch chia việc

Slice này đúng 4 file: migration 0007, design note này, mở
rộng `check_static.py`, cập nhật `backend/db/README.md`. Vòng
Dev không commit/push; Reviewer/Security/Tester duyệt tiếp,
Tech Lead chốt commit. Áp dụng thật chờ môi trường DB
dùng-một-lần ở G1 kèm kiểm thử tích hợp CAS/đua unique/
trigger/deadlock/EXPLAIN.

## Kiểm thử

- `python3 backend/db/check_static.py`: inventory/hash/marker
  M-B1..M-B6/fixture riêng 0007, hash 0001–0006 không đổi
  (gồm mutation: genesis generation 2/có current/lệch mốc tạo
  space, CAS +2, join khi có current, rời khi không current,
  departure lệch tuple, tái dùng bí danh/lời mời/lần thử của
  departure, join sau `system_space_deleted`, method ngoài tập
  đóng/trên leave, withdraw hệ thống sai cause, fence join/
  rời sai, id thao tác tái dùng, DELETE, sửa `space_id`,
  backdate nới cửa sổ, sàn hình dạng yếu đi, trần generation
  nới, bỏ ngoại lệ chủ chuyển chủ, kết cục lời mời nới lúc
  ghi/validator, bỏ predicate unique partial, validator
  immediate, cột email/token/name, ALTER, identifier quoted
  lẫn hoa/thường; chấp nhận từ cấm chỉ trong comment — kể cả
  dạng quoted trong comment — cùng reformat thuần túy; literal
  phương thức trong CHECK được khẳng định riêng là string duy
  nhất, không phải định danh). Số liệu chạy thật ghi ở báo cáo
  Dev, không ghi cứng vào tài liệu này để tránh stale.
- `cargo test` domain `membership` để xác nhận slice không
  chạm domain.
- Chưa có kiểm thử PostgreSQL thật: parse/apply, CAS/đua
  unique, trigger, deadlock thứ tự khóa, EXPLAIN index đều
  chờ G1. Checker tĩnh không phải bằng chứng áp dụng được.

## Residual

- Hàng rào base không đối chiếu trạng thái tiền chuyển: caller
  ghi fingerprint với base bịa nhưng expected không vượt hàng
  rào sống vẫn qua DB; ảnh chụp vòng đời + `rehydrate` tầng gọi
  là chịu lực, DB chỉ chặn khi chưa đạt expected chứ không
  chứng minh bundle đã chuyển vòng đời. Tương tự trục chủ phát
  hành lời mời, trạng thái tài khoản/thiết bị và pha vòng đời
  không kiểm ở DB này.
- Space ⇒ membership và bundle chuyển chủ đầy đủ là nghĩa vụ
  tầng gọi: trigger chỉ trên bảng membership nên space thiếu
  hàng membership, hay đổi chủ chỉ trên hàng `spaces`, không
  bị slice này chặn; backfill space có trước 0007 chưa thiết
  kế, genesis muộn bị thu hẹp còn cửa sổ đồng hồ quanh mốc tạo
  space.
- Bí danh duy nhất toàn lịch sử, khử trùng thao tác vĩnh viễn
  và suất joined đều ngoài DB này: DB chỉ chặn dấu vết lần rời
  gần nhất, id thao tác cuối và không có trần joined.
- `generation` trần DB 1000000000 trong khi domain cho tới
  `u64::MAX`: ghi chạm trần DB bị CHECK từ chối fail-closed,
  chốt lại trần nháp trước dữ liệu thật như các slice trước.
  Backdate trong cửa sổ 300 giây còn khả thi như mọi slice.
- Chi phí validator (quét tuple lời mời theo PK) và tranh chấp
  khóa lớp 5 `spaces → memberships → invites` chưa đo; phân
  biệt đầu sổ lớp 1/2/4/4b/4c/4d trước lớp 5 với mục
  audit/outbox/sổ thao tác sau lớp 5 đã chốt ở M-B3, nhưng vị
  trí cấu hình trong lớp 5 và deadlock toàn bundle cần chốt
  ở wiring và kiểm thử trên DB thật.
- Điểm chờ Smith của domain giữ nguyên, đóng fail-closed: TTL
  chờ xác nhận sau tiêu hao lời mời, thiết bị phụ thu hồi
  thành viên, rút tệp khi đóng tài khoản mà không có máy chính
  hoạt động, độ trễ vô hiệu vé đã cấp (B-S2). Slice này không
  quyết định thay các điểm đó.
