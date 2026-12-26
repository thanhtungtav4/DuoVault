# Design note: PostgreSQL schema khóa tài khoản phòng thủ (slice 0020)

- **Issue/Epic:** DuetVault backend persistence, slice khóa tài
  khoản phòng thủ (`account_lock`, residual §16#29)
- **Tác giả:** Dev (phần schema account lock)
- **Người duyệt:** Tech Lead (đã chốt residual §16#29
  persistence account_lock, không chồng Dot; quyết CTO:
  0019 không sửa để thêm bảng/grant (ngoại lệ 25/12/2026 tại backend/db/README.md), 0020 tự mang ACL/grant bảng mình + bump
  inventory 19→20 theo mẫu append-after-grants); Reviewer /
  Security Bug Hunter / Tester duyệt tiếp trong vòng vai
- **Trạng thái:** Nháp
- **Liên quan:** design note slice 0001
  (`postgres-schema-foundation.md`, giao thức CAS/giao
  dịch/thứ tự khóa và quy ước schema dùng lại; bảng
  `accounts` và `app.guard_fail` là tiền điều kiện), slice
  0002 (`account_devices`, đích FK composite actor), slice
  0012 (mẫu đầu sổ một hàng/tài khoản + genesis bundle +
  validator deferred; slice này đặt đầu khóa lên trước hàng
  đổi email trong lớp 5, xem AL-B5), slice 0014 (mẫu bảng
  con + validator judged snapshot), slice 0019
  (`postgres-schema-roles-grants.md`, ma trận grant và
  default privileges mà slice này nối tiếp), design note
  runner (`postgres-migration-runner.md`, executor/state),
  domain `account_lock` (`AccountAccountLockRecord`, ba pha
  `Unlocked`/`Locked`/`UnlockPending`, bốn fingerprint thao
  tác cuối, hằng `ACCOUNT_UNLOCK_WAIT_SECS` = 86400,
  `ACCOUNT_UNLOCK_INITIATE_MAX_PER_WINDOW` = 3,
  `ACCOUNT_UNLOCK_INITIATE_WINDOW_SECS` = 86400 của
  `cto_policy`), quyết định CTO mục 4/11/16#29

> **Giới hạn bằng chứng.** Đây là nháp thiết kế kèm file
> SQL nháp
> (`backend/db/migrations/0020_account_lock.sql`, bản sửa
> validator
> `backend/db/migrations/0030_account_lock_validator.sql`). Chưa áp
> dụng vào bất kỳ cơ sở dữ liệu nào, SQL chưa được
> PostgreSQL parse hay áp dụng trong phần này, và tài liệu
> này **không phải bằng chứng G0/G1**, không tick gate nào,
> không nâng AC, không khóa crypto. Mọi khẳng định "DB bảo
> đảm X" dưới đây nghĩa là "schema nháp được viết để bảo
> đảm X khi được áp dụng đúng sau slice 0019", chưa được
> chứng minh trên PostgreSQL 17 thật. Dữ liệu trong mọi ví
> dụ là giả.

## Vấn đề

Domain `account_lock` đã chốt aggregate khóa phòng thủ cấp
tài khoản: khóa ngay không trần tần suất, mở hai pha chờ
hủy 24 giờ trần 3 khởi tạo/24 giờ cửa sổ trượt nửa mở
xuyên episode, `lock_epoch` tăng mỗi khóa/effectuate,
thao tác cuối cho idempotency thử lại, genesis trong bundle
tạo tài khoản và tài khoản cũ thiếu bản ghi không suy
`Unlocked`. Nhưng bản ghi chưa có nơi lưu: chưa hàng đầu sổ
nào giữ pha/episode/deadline/CAS, chưa namespace thao tác
nào khử trùng lặp vĩnh viễn A-B-A, chưa lịch sử khởi tạo
nào giữ trần 3/24h dưới ghi đồng thời, và chưa guard nào
bắt máy trạng thái bốn chuyển đóng hay bất biến
`rehydrate`. Slice này ánh xạ đúng aggregate đó, không
hơn: mỗi trục lưu đúng một lần, trục suy ra được không
nhân đôi cột, không cột `updated_at`, không cột
secret/plaintext/token/email/password/digest/session/
payload/content/PII (checker quét từ cấm trên code đã strip
comment/string và unquote identifier, gồm dạng `public_*`,
`*_token` và mọi identifier mang các mảnh đó; lý do khóa
chỉ là enum đóng ba giá trị, không văn bản tự do).

Slice này cũng là slice **append-after-grants đầu tiên**:
0019 đã chạy cuối chuỗi 0001–0018, khẳng định inventory 46
bảng và đúng 19 hàng state tại điểm của nó, và cấp grant
theo tên từng bảng — bảng tạo sau 0019 mặc định không ai
chạm được (default privileges chỉ thu hồi PUBLIC, không
auto-grant). 0019 không sửa để thêm bảng/grant (ngoại lệ 25/12/2026 tại backend/db/README.md), không sửa để thêm bảng mới.
Mẫu append-after-grants chốt ở đây: slice sau 0019 tự mang
(1) preflight fail-closed khẳng định session/role exact,
đúng số hàng state gồm hàng của chính nó (inventory bump
19→20 ở 0020), tiền điều kiện của nó và không object
trùng tên có sẵn; (2) khối ACL cuối file thu hồi PUBLIC
trên object của mình và cấp đúng privilege guard đã gác
cho app, worker không gì trừ khi slice chứng minh cần;
(3) checker cập nhật cùng review (inventory/hash/marker/
fixture + ma trận grant/revoke parse exact), runner
discovery/test bump theo chuỗi mới. Drift inventory/grant
của 0001–0019 sau khi 0019 đã chạy không được khẳng định
lại ở đây — nó dựa chuỗi migration đã review, state assert
của executor và vận hành, ghi rõ ở Residual.

Ứng viên bị loại ở vòng này: endpoint/hiệu ứng thật
(cắt vé, thu hồi phiên, hủy pending thiết bị, đóng băng
đổi email, audit/outbox, scheduler quan sát, mẫu thư) là
tầng gọi/G1; backfill tài khoản cũ là slice tường minh
riêng (xem genesis fail-closed); họ sổ thao tác tài khoản
(family/kind/outcome cho khóa) không bịa taxonomy ở đây —
namespace thao tác của chính aggregate là nguồn khử trùng
lặp, sổ thao tác chung là nghĩa vụ tầng gọi như các slice
trước.

## Đề xuất

### Phạm vi slice

Ba bảng mới trong schema `app`, **không ALTER nào** (không
chạm bảng slice 0001–0019), một file SQL thuần PostgreSQL
17, `BEGIN … COMMIT`, chạy chỉ sau bootstrap 0000 +
0001–0019 trong session executor đã pin (migrator
`SET ROLE duetvault_owner`, `search_path=''`, advisory
lock, `session_replication_role='origin'`):

| Đối tượng | Vai trò trong slice |
| --- | --- |
| `account_locks` | Một hàng mỗi tài khoản, trải phẳng `AccountAccountLockRecord` trừ lịch sử khởi tạo: PK `account_id` FK tới `accounts`, `state_kind` đóng `unlocked`/`locked`/`unlock_pending` + trục episode (`lock_id`, `locked_at`, `lock_reason` đóng 3, `lock_authority` đóng 3, `lock_actor_device_id`) + trục chờ (`unlock_initiated_at`, `unlock_deadline`, `unlock_initiator_kind` đóng 2, `unlock_initiator_device_id`), `lock_epoch`, `generation` 1..1000000000, `created_at`/`last_event_at` giây nguyên (không `updated_at`), thao tác cuối trải phẳng sáu trục all-or-none (định danh, kind đóng 4, episode, lý do, thẩm quyền, actor). Ba FK composite actor (`account_id`, device) → `account_devices`. Partial index deadline khi pending. |
| `account_lock_operations` | Append-only, một hàng mỗi chuyển đã áp: PK (`account_id`, `operation_id`) một namespace duy nhất cho cả bốn kind (A-B-A va vĩnh viễn), fingerprint exact (kind, episode, lý do chỉ locked/cancelled, thẩm quyền/actor, initiate không defensive pair, effectuate không trục nào), `occurred_at`, trạng thái/epoch/generation kết quả. FK đầu sổ + FK composite actor. Không update/delete/purge. |
| `account_unlock_initiate_history` | Một hàng mỗi mốc khởi tạo còn giữ, khóa bởi thao tác khởi tạo: PK (`account_id`, `operation_id`), `initiated_at`, FK composite tới hàng thao tác. Index (`account_id`, `initiated_at`). Xóa chỉ là prune sàn retention trong bundle initiate sau (AL-B3), không update. |

Genesis là INSERT trực tiếp hàng `unlocked` trong bundle
tạo tài khoản: `generation = 1`, `lock_epoch = 0`, mọi
trục episode/chờ/thao tác cuối null,
`created_at = last_event_at` trong cửa sổ đồng hồ DB và
bằng đúng `accounts.created_at` đọc `FOR SHARE`. Không
mặc định nào trong DB, không trigger tự tạo hàng: tầng
gọi truyền tường minh mọi trục. **Vắng hàng ≠ Unlocked**:
tài khoản tạo trước slice này không có hàng đầu, tầng gọi
phải coi là unknown/hạn chế fail-closed; migration này
không backfill gì, và guard genesis (so `created_at` +
cửa sổ đồng hồ) làm backfill lén không thể — slice
backfill tường minh sau này phải thay guard có review.

### Dựng lại trục domain từ cột

| Trục domain | Nguồn |
| --- | --- |
| `account_id`, `lock_epoch`, `generation`, `created_at`, `last_event_at` | cột cùng tên trên `account_locks` |
| `state = Unlocked` | `state_kind='unlocked'`, chín trục episode/chờ null, epoch chẵn |
| `state = Locked{..}` | `state_kind='locked'` + năm trục episode, trục chờ null, epoch lẻ |
| `state = UnlockPending{..}` | `state_kind='unlock_pending'` + episode + `unlock_initiated_at` (= `last_event_at`), `unlock_deadline` (hiệu epoch đúng 86400), initiator kind/device |
| `unlock_initiate_history` | `initiated_at` của `account_unlock_initiate_history` cùng tài khoản, sắp tăng; tối đa 3, span < 86400 (validator) |
| `last_operation` | sáu trục `last_operation_*` trên đầu sổ; null đúng genesis |
| fingerprint A-B-A / phân loại retry cũ | hàng `account_lock_operations` theo (`account_id`, `operation_id`) |

Không trục nào lưu hai lần: mốc khởi tạo chờ là
`last_event_at` khi pending, deadline suy exact từ mốc
khởi tạo nhưng vẫn là cột vì domain record mang nó và
CHECK ghim hiệu epoch = 86400 (không cộng interval, không
lệch timezone/DST); kết quả thao tác trên hàng operation
là dấu vết bundle, không phải trục record thứ hai.

### Trục đóng và ma trận

Enum đóng khớp domain, không literal `Unknown` nào:
pha 3, lý do 3 (`suspected_compromise`,
`lost_or_stolen_device`, `precautionary`), thẩm quyền 3
(`trusted_device`, `defensive_pair`, `recovery_key`),
initiator 2 (`trusted_primary`, `recovery_key`), kind
thao tác 4 (`locked`, `unlock_initiated`,
`unlock_cancelled`, `unlock_effectuated`). Ma trận trạng
thái hai chiều theo pha gồm actor có mặt đúng khi thẩm
quyền thiết bị tin cậy / initiator máy chính, epoch
chẵn khi mở lẻ khi khóa/chờ, `locked_at` trong đời tài
khoản và ≤ mốc khởi tạo. Ma trận thao tác cuối
all-or-none ghim fingerprint exact với trạng thái nó tạo:
locked = episode + `locked_at = last_event_at`;
initiated = initiator ánh xạ máy chính→thiết bị tin cậy,
không defensive pair; cancelled = đúng episode giữ lại;
effectuated = episode đã đóng trên hàng unlocked epoch
chẵn ≥ 2; không thao tác = đúng genesis. Sàn generation
trên đầu sổ: `generation ≥ 1 + lock_epoch` (+1 khi thao
tác cuối là cancel); validator cộng số hàng lịch sử còn
giữ để đạt sàn `rehydrate` exact
`1 + epoch + history + cancels_min` (khóa+effectuate suy
từ epoch: `ceil(epoch/2) + floor(epoch/2) = epoch`).

### Unique trọng tài và index

PK đầu sổ trọng tài một hàng/tài khoản. PK
(`account_id`, `operation_id`) trên operations là
namespace khử trùng lặp vĩnh viễn một không gian cho mọi
chuyển trạng thái: thử lại exact thao tác cuối tầng gọi
nhận diện từ đầu sổ không ghi; A-B-A va PK, tầng gọi đọc
fingerprint đã lưu để phân loại already-applied (exact)
hay conflict (khác fingerprint) trong transaction mới,
không ghi đè. `lock_id` không unique toàn cục — domain
không đòi, định danh episode do tầng gọi sinh; unique bịa
thêm sẽ chặn episode hợp lệ trùng UUID xuyên tài khoản mà
domain cho phép. Partial index deadline phục vụ quét
quan sát pending; index lịch sử phục vụ quét cửa sổ một
tài khoản.

### Quy ước dùng lại

UUID tầng gọi sinh, nil UUID bị chặn mọi trục định danh;
`bigint` cho epoch/generation trần 1000000000 như các
slice trước (domain `u64` cực đại không biểu diễn được ở
đây — tầng gọi cách ly bản ghi cực đại, không ghi đè cùng
generation); `timestamptz` giây nguyên mọi mốc; text +
CHECK cho tập đóng; FK `ON DELETE RESTRICT ON UPDATE NO
ACTION` toàn bộ; actor FK composite không đòi thiết bị
còn active (actor đã thu hồi vẫn ghi nhận); lỗi guard một
mã generic `app.guard_fail`, vi phạm unique/FK/CHECK là
lỗi PostgreSQL phân biệt tầng gọi map generic + redact.

## Guard trong DB (AL-B1..AL-B7)

### AL-B1 — Genesis fail-closed

Chỉ INSERT đúng hình genesis trong bundle tạo tài khoản
(mô tả ở Phạm vi). Cửa sổ đồng hồ DB: mốc sự kiện trong
[đồng hồ DB − 300 giây, đồng hồ DB + 60 giây] — hai điểm
duy nhất của slice (genesis + update đầu sổ).
Genesis không đòi hàng operation. Vắng hàng là unknown,
không suy unlocked ở bất kỳ đâu trong slice.

### AL-B2 — CAS bốn chuyển đóng, cấm DELETE đầu sổ

Update: generation +1 đúng một bước, operation id tươi
khác id đã ghi (null-safe), tài khoản/`created_at` bất
biến, `last_event_at` không lùi + cửa sổ đồng hồ. Đúng
một trong bốn chuyển: khóa unlocked→locked epoch +1
episode exact fingerprint; khởi tạo locked→pending
episode/epoch giữ nguyên, mốc khởi tạo = mốc sự kiện,
initiator exact fingerprint, defensive pair không có
nhánh; hủy pending→locked episode/epoch giữ nguyên, trục
chờ xóa, mốc sự kiện **trước** deadline nghiêm ngặt (tại/
sau deadline chỉ effectuate ghi được, đúng
`UnlockDueObserveFirst`); effectuate pending→unlocked
tại/sau deadline epoch +1 xóa mọi trục episode/chờ.
Khóa khi đang khóa, khởi tạo khi mở/đang chờ, hủy/
effectuate ngoài pending không khớp nhánh nào — không
chuyển nào reset/gia hạn deadline. Exact-retry/
`NoChange` không ghi, không chạm update.

### AL-B3 — Lịch sử khởi tạo: trần 3/24h + sàn retention

Hàng lịch sử insert chỉ cho đúng thao tác khởi tạo đã ghi
của đầu pending, tại đúng mốc khởi tạo pending (đọc đầu
`FOR SHARE`). Delete chỉ trong bundle initiate sau, khi
mốc cũ cách mốc khởi tạo mới ≥ 86400 giây — tức đã ra
khỏi cửa sổ nửa mở `(now-86400, now]`. Update cấm. Hai
phía đóng trần: prune sớm bị guard delete chặn (không
hoàn hạn mức bằng cách xóa), giữ hàng cũ quá cửa sổ bị
validator chặn (pending không được còn hàng stale), và
hàng thứ tư trong cửa sổ làm validator fail tại commit
(count ≤ 3, span < 86400). Hủy mở không chạm lịch sử —
không hoàn hạn mức, xuyên episode. Phía thứ ba đóng lỗ
bỏ hàng trung gian: validator đòi hàng lịch sử exact
(`account_id`, `operation_id`, `initiated_at` = mốc sự
kiện snapshot) cho **từng** snapshot đầu sổ xếp hàng có
`last_operation_kind='unlock_initiated'`, không chỉ khi
đầu hiện tại còn pending — lặp initiate+cancel trong một
transaction và chỉ giữ hàng lịch sử đầu vì thế fail tại
commit thay vì lách trần. Ngoại lệ duy nhất là prune hợp
lệ cùng transaction: có initiate operation sau của tài
khoản với `occurred_at` cách mốc snapshot ≥ 86400 giây
(đúng sàn delete của guard lịch sử), chứng minh hàng đã
ra khỏi cửa sổ; snapshot initiate sau đó lại đòi hàng
của chính nó hoặc bằng chứng prune xa hơn, chuỗi luôn
kết thúc ở một hàng còn giữ.

### AL-B4 — Namespace thao tác append-only

Insert hàng operation chỉ exact với snapshot đầu sổ nó
tạo (fingerprint, mốc sự kiện, trạng thái/epoch/
generation kết quả) đọc `FOR SHARE`. Update/delete cấm
tuyệt đối, không purge: namespace vĩnh viễn. Thứ tự ghi
trong bundle: đầu sổ trước, hàng operation ngay sau, rồi
hàng lịch sử — guard operation/history đọc đầu đã cập
nhật của chính transaction.

### AL-B5 — Giao thức ghi và thứ tự khóa

Đầu sổ ledger lớp 1/2/4/4b/4c/4d khóa+ghi theo thứ tự
lớp trước aggregate nguồn lớp 5. Trong lớp 5: đầu khóa
tài khoản đầu tiên (nhiều tài khoản `account_id` tăng
dần), mỗi đầu kèm ngay hàng operation + lịch sử của nó,
rồi hàng đổi email, cloud, space, membership,
configuration, invite, upload, item deletion theo thứ tự
đã lập; audit/outbox/mục sổ thao tác chỉ sau lớp 5.
Đầu khóa đứng đầu lớp 5 vì hạn chế `Locked` gác chuyển
phòng thủ của aggregate phía sau và khóa/hủy/effectuate
quyết hạn chế phần còn lại của bundle đọc — khóa email/
space trước rồi đầu khóa sau sẽ đảo với bundle khóa
khóa đầu trước space sau và deadlock. Đây là mở rộng thứ
tự EC-B4 của 0012 (hàng đổi email nay đứng sau đầu
khóa); không bundle cũ nào chạm bảng mới nên không đảo
với đường ghi đã lập. Guard chỉ dựa thứ tự này cho hàng
của mình: đầu guard chỉ đọc `accounts.created_at` lúc
genesis, guard operation/history chỉ đọc đầu của mình
`FOR SHARE`, không guard nào đọc trust/trạng thái tài
khoản/bằng chứng thẩm quyền.

### AL-B6 — Validator deferred tại commit

Constraint trigger deferred trên cả ba bảng. Tài khoản chủ
thể suy theo `TG_OP`: `OLD.account_id` khi DELETE lịch sử
(`NEW` null ở nhánh này) và `NEW.account_id` khi insert/
update, dùng nhất quán cho mọi tra cứu operation/đầu/lịch
sử — prune retention vì thế được xét trên đúng tài khoản
của nó thay vì fail trên chủ thể null. Mỗi snapshot
đầu sổ xếp hàng có thao tác cuối: đòi hàng operation exact
(fingerprint/mốc/kết quả) tại commit, genesis bỏ qua —
thao tác trung gian bị rơi khỏi namespace không commit
lén sau thao tác sau. Snapshot initiate xếp hàng còn đòi
hàng lịch sử exact của chính nó tại commit, trừ ngoại lệ
prune hợp lệ ở AL-B3 (initiate operation sau cách
≥ 86400 giây) — đầu cuối không còn pending không còn là
đường bỏ lịch sử trung gian để hoàn hạn mức trần 3/24h.
Rồi xét **đầu hiện tại** với lịch sử còn giữ đúng
`rehydrate`: count ≤ 3, span < 86400,
trong đời tài khoản; pending giữ hàng khởi tạo của chính
nó, max = mốc khởi tạo, không hàng stale; unlocked epoch
≥ 2 lịch sử không rỗng và mốc sự kiện đạt deadline khởi
tạo cuối; locked epoch ≥ 3 lịch sử không rỗng; vừa khóa
chỉ giữ mốc episode trước (epoch 1 rỗng, từ episode hai
mốc cuối cách `locked_at` ≥ 86400); vừa hủy giữ mốc khởi
tạo đã hủy trong thời gian chờ của nó; sàn generation
gồm số lịch sử. Xét đầu hiện tại thay vì từng snapshot
với lịch sử cuối giữ nhiều chuyển trong một transaction
hợp lệ, trong khi đòi operation + lịch sử initiate từng
snapshot vẫn ghim mọi chuyển trung gian và mốc còn giữ
của nó. Cấm ép trigger immediate
(`SET CONSTRAINTS`) rồi mutate tiếp trong cùng
transaction — bundle xét lúc trigger chạy, mutate sau chỉ
xét lại ở lần ghi kế vào một trong ba bảng. Validator +
guard + CHECK cùng gương trạng thái đã commit; lịch sử
chuyển không quét lại ở đây.

#### Defect validator 0020 và bản sửa slice 0030

Body validator slice 0020 có defect chặn commit cùng
anti-pattern slice 0024: hai IF per-snapshot đầu body
được gác dạng `TG_TABLE_NAME = 'account_locks' AND
NEW.last_operation_*` và cả hai đọc trường
`last_operation` của `NEW`. Một function đứng sau ba
constraint trigger, mà chỉ hàng đầu sổ mang các trục đó:
snapshot operation và snapshot lịch sử xếp hàng không có
trục `last_operation` nào, snapshot DELETE lịch sử không
có hàng `NEW`, nên khi các snapshot đó chạy tại commit,
phép đọc trường lỗi thay vì phán bundle, bất kể conjunct
tên bảng. Mọi bundle chuyển khóa đều xếp snapshot
operation cạnh snapshot đầu sổ, bundle initiate xếp thêm
snapshot lịch sử, nên không chuyển khóa nào commit được
dưới body 0020 — genesis đơn độc (generation 1,
`lock_epoch` 0, unlocked, chưa thao tác cuối, chưa hàng
operation/lịch sử) là bundle duy nhất chỉ xếp snapshot
đầu sổ và commit được. Gốc rễ là vị trí của hai IF,
không phải nội dung đòi operation/lịch sử từng snapshot
hay xét đầu hiện tại: cả ba đều đúng, chỉ phép đọc
`NEW.last_operation_*` trên hàng không mang trường đó là
không có nghĩa.

Slice 0020 bất biến nên bản sửa là slice append 0030
(function-replace repair, append-after-grants thứ mười
một), thay đúng một body function và không gì khác: hai
IF per-snapshot bọc vào một nhánh ngoài duy nhất
`IF TG_TABLE_NAME = 'account_locks' THEN ... END IF`, bỏ
conjunct tên bảng thừa ở mỗi IF trong, nên các trường
`last_operation` chỉ đọc cho snapshot đầu sổ xếp hàng;
snapshot operation/lịch sử và DELETE lịch sử không vào
nhánh per-snapshot nào, vẫn bị xét đầu hiện tại phán,
đúng như phép chọn chủ thể `OLD`/`NEW` phía trên đã giả
định. Mọi dòng còn lại là body 0020 nguyên văn (đòi hàng
operation exact từng snapshot đầu có thao tác cuối,
genesis bỏ qua; đòi hàng lịch sử exact từng snapshot
initiate trừ ngoại lệ prune hợp lệ ≥ 86400 giây; xét đầu
hiện tại với lịch sử còn giữ đúng `rehydrate`), nên
không trạng thái commit nào domain reject thành
admissible và không trạng thái nào domain admit thành
rejected; chỉ lỗi trường thừa trên snapshot không phải
đầu sổ biến mất. Preflight 0030 fail-closed theo mẫu
0029: session/role/membership/search_path/parameter ACL
exact, đúng 30 hàng state gồm hàng của chính nó, schema
`app`/`migration` owner đúng + ACL schema `app`/
`migration` và state table exact, hàng `pg_default_acl`
exact như 0026/0027, `guard_fail`, ba guard function và
validator bị thay theo full profile `pg_proc` +
`proacl`/return type exact + `md5(prosrc)` body cũ
(checker suy digest guard/validator độc lập từ text 0020
đóng băng), không overload cùng tên, ba bảng theo
relacl/type ACL/cột exact và hash định nghĩa
constraint/index/trigger/internal RI/column (checker suy
từ text + inventory 0020 như 0025–0027 và 0029), không
policy/rule/inheritance/publication trên ba bảng, sáu
user trigger theo profile exact gồm identity constraint
và không transition table, inventory tên schema `app`
exact 59/87/162/118 như 0028/0029, không object thừa ở
`migration`/`public`, không event trigger, và hình dạng
đã commit tất yếu genesis-only được assert (bảng
operation + lịch sử rỗng, mọi hàng đầu nếu có đúng hình
genesis: generation 1, `lock_epoch` 0, unlocked, mọi
trục episode/chờ/thao tác cuối null, mốc tạo = mốc sự
kiện = mốc tạo hàng `accounts`, join trái thiếu hàng tài
khoản và mốc tạo tài khoản null đều fail-closed nhờ so
sánh null-safe `IS DISTINCT FROM` — đẳng thức guard
genesis 0020 đòi mà validator không phán lại); một
`CREATE OR REPLACE FUNCTION`, revoke PUBLIC lại, không
grant/bảng/trigger mới, worker không gì.
Không backfill, không sửa dữ liệu: dưới chuỗi đã duyệt
không bundle chuyển nào commit qua được snapshot
operation xếp hàng, nên trạng thái khóa đã commit tất
yếu genesis-only và không trạng thái chuyển nào tồn tại
để body mới phán lại; hàng operation/lịch sử hay hàng
đầu qua genesis trồng qua đường ngoài chuỗi đã duyệt là
drift và làm slice fail-closed ở assert hình dạng, không
phải nghĩa vụ backfill của slice này, còn hàng đầu
genesis — trạng thái duy nhất body cũ nhận — không bị
slice này reject. Checker tĩnh so semantic body thay thế
với body 0020 đóng băng chỉ khác nesting
(`TG_TABLE_NAME` đúng một lần, không IF AND-guard nào
còn; revert AND-guard, nới nhánh ngoài sang bảng khác/
phủ định/bỏ nhánh, nới từng đòi per-snapshot hay xét đầu
hiện tại đều đỏ semantic, không chỉ hash; mọi pin
exact-array parse nguyên mảng theo thứ tự) và fixture
PG17 mang 38 plant preflight 0030 (guard
function/trigger, relacl/column ACL/constraint/cột/RLS/
policy/rule/trigger thừa/inheritance/FK, hàng
operation/lịch sử/đầu qua genesis, đầu genesis lệch
mốc tạo tài khoản một giây trồng qua guard tắt-rồi-bật
lại (validator-valid, chỉ pin mốc tài khoản reject được)
cạnh đầu genesis seed và mốc tạo tài khoản seed null hoá
qua drop NOT NULL + guard tài khoản tắt-rồi-bật lại
(không queue validator deferred, chỉ `IS DISTINCT FROM`
reject được, `<>` trần qua nhờ kết quả null), ACL
`migration`/state, object
thừa, sequence) cộng, trước khi 0030 áp, một bundle genesis
seed (tài khoản, sổ thao tác tài khoản genesis và đầu
khóa genesis) commit thật đứng suốt fixture để lượt áp
sạch chứng minh preflight nhận genesis chứ không chỉ
bảng rỗng — sổ thao tác genesis qua
`validate_account_ledger` tại COMMIT và đi kèm mọi
bundle plant để ba plant operation/lịch sử/đầu qua
genesis bị preflight genesis-only reject chứ không bị
validator sổ che — một bundle
chuyển khóa hợp lệ ép snapshot operation
immediate dưới body 0020 đòi lỗi (defect thật), và sau
lượt áp sạch plant hàng regression: genesis đầu sổ, một
bundle khóa hợp lệ (genesis, head CAS, hàng operation)
và bundle initiate kèm hàng lịch sử phán tại trạng thái
commit đòi thành công — snapshot operation dưới body
0020 lỗi đọc `NEW.last_operation_id` nên bundle khóa là
regression proof của bản sửa — cùng bundle thiếu hàng
operation, bundle initiate thiếu hàng lịch sử, bundle
initiate-cancel-reinitiate thiếu riêng hàng lịch sử
initiate đầu (đầu pending cuối qua xét đầu hiện tại, chỉ
đòi lịch sử per-snapshot reject được) và snapshot DELETE
lịch sử bị reject, tất cả trong
transaction rollback trừ đầu genesis seed.
0030 là nháp chưa áp dụng, chưa chứng minh trên
PostgreSQL 17 thật: fixture đó chạy xanh mới là bằng
chứng đóng defect, tài liệu này không tuyên bố đã đóng.

### AL-B7 — Quy ước slice, preflight và ACL append-after-grants

Preflight DO một block fail-closed một thông điệp
generic: session migrator/owner exact, không DB
template/`postgres`, UTF8, `session_replication_role`
origin, `search_path` rỗng ở session và pin exact bốn
role (không hàng per-database/all-roles, không
`pg_parameter_acl` cho bốn role/PUBLIC), thuộc tính role
+ membership duy nhất như 0019, schema `app`/`migration`
thuộc owner, state thuộc owner và đúng 20 hàng
version:name gồm `20:0020_account_lock.sql` (checksum là
việc plan của executor), tiền điều kiện `accounts`/
`account_devices`/`guard_fail` (không SECURITY DEFINER)
thuộc owner, không bảng/function khóa có sẵn. ACL cuối
file: REVOKE ALL khỏi PUBLIC trên ba bảng + bốn function
(restate default privileges 0019 tường minh), GRANT app
SELECT/INSERT/UPDATE đầu sổ, SELECT/INSERT operations,
SELECT/INSERT/DELETE lịch sử; worker không gì (trạng thái
khóa là metadata bảo mật tài khoản worker không đọc);
function guard/validator chạy trigger không cần EXECUTE
grant; không TRUNCATE/REFERENCES/TRIGGER/MAINTAIN/CREATE/
GRANT OPTION. Checker: inventory cột/constraint/index/
function/trigger exact, hash đóng băng mọi object gồm DO
preflight và từng câu grant/revoke theo vị trí, marker
AL-B1..B7 + bound 86400/1000000000/cửa sổ đồng hồ/parity
epoch đếm exact, ma trận grant/revoke parse exact, từ
cấm, fixture đột biến từng guard/validator/preflight/ACL.

## Nghĩa vụ tầng gọi

- Genesis bundle tạo tài khoản ghi đầu khóa cùng
  transaction với `accounts` (cùng `created_at`); tài
  khoản không đầu khóa = unknown/hạn chế, không suy
  unlocked, không backfill lén.
- Dựng aggregate bằng `rehydrate` từ đầu + lịch sử trong
  transaction, CAS generation khi ghi; ảnh chụp thẩm
  quyền, bằng chứng grant/cặp phòng thủ/khóa khôi phục,
  hạn chế trục kép với chờ đổi email, người nhận thông
  báo chốt tại sự kiện: tầng gọi, guard không kiểm.
- Mỗi chuyển đã áp ghi đầu + hàng operation + lịch sử
  (initiate: insert mốc mới, prune mốc ngoài cửa sổ) cùng
  transaction với hiệu ứng đóng thứ tự audit → thông báo
  → nghĩa vụ nguyên tử/outbox (cắt vé, thu hồi phiên giữ
  push token, hủy pending thiết bị, đóng băng đổi email;
  effectuate gỡ dấu vé không hồi sinh vé/phiên/grant cũ).
  Bất kỳ hiệu ứng nào fail rollback toàn bundle.
- Exact-retry không ghi; A-B-A phân loại từ fingerprint
  đã lưu; grant/khẳng định/cặp trình kèm retry vẫn cháy.
- Quan sát deadline bằng mutation effectuate trước mọi
  mutation khác cùng transaction khi tới hạn; query không
  mutate, không tự mở theo đồng hồ; scheduler quét partial
  index deadline là G1.
- Map mọi lỗi DB (guard generic, unique/FK/CHECK) ra
  `account_lock.not_available` generic, redact constraint/
  SQLSTATE/detail/định danh khỏi response và log; lý do
  khóa chỉ audit + `param_digest`, không payload thông
  báo.
- Họ sổ thao tác chung, audit 46 kind, thông báo pha,
  đóng băng đích đổi email, mẫu thư: tầng gọi/G1, slice
  này không bịa taxonomy.

## Bảo mật và riêng tư

Đầu sổ + operations + lịch sử là metadata bảo mật tài
khoản: pha khóa, lý do đóng, lớp thẩm quyền, actor thiết
bị, mốc thời gian. Không email/credential/token/session/
digest/nội dung két/PII. Credential app đọc được toàn bộ
ba bảng (residual kiến trúc credential tập trung như
0019); worker không đọc được gì của slice. Lý do khóa
nhạy cảm mức audit — không vào thông báo, không ra API
ngoài mã generic. Lịch sử khởi tạo giữ tối đa 3 mốc gần
nhất theo thiết kế domain; hàng operation giữ vĩnh viễn
theo namespace khử trùng lặp, chỉ fingerprint đóng +
mốc/kết quả, không nội dung. RLS vẫn hoãn theo quyết
0019, điều kiện mở lại không đổi.

## Phương án khác

- **Sửa 0019 thêm bảng/grant:** bị loại — 0019 không sửa để thêm bảng/grant (ngoại lệ 25/12/2026 tại backend/db/README.md),
  checksum/state đã chốt; append-after-grants là mẫu cho
  mọi slice sau.
- **Lịch sử ba cột trên đầu sổ:** CHECK đơn giản hơn
  nhưng nhân trục record thành cột vị trí, prune/append
  phải dịch cột và mất liên kết thao tác khởi tạo; bảng
  con khóa theo operation giữ duplicate instant distinct
  và FK chứng minh mốc thuộc initiate đã ghi.
- **Chỉ đầu sổ, không bảng operation:** exact-retry thao
  tác cuối đủ nhưng A-B-A không khử được vĩnh viễn —
  residual domain giao đúng việc này cho DB.
- **Backfill đầu unlocked cho tài khoản cũ trong
  migration:** bị loại fail-closed — suy unlocked cho tài
  khoản chưa từng có bản ghi phá quyết CTO; backfill
  tường minh là slice riêng có review.
- **Grant worker đọc đầu sổ cho scheduler:** bị loại —
  quan sát deadline là mutation tầng app; worker không
  cần metadata khóa.

## Ánh xạ còn lại → phần sau

Endpoint + hiệu ứng thật + scheduler + mẫu thư + họ sổ
thao tác/audit/outbox nối dây: G1 tầng gọi. Backfill tài
khoản cũ: slice tường minh nếu Smith/CTO chốt. Crypto/
binding digest grant: G2. Áp PostgreSQL 17 thật + kiểm
chứng catalog preflight/ACL: lượt G1 disposable như các
slice trước, không tuyên bố ở đây.

## Kế hoạch chia việc

Dev slice này: SQL + checker + runner/test bump + README
+ design note + cập nhật CTO §16#29 + doc-comment lib.rs.
Reviewer/Security/Tester duyệt vòng vai trước merge;
Dot không chồng phần này.

## Kiểm thử

- `python3 backend/db/check_static.py`: suite 0020
  inventory/hash/marker/ma trận grant + fixture đột biến
  (genesis, bốn chuyển, deadline, trần/sàn lịch sử,
  operation exact, validator gồm đòi lịch sử initiate
  từng snapshot + ngoại lệ prune ≥86400, preflight 20
  hàng, ACL worker/delete/update/grant-option, cột
  secret/`updated_at`, ALTER, comment/reformat chấp nhận,
  dollar-quote/apostrophe dùng chung).
- `python3 backend/db/check_static.py`: suite 0030
  (213 kiểm tra, 76 fixture đột biến) so body thay thế
  với body 0020 đóng băng chỉ khác nesting, revert
  AND-guard/nới nhánh ngoài/đòi per-snapshot/xét đầu hiện
  tại, `md5` body cũ guard/validator, hash định nghĩa ba
  bảng, state 30 hàng, pin guard trigger/relacl/column
  ACL/genesis-only gồm đẳng thức mốc tạo tài khoản join
  trái fail-closed và `IS DISTINCT FROM` null-safe
  (revert `<>` đỏ riêng), `num_nonnulls` = 0,
  `session_replication_role` origin, membership sole
  migrator-in-owner/event trigger/inventory, exact-array
  thêm/bỏ/trùng hàng và thêm pin; fixture bị reject đỏ ở
  marker/nesting/verbatim/exact-array/definition/ACL
  thật, không chỉ hash.
- `python3 -m unittest backend.db.test_migration_runner`:
  discovery thật 0001–0030 liên tục.
- `cargo test --workspace`, `cargo fmt --check`,
  clippy: doc-comment lib.rs không đổi logic.
- Secret scan diff.
- Chưa áp PostgreSQL thật trong phần này; không tuyên bố
  parser-verified.

## Residual

- Chưa parse/áp PostgreSQL 17 thật: cú pháp catalog
  preflight (`pg_auth_members` inherit/set option,
  `aclexplode`, `pg_db_role_setting`, `pg_parameter_acl`),
  hành vi FK composite actor null, constraint trigger
  deferred ba bảng, ACL materialize sau REVOKE/GRANT chờ
  lượt G1 xác minh, cấm nới assert để cho qua. Slice
  0030 sửa defect validator 0020 (hai IF per-snapshot
  AND-guard đọc `NEW.last_operation_*` ngoài hàng đầu sổ)
  cũng là nháp chưa chứng minh trên PostgreSQL 17 thật:
  fixture PG17 (đầu genesis seed + plant lỗi body cũ +
  38 plant preflight 0030 + plant hàng genesis/bundle
  khóa/bundle initiate/thiếu operation/thiếu lịch sử/
  thiếu lịch sử per-snapshot/DELETE lịch sử) chạy xanh
  mới đóng defect, chưa tuyên
  bố đã đóng.
- Preflight 0020 không khẳng định lại inventory 46
  bảng/69 function hay ma trận grant 0019: drift bởi role
  đặc quyền sau 0019 nằm ngoài slice, chặn bằng vận hành
  (credential migrator offline/`NOLOGIN` giữa đợt, state
  assert executor, audit). Slice append-after-grants sau
  này theo cùng mẫu, bump số hàng state của chính nó.
- Tài khoản cũ vắng đầu khóa: unknown fail-closed tới
  slice backfill tường minh; tầng gọi phải hạn chế, không
  suy unlocked.
- Generation/epoch trần 1000000000 ở DB so `u64` domain:
  bản ghi cực đại cách ly phía tầng gọi.
- Endpoint/hiệu ứng/scheduler/mẫu thư/họ sổ/audit/outbox
  thật, crypto G2: residual §16#29 còn lại, không tick
  gate/nâng AC/khóa crypto.
