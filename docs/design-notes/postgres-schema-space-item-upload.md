# Design note: PostgreSQL schema upload tệp vào space (slice 0009)

- **Issue/Epic:** DuetVault backend persistence, slice upload
  tệp vào space (`upload`)
- **Tác giả:** Dev (phần schema space item upload)
- **Người duyệt:** Tech Lead (đã duyệt thu hẹp slice này đúng
  cụm upload một tệp vào space, brief slice 0009); Reviewer /
  Security Bug Hunter / Tester duyệt tiếp trong vòng vai
- **Trạng thái:** Nháp
- **Liên quan:** design note slice 0001
  (`postgres-schema-foundation.md`, giao thức CAS/giao dịch/thứ
  tự khóa và quy ước schema dùng lại; bảng `spaces`,
  `accounts`, `space_operation_ledger_entries` và
  `app.guard_fail` của slice đó là tiền điều kiện), design
  note slice 0006 (bảng `account_quota_ledger_entries` là tiền
  điều kiện thứ hai: mục quota item của slice đó là hàng chỉ
  mục đặt chỗ độc lập mà validator đối chiếu binding và trạng
  thái; đầu sổ quota ở lớp khóa 4d), design note slice 0007
  và 0008 (vị trí membership/cấu hình trong lớp khóa 5, upload
  xếp thứ năm tại slice này), domain `upload`
  (`SpaceItemUploadRecord`, `ExpectedUploadBinding`,
  `UploadBundle`, bốn trạng thái, bốn nguyên nhân dọn, thao
  tác cuối), domain `quota_ledger` (khẳng định
  reserve/convert/release mà hiệu ứng upload mint),
  `cto_policy` (TTL đặt chỗ 86400 giây, trần cửa sổ bằng chứng
  900 giây)

> **Giới hạn bằng chứng.** Đây là nháp thiết kế kèm một file
> SQL nháp
> (`backend/db/migrations/0009_space_item_upload.sql`). Chưa
> có DB thật, chưa chạy container, SQL chưa được PostgreSQL
> parse hay áp dụng, và tài liệu này **không phải bằng chứng
> G0/G1**, không tick gate nào. Mọi khẳng định "DB bảo đảm X"
> dưới đây nghĩa là "schema nháp được viết để bảo đảm X khi
> được áp dụng đúng sau slice 0001 và 0006", chưa được chứng
> minh trên PostgreSQL 17 thật.

## Vấn đề

Domain `upload` đã chốt aggregate đặt chỗ/commit một tệp vào
space: bundle đóng tối đa ba đối tượng, quota đặt chỗ đúng
tổng bundle, hàng rào lịch sử lúc đặt chỗ, máy trạng thái
`reserved → committed` hoặc `reserved → cleanup_pending →
closed`, và thao tác cuối cho idempotency thử lại. Sổ quota
slice 0006 đã lưu mục item mang đủ trục binding lịch sử để
dựng lại upload độc lập, nhưng chính bản ghi upload chưa có
nơi lưu: chưa hàng nào giữ trạng thái/CAS của upload, chưa
trọng tài nào chặn hai upload cùng một tệp cùng commit, và
chưa guard nào bắt hàng rào sống tại commit hay tương ứng
trạng thái giữa upload và mục quota dưới ghi đồng thời.
Domain thuần không thực thi được các điều đó; slice này ánh
xạ đúng aggregate đó, không hơn: không tham số commit lưu sẵn
(bằng chứng kiểm chứng khớp bundle khai nên tóm tắt suy ra
được), không cột verification/integrity/evidence, không cột
`reservation_ttl` (chỉ bất biến cửa sổ đặt chỗ), không hash/
khóa/tên đối tượng provider, không cột
secret/plaintext/token/email/name/filename/push/public/
attestation/assertion/digest/password/PII/path/grant/wipe
(`provider` và `destination` được phép xuất hiện trong tên
trục `provider_reserved`/`destination_connection_id`, đúng
bản ghi domain; `evidence` chỉ xuất hiện bên trong tên trục
`max_evidence_window_secs`).

## Đề xuất

### Phạm vi slice

Một bảng mới trong schema `app`, **không ALTER nào** (không
chạm bảng của slice 0001–0008, kể cả không thêm FK từ mục
quota slice 0006 trỏ về hàng upload: tương ứng hai phía do
validator deferred của slice này giữ, xem UP-B5), một file
SQL thuần PostgreSQL 17, `BEGIN … COMMIT`, không
role/grant/runner/dependency, áp dụng chỉ sau slice 0001 và
0006 (cần `app.accounts`, `app.spaces`,
`app.space_operation_ledger_entries`,
`app.account_quota_ledger_entries` và `app.guard_fail`;
slice 0002–0005, 0007, 0008 không phải tiền điều kiện của
SQL này, chỉ là các lớp khóa kề trước trong giao thức ghi):

| Đối tượng | Vai trò trong slice |
| --- | --- |
| `space_item_uploads` | Một hàng mỗi upload, trải phẳng `SpaceItemUploadRecord`: `upload_id` PK, `space_id` FK tới `spaces`, `item_id` mờ không FK, `reserve_operation_id` unique theo space, `actor_account_id`/`owner_at_reserve_account_id` FK tới `accounts`, `device_id`/`destination_connection_id` mờ không FK, hàng rào snapshot `epoch`/`policy_version`, ba trục bundle `numeric` nullable + `quota_bytes` bằng đúng tổng, `provider_reserved`, `reserved_at`/`deadline_at`/`last_event_at` giây nguyên (không `updated_at`; `last_event_at` là mốc vào trạng thái hiện tại), `max_evidence_window_secs`, `state` đóng 4 giá trị, `generation` chính xác theo trạng thái 0/1/1/2, trục trạng thái `committed_at`/`cleanup_cause`/`cleanup_since_at`/`closed_at`, và thao tác cuối trải phẳng. Partial unique `(space_id, item_id)` khi `committed`, một index phụ partial `(deadline_at)` khi `reserved`. |

Genesis là INSERT trực tiếp hàng `reserved` của lần đặt chỗ:
`generation = 0`, không trục trạng thái, không thao tác
cuối, `last_event_at = reserved_at`, hàng rào snapshot khớp
hàng `spaces` sống. Không mặc định nào trong DB: tầng gọi
truyền tường minh mọi trục như domain, schema không có
`DEFAULT`.

`generation` 0/1/1/2 là **phá lệ tường minh** so với quy ước
`generation` từ 1 của các slice trước: bản ghi domain mang
đúng các giá trị đó (đặt chỗ 0, commit/chờ dọn 1, đóng 2),
schema không dịch +1 để hai phía khỏi lệch nhau ở mọi lần
đọc/ghi và đối chiếu `resulting_generation` của sổ thao tác.

Tham số commit **không** lưu: domain chỉ commit khi bằng
chứng kiểm chứng có tập loại đúng bundle, kích thước thực
bằng kích thước khai và toàn bộ verified, nên tóm tắt kiểm
chứng của thao tác cuối suy ra từ chính bundle đang lưu
(đúng bất biến `rehydrate` của domain); thử lại commit được
cấp bằng chứng tươi và đối chiếu ở tầng gọi/domain, không
cần cột. Thiết bị và đích là UUID mờ **không FK**: sổ thiết
bị và kết nối cloud thuộc slice khác, và FK cũng không chứng
minh được thiết bị là máy chính/còn active hay đích còn phục
vụ tại thời điểm thao tác — điều đó thuộc ảnh chụp + bằng
chứng phía domain/tầng gọi. `item_id` mờ không FK vì chưa
có bảng tệp; partial unique committed là trọng tài một tệp
công bố tối đa một lần mỗi space.

### Trục đóng

- `state` ∈ {`reserved`, `committed`, `cleanup_pending`,
  `closed`} đúng `UploadState`; `cleanup_cause` ∈
  {`cancelled_by_actor`, `fence_changed`,
  `provider_definitive_failure`, `expired`} đúng
  `UploadCleanupCause`; `last_operation_kind` ∈ {`commit`,
  `cancel_by_actor`, `abort_by_system`} đúng
  `UploadOperationKind`; `last_operation_abort_cause` ∈
  {`fence_changed`, `provider_definitive_failure`} đúng
  `UploadAbortCause`.
- Bundle: ít nhất `bundle_original_bytes` hoặc
  `bundle_optimized_bytes` có mặt (chỉ preview là không hợp
  lệ), mỗi trục có mặt thuộc 1..18446744073709551615 nguyên
  (`trunc` + chặn `Infinity` loại phân số/`NaN`/vô cực như
  slice 0006), `quota_bytes` bằng đúng tổng ba trục
  `COALESCE` 0 và thuộc cùng miền dương `u64` của bản ghi —
  tổng vượt miền đó không dựng lại được ở domain nên CHECK
  chặn fail-closed.
- `epoch` thuộc 1..4294967295, `policy_version` thuộc
  1..1000000000: snapshot hàng rào lúc đặt chỗ, không phải
  hàng rào sống.
- Cửa sổ đặt chỗ: `1 ≤ deadline_at − reserved_at ≤ 86400`
  giây, tính trên epoch `numeric` chống tràn, không cột TTL
  lưu sẵn; trần là TTL đặt chỗ đã chốt ở `cto_policy`.
  `max_evidence_window_secs` thuộc 1..900, trần cửa sổ bằng
  chứng đã chốt lúc đặt chỗ và lưu cùng bản ghi như domain.
- Ma trận trạng thái hai chiều bằng `num_nonnulls` phản chiếu
  `rehydrate`: `reserved` không trục phụ, không thao tác
  cuối, `last_event_at = reserved_at`; `committed` có
  `committed_at` thuộc `[reserved_at, deadline_at)`,
  `last_event_at = committed_at`, thao tác cuối
  commit/actor là chính người tải, không abort cause;
  `cleanup_pending`/`closed` có cause + `cleanup_since_at`
  (hủy/abort thuộc `[reserved_at, deadline_at)`, `expired`
  tại/sau deadline), `closed_at ≥ cleanup_since_at`,
  `last_event_at` là mốc vào trạng thái, thao tác cuối theo
  cause (hủy: kind cancel + actor là người tải; fence/
  provider: kind abort + actor null + abort cause khớp
  cause; `expired`: không thao tác cuối).
  `last_operation_id ≠ reserve_operation_id` ở mọi trạng
  thái. Mọi UUID non-nil, mọi mốc giây nguyên.

### Unique trọng tài và index

- PK `upload_id` — một hàng mỗi upload, không tái dùng định
  danh upload.
- Unique `(space_id, reserve_operation_id)` — thử lại đặt
  chỗ cùng định danh thao tác trong cùng space va chạm thay
  vì đặt chỗ đôi; hai space trùng UUID thao tác vẫn hợp lệ ở
  hai sổ khác nhau, khử trùng vĩnh viễn theo khóa
  `(space_id, operation UUID)` thuộc sổ thao tác space của
  tầng gọi.
- Partial unique `(space_id, item_id) WHERE state =
  'committed'` — một tệp công bố tối đa một lần mỗi space;
  upload thứ hai cùng tệp vẫn đặt chỗ và dọn được nhưng không
  commit cạnh hàng đã commit.
- Index phụ duy nhất: partial `(deadline_at) WHERE state =
  'reserved'` cho quét hết hạn. Mọi truy cập còn lại theo PK
  hoặc unique đặt chỗ. Chưa EXPLAIN (không DB thật): chi phí
  ghi/validator chưa đo.

Unique/FK/CHECK vi phạm là lỗi PostgreSQL riêng (SQLSTATE/
tên constraint/`DETAIL` riêng), **không** phải lỗi guard
generic qua `app.guard_fail`. Tầng gọi rollback, map các lỗi
constraint đó sang mã generic phía ngoài, redact tên
constraint/SQLSTATE/`DETAIL`/định danh khỏi API/log, rồi
phân loại lại trong giao dịch mới (thử lại exact, xung đột,
hay lỗi thật) bằng sổ khử trùng vĩnh viễn của nó. Không
upsert ở đâu cả.

### Quy ước dùng lại từ slice 0001/0003–0008

UUID do ứng dụng cấp tường minh, cấm UUID nil mọi trục định
danh; mốc `timestamptz` giây nguyên; tập đóng là `text` +
CHECK; FK đều `ON DELETE RESTRICT ON UPDATE NO ACTION`,
không FK deferred nào trong slice này; guard raise một thông
điệp generic qua `app.guard_fail`, không `DETAIL`, không giá
trị hàng; cấm cột
secret/plaintext/token/email/name/filename/push/public/
attestation/assertion/digest/password/PII/path/grant/wipe
(checker quét từ cấm trên code đã strip comment/string, gồm
cả dạng `public_*` và `*_token`; `provider`/`destination`
không cấm vì trục bản ghi mang chúng); không role/grant/RLS,
không runner, không `DEFAULT` nào — mọi giá trị do tầng gọi
cấp. Cửa sổ đồng hồ DB [−300 giây, +60 giây] tại đúng hai
điểm: mốc đặt chỗ genesis và mốc sự kiện của mỗi UPDATE,
chống backdate/future-date một lần đặt chỗ hay chuyển trạng
thái. Giao dịch chờ quá cửa sổ phải fail và thử lại mốc
tươi, kết cục không-ghi (thử lại exact) không bị ảnh hưởng.

## Guard trong DB (UP-B1..UP-B6)

### UP-B1 — Genesis

INSERT chỉ genesis: `state = 'reserved'`,
`generation = 0`, mọi trục trạng thái và thao tác cuối null,
`last_event_at = reserved_at` trong cửa sổ đồng hồ, và
snapshot khớp bản sống đọc dưới `FOR SHARE` hàng `spaces`:
`owner_at_reserve_account_id = spaces.owner_account_id`,
`epoch = spaces.epoch`,
`policy_version = spaces.policy_version` (chuyển chủ hay
tiến hàng rào đồng thời tuần tự hóa): genesis muộn cho lần
đặt chỗ quyết ngoài cửa sổ không backdate/fresh-date được;
backfill là slice riêng thay guard tường minh, ngoài phạm vi
slice này. Guard genesis một mình không chứng minh phần còn
lại của bundle đặt chỗ — admission quota, ủy quyền, mục
quota và mục sổ thao tác thuộc giao dịch tầng gọi, hai mục
sau bị validator deferred bắt lại tại commit (UP-B5).

### UP-B2 — CAS chuyển đóng, cấm DELETE

UPDATE đúng +1 `generation`, đúng một chuyển đóng:
`reserved → committed`, `reserved → cleanup_pending` (bốn
cause, hình dạng cause/mốc/thao tác cuối do ma trận CHECK
ghim), hoặc `cleanup_pending → closed` giữ nguyên cause,
`cleanup_since_at` và toàn bộ thao tác cuối từng trục (đóng
không ghi thao tác mới). Mọi trục định danh/chủ thể/đích/
hàng rào snapshot/bundle/quota/`provider_reserved`/mốc đặt
chỗ/deadline/trần cửa sổ bằng chứng bất biến từng trục;
`last_event_at` không lùi và trong cửa sổ đồng hồ.
`committed` và `closed` terminal, `reserved` không nhảy
thẳng `closed`, DELETE cấm mọi trạng thái. Thử lại exact là
kết cục không-ghi của tầng gọi/domain, không bao giờ tới
UPDATE này; ghi phát lại fail ngay ở `generation`.

### UP-B3 — Hàng rào sống chỉ tại commit

Riêng chuyển `→ committed` đọc lại hàng `spaces` dưới
`FOR SHARE` và bắt chủ/epoch/`policy_version` sống bằng
đúng snapshot đặt chỗ: upload đặt chỗ dưới hàng rào đã đổi
không bao giờ công bố được. Validator deferred UP-B5 đòi lại
hàng rào sống một lần nữa cho snapshot `committed` tại
commit, nên giao dịch commit rồi mới chuyển chủ/tiến
`policy_version` trong cùng giao dịch (bundle commit kèm
transfer/policy) cũng bị từ chối, không chỉ thứ tự ngược
lại. Hủy bởi người tải, hủy hệ thống,
hết hạn và đóng **không** đòi hàng rào sống — đó là hướng
dọn dẹp an toàn, vẫn hợp lệ sau chuyển chủ hay tiến hàng
rào, đúng đường domain dựng lại theo binding lịch sử cho các
thao tác đó. Mốc sự kiện mọi UPDATE trong cửa sổ đồng hồ;
quan hệ deadline theo ma trận trạng thái (commit/hủy/abort
trước deadline, hết hạn tại/sau deadline, đóng không trước
mốc chờ dọn).

### UP-B4 — Giao thức ghi và thứ tự khóa

Đầu sổ lớp 1/2/4/4b/4c/4d mà bundle chạm tới khóa và ghi
theo thứ tự lớp trước aggregate nguồn lớp 5; trong lớp 5:
hàng space thứ nhất, membership thứ hai, cấu hình thứ ba,
lời mời thứ tư, upload thứ năm; mục audit/outbox/sổ thao
tác ghi sau lớp 5, không khóa đầu sổ lần đầu ở bước đó. Một
giao dịch mỗi bundle; nhiều chuyển trong một giao dịch lặp
bước CAS theo thứ tự hiệu ứng. Guard chỉ tự lấy `FOR SHARE`
hàng `spaces` đã nêu ở UP-B1/UP-B3, không khóa hộ tầng gọi
bất kỳ hàng nào khác; giao thức trên là nghĩa vụ tầng gọi để
tránh deadlock và để snapshot đọc dưới khóa là bản sống tại
điểm ghi.

### UP-B5 — Validator deferred tại commit

Validator chạy tại commit, sau toàn bộ bundle, nên mục
quota, mục sổ thao tác và bước chuyển trạng thái quota ghi
quanh hàng upload theo thứ tự bundle đều được. Bốn kiểm:

- (a) Mỗi snapshot xếp hàng: mục sổ thao tác space tồn tại
  cho `reserve_operation_id` và cho `last_operation_id`
  non-null của chính snapshot đó, nên thao tác trung gian bị
  bỏ khỏi sổ không commit nấp sau thao tác sau được.
  Fingerprint/family/kind/outcome/`resulting_generation`/
  `recorded_at` của mục sổ không so: slice 0001 không đóng
  các trục text đó cho họ này, chỉ pattern của chúng, nên
  không bịa taxonomy chuỗi; khử trùng vĩnh viễn vẫn thuộc
  giao thức sổ của tầng gọi (residual).
- (b) Mục quota binding tồn tại khớp exact
  `ExpectedUploadBinding` trên cột thật slice 0006:
  `account_id = owner_at_reserve_account_id`,
  `entry_kind = 'item'`, `entry_id = item_id`, cùng
  `space_id`, `bytes = quota_bytes`, `upload_id`,
  `reserve_operation_id`, `actor_account_id`, `device_id`,
  `owner_at_reserve_account_id`,
  `destination_connection_id`, `epoch`, `policy_version`,
  ba trục bundle từng trục, `provider_reserved`,
  `reserved_at`, `deadline_at`,
  `max_evidence_window_secs`. Không FK nào từ mục quota về
  hàng upload được thêm bằng ALTER; đẳng thức hai phía giữ
  bằng kiểm này tại mọi lần ghi hàng upload.
- (c) Tương ứng trạng thái quota chỉ xét hàng cuối: đọc lại
  hàng upload theo PK, chỉ áp khi `generation` đọc lại bằng
  `generation` snapshot, nên snapshot trung gian của bundle
  nhiều chuyển không bị xét với trạng thái quota cuối.
  `reserved`/`cleanup_pending` ⇒ mục quota `state =
  'reserved'` (quota vẫn giữ trong lúc chờ dọn);
  `committed` ⇒ `'used'` hoặc `'released'` với
  `converted_at` non-null (đã chuyển thành đã dùng, sau đó
  có thể giải phóng bởi xóa tệp/space); `closed` ⇒
  `'released'`/`release_cause = 'upload_closed'`.
  `converted_at`/`released_at` không so bằng mốc upload
  (residual).
- (d) Snapshot `committed` đòi lại hàng rào sống tại commit:
  đọc hàng `spaces` dưới `FOR SHARE`, chủ/epoch/
  `policy_version` sống bằng đúng snapshot đặt chỗ. Guard
  UP-B3 chỉ thấy hàng rào tại thời điểm UPDATE commit; kiểm
  này đóng đường giao dịch UPDATE commit trước rồi chuyển
  chủ/tiến hàng rào sau trong cùng giao dịch. Snapshot
  `reserved`/`cleanup_pending`/`closed` không đòi hàng rào
  sống ở validator, đúng hướng dọn dẹp UP-B3 (đặt chỗ rồi
  chuyển chủ trong cùng giao dịch tuần tự hóa như hai giao
  dịch: hàng `reserved` mang snapshot chủ cũ, commit sau đó
  bị chặn, dọn/đóng vẫn được).

Validator một mình không phải toàn bộ `rehydrate` của
domain: lịch sử chuyển do guard giữ lúc ghi, không quét lại
tại commit; validator + guard + ma trận CHECK cùng phản
chiếu trạng thái đã commit. Trigger chỉ nằm trên bảng
upload, nên space không có hàng upload nào là vô hình ở
đây: không hàng upload genesis nào bắt buộc, nhưng một lần
đặt chỗ đã ghi hàng mà thiếu mục quota hay mục sổ thao tác
thì không commit qua validator được.

### UP-B6 — Quy ước slice và checker

Lỗi guard generic một mã qua `app.guard_fail`, không
`DETAIL`, không phân biệt space thiếu, hàng rào lệch hay
chuyển cấm; unique/FK/CHECK là lỗi PostgreSQL riêng, tầng
gọi map generic + redact như trên. Cửa sổ đồng hồ đúng hai
điểm genesis/UPDATE. Không role/grant/RLS/runner.
`check_static.py` mở rộng theo mẫu slice 0008: inventory
chính xác bảng/cột (kiểu + nullability)/constraint/index/
function/trigger gồm deferred, hash chuẩn hoá đóng băng
từng object + toàn file, marker UP-B1..UP-B6 và mọi trần số
(`generation` 0..2, epoch, `policy_version` 1..1000000000,
trần cửa sổ bằng chứng 900, cửa sổ đặt chỗ 86400, byte
2^64−1, cửa sổ đồng hồ −300/+60) với số lần xuất hiện chính
xác; cấm ALTER, EXECUTE động, early RETURN, `OR TRUE`,
`ON CONFLICT`, `gen_random_uuid`; quét từ cấm trên code đã
strip comment/string và unquote identifier, gồm dạng
`public_*`/`*_token`. Chuẩn hoá hash chỉ gập khoảng
trắng PostgreSQL (space/tab/newline/CR/FF) và chữ thường
ASCII: khoảng trắng Unicode (non-breaking space, vertical
tab, em space — kể cả khi đứng cạnh dấu câu/`::` hay ở cuối
file, nơi bước siết dấu câu/cắt đầu-cuối của chuẩn hoá cũng
chỉ gập khoảng trắng PostgreSQL) và ký tự giống chữ
(Kelvin sign thay `k`) là ký tự định danh ở PostgreSQL nên
bị từ chối, không được coi là reformat. Mutation fixtures
chứng minh checker
từ chối biến thể yếu đi và chấp nhận từ cấm chỉ trong
comment cùng reformat thuần túy.

## Nghĩa vụ tầng gọi

DB slice này không tự cấp quyền đặt chỗ/commit và không lưu
hay chứng minh bất kỳ bằng chứng nào. Tầng gọi/domain mint
và kiểm mọi khẳng định trong cùng giao dịch/CAS với lần ghi
hàng upload:

- **Thẩm quyền đặt chỗ:** pha vòng đời space cho phép thêm
  tệp, ủy quyền `can_add` hiện tại của người tải, tài khoản
  còn hoạt động và thiết bị là máy chính tin cậy còn hoạt
  động (phiên chỉ-OTP/chưa tin cậy không bao giờ ánh xạ
  thành máy chính), đích là kết nối cloud của chủ đang phục
  vụ suy từ aggregate kết nối, ảnh chụp quota/admission/
  provider trong cửa sổ bằng chứng không dài hơn trần đã lưu
  và gắn đúng chủ/đích, xét dung lượng quota ứng dụng và
  provider (chưa biết dung lượng provider vẫn đặt chỗ quota
  ứng dụng với `provider_reserved = false`, không hứa gì ở
  provider). Guard genesis chỉ bắt snapshot khớp hàng rào
  sống, không kiểm bất kỳ điều nào trong số này.
- **Thẩm quyền commit:** hàng rào bản ghi đối chiếu vòng đời
  hiện tại (guard UP-B3 bắt phần chủ/epoch/`policy_version`
  sống bằng snapshot, phần pha/đích còn lại thuộc tầng gọi),
  ủy quyền `can_add` hiện tại, tài khoản/thiết bị máy chính,
  và bằng chứng kiểm chứng bundle do server suy — gắn đúng
  space/upload/tệp/đích, tập loại đúng bundle, kích thước
  thực bằng khai, toàn bộ verified, cửa sổ chứa `now`, bắt
  đầu không trước mốc đặt chỗ và không dài hơn
  `max_evidence_window_secs` đã lưu. DB không lưu/chứng minh
  bằng chứng; commit sai bằng chứng mà tầng gọi vẫn ghi sẽ
  qua được DB nếu hàng rào sống khớp — đó là residual của
  mọi slice schema, đóng bằng mint khẳng định ở tầng gọi.
- **Hủy/abort/hết hạn/đóng:** hủy chỉ chính người tải từ máy
  chính còn hoạt động, không đòi `can_add`/tư cách thành
  viên/hàng rào sống; abort hệ thống bằng bằng chứng gắn
  đúng space/upload/tệp/cause trong cửa sổ bằng chứng; hết
  hạn bởi worker quét partial index deadline; đóng chỉ bằng
  bằng chứng dọn `Complete` tập loại khớp bundle và byte
  quan sát trong `0..=quota_bytes`. DB chỉ giữ hình dạng
  trạng thái/cause/thao tác cuối, không chứng minh bằng
  chứng dọn.
- **Hiệu ứng đúng một lần cùng bundle:** mỗi chuyển ghi hàng
  upload cùng giao dịch với hiệu ứng của nó đúng một lần và
  đúng thứ tự đóng của domain — quota (reserve/convert/
  release qua khẳng định sổ quota slice 0006), provider
  (đặt chỗ/chuyển/giải phóng chỉ khi `provider_reserved`),
  công bố tệp + tăng `manifest_version` hàng `spaces` tại
  commit, audit `ItemAdded` vào sổ nhật ký space, outbox
  thông báo phía kia chốt tài khoản người nhận tại thời
  điểm commit, và mục sổ thao tác space cho định danh thao
  tác. Thử lại exact không phát lại hiệu ứng nào; validator
  UP-B5 chỉ bắt sự tồn tại của mục quota/mục sổ và tương ứng
  trạng thái quota, không chứng minh audit/outbox/provider/
  `manifest_version` đã ghi.
- **Khử trùng vĩnh viễn A-B-A:** aggregate chỉ nhớ thao tác
  cuối; tầng gọi khử trùng định danh thao tác vĩnh viễn trên
  sổ thao tác space khóa `(space_id, operation UUID)` gồm cả
  `reserve_operation_id`, tra trước khi gọi domain, ghi sau
  kết cục đã ghi trong cùng giao dịch, và không tái dùng
  `upload_id`/`item_id`/`operation_id` bao giờ. Thử lại đặt
  chỗ exact trả bản ghi đã có không phát lại hiệu ứng đặt
  chỗ; cùng định danh khác tham số là xung đột. Unique DB là
  trọng tài cuối, không thay giao thức sổ.
- **Không ép validator chạy sớm:** tầng gọi không bao giờ
  `SET CONSTRAINTS` (kể cả `ALL`) `IMMEDIATE` cho trigger
  validator upload rồi sửa mục quota/mục sổ/hàng `spaces`
  trong cùng giao dịch; tương ứng UP-B5 chỉ được xét khi
  trigger chạy (xem Residual).
- **Thứ tự khóa UP-B4** và một giao dịch mỗi bundle; đường
  dữ liệu chunk ngoài domain xét lại quyền từng request, tên
  tạm do server sinh, không ghi vượt kích thước khai; không
  bắt đầu chép chuyển chủ khi còn upload chưa đóng; rate-
  limit endpoint upload/nộp bằng chứng. Trần upload đồng
  thời và hạn mức gói trả phí chưa chốt, không quyết ở slice
  này.

## Bảo mật và riêng tư

Hàng upload chỉ mang định danh mờ, trục bundle/quota, hàng
rào snapshot, mốc và trạng thái: không tên tệp, không nội
dung, không hash/khóa/tên đối tượng provider, không email/
token/secret. Lỗi guard một mã generic không `DETAIL`;
unique/FK/CHECK là lỗi PostgreSQL riêng tầng gọi phải map
mã generic và redact tên constraint/SQLSTATE/`DETAIL`/định
danh khỏi API/log, nếu không va chạm unique đặt chỗ/commit
sẽ lộ sự tồn tại của upload/tệp trong space. Guard không
chống role có quyền cao/tắt trigger — role/grant/RLS thuộc
slice sau với DB thật. Partial unique committed và unique
đặt chỗ là trọng tài toàn vẹn, không phải kiểm quyền: tầng
gọi vẫn phải xét thẩm quyền trước mọi lần ghi, DB không biết
ai đang gọi.

## Phương án khác

- **FK từ mục quota về hàng upload bằng ALTER slice 0006:**
  bị loại. Slice này không ALTER bảng cũ; FK đó cũng chỉ
  chứng minh hàng upload tồn tại, không chứng minh binding
  khớp từng trục hay tương ứng trạng thái, hai điều validator
  deferred đã giữ tại mọi lần ghi hàng upload.
- **Lưu tham số commit/bằng chứng:** bị loại. Tóm tắt kiểm
  chứng suy ra từ bundle vì commit chỉ hợp lệ khi thực bằng
  khai và verified; lưu thêm trục bằng chứng sẽ nhân đôi
  nguồn sự thật và mời cột hash/provider vào schema.
- **Dịch `generation` +1 cho khớp quy ước slice trước:** bị
  loại. Bản ghi domain và `resulting_generation` sổ thao tác
  mang giá trị gốc 0/1/1/2; dịch ở DB tạo lệch ở mọi biên.
- **Validator tức thời thay vì deferred:** bị loại. Bundle
  ghi mục quota/mục sổ/chuyển trạng thái quota quanh hàng
  upload theo thứ tự khóa; kiểm tức thời sẽ chặn thứ tự ghi
  hợp lệ và ép khóa đầu sổ muộn, phá giao thức UP-B4.
- **Unique `item_id` toàn cục hoặc mọi trạng thái:** bị
  loại. Domain cho phép đặt chỗ lại cùng tệp sau khi upload
  trước dọn/đóng; chỉ công bố là duy nhất, nên partial unique
  đúng trạng thái `committed` theo space.
- **FK thiết bị/đích:** bị loại như các slice trước: FK
  không chứng minh máy chính/active hay đích còn phục vụ,
  và hai aggregate đó chưa có bảng trong phạm vi tiền điều
  kiện của slice này.
- **Cột `reservation_ttl` lưu sẵn:** bị loại. Deadline và
  mốc đặt chỗ đã xác định cửa sổ; cột thứ ba chỉ tạo trục
  lệch nhau phải giữ đẳng thức.

## Ánh xạ còn lại → phần sau

| Aggregate/phần | Trạng thái |
| --- | --- |
| Danh tính, vòng đời space, tệp/xóa tệp, thông báo, cloud/backup/transfer, vé truy cập | Slice sau; `item_id`/`device_id`/`destination_connection_id` ở đây là UUID mờ chờ các bảng đó |
| Purge hàng `closed`, retention mục sổ/quota, backfill upload có trước slice này | Chưa thiết kế; DELETE cấm, backfill cần slice riêng thay guard |
| Role/grant/RLS, runner, parse/apply trên PostgreSQL 17 thật | G1 với DB dùng-một-lần |
| Vé proxy/B-S2, gia hạn/resume upload, trần upload đồng thời, hạn mức gói O11/O12 | Chưa chốt, không quyết ở slice này |

## Kế hoạch chia việc

Slice này là một phần lớn duy nhất qua vòng vai: Dev triển
khai đúng bốn file (migration, design note này, mở rộng
`check_static.py`, cập nhật `backend/db/README.md`), không
commit/push; Reviewer, Security Bug Hunter và Tester duyệt
tiếp; Tech Lead chốt commit sau các vòng duyệt. Hash/
inventory slice 0001–0008 không đổi một byte.

## Kiểm thử

- `python3 backend/db/check_static.py` thoát 0, gồm fixture
  slice 0009: genesis sai `generation`/có thao tác cuối/lệch
  hàng rào sống/lệch chủ, CAS +2, `reserved → closed` nhảy
  cóc, commit tại/sau deadline, commit lệch hàng rào sống,
  đòi hàng rào sống ở hủy/abort/đóng, hết hạn trước
  deadline, đóng trước `cleanup_since_at`, sửa trục
  bundle/quota/epoch sau genesis, tổng bundle lệch
  `quota_bytes`, bundle chỉ preview, trục bundle 0/phân số/
  vô cực, trần cửa sổ bằng chứng và cửa sổ đặt chỗ nới,
  `last_operation_id` trùng `reserve_operation_id`, abort
  mang actor, `expired` mang thao tác cuối, bỏ partial
  unique committed, bỏ predicate partial index reserved, bỏ
  kiểm mục quota/mục sổ của validator, validator xét
  snapshot trung gian, đảo kiểm hàng rào sống tại commit
  của validator (chủ/epoch/`policy_version`), validator tức
  thời, DELETE, backdate
  nới cửa sổ, cột email/token/filename/`public_*`/`*_token`,
  ALTER thêm FK quota→upload, identifier quoted lẫn
  hoa/thường, khoảng trắng non-breaking/vertical-tab/em
  space (kể cả cạnh dấu câu/`::`/cuối file) và ký tự Kelvin
  giống `k` đều bị từ chối; từ cấm chỉ trong
  comment và reformat thuần túy được chấp nhận.
- Kiểm thử domain `upload` xanh để chứng minh slice không
  chạm domain.
- Parse/apply/CAS đua/deadlock/EXPLAIN chờ PostgreSQL 17
  thật ở G1; checker tĩnh không phải bằng chứng áp dụng.

## Residual

- Thẩm quyền reserve/commit, bằng chứng kiểm chứng/dọn,
  ảnh chụp quota/admission/provider và trạng thái đích/
  thiết bị/tài khoản đều do domain/tầng gọi mint+kiểm cùng
  giao dịch; DB không lưu/chứng minh bằng chứng, nên tầng
  gọi ghi sai thẩm quyền mà hình dạng đúng vẫn qua DB.
- Hiệu ứng quota/provider/audit/outbox/`manifest_version`
  đúng một lần cùng bundle thuộc tầng gọi; validator chỉ
  bắt mục quota/mục sổ tồn tại và tương ứng trạng thái
  quota, không chứng minh các hiệu ứng còn lại.
- Khử trùng A-B-A trên sổ thao tác space thuộc tầng gọi;
  fingerprint mục sổ không so ở validator, nên mục sổ sai
  fingerprint vẫn qua nếu định danh đúng.
- Không hàng upload genesis nào bắt buộc (space không có
  upload là vô hình với validator), nhưng reserve đã ghi
  hàng mà thiếu mục quota/mục sổ thì không commit được.
- Backfill upload có trước slice này, purge hàng `closed`
  và retention mục quota/mục sổ chưa chốt: purge mục quota
  hay mục sổ trong lúc hàng upload còn được ghi sẽ làm
  validator từ chối lần ghi sau, nên lịch purge phải giữ
  hai mục ít nhất tới khi hàng upload terminal và hết nhu
  cầu ghi; đẳng thức `converted_at`/`released_at` với mốc
  upload không kiểm.
- Mục quota chuyển sang sổ chủ mới sau commit (transfer
  slice 0006) không xếp hàng validator này vì hàng upload
  `committed` không còn lần ghi nào; bundle commit kèm
  transfer/policy trong cùng giao dịch bị validator UP-B5(d)
  từ chối ở hàng rào sống tại commit, trừ đường ép trigger
  chạy sớm ở mục dưới.
- Tương ứng UP-B5 (mục sổ, binding/trạng thái quota, hàng
  rào sống của snapshot `committed`) chỉ được xét khi
  validator deferred chạy, tức tại commit của giao dịch ghi
  hàng upload. Tầng gọi ép trigger chạy sớm bằng
  `SET CONSTRAINTS ... IMMEDIATE` rồi sửa mục quota/mục
  sổ/hàng `spaces` trong cùng giao dịch, hoặc sửa mục quota
  trong một giao dịch riêng sau đó (ví dụ giải phóng quota
  khi upload còn `cleanup_pending`), sẽ không bị xét lại
  cho tới lần ghi hàng upload tiếp theo — hàng terminal thì
  không bao giờ. Đây là residual giao thức tầng gọi của mọi
  validator deferred trong các slice: cấm `SET CONSTRAINTS`
  trên trigger này và giữ hiệu ứng đúng một lần cùng bundle;
  đóng hẳn cần trigger trên bảng quota/sổ/`spaces` thuộc
  slice sau, ngoài phạm vi không-ALTER của slice này, và
  role/grant ở G1 không thu hồi được `SET CONSTRAINTS`.
- Chi phí validator deferred (đọc mục sổ, mục quota và hàng
  cuối tại commit) và tranh chấp khóa lớp 5 vị trí thứ năm
  chưa đo; quét hết hạn qua partial index chưa EXPLAIN.
- Parse/apply/CAS đua unique/trigger/deadlock chờ PostgreSQL
  17 thật ở G1. Trần quota, O11/O12 và trần upload đồng
  thời chưa chốt, không quyết ở slice này.
