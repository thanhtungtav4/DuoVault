# Design note: PostgreSQL schema lưu trữ cloud của space (slice 0013)

- **Issue/Epic:** DuetVault backend persistence, slice lưu trữ
  cloud của space (`space_cloud_migration`, FR-12)
- **Tác giả:** Dev (phần schema space cloud storage)
- **Người duyệt:** Tech Lead (đã duyệt thu hẹp slice này đúng
  aggregate `SpaceCloudStorage` của một space, brief slice
  0013); Reviewer / Security Bug Hunter / Tester duyệt tiếp
  trong vòng vai
- **Trạng thái:** Nháp
- **Liên quan:** design note slice 0001
  (`postgres-schema-foundation.md`, giao thức CAS/giao dịch/thứ
  tự khóa và quy ước schema dùng lại; `spaces`,
  `space_operation_ledger_entries` và `app.guard_fail` của
  slice đó là tiền điều kiện), design note slice 0011 (kết nối
  cloud tài khoản: PK `cloud_connection_id`, UNIQUE
  `storage_connection_id` và trạng thái phục vụ suy từ chính
  aggregate kết nối là tiền điều kiện của mọi cặp đích/nguồn
  ở slice này), design note slice 0012 (hàng đổi email đứng
  đầu lớp khóa 5; slice này chèn hàng lưu trữ ngay sau hàng
  space, xem SCM-B4), domain `space_cloud_migration`
  (`SpaceCloudStorageRecord`, sáu pha đóng, chín loại
  fingerprint thao tác cuối gồm genesis, tám mutation,
  `recorded_floor`), domain `cloud_connection` (provider đóng
  google_drive/one_drive, trạng thái phục vụ
  usable/usable_degraded/locked_cloud), domain
  `space_operation_ledger` (khử trùng vĩnh viễn theo khóa
  `(space_id, operation UUID)`), domain `quota_ledger` (bản
  sao chuyển cloud, hold/release và miễn tính trùng có điều
  kiện), domain `sensitive_action` (xác thực lại cục bộ
  vault_password/biometric_current_set, hạn chế chờ đổi
  email), `cto_policy` (trần cửa sổ khẳng định)

> **Giới hạn bằng chứng.** Đây là nháp thiết kế kèm một file
> SQL nháp
> (`backend/db/migrations/0013_space_cloud_storage.sql`). Chưa
> có DB thật, chưa chạy container, SQL chưa được PostgreSQL
> parse hay áp dụng, và tài liệu này **không phải bằng chứng
> G0/G1**, không tick gate nào, không tuyên bố AC nào đạt. Mọi
> khẳng định "DB bảo đảm X" dưới đây nghĩa là "schema nháp
> được viết để bảo đảm X khi được áp dụng đúng sau slice
> 0001, 0011 và 0012", chưa được chứng minh trên PostgreSQL
> 17 thật.

## Vấn đề

Domain `space_cloud_migration` đã chốt aggregate lưu trữ
cloud của một space (FR-12): con trỏ đích là cặp định danh
kết nối cloud + kết nối lưu trữ của cùng một aggregate kết
nối thuộc chủ space, tối đa một lần chuyển chưa terminal
sang cloud cá nhân dự phòng khác của cùng chủ qua sáu pha
đóng (idle, copying, verified, failed/aborted cleanup
pending, source cleanup pending), ghi đóng băng ở mọi pha
khác idle, và thao tác cuối cho idempotency thử lại. Nhưng
bản ghi chưa có nơi lưu: chưa hàng nào giữ con trỏ đích/CAS
của aggregate, chưa guard nào bắt máy trạng thái tám chuyển
đóng hay sàn `generation` của `rehydrate` dưới ghi đồng
thời, chưa validator nào bắt cặp đích/nguồn bị ghép chéo
giữa hai kết nối hay hai chủ. Domain thuần không thực thi
được các điều đó; slice này ánh xạ đúng aggregate đó, không
hơn: mỗi trục lưu đúng một lần, trục suy ra được không nhân
đôi cột, không cột `updated_at`, không cột
secret/plaintext/token/email/name/filename/push/public/
attestation/assertion/digest/password/PII/path/wipe/
evidence/grant độc lập (checker quét từ cấm trên code đã
strip comment/string và unquote identifier, gồm dạng
`public_*`/`*_token` và mọi identifier mang các mảnh đó;
`provider`/`oauth` được phép trong trục bản ghi vì đó là
trục gắn kết đóng của domain, literal đóng `vault_password`
bị strip cùng string literal, và trục kết luận kiểm chứng
đặt tên `verify_conclusion` để `verification` không xuất
hiện trong code).

Ứng viên slice khác bị loại ở vòng này: vòng đời space
(FR-15 sở hữu chuyển chủ/xóa; slice này chỉ quan sát commit
chuyển chủ khi idle như domain), sao lưu két/đóng tài khoản,
thông báo và vé truy cập để slice sau, xem bảng ánh xạ.

## Đề xuất

### Phạm vi slice

Một bảng mới trong schema `app`, **không ALTER nào** (không
chạm bảng của slice 0001–0012, kể cả không thêm cột cặp đích
vào `spaces`: hàng rào kỳ vọng khi dựng lại suy từ hàng
space + hàng này ở tầng gọi), một file SQL thuần PostgreSQL
17, `BEGIN … COMMIT`, không role/grant/runner/dependency, áp
dụng chỉ sau slice 0001, 0011 và 0012 (cần `app.accounts`,
`app.spaces`, `app.space_operation_ledger_entries`,
`app.account_cloud_connections` và `app.guard_fail`):

| Đối tượng | Vai trò trong slice |
| --- | --- |
| `space_cloud_storages` | Một hàng mỗi space, trải phẳng `SpaceCloudStorageRecord` + fingerprint thao tác cuối: PK `space_id` FK tới `spaces`, FK composite deferrable `(space_id, owner_account_id)` tới `spaces`, cặp đích hiện tại (hai FK từng trục tới PK/UNIQUE của 0011), `phase` đóng sáu giá trị, trục lần chuyển đang chạy (migration, cặp nguồn, cặp đích chuyển, tổng đối tượng/byte, đã chép hai trục, hàng rào epoch/policy_version), `last_migration_id`, `created_at`/`generation` 1..1000000000/`last_event_at` giây nguyên (không `updated_at`), và thao tác cuối trải phẳng: định danh, kind đóng chín giá trị, base/resulting generation, resulting phase/cặp đích/đã chép, operation epoch/policy_version, và các trục theo kind (actor, thiết bị mờ, method, mode, chủ cũ, provider/tham chiếu/gắn kết phạm vi/trạng thái phục vụ hai phía, dung lượng trống, ảnh chụp quota ba trục byte, kết luận kiểm chứng, chủ thể hủy, loại/kết luận dọn, phía mất ủy quyền). Chỉ PK là unique, không index phụ. |

Genesis là INSERT trực tiếp hàng `idle` trong bundle tạo
space: `generation = 1`, base 0, kind `genesis`, không
`last_migration_id`, `created_at = last_event_at` trong cửa
sổ đồng hồ DB và bằng đúng `spaces.created_at` với chủ khớp
hàng `spaces`, đọc `FOR SHARE`. Không mặc định nào trong
DB: tầng gọi truyền tường minh mọi trục như domain, schema
không có `DEFAULT`. Số đếm đối tượng/byte là `numeric`
nguyên trong miền u64 (kiểm `trunc` + chặn `Infinity` +
khoảng 0..18446744073709551615), không `bigint` tràn miền
domain.

### Dựng lại trục domain từ cột

Mọi trục của `SpaceCloudStorageRecord` và fingerprint thao
tác cuối dựng lại được từ hàng này, kể cả các trục suy không
có cột riêng:

| Trục domain | Nguồn trên hàng |
| --- | --- |
| `space_id`, `owner`, `destination` | `space_id` (PK/FK), `owner_account_id`, cặp `destination_*_connection_id` |
| `phase`, `created_at`, `generation`, `last_event_at`, `last_migration_id` | cột cùng tên (`phase` là `text` đóng) |
| lần chuyển đang chạy: migration/from/to/totals/copied/fence epoch + policy | `migration_id`, cặp `from_*`, cặp `to_*`, `total_objects`/`total_bytes`, `copied_objects`/`copied_bytes`, `fence_epoch`/`fence_policy_version`, non-null đúng pha active |
| **suy 1:** `fence_owner` | `owner_account_id` khi active (domain bắt hàng rào chủ bằng chủ hàng; guard giữ chủ bất biến suốt lần chuyển) |
| thao tác cuối: id, base/resulting generation, resulting phase/destination/copied | `last_operation_id`, `base_generation`, `resulting_generation`, `resulting_phase`, cặp `resulting_destination_*`, `resulting_copied_objects`/`resulting_copied_bytes`, exact với trục hàng ở CHECK riêng |
| **suy 2:** `recorded_at` thao tác cuối | `last_event_at` (mọi ghi đều ghi thao tác cuối tại mốc sự kiện của chính nó, genesis gồm) |
| fingerprint genesis: owner/destination/provider/ref/binding/serving | `owner_account_id`, cặp đích, `destination_provider`, `destination_provider_account_ref_id`, `destination_oauth_scope_binding_id`, `destination_serving` |
| fingerprint begin: migration/mode/actor/device/method/from/to/provider hai phía/ref/binding/serving hai phía/epoch/policy/totals/free/quota | `migration_id`, `mode`, `actor_account_id`, `device_id`, `method`, cặp `from_*`/`to_*`, `source_*`/`destination_*` provider axes, `operation_epoch`/`operation_policy_version` (bằng hàng rào), `total_*`, `free_space_bytes`, `quota_used_bytes`/`quota_reserved_bytes`/`quota_limit_bytes` |
| **suy 3:** fingerprint begin source/destination owner, owner | `owner_account_id` (cả ba bằng chủ hàng ở domain; validator bắt cặp nguồn/đích thuộc đúng chủ này) |
| fingerprint progress/verify: migration/from/to/epoch/policy/copied (+ conclusion ở verify) | `migration_id`, cặp route, `operation_*`, `copied_*` (+ `verify_conclusion`) |
| fingerprint abort: migration/by/actor/device/from/to/epoch/policy | `migration_id`, `aborter`, `actor_account_id`, `device_id`, cặp route, `operation_*` (ảnh chụp tự do, không so hàng rào) |
| fingerprint commit: migration/actor/device/from/to/destination provider axes/serving/epoch/policy | `migration_id`, `actor_account_id`, `device_id`, cặp route, `destination_*` provider axes, `operation_*` (bằng hàng rào) |
| fingerprint confirm cleanup: migration/from/to/epoch/policy/cleanup kind/conclusion | `migration_id` khi còn active hoặc `last_migration_id` khi confirmed đã xóa trục active, cặp route (giữ lại trên hàng idle đúng hình dạng confirmed), `operation_*`, `cleanup_kind`, `cleanup_conclusion` |
| **suy 4:** fingerprint confirm `cleanup_destination` | `to_*` khi `partial_destination_copy`, `from_*` khi `source_copy` (nghĩa vụ dọn suy từ pha + route như domain `cleanup_obligation`) |
| fingerprint observe authorization lost: migration/from/to/epoch/policy/side | `migration_id`, cặp route, `operation_*` (ảnh chụp tự do), `authorization_lost_side` non-null |
| fingerprint observe ownership transfer: old/new owner, new destination, provider axes, serving, epoch/policy | `old_owner_account_id`, `owner_account_id` là chủ mới, cặp đích, `destination_*` provider axes, `operation_*` (ảnh chụp tự do) |
| **suy 5:** fingerprint owner của progress/verify/abort/commit/confirm/observe-auth và destination owner của commit/observe-transfer | `owner_account_id` ở mọi hình dạng đó |

### Trục đóng

- `phase`/`resulting_phase` ∈ {`idle`, `copying`,
  `verified`, `failed_cleanup_pending`,
  `aborted_cleanup_pending`, `source_cleanup_pending`} đúng
  `SpaceCloudMigrationPhase`; `last_operation_kind` ∈
  {`genesis`, `begin`, `progress`, `verify`, `abort`,
  `commit`, `confirm_cleanup`,
  `observe_authorization_lost`,
  `observe_ownership_transfer`} đúng chín biến thể
  fingerprint; `method` null hoặc ∈ {`vault_password`,
  `biometric_current_set`}; `mode` null hoặc ∈ {`manual`,
  `automatic`}; provider hai phía null hoặc ∈
  {`google_drive`, `one_drive`} (`Unknown` không có literal);
  serving hai phía null hoặc ∈ {`usable`, `usable_degraded`,
  `locked_cloud`}; `verify_conclusion` null hoặc ∈
  {`verified`, `missing`, `mismatch`}; `aborter` null hoặc ∈
  {`owner`, `system`}; `cleanup_kind` null hoặc ∈
  {`partial_destination_copy`, `source_copy`};
  `cleanup_conclusion` null hoặc ∈ {`confirmed`,
  `authorization_lost`}; `authorization_lost_side` null hoặc
  ∈ {`source`, `destination`, `both`}. Mọi giá trị `Unknown`
  của domain bị từ chối fail-closed vì không có literal.
- Ma trận pha hai chiều bằng `num_nonnulls` phản chiếu
  `rehydrate`: pha active mang đủ migration, hai đầu route,
  tổng, đã chép, hàng rào (11 trục), hai đầu route khác nhau
  ở cả hai trục định danh, đã chép không vượt tổng từng
  trục, `last_migration_id = migration_id`, `verified` và
  `source_cleanup_pending` chép đủ cả hai trục; `idle` không
  trục active nào, và cặp route chỉ giữ lại đúng khi thao tác
  cuối là confirm cleanup `confirmed` (dấu vết fingerprint),
  mọi hình dạng idle khác route null cả bốn trục. Con trỏ
  đích theo pha: copying/verified/failed/aborted ở nguồn,
  source cleanup pending ở đích chuyển, idle confirmed ở đầu
  mà `cleanup_kind` để lại hiện tại (partial về nguồn, source
  ở đích chuyển), idle còn lại theo kind không route.
- Ma trận thao tác cuối hai chiều theo kind trên 24 trục
  nullable: `mode` chỉ begin (manual bắt actor là chủ +
  thiết bị + method đóng; automatic actor/thiết bị/method
  null và nguồn `usable_degraded`); `method` chỉ begin
  manual; actor/thiết bị chỉ begin manual, abort bởi chủ
  (actor là chủ + thiết bị; abort hệ thống cả hai null) và
  commit (cả hai null, hoặc actor là chủ + thiết bị);
  `old_owner_account_id` chỉ observe ownership transfer và
  khác chủ hiện tại; trục nguồn + dung lượng trống + quota
  ba trục chỉ begin, đủ non-null ở đó, nguồn không
  `locked_cloud`, đích `usable`, cấm cùng provider + cùng
  tham chiếu tài khoản provider, `free_space_bytes >=
  total_bytes`, `quota_used_bytes + quota_reserved_bytes <=
  quota_limit_bytes` **không cộng `total_bytes`** (bản sao
  miễn tính trùng có điều kiện, một định nghĩa duy nhất với
  domain); trục provider đích chỉ genesis/begin/commit/
  observe ownership transfer, serving đích không
  `locked_cloud` ở genesis/observe và `usable` ở
  begin/commit; `verify_conclusion` chỉ verify, `aborter`
  chỉ abort, `cleanup_*` chỉ confirm cleanup,
  `authorization_lost_side` chỉ observe authorization lost
  và non-null ở đó; operation epoch/policy null đúng genesis
  và non-null mọi kind sau, bằng hàng rào ở
  begin/progress/verify/commit/confirm cleanup khi hàng rào
  còn trên hàng (confirmed đã xóa hàng rào nên trục thao tác
  mang giá trị hàng rào một mình trên hàng idle; guard trói
  trục thao tác của cả hai kết luận confirm exact vào hàng
  rào cũ lúc ghi), ảnh chụp tự do ở
  abort/observe authorization lost/observe ownership
  transfer không so hàng rào. Thiết bị và tham chiếu/gắn kết
  provider là UUID mờ không FK; actor/chủ cũ FK tới
  `accounts`.
- Ma trận khả thi + sàn `generation` chính xác theo
  `recorded_floor`: genesis idle generation đúng 1, không
  last migration, mốc sự kiện bằng mốc tạo; begin copying
  sàn 2 chép 0/0; progress copying sàn 3 chép khác 0/0;
  verify verified chép đủ hoặc missing/mismatch về failed,
  sàn 3 cộng một ghi progress khi đã chép khác 0; abort về
  aborted và observe authorization lost về failed cùng sàn
  3 cộng progress; commit source cleanup pending sàn 4 cộng
  progress; confirm confirmed idle sàn 4 partial / 5 source
  với last migration non-null; confirm authorization lost
  giữ pha chờ dọn đúng loại dọn, sàn 4/5 cộng progress;
  observe ownership transfer idle sàn 2 khi chưa từng
  chuyển, 5 khi còn dấu last migration. Resulting
  generation = generation = base + 1, resulting
  phase/destination exact trục hàng, resulting copied bằng
  đã chép khi active và 0/0 khi idle. `created_at ≤
  last_event_at`, mọi mốc giây nguyên, mọi UUID non-nil kể
  cả trục nullable, hàng rào epoch 1..4294967295 và
  policy_version 1..1000000000. Trần `generation`
  1000000000 là trần nháp của slice.

### Unique và index

- PK `space_id`: một hàng lưu trữ mỗi space, không hàng thứ
  hai, không tái dùng sau xóa space (DELETE cấm, xem
  SCM-B2). Không unique/index phụ nào: định danh thao tác khử
  trùng vĩnh viễn theo khóa `(space_id, operation UUID)`
  thuộc sổ thao tác space của tầng gọi, không phải unique
  trên hàng này (hàng chỉ nhớ thao tác cuối, A-B-A thuộc tầng
  gọi); định danh lần chuyển cũng không unique trên hàng này
  vì hàng chỉ nhớ lần chuyển active/cuối, không tái dùng
  `migration_id` qua nhiều lần chuyển là nghĩa vụ tầng gọi.
  Quét lần chuyển treo theo pha/mốc sự kiện, nếu cần, là
  index của slice vận hành sau khi có DB thật và EXPLAIN —
  slice này không bịa index chưa đo.
- FK từng trục đích/nguồn/đích chuyển tới PK/UNIQUE của
  0011 chỉ chứng minh từng định danh tồn tại riêng lẻ; tính
  nhất quán cặp + chủ của mỗi đầu route là validator
  deferred SCM-B5, vì 0011 không có unique composite
  (cloud, storage, owner) để FK composite trỏ tới mà không
  ALTER slice cũ.

Unique/FK/CHECK vi phạm là lỗi PostgreSQL riêng (SQLSTATE/tên
constraint/`DETAIL` riêng), **không** phải lỗi guard generic
qua `app.guard_fail`. Tầng gọi rollback, map các lỗi
constraint đó sang mã generic phía ngoài, redact tên
constraint/SQLSTATE/`DETAIL`/định danh khỏi API/log, rồi phân
loại lại trong giao dịch mới (thử lại exact, xung đột, hay
lỗi thật) bằng sổ khử trùng vĩnh viễn của nó. Không
`ON CONFLICT`/upsert ở đâu cả: va unique là tín hiệu phân
loại lại, không phải đường ghi tắt.

### Quy ước dùng lại từ slice 0001/0011/0012

UUID do ứng dụng cấp tường minh, cấm UUID nil mọi trục định
danh kể cả nullable; mốc `timestamptz` giây nguyên; tập đóng
là `text` + CHECK; FK `ON DELETE RESTRICT ON UPDATE NO
ACTION`, đúng một FK composite deferrable (space, owner) để
bundle chuyển chủ ghi hàng `spaces` và hàng này theo thứ tự
nào trong một giao dịch cũng được; guard raise một thông
điệp generic qua `app.guard_fail`, không `DETAIL`, không giá
trị hàng; cấm cột secret/plaintext/token/email/name/
filename/push/public/attestation/assertion/digest/password/
PII/path/wipe/evidence/grant độc lập (checker quét từ cấm
trên code đã strip comment/string và unquote identifier, gồm
dạng `public_*`/`*_token` và identifier mang mảnh cấm;
`provider`/`oauth` được phép trong trục bản ghi); không
role/grant/RLS, không runner, không `DEFAULT` nào — mọi giá
trị do tầng gọi cấp. Cửa sổ đồng hồ DB [−300 giây, +60 giây]
tại đúng hai điểm: mốc sự kiện genesis và mốc sự kiện của mỗi
UPDATE, chống backdate/future-date một genesis hay chuyển
trạng thái. Giao dịch chờ quá cửa sổ phải fail và thử lại
mốc tươi, kết cục không-ghi (thử lại exact, NoChange) không
bị ảnh hưởng.

## Guard trong DB (SCM-B1..SCM-B6)

### SCM-B1 — Genesis

INSERT chỉ là hàng genesis: idle, generation 1, base 0, kind
genesis, không last migration, `created_at = last_event_at`
trong cửa sổ đồng hồ DB, và mốc tạo + chủ bằng đúng hàng
`spaces` đọc `FOR SHARE`, để bundle tạo space là giao dịch
duy nhất ghi được hàng này. Genesis muộn không backdate hay
đóng dấu tươi vào tồn tại được; backfill thuộc slice riêng
phải thay guard này tường minh, không bypass tùy tiện, và
ngoài phạm vi slice này. Guard không chứng minh thẩm quyền
tạo space, trạng thái phục vụ của kết nối đích hay phần còn
lại của bundle: đó là giao dịch của tầng gọi, và validator
deferred vẫn đòi mục sổ thao tác của genesis (sequence 2
trong bundle tạo space, sau mục genesis cấu hình sequence 1
của sổ thao tác space, không phải mục audit tạo space).

### SCM-B2 — CAS tám chuyển đóng, cấm DELETE

Mọi UPDATE là một bước CAS: generation đúng +1, định danh
thao tác mới khác thao tác đã ghi, space và `created_at` bất
biến, mốc sự kiện không lùi và trong cửa sổ đồng hồ DB (cùng
giây với sự kiện trước được phép như đồng hồ đơn điệu của
domain), và đúng một trong tám chuyển đóng theo kind đã
ghi, trục active bất biến ngoài trục mỗi chuyển được phép
đổi:

- **begin** idle → copying: chủ bất biến và khớp hàng
  `spaces`, hàng rào epoch/policy_version khớp hàng `spaces`
  đọc `FOR SHARE`, `migration_id` mới khác `last_migration_id`
  cũ (null-safe), con trỏ đích bất biến và là đầu nguồn của
  route; chép 0/0 và ma trận begin ở CHECK.
- **progress** copying → copying: route/tổng/hàng rào/chủ/
  con trỏ/last migration exact, đã chép đơn điệu từng trục
  và cặp khác cũ (bằng cũ là NoChange không ghi, không tới
  UPDATE).
- **verify** copying → verified/failed cleanup pending:
  trục active kể cả đã chép exact; kết luận khớp pha và chép
  đủ ở CHECK.
- **abort** copying|verified → aborted cleanup pending;
  **observe authorization lost** copying|verified → failed
  cleanup pending: trục active exact, con trỏ giữ ở nguồn.
  Quan sát mất ủy quyền khi đã chờ dọn là NoChange không ghi.
- **commit** verified → source cleanup pending: con trỏ đổi
  từ nguồn sang đích chuyển đúng một lần, trục active còn
  lại exact.
- **confirm cleanup** từ ba pha chờ dọn: trục thao tác
  epoch/policy_version exact hàng rào cũ ở cả hai kết luận;
  `confirmed` về idle, xóa trục active, giữ route +
  `last_migration_id` exact làm dấu vết fingerprint, con
  trỏ/chủ exact, loại dọn khớp pha cũ (partial cho
  failed/aborted, source cho source cleanup pending);
  `authorization_lost` tự vòng giữ exact pha và mọi trục
  active.
- **observe ownership transfer** idle → idle: chủ cũ ghi
  bằng chủ hàng trước, chủ mới khớp hàng `spaces` đọc
  `FOR SHARE` và khác chủ cũ, `last_migration_id` và
  `created_at` exact; con trỏ đích đổi sang cặp của chủ mới,
  route dấu vết cũ bị xóa theo ma trận pha.

Genesis là UPDATE, begin từ pha active, progress/verify
ngoài copying, abort/observe sau commit, commit ngoài
verified, confirm ngoài pha chờ dọn, observe ownership khi
active, và DELETE ở mọi pha đều bị chặn. Thử lại exact thao
tác cuối (`AlreadyApplied`) và NoChange không ghi nên không
tới guard; một ghi phát lại fail ngay ở generation.

### SCM-B3 — Guard chỉ đọc hàng spaces ở ba điểm

Guard chỉ đọc hàng `spaces` dưới `FOR SHARE` tại genesis
(mốc tạo + chủ), begin (chủ + epoch + policy_version làm
hàng rào) và observe ownership transfer (chủ mới), và không
đọc hàng nào khác: không trạng thái tài khoản, độ tin cậy
thiết bị, vòng đời, hạn chế, trạng thái phục vụ hay quota
sống. Ảnh chụp thẩm quyền, khẳng định broker, serving,
lifecycle và hạn chế là phía tầng gọi, suy độc lập trong
cùng giao dịch của thao tác, không chép từ hàng này hay
request.

### SCM-B4 — Giao thức ghi và thứ tự khóa

Một giao dịch mỗi bundle. Đầu sổ và mục sổ là hai bước khác
nhau: đầu sổ các lớp 1 (sổ thao tác tài khoản), 2 (sổ thao
tác space), 4 (thiết bị/chỉ thị), 4b (nhật ký tài khoản),
4c (nhật ký space) và 4d (quota) mà bundle chạm tới được
khóa và ghi theo thứ tự lớp trước aggregate nguồn lớp 5;
trong lớp 5 hàng đổi email đứng đầu (nhiều tài khoản theo
`account_id` tăng dần), rồi hàng kết nối cloud theo định
danh tăng dần, hàng space, **hàng lưu trữ cloud của space**,
hàng membership, hàng cấu hình, hàng invite, hàng upload và
hàng xóa tệp; mục audit, outbox và sổ thao tác ghi chỉ sau
lớp 5, không bao giờ khóa đầu sổ lần đầu ở bước đó. Hàng lưu
trữ đứng ngay sau hàng space vì begin đọc chủ/epoch/policy
của space dưới `FOR SHARE`, observe ownership transfer đọc
chủ của space dưới `FOR SHARE` (commit không đọc hàng
`spaces`), và đóng băng ghi mà nó ghi nhận gác cổng
membership/cấu hình/invite/upload/xóa tệp của cùng
bundle: bundle khóa một hàng trong số đó trước và hàng lưu
trữ sau sẽ nghịch với bundle chuyển cloud khóa hàng lưu trữ
trước và upload sau, và hai bên deadlock. Nhiều chuyển
trạng thái trong một giao dịch lặp bước CAS theo thứ tự hiệu
ứng. Guard chỉ dựa thứ tự này cho hàng của chính nó; nó
không khóa gì thay tầng gọi.

### SCM-B5 — Validator deferred tại commit

Constraint trigger deferred xét từng snapshot đã xếp hàng
lúc commit, sau toàn bộ bundle, nên mục sổ có thể ghi theo
thứ tự bundle quanh hàng này: mục sổ thao tác space của thao
tác cuối phải tồn tại theo `(space_id, last_operation_id)`
ở **mọi** snapshot kể cả genesis (sequence 2 trong bundle
tạo space, sau mục genesis cấu hình sequence 1 của sổ thao
tác space), để một thao tác trung gian bị bỏ khỏi sổ không
commit lén sau thao tác muộn hơn được; và mỗi cặp đích,
nguồn, đích chuyển phải tồn tại như **một** hàng
`account_cloud_connections` thuộc đúng chủ hàng, để hai trục
định danh của một đầu route không ghép chéo giữa hai kết nối
hay hai chủ. Family/kind/fingerprint của mục sổ không so:
slice 0001 không đóng các trục text đó cho họ này, chỉ đóng
pattern, nên không bịa taxonomy chuỗi và khử trùng vĩnh viễn
vẫn là giao thức sổ của tầng gọi. Cấm ép constraint trigger
này immediate rồi sửa mục sổ/hàng kết nối cùng giao dịch:
cặp được xét khi trigger chạy, sửa sau đó chỉ xét lại ở lần
ghi hàng lưu trữ kế tiếp. Validator một mình không phải toàn
bộ `rehydrate`: lịch sử chuyển trạng thái do guard bảo đảm
lúc ghi và không quét lại ở đây, nên validator + guard + ma
trận CHECK cùng phản chiếu trạng thái đã commit. Trigger chỉ
nằm trên bảng lưu trữ, nên space không có hàng lưu trữ vô
hình ở đây: hàng genesis trong bundle tạo space là nghĩa vụ
tầng gọi, nhưng bundle đã ghi hàng này mà thiếu mục sổ hay
ghép chéo đầu route thì không commit được.

### SCM-B6 — Quy ước slice và checker

`check_static.py` mở rộng inventory/hash/marker/fixture riêng
cho slice 0013 (inventory 0001–0012 và whitelist ALTER không
đổi: đúng hai ALTER FK composite của 0002 và không ALTER nào
trong các slice còn lại). Sửa lexing dollar-quote kèm theo —
thân hàm verbatim tới `$$` đóng đầu tiên đúng như PostgreSQL,
kể cả trong comment/string trong thân, strip interior ở pass
riêng trên thân đã trích cho marker/forbidden-scan — buộc
re-freeze 67 hash function/function-body/migration của các
thân có comment trên 0001–0013 (64 hash của 0001–0012), chỉ
do chuẩn hoá đúng hơn; inventory, hash còn lại và text ngữ
nghĩa sau strip interior không đổi. Sửa tiếp `normalize()`
lex-aware như `strip_sql` — trong thân dollar-quote tokenize
comment/string/quoted identifier, comment và string literal
verbatim, chỉ code ngoài string mới lowercase/collapse,
dollar-quote ngoài vị trí thân hàm là string literal
verbatim nguyên khối — để apostrophe lẻ trong comment thân
(`caller's`) không lệch pairing và literal guard đổi
hoa/thường (`'idle'`→`'IDLE'`) không qua mặt hash;
re-freeze đúng 67 hash đó (27 thân có comment + 27 function
+ 13 migration), không hash nào khác. Checker khẳng định
inventory chính xác bảng/cột/constraint/function/trigger
(không index phụ), hash chuẩn hoá đóng băng từng đối tượng
và toàn file, marker SCM-B1..SCM-B6 mỗi marker đúng một lần,
mọi trần số với số lần xuất hiện chính xác, guard chỉ đọc
`spaces` ba lần `FOR SHARE`, đúng hai deferred (FK composite
space-owner + validator), mười FK `ON DELETE RESTRICT ON
UPDATE NO ACTION`, và vắng các trục cấm/axis suy nhân đôi.
Mutation fixtures phủ tối thiểu: genesis sai
generation/có last migration/lệch mốc-lệch chủ/bỏ `FOR
SHARE`, CAS +2, tái dùng id thao tác, mốc sự kiện lùi, begin
từ copying/tái dùng migration/hàng rào lệch/automatic mang
actor/manual actor không phải chủ/free dưới tổng/quota cộng
total/cùng provider-account, progress lùi/bằng cũ/vượt
tổng, verify chưa đủ/missing về verified, abort từ idle/từ
chờ dọn, observe authorization lost từ chờ dọn, commit từ
copying/con trỏ sai, confirm còn active/sai loại
dọn/confirmed epoch lệch hàng rào cũ/authorization lost đổi
pha, observe ownership khi
active/chủ cũ bằng chủ mới, con trỏ đích sai pha, resulting
lệch, sàn yếu từng kind, conclusion/provider/method ngoài
tập đóng, validator immediate/bỏ mục sổ/miễn genesis/ghép
chéo cặp, DELETE, cột token/email, ALTER, quoted lẫn
hoa/thường, khoảng trắng lạ, ký tự Kelvin giống `k`, comment
dòng/block chứa `$$; DROP …; SELECT $$` sau `END;` hoặc giữa
thân hàm (fixture dùng chung mọi slice), case-flip literal
sau comment apostrophe trong thân (fixture dùng chung, chạy
ở 8 slice có cặp comment/literal lệch pairing gồm 0013
`'idle'`→`'IDLE'`); và chấp nhận từ cấm
cùng `$$` chỉ trong comment ngoài dollar-quote và reformat
thuần túy.

## Nghĩa vụ tầng gọi

- **Thẩm quyền và khẳng định broker:** suy ảnh chụp thẩm
  quyền độc lập từ hàng space/vòng đời/tài khoản/sổ thiết
  bị/hạn chế trong cùng giao dịch (không trường nào từ
  request hay chép từ hàng lưu trữ), mint và kiểm mọi khẳng
  định trường riêng tư gắn exact space/chủ/route/epoch/
  policy_version/thao tác trong cửa sổ trần chính sách:
  xác thực lại cục bộ hoặc đồng ý dự phòng ở begin, kiểm kê
  nguồn, dung lượng trống đích, tiến trình, kiểm chứng, dọn,
  và commit chuyển chủ ở observe ownership transfer. DB chỉ
  ghi trục bằng chứng đã trình trong fingerprint, không
  chứng minh khẳng định thật, cửa sổ còn hạn hay broker đã
  chép/kiểm chứng/dọn thật.
- **Serving, lifecycle, hạn chế:** suy trạng thái phục vụ từ
  chính aggregate kết nối của mỗi đầu route trong cùng giao
  dịch (không boolean tự khai, không ghép cặp của kết nối
  này với chủ/provider của kết nối khác — trục provider/
  tham chiếu/gắn kết ghi trên hàng phải là của đúng hàng kết
  nối đó, validator chỉ bắt cặp + chủ); cổng vòng đời đủ
  điều kiện ở begin/commit/observe, trạng thái tài khoản và
  hạn chế chờ đổi email theo đường thẩm quyền của domain,
  đều fail-closed khi `Unknown`. DB không đọc các hàng đó.
- **Quota hold/release:** ảnh chụp quota ở begin chỉ là trục
  bằng chứng admission `used + reserved <= limit` không cộng
  total; giữ chỗ bản sao, miễn tính trùng có điều kiện, giải
  phóng khi terminal hóa và tính lại bản sao hết TTL còn
  Held thuộc sổ quota 0006 và giao thức bundle của tầng gọi.
  Không validator nào ở slice này bind trục quota ghi trên
  hàng với mục sổ quota thật (xem Residual).
- **Đóng băng ghi chưa terminal:** mọi pha khác idle đóng
  băng ghi của space (kể cả chờ dọn) trừ chính lần chuyển và
  xem từ nguồn; tầng gọi phải chặn upload/xóa tệp/đổi cấu
  hình/thành viên/chuyển chủ/xóa space theo danh sách domain
  trong cùng giao dịch, và chỉ mở băng ở confirm cleanup
  `confirmed`. Hàng này ghi nhận pha, không tự chặn hàng
  khác.
- **Hiệu ứng đúng một lần đúng thứ tự:** audit, thông báo,
  bắt đầu chép, dọn bản đích dở/bản nguồn, đổi con trỏ hàng
  space, đóng/mở băng ghi theo hiệu ứng domain của từng
  chuyển, trong cùng bundle với CAS và mục sổ; observe
  ownership transfer không phát audit/thông báo trùng vòng
  đời. Kết nối còn được tham chiếu (đích hiện tại khi idle,
  nguồn + đích khi active) không bị hủy vật liệu broker khi
  đóng tài khoản/ngắt kết nối.
- **Khử trùng vĩnh viễn A-B-A:** định danh thao tác theo
  khóa `(space_id, operation UUID)` và định danh lần chuyển
  không tái dùng qua mọi lần chuyển, kể cả sau terminal và
  sau chuyển chủ; hàng chỉ nhớ thao tác/lần chuyển cuối nên
  A-B-A thuộc sổ của tầng gọi. Thử lại exact thao tác cuối
  nhận `AlreadyApplied` chỉ sau ảnh chụp + khẳng định tươi
  khớp mọi trục, không ghi; NoChange không tiêu hao định
  danh.
- **Genesis và bundle tạo space:** ghi hàng genesis nguyên
  tử cùng tạo space, mục sổ genesis ở sequence 2 sau mục
  genesis cấu hình sequence 1 của sổ thao tác space, đích ban
  đầu thuộc chủ và phục vụ usable/usable_degraded; space ⇒
  hàng lưu trữ là nghĩa vụ bundle, backfill ngoài phạm vi.
- **Rate-limit và lỗi generic:** giới hạn nhịp begin/abort/
  quan sát và endpoint người dùng của đường hệ thống nội bộ
  (tự động/tiến trình/kiểm chứng/dọn/quan sát cấm endpoint
  người dùng trình actor) thuộc tầng gọi; mọi lỗi ra ngoài
  chỉ một mã generic `space.cloud_migration_not_available`,
  redact SQLSTATE/tên constraint/`DETAIL`/định danh khỏi
  API/log, không lộ space/chủ/kết nối/pha có tồn tại hay
  không.

## Bảo mật và riêng tư

Hàng chỉ chứa định danh mờ phía server, loại provider đóng,
trạng thái phục vụ đóng và số đếm; không token, email/tên
tài khoản provider, đường dẫn/URL provider, khóa, mật khẩu,
tên tệp, manifest, hash, IP hay PII. Tham chiếu tài khoản
provider và gắn kết phạm vi OAuth là UUID mờ phía server,
không suy ra tài khoản provider nào. Lỗi guard là một thông
điệp generic không chi tiết; lỗi constraint riêng phải được
map và redact như trên, vì tên constraint/SQLSTATE phân biệt
được stale generation, chuyển cấm và mục sổ thiếu. Guard
không chống role có quyền cao/tắt trigger: role/grant/RLS
thuộc slice sau với DB thật.

## Phương án khác

- **FK composite cặp route tới 0011:** cần unique composite
  (cloud, storage, owner) trên `account_cloud_connections`,
  tức ALTER slice 0011 đã đóng băng; bị loại vì brief cấm
  ALTER và validator deferred bắt đúng cặp + chủ tại commit
  mà không chạm slice cũ, đổi lại cặp chỉ được xét khi hàng
  lưu trữ ghi (xem Residual).
- **Cột riêng cho trục fingerprint trùng trục hàng**
  (migration/from/to/totals/copied của fingerprint tách khỏi
  trục active): nhân đôi nguồn sự thật và mời lệch nhau; bị
  loại theo quy ước mỗi trục lưu một lần, route giữ lại trên
  idle confirmed là hệ quả trực tiếp của lựa chọn này.
- **Index quét pha chờ dọn/treo:** chưa có DB thật để đo nhu
  cầu/EXPLAIN và brief chốt chỉ PK unique; để slice vận hành
  sau quyết bằng số đo.

## Ánh xạ còn lại → phần sau

| Aggregate/phần còn lại | Slice sau |
| --- | --- |
| Vòng đời space (chuyển chủ/xóa, FR-15) | Slice vòng đời riêng; observe ownership transfer ở đây chỉ là phía quan sát của aggregate lưu trữ |
| Sao lưu két, đóng tài khoản | Slice riêng, gồm giải phóng kết nối còn tham chiếu |
| Registry danh tính/đặt chỗ địa chỉ | Slice riêng sau 0012 |
| Thông báo, vé truy cập | Slice riêng |
| Role/grant/RLS, runner, index vận hành | Slice G1 với DB thật |

## Kế hoạch chia việc

Một phần Dev duy nhất cho slice này (SQL + design note +
checker + README), rồi Reviewer / Security Bug Hunter /
Tester duyệt trong vòng vai trước khi Lead nghiệm thu và
commit local; không push trong phần Dev.

## Kiểm thử

- `python3 backend/db/check_static.py` — kiểm tra tĩnh đa
  file, gồm inventory/hash/marker/fixture của slice 0013 và
  fixture dollar-quote dùng chung mọi slice; hash cũ chỉ đổi
  ở 64 giá trị function/function-body/migration của
  0001–0012 do re-freeze lexing nêu trên. Đây là kiểm tra
  text, không phải parse/áp dụng PostgreSQL.
- `git diff --check` và quét secret/PII trên diff.
- Chưa có kiểm thử tích hợp CAS/đua unique/trigger/deadlock
  hay EXPLAIN: chờ môi trường DB dùng-một-lần ở G1 với dữ
  liệu giả.

## Residual

- **A-B-A thuộc sổ tầng gọi:** hàng chỉ nhớ thao tác/lần
  chuyển cuối; khử trùng vĩnh viễn định danh thao tác và lần
  chuyển qua lịch sử, kể cả sau chuyển chủ, là giao thức sổ
  thao tác space của tầng gọi. Validator chỉ bắt mục sổ của
  thao tác cuối từng snapshot, không so family/kind/
  fingerprint của mục đó.
- **Quota binding không validator:** trục quota/free ghi ở
  begin là bằng chứng đã trình; không kiểm nào bind chúng
  với mục sổ quota 0006 hay dung lượng provider thật, và
  hold/release/miễn tính trùng là nghĩa vụ tầng gọi.
- **Thẩm quyền/serving/lifecycle/đóng băng ghi thuộc tầng
  gọi:** guard chỉ đọc hàng `spaces` ở genesis/begin/observe
  ownership transfer; ảnh chụp thẩm quyền, khẳng định
  broker, trạng thái phục vụ thật của kết nối, pha vòng đời,
  hạn chế, độ tin cậy thiết bị và đóng băng ghi của các hàng
  khác không kiểm ở DB. Trục provider/tham chiếu/gắn kết ghi
  trên hàng cũng không so với hàng kết nối: validator bắt
  cặp + chủ, không bắt provider axes khớp hàng kết nối đó.
- **Lần chuyển treo không TTL:** không tự hết hạn, không
  `observe_time`; nhịp quét/nhắc/hủy lần chuyển treo chờ
  Smith chốt chính sách, và index quét chưa có.
- **Backfill ngoài phạm vi:** space có trước slice này chưa
  có hàng lưu trữ; genesis guard bằng mốc tạo space chặn
  backdate/fresh-date, backfill cần slice riêng thay guard
  tường minh.
- **Chưa DB thật:** chưa parse/áp dụng PostgreSQL 17, chưa
  đo chi phí validator/tranh chấp khóa lớp 5 vị trí sau hàng
  space, trần `generation` 1000000000 là nháp; bằng chứng
  thuộc G1 với dữ liệu giả, không tick gate/AC nào ở slice
  này.
