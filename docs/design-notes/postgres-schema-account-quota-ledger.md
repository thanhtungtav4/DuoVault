# Design note: PostgreSQL schema sổ quota tài khoản (slice 0006)

- **Issue/Epic:** DuetVault backend persistence, slice sổ quota
  tài khoản (`quota_ledger`)
- **Tác giả:** Dev (phần schema account quota ledger)
- **Người duyệt:** Tech Lead (đã duyệt thu hẹp slice này đúng cụm
  sổ quota, brief slice 0006); Reviewer / Security Bug Hunter /
  Tester duyệt tiếp trong vòng vai
- **Trạng thái:** Nháp
- **Liên quan:** design note slice 0001
  (`postgres-schema-foundation.md`, giao thức CAS/giao dịch/thứ
  tự khóa và quy ước schema dùng lại), design note slice
  0003/0004/0005 (mẫu đầu sổ + mục + validator deferred, bundle
  thao tác trước, lớp khóa 4/4b/4c), domain `quota_ledger`
  (`AccountQuotaLedgerRecord`, `QuotaLedgerEntry`,
  `QuotaLedgerMarker`, `QuotaLedgerCounters`,
  `QuotaOperationFingerprint` 10 kind, `AccountQuotaLedgerPolicy`),
  domain `upload` (`ExpectedUploadBinding`, `UploadBundle`),
  domain `quota` (`upload_admission`), `cto_policy`
  (`MIGRATION_COPY_EXEMPTION_TTL_SECS = 604800`,
  `MIGRATION_MAX_STARTS_PER_WINDOW = 3`,
  `MIGRATION_START_WINDOW_SECS = 2592000`,
  `SYSTEM_EVIDENCE_WINDOW_SECS = 900`)

> **Giới hạn bằng chứng.** Đây là nháp thiết kế kèm một file SQL
> nháp (`backend/db/migrations/0006_account_quota_ledger.sql`).
> Chưa có DB thật, chưa chạy container, SQL chưa được
> PostgreSQL parse hay áp dụng, và tài liệu này **không phải
> bằng chứng G0/G1**, không tick gate nào. Mọi khẳng định "DB
> bảo đảm X" dưới đây nghĩa là "schema nháp được viết để bảo
> đảm X khi được áp dụng đúng sau slice 0001", chưa được chứng
> minh trên PostgreSQL 17 thật.

## Vấn đề

Năm họ aggregate nguồn đã phát hiệu ứng quota phía server —
đặt chỗ/commit/đóng upload, giải phóng khi xóa tệp hoàn tất,
giải phóng khi space `Deleted`, chuyển hạch toán khi chuyển
chủ, giữ bản sao di chuyển cloud — nhưng chưa nơi nào lưu trữ
chúng. Domain `quota_ledger` đã chốt aggregate: một sổ cho
đúng một tài khoản chủ space, pha đóng `Open -> Closed ->
Deleted`, hai loại mục đóng (Item mang đủ `ExpectedUploadBinding`
lịch sử, MigrationCopy), marker giải phóng space và chuyển
hạch toán hai phía, 15 bộ đếm tích lũy đủ phương trình
`generation`, fingerprint thao tác cuối 10 kind, admission hai
giới hạn độc lập trên tổng suy từ mục, TTL miễn tính trùng bản
sao 7 ngày, tần suất bắt đầu di chuyển tối đa 3 lần/30 ngày.
Domain thuần không thực thi được tính nguyên tử, trần, pha,
admission hay khử trùng dưới ghi đồng thời; slice này ánh xạ
đúng aggregate đó, không hơn: không gói/giá/thanh toán/
downgrade, không suất sở hữu/tham gia space, không két cá
nhân/sao lưu/relay (chúng không bao giờ vào sổ), không tên
tệp/manifest/hash/nội dung/đường dẫn provider, không job purge
thật, không endpoint xem quota.

## Đề xuất

### Phạm vi slice

Ba bảng mới trong schema `app`, **không ALTER nào** (không
chạm bảng của slice 0001–0005), một file SQL thuần PostgreSQL
17, `BEGIN … COMMIT`, không role/grant/runner/dependency, áp
dụng chỉ sau slice 0001 (cần `app.accounts`, `app.spaces` và
`app.guard_fail`; slice 0002–0005 không phải tiền điều kiện
của SQL này, chỉ là các lớp khóa kề trước trong giao thức
ghi):

| Đối tượng | Vai trò trong slice |
| --- | --- |
| `account_quota_ledgers` | Đầu sổ, một hàng mỗi tài khoản: `account_id` PK + FK tới `accounts`, pha đóng `open`/`closed`/`deleted`, chính sách bất biến (`max_tracked_entries` 1..200000, `terminal_retention_seconds` 1..315360000, không default — tầng gọi truyền tường minh; hai trần trên là chặn nháp phía DB, **chưa ratify**: domain chỉ đòi cả hai dương, giá trị + chặn trên còn chờ Smith), `generation` 1..1000000000, 15 bộ đếm tích lũy của domain record, `created_at`, `closed_at`, `last_occurred_at`, `last_operation_at`, **không** `updated_at`, và trục thao tác cuối trải phẳng (dưới). |
| `account_quota_ledger_entries` | Một hàng cho mỗi mục còn theo dõi: PK (`account_id`, `entry_id`) trong một miền UUID chung cho item/migration nên va khóa chéo hai loại là xung đột PK, FK `account_id` tới đầu sổ, FK `space_id` tới `spaces`, FK actor/chủ-tại-đặt-chỗ tới `accounts`, kind/trạng thái/nguyên nhân đóng theo ma trận domain, byte `numeric`. Mục Item trải phẳng đủ binding lịch sử; mục MigrationCopy mang space, hai connection, byte, `held_at`. |
| `account_quota_ledger_markers` | Một hàng cho mỗi marker còn theo dõi: PK (`account_id`, `space_id`, `marker_kind`) với kind đóng `space_release`/`transfer_in`/`transfer_out`, FK đầu sổ/space/chủ-kia, `entry_count`, byte `numeric` tổng u128, mốc `at`. Marker tính vào trần theo dõi và purge theo retention như mục `released`. |

Khác hai slice audit, đầu sổ được INSERT trực tiếp ở trạng
thái **genesis rỗng** của domain: `generation = 1`, pha
`open`, mọi bộ đếm 0, không trục thao tác cuối,
`created_at = last_operation_at` bằng mốc tạo tài khoản, trong
cùng bundle tạo tài khoản. Genesis không cấp hạn mức: `limit`
vẫn do tầng gọi truyền mỗi lần xét theo gói hiện hành, và slice
này cố ý không có cột gói/giá/hạn mức đứng.

Byte là `numeric` nguyên khắp nơi (CHECK `trunc` + chặn trên
`Infinity` loại cả `NaN` lẫn vô cực trên mọi trục byte đầu
sổ/mục/marker, vì `numeric` trần nhận phân số và vô
cực): một mục, một `limit`, một ảnh chụp provider đều thuộc miền u64 `0..18446744073709551615` (CHECK
exact), còn trục byte tổng trên marker và fingerprint
`release_space`/`transfer` là tổng u128 nên chỉ CHECK `>= 0`,
không trần u64. Tổng admission cộng trên `numeric` exact qua
miền u64, không kẹp như đường domain phải kẹp về `ByteCount`
khi trình lỗi — quyết định chặn giống hệt, shortfall không lưu.

### Bảng truy vết 10 kind fingerprint

Trục thao tác cuối trên đầu sổ trải phẳng
`QuotaOperationFingerprint`, cộng hai trục **DB-only** không
thuộc domain record/API/fingerprint: `last_operation_limit_bytes`
chỉ ở `reserve`/`hold_migration` và
`last_operation_provider_available_bytes` chỉ ở `reserve`
(null đúng khi `provider_reserved = false`, tức provider
Unknown và đặt chỗ app-only như domain hiện hành). Hai trục này
tồn tại để guard xét lại admission exact tại thời điểm ghi;
chúng không phải ý định thao tác, thử lại exact không xét lại
admission, và tầng gọi không được suy hạn mức hiện hành từ
chúng. `resulting_generation` của fingerprint là chính
`generation` đầu sổ, không cột riêng.

| Kind | Trục fingerprint bắt buộc (ngoài id + occurred) | Delta bộ đếm | Bundle ghi sau đầu sổ |
| --- | --- | --- | --- |
| `reserve` | space, item, byte, đủ binding upload (upload, reserve-op, actor, device, chủ tại đặt chỗ = chủ sổ, destination, epoch, policy-version, bundle ba phần tổng bằng byte, provider flag, deadline, trần evidence 1..900) + limit DB-only + provider DB-only theo flag | `entries_created`+1, `reserve_writes`+1 | INSERT mục Item `reserved` khớp mọi trục |
| `convert` | space, item, owner, byte | `convert_writes`+1 | UPDATE mục `reserved -> used`, `converted_at` = occurred |
| `release_item` | item, owner, nguyên nhân `upload_closed`/`item_deleted`, byte; space + added-by chỉ ở `item_deleted` | `release_writes`+1 | UPDATE mục `-> released` đúng ma trận nguyên nhân |
| `hold_migration` | space, migration, owner = chủ sổ, byte, from/to connection khác nhau + limit DB-only (không provider) | `entries_created`+1, `hold_writes`+1 | INSERT mục MigrationCopy `held` (byte 0 vẫn ghi) |
| `release_migration` | space, migration, owner, byte | `migration_release_writes`+1 | UPDATE mục `held -> released{migration_terminal}` |
| `release_space` | space, owner, byte tổng, entry-count | `space_release_writes`+1 | UPDATE mọi mục `used` của space `-> released{space_deleted}` + INSERT marker `space_release` (kể cả 0 mục/0 byte) |
| `transfer` | space, from-owner, to-owner, transfer-id, byte tổng, entry-count; đầu sổ mang nó là một trong hai phía | `transfer_writes`+1 và `entries_transferred_out`/`in` += entry-count theo phía | Cả hai đầu sổ trước (UUID tăng dần), rồi UPDATE `account_id` mọi mục `used` của space, rồi INSERT marker `transfer_out` + `transfer_in` |
| `purge` | purged-count = entries-purged + markers-purged >= 1; occurred là `purge_now` | `entries_purged`/`markers_purged` += trục, `purge_writes`+1 | DELETE đúng tập đủ tuổi |
| `close` | owner = chủ sổ | `close_writes`+1, `closed_at` = occurred | Không ghi mục/marker |
| `delete` | (chỉ id + occurred = now) | `delete_writes`+1 | Không ghi mục/marker; sổ đã rỗng |

Pha theo kind: tám kind đầu chỉ `open -> open`; `close` chỉ
`open -> closed`; `purge` giữ pha ở `open`/`closed` (purge
không tự xóa sổ như slice audit); `delete` chỉ
`closed -> deleted` khi mục + marker rỗng. Không thao tác nào
rời `deleted`, kể cả thử lại exact — kết cục thử lại đó thuộc
sổ khử trùng vĩnh viễn tầng gọi. Thao tác nguồn (trừ
purge/delete) đặt `last_occurred_at` = occurred; purge/delete
giữ nguyên. Occurred không lùi so mốc sự kiện cuối, không sau
`last_operation_at` (now phía server của lần ghi).

### Mục, marker và ma trận đóng

Mục Item: `reserved -> used -> released` hoặc
`reserved -> released`; nguyên nhân đóng `upload_closed` chỉ
từ `reserved` (`converted_at` null), `item_deleted`/
`space_deleted` chỉ từ `used` (`converted_at` giữ nguyên).
Mục MigrationCopy: `held -> released{migration_terminal}` duy
nhất. Trục Item có mặt đúng trên mục Item, trục migration đúng
trên MigrationCopy (CHECK `num_nonnulls` hai chiều); bundle ít
nhất gốc hoặc tối ưu, mọi phần hiện diện >= 1, tổng bằng byte;
`deadline_at > reserved_at`; epoch 1..4294967295,
policy-version 1..1000000000 như bảng `spaces`. Phân loại
chủ-thêm/thành-viên-thêm không lưu, suy khi truy vấn từ
`actor_account_id` so chủ sổ hiện tại như domain. `device_id`
và các connection id là định danh mờ, không FK: slice thiết bị
0002 và bảng connection không phải tiền điều kiện của slice
này, và FK thiết bị không đòi active cũng không chứng minh
được gì cho binding lịch sử.

Marker `space_release` không mang chủ-kia/transfer-id; marker
transfer mang cả hai, chủ-kia khác chủ sổ. Marker giải phóng
space và mục `released{space_deleted}` của nó cùng mốc hết
retention nên purge cùng lúc; validator bắt count/byte marker
bằng exact mục `space_deleted` còn theo dõi của space và không
còn mục `used` nào của space trên sổ đó.

### Unique trọng tài và index

- PK đầu sổ `account_id`; PK mục (`account_id`, `entry_id`);
  PK marker (`account_id`, `space_id`, `marker_kind`).
- Unique partial mục: (`account_id`, `upload_id`) và
  (`account_id`, `reserve_operation_id`) khi không null — một
  upload/thao tác đặt chỗ hạch toán tối đa một mục trên một sổ;
  (`account_id`, `space_id`) khi MigrationCopy `held` — tối đa
  một bản sao đang giữ mỗi space mỗi sổ, kể cả quá TTL miễn trừ.
- Unique partial marker (`account_id`, `transfer_id`) khi
  không null — một transfer-id đánh dấu tối đa một space mỗi sổ.
- Index quét space/trạng thái trên mục, index purge theo
  `released_at` partial `released`, index marker theo space.
  Chưa EXPLAIN (không DB thật): index là dự kiến cho các quét
  guard/validator, chi phí ghi của chúng chưa đo.

Unique là trọng tài cuối dưới đồng thời; không upsert ở đâu cả,
xung đột là từ chối generic và tầng gọi phân loại lại trong
giao dịch mới (thử lại exact, xung đột, hay lỗi thật) bằng sổ
khử trùng vĩnh viễn của nó.

### Quy ước dùng lại từ slice 0001/0003–0005

UUID do ứng dụng cấp tường minh, cấm UUID nil mọi trục định
danh; mốc `timestamptz` giây nguyên; tập đóng là `text` +
CHECK; FK đều `ON DELETE RESTRICT ON UPDATE NO ACTION`; guard
raise một thông điệp generic qua `app.guard_fail`, không
`DETAIL`, không giá trị hàng; cấm cột
secret/plaintext/token/email/PII/plan/price/name/digest/
attestation/assertion/push/public/path (checker quét từ cấm
trên code đã strip comment/string); không role/grant/RLS,
không runner, không `DEFAULT` nào — mọi giá trị do tầng gọi
cấp. Cửa sổ đồng hồ DB [−300 giây, +60 giây] tại đúng ba
điểm: genesis `created_at`, mỗi `last_operation_occurred_at`
và mỗi `last_operation_at` ghi mới (purge/delete còn bắt
occurred bằng đúng `last_operation_at` như domain đặt cả hai
từ cùng `now`), chống backdate/future-date qua admission
window, tần suất bắt đầu di chuyển và retention — occurred
không bị chặn thì hold/release lùi mốc theo `last_occurred_at`
cũ lách được cả rate 3/30 ngày lẫn retention;
giao dịch chờ quá cửa sổ phải fail và thử lại mốc tươi, kết cục
không-ghi không bị ảnh hưởng. So hết hạn bằng epoch giây để
phép cộng retention không tràn interval.

## Guard trong DB (Q-B1..Q-B6)

### Q-B1 — Đầu sổ: genesis, CAS, bundle trước, tiền điều kiện

- INSERT chỉ genesis rỗng `generation = 1` như trên, mốc tạo
  bằng mốc tạo tài khoản (genesis muộn cho tài khoản tạo ngoài
  cửa sổ đồng hồ không backdate/fresh-date được; backfill là
  slice riêng thay guard tường minh). DELETE đầu sổ bị cấm
  mọi pha.
- UPDATE là CAS đúng +1 `generation`; danh tính, chính sách,
  `created_at` bất biến; delta pha + 15 bộ đếm exact theo kind
  (bảng truy vết); id thao tác không tái dùng fingerprint
  trước; mốc đơn điệu; cửa sổ đồng hồ trên occurred +
  `last_operation_at`, purge/delete occurred bằng
  `last_operation_at`.
- **Bundle thao tác trước hoàn chỉnh**: trước khi ghi thao tác
  mới, thao tác đã ghi trên đầu sổ phải phản ánh đủ trong
  mục/marker — genesis là rỗng; reserve/convert/release/hold/
  release-migration là mục đúng trạng thái + trục; release-space
  là marker exact + không còn `used` của space; transfer là
  marker đúng phía + tập `used` của space đúng phía (nguồn
  rỗng, đích đúng entry-count); purge là không còn mục/marker
  đủ tuổi tại mốc purge đã ghi; close là không còn mục active;
  delete không có thao tác sau. Validator deferred chỉ thấy
  thao tác cuối nên thiếu kiểm này, một giao dịch nhiều thao
  tác ghi đầu sổ, bỏ ghi mục, ghi tiếp thao tác bundle đủ rồi
  commit với thao tác trước ma trong khi hiệu ứng nguồn đứng.
- **Fence space `FOR SHARE`**: space của thao tác được
  share-lock và chủ hiện tại phải là chủ sổ (transfer: một
  trong hai phía), nên chuyển chủ đồng thời không trượt hạch
  toán sang sổ sai. `release_item{upload_closed}` không mang
  trục space nên fence khóa hàng space của chính mục đó. Tầng
  gọi lấy cùng share-lock trước khóa đầu sổ theo thứ tự giao
  thức; guard kiểm lại dưới khóa đó.
- **Tiền điều kiện thao tác mới** đọc trạng thái trước bundle
  dưới khóa hàng đầu sổ: trần theo dõi chỉ chặn reserve/hold
  mới khi đầy (`tracked >= max` từ chối, fail-closed, không
  bỏ/ghi đè/tự purge; convert/release/transfer/purge/close
  không bị trần chặn, sổ có thể vượt trần sau transfer-in/
  marker/hạ trần là trạng thái hợp lệ).
- **Admission exact `numeric`** tại thời điểm ghi, không chỉ
  validator: reserve bắt
  `used + reserved + held-hết-TTL + byte <= limit` với
  held-hết-TTL là MigrationCopy `held` có
  `now - held_at >= 604800` tại `last_operation_at`, bản sao
  còn TTL miễn trừ không tính; provider khi ảnh chụp có mặt
  bắt `provider_reserved(destination) + byte <=
  provider_available` với `provider_reserved(destination)` chỉ
  cộng mục `reserved` có flag tại đúng destination đó (mục
  `used` đã nằm trong dung lượng trống quan sát, không trừ hai
  lần). Hold bắt `used + reserved + held-hết-TTL <= limit`
  **không cộng byte của lần chuyển này**, không giới hạn
  provider, kèm một-lần-chạy/space và tần suất: đếm `held_at`
  mọi mục migration còn theo dõi (kể cả `released`) trong cửa
  sổ nửa mở `(occurred - 2592000, occurred]` phải < 3. Tổng
  vượt limit là trạng thái hợp lệ nhưng reserve/hold mới chặn
  fail-closed kể cả 0 byte, không đường thoát riêng cho di
  chuyển.
- Reserve/hold/convert từ chối khi space đã có marker
  `space_release`/`transfer_out` trên sổ này (hồi sinh hạch
  toán); reserve từ chối item/upload/reserve-op đã theo dõi;
  convert/release khớp exact trạng thái + trục + owner là chủ
  sổ; release-space count/byte bằng exact tập `used` hiện tại
  và chưa có marker giải phóng/chuyển-ra.
- **Transfer hai đầu sổ**: đầu sổ kia bị khóa `FOR UPDATE`,
  tài khoản UUID nhỏ ghi trước — ghi đầu lớn trước khi đầu nhỏ
  mang cùng transfer bị từ chối, ghi đầu nhỏ khi đầu kia đã
  mang cùng transfer cũng bị từ chối — nên transfer đồng thời
  giữa cùng một cặp serialize một thứ tự. Mục chưa di chuyển
  tại cả hai lần ghi đầu sổ nên cả hai kiểm cùng trạng thái
  trước: tập `used` của space phía nguồn là tập di chuyển
  (count/byte exact), nguồn chưa có marker
  `space_release`/`transfer_out` của space (space đã giải
  phóng/chuyển ra không chuyển lại được, như
  `check_space_still_owned` của domain), nguồn không còn
  `reserved`/`held` của space, đích không theo dõi mục/marker
  nào của space, khóa item/upload/reserve-op của mục di
  chuyển không va đích kể cả space khác trong miền khóa hợp
  nhất ba trục (kể cả va chéo trục, như `destination_keys`
  của domain), transfer-id chưa dùng trên cả hai sổ, cả hai
  sổ `open`. Không xét limit/trần phía nhận: nhận vượt hạn mức
  vẫn nhận.
- **Purge exact tập đủ tuổi**: count trục bằng exact số mục
  `released` qua retention tại `purge_now` — riêng
  MigrationCopy còn qua sàn `held_at + 2592000` để purge không
  xóa lịch sử đếm tần suất trong cửa sổ — và số marker qua
  retention; không mục/marker nào đủ tuổi là `NoChange`
  không-ghi của domain, không bao giờ tới UPDATE này. Purge
  chạy ở `open`/`closed`, giữ nguyên pha.
- Close chỉ khi không còn mục `reserved`/`used`/`held`; delete
  chỉ từ `closed` rỗng mục + marker.

### Q-B2 — Mục: chỉ ghi theo bundle đã ghi

INSERT chỉ là mục reserve/hold đã ghi, mọi trục exact so
fingerprint. UPDATE chỉ là bước trạng thái
convert/release-item/release-migration/release-space (mọi trục
ngoài bước bất biến, so một tuple) hoặc bước tài khoản
transfer: `account_id` đổi từ chủ cũ sang chủ mới trên mục
`used` của space, mọi trục khác nguyên vẹn, và **cả hai** đầu
sổ cùng mang transfer đó (cùng operation-id/space/from/to/
transfer-id), hai đầu sổ khóa theo UUID tăng dần. DELETE chỉ
mục `released` thuộc tập đủ tuổi dưới purge đã ghi ngay trước
theo giao thức, gồm sàn migration 30 ngày. Không đường ghi mục
nào khác tồn tại.

### Q-B3 — Marker: chỉ ghi theo bundle đã ghi

INSERT chỉ là marker release-space hoặc transfer đã ghi, mọi
trục exact; marker transfer đòi cùng transfer ghi trên cả hai
đầu sổ (operation-id, space, transfer-id, count, byte, mốc
khớp hai phía) và hướng khớp phía của sổ mang marker. UPDATE
marker bị cấm mọi pha. DELETE chỉ marker qua retention dưới
purge đã ghi.

### Q-B4 — Ma trận CHECK đóng

Pha, chính sách, generation, bộ đếm không âm, mốc/pha/closed/
last-occurred nhất quán, ma trận fingerprint 10 kind (trục bắt
buộc/null hai chiều bằng `num_nonnulls`, limit chỉ
reserve/hold, provider chỉ reserve và hiện diện iff flag,
bundle tổng bằng byte, nguyên nhân release-item hai nhánh trục
space/added-by, transfer hai phía khác nhau và đầu sổ là một
phía, purge count là tổng hai trục và >= 1, close owner là chủ
sổ), ma trận mục kind/trạng thái/nguyên nhân/trục, ma trận
marker kind/chủ-kia/transfer-id, byte miền u64, giây nguyên,
UUID không nil. CHECK null-safe theo cấu trúc: trục bắt buộc
đếm bằng `num_nonnulls` nên NULL không lọt qua CHECK cho kết
quả NULL.

### Q-B5 — Validator deferred tại commit

Constraint trigger deferred trên cả ba bảng (kể cả DELETE
mục/marker) kiểm lại toàn sổ tại commit: phương trình
`generation = 1 + tổng 10 bộ đếm ghi`, mục hiện có =
`entries_created + in - out - purged`, marker hiện có =
`space_release_writes + transfer_writes - markers_purged`,
`entries_created = reserve_writes + hold_writes`, chặn dưới bộ
đếm convert/migration-release, pha so bộ đếm close/delete +
tập active/rỗng, tổng entry-count marker transfer-in/out không
vượt bộ đếm chuyển vào/ra, cửa sổ tần suất trên lịch sử
`held_at` còn theo dõi (không nhóm 4 lần bắt đầu trong một cửa
sổ 2592000 giây), marker space-release exact count/byte mục
`space_deleted` còn theo dõi + không còn `used`, và phản ánh
thao tác cuối cùng loại kiểm bundle-trước của Q-B1 (transfer
kiểm thêm marker phía kia tồn tại exact, không đòi đầu sổ kia
còn mang transfer làm thao tác cuối vì thao tác sau trong cùng
giao dịch được phép ghi đè fingerprint phía kia). Validator cố
ý **không** kiểm lại admission/trần tại commit: vượt limit/vượt
trần là trạng thái hợp lệ, và kiểm tức thời tại ghi đã chặn
bundle vượt giới hạn commit-rồi-tháo trong một giao dịch.

### Q-B6 — Quy ước slice

Header nháp/chưa áp dụng/chưa parser-verified, không tick
gate; UUID ứng dụng cấp, cấm nil; cửa sổ đồng hồ ba điểm;
lỗi guard generic một thông điệp; cấm cột nội dung/billing/
credential như trên; checker tĩnh inventory/hash/marker/
fixture riêng cho 0006, không đổi inventory/hash 0001–0005
(chỉ mở rộng `COLUMN_SEGMENT` nhận kiểu `numeric` — slice cũ
không cột numeric nào nên inventory của chúng không đổi).

## Giao thức ghi và thứ tự khóa

Một giao dịch cho mỗi thao tác: aggregate nguồn + sổ quota (cả
hai sổ khi chuyển chủ) + audit + outbox + sổ khử trùng vĩnh
viễn; một phía lỗi hủy toàn bộ. Thứ tự khóa đề xuất, tiếp nối
các lớp đã chốt ở slice trước (sổ chỉ thị lớp 4, nhật ký tài
khoản 4b, nhật ký space 4c): **sổ quota lớp 4d**, sau nhật ký
space và trước aggregate nguồn lớp 5, vì hiệu ứng quota là
đích tiêu thụ của kết cục nguồn nhưng đầu sổ phải ghi trước
mục của nó. Trong lớp 4d: fence space `FOR SHARE` trước, rồi
đầu sổ quota `FOR UPDATE` (transfer: hai đầu sổ UUID tăng
dần), rồi mục/marker. Aggregate nguồn và hàng space chủ sở hữu
là lớp của chúng; chuyển chủ cập nhật `spaces.owner` trong
cùng giao dịch nên fence chấp nhận chủ là một trong hai phía
transfer bất kể tầng gọi cập nhật hàng space trước hay sau
bundle quota, nhưng khóa hàng space phải lấy theo thứ tự lớp
đã chốt để tránh deadlock với vòng đời — chi tiết thứ tự đầy đủ
thuộc wiring G1/G2, chưa đo tranh chấp.

Trong một thao tác: đầu sổ trước, mục/marker sau. Transfer:
hai đầu sổ tăng dần trước, rồi UPDATE `account_id` mục `used`,
rồi hai marker. Nhiều thao tác một giao dịch lặp cặp
CAS+bundle theo thứ tự hiệu ứng; delete cuối cùng. Kết cục
không-ghi (`AlreadyApplied`, purge `NoChange`) không ghi gì cả
và không tiêu hao định danh purge.

### Nghĩa vụ tầng gọi

- Chỉ mint khẳng định từ kết cục `Applied` của aggregate nguồn
  trong cùng giao dịch mà hiệu ứng quota bằng đúng thao tác
  này; DB không chứng minh được kết cục nguồn. Mọi giá trị
  thẩm quyền (chủ hiện tại, `limit`, `provider_available`,
  trục mục, `now`) suy từ DB/server trong giao dịch đó, không
  từ request/đồng hồ máy khách.
- Khử trùng vĩnh viễn `(account_id, operation UUID)` họ Quota
  trên sổ thao tác tài khoản (transfer ghi cả hai sổ cùng UUID
  theo hướng; purge `NoChange` không ghi), cộng khử trùng toàn
  cục `item_id`/`migration_id`: A-B-A sau purge và thử lại ở
  `deleted` dựa sổ đó, DB chỉ nhận diện dấu vết còn theo dõi +
  fingerprint cuối. Tra trước thao tác, ghi sau kết cục trong
  cùng giao dịch.
- Genesis cùng bundle tạo tài khoản là nghĩa vụ tầng gọi: DB
  không chứng minh account ⇒ sổ quota (không trigger trên
  `accounts`, slice này không ALTER); genesis muộn bị thu hẹp
  còn cửa sổ đồng hồ quanh mốc tạo tài khoản, backfill thuộc
  slice riêng + role/grant.
- Rate-limit endpoint reserve/hold, lịch purge, xóa bản sao
  phía provider khi hết TTL miễn trừ, nhịp dọn mục `reserved`
  khi space `Deleted`/tài khoản đóng, quyền xem quota: tầng
  gọi. DB chỉ thực thi tần suất bắt đầu di chuyển 3/30 ngày
  của domain, không rate-limit cấp endpoint.
- Đổi chính sách là di trú theo giai đoạn từng sổ như hợp đồng
  domain (hàng rào kỳ vọng mang chính sách đã lưu của chính sổ;
  retention đổi ngoài cửa sổ khả thi trên fingerprint purge
  brick rehydrate, khôi phục bằng revert giá trị đã lưu):
  guard cấm sửa chính sách trên hàng đầu sổ, nên đổi chính
  sách cần slice/role riêng thay guard tường minh, không ghi
  đè hàng loạt.

## Bảo mật và riêng tư

Sổ chỉ chứa định danh mờ, kind đóng, byte, bộ đếm, mốc: không
tên tệp, không nội dung, không đường dẫn provider, không
credential, không email/PII, không gói/giá. Byte theo space/
destination vẫn là metadata hạch toán nhạy cảm (kích thước
ciphertext theo space, nhịp di chuyển) nên quyền xem, redact
log/`DETAIL`, và role/grant/RLS thuộc slice sau; guard không
chống role có quyền cao/tắt trigger. Lỗi guard generic một
mã, gắn kết sai và không tồn tại không phân biệt được ở tầng
DB này; mã công khai phân biệt hai giới hạn quota
(`quota.app_quota_exceeded`/`quota.provider_capacity_exceeded`)
do domain/tầng gọi quyết từ admission của chính nó, DB từ chối
generic nên tầng gọi không suy mã công khai từ lỗi DB. Fence
space và khóa hai đầu sổ chống ghi hạch toán sang sổ sai dưới
chuyển chủ đồng thời; admission tức thời chống reserve vượt
limit rồi tháo trong một giao dịch; sàn purge migration chống
xóa lịch sử tần suất để lách trần 3/30 ngày.

## Phương án khác

- **Bảng mục tách Item/MigrationCopy**: PK/FK chặt hơn nhưng
  va khóa chéo hai loại, tổng admission, purge và validator
  phải union hai bảng ở mọi kiểm; domain coi chúng một tập mục
  một miền khóa nên một bảng + ma trận CHECK khớp aggregate
  hơn. Đã chọn một bảng.
- **Lưu tổng byte trên đầu sổ**: đọc nhanh nhưng thêm bộ đếm
  lưu phải giữ exact qua mọi đường ghi kể cả transfer hai sổ;
  domain suy tổng từ mục và không lưu bộ đếm byte. Đã chọn suy
  từ mục; chi phí quét admission chưa đo, index space/trạng
  thái là dự kiến đầu tiên.
- **Không trục DB-only limit/provider**: fingerprint thuần
  domain nhưng guard không xét lại được admission, một caller
  lỗi/độc ghi reserve vượt limit chỉ bị domain chặn ở tầng
  gọi. Đã chọn hai trục DB-only ghi rõ không thuộc
  record/API, như trục delivered-total của slice 0003.
- **FK thiết bị/connection**: chặt hơn nhưng kéo slice 0002 và
  bảng connection chưa tồn tại thành tiền điều kiện, trái
  brief áp dụng chỉ sau 0001. Đã chọn định danh mờ không FK.
- **Trần chính sách theo domain thuần dương**: DB không chặn
  trên thì cấu hình sai làm sổ phình/retention vô hạn. Đã chọn
  chặn nháp 200000/315360000 ghi rõ chưa ratify, chờ Smith
  chốt giá trị + chặn trên trước dữ liệu thật.

## Ánh xạ còn lại → phần sau

Danh tính/xác thực, thành viên, mục/upload aggregate (bảng
upload/item riêng; slice này chỉ giữ binding lịch sử trong mục
quota), thông báo, cloud connection/backup/transfer két, vé
truy cập, role/grant/RLS, migration runner + lịch sử, backfill
sổ quota cho tài khoản có trước 0006, wiring limit theo gói
(O12) và downgrade/quá hạn (O11). Bảng ánh xạ đầy đủ ở các
design note trước.

## Kế hoạch chia việc

Slice này đúng 4 file: migration 0006, design note này, mở
rộng `check_static.py`, cập nhật `backend/db/README.md`. Vòng
Dev không commit/push; Reviewer/Security/Tester duyệt tiếp,
Tech Lead chốt commit. Áp dụng thật chờ môi trường DB
dùng-một-lần ở G1 kèm kiểm thử tích hợp CAS/đua unique/
trigger/deadlock/EXPLAIN.

## Kiểm thử

- `python3 backend/db/check_static.py`: inventory/hash/marker/
  fixture riêng 0006 (gồm mutation: trần chính sách ×10,
  genesis generation 2, CAS +2, admission reserve/provider bỏ
  byte, hold cộng byte, rate 3→4, TTL miễn trừ ×10, sàn purge
  yếu đi, bỏ predicate unique partial upload/reserve-op/held,
  PK marker bỏ kind, trần byte nới, ma trận nguyên nhân nới,
  bỏ thứ tự transfer tăng dần, transfer mục reserved,
  transfer sau marker space_release phía nguồn, bỏ va khóa
  chéo trục phía đích, sửa
  marker, xóa mục trong retention, validator immediate,
  backdate nới, occurred backdate nới, bỏ đẳng thức
  occurred purge/delete, byte phân số/vô cực, sửa chính sách,
  delete từ open, bỏ bundle
  trước, bỏ fence share-lock, delta bộ đếm nới, cột
  email/token/plan/price, ALTER, identifier quoted lẫn
  hoa/thường; chấp nhận từ cấm chỉ trong comment + reformat
  thuần túy). Số liệu chạy thật ghi ở báo cáo Dev, không ghi
  cứng vào tài liệu này để tránh stale.
- `cargo test` domain liên quan (`quota_ledger`, `upload`,
  `cto_policy`) để xác nhận slice không chạm domain.
- Chưa có kiểm thử PostgreSQL thật: parse/apply, CAS/đua
  unique, trigger, deadlock thứ tự khóa, EXPLAIN index đều
  chờ G1. Checker tĩnh không phải bằng chứng áp dụng được.

## Residual

- Giá trị + chặn trên `max_tracked_entries`/
  `terminal_retention_seconds` chưa ratify (trần DB
  200000/315360000 là nháp); hành vi sản phẩm khi sổ đầy hiện
  fail-closed chặn reserve/hold mới, chờ Smith.
- `generation` trần DB 1000000000 trong khi domain cho tới
  `u64::MAX` ở tombstone `deleted`: ghi chạm trần DB bị CHECK
  từ chối fail-closed, chốt lại trần nháp trước dữ liệu thật
  như các slice trước.
- Validator DB yếu hơn `rehydrate` domain ở vài trục khả thi
  (cover `entries_transferred_in` cho mục chủ-tại-đặt-chỗ khác
  chủ sổ/đặt chỗ trước genesis, chặn dưới bộ đếm theo trạng
  thái còn theo dõi, fingerprint purge khả thi theo retention
  đã đổi): hàng rào kỳ vọng + rehydrate tầng gọi vẫn là chịu
  lực khi dựng lại, DB guard/validator là hàng rào ghi.
- Chi phí quét admission/validator theo số mục theo dõi và
  tranh chấp khóa lớp 4d chưa đo; backdate trong cửa sổ 300
  giây còn khả thi như mọi slice.
- Account ⇒ sổ quota, khử trùng vĩnh viễn A-B-A, mint khẳng
  định, limit/provider thẩm quyền, lịch purge, xóa bản sao
  provider hết TTL, quyền xem: nghĩa vụ tầng gọi như trên.
  Backfill tài khoản có trước 0006 chưa thiết kế; áp dụng lên
  dữ liệu có space/mục mà chưa có sổ quota sẽ fail-closed ở
  FK/guard thay vì tự sinh hạch toán.
- Thứ tự khóa đầy đủ với vòng đời khi chuyển chủ (hàng space,
  hai đầu sổ quota, aggregate nguồn) cần chốt ở wiring và kiểm
  thử deadlock trên DB thật; slice này chỉ chốt fence
  `FOR SHARE` + hai đầu sổ UUID tăng dần + lớp 4d đề xuất.
