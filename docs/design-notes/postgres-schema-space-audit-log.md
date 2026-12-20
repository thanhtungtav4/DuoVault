# Design note: PostgreSQL schema sổ nhật ký space (slice 0005)

- **Issue/Epic:** DuetVault backend persistence, slice sổ nhật ký
  space (`space_audit_log`)
- **Tác giả:** Dev (phần schema space audit log)
- **Người duyệt:** Tech Lead (đã duyệt thu hẹp slice này đúng cụm
  sổ nhật ký space, brief slice 0005); Reviewer / Security Bug
  Hunter / Tester duyệt tiếp trong vòng vai
- **Trạng thái:** Nháp
- **Liên quan:** design note slice 0001
  (`postgres-schema-foundation.md`, giao thức CAS/giao dịch/thứ
  tự khóa và quy ước schema dùng lại), design note slice 0004
  (`postgres-schema-account-audit-log.md`, mẫu đầu sổ + mục +
  validator deferred và lớp khóa 4b), domain `space_audit_log`
  (`SpaceAuditLogRecord`, `SpaceAuditEntry`,
  `SpaceAuditLogPolicy`, ma trận đóng `EntryAxes::validate`,
  ba cặp audit dùng chung một định danh nguồn), `cto_policy`
  (`SPACE_AUDIT_MAX_ENTRIES = 50000`,
  `SPACE_AUDIT_RETENTION_SECS = 7776000`)

> **Giới hạn bằng chứng.** Đây là nháp thiết kế kèm một file SQL
> nháp (`backend/db/migrations/0005_space_audit_log.sql`). Chưa
> có DB thật, chưa chạy container, SQL chưa được PostgreSQL
> parse hay áp dụng, và tài liệu này **không phải bằng chứng
> G0/G1**, không tick gate nào. Mọi khẳng định "DB bảo đảm X"
> dưới đây nghĩa là "schema nháp được viết để bảo đảm X khi
> được áp dụng đúng sau slice 0001", chưa được chứng minh trên
> PostgreSQL 17 thật.

## Vấn đề

Năm họ aggregate nguồn đã phát hiệu ứng audit cấp space — vòng
đời (`lifecycle`), xóa từng tệp (`item_deletion`), tải lên
(`upload`), cấu hình (`space_config`) và chuyển cloud
(`space_cloud_migration`) — nhưng chưa nơi nào lưu trữ chúng.
Domain `space_audit_log` đã chốt aggregate: một sổ cho đúng
một space, pha đóng `Open -> Deleted` (tombstone terminal),
union đóng 44 kind bọc nguyên các enum kind của aggregate
nguồn, actor đóng account/system, trần mục theo dõi với đóng
sổ miễn trần, purge tiền tố theo retention cố định 90 ngày,
và đúng ba cặp kind một thao tác nguồn vòng đời phát trong
cùng một giao dịch nên cùng một UUID nguồn mang tối đa hai
mục. Domain thuần không thực thi được tính nguyên tử, trần,
pha, cặp audit hay khử trùng dưới ghi đồng thời; slice này
ánh xạ đúng aggregate đó, không hơn: không thông báo/push/
email đi kèm sự kiện, không xuất nhật ký, không tìm kiếm/lọc
phía server, không chống sửa/hash-chain/chữ ký (G2), không
job purge thật, không endpoint xem nhật ký, không cột fence
epoch/policy-version (quyền xem suy từ aggregate vòng đời ở
tầng gọi, không suy từ đầu sổ).

## Đề xuất

### Phạm vi slice

Hai bảng mới trong schema `app`, **không ALTER nào** (không chạm
bảng của slice 0001/0002/0003/0004), một file SQL thuần
PostgreSQL 17, `BEGIN … COMMIT`, không role/grant/runner/
dependency, áp dụng chỉ sau slice 0001 (cần `app.accounts`,
`app.spaces` và `app.guard_fail`; slice 0002/0003/0004 không
phải tiền điều kiện của SQL này, chỉ là các lớp khóa kề trước
trong giao thức ghi):

| Đối tượng | Vai trò trong slice |
| --- | --- |
| `space_audit_logs` | Đầu sổ, một hàng mỗi space: `space_id` PK + FK tới `spaces`, pha đóng `open`/`deleted`, chính sách bất biến (`max_tracked_entries` 1..50000, không default — tầng gọi truyền tường minh giá trị CTO; retention là hằng cố định 7776000 giây của domain, **không** là cột nên không chỉnh theo hàng được), `generation` 2..1000000000, cửa sổ sequence (`last_sequence` 1..1000000000, `purged_count` 0..`last_sequence`, `first_sequence` theo pha dưới), `created_at`, `last_occurred_at >= created_at`, **không** `updated_at`, không cột fence, và trục thao tác cuối trải phẳng (dưới). |
| `space_audit_log_entries` | Một hàng cho mỗi sự kiện audit đã ghi: PK (`space_id`, `sequence` 1..1000000000), UNIQUE (`space_id`, `source_operation_id`, `kind`), FK `space_id` tới đầu sổ, FK `actor_account_id` → `accounts` RESTRICT (không đòi tài khoản còn vai trò trong space), nguồn/kind/trục phụ/actor/item đóng theo ma trận domain, `occurred_at` bất biến. Mục bất biến, chỉ rời sổ qua purge tiền tố hết retention hoặc đóng sổ xóa toàn bộ. |

Đầu sổ được INSERT trực tiếp ở trạng thái **sau append
genesis**: `generation = 2`, pha `open`,
`first_sequence = last_sequence = 1`, `purged_count = 0`,
`created_at = last_occurred_at` bằng mốc tạo space, trục thao
tác cuối là fingerprint append `space_created` nguồn `config`
sequence 1 với actor là chủ space; mục sequence 1 khớp exact
được ghi ngay sau trong cùng giao dịch. Genesis rỗng
`generation = 1` của domain không bao giờ là một hàng đã
persist — sổ rỗng tự thân không phải sổ hợp lệ của space đã
tạo, và validator deferred bắt đầu sổ thiếu mục genesis tại
commit.

Pha đối chiếu cửa sổ sequence suy từ bộ đếm ngay trong CHECK:
`open` theo dõi cửa sổ liên tục bắt đầu tại
`first_sequence = purged_count + 1` (rỗng sau purge thì
`purged_count = last_sequence` và append tiếp tại đúng
`first_sequence` đó); `deleted` là tombstone đã rỗng bởi lần
ghi đóng cấp một sequence cuối vượt mọi mục đã theo dõi nên
`first_sequence = last_sequence + 1`,
`purged_count < last_sequence` (mục đóng tự thân không bao giờ
bị purge) và `last_sequence >= 2` (ít nhất genesis và đóng đã
ghi).

### Bảng truy vết 44 kind đóng

Mã kind trong DB là snake_case của biến thể domain, thêm tiền
tố họ `item_`/`migration_` khi tên biến thể trần trùng hoặc mơ
hồ giữa các họ (vd `ProviderDeletionStarted` có ở cả vòng đời
lẫn xóa tệp). Union có 44 kind (vòng đời 27, xóa tệp 6, tải
lên 1, cấu hình 2, chuyển cloud 8); mục chỉ mang 43 kind vì
`space_deleted` không bao giờ là hàng mục — nó chỉ sống trong
fingerprint đóng của đầu sổ. Ma trận khóa exact
`EntryAxes::validate`: nguồn khớp họ kind, `item_id` có mặt
iff nguồn `item`/`upload`, `recovery_deadline` chỉ ở
`item_deletion_requested` và khi có mặt thì bằng đúng
`occurred_at + 86400` giây (yêu cầu xóa ngay mang null), actor
`config`/`upload` bắt buộc là tài khoản, actor account có mặt
iff `actor_kind = 'account'` (system không mang tài khoản).
Trục phụ chỉ non-null đúng kind của nó (CHECK riêng dạng "có
mặt iff đúng kind" cho cả sáu trục phụ, ở cả mục lẫn trục thao
tác cuối của đầu sổ; `authorization_lost_side` có mặt iff
`failure_cause = 'authorization_lost'`, với vế phải null-safe
`failure_cause IS NOT DISTINCT FROM 'authorization_lost'` ở cả
hai CHECK: cause NULL cho FALSE chứ không cho NULL, nên side
sót từ thao tác trước không lọt qua CHECK trên kết quả NULL).

| Mã DB | Domain | Nguồn | Actor | Trục phụ / item |
| --- | --- | --- | --- | --- |
| `delete_requested` | `Lifecycle(DeleteRequested)` | `lifecycle` | account/system | — |
| `space_recovered` | `Lifecycle(SpaceRecovered)` | `lifecycle` | account/system | — |
| `provider_deletion_started` | `Lifecycle(ProviderDeletionStarted)` | `lifecycle` | account/system | — |
| `provider_deletion_progress` | `Lifecycle(ProviderDeletionProgress)` | `lifecycle` | account/system | — |
| `provider_deletion_failed` | `Lifecycle(ProviderDeletionFailed)` | `lifecycle` | account/system | — |
| `space_deleted` | `Lifecycle(SpaceDeleted)` | `lifecycle` | account/system | chỉ fingerprint đóng, không hàng mục |
| `transfer_requested` | `Lifecycle(TransferRequested)` | `lifecycle` | account/system | — |
| `transfer_cancelled` | `Lifecycle(TransferCancelled)` | `lifecycle` | account/system | — |
| `transfer_copy_started` | `Lifecycle(TransferCopyStarted)` | `lifecycle` | account/system | — |
| `transfer_committed` | `Lifecycle(TransferCommitted)` | `lifecycle` | account/system | cặp 1: đầu |
| `transfer_timed_out` | `Lifecycle(TransferTimedOut)` | `lifecycle` | account/system | cặp 3: đầu |
| `source_deletion_confirmed` | `Lifecycle(SourceDeletionConfirmed)` | `lifecycle` | account/system | — |
| `source_deletion_failed` | `Lifecycle(SourceDeletionFailed)` | `lifecycle` | account/system | — |
| `account_closure_transfer_started` | `Lifecycle(AccountClosureTransferStarted)` | `lifecycle` | account/system | — |
| `account_closed_deleting_space` | `Lifecycle(AccountClosedDeletingSpace)` | `lifecycle` | account/system | — |
| `space_expired_access_ceased` | `Lifecycle(SpaceExpiredAccessCeased)` | `lifecycle` | account/system | — |
| `space_extended` | `Lifecycle(SpaceExtended)` | `lifecycle` | account/system | — |
| `over_limit_started` | `Lifecycle(OverLimitStarted)` | `lifecycle` | account/system | cặp 1: sau |
| `over_limit_resolved` | `Lifecycle(OverLimitResolved)` | `lifecycle` | account/system | — |
| `over_limit_overdue` | `Lifecycle(OverLimitOverdue)` | `lifecycle` | account/system | cặp 2/3: sau |
| `security_lock_set` | `Lifecycle(SecurityLockSet)` | `lifecycle` | account/system | — |
| `security_lock_cleared` | `Lifecycle(SecurityLockCleared)` | `lifecycle` | account/system | — |
| `cloud_lock_set` | `Lifecycle(CloudLockSet)` | `lifecycle` | account/system | — |
| `cloud_lock_cleared` | `Lifecycle(CloudLockCleared)` | `lifecycle` | account/system | — |
| `member_joined` | `Lifecycle(MemberJoined)` | `lifecycle` | account/system | — |
| `member_departed` | `Lifecycle(MemberDeparted)` | `lifecycle` | account/system | — |
| `delete_mode_changed` | `Lifecycle(DeleteModeChanged)` | `lifecycle` | account/system | — |
| `item_deletion_requested` | `Item(DeletionRequested)` | `item` | account/system | item_id; recovery_deadline tùy chọn = occurred+86400 |
| `item_restored` | `Item(Restored)` | `item` | account/system | item_id |
| `item_provider_deletion_started` | `Item(ProviderDeletionStarted)` | `item` | account/system | item_id |
| `item_provider_deletion_progress` | `Item(ProviderDeletionProgress)` | `item` | account/system | item_id |
| `item_provider_deletion_failed` | `Item(ProviderDeletionFailed)` | `item` | account/system | item_id |
| `item_deletion_completed` | `Item(DeletionCompleted)` | `item` | account/system | item_id |
| `item_added` | `Upload(ItemAdded)` | `upload` | account | item_id |
| `space_created` | `Config(SpaceCreated)` | `config` | account | iff sequence 1 |
| `configuration_changed` | `Config(ConfigurationChanged{changed_fields})` | `config` | account | changed_fields_bits 1..63 |
| `migration_begun` | `Migration(Begun{mode})` | `migration` | account/system | migration_mode manual/automatic |
| `migration_progress_recorded` | `Migration(ProgressRecorded)` | `migration` | account/system | — |
| `migration_verified` | `Migration(Verified)` | `migration` | account/system | — |
| `migration_failed` | `Migration(Failed{cause})` | `migration` | account/system | failure_cause; authorization_lost_side iff cause=authorization_lost |
| `migration_aborted` | `Migration(Aborted{by})` | `migration` | account/system | aborter owner/system |
| `migration_committed` | `Migration(Committed)` | `migration` | account/system | — |
| `migration_cleanup_authorization_lost` | `Migration(CleanupAuthorizationLost{kind})` | `migration` | account/system | cleanup_kind partial_destination_copy/source_copy |
| `migration_cleanup_confirmed` | `Migration(CleanupConfirmed{kind})` | `migration` | account/system | cleanup_kind partial_destination_copy/source_copy |

Mặc định không ghi: không kind lượt xem (xem nhật ký không ghi
mục), không kind tự do/chuỗi, không tên tệp/nội dung/email/
token/đường dẫn provider/hash/PII; trường thừa của sự kiện
nguồn (`quota_bytes`/`epoch` của upload,
`added_by`/`requested_by`/`cause`/`mode` của xóa tệp) bị loại
tại biên append ở domain và không có cột nào ở đây. Ngoại lệ
duy nhất của domain giữ nguyên: `SourceDeletionConfirmed`/
`SourceDeletionFailed` phát sau khi vòng đời đã `Deleted`
không tiêu thụ vào sổ space — không mint định danh/khẳng định,
không append, không hồi sinh tombstone (nghĩa vụ tầng gọi;
DB chặn append sau `deleted` ở mọi đường ghi).
`source_operation_id` khác nil uuid và khác `space_id`;
`actor_account_id`/`item_id` khi có mặt khác nil, khác
`space_id`, khác `source_operation_id`, và `item_id` khác
`actor_account_id`. `space_created` iff `sequence = 1` ngay
trong CHECK, kể cả sau khi genesis đã purge (sequence không
tái dùng). `item_id` không có FK khai báo (chưa có bảng item
trong các slice đã duyệt) — tồn tại của nó là nghĩa vụ tầng
gọi (residual).

### Trục thao tác cuối trải phẳng trên đầu sổ

Đầu sổ mang fingerprint thao tác cuối của domain trải phẳng:
`last_operation_kind` ∈ {`append`, `purge`, `close`} (luôn có
mặt, vì genesis persist sau append), `last_operation_id`
(định danh thao tác nguồn khi append/close, định danh purge
khi purge), `last_operation_recorded_at` (mốc sự kiện khi
append/close, mốc purge khi purge), trục chỉ-append
(`last_operation_source_kind`, `last_operation_entry_kind`,
sáu trục phụ tiền tố `last_operation_`,
`last_operation_actor_kind`,
`last_operation_actor_account_id`, `last_operation_item_id`,
`last_operation_recovery_deadline`,
`last_operation_sequence`), trục chỉ-purge
(`last_operation_purged_count`,
`last_operation_through_sequence`) và trục chỉ-close
(`last_operation_entry_count`, cộng các trục nguồn/kind/actor/
sequence dùng chung với append). Một CHECK ma trận đóng
(`ck_space_audit_logs_operation_matrix`) khóa nullability theo
từng kind, `IS NOT NULL` tường minh ở mọi trục bắt buộc (so
sánh trần trên NULL cho NULL, mà CHECK chỉ fail khi biểu thức
FALSE — thiếu `IS NOT NULL` thì trục thiếu lọt qua):

- **Append:** pha `open`, mọi trục append bắt buộc có mặt
  (trục phụ theo CHECK iff-kind riêng, `item_id` iff nguồn
  item/upload, deadline theo đúng luật mục, actor account iff
  actor `account` và bắt buộc ở nguồn config/upload), trục
  purge/close null, `last_operation_entry_kind` khác
  `space_deleted`, nguồn khớp họ kind ngay trong CHECK,
  `last_operation_sequence = last_sequence`,
  `last_operation_recorded_at = last_occurred_at`.
- **Purge:** pha `open`, mọi trục append/close null (purge ghi
  đè, không trục cũ nào sót lại),
  `last_operation_purged_count` NOT NULL, `>= 1` và không
  vượt `purged_count` tổng,
  `last_operation_through_sequence` NOT NULL và bằng
  `purged_count`, `last_operation_recorded_at >=
  last_occurred_at`.
- **Close:** pha `deleted`, nguồn `lifecycle` và kind
  `space_deleted` với `IS NOT NULL` tường minh ở cả hai trục
  (thiếu một trong hai không lọt qua CHECK trên NULL), actor
  theo đúng luật account/system, item/deadline/trục phụ null,
  `last_operation_sequence = last_sequence`,
  `last_operation_recorded_at = last_occurred_at`,
  `last_operation_entry_count` NOT NULL và bằng
  `last_sequence - purged_count` (mọi mục bị xóa gồm mục cuối
  `space_deleted` ghi vào tombstone).

### Unique trọng tài và index

- `uq_space_audit_log_entries_source_operation`: UNIQUE
  (`space_id`, `source_operation_id`, `kind`) — khóa khử trùng
  append của domain; một UUID nguồn mang tối đa hai mục còn
  theo dõi và chỉ khi là một trong ba cặp hợp lệ (guard +
  validator khóa cặp/thứ tự/sequence liên tiếp/cùng mốc/cùng
  nguồn), không tái dùng UUID giữa các họ nguồn trên các mục
  còn theo dõi.
- `ix_space_audit_log_entries_actor_account`
  (`space_id`, `actor_account_id`) partial
  `WHERE actor_account_id IS NOT NULL` cho FK actor;
  `ix_space_audit_log_entries_item` (`space_id`, `item_id`)
  partial `WHERE item_id IS NOT NULL` cho quét lịch sử item.

Unique là trọng tài cuối chống hai giao dịch đồng thời; xung
đột là từ chối generic, **không `ON CONFLICT`** ở bất cứ đâu
(upsert nuốt mất phân biệt ghi mới/thử lại exact/xung đột),
tầng gọi rollback và phân loại lại ở giao dịch mới.

### Quy ước dùng lại từ slice 0001/0004

Không đổi quy ước nào: uuid do tầng gọi sinh bằng CSPRNG và
truyền tường minh, không default, mọi cột uuid CHECK khác nil
uuid; `generation` `bigint` CAS đúng một bước; mốc
`timestamptz` giờ server ở giây nguyên (CHECK giây nguyên
trên mọi cột mốc của cả hai bảng, không chỉ nghĩa vụ tầng
gọi); enum `text` + CHECK tập đóng; mọi FK
`ON DELETE RESTRICT ON UPDATE NO ACTION`, cấm CASCADE; tên
snake_case, constraint/index/trigger tiền tố
`pk_`/`uq_`/`ck_`/`fk_`/`ix_`/`trg_`; lỗi guard một thông điệp
generic qua `app.guard_fail`, không giá trị hàng, không
`DETAIL`; mọi function ghim `search_path = ''`, không
`SECURITY DEFINER`; không role/grant/runner.

**Cấm cột nhạy cảm:** slice không có cột
secret/plaintext/token/email/name/filename/push/public/
attestation/assertion/digest/password/PII/IP/byte/path. Chỉ
định danh, mã nguồn/kind/trục phụ/actor/pha đóng, bộ đếm và
mốc thời gian — payload tối thiểu đã loại tên tệp, nội dung,
email, token, đường dẫn provider và hash ngay ở domain.
Checker quét cấm trên code đã strip comment/string đúng danh
sách `FORBIDDEN_WORDS_0005` (gốc của 0001 cộng
name/push/public/attestation/assertion/digest); mã kind/nguồn
chỉ sống trong string literal đã strip. Thêm một cột như vậy
là fail tới khi được duyệt tường minh.

## Guard trong DB (SA-B1..SA-B6)

CAS ở tầng gọi không đủ nếu một đường ghi lỗi/độc hại bỏ qua
nó, nên schema nháp tự thực thi các bất biến sau bằng trigger
(chưa parser-verified, xem giới hạn bằng chứng). Thứ tự ghi
trong một giao dịch thao tác là **đầu sổ trước, mục sau** (giao
thức dưới) và guard dựa vào thứ tự đó: guard đầu sổ kiểm
bundle thao tác trước + trạng thái mục trước thao tác, guard
mục khớp mỗi lần ghi mục với thao tác cuối vừa ghi trên đầu
sổ. Nhiều append trong một giao dịch lặp cặp CAS-plus-insert;
hai mục của một cặp audit là hai cặp như vậy theo đúng thứ tự
hiệu ứng dưới một định danh nguồn; đóng sổ đi cuối vì không
append/purge nào được nhận sau nó.

- **SA-B1 — đầu sổ: genesis, CAS, bundle trước, tiền điều
  kiện.** INSERT chỉ là genesis sau-append exact: `generation
  = 2`, `open`, `first = last = 1`, `purged_count = 0`, ba mốc
  bằng nhau, fingerprint `space_created` nguồn `config` actor
  account, mốc tạo bằng `spaces.created_at` và actor bằng
  `spaces.owner_account_id` đọc dưới `FOR SHARE` (chuyển chủ
  đồng thời phải xếp hàng), trong cửa sổ đồng hồ DB
  [−300 giây, +60 giây] — genesis muộn cho space tạo ngoài cửa
  sổ không backdate/fresh-date được; backfill thuộc slice
  riêng thay guard tường minh. UPDATE là CAS exact: danh tính/
  chính sách/mốc tạo bất biến, `generation` đúng +1, pha cũ
  phải `open` (không thao tác nào rời tombstone `deleted`),
  delta exact theo kind — append giữ `open`, cấp đúng một
  sequence, không ghi lại `space_created`/`space_deleted`,
  mốc sự kiện không lùi; purge giữ `open`/sequence/mốc sự
  kiện cuối, cộng đúng count ghi nhận vào `purged_count`, mốc
  purge trong cửa sổ đồng hồ; close chuyển `open -> deleted`,
  cấp sequence cuối, giữ `purged_count`, mốc đóng trong cửa
  sổ đồng hồ, không bị trần chặn. DELETE đầu sổ bị từ chối
  luôn. Trước khi ghi nhận thao tác mới, bundle thao tác trước
  phải phản ánh đầy đủ trong mục: phương trình đếm
  `entry_total + purged_count = last_sequence` của trạng thái
  cũ cộng cửa sổ sequence exact, fingerprint append trước
  khớp exact mục tại `last_sequence` mọi trục, purge trước
  không để mục nào tại/dưới through sequence và mục còn lại
  đầu tiên chưa hết retention tại mốc purge của nó — validator
  deferred chỉ thấy thao tác cuối nên thiếu kiểm này, một giao
  dịch nhiều thao tác có thể ghi nhận một thao tác, bỏ qua ghi
  mục của nó, ghi tiếp thao tác khác hoàn chỉnh và commit với
  thao tác trước là phantom trong khi hiệu ứng nguồn của nó
  đứng vững. Tiền điều kiện thao tác mới, đọc trước mọi ghi
  mục của bundle dưới khóa hàng đầu sổ: định danh thao tác
  không tái dùng fingerprint trước hay định danh nguồn còn
  theo dõi, ngoại lệ duy nhất là mục thứ hai của đúng ba cặp
  (`transfer_committed -> over_limit_started`,
  `provider_deletion_started -> over_limit_overdue`,
  `transfer_timed_out -> over_limit_overdue`) — phải tái dùng
  đúng định danh/nguồn/mốc ghi nhận của fingerprint trước, mục
  đầu là mục duy nhất còn theo dõi dưới định danh đó và (theo
  kiểm bundle trước) là mục cuối còn theo dõi khớp fingerprint
  append của nó, sequence cấp ra liên tiếp theo cấu trúc; cặp
  ngược, mục thứ ba cùng UUID, nửa cặp ghi sau thao tác chen
  giữa đều fail. Thử lại exact là kết cục không ghi ở tầng gọi
  và không bao giờ được tới UPDATE này; tái dùng sau khi mục
  đã purge/đóng qua là nghĩa vụ sổ khử trùng vĩnh viễn của
  tầng gọi. Trần mục theo dõi kiểm ngay lúc ghi nhận: append
  khi đã đạt/vượt trần bị từ chối (kể cả mục thứ hai của cặp —
  tầng gọi rollback toàn giao dịch nguồn như domain `LogFull`),
  close miễn trần vô điều kiện. Purge đòi đúng count ghi nhận
  bằng số mục đã hết retention tại mốc purge (không mục nào
  hết hạn là `NoChange` không ghi, không tới đây).
- **SA-B2 — INSERT mục khớp fingerprint + trần tức thời.**
  `occurred_at` trong cửa sổ đồng hồ DB, khóa đầu sổ
  `FOR UPDATE` trước (append đồng thời cùng space xếp hàng
  trên hàng đầu sổ trước khi đếm trần/khớp trục), pha `open`
  và thao tác cuối là append, và mục khớp exact mọi trục
  fingerprint vừa ghi: sequence đầu sổ vừa cấp, nguồn, kind,
  sáu trục phụ, actor, item, recovery deadline, mốc sự kiện
  bằng mốc ghi nhận. Fingerprint purge/close không nhận
  INSERT mục nào, nên không append nào đáp sau tombstone.
  Trần kiểm lại tại insert dưới cùng khóa: đạt/vượt trần là
  từ chối; close không ghi hàng mục nên miễn trần của nó
  không cần nhánh ở đây.
- **SA-B3 — mục bất biến, DELETE chỉ purge/close.** UPDATE mục
  bị từ chối luôn, mọi pha. DELETE chỉ hợp lệ khi: mục thuộc
  tiền tố hết retention dưới purge vừa ghi nhận trên đầu sổ
  (sequence tại/dưới through sequence và
  `occurred_at + 7776000 <=` mốc purge, so bằng epoch giây để
  phép cộng retention không tràn interval), hoặc bất kỳ mục
  nào của space dưới close vừa ghi nhận ở pha `deleted` —
  close phải xóa toàn bộ tập mục trong cùng giao dịch và
  validator deferred chứng minh không còn mục nào tại commit.
  Fingerprint purge cũ còn trên đầu sổ sau commit không nhận
  thêm DELETE nào: mọi mục nó xóa hợp lệ đã biến mất, mục còn
  lại đầu tiên chưa hết hạn tại mốc của nó nên theo đơn điệu
  mốc sự kiện không mục nào hết hạn tại mốc đó; fingerprint
  close cũ đối diện tập mục rỗng. Kết hợp tiền điều kiện count
  exact ở SA-B1 và phương trình đếm validator, tập mục bị xóa
  ở purge là đúng tiền tố hết hạn, không hơn không kém.
- **SA-B4 — ma trận CHECK đóng.** 44 kind union ở trục thao
  tác cuối, 43 kind mục (`space_deleted` không hàng mục), 5
  nguồn, actor account/system, sáu trục phụ iff-kind
  (`changed_fields_bits` 1..63 chỉ `configuration_changed`,
  `migration_mode` iff `migration_begun`, `failure_cause` iff
  `migration_failed`, `authorization_lost_side` iff cause là
  `authorization_lost`, `aborter` iff `migration_aborted`,
  `cleanup_kind` iff hai kind cleanup), ma trận
  nguồn/kind/actor/item/deadline ở cả mục lẫn fingerprint,
  `space_created` iff sequence 1, pha/cửa sổ sequence, trần
  1..50000 không default, không cột retention, `generation`
  2..1000000000, giây nguyên mọi mốc, nil uuid bị từ chối,
  định danh không tái dùng chéo không gian id.
- **SA-B5 — validator deferred tại commit.** Constraint
  trigger `DEFERRABLE INITIALLY DEFERRED` trên cả hai bảng
  (kể cả DELETE mục): phương trình đếm/cửa sổ liên tục exact
  (`open`: mục + purged = last; `deleted`: tập mục rỗng),
  trần là bất biến trạng thái đã commit
  (`entry_total <= max_tracked_entries` — chính sách bất biến
  trong slice này nên không trạng thái commit nào trên trần
  là hợp lệ, khác slice thu hẹp chính sách; kiểm tức thời
  SA-B1/SA-B2 giữ cả ghi trung gian trong trần), mốc sự kiện
  không giảm theo sequence, nằm trong
  `[created_at, last_occurred_at]`, mục genesis tại đúng mốc
  tạo, mục cuối tại đúng mốc sự kiện cuối, hai mục cùng định
  danh nguồn chỉ là một trong ba cặp đúng thứ tự/sequence
  liên tiếp/cùng nguồn/cùng mốc (quét tự nối bắt cả mục thứ
  ba: cặp thứ nhất–thứ ba lệch sequence), `generation` khả
  thi exact `1 + last + (purged > 0) .. 1 + last + purged`
  (sàn: ít nhất một lần purge nếu đã purge mục nào; trần: mỗi
  lần purge xóa ít nhất một mục), và thao tác cuối phản ánh
  đầy đủ — fingerprint append khớp exact mục cuối mọi trục
  (đây cũng là chứng minh mục genesis sequence 1 ghi cùng
  giao dịch với đầu sổ), fingerprint purge khả thi tại mốc
  của nó dưới retention cố định (mốc biên + 7776000 không vượt
  mốc purge, mốc biên là `last_occurred_at` khi sổ rỗng và
  `created_at` khi còn mục; mục còn lại đầu tiên chưa hết hạn
  tại mốc đó; định danh purge không trùng nguồn còn theo dõi;
  count exact theo số lần purge suy từ `generation`, một lần
  purge duy nhất phải xóa toàn bộ `purged_count`), fingerprint
  close trên tập mục rỗng của tombstone. Validator một mình
  không phải toàn bộ `rehydrate` của domain: lịch sử sau các
  mục đã purge được bảo đảm bởi guard chuyển trạng thái lúc
  ghi, không quét lại ở đây; validator + guard + ma trận CHECK
  cùng nhau mới phản chiếu trạng thái đã commit. Trigger chỉ
  nằm trên bảng sổ nên space không có đầu sổ nào là vô hình ở
  đây: space ⇒ sổ là giao dịch của tầng gọi, không chứng minh
  bởi slice này.
- **SA-B6 — quy ước slice.** Uuid tường minh khác nil, mốc
  `timestamptz` giây nguyên, cửa sổ đồng hồ DB [−300, +60]
  giây tại đúng bốn điểm (tạo đầu sổ, mốc sự kiện append, mốc
  purge, mốc đóng), lỗi guard một thông điệp generic qua
  `app.guard_fail` không giá trị hàng/không `DETAIL`,
  `search_path = ''` mọi function, FK RESTRICT, không
  ALTER/role/grant/runner, không cột nhạy cảm (danh sách cấm ở
  trên, checker quét trên code đã strip comment/string).

## Giao thức ghi và thứ tự khóa

Lớp khóa của đầu sổ nhật ký space là **4c**: sau đầu sổ nhật
ký bảo mật tài khoản ở lớp 4b (slice 0004), trước aggregate
nguồn ở lớp 5. Thứ tự toàn cục dùng lại giao thức slice 0001
và các lớp đã chốt: (1) hàng tài khoản/space theo thứ tự byte
UUID, (2) sổ thiết bị, (3) lease/lời mời, (4) sổ chỉ thị
thiết bị, (4b) đầu sổ nhật ký tài khoản, **(4c) đầu sổ nhật
ký space theo thứ tự byte UUID của `space_id`**, (5) aggregate
nguồn (vòng đời/cấu hình/tệp/upload/chuyển cloud) và mục của
chúng, (6) outbox + sổ thao tác. Trong một giao dịch thao tác:

1. Khóa/ghi các lớp trước theo giao thức của chúng; đầu sổ
   nhật ký space khóa/ghi ở lớp 4c (INSERT genesis hoặc CAS
   UPDATE — khóa hàng do INSERT/CAS tạo), trước mọi ghi mục
   nhật ký và trước aggregate nguồn lớp 5.
2. Ghi mục nhật ký khớp exact fingerprint vừa ghi nhận (append:
   một INSERT; cặp audit: lặp CAS-plus-insert hai lần theo
   đúng thứ tự hiệu ứng, cùng định danh nguồn/mốc, actor hai
   mục không ép bằng nhau; purge: DELETE đúng tiền tố hết hạn
   ngay sau CAS purge, trước thao tác kế trong cùng giao dịch;
   close: CAS đóng rồi DELETE toàn bộ mục ngay sau, là thao
   tác sổ cuối cùng của giao dịch).
3. Ghi aggregate nguồn lớp 5, rồi outbox + sổ thao tác lớp 6,
   trong cùng giao dịch. Lỗi bất kỳ bước nào rollback toàn
   giao dịch — đặc biệt mục thứ hai của cặp lỗi vì bất kỳ lý
   do nào (kể cả đầy sổ) thì không ghi nửa cặp.

Genesis là trường hợp đặc biệt của cùng thứ tự: hàng space
(lớp 1) ghi trước, đầu sổ nhật ký INSERT ở 4c đọc chủ/mốc tạo
space dưới `FOR SHARE`, mục `space_created` sequence 1 ghi
ngay sau trong cùng giao dịch tạo space (cùng bundle
vòng đời/ô lời mời/cấu hình/tư cách thành viên/đích cloud của
kế hoạch tạo space), validator deferred bắt đầu sổ thiếu mục
genesis tại commit. Không upsert ở đâu: xung đột unique/CAS
là từ chối generic, tầng gọi rollback và phân loại lại
(thử lại exact / xung đột / ghi mới) ở giao dịch mới dựa trên
sổ khử trùng vĩnh viễn của nó, không suy từ thông điệp lỗi.

### Nghĩa vụ tầng gọi

DB không chứng minh được các điều sau; tầng gọi sở hữu chúng
và vi phạm là lỗi tầng gọi, không phải trạng thái DB hợp lệ:

- **Mint khẳng định đúng:** chỉ mint khẳng định append/đóng từ
  kết cục `Applied` của aggregate nguồn trong cùng giao dịch
  mà hiệu ứng audit của kết cục đó chứa đúng kind này, actor/
  mốc là chủ thể/mốc của chính thao tác nguồn; đối chiếu chéo
  sự kiện tệp/upload đính kèm và loại trường thừa tại biên như
  domain. Bốn điểm code nguồn không mang định danh thao tác
  (tạo cấu hình, `observe_time`, `confirm_provider_deletion`,
  `confirm_source_deletion`) do tầng gọi mint đúng một định
  danh cho mỗi giao dịch `Applied` phát audit, không mint khi
  `NoChange`, và không mint/append gì cho
  `SourceDeletionConfirmed`/`Failed` sau khi vòng đời đã
  `Deleted`.
- **Khử trùng vĩnh viễn A-B-A:** theo `(space_id, operation
  UUID, kind)` cho append (tối đa hai bản ghi kind trên một
  UUID và chỉ cặp hợp lệ) và `(space_id, operation UUID)` cho
  purge/đóng, bao cả sau khi mục đã purge/đóng; một UUID không
  tái dùng giữa các họ định danh nguồn, định danh đóng và
  định danh purge. Đích khử trùng là sổ thao tác space: chỉ
  purge ghi mục riêng, append/đóng không mục riêng vì UUID
  nguồn của chúng chính là UUID thao tác chính đã có mục ở họ
  của nó. Thử lại exact là không ghi (`AlreadyApplied`), purge
  không mục hết hạn là không ghi (`NoChange`, không tiêu hao
  định danh) — cả hai không được tới UPDATE đầu sổ.
- **Space ⇒ sổ và binding kỳ vọng:** genesis cùng giao dịch
  tạo space; khi dựng lại, binding kỳ vọng (space + trần) suy
  độc lập từ hàng space/CSDL, không chép từ bản ghi hay
  request; đổi trần là ghi lại bản ghi + binding mới cùng giao
  dịch ở tầng gọi qua slice riêng, domain/DB không tự nới trần
  (guard chặn sửa chính sách tại chỗ).
- **Cổng pha vòng đời cho purge:** chỉ purge khi vòng đời
  không recovery hold, không chờ xóa provider, chưa `Deleted`
  (nhật ký giữ tới khi xóa hoàn tất); DB chỉ thấy pha sổ, cổng
  vòng đời là nghĩa vụ tầng gọi đọc aggregate vòng đời cùng
  giao dịch. Lịch/job purge thật và rate-limit endpoint xem/
  nộp khẳng định cũng thuộc tầng gọi.
- **Quyền xem:** chỉ trả mục khi vòng đời cấp `ViewAuditLog`
  trên ảnh chụp thẩm quyền hiện tại suy từ CSDL/server cùng
  giao dịch; thành viên cũ/tài khoản khác/sổ `Deleted` không
  xem được; `limit` tường minh, xem không ghi mục. Đầu sổ cố ý
  không mang cột fence để không ai suy quyền từ trạng thái
  trần của nó.
- **Đồng hồ và định danh:** mốc giờ server cắt giây nguyên,
  giao dịch chờ quá cửa sổ [−300, +60] giây phải fail và thử
  lại mốc tươi; uuid CSPRNG tường minh, không tái dùng chéo họ
  định danh; redact định danh/tên constraint trong log dù lỗi
  guard đã generic.

## Bảo mật và riêng tư

Payload tối thiểu đóng: định danh, mã nguồn/kind/trục phụ/
actor, bộ đếm, mốc thời gian. Không tên tệp, nội dung, email,
token, đường dẫn provider, hash hay PII ở bất kỳ cột nào;
actor là tài khoản hoặc system, item chỉ là định danh mờ.
Lỗi guard một thông điệp generic không giá trị hàng, không
`DETAIL`, để không thành oracle phân biệt space/mục/actor tồn
tại hay lý do từ chối; mã công khai duy nhất của domain là
`space.audit_log_not_available`. Guard không chống role có
quyền cao/tắt trigger — role/grant/RLS thuộc slice sau có DB
thật. Chống sửa/hash-chain/chữ ký và hiển thị phân biệt sự
kiện hệ thống quan sát được là G2, hiện không hash-chain ở
domain lẫn DB; actor `system` chỉ là trục trình bày của khẳng
định tầng gọi mint.

## Phương án khác

- **Cột retention theo hàng như slice 0004:** bị loại — domain
  chốt retention là hằng §11 90 ngày, không trục chính sách;
  cột theo hàng sẽ cho phép một hàng yếu đi âm thầm và lệch
  `rehydrate`. Hằng 7776000 nằm trong guard/validator và
  checker khóa số lần xuất hiện exact.
- **Unique (`space_id`, `source_operation_id`) không kind như
  slice 0004:** bị loại — ba cặp audit hợp lệ cần hai mục cùng
  UUID; unique theo kind cộng guard/validator khóa cặp là
  đúng khóa khử trùng của domain.
- **Hàng mục cho `space_deleted`:** bị loại — domain ghi mục
  cuối vào fingerprint/tombstone rồi xóa toàn bộ; hàng mục
  đóng sẽ sống sót qua close hoặc đòi ngoại lệ DELETE riêng
  và lệch `entry_count`. 43 kind mục + fingerprint đóng là
  ánh xạ exact.
- **Validator không trần như slice 0004:** bị loại ở slice
  này — 0004 bỏ trần validator vì thu hẹp chính sách có thể
  để sổ tạm vượt trần và phải purge dần được; ở đây chính
  sách bất biến trong slice và domain `rehydrate` từ chối bản
  ghi vượt trần, nên trần là bất biến commit. Nếu slice sau
  cho phép thu hẹp trần, nó phải thay validator này tường
  minh cùng lúc.
- **FK `item_id`:** chưa có bảng item trong các slice đã
  duyệt; thêm FK tới bảng chưa tồn tại là không thể, bịa bảng
  item là ngoài phạm vi thu hẹp. Index partial chuẩn bị cho
  quét lịch sử; FK thuộc slice item.
- **Cột fence epoch/policy-version trên đầu sổ:** bị loại —
  brief chốt không cột fence; quyền xem suy từ vòng đời, cột
  fence trên sổ sẽ thành nguồn thẩm quyền thứ hai lệch nhau.

## Ánh xạ còn lại → phần sau

| Phần còn lại | Thuộc về |
| --- | --- |
| Bảng item/upload + FK `item_id`, tồn tại item | slice item/upload |
| Aggregate vòng đời/cấu hình/chuyển cloud phía DB, cổng pha purge đọc từ hàng vòng đời | slice lifecycle/config/migration |
| Sổ thao tác space phía ghi purge (mục riêng) + khử trùng vĩnh viễn A-B-A | giao thức tầng gọi + slice 0001 ledger |
| Role/grant/RLS, redact log, rate-limit, migration runner, backup/PITR | slice vận hành có DB thật (G1) |
| Chống sửa/hash-chain/chữ ký, phân biệt sự kiện hệ thống | G2 |
| Job purge thật, xuất nhật ký, múi giờ hiển thị, xem của thành viên cũ | chờ Smith/pháp lý, mặc định không có đường |
| Backfill sổ cho space có trước slice này | slice riêng thay guard genesis tường minh |

## Kế hoạch chia việc

Slice này đúng bốn file: migration 0005, design note này,
mở rộng `check_static.py` (inventory/hash/marker/fixture riêng
cho 0005, không sửa inventory đóng băng của 0001–0004) và cập
nhật `backend/db/README.md`. Không sửa domain, không sửa
migration cũ, không commit/push trong phần Dev này — vòng
Reviewer/Security Bug Hunter/Tester duyệt tiếp, Tech Lead
quyết định commit.

## Kiểm thử

- `python3 backend/db/check_static.py`: inventory exact
  bảng/cột/constraint/index/function/trigger (kể cả deferred),
  hash chuẩn hoá đóng băng từng đối tượng và toàn file, marker
  SA-B1..SA-B6 mỗi marker đúng một lần trong header, marker
  guard + trần số với số lần xuất hiện exact (trần 50000,
  hằng retention 7776000 sáu điểm, bits 1..63, deadline 86400,
  cửa sổ đồng hồ bốn điểm, mã kind cặp/genesis/đóng), vắng
  `updated_at`/cột retention, bốn FK RESTRICT, cấm
  ALTER/EXECUTE động/early RETURN/`OR TRUE`/cột nhạy cảm.
- Mutation fixtures 0005 tự kiểm checker từ chối: trần ×10,
  hằng retention yếu đi, genesis `generation = 1`,
  `space_created` ngoài sequence 1, hàng mục `space_deleted`,
  cặp audit ngược, mục thứ ba cùng UUID, unique bỏ kind,
  purge mục chưa hết hạn, close không xóa hết mục, append sau
  `deleted`, bits 0 và 64, trục phụ sót và trục phụ thiếu,
  side authorization-lost sót khi cause NULL ở đầu sổ và ở mục
  (fixture riêng từng nơi, gỡ `IS NOT DISTINCT FROM` ở vế
  phải), close thiếu `IS NOT NULL` ở source kind và ở entry
  kind (fixture riêng từng trục), actor system mang tài
  khoản, `item_id` trên kind vòng đời,
  deadline lệch 86400, sửa chính sách, `generation` +2,
  validator immediate, nới backdating, cột email/token, ALTER,
  identifier quoted lẫn hoa/thường; và chấp nhận từ cấm chỉ
  trong comment cùng reformat thuần túy.
- Test domain liên quan chạy lại để chứng minh không sửa
  domain: `cargo test -p duovault-domain space_audit_log`
  (kết quả ghi trong báo cáo phần Dev).
- Chưa có kiểm thử PostgreSQL thật: parse/áp dụng, CAS/đua
  unique/trigger/deadlock lớp 4c, EXPLAIN index, chi phí
  validator deferred trên sổ 50000 mục — chờ môi trường DB
  dùng-một-lần ở G1, không tuyên bố ở đây.

## Residual

- **Chưa parser-verified/áp dụng:** toàn bộ khẳng định guard
  là thiết kế trên giấy + checker tĩnh; cú pháp PL/pgSQL, hành
  vi constraint trigger deferred, khóa `FOR SHARE`/`FOR
  UPDATE` và đua unique chưa đo trên PostgreSQL 17 thật.
- **Space ⇒ sổ không chứng minh trong DB:** trigger chỉ trên
  bảng sổ; space tạo mà không genesis sổ là vô hình tại đây,
  genesis cùng giao dịch tạo là nghĩa vụ tầng gọi. Backfill
  space cũ bị thu hẹp còn cửa sổ đồng hồ quanh mốc tạo space.
- **`item_id` chưa FK:** mục có thể trỏ item không tồn tại nếu
  tầng gọi mint khẳng định sai; tồn tại item chờ slice item.
- **Khử trùng vĩnh viễn A-B-A và mint khẳng định:** DB chỉ
  nhận diện fingerprint cuối + mục còn theo dõi; tái dùng UUID
  sau purge/close và tính đúng của khẳng định nguồn là nghĩa
  vụ tầng gọi/sổ thao tác.
- **Cổng pha vòng đời cho purge, quyền xem, lịch purge,
  rate-limit:** thuộc tầng gọi như trên; DB không đọc aggregate
  vòng đời.
- **Trần đầy sổ:** append fail-closed khi đầy mà không purge
  được, không bỏ/ghi đè mục cũ, không tự purge trong append;
  hành vi vận hành khi sổ đầy (cảnh báo, nhịp purge) chờ
  Smith/tầng gọi. Đóng sổ luôn được, kể cả sổ đầy.
- **Actor theo kind vòng đời/chuyển cloud:** domain không tự
  suy bảng actor theo kind (chỉ config/upload bắt buộc tài
  khoản) nên DB cũng không; actor suy từ kết cục nguồn là
  nghĩa vụ tầng gọi.
- **`u64` domain vs `bigint`/trần DB:** sequence/generation
  domain `u64` checked, DB khóa 1..1000000000 (first_sequence
  tới 1000000001 ở tombstone); chạm trần DB là từ chối generic
  fail-closed, không tràn.
- **Chi phí validator và tranh chấp khóa 4c chưa đo:** quét
  cặp tự nối và phương trình đếm trên sổ lớn, khóa đầu sổ
  trong mọi append cùng space — đo ở G1 với DB thật.
- **Bằng chứng xóa nguồn sau `Deleted`** lưu ở nhật ký tài
  khoản/sink nền hay không: mặc định hiện tại không lưu vào sổ
  space, chờ Smith; slice này không tạo đường lưu đó.
