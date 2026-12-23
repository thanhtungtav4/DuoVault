# Design note: PostgreSQL schema sổ nhật ký bảo mật tài khoản (slice 0004)

- **Issue/Epic:** DuetVault backend persistence, slice sổ nhật ký
  bảo mật tài khoản (`account_audit_log`)
- **Tác giả:** Dev (phần schema account audit log)
- **Người duyệt:** Tech Lead (đã duyệt thu hẹp slice này đúng cụm
  sổ nhật ký bảo mật tài khoản, brief slice 0004); Reviewer /
  Security Bug Hunter / Tester duyệt tiếp trong vòng vai
- **Trạng thái:** Nháp
- **Liên quan:** design note slice 0001
  (`postgres-schema-foundation.md`, giao thức CAS/giao dịch/thứ
  tự khóa và quy ước schema dùng lại), design note slice 0002
  (`postgres-schema-device-registry.md`, bảng thiết bị cho FK
  actor/chủ thể), design note slice 0003
  (`postgres-schema-device-directive.md`, lớp khóa 4 của sổ chỉ
  thị), domain `account_audit_log` (`AccountAuditLogRecord`,
  `AccountAuditEntry`, `AccountAuditLogPolicy`, ma trận đóng
  `EntryAxes::validate`), `cto_policy`
  (`SECURITY_AUDIT_MAX_ENTRIES = 50000`,
  `SECURITY_AUDIT_RETENTION_SECS = 31536000`)

> **Giới hạn bằng chứng.** Đây là nháp thiết kế kèm một file SQL
> nháp (`backend/db/migrations/0004_account_audit_log.sql`). Chưa
> có DB thật, chưa chạy container, SQL chưa được PostgreSQL
> parse hay áp dụng, và tài liệu này **không phải bằng chứng
> G0/G1**, không tick gate nào. Mọi khẳng định "DB bảo đảm X"
> dưới đây nghĩa là "schema nháp được viết để bảo đảm X khi
> được áp dụng đúng sau slice 0001 và 0002", chưa được chứng
> minh trên PostgreSQL 17 thật.
>
> **Bổ sung slice 0025:** độ trễ 34→46 kind của sổ này (12
> kind restore/promote/recovery/OTP/lock, bốn nguồn mới, trục
> payload mục + fingerprint) đóng ở slice ALTER 0025, file
> 0004 bất biến; xem
> `postgres-schema-audit-notification-kinds.md`. Các khẳng
> định 34 kind dưới đây là trạng thái slice 0004 tại thời
> điểm viết.

## Vấn đề

Sáu họ aggregate nguồn đã phát hiệu ứng audit cấp tài khoản —
sổ thiết bị (`device_registry`), đổi email (`email_change`),
kết nối cloud (`cloud_connection`), sao lưu két
(`vault_backup`), chuyển két (`vault_transfer`) và đóng tài
khoản (`account_closure`) — cộng entry genesis `AccountCreated`
do chính module sổ sở hữu, nhưng chưa nơi nào lưu trữ chúng.
Domain `account_audit_log` đã chốt aggregate: một sổ cho đúng
một tài khoản, pha đóng `Open -> Closed -> Finished ->
Deleted`, 34 kind đóng, actor/chủ thể đóng theo ma trận, trần
mục theo dõi với hai kind đóng miễn trần vô điều kiện
(`may_exceed_cap()`), purge tiền tố theo retention, tombstone
`Deleted` không hồi sinh.
Domain thuần không thực thi được tính nguyên tử, trần, pha hay
khử trùng dưới ghi đồng thời; slice này ánh xạ đúng aggregate
đó, không hơn: không thông báo/push/email đi kèm sự kiện,
không xuất nhật ký, không tìm kiếm/lọc phía server, không
nhật ký vận hành hay token broker, không chống sửa/hash-chain/
chữ ký (G2), không job purge thật, không endpoint xem nhật ký.

## Đề xuất

### Phạm vi slice

Hai bảng mới trong schema `app`, **không ALTER nào** (không chạm
bảng của slice 0001/0002/0003), một file SQL thuần PostgreSQL
17, `BEGIN … COMMIT`, không role/grant/runner/dependency, áp
dụng chỉ sau slice 0001 và 0002 (cần `app.accounts`,
`app.account_devices` và `app.guard_fail`; slice 0003 không
phải tiền điều kiện của SQL này, chỉ là lớp khóa kề trước
trong giao thức ghi):

| Đối tượng | Vai trò trong slice |
| --- | --- |
| `account_audit_logs` | Đầu sổ, một hàng mỗi tài khoản: `account_id` PK + FK tới `accounts`, pha đóng `open`/`closed`/`finished`/`deleted`, chính sách bất biến (`max_tracked_entries` 1..50000, `retention_seconds` 1..31536000, cả hai không default — tầng gọi truyền tường minh giá trị CTO), `generation` 2..1000000000, cửa sổ sequence (`last_sequence` 1..1000000000, `purged_count` 0..`last_sequence`, `first_sequence = purged_count + 1`), `created_at`, `last_occurred_at >= created_at`, **không** `updated_at`, và trục thao tác cuối trải phẳng (dưới). |
| `account_audit_log_entries` | Một hàng cho mỗi sự kiện audit đã ghi: PK (`account_id`, `sequence` 1..1000000000), UNIQUE (`account_id`, `source_operation_id`), FK `account_id` tới đầu sổ, FK composite (`account_id`, `actor_device_id`) → `account_devices` RESTRICT (không đòi thiết bị còn active), nguồn/kind/trục phụ/actor/chủ thể đóng theo ma trận domain, `occurred_at` bất biến. Mục bất biến, chỉ rời sổ qua purge tiền tố hết retention. |

Đầu sổ được INSERT trực tiếp ở trạng thái **sau append
genesis**: `generation = 2`, pha `open`,
`first_sequence = last_sequence = 1`, `purged_count = 0`,
`created_at = last_occurred_at` bằng mốc tạo tài khoản, trục
thao tác cuối là fingerprint append `account_created` sequence
1 với actor và chủ thể cùng thiết bị đầu tiên; entry sequence
1 khớp exact được ghi ngay sau trong cùng giao dịch. Genesis
rỗng `generation = 1` của domain không bao giờ là một hàng đã
persist — sổ rỗng tự thân không phải sổ hợp lệ của tài khoản
đã tạo, và validator deferred bắt đầu sổ thiếu entry genesis
tại commit.

### Bảng truy vết 34 kind đóng

Mã kind trong DB là snake_case của biến thể domain (thêm tiền
tố họ khi tên biến thể trần mơ hồ), khóa exact ma trận
`EntryAxes::validate`: nguồn khớp họ kind, chủ thể đúng họ của
kind, kind hệ thống là actor `system` không thiết bị, còn lại
actor `account` bắt buộc thiết bị trừ hủy đổi email bằng OTP
email cũ, genesis actor bằng chủ thể. Trục phụ chỉ non-null
đúng kind của nó (CHECK riêng dạng "có mặt iff đúng kind" cho
cả sáu trục phụ, ở cả mục lẫn trục thao tác cuối của đầu sổ).

| Mã DB | Domain | Nguồn | Actor | Chủ thể | Trục phụ |
| --- | --- | --- | --- | --- | --- |
| `account_created` | `AccountCreated` | `genesis` | account+device (= chủ thể) | `device` | — |
| `device_enrolled` | `Device(DeviceEnrolled)` | `device` | account+device | `device` | `enrollment_method` ∈ {`trusted_device_approval`, `recovery_key`} |
| `device_revoked` | `Device(DeviceRevoked)` | `device` | account+device | `device` | `was_primary` boolean |
| `primary_transferred` | `Device(PrimaryTransferred)` | `device` | account+device | `device` | `transfer_path` ∈ {`direct_transfer`, `backup_restore`} |
| `changed_with_old_email_access` | `EmailChange(ChangedWithOldEmailAccess)` | `email_change` | account+device | `none` | — |
| `pending_change_initiated_without_old_email_access` | `EmailChange(PendingChangeInitiatedWithoutOldEmailAccess)` | `email_change` | account+device | `none` | — |
| `pending_change_cancelled` | `EmailChange(PendingChangeCancelled)` | `email_change` | account+device khi `trusted_device`; account không thiết bị khi `old_email_otp` | `none` | `cancellation_channel` ∈ {`trusted_device`, `old_email_otp`} |
| `pending_change_completed` | `EmailChange(PendingChangeCompleted)` | `email_change` | system | `none` | — |
| `cloud_refresh_failing` | `CloudConnection(RefreshFailing)` | `cloud_connection` | system | `cloud_connection` | — |
| `cloud_recovered` | `CloudConnection(Recovered)` | `cloud_connection` | system | `cloud_connection` | — |
| `cloud_authorization_lost` | `CloudConnection(AuthorizationLost)` | `cloud_connection` | system | `cloud_connection` | — |
| `cloud_disconnected_by_owner` | `CloudConnection(DisconnectedByOwner)` | `cloud_connection` | account+device | `cloud_connection` | — |
| `cloud_reconnected` | `CloudConnection(Reconnected)` | `cloud_connection` | account+device | `cloud_connection` | — |
| `backup_configured` | `VaultBackup(Configured)` | `vault_backup` | account+device | `none` | — |
| `backup_disabled` | `VaultBackup(Disabled)` | `vault_backup` | account+device | `none` | — |
| `snapshot_started` | `VaultBackup(SnapshotStarted)` | `vault_backup` | account+device | `vault_snapshot` | — |
| `snapshot_completed` | `VaultBackup(SnapshotCompleted)` | `vault_backup` | account+device | `vault_snapshot` | — |
| `snapshot_failed` | `VaultBackup(SnapshotFailed)` | `vault_backup` | account+device | `vault_snapshot` | — |
| `backup_cleanup_confirmed` | `VaultBackup(CleanupConfirmed)` | `vault_backup` | system | `vault_snapshot` | — |
| `restore_started` | `VaultBackup(RestoreStarted)` | `vault_backup` | account+device | `vault_snapshot` | — |
| `restore_completed` | `VaultBackup(RestoreCompleted)` | `vault_backup` | account+device | `vault_snapshot` | — |
| `restore_aborted` | `VaultBackup(RestoreAborted)` | `vault_backup` | account+device | `vault_snapshot` | — |
| `restore_pin_expired` | `VaultBackup(RestorePinExpired)` | `vault_backup` | system | `vault_snapshot` | — |
| `transfer_initiated` | `VaultTransfer(Initiated)` | `vault_transfer` | account+device | `vault_transfer` | `transfer_channel` ∈ {`local`, `realtime_relay`, `store_and_forward`} |
| `transfer_stored_on_relay` | `VaultTransfer(StoredOnRelay)` | `vault_transfer` | account+device | `vault_transfer` | — |
| `transfer_receipt_verified` | `VaultTransfer(ReceiptVerified)` | `vault_transfer` | account+device | `vault_transfer` | — |
| `transfer_completed` | `VaultTransfer(Completed)` | `vault_transfer` | account+device | `vault_transfer` | — |
| `transfer_cancelled` | `VaultTransfer(Cancelled)` | `vault_transfer` | account+device | `vault_transfer` | — |
| `transfer_expired` | `VaultTransfer(Expired)` | `vault_transfer` | system | `vault_transfer` | — |
| `transfer_invalidated_destination_revoked` | `VaultTransfer(InvalidatedDestinationRevoked)` | `vault_transfer` | system | `vault_transfer` | — |
| `transfer_failed` | `VaultTransfer(Failed)` | `vault_transfer` | system | `vault_transfer` | `failure_cause` ∈ {`integrity_mismatch`, `destination_storage_insufficient`, `channel_unavailable`} |
| `transfer_relay_cleanup_confirmed` | `VaultTransfer(RelayCleanupConfirmed)` | `vault_transfer` | system | `vault_transfer` | — |
| `account_closed` | `AccountClosure(AccountClosed)` | `account_closure` | account+device | `account_closure` | — |
| `deletion_task_finished` | `AccountClosure(DeletionTaskFinished)` | `account_closure` | system | `account_closure` | — |

Mặc định không ghi: không kind đăng nhập/OTP/passkey/phiên
(chưa aggregate nguồn sở hữu), không entry lượt xem space/tệp
hay lượt xem nhật ký, không kind cấu hình space/di chuyển
cloud (thuộc sổ space), không kind tự do/chuỗi. `subject_id`
null iff `subject_kind = 'none'`, khác nil uuid, khác
`account_id` và khác `source_operation_id`;
`source_operation_id` khác nil và khác `account_id`;
`actor_device_id` (khi có) khác `account_id` và
`source_operation_id`. `account_created` iff `sequence = 1`
ngay trong CHECK, kể cả sau khi genesis đã purge (sequence
không tái dùng). Chủ thể thiết bị không có FK khai báo (cột
`subject_id` dùng chung mọi họ chủ thể) nên guard INSERT kiểm
tồn tại trong `account_devices` của đúng tài khoản; chủ thể
họ khác chưa có bảng trong các slice đã duyệt nên không FK —
tồn tại của chúng là nghĩa vụ tầng gọi (residual).

### Trục thao tác cuối trải phẳng trên đầu sổ

Đầu sổ mang fingerprint thao tác cuối của domain trải phẳng:
`last_operation_kind` ∈ {`append`, `purge`} (luôn có mặt, vì
genesis persist sau append), `last_operation_id` (định danh
thao tác nguồn khi append, định danh purge khi purge),
`last_operation_recorded_at` (mốc sự kiện khi append, mốc
purge khi purge), trục chỉ-append
(`last_operation_source_kind`, `last_operation_entry_kind`,
sáu trục phụ tiền tố `last_operation_`,
`last_operation_actor_kind`, `last_operation_actor_device_id`,
`last_operation_subject_kind`, `last_operation_subject_id`,
`last_operation_sequence`) và trục chỉ-purge
(`last_operation_purged_count`,
`last_operation_through_sequence`). Một CHECK ma trận đóng
(`ck_account_audit_logs_operation_matrix`) khóa nullability
theo từng kind, `IS NOT NULL` tường minh ở mọi trục bắt buộc
(so sánh trần trên NULL cho NULL, mà CHECK chỉ fail khi biểu
thức FALSE — thiếu `IS NOT NULL` thì trục thiếu lọt qua):

- **Append:** mọi trục append bắt buộc có mặt (trục phụ theo
  CHECK iff-kind riêng, actor device theo đúng ngoại lệ OTP
  email cũ, `subject_id` null iff chủ thể `none`), hai trục
  purge null, `last_operation_sequence = last_sequence`,
  `last_operation_recorded_at = last_occurred_at`, và pha bằng
  pha sau append kind đó (`account_closed` → `closed`,
  `deletion_task_finished` → `finished`, kind thường →
  `open`). Ma trận nguồn/kind/actor/chủ thể đầy đủ được chứng
  minh trên hàng mục mà fingerprint này phải khớp exact tại
  commit (AA-B5) và trước thao tác kế (AA-B1), không chép lại
  ma trận 34 kind lần hai trên đầu sổ.
- **Purge:** mọi trục append null (purge ghi đè, không trục
  append cũ nào sót lại), `last_operation_purged_count` NOT
  NULL, `>= 1` và không vượt `purged_count` tổng,
  `last_operation_through_sequence` NOT NULL và bằng
  `purged_count`, `last_operation_recorded_at >=
  last_occurred_at`.

Pha đối chiếu độ rỗng suy từ bộ đếm ngay trong CHECK riêng:
`deleted` là tombstone đã rỗng (`purged_count = last_sequence`,
`last_sequence >= 2` vì ít nhất genesis và `account_closed` đã
ghi); `closed`/`finished` luôn còn ít nhất một mục
(`purged_count < last_sequence`) vì purge làm rỗng hai pha đó
chuyển `deleted` trong cùng lần ghi; `open` rỗng sau purge
vẫn `open` và append tiếp sequence kế.

### Unique trọng tài và index

- `uq_account_audit_log_entries_source_operation`: UNIQUE
  (`account_id`, `source_operation_id`) — một thao tác nguồn
  ghi tối đa một entry cấp tài khoản còn theo dõi, không cặp
  đa-audit, không tái dùng UUID giữa các họ nguồn trên các mục
  còn theo dõi.
- `uq_account_audit_log_entries_account_closed` và
  `uq_account_audit_log_entries_deletion_finished`: UNIQUE
  partial trên (`account_id`) theo từng kind đóng — mỗi kind
  đóng tối đa một lần trong đời sổ trên các mục còn theo dõi.
  Partial unique không đặt trần `max + 2` cho hai kind đóng:
  chúng miễn trần vô điều kiện, và vượt trần tối đa 2 mục chỉ
  là hệ quả khi sổ chưa vượt trần trước chúng (chưa thu hẹp
  chính sách); sau thu hẹp, sổ đã vượt trần mới bao nhiêu thì
  hai kind đóng vẫn append được.
- `ix_account_audit_log_entries_actor_device`
  (`account_id`, `actor_device_id`) partial
  `WHERE actor_device_id IS NOT NULL` cho FK composite actor;
  `ix_account_audit_log_entries_subject_device`
  (`account_id`, `subject_id`) partial
  `WHERE subject_kind = 'device'` cho quét lịch sử chủ thể
  thiết bị.

Unique là trọng tài cuối chống hai giao dịch đồng thời; xung
đột là từ chối generic, **không `ON CONFLICT`** ở bất cứ đâu
(upsert nuốt mất phân biệt ghi mới/thử lại exact/xung đột),
tầng gọi rollback và phân loại lại ở giao dịch mới.

### Quy ước dùng lại từ slice 0001/0002/0003

Không đổi quy ước nào: uuid do tầng gọi sinh bằng CSPRNG và
truyền tường minh, không default, mọi cột uuid CHECK khác nil
uuid; `generation` `bigint` CAS đúng một bước; mốc
`timestamptz` giờ server, tầng gọi cắt về giây nguyên trước
khi ghi; enum `text` + CHECK tập đóng; mọi FK
`ON DELETE RESTRICT ON UPDATE NO ACTION`, cấm CASCADE; tên
snake_case, constraint/index/trigger tiền tố
`pk_`/`uq_`/`ck_`/`fk_`/`ix_`/`trg_`; lỗi guard một thông điệp
generic qua `app.guard_fail`, không giá trị hàng, không
`DETAIL`; mọi function ghim `search_path = ''`, không
`SECURITY DEFINER`; không role/grant/runner.

**Cấm cột nhạy cảm:** slice không có cột
secret/plaintext/token/email/name/filename/push/public/
attestation/assertion/digest/password/PII/IP/byte/path. Chỉ
định danh, mã nguồn/kind/trục phụ/actor/chủ thể/pha đóng, bộ
đếm và mốc thời gian — payload tối thiểu đã loại email cũ/mới,
tên thiết bị, kích thước sao lưu/chuyển két, đường dẫn
provider, hash và địa chỉ IP ngay ở domain. Checker quét cấm
trên code đã strip comment/string đúng danh sách
`FORBIDDEN_WORDS_0004` (gốc của 0001 cộng
name/push/public/attestation/assertion/digest); mã kind/nguồn
chỉ sống trong string literal đã strip. Thêm một cột như vậy
là fail tới khi được duyệt tường minh.

## Guard trong DB (AA-B1..AA-B6)

CAS ở tầng gọi không đủ nếu một đường ghi lỗi/độc hại bỏ qua
nó, nên schema nháp tự thực thi các bất biến sau bằng trigger
(chưa parser-verified, xem giới hạn bằng chứng). Thứ tự ghi
trong một giao dịch thao tác là **đầu sổ nhật ký trước, mục
nhật ký sau** (giao thức dưới) và guard dựa vào thứ tự đó:
guard đầu sổ kiểm bundle thao tác trước + trạng thái mục
trước thao tác, guard mục khớp mỗi lần ghi mục với thao tác
cuối vừa ghi trên đầu sổ. Ngoại lệ duy nhất về mục chen giữa
là genesis/`device_enrolled`: mục thiết bị nguồn ghi sau đầu
sổ nhật ký nhưng **trước** mục nhật ký, vì FK actor + guard
chủ thể đòi hàng thiết bị đó tồn tại (chi tiết ở bullet
Genesis/Append dưới). Nhiều append trong một giao dịch lặp
cặp CAS + INSERT; append đóng đi cuối cùng vì guard pha không
nhận append thường nào sau nó.

- **AA-B1 đầu sổ genesis/CAS/pha/bundle trước/tiền điều kiện:**
  INSERT chỉ genesis sau-append (`generation = 2`, pha `open`,
  `first_sequence = last_sequence = 1`, `purged_count = 0`,
  `created_at = last_occurred_at = last_operation_recorded_at`,
  fingerprint append `genesis`/`account_created` sequence 1,
  actor `account` và chủ thể `device` cùng một thiết bị đầu,
  mốc tạo trong cửa sổ đồng hồ AA-B6 và bằng đúng
  `accounts.created_at` — một mốc genesis duy nhất của bundle
  tạo tài khoản, nên late-genesis cho tài khoản tạo ngoài cửa
  sổ không backdate hay fresh-date được; backfill phải thay
  guard trong slice riêng). UPDATE bắt buộc:
  `account_id`/chính sách (`max_tracked_entries`,
  `retention_seconds`)/`created_at` bất biến (đổi chính sách
  là di trú tường minh từng sổ theo giai đoạn, không sửa lén
  cùng CAS — xem nghĩa vụ tầng gọi), `generation = cũ + 1`
  đúng một bước, delta exact theo kind — append cấp đúng một
  sequence mới (`last_sequence + 1`, purged/first không đổi,
  `last_occurred_at` bằng mốc ghi và không lùi,
  `account_created` không bao giờ append lại) và chuyển pha
  exact (thường chỉ ở `open` giữ `open`, `account_closed`
  `open -> closed`, `deletion_task_finished`
  `closed -> finished`, không append nào rời
  `finished`/`deleted`); purge không cấp sequence, không đổi
  `last_occurred_at`, `purged_count` tăng đúng
  `last_operation_purged_count`, mốc purge trong cửa sổ đồng
  hồ, và chuyển pha exact theo độ rỗng (chưa rỗng giữ pha và
  pha cũ khác `deleted`; rỗng ở `open` vẫn `open`; rỗng ở
  `closed`/`finished` thành `deleted`). Guard còn bắt
  **bundle thao tác trước hoàn chỉnh** trước khi ghi thao tác
  kế: số mục hiện có + `purged_count` cũ bằng
  `last_sequence` cũ và cửa sổ sequence exact
  (`min = first_sequence` cũ, `max = last_sequence` cũ khi còn
  mục; PK làm cửa sổ liên tục), và phản ánh exact theo kind cũ
  — append trước là mục tại `last_sequence` cũ khớp mọi trục
  fingerprint (nguồn, định danh, kind, sáu trục phụ, actor,
  chủ thể, mốc sự kiện) bằng so sánh null-safe
  `IS NOT DISTINCT FROM`; purge trước không để mục nào ở hoặc
  dưới `through_sequence` và mục còn lại đầu tiên chưa hết
  retention tại mốc purge đó. Validator deferred chỉ thấy
  thao tác cuối, nên thiếu lớp này một giao dịch nhiều thao
  tác có thể ghi thao tác lên đầu sổ, bỏ qua ghi mục, ghi tiếp
  một thao tác bundle hoàn chỉnh rồi commit với thao tác trước
  thành phantom trong khi hiệu ứng nguồn của nó đã đứng. Cuối
  cùng guard kiểm tiền điều kiện thao tác mới, đọc trạng thái
  mục trước mọi ghi mục của bundle dưới khóa hàng đầu sổ (tuần
  tự hóa writer của tài khoản): định danh thao tác không tái
  dùng fingerprint trước hay định danh nguồn của mục còn theo
  dõi (thử lại exact là kết cục không ghi ở tầng gọi, không
  bao giờ tới UPDATE này; tái dùng sau khi mục đã purge thuộc
  sổ khử trùng vĩnh viễn tầng gọi); **trần tức thời** — kind
  thường khi số mục theo dõi đã đạt/vượt `max_tracked_entries`
  bị từ chối ngay tại ghi đầu sổ, hai kind đóng miễn trần vô
  điều kiện như domain `may_exceed_cap()` (không cap
  `max_tracked_entries + 2`; +2 chỉ là hệ quả khi chưa thu hẹp
  chính sách, partial unique vẫn chặn mỗi kind một lần, và
  trần không được kẹt giao dịch đóng tài khoản/tác vụ xóa nền
  kể cả khi sổ đã vượt trần mới sau thu hẹp); purge đòi số
  mục hết retention tại mốc ghi bằng exact
  `last_operation_purged_count` (không mục hết hạn là
  `NoChange` không ghi). Điều kiện retention so bằng giây
  epoch (`EXTRACT(EPOCH FROM (recorded - occurred_at)) >=
  retention_seconds`) nên cộng retention không tràn interval.
  DELETE đầu sổ bị cấm tuyệt đối, kể cả tombstone `deleted`:
  hàng tombstone giữ vĩnh viễn phía DB, domain không có đường
  xóa tombstone.
- **AA-B2 INSERT mục:** mốc sự kiện trong cửa sổ đồng hồ;
  guard khóa đầu sổ `FOR UPDATE` (tuần tự hóa append đồng thời
  của một tài khoản trước khi đếm/kiểm) và bắt mục khớp append
  vừa ghi trên đầu sổ trên mọi trục: sequence đầu sổ vừa cấp,
  nguồn, định danh nguồn, kind, sáu trục phụ, actor, chủ thể,
  mốc sự kiện bằng mốc ghi. Chủ thể thiết bị phải tồn tại
  trong `account_devices` của đúng tài khoản (tồn tại, không
  đòi còn active — thiết bị đã thu hồi vẫn là chủ thể hợp lệ
  của lịch sử của chính nó; FK composite actor chứng minh
  tương tự cho actor). **Trần tức thời** lặp lại tại INSERT
  dưới khóa đầu sổ, không chỉ ở tiền điều kiện đầu sổ hay
  validator deferred: nếu chỉ deferred, một giao dịch có thể
  append vượt trần, cấp hiệu ứng nguồn, purge về dưới trần rồi
  commit với lần append vượt trần đã đứng. Kind thường tại
  hoặc trên trần bị từ chối (`LogFull` hủy giao dịch nguồn),
  hai kind đóng miễn trần vô điều kiện tại INSERT như ở đầu
  sổ, không cap `max + 2`. Không eviction khi đầy, không tự
  purge trong append.
- **AA-B3 mục bất biến, DELETE chỉ tiền tố purge:** UPDATE mục
  bị cấm tuyệt đối ở mọi pha — không trục nào của một sự kiện
  đã ghi thay đổi. DELETE duy nhất hợp lệ là mục thuộc tiền tố
  hết retention dưới thao tác `purge` vừa ghi trên đầu sổ,
  dưới khóa đầu sổ: sequence không vượt `through_sequence` và
  `EXTRACT(EPOCH FROM (recorded - occurred_at)) >=
  retention_seconds` tại mốc purge. Xóa thiếu bị phương trình
  đếm + validator bắt, xóa thừa bị guard này chặn; mục trong
  retention ở lại kể cả sau đóng tài khoản.
- **AA-B4 ma trận CHECK:** tập đóng pha/nguồn/34 kind/trục
  phụ/actor/chủ thể, ma trận nguồn/kind/actor/chủ thể exact
  `EntryAxes::validate` (bảng truy vết trên), trục phụ có mặt
  iff đúng kind, `subject_id` null iff chủ thể `none`,
  `account_created` iff sequence 1, ma trận nullability thao
  tác cuối của đầu sổ với `IS NOT NULL` tường minh, pha đối
  chiếu độ rỗng, `first_sequence = purged_count + 1`, chính
  sách và `generation` trong trần. Ngoài bảng là từ chối ở cả
  ghi lẫn dựng lại.
- **AA-B5 validator deferred tại commit:** constraint trigger
  hoãn tới commit trên cả hai bảng (kể cả DELETE mục) bắt: số
  mục theo dõi + `purged_count` bằng `last_sequence` với cửa
  sổ sequence liên tục exact, mốc sự kiện không giảm (tự-join
  sequence kề) và nằm trong [`created_at`,
  `last_occurred_at`] với mục cuối đúng `last_occurred_at`,
  `deleted` rỗng và thao tác cuối là purge, kind đóng chỉ ở
  vị trí pha cho phép (không
  kind đóng ở `open`, không `deletion_task_finished` ở
  `closed`, `account_closed` là mục cuối hoặc áp cuối trước
  `deletion_task_finished` cuối, `deletion_task_finished` là
  mục cuối và nếu `account_closed` không còn theo dõi thì ít
  nhất hai mục đã purge trước nó), `generation` khả thi trong
  `last_sequence + 1 .. last_sequence + 1 + purged_count`, và
  thao tác cuối phản ánh đủ — fingerprint append khớp mục
  cuối trên mọi trục; fingerprint purge khả thi tại mốc purge
  của nó theo retention lưu trữ (mốc biên cộng retention không
  vượt mốc purge, mốc biên là `last_occurred_at` khi sổ đã
  rỗng và `created_at` khi còn mục; mục còn lại đầu tiên chưa
  hết hạn tại mốc đó; định danh purge không trùng nguồn mục
  còn theo dõi; count exact theo số lần ghi purge suy từ
  `generation` — mỗi lần purge xóa ít nhất một mục nên count
  cuối không vượt `purged_count - (purge_writes - 1)`, và một
  lần purge duy nhất phải xóa toàn bộ `purged_count`). Pha
  `closed` mà entry `account_closed` đã purge là hợp lệ theo
  pha lưu trữ. Validator **cố ý không kiểm trần mục theo
  pha**: trần là bất biến điểm ghi append (AA-B1 tiền điều
  kiện đầu sổ + AA-B2 INSERT mục, tức thời dưới khóa đầu sổ),
  không phải bất biến trạng thái tại commit. Sau di trú chính
  sách thu hẹp `max_tracked_entries`, một sổ có thể tạm theo
  dõi nhiều mục hơn trần mới — domain rehydrate cho phép
  trạng thái đó và purge dần đưa sổ về dưới trần; trần theo
  pha ở validator sẽ brick mọi lần purge chưa đưa sổ qua trần
  mới trong một lần ghi (kể cả purge từng phần hợp lệ), nên
  không đặt ở đây. Append thường khi đã đạt/vượt trần vẫn bị
  AA-B1/AA-B2 từ chối ngay tại điểm ghi, hai kind đóng miễn
  trần vô điều kiện tại cùng hai điểm đó (không cap `max + 2`
  sau thu hẹp chính sách). Diễn đạt đúng về
  rehydrate: validator một mình **không** phải toàn bộ
  `AccountAuditLog::rehydrate` — sàn `generation` exact khi
  đã purge (`last_sequence + 2` thay vì `+ 1`) và toàn bộ
  lịch sử sau một entry đóng đã purge không được quét lại ở
  đây; riêng việc không kiểm trần theo pha là khớp rehydrate
  sau thu hẹp chính sách, không phải yếu hơn rehydrate. Hợp
  guard chuyển trạng thái AA-B1..AA-B3 + bundle-trước +
  validator + CHECK ma trận mới tương đương trạng thái đã
  commit qua đường ghi hợp lệ (trần chỉ được chứng minh tại
  thời điểm append, không suy ra được từ trạng thái đã commit
  sau một lần thu hẹp chính sách), và rehydrate phía tầng gọi
  vẫn là hàng rào dựng lại cuối.
- **AA-B6 quy ước slice:** uuid không default/khác nil, FK
  RESTRICT cấm CASCADE, mốc do tầng gọi cấp nằm trong cửa sổ
  **[đồng hồ DB − 300 giây, đồng hồ DB + 60 giây]** tại đúng
  ba điểm — tạo đầu sổ, mốc sự kiện append, mốc purge `now` —
  chống future-date/backdate qua mặt retention và trục mốc
  ghi; residual là chính cửa sổ 300 giây đó, giao dịch chờ
  khóa lâu hơn cửa sổ phải retry mốc tươi, các kết cục không
  ghi (thử lại exact, `NoChange`) không ghi nên không bị ảnh
  hưởng. Hết retention luôn so bằng
  `EXTRACT(EPOCH FROM (now - occurred_at)) >=
  retention_seconds`. Lỗi guard generic không `DETAIL`,
  function `search_path = ''`, không `SECURITY DEFINER`, không
  role/grant.

FK/guard của slice chặt hơn domain ở hai chỗ, ghi rõ: domain
không tự kiểm tồn tại thiết bị (khẳng định append ràng buộc
actor/chủ thể), nhưng DB đòi actor là hàng thiết bị đúng tài
khoản qua FK composite và chủ thể thiết bị tồn tại qua guard.
Hệ quả: append cho thiết bị chưa từng đăng ký trong sổ thiết
bị fail ở FK/guard dù domain thuần cho qua — ở genesis và
`device_enrolled`, tầng gọi phải ghi mục thiết bị nguồn
trước mục nhật ký trong cùng giao dịch (nhưng sau khi đã
khóa/ghi đầu sổ nhật ký ở lớp 4b, xem giao thức dưới); thiết bị
đã thu hồi vẫn còn hàng vì DELETE bị cấm ở slice 0002 nên lịch
sử sau thu hồi vẫn ghi được. Khóa `KEY SHARE` của FK actor lên
hàng thiết bị cũng là điểm tranh chấp/deadlock phải đo ở G1
theo thứ tự khóa dưới.

## Giao thức ghi và thứ tự khóa

Một thao tác nghiệp vụ = đúng một giao dịch DB, theo giao thức
CAS của slice 0001: khóa đầu sổ, domain quyết định, CAS
`UPDATE … SET generation = $expected + 1, … WHERE account_id =
$id AND generation = $expected`, rowcount khác 1 → rollback
toàn bộ, đọc lại ở giao dịch mới, phân loại lại. Thứ tự ghi
trong bundle là **đầu sổ nhật ký trước, mục nhật ký sau**,
với ngoại lệ genesis/`device_enrolled` ở hai bullet dưới
(mục thiết bị nguồn chen giữa hai bước đó). Các kết cục không
ghi — thử lại exact (`AlreadyApplied`), purge không mục hết
hạn (`NoChange`) — không ghi gì cả: không tăng `generation`,
không mục mới, không hiệu ứng; tầng gọi phân loại chúng từ sổ
khử trùng vĩnh viễn và trạng thái đã khóa trước khi ghi đầu
sổ, guard/unique chỉ là hàng rào cuối khi tầng gọi ghi sai.

**Thứ tự khóa cố định** khi một giao dịch chạm nhiều sổ, mở
rộng thứ tự slice 0001/0002/0003 bằng lớp đầu sổ nhật ký:
**(1)** đầu sổ thao tác account theo thứ tự byte UUID
`account_id` tăng dần → **(2)** đầu sổ thao tác space →
**(3)** đầu sổ quota account theo thứ tự byte UUID tăng dần
(giữ chỗ, bảng quota thuộc slice sau) → **(4)** đầu sổ chỉ thị
thiết bị theo thứ tự byte UUID `account_id` tăng dần →
**(4b)** đầu sổ nhật ký bảo mật tài khoản theo thứ tự byte
UUID `account_id` tăng dần → **(5)** aggregate nguồn còn lại
theo thứ tự cố định của giao dịch đó (sổ thiết bị
đầu-trước-mục-sau, spaces, leases, invites/slots…) → mục sổ
thao tác, outbox, tombstone ghi cuối trong cùng giao dịch.
Phân biệt **thứ tự khóa đầu sổ** với **thứ tự ghi mục**:
khóa hàng đầu sổ nhật ký (`SELECT … FOR UPDATE`, hoặc khóa
hàng do INSERT/CAS đầu sổ tạo) lấy ở lớp (4b), trước mọi
khóa/ghi aggregate nguồn lớp (5), và giữ tới commit; đó là
thứ tự chống deadlock. Thứ tự ghi mục thường là mục nhật ký
ngay sau đầu sổ của nó, trước các ghi cuối — trừ genesis và
`device_enrolled`, nơi mục thiết bị nguồn (lớp 5) phải ghi
trước mục nhật ký vì FK actor + guard chủ thể, dù đầu sổ
nhật ký đã khóa/ghi ở (4b) trước đó; mục nhật ký trong hai
trường hợp này vẫn ghi trước mục sổ thao tác/outbox/tombstone
ghi cuối. Không giao dịch nào khóa ngược thứ tự này.
Mọi giá trị thẩm quyền (kết cục nguồn, actor/chủ thể/mốc sự
kiện, `now`, chính sách) suy từ CSDL/server trong cùng giao
dịch, không từ request hay đồng hồ máy khách.

- **Genesis (cùng giao dịch tạo tài khoản):** INSERT đầu sổ
  trực tiếp trạng thái sau-append (`generation = 2`, entry
  sequence 1 trong fingerprint) ở lớp khóa (4b), **rồi** ghi
  sổ thiết bị/mục thiết bị đầu tiên ở lớp (5), **rồi mới**
  INSERT entry `account_created` khớp exact, trước các ghi
  cuối (mục sổ thao tác/outbox/tombstone), cùng bundle năm
  bản ghi tạo tài khoản + đặt chỗ danh tính + fingerprint tạo
  tài khoản như hợp đồng domain. Đây là ngoại lệ thứ tự ghi
  mục, không phải ngoại lệ thứ tự khóa: đầu sổ nhật ký vẫn
  khóa/ghi ở (4b) trước lớp (5), nhưng hàng tài khoản và mục
  thiết bị đầu tiên phải tồn tại trước entry genesis (FK
  actor + guard chủ thể, actor = chủ thể = thiết bị đầu
  tiên), nên entry genesis không ghi ngay sau đầu sổ được.
  Validator chứng minh chiều đầu sổ ⇒ entry genesis tại
  commit; chiều ngược lại slice này **không** chứng minh:
  không trigger trên `accounts`, nên tài khoản thiếu đầu sổ
  vẫn commit được ở tầng DB — account ⇒ log là nghĩa vụ tầng
  gọi, late-genesis bị thu hẹp còn cửa sổ đồng hồ quanh mốc
  tạo tài khoản, backfill tài khoản tạo trước slice này là
  việc tầng gọi/Smith quyết lịch thuộc slice riêng thay guard
  genesis + role/grant, domain không tự dựng sổ rỗng cho tài
  khoản cũ (thiếu sổ là fail-closed khi nối thật).
- **Append:** chỉ từ kết cục `Applied` của aggregate nguồn
  trong cùng giao dịch mà hiệu ứng audit của kết cục đó chứa
  đúng kind này, với actor/chủ thể/mốc sự kiện của chính thao
  tác nguồn đó. Khóa đầu sổ `FOR UPDATE` và CAS đầu sổ
  (`append`, delta sequence +1, pha chuyển exact theo kind)
  ở lớp (4b), rồi INSERT mục khớp exact; lỗi bất kỳ bước
  nào, kể cả `LogFull`, rollback toàn bộ — không để hiệu ứng
  nguồn đã commit mà audit thiếu, và ngược lại. Ngoại lệ
  `device_enrolled`: chủ thể là thiết bị mới chưa có hàng,
  nên sau khóa/CAS đầu sổ ở (4b) phải ghi sổ thiết bị/mục
  thiết bị mới ở lớp (5) **trước** INSERT mục nhật ký (FK
  actor + guard chủ thể), và mục nhật ký vẫn ghi trước mục
  sổ thao tác/outbox/tombstone ghi cuối. Đây là ngoại lệ thứ
  tự ghi mục, không phải thứ tự khóa: khóa đầu sổ nhật ký
  vẫn lấy ở (4b) trước lớp (5). Các kind còn lại có actor/
  chủ thể thiết bị đã tồn tại (kể cả đã thu hồi) nên không
  cần ngoại lệ này.
  Nhiều append một giao dịch lặp cặp CAS + INSERT theo đúng
  thứ tự sự kiện; trong giao dịch đóng tài khoản, mọi audit
  nguồn khác của giao dịch đó (ví dụ vô hiệu chuyển két, ngắt
  kết nối) append **trước**, `account_closed` append cuối
  cùng — guard pha thực thi thứ tự này trong DB vì sau
  `closed` chỉ `deletion_task_finished` append được.
  `deletion_task_finished` append từ `closed` chuyển
  `finished`; tài khoản đóng không nghĩa vụ xóa nền không bao
  giờ phát kind này, sổ ở `closed` tới khi purge rỗng thành
  `deleted`.
- **Purge:** tác vụ nền phía server, CAS đầu sổ (`purge` với
  count/through exact) rồi DELETE đúng tiền tố hết retention.
  Không mục hết hạn là `NoChange` không ghi và không tiêu hao
  định danh purge. Rỗng ở `closed`/`finished` thành tombstone
  `deleted` trong cùng lần ghi (hiệu ứng
  `AuditEntriesPurged` rồi `AuditLogDeleted` phía tầng gọi);
  rỗng ở `open` vẫn `open`, append tiếp sequence kế, sequence
  không tái dùng kể cả sau purge/tombstone.

Hiệu ứng nguồn và khẳng định đã xác minh là phía tầng gọi:
slice này không tự phát lại hiệu ứng nguồn/thông báo/quota,
không thu hồi phiên/thiết bị/lease, không xoay epoch, không
hủy lời mời, không giải phóng quota, không xóa nội dung/đối
tượng provider/token — các nghĩa vụ đó thuộc aggregate nguồn
phát hiệu ứng của chúng, sổ này chỉ ghi/xóa nhật ký của chính
nó. Một giao dịch chỉ ghi sổ mà bỏ hiệu ứng nguồn là lỗi tầng
gọi mà schema không chứng minh được.

### Nghĩa vụ tầng gọi

- **Mint khẳng định:** chỉ mint
  `VerifiedAccountAuditAppendAssertion` từ kết cục `Applied`
  của aggregate nguồn trong cùng giao dịch, sau khi kiểm hiệu
  ứng audit đúng kind và actor/chủ thể/mốc sự kiện của chính
  thao tác nguồn đó; constructor `from_server_verification` tự
  thân không chứng minh được kết cục đó (rủi ro tồn dư như mọi
  khẳng định cùng họ). Ba đường đóng tài khoản không mang định
  danh thao tác trong chữ ký hiện có đóng fail-closed bằng
  nghĩa vụ tầng gọi: dùng đúng `operation_id` trong bằng chứng
  nghĩa vụ đã trình, và khi `observe_time` phát
  `deletion_task_finished` thì mint đúng một định danh đóng
  tài khoản cho giao dịch đó. Không định danh nguồn thì không
  mint được khẳng định — không đường append không assertion.
  Kết cục `NoChange`/`AlreadyApplied` của nguồn không
  mint/không append.
- **Khử trùng vĩnh viễn A-B-A:** domain và DB chỉ nhận diện
  mục còn theo dõi + thao tác cuối; tầng gọi khử trùng lặp
  **vĩnh viễn** theo (`account_id`, source UUID, kind) cho
  append và (`account_id`, operation UUID) cho purge, bao cả
  thử lại sau khi entry đã purge/sổ đã tombstone (thử lại
  append exact ở `deleted` bị domain từ chối `InvalidPhase`
  fail-closed, kết cục exact do sổ khử trùng tầng gọi trả,
  không hồi sinh). Tầng gọi tra sổ khử trùng **trước** khi
  mint khẳng định/append/purge và ghi kết cục trong cùng giao
  dịch; một UUID không tái dùng giữa các họ nguồn, định danh
  purge và mọi không gian định danh thao tác của cùng tài
  khoản. Đích tiêu thụ là sổ thao tác tài khoản họ
  `AccountAudit` chỉ cho purge `Applied` (append không mục
  riêng, UUID nguồn đã ghi ở họ của nó; purge `NoChange`
  không ghi sổ). Bị từ chối không tiêu hao định danh nhưng
  khẳng định đã trình bị cháy.
- **Quyền xem:** DB không thực thi quyền xem; endpoint xem
  nhật ký chỉ trả mục khi pha `open`, tài khoản còn `Active`
  theo chính aggregate đóng tài khoản, và thiết bị trình diện
  tin cậy (`TrustedPrimary`/`TrustedSecondary`) theo chính sổ
  thiết bị, cùng `account_id` với sổ — đúng
  `entries_visible` của domain, `limit` tường minh không mặc
  định trang, xem không ghi entry và không đổi `generation`.
  Xem nhật ký không thêm `SensitiveAction` và không đòi grant
  xác thực lại trong phần này; thu hẹp chỉ máy chính hoặc đòi
  xác thực lại chờ Smith trước khi nối endpoint.
- **Lịch purge và chính sách:** job purge thật, nhịp chạy và
  giá trị trần/retention chốt ở tầng cấu hình khi Smith duyệt
  số (hiện CTO 50000 mục / 31536000 giây), ghi vào data map
  công bố trước G6. Gọi purge định kỳ với định danh mới mỗi
  lần thử ghi. **Không kéo dài `retention_seconds` trên sổ mà
  thao tác cuối đang là fingerprint purge** — rehydrate và
  validator kiểm fingerprint đó khả thi tại mốc purge của nó
  theo retention lưu trữ, retention dài hơn làm bản ghi bất
  khả thi và sổ brick vĩnh viễn, kể cả tombstone. Di trú chính
  sách theo giai đoạn: giá trị mới chỉ áp cho sổ chưa mang
  fingerprint purge (tài khoản mới, hoặc sau append kế tiếp đã
  thay fingerprint cuối), sổ còn fingerprint purge giữ nguyên
  retention đã lưu (tombstone giữ vĩnh viễn), không ghi đè
  hàng loạt theo cấu hình toàn cục; rút ngắn retention cũng
  chỉ áp theo cùng giai đoạn. Thu hẹp `max_tracked_entries`
  thì khác: sổ được tạm vượt trần mới (rehydrate cho phép,
  validator không kiểm trần theo pha), purge dần theo
  retention đưa sổ về dưới trần, và append kind thường bị
  AA-B1/AA-B2 từ chối tại điểm ghi cho tới khi số mục theo
  dõi xuống dưới trần mới; hai kind đóng vẫn miễn trần vô
  điều kiện trong lúc sổ còn trên trần mới. DB giữ chính sách
  bất biến trong CAS nên mọi đổi chính sách là di trú tường
  minh từng sổ ngoài đường CAS thường.
- **Rate-limit và lỗi generic:** rate-limit endpoint xem nhật
  ký/nộp khẳng định thuộc tầng gọi/gateway; lỗi ra ngoài chỉ
  mã generic duy nhất `account.audit_log_not_available`, không
  oracle tồn tại tài khoản/entry/actor. Hành vi sản phẩm khi
  sổ đầy hiện fail-closed chặn giao dịch nguồn trừ hai kind
  đóng miễn trần vô điều kiện — chờ Smith chốt trước dữ liệu
  thật.

## Bảo mật và riêng tư

- Server không thấy nội dung két qua slice này: chỉ định danh,
  mã nguồn/kind/trục phụ/actor/chủ thể/pha đóng, bộ đếm và mốc
  thời gian. Không email cũ/mới, tên thiết bị, token, khóa, tên
  tệp, đường dẫn provider, hash, kích thước byte, địa chỉ IP
  hay PII (cấm ở trên). Metadata nhật ký tài khoản tự nó là dữ
  liệu cá nhân: retention, nhịp purge và số phận tombstone
  phải ghi vào data map công bố trước G6.
- Định danh tự nó không cấp quyền: biết `source_operation_id`/
  `subject_id` không thay kiểm tra thẩm quyền phía server
  trong cùng giao dịch; endpoint xem/append không được thành
  oracle tồn tại tài khoản/entry — lỗi guard generic, mã công
  khai generic duy nhất của domain, không `DETAIL`; log vẫn
  phải redact tên constraint/định danh (vi phạm unique dưới đua
  đồng thời lộ tên constraint trong log DB), residual vận hành
  như slice 0001/0002/0003.
- Chưa role/grant/RLS: guard trigger không chống role có quyền
  cao/tắt trigger; tách role ứng dụng/worker/migration, thu
  hồi UPDATE/DELETE/TRUNCATE và quyền tắt trigger thuộc slice
  role/grant trước dữ liệu thật. DELETE mục hợp pháp duy nhất
  là purge AA-B3; đường xóa dữ liệu hợp pháp khác phải thay
  guard trong slice riêng đã duyệt.
- Chống sửa/hash-chain/chữ ký chờ G2: schema này không tự
  chứng minh nhật ký chưa bị sửa bởi role có quyền ghi trực
  tiếp; xuất nhật ký cho người dùng chưa có đường, chờ
  Smith/pháp lý. Rate-limit và chống lạm dụng (dò định danh,
  churn append lấp sổ) thuộc tầng gọi; trần mục cho kind
  thường + hai kind đóng miễn trần vô điều kiện là hàng rào
  DB, không thay rate-limit. Validator deferred đếm mục và
  tự-join sequence kề mỗi commit là chi phí cần đo ở G1 (sổ
  tới 50000 mục + 2 theo trần chính sách tuyệt đối) để không
  thành vector DoS.

## Phương án khác

- **Genesis hai bước (INSERT đầu sổ rỗng `generation = 1` rồi
  CAS append):** bị loại; genesis rỗng không phải sổ hợp lệ
  của tài khoản đã tạo, một giao dịch lỗi giữa hai bước để lại
  đầu sổ rỗng commit được nếu validator không bắt, và brief
  chốt INSERT trực tiếp giá trị sau append. Validator bắt đầu
  sổ thiếu entry genesis tại commit là hàng rào tương đương
  mà không cần trạng thái trung gian persist được.
- **Chép ma trận 34 kind lên trục thao tác cuối của đầu sổ:**
  bị loại; fingerprint append phải khớp exact một hàng mục đã
  qua ma trận CHECK tại commit và trước thao tác kế, nên bản
  chép thứ hai chỉ thêm bề mặt lệch nhau giữa hai ma trận.
  Đầu sổ giữ ma trận nullability/pha/trục phụ đóng.
- **Trần mục chỉ ở validator deferred:** bị loại; append vượt
  trần rồi purge về dưới trần trong cùng giao dịch sẽ để lần
  append vượt trần và hiệu ứng nguồn của nó đứng (AA-B1/AA-B2
  kiểm tức thời hai điểm). **Trần theo pha lặp lại ở
  validator deferred** cũng bị loại: sau thu hẹp chính sách,
  sổ tạm vượt trần mới là trạng thái rehydrate hợp lệ và
  phải purge dần được; trần tại commit sẽ brick purge từng
  phần chưa qua trần mới. Trần chỉ thực thi tại điểm ghi
  append.
- **Hai kind đóng tính vào trần như kind thường, hoặc cap
  `max + 2`:** bị loại; sổ đầy — nhất là sổ đã vượt trần mới
  sau thu hẹp chính sách — chặn giao dịch đóng tài khoản/tác
  vụ xóa nền là lỗ hổng vòng đời. Domain `may_exceed_cap()`
  miễn trần vô điều kiện; +2 chỉ là hệ quả khi chưa thu hẹp
  chính sách, partial unique vẫn chặn mỗi kind một lần.
- **FK khai báo cho chủ thể thiết bị:** không thể trên cột
  `subject_id` dùng chung mọi họ chủ thể mà không tách cột
  theo họ; guard kiểm tồn tại + index partial là cơ chế đã
  chọn. Tách cột chủ thể theo họ bị loại: tạo trục lệch nhau
  được và lệch khỏi payload tối thiểu của domain.
- **Xóa đầu sổ khi tombstone / purge entry chưa hết retention
  sau đóng tài khoản:** bị loại; tombstone giữ fingerprint để
  thử lại exact không hồi sinh, retention áp cả sau đóng tài
  khoản (domain đã chốt; giữ lâu hơn vì pháp lý hay xóa sớm
  hơn vì riêng tư chờ Smith/tư vấn pháp lý trước G6).
- **Bảng lịch sử thao tác purge riêng:** bị loại; domain chỉ
  giữ fingerprint thao tác cuối + bộ đếm, lịch sử khử trùng
  vĩnh viễn thuộc sổ thao tác tầng gọi.

## Ánh xạ còn lại → phần sau

| Cụm sau | Domain liên quan | Ghi chú phụ thuộc |
| --- | --- | --- |
| Endpoint xem nhật ký + rate-limit | `account_audit_log` (`entries_visible`) | Quyền xem theo thiết bị tin cậy + tài khoản Active là nghĩa vụ tầng gọi; thu hẹp máy chính/xác thực lại chờ Smith. |
| Job purge + data map | `account_audit_log`, R15/§4.2 | Nhịp purge, retention/trần chốt số, số phận tombstone chờ Smith/pháp lý trước G6. |
| Chống sửa/hash-chain, xuất nhật ký | G2 | Không mật mã sản phẩm trước G2; xuất nhật ký chờ Smith/pháp lý. |
| Bảng cloud/backup/transfer/closure | các slice tương ứng | `subject_id` họ khác sẽ có FK khi bảng chủ thể tồn tại; hiện tồn tại là nghĩa vụ tầng gọi. |
| Danh tính tài khoản | `account_creation`, `email_change`, `account_closure` | Genesis sổ đi cùng bundle tạo tài khoản ở tầng gọi (DB không chứng minh account ⇒ log); backfill tài khoản có trước slice này thuộc slice riêng + role/grant. |
| Kind đăng nhập/OTP/passkey/phiên | chưa aggregate nguồn | Chỉ thêm khi aggregate nguồn sở hữu kind đó; không kind tự do. |

## Kế hoạch chia việc

1. Slice này: design note + SQL nháp + checker tĩnh đa file +
   README. Không commit/push trong vòng Dev; Lead commit sau
   vòng vai.
2. G1 khi có PostgreSQL 17 thật (môi trường dùng-một-lần): áp
   dụng 0001, 0002 rồi 0004 (0003 độc lập), kiểm thử
   CAS/unique/trigger/deadlock (đặc biệt thứ tự khóa lớp 4b và
   khóa FK actor thiết bị), EXPLAIN index, đo chi phí
   validator, quyết định mức cô lập và role/grant.
3. Các cụm ở bảng trên, mỗi cụm một slice theo cùng giao thức.

## Kiểm thử

- `backend/db/check_static.py` (stdlib) nay kiểm cả bốn file:
  slice 0001/0002/0003 giữ nguyên inventory/hash đóng băng,
  slice 0004 có inventory chính xác bảng/cột (kiểu +
  nullability)/constraint/index/function/trigger (kể cả
  deferred và DELETE ở validator mục), **hash chuẩn hoá đóng
  băng** từng object và toàn file, marker AA-B1..AA-B6 đúng
  một lần mỗi marker cùng marker ngữ nghĩa guard và mọi trần
  số (trần mục 50000, retention 31536000, `generation`
  2..1000000000, sequence 1000000000, cửa sổ đồng hồ
  −300/+60 giây ×3 điểm, `EXTRACT(EPOCH …)` ×6 điểm khóa,
  mã kind đóng xuất hiện exact) với số lần xuất hiện chính
  xác, cấm mọi ALTER trong 0004, vắng cột/từ cấm theo
  `FORBIDDEN_WORDS_0004`
  secret/plaintext/token/email/name/filename/push/public/
  attestation/assertion/digest/password trong code, cấm
  EXECUTE động/early RETURN ngoài RETURN OLD của nhánh purge
  DELETE/`OR TRUE`, vắng `updated_at`, predicate partial của
  hai unique kind đóng và hai index thiết bị exact.
  Mutation fixtures slice 0004 (33 ca) tự kiểm checker từ
  chối: trần mục 50000→500000, retention
  31536000→315360000, genesis `generation` 1,
  `account_created` ngoài sequence 1, append từ `finished`,
  purge trên `deleted`, nới trần kind thường ở cả hai điểm
  ghi (tiền điều kiện đầu sổ AA-B1 và INSERT mục AA-B2),
  thêm lại cap `max + 2` cho kind đóng ở cả hai điểm ghi đó,
  thêm lại trần theo pha vào validator deferred, bỏ unique
  UUID nguồn, bỏ predicate partial `account_closed`, nới ma
  trận actor hệ
  thống mang thiết bị, chủ thể `none` mang định danh, trục
  phụ sót, xóa mục chưa hết retention, nới equality count
  purge, UPDATE mục, DELETE đầu sổ, sửa chính sách,
  `generation` +2, nới `first_sequence = purged_count + 1`,
  nới phương trình bundle trước, bỏ kiểm tồn tại chủ thể
  thiết bị, validator deferred thành immediate, nới cửa sổ
  backdating, thêm cột email/token, thêm ALTER, identifier
  quoted lẫn hoa/thường — và chấp nhận từ cấm chỉ trong
  comment cùng reformat thuần túy.
- Chưa chạy: áp dụng trên PostgreSQL 17, kiểm thử tích hợp
  CAS/đua unique/trần đồng thời/trigger/thứ tự khóa, EXPLAIN
  index. Tất cả chờ môi trường DB thật ở G1; không suy diễn
  kết quả từ checker tĩnh.

## Residual

- SQL chưa parser-verified, chưa áp dụng; cú pháp PostgreSQL
  17 (đặc biệt unique index partial, `EXTRACT(EPOCH FROM
  interval)`, so sánh boolean equality trong CHECK, validator
  deferred trên DELETE) cần chứng minh trên DB thật
  dùng-một-lần trước khi tin cậy. Không phải bằng chứng G1,
  không tick gate.
- Giá trị + chặn trên trần/retention đã chốt CTO
  (50000/31536000) nhưng hành vi sản phẩm khi sổ đầy (hiện
  fail-closed chặn giao dịch nguồn trừ hai kind đóng), nhịp
  job purge, ghi retention vào data map, người xem (mọi thiết
  bị tin cậy hay chỉ máy chính/xác thực lại), hiển thị phân
  biệt sự kiện hệ thống và múi giờ, sổ sau đóng tài khoản giữ
  tới hết retention rồi tombstone (không xem được sau đóng,
  không xóa ngay khi tác vụ xóa nền kết thúc) và số phận hàng
  tombstone đều chờ Smith/pháp lý trước khi nối endpoint/G6;
  payload tối thiểu đã loại email cũ/mới, tên thiết bị, kích
  thước sao lưu/chuyển két cần xác nhận không cần hiển thị.
- Chi phí validator deferred (đếm mục, tự-join sequence kề mỗi
  commit, sổ tới 50002 mục) và tranh chấp khóa đầu sổ/FK actor
  thiết bị chưa đo; kiểm thử deadlock/đua trần/append đồng
  thời ở G1, cân nhắc bộ đếm nếu đắt.
- FK actor + guard chủ thể thiết bị chặt hơn domain (đòi hàng
  thiết bị đúng tài khoản tồn tại) và khóa `KEY SHARE` của FK
  có thể deadlock với cập nhật aggregate nguồn nếu một đường
  ghi khóa ngược thứ tự lớp (4b)→(5); thứ tự khóa là nghĩa vụ
  tầng gọi, DB không tự chứng minh mọi đường ghi tuân thủ.
  Chủ thể họ khác (cloud/snapshot/transfer/closure) không FK
  và trục actor/chủ thể trên đầu sổ không FK: tồn tại của
  chúng và khớp exact với mục là nghĩa vụ tầng gọi + validator,
  không phải FK khai báo.
- Cửa sổ đồng hồ mốc sự kiện [−300 giây, +60 giây] tại ba
  điểm: backdate trong 300 giây vẫn lọt (tầng gọi phải lấy giờ
  từ DB, không từ máy khách); append một sự kiện nguồn cũ hơn
  cửa sổ (ghi bù) bị từ chối fail-closed, giao dịch chờ khóa
  lâu hơn cửa sổ phải retry mốc tươi.
- `generation`/`sequence`/bộ đếm domain `u64` vs DB `bigint`
  signed và trần DB 1000000000: chuyển đổi checked và hành vi
  khi cạn chưa kiểm chứng. Phiên bản uuid, CHECK giây nguyên
  cho `timestamptz`: residual chung với slice 0001.
- DB không chứng minh account ⇒ log (không trigger trên
  `accounts`): genesis cùng giao dịch tạo tài khoản là nghĩa
  vụ tầng gọi; late-genesis bị thu hẹp còn cửa sổ đồng hồ
  quanh mốc tạo tài khoản, backfill tài khoản có trước slice
  này thuộc slice riêng thay guard genesis + role/grant, chưa
  thiết kế. Áp dụng 0004 không tự sinh đầu sổ cho tài khoản
  đã tồn tại.
- Định danh nguồn của mục đã purge không còn để đối chiếu:
  tái dùng chúng cho append mới sau purge (A-B-A) không bị DB
  chặn ngoài fingerprint thao tác cuối và mục còn theo dõi —
  sổ khử trùng vĩnh viễn tầng gọi là hàng rào chịu lực, cùng
  mint khẳng định đúng kết cục `Applied`, quyền xem, lịch
  purge và rate-limit ở mục nghĩa vụ tầng gọi.
- Validator một mình yếu hơn `rehydrate` ở sàn `generation`
  khi đã purge và lịch sử sau entry đóng đã purge (AA-B5);
  việc validator không kiểm trần theo pha là cố ý khớp
  rehydrate sau thu hẹp chính sách + purge dần (trần chỉ ở
  điểm ghi append AA-B1/AA-B2). Rehydrate phía tầng gọi với
  binding kỳ vọng độc lập vẫn bắt buộc khi dựng lại, DB
  không thay nó.
- Chưa role/grant/RLS/runner/bảng lịch sử migration; guard
  không chống role quyền cao/tắt trigger, chưa chống sửa/
  hash-chain (G2). Chưa redact log, chưa rate-limit endpoint
  xem/append.
