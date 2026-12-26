# Design note: PostgreSQL schema sao lưu két tài khoản (slice 0016)

- **Issue/Epic:** DuetVault backend persistence, slice sao lưu
  két (`account_vault_backup`, FR-12)
- **Tác giả:** Dev (phần schema account vault backup)
- **Người duyệt:** Tech Lead (đã duyệt brief slice 0016 đúng
  aggregate `AccountVaultBackup` + bảng con snapshot/dấu
  prune, marker VB-B1..VB-B6); Reviewer / Security Bug Hunter
  / Tester duyệt tiếp trong vòng vai
- **Trạng thái:** Nháp
- **Liên quan:** design note slice 0001
  (`postgres-schema-foundation.md`, giao thức CAS/giao dịch/
  thứ tự khóa và quy ước schema dùng lại; `accounts`,
  `account_operation_ledger_entries` và `app.guard_fail` của
  slice đó là tiền điều kiện), slice 0011 (hàng kết nối cloud
  đứng trước hàng sao lưu két trong thứ tự khóa lớp 5), slice
  0012 (hàng đổi email đứng trước hàng kết nối cloud), slice
  0013 (sau hàng space là lưu trữ/membership/cấu hình/lời
  mời/upload/xóa tệp), slice 0015 (hàng đóng tài khoản +
  nghĩa vụ/kết nối đứng đầu lớp 5; disposition sao lưu trong
  kế hoạch đóng là khai tường minh, không suy từ aggregate
  này), slice 0004 (sổ nhật ký bảo mật tài khoản nhận audit
  sao lưu), domain `vault_backup` (`AccountVaultBackupRecord`,
  mười hai kind fingerprint, `rehydrate`, `recorded_floor`,
  `network_allowed`, `pin_expired`), `cto_policy`
  (`BACKUP_MIN_COMPLETE_COPIES` 2,
  `BACKUP_MAX_CONFIGURED_COPIES` 5, `BACKUP_PIN_MAX_SECS`
  2592000, trần cửa sổ khẳng định 300 giây phía tầng gọi),
  `account_creation` (genesis sao lưu trong bundle tạo tài
  khoản)

> **Giới hạn bằng chứng.** Đây là nháp thiết kế kèm một file
> SQL nháp
> (`backend/db/migrations/0016_account_vault_backup.sql`).
> Chưa có DB thật, chưa chạy container, SQL chưa được
> PostgreSQL parse hay áp dụng, chưa EXPLAIN index, và tài
> liệu này **không phải bằng chứng G0/G1**, không tick gate
> nào, không tuyên bố AC nào đạt. Mọi khẳng định "DB bảo đảm
> X" dưới đây nghĩa là "schema nháp được viết để bảo đảm X khi
> được áp dụng đúng sau slice 0001", chưa được chứng minh
> trên PostgreSQL 17 thật.

## Vấn đề

Domain `vault_backup` đã chốt aggregate sao lưu két: genesis
`NotConfigured`, cấu hình/bật/tắt qua grant, một bản đang ghi
tại một thời điểm với sequence cấp không tái dùng, hoàn tất
qua khẳng định server kèm prune xuống sàn retention (bản
ghim và bản mới nhất không bị đánh dấu), thất bại/hủy, dọn
dẹp hai loại không thay thế nhau với watermark tiền tố liên
tục, pin khôi phục duy nhất hết TTL qua observe time, và
fingerprint thao tác cuối mười hai kind cho thử lại exact.
Nhưng bản ghi chưa có nơi lưu: chưa hàng nào giữ snapshot
đang theo dõi và dấu prune, chưa guard nào bắt mười một
chuyển đóng hay sàn `generation` của `recorded_floor` dưới
ghi đồng thời, chưa validator nào bắt tập snapshot/dấu khớp
fingerprint tại commit. Domain thuần không thực thi được các
điều đó; slice này ánh xạ đúng aggregate đó, không hơn: mỗi
trục lưu đúng một lần, trục suy ra được không nhân đôi cột,
không cột `updated_at`, không cột policy (sàn retention/trần
theo dõi/TTL pin/cửa sổ khẳng định hiện hành là chính sách
tầng gọi, chỉ các trần CTO đã ratify mới vào guard/validator
dưới dạng biên cần), không cột secret/plaintext/token/email/
name/filename/push/public/attestation/assertion/digest/
password/OTP/PII/path/wipe/evidence/grant/manifest/address/
provider/content/payload/credential/session/cookie/seed/
mnemonic/auth/bearer/jwt/salt/nonce/endpoint/url/phone/
location/private/label/material/blob/key_material/
master_key/wrapped_key/private_key/api_key độc lập
(checker quét từ cấm trên code đã strip comment/string và
unquote identifier, gồm mọi identifier mang các mảnh đó;
đích/thiết bị/snapshot chỉ là định danh mờ, `ciphertext_bytes`
chỉ kích thước và `last_operation_key_kind` chỉ loại khóa
đóng nên mảnh trần `key`/`ciphertext` không quét, literal
phương thức/loại khóa đóng mang từ cấm bị strip cùng string
literal, `path` chỉ trong `search_path`, `name` chỉ trong
`tg_table_name` của validator).

Ứng viên slice khác bị loại ở vòng này: vòng đời space và vé
truy cập để slice sau, xem bảng ánh xạ.

## Đề xuất

### Phạm vi slice

Ba bảng mới trong schema `app`, **không ALTER nào** (không
chạm bảng của slice 0001–0015), một file SQL thuần PostgreSQL
17, `BEGIN … COMMIT`, không role/grant/runner/dependency, áp
dụng chỉ sau slice 0001 (cần `app.accounts`,
`app.account_operation_ledger_entries` và `app.guard_fail`):

| Đối tượng | Vai trò trong slice |
| --- | --- |
| `account_vault_backups` | Một hàng mỗi tài khoản, 31 cột trải phẳng `AccountVaultBackupRecord` + fingerprint thao tác cuối: PK/FK `account_id`, `generation` 1..1000000000, `created_at`/`last_event_at` giây nguyên, `state_kind` đóng `not_configured`/`disabled`/`enabled` + `state_since`, cấu hình `settings_mode`/`settings_network`/`destination_id`/`destination_kind` (ba loại đích được hỗ trợ, không literal `unknown`), `next_sequence`/`pruned_through_sequence`, pin năm trục all-or-none, fingerprint phẳng mười hai kind (`create` chỉ thiết bị, `configure` chỉ thiết bị + cấu hình trên trục đầu sổ, `disable` thiết bị + phương thức, `start` thiết bị/snapshot/sequence/mạng quan sát, `complete` thiết bị/snapshot/sequence/bytes/format, `fail` snapshot/sequence/nguyên nhân, `abort` thiết bị/snapshot/sequence, `confirm_cleanup` snapshot/sequence/loại dọn, `begin_restore` thiết bị/snapshot/sequence/loại khóa/trần format ứng dụng, `complete_restore`/`abort_restore` thiết bị/snapshot/sequence, `observe_time` chỉ snapshot/sequence của pin hết hạn) + kết cục ghi `applied`/`no_change` (no-change chỉ `configure`). Không `updated_at`, không cột policy. |
| `account_vault_backup_snapshots` | Một hàng mỗi snapshot đang theo dõi, 11 cột: PK `(account_id, sequence)`, FK đầu sổ, unique `(account_id, snapshot_id)`, `started_at` giây nguyên và bốn mẫu null exact của trạng thái (đang ghi chỉ `device_id`; hoàn tất `completed_at`/`ciphertext_bytes`/`format_version`; chờ prune thêm `marked_at`; thất bại `failed_at`/`failure_cause` bốn nguyên nhân đóng). Không cột `state_kind`: trạng thái suy exact từ mẫu null. |
| `account_vault_backup_pruned_marks` | Một hàng insert-only mỗi snapshot từng bị đánh dấu prune, 5 cột: PK `(account_id, sequence)`, FK đầu sổ, `snapshot_id`, `marked_at`, `operation_id` của lần `complete` đã đánh dấu. Hàng dấu sống sót sau khi hàng snapshot bị xóa ở confirm cleanup, nên tập prune của fingerprint `complete` cuối và lịch sử bản đã xóa vẫn exact. `snapshot_id` không unique ở đây: domain cho tái dùng định danh sau khi bản rời tập theo dõi và một thao tác khác đã ghi. |
| Index | Đúng một unique index `(account_id, snapshot_id)` trên bảng snapshot; không index worker phụ (quét sao lưu tới hạn/job dọn để slice job nền quyết khi có DB thật). |

Genesis là INSERT trực tiếp hàng `not_configured` trong
bundle tạo tài khoản: `generation = 1`, `created_at =
last_event_at = accounts.created_at`, `next_sequence = 1`,
watermark 0, fingerprint `create` chỉ thiết bị, mọi trục cấu
hình/pin còn lại null, trong cửa sổ đồng hồ DB [−300 giây,
+60 giây], không đòi mục sổ thao tác. Không mặc định nào
trong DB: tầng gọi truyền tường minh mọi trục như domain,
schema không có `DEFAULT`.

**Ghi rõ hình dạng (1):** bảng snapshot không cột
`state_kind` — bốn trạng thái domain là bốn mẫu null rời
nhau exact trên cùng các trục `device_id`/`completed_at`/
`ciphertext_bytes`/`format_version`/`failed_at`/
`failure_cause`/`marked_at`, nên cột loại trạng thái là trục
suy nhân đôi mời lệch; ma trận trạng thái CHECK bắt đúng một
mẫu và mọi guard/validator đọc trạng thái qua mẫu đó (đang
ghi iff `device_id` non-null, hoàn tất iff `completed_at`
non-null + `marked_at` null, chờ prune iff `marked_at`
non-null, thất bại iff `failed_at` non-null).

**Ghi rõ hình dạng (2):** bảng dấu prune là lịch sử
insert-only, không phải chỉ tập prune của thao tác cuối:
dấu của mọi lần `complete` tích lũy theo sequence, nên bản
chờ prune còn giữ luôn có dấu exact, bản đã confirm-delete
vẫn còn dấu phân biệt với bản thất bại đã dọn (không dấu),
và tập prune của fingerprint `complete` cuối là các dấu
mang đúng `operation_id` đó. Không hàng dấu nào bị sửa/xóa.

**Ghi rõ hình dạng (3):** validator dùng `TG_TABLE_NAME` để
phân biệt snapshot hàng đầu sổ (đòi mục sổ thao tác của đúng
thao tác cuối trong snapshot đó, trừ genesis `create`) với
snapshot hàng con (chỉ xét lại tập đã commit). Đây là biến
hệ thống của trigger, không phải cột/tên người dùng; checker
cho phép đúng token đó.

### Bổ sung draft D3/D4/D7 (chưa SQL)

Chưa sửa SQL/checker slice 0016 trong đợt domain này; khi nối persistence phải bổ sung draft fields sau và cập nhật guard/validator tương ứng:

- Marker chống rollback `restore_unusable_sequences`: hàng con `(account_id, sequence)` duy nhất, sắp xếp tăng khi dựng record, sequence khác 0 và chỉ trỏ snapshot `Complete` đang theo dõi; genesis rỗng, `confirm_cleanup` xóa marker của sequence đã dọn, backup mới complete xóa mọi marker trong cùng mutation.
- Fingerprint `complete_restore` thêm `last_operation_restore_conclusion` đóng `verified`/`missing_data`/`integrity_mismatch`; `key_unavailable`/`unknown` không ghi fingerprint. Kết luận thiếu dữ liệu/lệch toàn vẹn ghi cùng giao dịch: gỡ pin, thêm marker, audit `RestoreFailed`, không phát `VaultRestoreVerified`.
- Hiệu ứng `VaultRestoreVerified`/outbox mang exact `snapshot_id`, `sequence`, `destination_device_id`, `key_kind`, `begin_operation_id`, `complete_operation_id`, `manifest_digest` 32 byte khác 0 và mốc hoàn tất để promote đối chiếu; pin là pin một lần thử TTL tối đa 30 ngày, không retention pin.
- `primary_trust` là trục ảnh chụp thẩm quyền suy trong cùng giao dịch từ sổ thiết bị, không lưu cột nhân đôi ở bảng sao lưu.
- Race `Writing` không cột mới: begin restore khi còn hàng `Writing` được; complete restore kiểm lại trong cùng giao dịch còn hàng `Complete` sequence cao hơn pin chưa marker thì chối không ghi (kể cả kết luận failure của bản cũ). Complete `Verified` xóa hàng marker của chính sequence đó cùng mutation; fingerprint `verified` mà marker còn chứa sequence đó là bản ghi bất khả thi khi dựng lại.
- Fingerprint hủy pin máy thu hồi: kind `cancel_restore_pin_revoked_device` thêm vào enum `last_operation_kind`, cột `last_operation_pin_device_id` (UUID non-nil, chỉ non-null ở kind này, luôn khác thiết bị presenter của fingerprint); pin rỗng, snapshot đích còn `Complete`. Trục `pin_device_trust = revoked` là điều kiện trình tươi suy từ sổ thiết bị cùng giao dịch, không lưu cột; exact-retry trình lại đúng presenter/snapshot/trục đó. Khử trùng lặp sổ thao tác dùng kind `abort_restore` của họ sao lưu.
- Ba trục freshness promote (`latest_complete_sequence`/`writing_present`/`newer_complete_all_unusable`) suy thuần từ hàng snapshot + marker qua `restore_promotion_freshness(sequence)` trong cùng giao dịch promote, không cột nhân đôi ở bảng sao lưu; fingerprint promote ở sổ thiết bị lưu ba trục đã mint (draft sổ thiết bị). Helper trả lỗi `RestoreSnapshotUnusable` nếu chính sequence còn marker, caller phải từ chối trước mint mới; `begin_restore`/`complete_restore` vẫn dùng tiêu chí bản cao hơn độc lập, nên có thể thử lại và Verified xóa marker. Không thêm trục lưu trữ; exact-retry của thao tác promote đã commit vẫn đối chiếu fingerprint cũ cùng biên nhận tươi, không mint freshness lại.

### Dựng lại trục domain từ cột

Mọi trục của `AccountVaultBackupRecord` và fingerprint thao
tác cuối dựng lại được từ hàng đầu sổ + hàng snapshot + hàng
dấu (snapshot sắp xếp `sequence` tăng, tập prune của
`complete` sắp xếp `sequence` tăng):

| Trục domain | Nguồn trên hàng |
| --- | --- |
| `account_id`, `generation`, `created_at`, `last_event_at`, `next_sequence`, `pruned_through_sequence` | Cột cùng tên hàng đầu sổ |
| `state_kind`, `state_since` | Cột cùng tên hàng đầu sổ |
| `settings` | `settings_mode`/`settings_network`/`destination_id`/`destination_kind` (cả bốn null khi chưa cấu hình) |
| `snapshots[]` | Hàng snapshot: `snapshot_id`/`sequence`/`started_at` + mẫu null dựng `state_kind` và trục trạng thái của `VaultSnapshotRecordEntry` |
| `restore_pin` | Năm cột `pin_*` (cả năm null khi không pin) |
| Thao tác cuối `id`/`kind`/`outcome` + trục fingerprint | `last_operation_*` hàng đầu sổ; cấu hình của fingerprint `configure` là cấu hình đầu sổ, tập `pruned` của fingerprint `complete` là dấu mang `operation_id` bằng id thao tác cuối |
| `recorded_at` | Suy: `last_event_at` |
| `resulting_generation`/`resulting_state`/`resulting_settings`/`resulting_next_sequence`/`resulting_pruned_through_sequence` | Suy: trục đầu sổ tương ứng |
| `base_generation` | Suy: `generation - 1` |

Trục suy không nhân đôi cột và checker khẳng định vắng
`recorded_at`/`base_generation`/`resulting_*`/`updated_at`/
`policy`/`snapshot_state_kind` trong code.

### Trục đóng

- `state_kind`: `not_configured`, `disabled`, `enabled`.
  `settings_mode`: `manual`, `automatic`. `settings_network`:
  `wifi_only`, `cellular_allowed`. `destination_kind`:
  `google_drive`, `onedrive`, `icloud_device_only`.
- `last_operation_kind`: `create`, `configure`, `disable`,
  `start`, `complete`, `fail`, `abort`, `confirm_cleanup`,
  `begin_restore`, `complete_restore`, `abort_restore`,
  `observe_time`. `last_operation_outcome`: `applied`,
  `no_change`. `last_operation_method`: `vault_password`,
  `biometric_current_set`. `last_operation_network`: `wifi`,
  `cellular`. `last_operation_failure_cause`:
  `upload_interrupted`, `provider_unavailable`.
  `last_operation_cleanup_kind`: `incomplete_cleanup`,
  `pruned_snapshot_deletion`. `last_operation_key_kind`:
  `vault_password`, `recovery_key`.
- `failure_cause` hàng snapshot: `upload_interrupted`,
  `provider_unavailable`, `cancelled_by_disable`,
  `aborted_by_owner`.
- Không literal `unknown` nào của bất kỳ enum domain nào.

Ma trận trạng thái đầu sổ hai chiều, bọc `((...) IS TRUE)` để
trục null thiếu fail-closed thay vì cho CHECK null qua:
`not_configured` iff `generation = 1`, `next_sequence = 1`,
watermark 0, `last_event_at = created_at`, mọi trục
`state_since`/cấu hình/pin null; `disabled`/`enabled` iff
`state_since` + bốn trục cấu hình non-null và `created_at <=
state_since <= last_event_at`. Ma trận pin all-or-none, pin
chỉ ở trạng thái đã cấu hình, `pin_started_at` trong
`[created_at, last_event_at]`, `pin_operation_id` bằng id
thao tác cuối iff kind `begin_restore` (khi đó pin exact
snapshot/sequence/thiết bị fingerprint và `pin_started_at =
last_event_at`). Ma trận thao tác cuối hai chiều theo kind
như bảng phạm vi, gồm khả thi: `create` chỉ gen 1 chưa cấu
hình; `configure` chỉ `enabled` gen ≥ 2; `disable` chỉ
`disabled` với `state_since = last_event_at` gen ≥ 3;
`start`/`complete`/`fail`/`abort` chỉ `enabled`;
`confirm_cleanup`/`begin_restore`/`complete_restore`/
`abort_restore`/`observe_time` ở cả hai trạng thái đã cấu
hình, kết thúc khôi phục/observe không pin; `no_change` chỉ
`configure`. Mọi trục định danh UUID non-nil kể cả nullable;
mọi mốc giây nguyên; `ciphertext_bytes > 0`, format/trần
format 1..4294967295, sequence fingerprint ≥ 1 và dưới
`next_sequence` trừ `start` bằng `next_sequence - 1`.

Ma trận trạng thái snapshot hai chiều bọc `((...) IS TRUE)`
như hình dạng (1), mốc terminal ≥ `started_at`, `marked_at`
≥ `completed_at`.

### Unique và index

Unique `(account_id, snapshot_id)` trên bảng snapshot là toàn
bộ index của slice. PK đầu sổ `account_id`, PK snapshot/dấu
`(account_id, sequence)`. Không `ON CONFLICT`/upsert ở bất
kỳ đâu: va unique là lỗi PostgreSQL riêng tầng gọi rollback
+ map mã generic + phân loại lại trong giao dịch mới.

### Quy ước dùng lại từ slice 0001

UUID ứng dụng sinh truyền tường minh, không `DEFAULT`, không
`gen_random_uuid`; tập đóng là `text` + CHECK; mốc
`timestamptz` giây nguyên; FK `ON DELETE RESTRICT ON UPDATE
NO ACTION`; lỗi guard là một `app.guard_fail()` generic
không detail/định danh; cửa sổ đồng hồ DB [−300 giây, +60
giây] tại genesis, mỗi UPDATE đầu sổ, INSERT snapshot,
UPDATE snapshot, DELETE snapshot và INSERT dấu (so mốc sự
kiện đầu sổ), đúng 6 điểm × 2 biên; không
role/grant/runner/dependency trong slice.

## Guard trong DB (VB-B1..VB-B6)

### VB-B1 — Genesis

INSERT đầu sổ chỉ hàng `not_configured`/`generation = 1`/
`next_sequence = 1`/watermark 0/fingerprint `create` chỉ
thiết bị kết cục `applied`/mọi trục cấu hình + pin null,
`created_at = last_event_at = accounts.created_at` đọc
`FOR SHARE`, trong cửa sổ đồng hồ. Genesis muộn không
backdate/fresh-date được; backfill tài khoản có trước slice
là slice riêng thay guard tường minh. Guard không chứng
minh thẩm quyền tạo tài khoản hay phần còn lại của bundle;
genesis không đòi mục sổ thao tác.

### VB-B2 — CAS mười một chuyển đóng, cấm DELETE đầu sổ

UPDATE đầu sổ: `generation` đúng +1 (trần 1000000000 ở
CHECK), id thao tác mới khác id đã ghi, `account_id`/
`created_at` bất biến, `last_event_at` không lùi + cửa sổ
đồng hồ, đúng một trong mười một chuyển:

1. **Configure**: vào `enabled` từ `not_configured`/
   `disabled` với `state_since = last_event_at`, hoặc trong
   `enabled` giữ nguyên `state_since`; cấu hình giống hệt
   khi đang `enabled` là kết cục ghi `no_change`, mọi
   configure còn lại `applied`; đích + loại đích bất biến
   một khi `next_sequence > 1` (đã cấp snapshot đầu tiên);
   `next_sequence`/watermark/pin không đổi.
2. **Disable**: `enabled` → `disabled`,
   `state_since = last_event_at`, cấu hình/sequence/
   watermark/pin không đổi; bản đang ghi bị ghi con chuyển
   `failed/cancelled_by_disable` (VB-B3), validator + dấu
   vết bước sau đòi không còn hàng đang ghi.
3. **Start**: chỉ `enabled`, không hàng đang ghi, tập theo
   dõi dưới trần ratify 6 hoặc đúng hình dạng thoát trần hạ
   bounded (mọi hàng hoàn tất, ít nhất 3 hoàn tất nên sàn
   retention trên số hoàn tất là không thể), mạng quan sát
   khớp `network_allowed` của cấu hình (`wifi_only` chỉ
   `wifi`, `cellular_allowed` `wifi`/`cellular`), định danh
   snapshot chưa dùng trong tập theo dõi và khác snapshot
   fingerprint trước, `next_sequence` đúng +1 và sequence
   fingerprint bằng sequence cấp; trạng thái/cấu hình/
   watermark/pin không đổi.
4. **Complete / Fail / Abort**: chỉ `enabled`, đích là hàng
   đang ghi đúng snapshot/sequence fingerprint đọc pre-state
   `FOR SHARE`; complete thêm thiết bị ghi exact + format
   không thấp hơn mọi format hoàn tất/chờ prune còn giữ;
   trạng thái/cấu hình/sequence/watermark/pin không đổi.
5. **Confirm cleanup**: cả hai trạng thái đã cấu hình, đích
   tồn tại đúng pha nguồn của loại dọn (thất bại cho
   `incomplete_cleanup`, chờ prune cũ nhất cho
   `pruned_snapshot_deletion`); watermark không đổi ở dọn
   bản thất bại và tiến ở prune-confirm tới đúng tiền tố
   liên tục trống sau xóa (một dưới sequence còn giữ nhỏ
   nhất trên watermark cũ, hoặc `next_sequence - 1` khi
   không còn hàng nào trên đó); trạng thái/cấu hình/
   sequence/pin không đổi.
6. **Begin restore**: cả hai trạng thái đã cấu hình, không
   pin đang giữ, đích hoàn tất với format ≤ trần ứng dụng,
   pin sinh exact snapshot/sequence/thiết bị/id thao tác/mốc
   sự kiện; trạng thái/cấu hình/sequence/watermark không
   đổi.
7. **Complete/Abort restore**: pin đang giữ exact
   snapshot/sequence/thiết bị fingerprint, đích còn hoàn
   tất, pin gỡ, thời gian trôi dưới trần pin ratify 2592000
   giây (pin hết hạn dưới mọi chính sách hợp lệ phải qua
   observe time trước); các trục còn lại không đổi.
8. **Observe time**: pin đang giữ exact snapshot/sequence
   fingerprint, đích còn hoàn tất, pin gỡ, ít nhất một giây
   đã trôi từ lúc pin bắt đầu (pin chưa chính sách hợp lệ
   nào hết hạn được không gỡ ở đây); observe không pin/chưa
   hết hạn là `NoChange` không ghi, không tới UPDATE này.

Trước mọi UPDATE đầu sổ, guard còn share-lock mọi hàng
snapshot theo `sequence` tăng dần rồi mọi hàng dấu theo
`sequence` tăng dần (sau khóa hàng đầu sổ của chính UPDATE,
đúng thứ tự VB-B4) và kiểm **dấu vết con của thao tác
trước** (`OLD.last_operation_*`) ở đúng hình dạng khả thi
`recorded_floor` của kind đó trước khi fingerprint bị ghi
đè: `create` không hàng con; `configure` đang `enabled`;
`disable` không hàng đang ghi; `start` hàng đang ghi exact
thiết bị/mốc bắt đầu; `complete` hàng hoàn tất exact
bytes/format/mốc, dấu mang id thao tác đó exact hàng chờ
prune đánh dấu tại mốc sự kiện dưới sequence hoàn tất, số
hoàn tất ≤ 5 và khi có dấu thuộc [2, 5], không hoàn tất nào
dưới sequence dấu lớn nhất ngoài hàng ghim, mọi hàng chờ
prune có dấu exact; `fail`/`abort` hàng thất bại exact
nguyên nhân/mốc; `confirm_cleanup` hàng đích vắng cả
sequence lẫn định danh, dọn thất bại watermark dưới
sequence + không dấu tại sequence đó, prune-confirm có dấu
exact + watermark đã qua hoặc còn hàng chặn trong
(watermark, sequence) + mọi chờ prune trẻ hơn; khôi phục
bắt đầu/kết thúc/observe đích hoàn tất. Thiếu dấu vết là lỗi
generic như mọi guard. Đây là kiểm dấu vết thao tác **trung
gian**: validator deferred chỉ xét thao tác cuối tại commit
(VB-B5), nên nếu không có kiểm này, hai bước đầu sổ liên
tiếp không ghi con ở giữa rồi một mutation con ở cuối vẫn
commit được — `generation` phình thêm một bước không
mutation tương ứng và fingerprint bị ghi đè che mất thao
tác phantom trung gian. Pre-state đích của chuyển mới cũng
đọc dưới cùng share-lock đó, nên chuyển phantom đích đã ở
trạng thái kết quả ghi nhận (domain `NoChange`/
`AlreadyApplied`, không ghi) hoặc không tồn tại đều bị chặn
trước khi ghi con.

Cấm ghi `AlreadyApplied`/no-change không ghi, cấm DELETE
đầu sổ. Nhiều chuyển trong một giao dịch theo giao thức đầu
sổ → ghi con tuần tự vẫn hợp lệ: bước đầu sổ sau đọc dấu
vết con + pre-state mà ghi con của bước trước vừa tạo trong
cùng giao dịch.

### VB-B3 — Hàng con: chỉ ghi khớp fingerprint đầu sổ

INSERT snapshot chỉ khi đầu sổ đọc `FOR SHARE` là thao tác
`start` kết cục `applied` trong cửa sổ đồng hồ, hàng đang
ghi exact snapshot/sequence/thiết bị fingerprint,
`started_at` bằng mốc sự kiện đầu sổ. UPDATE snapshot chỉ
trong cửa sổ đồng hồ, chỉ đổi trục trạng thái, trục tài
khoản/snapshot/sequence/mốc bắt đầu bất biến, và chuyển
phải khớp kind/đích thao tác cuối đầu sổ hiện tại:
`complete` hàng đang ghi đích →
hoàn tất exact bytes/format/mốc sự kiện, hoặc hàng hoàn tất
sequence dưới sequence hoàn tất và khác sequence ghim →
chờ prune `marked_at` bằng mốc sự kiện giữ nguyên trục
hoàn tất; `disable` hàng đang ghi →
`failed/cancelled_by_disable`; `fail`/`abort` hàng đang ghi
đích → thất bại nguyên nhân fingerprint/`aborted_by_owner`.
DELETE snapshot chỉ khi đầu sổ là `confirm_cleanup` trong
cửa sổ đồng hồ, đúng snapshot/sequence fingerprint và đúng
pha nguồn loại dọn. INSERT dấu chỉ khi đầu sổ là `complete`
trong cửa sổ đồng hồ, `operation_id` bằng id thao tác cuối,
`marked_at` bằng mốc sự kiện, sequence dưới sequence hoàn
tất, và hàng snapshot cùng sequence đọc `FOR SHARE` sau
khóa đầu sổ là chờ prune exact snapshot/mốc dấu. UPDATE/
DELETE dấu và DELETE đầu sổ bị chặn.

Điều kiện cửa sổ không phân biệt bundle gốc với giao dịch
con riêng trong cửa sổ sau khi đầu sổ commit: riêng sau khi
`complete` đã commit, một giao dịch con riêng trong cửa sổ
vẫn UPDATE được snapshot complete cũ nhất kế tiếp (khác
sequence ghim) thành chờ prune và INSERT dấu mang
`operation_id` của thao tác đầu sổ, mở rộng tập prune sau
commit xuống sàn complete ≥ 2 mà không tăng `generation`,
không thêm mục sổ thao tác và không sinh bản ghi hiệu
ứng/audit: bản chờ prune đó mất quyền khôi phục và nghĩa vụ
xóa bản ở đích phát sinh không audit — residual tường minh
như INSERT con mở rộng kế hoạch của
0015, validator chỉ giữ tập mở rộng ở nhất quán nội bộ
exact (sàn complete ≥ 2, dấu khớp hàng chờ prune). Guard
không chứng minh ghi con thuộc bundle gốc; tầng gọi chịu
trách nhiệm không trình giao dịch con ngoài bundle.

### VB-B4 — Giao thức ghi và thứ tự khóa

Một giao dịch mỗi bundle. Đầu sổ các lớp trước (1 sổ thao
tác tài khoản, 2 sổ thao tác space, 4 thiết bị/chỉ thị, 4b
nhật ký tài khoản, 4c nhật ký space, 4d quota) khóa + ghi
theo thứ tự lớp trước aggregate nguồn lớp 5. Trong lớp 5,
**mọi bundle chạm hàng sao lưu két cùng hàng đóng tài khoản,
đổi email, kết nối cloud hoặc lưu trữ space đều theo thứ tự
của slice này: đầu sổ đóng tài khoản, nghĩa vụ và kết nối
của nó, hàng đổi email, hàng kết nối cloud, rồi đầu sổ sao
lưu két, hàng snapshot của nó theo `sequence` tăng dần và
hàng dấu theo `sequence` tăng dần, rồi hàng space, và sau
hàng space đúng thứ tự 0013: hàng lưu trữ cloud, hàng
membership, hàng cấu hình, hàng lời mời, hàng upload, hàng
xóa tệp** — tức sao lưu két đứng sau kết nối cloud, trước
hàng space. Mục audit, outbox và sổ thao tác ghi chỉ sau lớp
5, không khóa đầu sổ nào lần đầu ở bước đó. Guard con đọc
đầu sổ `FOR SHARE` nên ghi đầu sổ của bundle phải trước mọi
ghi con của nó; guard đầu sổ share-lock snapshot rồi dấu
theo sequence tăng dần để kiểm dấu vết thao tác trước và
pre-state đích, sau khóa đầu sổ, nên ghi con ngay sau chỉ
nâng khóa share giao dịch đã giữ; guard dấu đọc đầu sổ rồi
hàng snapshot `FOR SHARE` đúng thứ tự đó. Nhiều chuyển
trong một giao dịch lặp bước CAS theo thứ tự hiệu ứng, ghi
con ngay sau ghi đầu sổ của chuyển đó. Guard dựa thứ tự này
chỉ cho hàng của chính nó.

### VB-B5 — Validator deferred tại commit

Constraint trigger deferred trên cả ba bảng (snapshot cả
DELETE), xét mỗi snapshot đã xếp hàng tại commit sau toàn
bundle, gương `rehydrate` + `recorded_floor` exact:

- Entry: sequence trên watermark, dưới `next_sequence`,
  mốc bắt đầu/terminal/dấu trong `[created_at,
  last_event_at]`, bắt đầu không giảm theo sequence và mốc
  terminal của bản trước ≤ mốc bắt đầu bản kế (kiểm cặp),
  tối đa một hàng đang ghi là sequence cấp cao nhất
  (`next_sequence - 1`) chỉ khi `enabled` với `state_since`
  không sau mốc bắt đầu của nó, `disabled` không hàng đang
  ghi và mọi mốc bắt đầu ≤ `state_since`, chưa cấu hình
  không hàng con, format không tụt theo sequence, trần
  ratify hoàn tất ≤ 5 (`BACKUP_MAX_CONFIGURED_COPIES`) và
  theo dõi ≤ 6 (trần đó + một hàng đang ghi) — hai trần mọi
  lịch sử chính sách hợp lệ đều tuân, chặt hơn `rehydrate`
  thuần vốn không phán chính sách hiện hành lên lịch sử.
- Pin trỏ hàng hoàn tất còn giữ exact snapshot/sequence,
  `pin_started_at` không trước mốc hoàn tất của nó.
- Retention: đã từng đánh dấu prune (còn chờ prune, watermark
  dương, hoặc thao tác cuối là prune-confirm) thì hoàn tất
  chưa đánh dấu ≥ 2 (sàn cứng `BACKUP_MIN_COMPLETE_COPIES`);
  bản hoàn tất/chờ prune mới nhất không phải chờ prune; tối
  đa một hoàn tất dưới ngưỡng prune (sequence chờ prune lớn
  nhất hoặc sequence vừa prune-confirm) — bản ghim bị bỏ
  qua.
- Dấu nhất quán: mọi dấu sequence dưới `next_sequence`, mốc
  dấu trong đời đầu sổ, dấu mang id thao tác cuối chỉ khi
  kind `complete`, dấu khớp exact hàng chờ prune còn giữ
  cùng sequence khi hàng đó còn theo dõi, mọi hàng chờ
  prune có dấu exact, dấu cùng `operation_id` cùng mốc dấu.
- Khả thi thao tác cuối theo kind (kiểm dấu vết thao tác
  **cuối** tại commit; dấu vết trung gian do bước đầu sổ kế
  tiếp kiểm, VB-B2): `create` không hàng con; `configure`
  `enabled`; `disable` `disabled` không hàng đang ghi;
  `start` hàng đang ghi exact + mạng khớp cấu hình;
  `complete` hàng hoàn tất exact + tập dấu mang id thao tác
  là các hàng chờ prune đánh dấu tại mốc sự kiện dưới
  sequence hoàn tất, số hoàn tất thuộc [2, 5] khi tập dấu
  không rỗng (đúng sàn retention chính sách đã dùng), không
  hoàn tất nào dưới sequence dấu lớn nhất ngoài hàng ghim;
  `fail`/`abort` hàng thất bại exact; `confirm_cleanup`
  hàng đích vắng cả sequence lẫn định danh + điều kiện
  watermark/dấu/chờ prune trẻ hơn như dấu vết VB-B2;
  `begin_restore` pin exact + đích hoàn tất format ≤ trần
  ứng dụng; kết thúc/observe đích hoàn tất + không pin.
- Sàn `generation` công thức nguyên exact của
  `recorded_floor`: 1 genesis + 1 nếu đã cấu hình +
  sequence đã cấp (`next_sequence - 1`) + hàng còn giữ đã
  kết thúc (present − writing) + 2 × sequence mất tích
  (đã cấp − present), cộng chu kỳ tắt/bật lại suy từ hàng
  `cancelled_by_disable` và trạng thái (disabled: cancelled
  − 1 khi có cancelled, +1 khi không cancelled và không mất
  tích; enabled: + cancelled), cộng một khi thao tác cuối
  `disable` không hủy hàng còn giữ nào và chưa được tính,
  cộng một cho `configure` ghi `no_change`, cộng chu kỳ
  khôi phục suy từ pin/hàng hoàn tất bị ghim-bỏ-qua/thao tác
  cuối kết thúc khôi phục (pin + skipped khác bản: 3; pin:
  1; skipped + finish khác bản: 4; skipped hoặc finish: 2;
  không: 0). `generation` dưới sàn bị chặn.
- Snapshot hàng đầu sổ có kind khác `create` đòi mục
  `account_operation_ledger_entries` tồn tại tại commit
  khớp `(account_id, operation_id)` — genesis bỏ qua, không
  so fingerprint/family/kind/outcome của mục sổ. Snapshot
  hàng con không đòi mục sổ (snapshot đầu sổ của cùng
  bundle đòi).

Cấm ép constraint trigger `IMMEDIATE` rồi sửa hàng con cùng
giao dịch: mỗi snapshot xét khi trigger chạy, sửa sau đó chỉ
xét lại ở lần ghi đầu sổ/con tiếp theo. Validator + guard +
ma trận CHECK cùng gương trạng thái đã commit; lịch sử
chuyển do guard bảo đảm lúc ghi, validator không quét lại.

### VB-B6 — Quy ước slice và checker

`check_static.py` có inventory/hash/marker/fixture riêng cho
0016: inventory bảng/cột/constraint/index/function/trigger
exact (31/11/5 cột), hash chuẩn hoá đóng băng từng đối tượng
+ toàn file, marker VB-B1..VB-B6 đúng một lần trong header,
marker ngữ nghĩa + biên số exact (2592000 ×1, trần
generation/next sequence/format, cửa sổ đồng hồ 6 điểm, nil
UUID ×14, giây nguyên ×9), gồm marker genesis/CAS/đích bất
biến/no-change/mạng start/trần theo dõi/format không tụt/
chờ prune cũ nhất/watermark exact/pin sinh-gỡ, marker dấu
vết thao tác trước từng kind (thứ tự share-lock snapshot rồi
dấu, cổng fail, create rỗng, disable không đang ghi, start
thiết bị, complete retention + dấu xấu, confirm dấu) và
assertion guard đầu sổ chỉ đọc `accounts` lúc genesis +
snapshot/dấu dấu vết và pre-state, guard con chỉ đọc đầu sổ
(dấu thêm hàng snapshot), cấm ALTER/DEFAULT/EXECUTE động/
SECURITY DEFINER/CASCADE/early RETURN ngoài return DELETE
snapshot đóng băng/`OR TRUE`, quét từ cấm + mảnh identifier
secret/plaintext/token/email/name/filename/push/public/
attestation/assertion/digest/password/PII/path/grant/wipe/
evidence/otp/manifest/address/provider/content/payload/
credential/session/cookie/seed/mnemonic/auth/bearer/jwt/
salt/nonce/endpoint/url/phone/location/private/label/
material/blob/key_material/master_key/wrapped_key/
private_key/api_key trên code đã strip literal (`name` chỉ
`tg_table_name`, `path` chỉ `search_path`, mảnh trần
`key`/`ciphertext` không quét vì trục loại khóa/kích thước
hợp lệ), fixture đột biến đại diện gồm genesis sai trục
đại diện, literal
`unknown` enum đại diện, no-change ngoài configure, pin
relation đảo, CAS +2/tái dùng
id/mốc lùi, đích đổi sau snapshot, chuyển đại diện nới pha
nguồn/biên (phantom complete, chờ prune trẻ, watermark
lệch, pin đang giữ, format trên trần, pin hết hạn, observe
sớm), dấu vết thao tác trước kind đại diện đảo cổng/thứ tự
khóa/pha, ghi con sai kind/pha/trục/nới cửa sổ INSERT và
UPDATE snapshot, dấu sai thao tác/sequence/sửa dấu,
validator bỏ mục sổ/đòi sổ genesis, trần
hoàn tất/theo dõi/đang ghi nới, entry tại watermark, format
tụt, pin trên chờ prune, dấu lệch/thiếu, tập prune lệch,
retention/sàn generation hạng đại diện hạ, DELETE đầu
sổ/dấu, cột cấm mảnh đại diện (kể cả provider_endpoint/
destination_url/content_payload/session_cookie/
mnemonic_seed/key_material/master_key), DEFAULT, ALTER,
SECURITY DEFINER, EXECUTE động, CASCADE, quoted lẫn
hoa/thường, khoảng trắng lạ, ký tự Kelvin, bọc nested block
comment, và chấp nhận từ cấm trong comment ngoài
dollar-quote + reformat thuần túy; 122 fixture
là đại diện, không phủ mọi trục, literal `unknown` từng
enum hay sàn từng hạng — phần văn bản còn lại dựa hash
chuẩn hoá đóng băng từng đối tượng + toàn file ở trên.

## Nghĩa vụ tầng gọi

- **Thẩm quyền + bằng chứng**: ảnh chụp thẩm quyền độc lập
  (Active/Inactive theo đường, máy chính/thiết bị đích tin
  cậy, hạn chế chờ đổi email), grant §4.4 `DisableBackup`
  exact, khẳng định hoàn tất/dọn dẹp/khóa khôi phục đã xác
  minh server với cửa sổ ≤ 300 giây chứa `now` và không
  trước mốc sự kiện cuối — toàn bộ phía tầng gọi; DB chỉ ghi
  thiết bị/phương thức/loại khóa của fingerprint, không lưu
  cửa sổ bằng chứng (fingerprint domain cũng không mang cửa
  sổ). Mint khẳng định sai là bản hoàn tất/khôi phục giả:
  domain và DB chỉ kiểm gắn kết/pha/biên.
- **Chính sách hiện hành**: sàn retention 2..5, trần theo
  dõi sàn+1..6, TTL pin 1..2592000, trần cửa sổ khẳng định
  1..300 do tầng gọi truyền và enforce tại thao tác mới;
  DB chỉ bắt biên cần suy từ trần ratify (hoàn tất ≤ 5,
  theo dõi ≤ 6, start dưới 6 hoặc hình dạng thoát, complete
  có dấu để lại hoàn tất [2, 5], finish pin dưới 2592000
  giây, observe ít nhất một giây) nên lịch sử dưới chính
  sách đã nâng/hạ vẫn dựng lại được.
- **Hiệu ứng đúng một lần đúng thứ tự**: audit 0004 theo
  kind thao tác actor/chủ thể/mốc nguồn, thông báo chủ,
  hủy lịch tự động khi disable, nghĩa vụ dọn bản
  dở/thất bại và xóa bản prune theo sequence tăng, khôi
  phục đã xác minh không phải bằng chứng chuyển máy chính
  (thiết bị phụ không promote riêng qua sổ thiết bị thì xóa
  bản khôi phục thử) — tầng gọi thực thi cùng giao dịch/CAS
  `generation`.
- **Khử trùng vĩnh viễn A-B-A**: sổ thao tác tài khoản họ
  sao lưu tra trước thao tác, ghi sau kết cục trong cùng
  giao dịch; không tái dùng UUID giữa các không gian định
  danh thao tác cùng tài khoản; observe `NoChange` không ghi
  không tiêu hao định danh trong aggregate nhưng UUID đã
  trình không tái dùng cho kind khác.
- **Đích sao lưu**: định danh mờ + loại đóng phía server;
  email/tên tài khoản provider/đường dẫn/token đích không
  bao giờ vào schema này, disposition đóng tài khoản khai
  tường minh ở 0015 không suy từ loại đích (iCloud chỉ
  thiết bị).
- **Lỗi ngoài + rate limit**: một mã generic duy nhất
  `vault.backup_not_available` cho mọi lý do, redact
  SQLSTATE/constraint/DETAIL/định danh khỏi API/log, không
  lộ tài khoản/đích/snapshot/trạng thái có tồn tại; endpoint
  cấu hình/tắt/khôi phục rate-limit phía tầng gọi.
- **Job nền**: lịch sao lưu tự động theo khoảng tầng gọi,
  gọi observe time khi pin hết TTL, nộp khẳng định dọn dẹp
  khi đích xác nhận xóa thật (đường hệ thống nội bộ, cấm
  endpoint người dùng cho fail/complete/confirm cleanup).

## Bảo mật và riêng tư

Schema không chứa secret, plaintext, token, credential,
session/cookie, seed/mnemonic, vật liệu khóa, địa chỉ, tên
tài khoản provider, endpoint/url, tên tệp, đường dẫn,
manifest, digest hay nội dung két: đích/thiết bị/snapshot
là UUID mờ, `ciphertext_bytes` chỉ kích thước, mọi trục còn
lại là tập đóng hoặc mốc/sequence. Lỗi guard generic không
detail; vi
phạm unique/FK/CHECK là lỗi PostgreSQL riêng tầng gọi phải
map mã generic + redact. Guard không chống role quyền
cao/tắt trigger — role/grant/RLS là slice sau. Dấu prune
lịch sử giữ định danh snapshot/sequence/mốc đánh dấu vô hạn
theo thiết kế insert-only; purge dấu là quyết định retention
sau (Residual).

## Phương án khác

- **Một bảng JSONB snapshot**: loại — mất PK/unique từng
  snapshot, ma trận trạng thái từng hàng và chuyển trạng
  thái đóng theo đích không thực thi được trong DB.
- **Cột `state_kind` trên snapshot**: loại — suy exact từ
  mẫu null của chính các trục trạng thái, nhân đôi mời lệch
  và vượt ngân sách 11 cột của brief.
- **Dấu prune chỉ cho thao tác cuối, xóa khi thao tác kế
  tiếp ghi**: loại — mất phân biệt bản chờ prune đã
  confirm-delete với bản thất bại đã dọn, tập prune lịch sử
  không kiểm được, và DELETE dấu mở đường viết lại lịch sử.
- **Cột policy snapshot trên đầu sổ**: loại — chính sách
  hiện hành đổi phía server không phán lịch sử (§14.2), lưu
  snapshot mời validator phán sai bản ghi thật dưới chính
  sách mới; chỉ biên ratify vào DB.
- **Validator chỉ trên đầu sổ**: loại — ghi con độc lập
  (đánh dấu prune, xóa snapshot) phải xét lại tập tại
  commit của chính giao dịch đó.

## Ánh xạ còn lại → phần sau

| Aggregate còn lại | Ghi chú |
| --- | --- |
| Vòng đời space (`lifecycle`) | Xóa/chuyển chủ space, hạn chế chờ đổi email, bằng chứng provider |
| Vé truy cập / lease nâng cao | Sau vòng đời space |
| Registry danh tính email | Đặt chỗ/giải phóng danh tính, liên hệ giữ lại của tác vụ xóa |
| Role/grant/RLS + runner | Khi G1 có DB thật dùng-một-lần |

## Kế hoạch chia việc

Slice này là một phần schema duy nhất qua vòng vai Tech Lead
→ Dev → Reviewer → Security Bug Hunter → Tester → refactor,
commit sau khi vòng vai xong; không áp DB thật, không tick
gate. Phần tiếp theo theo thứ tự phụ thuộc aggregate (vòng
đời space hoặc vé truy cập) do Tech Lead chốt brief riêng.

## Kiểm thử

- `python3 backend/db/check_static.py`: slice 0016 có 216
  kiểm tra tĩnh và 122 fixture đột biến (số thật lúc viết
  note; README ghi cùng số). Checker chỉ đọc SQL như text —
  không parse, không áp dụng PostgreSQL.
- Test domain `vault_backup` chạy độc lập để xác nhận hành
  vi domain slice ánh xạ không đổi (slice không sửa domain).
- `git diff --check` + quét secret trên diff trước khi báo
  cáo.
- Chưa kiểm: parse/áp dụng PostgreSQL 17 thật, tích hợp
  CAS/đua unique/trigger/deadlock, EXPLAIN index — chờ môi
  trường DB dùng-một-lần ở G1 dữ liệu giả.

## Residual

- Thẩm quyền, grant/khẳng định đã xác minh, cửa sổ bằng
  chứng 300 giây và chính sách hiện hành (sàn retention,
  trần theo dõi, TTL pin) là bất biến tầng gọi; DB chỉ bắt
  biên cần từ trần ratify, nên một chuyển đúng hình dạng
  nhưng sai chính sách hiện hành (vd start tại trần theo dõi
  chính sách thấp hơn 6 ngoài hình dạng thoát, prune xuống
  sàn khác sàn hiện hành trong [2, 5], finish pin đã quá
  TTL hiện hành nhưng dưới 2592000 giây, observe pin chưa
  quá TTL hiện hành nhưng đã trôi ≥ 1 giây) vẫn commit được
  nếu tầng gọi trình — domain là cổng chính sách, DB là
  gương hình dạng/lịch sử.
- Guard con không phân biệt bundle gốc với giao dịch con
  riêng trong cửa sổ đồng hồ: sau khi `complete` commit,
  giao dịch con riêng trong cửa sổ vẫn mở rộng được tập
  prune xuống sàn complete ≥ 2 (UPDATE snapshot complete cũ
  nhất kế tiếp thành chờ prune + INSERT dấu mang
  `operation_id` đầu sổ) mà không tăng `generation`, không
  thêm mục sổ thao tác và không sinh bản ghi hiệu ứng/audit:
  bản chờ prune đó mất quyền khôi phục và nghĩa vụ xóa bản ở
  đích phát sinh không audit; tầng gọi chịu trách nhiệm
  không trình giao dịch con ngoài bundle (như residual
  0015).
- Hiệu ứng đúng một lần đúng thứ tự (audit 0004, thông báo,
  hủy lịch, dọn/xóa ở đích, khôi phục đã xác minh) và khử
  trùng A-B-A thuộc tầng gọi; validator chỉ đòi mục sổ thao
  tác tồn tại cho kind khác `create`, không so
  fingerprint/family/kind/outcome.
- Đích sao lưu là định danh mờ không FK: DB không chứng
  minh đích thuộc tài khoản/provider nào, ciphertext thật ở
  đích, hay format thật của bản hoàn tất; khẳng định server
  là bằng chứng duy nhất, mint sai là bản giả (G2).
- Dấu prune insert-only tích lũy vô hạn theo sequence đã
  đánh dấu; purge/retention dấu + hàng đầu sổ sau đóng tài
  khoản chờ Smith/pháp lý. Không index worker cho job sao
  lưu tới hạn/dọn dẹp; chi phí validator (quét snapshot/dấu
  mỗi snapshot, cặp entry tối đa 6 hàng) và tranh chấp khóa
  lớp 5 sau kết nối cloud chưa đo.
- Backfill hàng genesis cho tài khoản có trước 0016 chưa
  thiết kế; trần `generation` 1000000000 là nháp dùng chung
  các slice. Chưa parse/EXPLAIN chờ PostgreSQL 17 thật G1
  dữ liệu giả.
