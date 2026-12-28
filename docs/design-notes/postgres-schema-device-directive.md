# Design note: PostgreSQL schema sổ chỉ thị thiết bị (slice 0003)

- **Issue/Epic:** DuetVault backend persistence, slice sổ chỉ thị
  thiết bị (`device_directive`)
- **Tác giả:** Dev (phần schema device directive)
- **Người duyệt:** Tech Lead (đã duyệt thu hẹp slice này đúng cụm
  sổ chỉ thị thiết bị); Reviewer / Security Bug Hunter / Tester
  duyệt tiếp trong vòng vai
- **Trạng thái:** Nháp
- **Liên quan:** design note slice 0001
  (`postgres-schema-foundation.md`, giao thức CAS/giao dịch/thứ
  tự khóa và quy ước schema dùng lại), design note slice 0002
  (`postgres-schema-device-registry.md`, bảng thiết bị đích),
  domain `device_directive` (`DeviceDirectiveLedgerRecord`,
  `DeviceDirectiveEntryRecord`, `DeviceDirectivePolicy`),
  `cto_policy` (`DEVICE_DIRECTIVE_MAX_ENTRIES = 50000`,
  `SYSTEM_EVIDENCE_WINDOW_SECS = 900`)

> **Giới hạn bằng chứng.** Đây là nháp thiết kế kèm một file SQL
> nháp (`backend/db/migrations/0003_device_directive.sql`). Chưa
> có DB thật, chưa chạy container, SQL chưa được PostgreSQL
> parse hay áp dụng, và tài liệu này **không phải bằng chứng
> G0/G1**, không tick gate nào. Mọi khẳng định "DB bảo đảm X"
> dưới đây nghĩa là "schema nháp được viết để bảo đảm X khi
> được áp dụng đúng sau slice 0001 và 0002", chưa được chứng
> minh trên PostgreSQL 17 thật.

## Vấn đề

Năm họ aggregate nguồn đã phát hiệu ứng máy-phải-thực-thi-lần-
kết-nối-kế-tiếp đúng một lần — xóa két khi thu hồi/hạ vai máy
chính (`device_registry`), xóa két máy đích đã nhận két rồi bị
thu hồi (`vault_transfer`), xóa cache space theo vòng đời
(`lifecycle`) và khi tắt bộ đệm (`space_config`), xóa cache tệp
khi xóa tệp (`item_deletion`) — nhưng chưa nơi nào sở hữu vòng
đời ghi/giao/xác nhận (ack)/dọn của các chỉ thị đó. Domain
`device_directive` đã chốt aggregate sổ chỉ thị: một sổ cho
đúng một tài khoản, mỗi mục cho đúng một thiết bị đích chốt tại
thời điểm sự kiện, gộp trùng khi còn `Pending`, trần mục
không-phải-wipe với wipe miễn trần, giao lúc kết nối
at-least-once, ack chỉ từ `Delivered`, purge chỉ mục đã ack quá
retention, sổ không pha đóng kể cả sau đóng tài khoản/thu hồi
thiết bị. Domain thuần không thực thi được tính nguyên tử, trần
hay khử trùng dưới ghi đồng thời; slice này ánh xạ đúng
aggregate đó, không hơn: không thông báo cho người dùng, không
push token/provider, không vật liệu xác thực kết nối/ack (G2),
không hàng đợi/worker, không nội dung hiển thị.

## Đề xuất

### Phạm vi slice

Hai bảng mới trong schema `app`, **không ALTER nào** (không chạm
bảng của slice 0001/0002), một file SQL thuần PostgreSQL 17,
`BEGIN … COMMIT`, không role/grant/runner/dependency, áp dụng
chỉ sau slice 0001 và 0002 (cần `app.accounts`, `app.spaces`,
`app.account_devices` và `app.guard_fail`):

| Đối tượng | Vai trò trong slice |
| --- | --- |
| `account_device_directive_ledgers` | Đầu sổ, một hàng mỗi tài khoản: `account_id` PK + FK tới `accounts`, chính sách bất biến (`max_tracked_entries` 1..50000, `terminal_retention_seconds > 0` không trần/không default, `max_assertion_window_seconds` 1..900), `generation` 1..1000000000, `created_at`, `last_event_at >= created_at`, **không** `updated_at`, `last_sequence` 0..1000000000, `purged_count` 0..`last_sequence`, và trục thao tác cuối chỉ-dùng-trong-DB (dưới). |
| `account_device_directive_entries` | Một hàng cho mỗi chỉ thị đã ghi: PK (`account_id`, `sequence` 1..1000000000), UNIQUE (`account_id`, `directive_id`), FK `account_id` tới đầu sổ, FK composite (`account_id`, `device_id`) → `account_devices` RESTRICT (không đòi thiết bị còn `active`), kind/phạm vi/nguồn/nguyên nhân đóng theo ma trận domain, `enqueued_at` bất biến, trạng thái `pending`/`delivered`/`acknowledged` với số lần giao, các mốc giao/ack và dấu generation giao chỉ-dùng-trong-DB (`last_delivered_generation`, dưới) nhất quán. |

Phạm vi là chính hai trục `space_id`/`item_id`, không cột
`scope_kind`: wipe cả hai null, clear-space có space/item null,
clear-item cả hai có. `space_id` có FK tới `spaces` RESTRICT
kèm index partial `WHERE space_id IS NOT NULL`; `item_id` chưa
có FK vì chưa có bảng mục trong các slice đã duyệt, chỉ bị
CHECK khác nil uuid và khác mọi định danh sự kiện. FK composite
thiết bị chứng minh thiết bị thuộc đúng tài khoản sổ, không
chứng minh còn `active` — thiết bị đã thu hồi chính là đích
phải nhận chỉ thị, và giao chỉ thị không cấp phiên/nội dung.

### Ma trận kind/nguồn/nguyên nhân/phạm vi đóng

Một CHECK (`ck_account_device_directive_entries_axes_matrix`)
khóa exact ma trận `axes_matrix_valid` của domain, cộng CHECK
phạm vi riêng cùng hình dạng; ngoài bảng là từ chối ở cả ghi
lẫn dựng lại:

- `wipe_vault` (không space/item): nguồn `device_registry`,
  nguyên nhân `primary_revoked` hoặc `former_primary_demoted`;
  nguồn `vault_transfer`, nguyên nhân
  `received_vault_destination_revoked`, `received_vault_transfer_cancelled`,
  `received_vault_transfer_expired` (migration 0046). New transfer wipes
  require the exact destination, verified receipt and same transaction as
  terminal transition; registry pointer must not be the destination.
- `clear_space_cache` (một space): nguồn `space_config`,
  nguyên nhân `cache_disabled`; nguồn `lifecycle`, đúng 12 mã
  `lifecycle_*` của các kind vòng đời thật sự phát hiệu ứng xóa
  cache (`lifecycle_delete_requested`,
  `lifecycle_account_closed_deleting_space`,
  `lifecycle_space_recovered`,
  `lifecycle_provider_deletion_started`,
  `lifecycle_transfer_timed_out`, `lifecycle_space_deleted`,
  `lifecycle_transfer_committed`,
  `lifecycle_account_closure_transfer_started`,
  `lifecycle_space_expired_access_ceased`,
  `lifecycle_security_lock_set`, `lifecycle_cloud_lock_set`,
  `lifecycle_member_departed`).
- `clear_item_cache` (một tệp trong một space): nguồn
  `item_deletion`, nguyên nhân `deletion_requested`.

Mặc định không ghi: mọi hiệu ứng khác (`Notify*`,
`NotifyMemberBeforeNextView`, `Invalidate*`, `Revoke*`,
`RotateEpoch`, `DeletePushTokens`…) trình vào sổ này là ngoài
ma trận. Hai hiệu ứng nguồn trần của lifecycle/space_config
không mang đích: tài khoản/thiết bị đích do khẳng định ghi của
tầng gọi chốt tại thời điểm sự kiện, từng thiết bị tường minh,
không suy đích lúc giao từ vai trò hiện tại, không một mục gộp
"mọi thiết bị", không fan-out ẩn trong DB hay domain.

`source_operation_uuid` khác nil, khác `directive_id` và khác
mọi định danh sự kiện (account/device/space/item) ngay trong
CHECK; `directive_id` cũng khác mọi định danh sự kiện đó. Trục
trạng thái giao đóng trong CHECK
(`ck_account_device_directive_entries_delivery`), gồm dấu
generation giao DB-only `last_delivered_generation` (`bigint`,
không thuộc domain entry record, không lộ API, rehydrate bỏ
qua): `pending` thì `delivered_count = 0`, mốc giao, dấu
generation và mốc ack đều null; `delivered`/`acknowledged`
thì `delivered_count >= 1`, `last_delivered_at` có mặt và
`>= enqueued_at`, dấu generation có mặt (`IS NOT NULL` tường
minh — so sánh trần trên NULL cho NULL mà CHECK chỉ fail khi
FALSE) và trong 2..1000000000 (bundle deliver không bao giờ
là generation genesis 1); `acknowledged` thêm
`acknowledged_at >= last_delivered_at` và giữ nguyên dấu, hai
trạng thái kia cấm mốc ack.

### Trục thao tác cuối + dấu generation giao chỉ-dùng-trong-DB

Đầu sổ mang trục thao tác cuối `last_operation_kind` ∈
{`record`, `deliver`, `acknowledge`, `purge`} (null khi
genesis), `last_operation_recorded_at`,
`last_operation_device_id`, `last_operation_directive_id`,
`last_operation_purged_count`,
`last_operation_delivered_total` (`bigint`). Đây là **trục
DB-only để khớp
bundle ghi** (đầu sổ trước, mục sau): nó **không thuộc domain
record** (`DeviceDirectiveLedgerRecord` không có các trường
này) và **không được lộ ra API** dưới bất kỳ dạng nào; rehydrate
bỏ qua chúng, tầng gọi không đọc chúng làm trạng thái nghiệp
vụ. Một CHECK ma trận đóng
(`ck_account_device_directive_ledgers_operation_matrix`) khóa
nullability theo từng kind, `IS NOT NULL` tường minh ở mọi trục
bắt buộc (so sánh trần trên NULL cho NULL, mà CHECK chỉ fail
khi biểu thức FALSE — thiếu `IS NOT NULL` thì trục thiếu lọt
qua):

- **Genesis** (chưa thao tác): `generation = 1`,
  `last_sequence = 0`, `purged_count = 0`,
  `last_event_at = created_at`, mọi trục thao tác cuối null.
- **Mọi thao tác đã ghi:** `generation >= 2`,
  `last_operation_recorded_at` NOT NULL và bằng
  `last_event_at`.
- **Record:** device + directive NOT NULL, purged +
  delivered-total null, `last_sequence >= 1`.
- **Deliver:** device NOT NULL, directive + purged null,
  delivered-total NOT NULL và `>= 1`.
- **Acknowledge:** device + directive NOT NULL, purged +
  delivered-total null.
- **Purge:** device null, **directive null** — purge ghi đè trục
  directive thành null, không để định danh chỉ thị cũ sót lại
  trên đầu sổ — purged NOT NULL, `>= 1` và không vượt
  `purged_count` tổng, delivered-total null.

Trục `last_operation_delivered_total` khóa **tổng
`delivered_count` của các mục chưa ack của thiết bị đích sau
bundle deliver** (không gồm mục đã ack, không phải tổng tích
lũy lịch sử), và ba điểm khóa cùng một equality exact (DD-B1
tiền điều kiện + bundle trước, DD-B5 validator, dưới); mọi
tổng tính bằng `numeric` (`sum(delivered_count::numeric)`)
nên không tràn bất kể bộ đếm lớn tới đâu, và trục `bigint`
không bằng được kỳ vọng vượt `bigint` thì fail-closed. Nhưng
**tổng một mình bù trừ được**: cập nhật mục A hai lần
(`delivered_count` +2 trong một bundle) đồng thời bỏ qua mục
B khi giao lại cùng giây (mốc giao cuối của B đã bằng mốc ghi
nên trạng thái + mốc trông như đã giao, B +0) thì tổng vẫn
bằng exact kỳ vọng — trạng thái + mốc + tổng đều không thấy.
Cơ chế không bù trừ là dấu generation trên từng mục: guard
deliver bắt dấu cũ khác `generation` đầu sổ của bundle hiện
tại và ghi dấu mới bằng đúng generation đó, nên lần cập nhật
thứ hai của A bị từ chối ngay tại guard từng hàng (dấu của A
đã bằng generation bundle); validator DD-B5 và bundle-trước
DD-B1 bắt **mọi** mục chưa ack của thiết bị mang đúng dấu
generation đầu sổ của bundle deliver đó, nên B bị bỏ qua giữ
dấu cũ (hoặc null nếu còn `pending`) và bị từ chối bất kể
tổng cân bằng ra sao. Ack giữ nguyên dấu; record/genesis
dấu null (genesis không có mục). Tổng exact giữ nguyên vai
trò khóa phụ: bỏ cập nhật thuần túy làm tổng thiếu, và mục
đã mang sẵn dấu bundle mà bị bỏ qua cũng làm tổng thiếu vì
mọi mục còn lại tối đa +1 dưới guard dấu.

### Unique trọng tài và index

- `uq_..._source_tuple`: UNIQUE `NULLS NOT DISTINCT` trên
  (`account_id`, `source`, `source_operation_uuid`,
  `device_id`, `kind`, `space_id`, `item_id`) — một hiệu ứng
  nguồn đã tiêu thụ ghi tối đa một lần cho mỗi trục đích, kể cả
  phát lại sau giao/ack; `NULLS NOT DISTINCT` để trục phạm vi
  null của wipe không thành đường phát lại qua NULL.
- `uq_..._pending_axis`: UNIQUE partial `NULLS NOT DISTINCT`
  trên (`account_id`, `device_id`, `kind`, `space_id`,
  `item_id`) `WHERE state = 'pending'` — tối đa một mục
  `pending` mỗi trục gộp trùng.
- `ix_..._delivery` (`account_id`, `device_id`, `sequence`)
  `WHERE state <> 'acknowledged'` cho quét giao lúc kết nối;
  `ix_..._purge` (`account_id`, `acknowledged_at`)
  `WHERE state = 'acknowledged'` cho quét purge;
  `ix_..._space` partial trên `space_id` cho FK space;
  `ix_..._device` (`account_id`, `device_id`) cho FK composite
  thiết bị trên mọi trạng thái kể cả lịch sử đã ack.

Unique là trọng tài cuối chống hai giao dịch đồng thời; xung
đột là từ chối generic, **không `ON CONFLICT`** ở bất cứ đâu
(upsert nuốt mất phân biệt ghi mới/gộp trùng/xung đột), tầng
gọi rollback và phân loại lại ở giao dịch mới.

### Quy ước dùng lại từ slice 0001/0002

Không đổi quy ước nào: uuid do tầng gọi sinh bằng CSPRNG và
truyền tường minh, không default, mọi cột uuid CHECK khác nil
uuid; `generation` `bigint` 1..1000000000, CAS đúng một bước;
mốc `timestamptz` giờ server, tầng gọi cắt về giây nguyên trước
khi ghi; enum `text` + CHECK tập đóng; mọi FK
`ON DELETE RESTRICT ON UPDATE NO ACTION`, cấm CASCADE; tên
snake_case, constraint/index/trigger tiền tố
`pk_`/`uq_`/`ck_`/`fk_`/`ix_`/`trg_`; lỗi guard một thông điệp
generic qua `app.guard_fail`, không giá trị hàng, không
`DETAIL`; mọi function ghim `search_path = ''`, không
`SECURITY DEFINER`; không role/grant/runner.

**Cấm cột nhạy cảm:** slice không có cột
secret/plaintext/token/email/name/filename/push/public/
attestation/assertion/digest. Chỉ định danh, mã
kind/nguồn/nguyên nhân/trạng thái đóng, bộ đếm và mốc thời
gian. Từ wipe chỉ xuất hiện trong string literal của kind
(`'wipe_vault'`), checker quét cấm trên code đã strip
comment/string đúng danh sách `FORBIDDEN_WORDS_0003`. Thêm một
cột như vậy là fail tới khi được duyệt tường minh. Chính sách
`max_assertion_window_seconds` chỉ lưu trần cửa sổ khẳng định;
DB không lưu và không kiểm khẳng định kết nối/ack/purge nào —
xác thực thiết bị và ký ack thuộc G2, tầng gọi kiểm cửa sổ
`observed_at <= now < valid_until` và độ dài không vượt trần
này trước khi ghi.

## Guard trong DB (DD-B1..DD-B6)

CAS ở tầng gọi không đủ nếu một đường ghi lỗi/độc hại bỏ qua nó,
nên schema nháp tự thực thi các bất biến sau bằng trigger (chưa
parser-verified, xem giới hạn bằng chứng). Thứ tự ghi trong một
giao dịch thao tác là **đầu sổ trước, mục sau** (giao thức
dưới) và guard dựa vào thứ tự đó: guard đầu sổ kiểm bundle
thao tác trước + trạng thái mục trước thao tác, guard mục khớp
mỗi lần ghi mục với thao tác cuối vừa ghi trên đầu sổ.

- **DD-B1 đầu sổ genesis/CAS/delta/bundle trước:** INSERT chỉ
  genesis (`generation = 1`, `last_sequence = 0`,
  `purged_count = 0`, trục thao tác null,
  `last_event_at = created_at`, mốc tạo trong cửa sổ đồng hồ
  DD-B6 và bằng đúng `accounts.created_at` — một mốc genesis
  duy nhất của bundle tạo tài khoản, nên late-genesis cho tài
  khoản tạo ngoài cửa sổ không backdate hay fresh-date được;
  backfill phải thay guard trong slice riêng). UPDATE bắt
  buộc: `account_id`/chính sách/`created_at` bất biến (đổi
  chính sách là di trú tường minh từng sổ, không sửa lén cùng
  CAS), `generation = cũ + 1` đúng một bước, kind NOT NULL,
  `last_event_at` đơn điệu không lùi và bằng mốc ghi thao tác
  trong cửa sổ đồng hồ, delta exact theo kind — record cấp
  đúng một sequence mới (`last_sequence + 1`, purged không
  đổi), deliver/acknowledge không cấp sequence và không đổi
  purged, purge không cấp sequence và `purged_count` tăng đúng
  `last_operation_purged_count`. Guard còn bắt **bundle thao
  tác trước hoàn chỉnh** trước khi ghi thao tác kế: số mục
  hiện có + `purged_count` cũ bằng `last_sequence` cũ (thiếu
  mục đã ghi hay thiếu/thừa xóa purge đều vỡ phương trình), và
  phản ánh exact theo kind cũ — genesis là tập mục rỗng;
  record là mục directive/device/sequence đúng, còn `pending`
  (dấu generation null theo CHECK), `enqueued_at` bằng mốc
  ghi; deliver là mọi mục chưa ack của thiết bị đã
  `delivered` tại mốc ghi **và mang dấu generation bằng đúng
  `generation` đầu sổ cũ** (generation của bundle deliver
  trước), ít nhất một mục như vậy, và `sum(delivered_count)`
  của các mục chưa ack đó bằng exact
  `last_operation_delivered_total` cũ — dấu là nửa không bù
  trừ (mục bị bỏ qua khi giao lại cùng giây giữ dấu cũ nên vỡ
  kiểm dấu trước khi thao tác kế được ghi, kể cả khi một mục
  khác cập nhật hai lần làm tổng vẫn cân; lần cập nhật thứ
  hai đó tự nó đã bị guard DD-B3 chặn), tổng exact là khóa
  phụ; acknowledge là mục đúng
  directive/device đã
  `acknowledged` tại mốc ghi; purge là không mục đã ack đủ
  điều kiện retention tại mốc ghi còn sót. Validator deferred
  chỉ thấy thao tác cuối, nên thiếu lớp này một giao dịch
  nhiều thao tác có thể ghi thao tác lên đầu sổ, bỏ qua ghi
  mục, ghi tiếp một thao tác bundle hoàn chỉnh rồi commit với
  thao tác trước thành phantom trong khi hiệu ứng nguồn của nó
  đã đứng. Cuối cùng guard kiểm tiền điều kiện thao tác mới,
  đọc trạng thái mục trước mọi ghi mục của bundle dưới khóa
  hàng đầu sổ (tuần tự hóa writer của tài khoản): deliver đòi
  ít nhất một mục chưa ack của thiết bị (rỗng là `NoChange`
  không ghi) và trục `last_operation_delivered_total` trình
  vào bằng exact kỳ vọng guard tự tính —
  `sum(delivered_count) + count(*)` trên các mục chưa ack của
  thiết bị trước bundle, bằng `numeric` tránh tràn — tổng bị
  khóa exact tại đây, còn chống bù trừ hai-lần-cập-nhật/bỏ-qua
  là việc của guard dấu DD-B3 + kiểm dấu cuối bundle, không
  phải của tổng một mình; acknowledge đòi mục exact
  đang
  `delivered` đúng thiết bị (mục `pending` chưa từng thấy
  không ack được; ack lại exact mục đã ack là `AlreadyApplied`
  không ghi; ack sau purge không còn mục để đối chiếu, từ chối
  generic), purge đòi số mục đã ack đủ điều kiện tại mốc ghi
  bằng exact `last_operation_purged_count` (không mục đủ điều
  kiện là `NoChange` không ghi). Điều kiện retention so bằng
  giây epoch (`EXTRACT(EPOCH FROM (recorded - acknowledged_at))
  >= retention`) nên retention khổng lồ không tràn cộng
  interval; tràn là chưa đủ điều kiện, giữ lại fail-closed
  đúng domain. DELETE đầu sổ bị cấm tuyệt đối: sổ không pha
  đóng, không xóa kể cả sau đóng tài khoản.
- **DD-B2 INSERT mục:** mục sinh ra chỉ `pending`,
  `delivered_count = 0`, mốc giao, dấu generation và mốc ack
  đều null, `enqueued_at`
  trong cửa sổ đồng hồ; guard khóa đầu sổ `FOR UPDATE` (tuần
  tự hóa ghi đồng thời của một tài khoản trước khi đếm/kiểm)
  và bắt mục khớp record vừa ghi trên đầu sổ: đúng device,
  đúng directive, `enqueued_at` bằng mốc ghi, `sequence` bằng
  `last_sequence` đầu sổ vừa cấp. Chống tái dùng định danh
  trên các mục tracked: `directive_id` không trùng, không bằng
  `source_operation_uuid` của mục tracked nào và ngược lại;
  tuple nguồn đã tiêu thụ và trục gộp `pending` bị chặn ngay
  tại guard cho lỗi generic, unique index là trọng tài cuối.
  Ghi trùng trục `(device, kind, phạm vi)` khi mục cũ còn
  `pending` là `AlreadyPending` ở tầng gọi — không mục mới,
  không hiệu ứng, không tăng `generation`, `directive_id` đã
  trình bị cháy — và không bao giờ được tới INSERT này;
  `clear_item_cache` khi đã có `clear_space_cache` cùng thiết
  bị + space còn `pending` cũng `AlreadyPending` (phạm vi rộng
  bao phủ), guard chặn cứng chiều đó, chiều ngược lại ghi mục
  mới và mục item cũ ack riêng. Mục cũ đã `delivered` chưa ack
  thì ghi mới tạo mục riêng; mục đã ack không gộp. **Trần tức
  thời:** ghi mới không-phải-wipe khi số mục tracked
  không-phải-wipe đã đạt `max_tracked_entries` bị từ chối ngay
  dưới khóa đầu sổ (kết cục `LedgerFull` hủy giao dịch nguồn;
  giao/ack/purge vẫn được), không chỉ deferred — nếu chỉ
  deferred, một giao dịch có thể ghi vượt trần, cấp hiệu ứng
  nguồn, ack/purge về dưới trần rồi commit với lần ghi vượt
  trần đã đứng. **Wipe miễn trần và không tính vào trần:** chỉ
  thị an toàn không được kẹt sau spam chỉ thị cache, và gộp
  trùng giới hạn tối đa một wipe `pending` mỗi thiết bị. Không
  eviction khi đầy.
- **DD-B3 UPDATE mục:** mọi trục định danh/kind/phạm vi/nguồn/
  nguyên nhân/`enqueued_at` bất biến; chỉ hai chuyển trạng
  thái, mỗi cái khớp thao tác trên đầu sổ vừa ghi dưới khóa
  đầu sổ. Deliver: mục `pending`/`delivered` của đúng thiết bị
  → `delivered`, `delivered_count + 1` exact,
  `last_delivered_at` bằng mốc ghi trong cửa sổ đồng hồ, mốc
  ack vẫn null, và dấu generation chuyển thành đúng
  `generation` đầu sổ của bundle với dấu cũ bắt buộc khác
  generation đó (`OLD.last_delivered_generation IS NOT
  DISTINCT FROM head_generation` bị từ chối; dấu null của mục
  `pending` khác mọi generation) — sau lần cập nhật đầu dấu
  đã bằng generation bundle nên lần cập nhật thứ hai của cùng
  mục bị guard từng hàng từ chối ngay, không bù trừ được cho
  mục anh em bị bỏ qua trong tổng. Giao lại mục đã giao là
  at-least-once có chủ đích và đóng dấu lại theo generation
  bundle mới. Tính đầy đủ (giao **mọi** mục chưa ack của
  thiết bị trong bundle) do validator DD-B5 + bundle-trước
  DD-B1 chứng minh ở cuối bundle: mọi mục chưa ack của thiết
  bị mang đúng dấu generation bundle (mục bị bỏ qua giữ dấu
  cũ/null) cộng equality tổng `delivered_count` exact với
  trục delivered-total. Acknowledge: chỉ
  mục `delivered` exact directive + device → `acknowledged`,
  bộ đếm, mốc giao cuối và dấu generation không đổi,
  `acknowledged_at` bằng
  mốc ghi trong cửa sổ đồng hồ. `acknowledged` là terminal,
  không nhánh nào nhận nó làm trạng thái cũ; chưa ack thì
  không nơi nào được báo đã xóa két/cache — giao không phải
  bằng chứng thực thi.
- **DD-B4 DELETE mục:** chỉ mục `acknowledged` đã hết retention
  tại mốc ghi của thao tác `purge` vừa ghi trên đầu sổ, dưới
  khóa đầu sổ. Mọi DELETE khác bị cấm: mục `pending`/
  `delivered` không bao giờ purge bất kể tuổi — chỉ thị đang
  chờ không hết hạn, máy không kết nối lại thì chờ vĩnh viễn,
  không tự tuyên bố đã thực thi — kể cả sau đóng tài khoản/
  thu hồi thiết bị/space đã xóa; mục đã ack trong retention
  ở lại. Xóa thiếu bị phương trình đếm + validator bắt, xóa
  thừa bị guard này chặn.
- **DD-B5 validator deferred tại commit:** constraint trigger
  hoãn tới commit trên cả hai bảng (kể cả DELETE mục) bắt: số
  mục tracked + `purged_count` bằng `last_sequence` (khoảng
  trống sequence đúng bằng số mục đã purge), không sequence
  nào vượt `last_sequence`, mục không-phải-wipe không vượt
  trần chính sách (wipe ngoài trần hợp lệ), không hai mục
  `pending` trùng trục gộp, không mục item nào đứng sau mục
  space `pending` cùng thiết bị + space (mục item ghi trước
  mục space là lịch sử hợp lệ), mọi mốc mục nằm trong
  [`created_at`, `last_event_at`], `generation >=
  last_sequence + 1` (genesis cộng ít nhất một lần ghi cho mỗi
  sequence đã cấp), và thao tác cuối phản ánh đủ — genesis là
  tập rỗng/`generation` 1; record là mục `pending` exact tại
  sequence cuối; deliver là ít nhất một mục chưa ack của thiết
  bị, mọi mục chưa ack của thiết bị đều `delivered` tại mốc
  ghi, **mang dấu generation bằng đúng `generation` đầu sổ**
  và `sum(delivered_count)` của chúng bằng exact
  `last_operation_delivered_total` (`numeric`, không tràn) —
  kiểm dấu tại commit là nửa không bù trừ: bundle cập nhật
  một mục hai lần đồng thời bỏ qua mục khác khi giao lại cùng
  giây cân bằng được tổng và qua được kiểm trạng thái + mốc,
  nhưng mục bị bỏ qua giữ dấu cũ nên vỡ kiểm dấu (và lần cập
  nhật thứ hai đã bị guard DD-B3 chặn từ trước); tổng exact
  giữ làm khóa phụ. Validator còn bắt không dấu nào vượt
  `generation` đầu sổ (dấu chỉ tên một bundle deliver hiện tại
  hoặc quá khứ); acknowledge là mục
  exact đã ack tại mốc ghi; purge là
  không mục đã ack đủ điều kiện tại mốc ghi còn sót. Diễn đạt
  đúng về rehydrate: validator một mình **không** phải toàn bộ
  `DeviceDirectiveLedger::rehydrate` — lịch sử giao bất khả
  chéo mục cùng thiết bị, sàn `generation` mạnh hơn suy từ số
  ack/lần giao tối thiểu, và `last_event_at` bằng mốc mục lớn
  nhất khi chưa purge không được quét lại ở đây; hợp guard
  chuyển trạng thái DD-B2..DD-B4 + bundle-trước DD-B1 +
  validator + CHECK ma trận mới tương đương trạng thái đã
  commit qua đường ghi hợp lệ.
- **DD-B6 quy ước slice:** uuid không default/khác nil, FK
  RESTRICT cấm CASCADE, mốc sự kiện do tầng gọi cấp (tạo đầu
  sổ, ghi thao tác, enqueue, giao, ack — 5 điểm kiểm) nằm
  trong cửa sổ **[đồng hồ DB − 300 giây, đồng hồ DB + 60
  giây]** chống future-date/backdate qua mặt retention và trục
  mốc ghi; residual là chính cửa sổ 300 giây đó, giao dịch chờ
  khóa lâu hơn cửa sổ phải retry mốc tươi, các kết cục không
  ghi (`AlreadyPending`/`AlreadyApplied`/`NoChange`) không ghi
  nên không bị ảnh hưởng. Lỗi guard generic không `DETAIL`,
  function `search_path = ''`, không `SECURITY DEFINER`, không
  role/grant.

FK của slice chặt hơn domain ở hai chỗ, ghi rõ: domain không tự
kiểm tồn tại thiết bị/space (khẳng định ghi ràng buộc đích),
nhưng DB đòi mục thiết bị thuộc đúng tài khoản sổ và hàng
`spaces` tồn tại. Hệ quả: ghi chỉ thị cho thiết bị chưa từng
đăng ký trong sổ thiết bị, hay space chưa có hàng neo, fail ở
FK dù domain thuần cho qua — tầng gọi phải ghi sổ thiết bị/space
trước trong cùng bundle genesis của chúng; space đã xóa vẫn còn
hàng neo vì DELETE bị cấm ở slice 0001 nên chỉ thị vòng đời
sau xóa vẫn ghi được. Khóa `KEY SHARE` của FK lên hàng thiết
bị/space cũng là điểm tranh chấp/deadlock phải đo ở G1 theo thứ
tự khóa dưới.

## Giao thức ghi và thứ tự khóa

Một thao tác nghiệp vụ = đúng một giao dịch DB, theo giao thức
CAS của slice 0001: khóa đầu sổ, domain quyết định, CAS
`UPDATE … SET generation = $expected + 1, … WHERE account_id =
$id AND generation = $expected`, rowcount khác 1 → rollback
toàn bộ, đọc lại ở giao dịch mới, phân loại lại. Thứ tự ghi
trong bundle là **đầu sổ trước, mục sau**. Các kết cục không
ghi — `AlreadyPending` (gộp trùng), `AlreadyApplied` (ack lại
exact), `NoChange` (giao rỗng, purge rỗng) — không ghi gì cả:
không tăng `generation`, không mục mới, không hiệu ứng; tầng
gọi phân loại chúng từ trạng thái đã khóa trước khi ghi đầu
sổ, guard/unique chỉ là hàng rào cuối khi tầng gọi ghi sai.

**Thứ tự khóa cố định** khi một giao dịch chạm nhiều sổ, mở
rộng thứ tự slice 0001/0002 bằng lớp đầu sổ chỉ thị: **(1)**
đầu sổ thao tác account theo thứ tự byte UUID `account_id`
tăng dần → **(2)** đầu sổ thao tác space → **(3)** đầu sổ quota
account theo thứ tự byte UUID tăng dần (giữ chỗ, bảng quota
thuộc slice sau) → **(4)** đầu sổ chỉ thị thiết bị theo thứ tự
byte UUID `account_id` tăng dần → **(5)** aggregate nguồn còn
lại theo thứ tự cố định của giao dịch đó (sổ thiết bị đầu-trước-
mục-sau, spaces, leases, invites/slots…) → mục sổ thao tác,
outbox, tombstone ghi cuối trong cùng giao dịch. Mục chỉ thị
ghi ngay sau đầu sổ của nó trong lớp (4), trước các ghi cuối
đó. Không giao dịch nào khóa ngược thứ tự này; khóa bảo mật
space và tắt bộ đệm (chỉ thị cho chủ + nhiều thành viên, nhiều
đầu sổ chỉ thị trong một giao dịch) là ca kiểm chứng chính, và
thứ tự UUID tăng dần ở lớp (4) là thứ giữ các fan-out đó không
deadlock lẫn nhau. Mọi giá trị thẩm quyền (đích, nguyên nhân,
UUID nguồn, ack, kết nối) suy từ CSDL/server trong cùng giao
dịch, không từ request.

- **Genesis (cùng giao dịch tạo tài khoản):** sổ chỉ thị là
  aggregate thứ tám của bundle tạo tài khoản — INSERT đầu sổ
  rỗng `generation = 1`, `created_at = last_event_at = now`
  bằng mốc tạo tài khoản, chính sách từ yêu cầu tạo tài khoản
  (trần mục/cửa sổ khẳng định đã chốt CTO, chỉ retention do
  tầng gọi truyền). Đăng ký thiết bị phụ sau genesis không tạo
  sổ mới. Validator chứng minh chiều đầu sổ ⇒ trạng thái
  genesis tại commit; chiều ngược lại slice này **không** chứng
  minh: không trigger trên `accounts`, nên tài khoản thiếu đầu
  sổ vẫn commit được ở tầng DB — account ⇒ ledger là nghĩa vụ
  tầng gọi, late-genesis bị thu hẹp còn cửa sổ đồng hồ quanh
  mốc tạo tài khoản, backfill tài khoản tạo trước slice này là
  việc tầng gọi/Smith quyết lịch thuộc slice riêng thay guard
  genesis + role/grant, domain không tự dựng sổ rỗng cho tài
  khoản cũ (thiếu sổ là fail-closed khi nối thật).
- **Record:** aggregate nguồn CAS + audit/outbox + sổ thao
  tác/quota liên quan + CAS đầu sổ chỉ thị của **tài khoản
  đích** (`record`, delta sequence +1) + INSERT mục `pending`
  (dấu generation null) cùng giao dịch; lỗi bất kỳ bước nào rollback toàn bộ, không
  để thao tác nguồn đã áp dụng mà chỉ thị chưa ghi. Ghi lỗi kể
  cả `LedgerFull` hủy giao dịch nguồn, trừ wipe không bị trần
  chặn. Fan-out nhiều thiết bị/tài khoản: từng mục tường minh,
  khóa đầu sổ theo UUID tăng dần ở lớp (4).
- **Deliver lúc kết nối:** chỉ sau xác thực danh tính thiết bị
  phía server cho lần kết nối này (kể cả thiết bị đã thu hồi/
  tài khoản đã đóng — xác thực để giao chỉ thị, không cấp
  phiên/nội dung; cơ chế G2). CAS đầu sổ (`deliver`, trục
  delivered-total bằng `sum(delivered_count) + count(*)` của
  các mục chưa ack của thiết bị tính từ trạng thái đã khóa,
  DB tính lại exact ở tiền điều kiện DD-B1) rồi cập nhật
  **mọi** mục chưa ack của đúng thiết bị đúng một lần, mỗi mục
  đóng dấu `last_delivered_generation` bằng `generation` đầu
  sổ của bundle (dấu cũ khác generation đó, guard DD-B3); tóm
  tắt giao
  chỉ mang `directive_id`/kind/phạm vi, trình tự wipe trước
  rồi `sequence` tăng dần do tầng gọi sắp từ tập đã giao.
  Hợp đồng máy khách: thực thi chỉ thị trước khi hiển thị bất
  cứ nội dung nào của lần kết nối, không cache/hiển thị nội
  dung thuộc phạm vi chỉ thị chưa ack trong cùng lần kết nối;
  DB/domain không tự cưỡng chế phía máy khách, Security kiểm
  call-site khi nối thật.
- **Acknowledge:** chỉ từ ack thiết bị server đã xác minh, gắn
  exact account/device/directive/kind/phạm vi (kind/phạm vi là
  trục bất biến của chính mục, khẳng định ràng buộc chúng ở
  tầng gọi/G2; DB khớp directive + device + trạng thái
  `delivered`). CAS đầu sổ (`acknowledge`) rồi chuyển mục,
  dấu generation giữ nguyên.
- **Purge:** tác vụ nền phía server, CAS đầu sổ (`purge` với
  số lượng exact) rồi DELETE đúng các mục đã ack quá
  retention. Không mục đủ điều kiện là `NoChange` không ghi.

Hiệu ứng nguồn và khẳng định đã xác minh là phía tầng gọi:
slice này không tự phát lại hiệu ứng nguồn/audit/thông báo/
quota, không vô hiệu phiên/lease/vé/key-binding/epoch, không
cấp/khôi phục quyền nội dung, không quyết định giới hạn/LRU/
TTL khóa bộ đệm FR-09a (chỉ sở hữu chỉ thị xóa), không
watermark/FR-10. Một giao dịch chỉ ghi sổ mà bỏ hiệu ứng nguồn
là lỗi tầng gọi mà schema không chứng minh được.

## Bảo mật và riêng tư

- Server không thấy nội dung két qua slice này: chỉ định danh,
  mã kind/nguồn/nguyên nhân/trạng thái đóng, bộ đếm và mốc thời
  gian. Không nội dung hiển thị, mẫu thư, trạng thái đã đọc,
  push token/provider, địa chỉ email, khóa vật liệu (cấm ở
  trên). Tóm tắt giao chỉ trả cho đúng thiết bị đích sau xác
  thực danh tính; trục thao tác cuối và dấu generation giao DB-only không ra API.
- Định danh tự nó không cấp quyền: biết `directive_id`/
  `device_id` không thay kiểm tra thẩm quyền phía server trong
  cùng giao dịch; endpoint giao/ack không được thành oracle
  tồn tại tài khoản/thiết bị/chỉ thị — lỗi guard generic, mã
  công khai generic duy nhất của domain, không `DETAIL`; log
  vẫn phải redact tên constraint/định danh (vi phạm unique
  dưới đua đồng thời lộ tên constraint trong log DB), residual
  vận hành như slice 0001/0002.
- Chưa role/grant/RLS: guard trigger không chống role có quyền
  cao/tắt trigger; tách role ứng dụng/worker/migration, thu
  hồi UPDATE/DELETE/TRUNCATE và quyền tắt trigger thuộc slice
  role/grant trước dữ liệu thật. DELETE mục hợp pháp duy nhất
  là purge DD-B4; đường xóa dữ liệu hợp pháp khác phải thay
  guard trong slice riêng đã duyệt.
- Rate-limit endpoint giao/ack/ghi và chống lạm dụng (dò định
  danh, churn ghi chỉ thị cache lấp sổ) thuộc tầng gọi/gateway,
  residual bắt buộc trước dữ liệu thật; trần mục + wipe miễn
  trần là hàng rào DB, không thay rate-limit. Validator
  deferred đếm mục và tự-join trục pending/item-space mỗi
  commit là chi phí cần đo ở G1 (sổ tới 50000 mục không-phải-
  wipe cộng wipe ngoài trần) để không thành vector DoS.

## Phương án khác

- **Cột `scope_kind` riêng:** bị loại; phạm vi suy exact từ
  kind + hai trục space/item, cột riêng tạo trục lệch nhau
  được (wipe mang scope space, item thiếu space).
- **Bảng thao tác cuối riêng / lịch sử thao tác chỉ thị:** bị
  loại; domain chỉ giữ trạng thái mục + bộ đếm sequence/purged,
  trục thao tác cuối DB-only trên đầu sổ đủ để khớp bundle,
  lịch sử đầy đủ thuộc audit log slice riêng.
- **Trần mục chỉ ở validator deferred:** bị loại; ghi vượt
  trần rồi ack/purge về dưới trần trong cùng giao dịch sẽ để
  lần ghi vượt trần và hiệu ứng nguồn của nó đứng (DD-B2).
- **Bundle deliver chỉ khóa trạng thái + mốc giao, hoặc chỉ
  thêm trục delivered-total:** bị loại; cập nhật một mục hai
  lần trong bundle đồng thời giao lại cùng giây bỏ qua một
  mục khác qua được trạng thái + mốc và bù trừ exact trong
  tổng `delivered_count` chưa ack (+2 và +0 bằng kỳ vọng
  +1/+1), trạng thái commit sai/thiếu một lần giao mà không
  kiểm nào trong ba kiểm đó thấy. Dấu generation từng mục
  (guard dấu cũ khác/ghi dấu bằng generation bundle +
  validator/bundle-trước bắt mọi mục chưa ack đúng dấu) là
  cơ chế không bù trừ; tổng exact giữ làm khóa phụ.
- **Wipe tính vào trần như mục khác:** bị loại; thành viên xóa
  nhiều tệp lấp sổ chủ rồi thu hồi máy chính không ghi được
  wipe là lỗ hổng an toàn (domain đã chốt miễn trần).
- **Hết hạn/purge mục chưa ack theo tuổi:** bị loại; chưa ack
  không báo đã xóa, chỉ thị chờ không hết hạn kể cả sau đóng
  tài khoản (domain đã chốt).
- **FK item tự chế tới bảng chưa có:** không thể; `item_id` giữ
  CHECK định danh tới slice mục/manifest, khi đó thêm FK là
  migration có duyệt.

## Ánh xạ còn lại → phần sau

| Cụm sau | Domain liên quan | Ghi chú phụ thuộc |
| --- | --- | --- |
| Xác thực thiết bị + ký ack | G2 | Khẳng định kết nối/ack/purge đã xác minh, hợp đồng máy khách thực thi trước hiển thị; trần cửa sổ khẳng định đã lưu ở đầu sổ, DB không kiểm khẳng định. |
| Mục/manifest/upload | `item_deletion`, `upload` | `item_id` sẽ có FK khi bảng mục tồn tại. |
| Đóng tài khoản phát chỉ thị xóa cache | `account_closure` | Hiện chỉ vô hiệu phiên/thiết bị/push token; thêm hiệu ứng nguồn FR-09a là quyết định riêng, slice này không tự thêm. Retention bản ghi đã ack sau đóng tài khoản đối chiếu R15. |
| Danh tính tài khoản | `account_creation`, `email_change`, `account_closure` | Genesis sổ đi cùng bundle tạo tài khoản ở tầng gọi (DB không chứng minh account ⇒ ledger); backfill tài khoản có trước slice này thuộc slice riêng + role/grant. |
| Thông báo cấu hình trước lần xem | `space_config` | `NotifyMemberBeforeNextView` bị loại trừ tường minh khỏi sổ này, chờ Smith; trình vào là ngoài ma trận. |
| Quota/audit/thông báo/cloud/vé | các slice tương ứng | Thứ tự khóa đã giữ chỗ quota ở lớp (3), đầu sổ chỉ thị ở lớp (4). |

## Kế hoạch chia việc

1. Slice này: design note + SQL nháp + checker tĩnh đa file +
   README. Không commit/push trong vòng Dev; Lead commit sau
   vòng vai.
2. G1 khi có PostgreSQL 17 thật (môi trường dùng-một-lần): áp
   dụng 0001, 0002 rồi 0003, kiểm thử CAS/unique/trigger/
   deadlock (đặc biệt fan-out nhiều đầu sổ lớp 4 và khóa FK
   thiết bị/space), EXPLAIN index, đo chi phí validator, quyết
   định mức cô lập và role/grant.
3. Các cụm ở bảng trên, mỗi cụm một slice theo cùng giao thức.

## Kiểm thử

- `backend/db/check_static.py` (stdlib) nay kiểm cả ba file:
  slice 0001/0002 giữ nguyên inventory/hash đóng băng, slice
  0003 có inventory chính xác bảng/cột (kiểu + nullability)/
  constraint/index/function/trigger (kể cả deferred và DELETE
  ở validator mục), **hash chuẩn hoá đóng băng** từng object
  và toàn file, marker DD-B1..DD-B6 đúng một lần mỗi marker
  cùng marker ngữ nghĩa guard và mọi trần số (trần mục 50000,
  cửa sổ khẳng định 900, retention dương không trần,
  generation/sequence 1000000000, 12 mã nguyên nhân lifecycle,
  `NULLS NOT DISTINCT` ×2, cửa sổ đồng hồ −300/+60 giây ×5
  điểm) với số lần xuất hiện chính xác, cấm mọi ALTER trong
  0003, vắng cột/từ cấm theo `FORBIDDEN_WORDS_0003`
  secret/plaintext/token/email/name/filename/push/public/
  attestation/assertion/digest/wipe trong code (wipe chỉ còn
  trong string literal đã strip), cấm EXECUTE động/early
  RETURN ngoài RETURN OLD của nhánh purge DELETE/`OR TRUE`,
  vắng `updated_at` và `scope_kind`, marker trục
  delivered-total (công thức kỳ vọng `sum + count` bằng
  `numeric`, equality exact ở tiền điều kiện/bundle
  trước/validator, nullability theo kind, `>= 1` khi deliver)
  và marker dấu generation (sinh null, guard dấu cũ
  khác/ghi dấu bằng generation bundle, ack giữ dấu, kiểm dấu
  exact ở bundle trước/validator, dấu không vượt generation
  đầu sổ, ma trận CHECK state/dấu/count/mốc với dấu
  2..1000000000 khi delivered/acknowledged).
  Mutation fixtures slice 0003 (39 ca) tự kiểm checker từ
  chối: trần mục
  50000→500000, cửa sổ khẳng định 900→3600, bỏ partial
  pending, cho `pending`→ack, cho update mục đã ack, xóa mục
  `pending`, xóa mục đã ack chưa hết retention, wipe bị trần,
  non-wipe miễn trần, nguồn/nguyên nhân ngoài ma trận, nới
  nullability phạm vi, bỏ/đổi đích FK composite thiết bị, bỏ
  `NULLS NOT DISTINCT` của tuple nguồn, `generation` +2, sửa
  chính sách, genesis sequence khác 0, nới ma trận
  last-operation, nới equality delivered-total ở tiền điều
  kiện/bundle trước/validator, bỏ `IS NOT NULL` của trục
  delivered-total ở deliver, nới nullability trục
  delivered-total ở purge, bỏ cột dấu generation, nới
  nullability dấu trong ma trận CHECK, cho mục sinh ra mang
  dấu, bỏ kiểm dấu cũ/ghi dấu ở guard deliver, cho ack đổi
  dấu, nới kiểm dấu ở bundle trước/validator, validator
  deferred thành
  immediate, nới cửa
  sổ backdating, thêm cột email/token, thêm ALTER, identifier
  quoted lẫn hoa/thường — và chấp nhận từ cấm chỉ trong
  comment cùng reformat thuần túy.
- Chưa chạy: áp dụng trên PostgreSQL 17, kiểm thử tích hợp
  CAS/đua unique/trần đồng thời/trigger/thứ tự khóa, EXPLAIN
  index. Tất cả chờ môi trường DB thật ở G1; không suy diễn
  kết quả từ checker tĩnh.

## Residual

- SQL chưa parser-verified, chưa áp dụng; cú pháp PostgreSQL
  17 (đặc biệt unique index `NULLS NOT DISTINCT`, `EXTRACT
  (EPOCH FROM interval)`, validator deferred trên DELETE) cần
  chứng minh trên DB thật dùng-một-lần trước khi tin cậy.
  Không phải bằng chứng G1, không tick gate.
- `terminal_retention_seconds` chưa chốt giá trị/trần (Smith/
  cấu hình tầng gọi): schema chỉ đòi dương, không default,
  không trần; retention khổng lồ nghĩa là bản ghi đã ack gần
  như không purge được, đối chiếu R15 và nghĩa vụ xóa dữ liệu
  là residual. Hành vi sản phẩm khi sổ đầy chỉ thị cache hiện
  fail-closed chặn giao dịch nguồn (wipe không bị chặn).
- Chi phí validator deferred (đếm mục, tự-join pending,
  join item-space mỗi commit, sổ tới 50000 mục + wipe ngoài
  trần) và tranh chấp khóa đầu sổ/FK thiết bị/space chưa đo;
  kiểm thử deadlock/đua trần/fan-out ở G1, cân nhắc bộ đếm
  nếu đắt.
- FK thiết bị/space chặt hơn domain (đòi hàng thiết bị đúng
  tài khoản và hàng neo space tồn tại) và khóa `KEY SHARE` của
  FK có thể deadlock với cập nhật aggregate nguồn nếu một
  đường ghi khóa ngược thứ tự lớp (4)→(5); thứ tự khóa là
  nghĩa vụ tầng gọi, DB không tự chứng minh mọi đường ghi tuân
  thủ.
- Cửa sổ đồng hồ mốc sự kiện [−300 giây, +60 giây]: backdate
  trong 300 giây vẫn lọt (tầng gọi phải lấy giờ từ DB, không
  từ máy khách); giao dịch chờ khóa lâu hơn cửa sổ phải retry
  mốc tươi.
- `generation`/`sequence`/bộ đếm domain `u64` vs DB `bigint`
  signed và trần DB 1000000000 (kể cả `delivered_count`, chặt
  hơn domain): chuyển đổi checked và hành vi khi cạn chưa kiểm
  chứng. Phiên bản uuid, CHECK giây nguyên cho `timestamptz`:
  residual chung với slice 0001.
- DB không chứng minh account ⇒ ledger (không trigger trên
  `accounts`): genesis cùng giao dịch tạo tài khoản là nghĩa
  vụ tầng gọi; late-genesis bị thu hẹp còn cửa sổ đồng hồ
  quanh mốc tạo tài khoản, backfill tài khoản/lease có trước
  slice này thuộc slice riêng thay guard genesis + role/grant,
  chưa thiết kế. Áp dụng 0003 không tự sinh đầu sổ cho tài
  khoản đã tồn tại.
- Định danh directive/source của mục đã purge không còn để đối
  chiếu: tái dùng chúng cho mục mới sau purge không bị DB chặn
  (domain cũng chỉ đối chiếu mục tracked; ack trình lại sau
  purge bị từ chối vì mục không còn). Tầng gọi sinh uuid bằng
  CSPRNG và không ack lại sau kết cục ack.
- Ack thật, xác thực thiết bị lúc kết nối và hợp đồng máy
  khách thực thi trước hiển thị thuộc G2; tập thiết bị đích
  khi nối dây cho hiệu ứng trần (mọi thiết bị của tài khoản
  đích tại thời điểm sự kiện hay chỉ thiết bị đã xem/cache)
  và ánh xạ kết cục giao/ack thành giao thức endpoint là
  quyết định tầng gọi/Smith, schema nhận từng thiết bị tường
  minh.
- Chưa role/grant/RLS/runner/bảng lịch sử migration; guard
  không chống role quyền cao/tắt trigger. Chưa redact log,
  chưa rate-limit endpoint giao/ack/ghi.
