# Design note: PostgreSQL schema đóng tài khoản (slice 0015)

- **Issue/Epic:** DuetVault backend persistence, slice đóng tài
  khoản + tác vụ xóa nền (`account_closure`, FR-15/R9)
- **Tác giả:** Dev (phần schema account closure)
- **Người duyệt:** Tech Lead (đã duyệt brief slice 0015 đúng
  aggregate `AccountClosure` + bảng con nghĩa vụ/kết nối, marker
  ACL-B1..ACL-B6); Reviewer / Security Bug Hunter / Tester duyệt
  tiếp trong vòng vai
- **Trạng thái:** Nháp
- **Liên quan:** design note slice 0001
  (`postgres-schema-foundation.md`, giao thức CAS/giao dịch/thứ
  tự khóa và quy ước schema dùng lại; `accounts`, `spaces`,
  `account_operation_ledger_entries` và `app.guard_fail` của
  slice đó là tiền điều kiện), slice 0011
  (`postgres-schema-account-cloud-connection.md`,
  `account_cloud_connections` là đích FK kết nối và nguồn kiểm
  chủ kết nối ở validator), slice 0012 (hàng đổi email đứng sau
  hàng đóng tài khoản trong thứ tự khóa lớp 5), slice 0013
  (sau hàng space là lưu trữ/membership/cấu hình/lời mời/
  upload/xóa tệp trong thứ tự khóa lớp 5), slice 0014 (sổ
  giao thông báo nhận email kết quả đóng tài khoản), slice 0004
  (sổ nhật ký bảo mật tài khoản nhận audit đóng/kết thúc), domain
  `account_closure` (`AccountClosureRecord`, kế hoạch đóng tường
  minh, nghĩa vụ, hai mốc 7/30 ngày, fingerprint ba kind,
  `minimum_generation`, `recorded_outcome_plausible`,
  `rehydrate`), `lifecycle` (hằng 604800/2592000 giây),
  `cto_policy` (cửa sổ grant 300/bằng chứng 900 giây phía tầng
  gọi)

> **Giới hạn bằng chứng.** Đây là nháp thiết kế kèm một file
> SQL nháp
> (`backend/db/migrations/0015_account_closure.sql`). Chưa có DB
> thật, chưa chạy container, SQL chưa được PostgreSQL parse hay
> áp dụng, chưa EXPLAIN index, và tài liệu này **không phải
> bằng chứng G0/G1**, không tick gate nào, không tuyên bố AC nào
> đạt. Mọi khẳng định "DB bảo đảm X" dưới đây nghĩa là "schema
> nháp được viết để bảo đảm X khi được áp dụng đúng sau slice
> 0001 và 0011", chưa được chứng minh trên PostgreSQL 17 thật.

## Vấn đề

Domain `account_closure` đã chốt aggregate đóng tài khoản: đóng
ngay và terminal theo kế hoạch tường minh đầy đủ (mỗi space sở
hữu một lựa chọn xóa/chuyển chủ, mỗi space đã tham gia một lựa
chọn rời, đúng một hạng mục sao lưu két), nghĩa vụ xóa/chuyển
chờ trong tối đa 30 ngày, hạn chuyển chủ 7 ngày, giữ email liên
hệ + token kết nối đúng tập nghĩa vụ chờ còn tham chiếu, kết
thúc đúng một lần bằng kết cục, thu hồi ủy quyền hoặc hết hạn.
Nhưng bản ghi chưa có nơi lưu: chưa hàng nào giữ kế hoạch, chưa
guard nào bắt bốn chuyển đóng hay sàn `generation` của
`rehydrate` dưới ghi đồng thời, chưa validator nào bắt tập
nghĩa vụ/kết nối giữ token khớp trạng thái tác vụ tại commit.
Domain thuần không thực thi được các điều đó; slice này ánh xạ
đúng aggregate đó, không hơn: mỗi trục lưu đúng một lần, trục
suy ra được không nhân đôi cột, không cột `updated_at`, không
cột policy (trần số hạng mục kế hoạch chưa ratify), không cột
secret/plaintext/token/email/name/filename/push/public/
attestation/assertion/digest/password/OTP/PII/path/wipe/
evidence/grant độc lập (checker quét từ cấm trên code đã strip
comment/string và unquote identifier, gồm mọi identifier mang
các mảnh đó; email liên hệ chỉ là `contact_identity_id` mờ,
literal phương thức đóng mang từ cấm bị strip cùng string
literal, `path` chỉ trong `search_path`, `name` chỉ trong
`tg_table_name` của validator).

Ứng viên slice khác bị loại ở vòng này: vòng đời space, sao lưu
két và vé truy cập để slice sau, xem bảng ánh xạ.

## Đề xuất

### Phạm vi slice

Ba bảng mới trong schema `app`, **không ALTER nào** (không chạm
bảng của slice 0001–0014), một file SQL thuần PostgreSQL 17,
`BEGIN … COMMIT`, không role/grant/runner/dependency, áp dụng
chỉ sau slice 0001 và 0011 (cần `app.accounts`, `app.spaces`,
`app.account_operation_ledger_entries`,
`app.account_cloud_connections` và `app.guard_fail`):

| Đối tượng | Vai trò trong slice |
| --- | --- |
| `account_closures` | Một hàng mỗi tài khoản, trải phẳng `AccountClosureRecord` + fingerprint thao tác cuối: PK/FK `account_id`, `generation` 1..1000000000, `created_at`/`last_event_at` giây nguyên, `state_kind` đóng `active`/`closed`, trục đóng `closure_id`/`closed_at`/`deletion_deadline`/`contact_identity_id`, `task_kind` đóng `not_required`/`pending`/`finished` + `finished_at`/`task_outcome`, fingerprint phẳng ba kind (`confirm_closure` chỉ thiết bị/phương thức/danh tính liên hệ, `observe_outcome` chỉ loại nghĩa vụ + đúng một đích space hoặc cờ sao lưu `true`, `observe_authorization_revoked` chỉ kết nối). Không `updated_at`, không cột policy. |
| `account_closure_obligations` | Một hàng mỗi hạng mục kế hoạch: FK đầu sổ/space/kết nối 0011, `item_kind` đóng bốn giá trị với ma trận trục hai chiều (xóa = space + kết nối, chuyển = space + kết nối + `transfer_id`, rời = space + `leave_choice`, sao lưu = `backup_disposition` + kết nối chỉ khi `delete_via_server`), `status_kind` đóng năm giá trị tương thích exact từng hạng mục, `completed_kind` iff `completed`, `failed_kind` iff `failed_undeleted`. Không cột thứ tự, không cột deadline (hạn chuyển = `closed_at + 604800` suy ra). Ba unique partial: `(account_id, space_id)` khi space non-null, `(account_id)` khi sao lưu, `(account_id, transfer_id)` khi transfer non-null. |
| `account_closure_connections` | Một hàng mỗi kết nối trong kế hoạch: PK `(account_id, connection_id)`, FK đầu sổ + kết nối 0011, `retained` boolean not null exact tồn tại nghĩa vụ chờ trên kết nối đó (guard lúc INSERT trong cửa sổ confirm + validator deferred). |
| Index | Đúng ba unique partial của bảng nghĩa vụ ở trên; không index worker phụ (quét tác vụ chờ theo `task_kind`/`deletion_deadline` để slice job nền quyết khi có DB thật). |

Genesis là INSERT trực tiếp hàng `active` trong bundle tạo tài
khoản: `generation = 1`, `created_at = last_event_at =
accounts.created_at`, mọi trục đóng/tác vụ/fingerprint null,
trong cửa sổ đồng hồ DB [−300 giây, +60 giây]. Không mặc định
nào trong DB: tầng gọi truyền tường minh mọi trục như domain,
schema không có `DEFAULT`.

**Ghi rõ hình dạng (1):** bảng nghĩa vụ không PK riêng — khóa
tự nhiên của một hạng mục là (tài khoản, space) cho hạng mục
space, (tài khoản) cho sao lưu và (tài khoản, transfer) cho
chuyển chủ, cả ba đều partial vì trục khóa nullable theo loại
hạng mục; ba unique partial thực thi đúng ba khóa đó và
validator bắt đúng một sao lưu. Trùng space trên cả hai vai,
sao lưu thứ hai và trùng `transfer_id` đều va khóa như domain.

**Ghi rõ hình dạng (2):** `last_operation_target_backup` là
boolean ba trạng thái có chủ đích: `true` đúng đích sao lưu,
null khi đích là space hoặc kind khác; giá trị `false` không
bao giờ hợp lệ (ma trận thao tác cuối chặn), vì domain đích
sao lưu là biến thể riêng, không phải cờ phủ định.

**Ghi rõ hình dạng (3):** validator dùng `TG_TABLE_NAME` để
phân biệt snapshot hàng đầu sổ (đòi mục sổ thao tác của đúng
thao tác cuối trong snapshot đó) với snapshot hàng con (chỉ xét
lại tập đã commit). Đây là biến hệ thống của trigger, không
phải cột/tên người dùng; checker cho phép đúng token đó.

### Dựng lại trục domain từ cột

Mọi trục của `AccountClosureRecord` và fingerprint thao tác
cuối dựng lại được từ hàng đầu sổ + hàng nghĩa vụ + hàng kết
nối, trừ thứ tự chuẩn của kế hoạch/danh sách kết nối (tập hàng
không mang thứ tự; tầng gọi sắp xếp chuẩn khi dựng lại như
domain `normalize_plan`):

| Trục domain | Nguồn trên hàng |
| --- | --- |
| `account_id`, `generation`, `created_at`, `last_event_at` | Cột cùng tên hàng đầu sổ |
| `state_kind`, `closure_id`, `closed_at`, `deletion_deadline`, `contact_email`, `task_kind`, `finished_at`, `task_outcome` | Cột cùng tên (`contact_identity_id` là `contact_email`) |
| `obligations[]` (item + status) | Hàng nghĩa vụ: `item_kind` + `space_id`/`connection_id`/`transfer_id`/`leave_choice`/`backup_disposition` dựng `PlanItem`, `status_kind` + `completed_kind`/`failed_kind` dựng `ObligationStatus` (hạn `PendingTransfer` suy `closed_at + 604800`) |
| `connections[]` | `connection_id` các hàng kết nối |
| `retained_connections[]` | Hàng kết nối `retained = true` |
| Thao tác cuối `id`/`kind` + trục fingerprint | `last_operation_*` hàng đầu sổ; kế hoạch + danh sách kết nối của fingerprint confirm là chính các hàng con |
| `recorded_at` | Suy: `last_event_at` |
| `resulting_generation` | Suy: `generation` |
| `base_generation` | Suy: `generation - 1` |
| `outcome` đã ghi | Suy: luôn `Applied` (chỉ mutation thật mới ghi thao tác cuối) |
| `closure_id` trong fingerprint | Suy: `closure_id` hàng đầu sổ |

Trục suy không nhân đôi cột và checker khẳng định vắng
`recorded_at`/`base_generation`/`resulting_generation`/
`updated_at`/`policy`/`transfer_deadline` trong code.

### Trục đóng

- `state_kind`: `active`, `closed`. `task_kind`:
  `not_required`, `pending`, `finished`. `task_outcome`:
  `all_obligations_completed`, `some_objects_undeleted`.
- `last_operation_kind`: `confirm_closure`, `observe_outcome`,
  `observe_authorization_revoked` (observe time hết hạn xóa mọi
  trục thao tác cuối, không kind riêng — đúng domain).
  `last_operation_method`: `vault_password`,
  `biometric_current_set`. `last_operation_obligation_kind`:
  `provider_deletion_confirmed`, `transfer_committed`,
  `source_deletion_confirmed`, `transfer_timed_out` (thu hồi ủy
  quyền là kind riêng, không nằm trong tập này).
- `item_kind`: `owned_space_delete`, `owned_space_transfer`,
  `joined_space_departure`, `backup`. `leave_choice`:
  `keep_items`, `withdraw_own_items`. `backup_disposition`:
  `no_backup`, `keep`, `delete_via_server`,
  `delete_on_device_only`.
- `status_kind`: `pending_transfer`, `pending_deletion`,
  `pending_source_deletion`, `completed`, `failed_undeleted`.
  `completed_kind`: `deleted`, `transferred`, `departed`,
  `kept`, `self_delete_required`, `no_backup`. `failed_kind`:
  `authorization_revoked`, `deadline_expired`.
- Không literal `unknown` nào của bất kỳ enum domain nào.

Ma trận trạng thái đầu sổ hai chiều, bọc `((...) IS TRUE)` để
trục null thiếu fail-closed thay vì cho CHECK null qua:
`active` iff `generation = 1`, tác vụ `not_required`, mọi trục
đóng/liên hệ/kết thúc null và `last_event_at = created_at`;
`closed` iff `closure_id`/`closed_at`/`deletion_deadline`
non-null, `deletion_deadline = closed_at + 2592000` exact (30
ngày CTO), `closed_at >= created_at`, `last_event_at >=
closed_at`, và tác vụ: `pending` iff liên hệ non-null +
`finished_at`/`task_outcome` null + `last_event_at <
deletion_deadline`; `finished` iff `finished_at`/`task_outcome`
non-null + liên hệ null + `closed_at <= finished_at <=
last_event_at`; `not_required` iff cả ba trục liên hệ/kết thúc
null. Ma trận thao tác cuối hai chiều theo kind như bảng phạm
vi, gồm khả thi: confirm chỉ `generation = 2` +
`last_event_at = closed_at` + tác vụ pending/not_required +
liên hệ đầu sổ bằng liên hệ fingerprint khi pending;
observe/revoked chỉ `generation >= 3` + tác vụ
pending/finished + finished thì `finished_at = last_event_at <
deletion_deadline`; không thao tác cuối chỉ genesis hoặc kết
thúc hết hạn (`finished`, `generation >= 3`, `finished_at =
last_event_at >= deletion_deadline`, outcome
`some_objects_undeleted`). Mọi trục định danh UUID non-nil kể
cả nullable; mọi mốc giây nguyên.

Ma trận hạng mục/trạng thái nghĩa vụ hai chiều bọc
`((...) IS TRUE)`, tương thích exact domain: rời space chỉ
`completed/departed`; sao lưu `no_backup` →
`completed/no_backup`, `keep` → `completed/kept`,
`delete_on_device_only` → `completed/self_delete_required`,
`delete_via_server` → họ chờ xóa (`pending_deletion`,
`completed/deleted`, `failed_undeleted/*`); xóa space sở hữu họ
chờ xóa; chuyển chủ `pending_transfer`/`pending_deletion`/
`pending_source_deletion`/`completed(deleted|transferred)`/
`failed_undeleted/*`. `completed_kind` non-null iff
`completed`, `failed_kind` non-null iff `failed_undeleted`.

### Unique và index

Ba unique partial của bảng nghĩa vụ là toàn bộ index của slice:
một nghĩa vụ mỗi space trên cả hai vai, đúng một sao lưu mỗi
tài khoản, một nghĩa vụ mỗi `transfer_id`. PK đầu sổ
`account_id`, PK kết nối `(account_id, connection_id)`. Không
`ON CONFLICT`/upsert ở bất kỳ đâu: va unique là lỗi PostgreSQL
riêng tầng gọi rollback + map mã generic + phân loại lại trong
giao dịch mới.

### Quy ước dùng lại từ slice 0001

UUID ứng dụng sinh truyền tường minh, không `DEFAULT`, không
`gen_random_uuid`; tập đóng là `text` + CHECK; mốc
`timestamptz` giây nguyên; FK `ON DELETE RESTRICT ON UPDATE NO
ACTION`; lỗi guard là một `app.guard_fail()` generic không
detail/định danh; cửa sổ đồng hồ DB [−300 giây, +60 giây] tại
genesis, mỗi UPDATE đầu sổ và INSERT con (so mốc sự kiện đầu
sổ confirm), đúng 4 điểm × 2 biên; không role/
grant/runner/dependency trong slice.

## Guard trong DB (ACL-B1..ACL-B6)

### ACL-B1 — Genesis

INSERT đầu sổ chỉ hàng `active`/`generation = 1`/tác vụ
`not_required`/mọi trục đóng + fingerprint null,
`created_at = last_event_at = accounts.created_at` đọc
`FOR SHARE`, trong cửa sổ đồng hồ. Genesis muộn không
backdate/fresh-date được; backfill tài khoản có trước slice là
slice riêng thay guard tường minh. Guard không chứng minh thẩm
quyền tạo tài khoản hay phần còn lại của bundle; genesis không
đòi mục sổ thao tác.

### ACL-B2 — CAS bốn chuyển đóng, cấm DELETE

UPDATE đầu sổ: `generation` đúng +1 (trần 1000000000 ở CHECK),
`account_id`/`created_at` bất biến, trục đóng
`closure_id`/`closed_at`/`deletion_deadline` bất biến một khi
đã đóng, `last_event_at` không lùi + cửa sổ đồng hồ, id thao
tác mới khác id đã ghi (trừ observe time xóa id), đúng một
trong bốn chuyển:

1. **Confirm closure**: `active` gen 1 → `closed` gen 2,
   `closed_at = last_event_at`, tác vụ `pending` (liên hệ
   non-null) hoặc `not_required` (liên hệ null). Đóng lại từ
   `closed` không có nhánh.
2. **Observe outcome**: `closed`/`pending` → `pending` (giữ
   nguyên liên hệ) hoặc `finished` (`finished_at =
   last_event_at < deletion_deadline`, xóa liên hệ),
   `generation >= 3` theo CAS, `last_event_at <
   deletion_deadline`; `transfer_committed` chỉ ghi trước
   `closed_at + 604800`, `transfer_timed_out` chỉ tại/sau mốc
   đó. Guard đầu sổ còn đọc pre-state đích `FOR SHARE` (sau
   khóa hàng đầu sổ của chính UPDATE, theo thứ tự nghĩa vụ
   ACL-B4; đích sao lưu là nghĩa vụ sao lưu, đích space là
   nghĩa vụ xóa/chuyển sở hữu của space đó) và đòi pha nguồn
   exact: `provider_deletion_confirmed` ← `pending_deletion`,
   `transfer_committed` ← `pending_transfer` của hạng mục
   chuyển + trước `closed_at + 604800`,
   `source_deletion_confirmed` ← `pending_source_deletion`
   của hạng mục chuyển, `transfer_timed_out` ←
   `pending_transfer` của hạng mục chuyển + tại/sau mốc đó.
   Đích đã ở trạng thái kết quả ghi nhận (domain `NoChange`,
   không ghi) hoặc không tồn tại đều bị lỗi generic chặn —
   observe phantom với id thao tác mới, không UPDATE con,
   không commit được.
3. **Observe authorization revoked**: hình dạng như observe
   outcome, đích là kết nối trong fingerprint; guard đầu sổ
   share-lock mọi hàng nghĩa vụ chờ trên kết nối đó theo thứ
   tự `space_id` tăng dần, sao lưu cuối, rồi hàng kết nối kế
   hoạch, và đòi kết nối thuộc tập kết nối kế hoạch + tồn tại
   ít nhất một nghĩa vụ chờ trên nó. Thu hồi lại kết nối đã
   terminal/không còn chờ là phantom, bị chặn như trên.
4. **Observe time**: `closed`/`pending` → `finished` tại/sau
   `deletion_deadline`, `finished_at = last_event_at`, outcome
   `some_objects_undeleted`, xóa liên hệ + mọi trục thao tác
   cuối. Observe time sớm là `NoChange` không ghi.

Trước mọi UPDATE đầu sổ tiếp sau một thao tác đã ghi
(confirm/observe outcome/revoked — tức mọi bước observe/expiry
kế tiếp, và mọi chuyển đầu sổ sau các thao tác đó), guard đầu
sổ còn kiểm **dấu vết con của thao tác trước**
(`OLD.last_operation_*`) trước khi fingerprint bị ghi đè, dưới
share-lock mọi hàng nghĩa vụ theo thứ tự `space_id` tăng dần,
sao lưu cuối, rồi mọi hàng kết nối theo `connection_id` tăng
dần (đúng thứ tự ACL-B4, trước cả pre-state đích mới): confirm
đòi ít nhất nghĩa vụ sao lưu tồn tại + mọi nghĩa vụ hiện có ở
đúng trạng thái ban đầu exact, nên observe/expiry không chạy
trước khi hàng kế hoạch được INSERT (độ đầy đủ inventory của
phần đã INSERT vẫn là residual tầng gọi); provider deletion
confirmed đòi đích `completed/deleted`; transfer committed đòi
hạng mục chuyển `pending_source_deletion`; source deletion
confirmed đòi `completed/transferred`; transfer timed out đòi
hạng mục chuyển `pending_deletion`; revoked đòi kết nối thuộc
tập kế hoạch + ít nhất một dấu `authorization_revoked` + không
còn nghĩa vụ chờ nào trên kết nối đó (ghi con revoked thiếu
một phần hoặc không ghi gì đều bị chặn). Thiếu dấu vết là lỗi
generic như mọi guard. Đây là kiểm dấu vết thao tác **trung
gian**: validator deferred chỉ xét thao tác cuối tại commit
(ACL-B5), nên nếu không có kiểm này, hai observe đầu sổ liên
tiếp không ghi con ở giữa rồi một mutation con ở cuối vẫn
commit được — `generation` phình thêm một bước không mutation
tương ứng và fingerprint bị ghi đè che mất thao tác phantom
trung gian (kể cả khi bước sau là expiry). Genesis không có
thao tác trước nên bỏ qua; expiry xóa trục thao tác và không
có chuyển tiếp theo.

Cấm rời `closed`, cấm ghi `NoChange`/`AlreadyApplied` (thử lại
exact không UPDATE), cấm DELETE cả ba bảng (ACL-B3). Nhiều
chuyển trong một giao dịch theo giao thức đầu sổ → ghi con
tuần tự vẫn hợp lệ: bước đầu sổ sau đọc dấu vết con + pre-state
mà ghi con của bước trước vừa tạo trong cùng giao dịch.

### ACL-B3 — Hàng con: cửa sổ confirm + chuyển trạng thái đóng

INSERT nghĩa vụ/kết nối chỉ khi đầu sổ đọc `FOR SHARE` là
`closed`/gen 2/`last_operation_kind = confirm_closure` và mốc
sự kiện đầu sổ trong cửa sổ đồng hồ, nghĩa vụ ở đúng trạng
thái ban đầu exact (xóa/sao lưu server `pending_deletion`,
chuyển `pending_transfer`, rời `completed/departed`, sao lưu
còn lại completed kind tương ứng), kết nối `retained` exact
tồn tại nghĩa vụ chờ ban đầu trên kết nối đó — nên thứ tự ghi
là đầu sổ → nghĩa vụ → kết nối. Điều kiện này **không chứng
minh cùng giao dịch bundle confirm**: một giao dịch riêng
trong cửa sổ đồng hồ sau khi confirm đã commit vẫn INSERT
được hàng con trạng thái ban đầu và mở rộng kế hoạch — đây là
residual tường minh (như INSERT con của 0014), không phải
khẳng định "chỉ trong bundle". Validator chỉ chặn tập mở rộng
ở nhất quán nội bộ exact (một sao lưu, không trùng
space/transfer, kết nối tham chiếu trong tập + đúng chủ,
`retained`/tác vụ exact), nên hệ quả là: hạng mục chờ thêm vào
khi tác vụ `pending` giữ tác vụ chờ + `retained` của kết nối
nó cho tới khi được observe/revoked/hết hạn như hạng mục gốc;
thêm vào khi `not_required` chỉ commit được nếu không tạo
nghĩa vụ chờ/thất bại (vd rời space `completed/departed`);
hạng mục chờ trên kết nối đã có hàng `retained = false` không
commit được vì `retained` không quay false → true; và kế
hoạch/danh sách kết nối dựng lại từ hàng con — kể cả của
fingerprint confirm — là tập đã mở rộng, DB không phân biệt
được hàng gốc với hàng thêm muộn. Tính đầy đủ/đúng inventory
kế hoạch vẫn là nghĩa vụ tầng gọi (Residual). UPDATE nghĩa vụ
chỉ đổi trục trạng thái, trục kế hoạch bất biến, tuple trạng
thái phải đổi thật, và
chuyển phải khớp kind/đích của thao tác cuối đầu sổ hiện tại
(đầu sổ gen >= 3): provider deletion confirmed
`pending_deletion → completed/deleted` đúng đích;
transfer committed `pending_transfer →
pending_source_deletion` trước hạn chuyển; source deletion
confirmed `pending_source_deletion → completed/transferred`;
transfer timed out `pending_transfer → pending_deletion`
tại/sau hạn chuyển; revoked mọi nghĩa vụ chờ đúng kết nối →
`failed_undeleted/authorization_revoked`; observe time (đầu sổ
không thao tác cuối, finished tại/sau deadline) mọi nghĩa vụ
chờ → `failed_undeleted/deadline_expired`. UPDATE kết nối chỉ
`retained` true → false, trục định danh bất biến. Ngoài các
hình dạng trên đều cấm, gồm DELETE ba bảng. Một bundle observe
theo giao thức đầu sổ → ghi con mà bỏ sót ghi con không commit
được: nếu đó là thao tác cuối, đích còn ở pha nguồn nên
validator bắt dấu vết kết quả không khớp (xem ACL-B5); nếu còn
bước đầu sổ observe/expiry tiếp theo trong cùng giao dịch,
kiểm dấu vết thao tác trước của guard đầu sổ chặn ngay tại
bước đó trước khi fingerprint bị ghi đè, nên mutation con của
thao tác cuối không che được thao tác phantom trung gian,
`generation` không phình không mutation, và observe lặp lại
khi đích đã ở kết quả bị guard đầu sổ chặn ở pre-state
(ACL-B2).

### ACL-B4 — Giao thức ghi và thứ tự khóa

Một giao dịch mỗi bundle. Đầu sổ các lớp trước (1 sổ thao tác
tài khoản, 2 sổ thao tác space, 4 thiết bị/chỉ thị, 4b nhật ký
tài khoản, 4c nhật ký space, 4d quota) khóa + ghi theo thứ tự
lớp trước aggregate nguồn lớp 5. Trong lớp 5, **mọi bundle
chạm hàng đóng tài khoản cùng hàng đổi email hoặc hàng lưu trữ
space đều theo thứ tự của slice này: đầu sổ đóng tài khoản
trước, rồi nghĩa vụ của nó theo `space_id` tăng dần với nghĩa
vụ sao lưu cuối, rồi kết nối của nó theo `connection_id` tăng
dần, rồi hàng đổi email, rồi hàng kết nối cloud, rồi hàng
space, và sau hàng space đúng thứ tự 0013: hàng lưu trữ cloud,
hàng membership, hàng cấu hình, hàng lời mời, hàng upload,
hàng xóa tệp**. Mục audit, outbox và sổ thao tác ghi chỉ sau
lớp 5, không khóa đầu sổ nào lần đầu ở bước đó. Guard con đọc
đầu sổ `FOR SHARE` nên ghi đầu sổ của bundle phải trước mọi
ghi con của nó; guard đầu sổ share-lock mọi hàng nghĩa vụ
(space tăng dần, sao lưu cuối) rồi mọi hàng kết nối (id tăng
dần) để kiểm dấu vết thao tác trước, rồi mới đọc pre-state
đích observe `FOR SHARE`, sau khóa đầu sổ và theo đúng thứ tự
nghĩa vụ rồi kết nối ở trên, nên UPDATE con ngay sau chỉ nâng
khóa share giao dịch đã giữ. Nhiều chuyển trong một giao dịch lặp bước CAS
theo thứ tự hiệu ứng, ghi con ngay sau ghi đầu sổ của chuyển
đó. Guard dựa thứ tự này chỉ cho hàng của chính nó.

### ACL-B5 — Validator deferred tại commit

Constraint trigger deferred trên cả ba bảng, xét mỗi snapshot
đã xếp hàng tại commit sau toàn bundle:

- `active`: không hàng nghĩa vụ/kết nối nào.
- `closed`: đúng một nghĩa vụ sao lưu; mọi kết nối được nghĩa
  vụ tham chiếu nằm trong tập hàng kết nối; chủ mọi hàng kết
  nối (hàng 0011) là đúng tài khoản; `retained` exact tồn tại
  nghĩa vụ chờ trên kết nối; tác vụ exact tập chờ/thất bại
  (`pending` còn nghĩa vụ chờ, `finished`/`not_required`
  không còn chờ, `not_required` không thất bại và mọi trạng
  thái thuộc `departed`/`kept`/`self_delete_required`/
  `no_backup`, `finished` outcome `all_obligations_completed`
  iff không thất bại); dấu `deadline_expired` chỉ khi không
  còn thao tác cuối; `generation` không dưới sàn domain
  `minimum_generation` exact (đóng = 2 cộng mutation tối thiểu:
  xóa provider một, chuyển `deleted`/`transferred` hai,
  `pending_source_deletion`/chuyển `pending_deletion` một, dấu
  revoked gộp theo kết nối phân biệt, dấu hết hạn cộng một
  chung); kết nối có dấu revoked không còn nghĩa vụ chờ trên
  nó; chuyển chủ `pending_deletion`/`completed-deleted` buộc
  `last_event_at >= closed_at + 604800`.
- Khả thi thao tác cuối theo kind (đây là kiểm dấu vết thao
  tác **cuối** tại commit; dấu vết mọi thao tác trung gian do
  bước đầu sổ kế tiếp kiểm trong guard, ACL-B2, trước khi
  fingerprint bị ghi đè): confirm gen 2 + trạng thái
  ban đầu exact mọi nghĩa vụ + tác vụ pending iff có hạng mục
  chờ ban đầu; observe outcome gen >= 3 + đích ở đúng trạng
  thái thao tác tạo ra (`recorded_outcome_plausible`) + biên
  thời gian commit/timeout quanh hạn chuyển; revoked gen >= 3
  + kết nối trong tập + ít nhất một dấu revoked trên kết nối
  đó + không còn chờ trên nó; không thao tác cuối ở `closed`
  chỉ kết thúc hết hạn gen >= 3 + dấu `deadline_expired`.
- Snapshot hàng đầu sổ có thao tác cuối đòi mục
  `account_operation_ledger_entries` tồn tại tại commit khớp
  `(account_id, operation_id)` — genesis/observe time bỏ qua,
  không so fingerprint/family/kind/outcome của mục sổ. Snapshot
  hàng con không đòi mục sổ (snapshot đầu sổ của cùng bundle
  đòi).

Cấm ép constraint trigger `IMMEDIATE` rồi sửa hàng con cùng
giao dịch: mỗi snapshot xét khi trigger chạy, sửa sau đó chỉ
xét lại ở lần ghi đầu sổ/con tiếp theo. Validator + guard +
ma trận CHECK cùng gương trạng thái đã commit; lịch sử chuyển
do guard bảo đảm lúc ghi, validator không quét lại.

### ACL-B6 — Quy ước slice và checker

`check_static.py` có inventory/hash/marker/fixture riêng cho
0015: inventory bảng/cột/constraint/index/function/trigger
exact, hash chuẩn hoá đóng băng từng đối tượng + toàn file,
marker ACL-B1..ACL-B6 đúng một lần trong header, marker ngữ
nghĩa + biên số exact (2592000 ×1, 604800 ×9, trần generation,
cửa sổ đồng hồ 4 điểm, nil UUID ×14, giây nguyên ×5), gồm
marker pre-state phantom từng kind observe + revoked (đích
`FOR SHARE`, pha nguồn exact, pending chờ ≥1, kết nối trong
tập, thứ tự share-lock pending), marker dấu vết thao tác trước
từng kind (cổng `OLD.last_operation_kind`, share-lock nghĩa vụ
rồi kết nối đúng thứ tự, confirm sao lưu tồn tại + mọi nghĩa vụ
hiện có trạng thái ban đầu, provider `completed/deleted`,
transfer committed `pending_source_deletion`, source
`completed/transferred`, timeout `pending_deletion`, revoked
kết nối trong tập + ≥1 dấu + không còn chờ) và assertion guard
đầu sổ chỉ đọc `accounts` lúc genesis + nghĩa vụ/kết nối dấu
vết thao tác trước và đích observe, cấm
ALTER/EXECUTE động/early RETURN/`OR TRUE`, quét từ cấm + mảnh
identifier secret/plaintext/token/email/name/filename/push/
public/attestation/assertion/digest/password/OTP/PII/path/
grant/wipe/evidence trên code đã strip literal (`name` chỉ
`tg_table_name`, `path` chỉ `search_path`), fixture đột biến
gồm genesis sai mọi trục, deadline ±1, liên hệ ở
finished/not_required, sao lưu thứ hai, trùng space hai vai,
kết nối tham chiếu ngoài tập, `retained` lệch hai điểm, trạng
thái không tương thích từng hạng mục, observe time sớm, phantom
observe từng kind + revoked (pha nguồn nới thành trạng thái
kết quả, revoked 0 pending/kết nối ngoài tập, bỏ share-lock
đích, đảo thứ tự share-lock pending), dấu vết thao tác trước
từng kind (đảo cổng/điều kiện fail của kiểm dấu vết che
phantom-trùng lặp, đảo thứ tự share-lock nghĩa vụ-kết nối, bỏ
share-lock đích dấu vết, confirm trước INSERT kế hoạch/thiếu
sao lưu/trạng thái ban đầu nới, provider/transfer
committed/source/timeout thiếu ghi con, đích sao lưu dấu vết
bỏ, revoked không dấu nào/thiếu một phần còn chờ/dấu sai
kind/kết nối ngoài tập), thao tác cuối null không
hết hạn, sàn generation hạ/gộp revoked
sai, DELETE từng bảng, sửa trục kế hoạch, `retained`
false→true, cột cấm, ALTER, quoted lẫn hoa/thường, khoảng
trắng lạ, ký tự Kelvin, bọc nested block comment, và chấp nhận
từ cấm trong comment ngoài dollar-quote + reformat thuần túy.

## Nghĩa vụ tầng gọi

- **Tính đầy đủ inventory kế hoạch**: DB không chứng minh kế
  hoạch liệt kê mọi space sở hữu/đã tham gia, sao lưu và kết
  nối của tài khoản; tầng gọi liệt kê từ CSDL trong cùng giao
  dịch khóa hàng và trình kế hoạch đầy đủ. Chủ space sở hữu
  trong kế hoạch không kiểm ở commit vì chuyển chủ đổi chủ
  ngay trong bundle — tầng gọi chứng minh quyền sở hữu/tham
  gia lúc liệt kê. Kế hoạch thiếu hạng mục tầng gọi không liệt
  kê là lỗi tầng gọi, DB không phát hiện được.
- **Trần kế hoạch + cửa sổ**: `max_plan_items` chưa ratify,
  không cột policy; tầng gọi enforce trần tổng hạng mục + kết
  nối, cửa sổ grant 300 giây và cửa sổ bằng chứng hệ thống 900
  giây (CTO) trước khi ghi. Vượt trần từ chối toàn bộ, không
  cắt bớt.
- **Thẩm quyền đóng**: ảnh chụp Active, máy chính tin cậy,
  phương thức mật khẩu két/sinh trắc tập hiện tại, hạn chế chờ
  đổi email mất email cũ, không chuyển két đang hoạt động
  (`active_vault_transfer` suy từ aggregate chuyển két, chưa
  chứng minh được là chặn fail-closed) — toàn bộ phía tầng gọi
  qua cổng grant §4.4 `DeleteAccount`; DB chỉ ghi thiết bị/
  phương thức/danh tính liên hệ của fingerprint confirm.
- **Hiệu ứng đúng một lần đúng thứ tự**: thu hồi phiên/thiết
  bị tin cậy/passkey/push token khi đóng; hủy vật liệu broker
  của kết nối không giữ ngay khi đóng và của kết nối giữ khi
  nghĩa vụ chờ cuối trên nó terminal (chỉ hủy vật liệu dùng
  chung khi cả vòng đời space lẫn aggregate này hết nghĩa vụ
  trên kết nối); giữ/xóa email liên hệ; một email kết quả duy
  nhất qua sổ giao 0014 với người nhận liên hệ giữ lại của đúng
  lần đóng; audit 0004 `account_closed`/`deletion_task_finished`
  actor/chủ thể/mốc của thao tác nguồn. Hiệu ứng trùng vòng
  đời khử trùng ở outbox theo (tài khoản, loại hiệu ứng).
- **Khử trùng vĩnh viễn A-B-A**: sổ thao tác tài khoản họ
  `AccountClosure` tra trước thao tác, ghi sau kết cục trong
  cùng giao dịch; không tái dùng UUID giữa các không gian định
  danh thao tác cùng tài khoản; thử lại exact confirm không
  grant chỉ sau khi sổ + bản ghi nhận diện exact, cấm biến
  thành endpoint công khai dò trạng thái đóng.
- **Danh tính liên hệ**: registry danh tính email giữ liên hệ
  tách khỏi tài khoản đã đóng khi tác vụ chờ, xóa khi kết thúc,
  không giải phóng danh tính sau đóng; địa chỉ không bao giờ
  vào schema này.
- **Lỗi ngoài + rate limit**: một mã generic duy nhất
  `account.closure_not_available` cho mọi lý do, redact
  SQLSTATE/constraint/DETAIL/định danh khỏi API/log, không lộ
  tài khoản/space/kết nối/trạng thái đóng có tồn tại; endpoint
  xác nhận đóng rate-limit + cảnh báo AC-51 phía tầng gọi.
- **Job nền**: gọi observe time tại `deletion_deadline`, nộp
  bằng chứng kết cục khi provider/broker/vòng đời xác nhận
  (đường hệ thống nội bộ, cấm endpoint người dùng), backoff
  thử lại xóa thuộc tầng gọi chờ Smith.

## Bảo mật và riêng tư

Schema không chứa địa chỉ email, token, tên tệp/space, PII hay
nội dung người dùng: liên hệ/thiết bị là UUID mờ, space/kết nối
là FK định danh, mọi trục còn lại là tập đóng. Lỗi guard generic
không detail; vi phạm unique/FK/CHECK là lỗi PostgreSQL riêng
tầng gọi phải map mã generic + redact. Guard không chống role
quyền cao/tắt trigger — role/grant/RLS là slice sau. Giữ liên
hệ/token quá 30 ngày bị chặn bởi ma trận + chuyển hết hạn:
kết thúc xóa liên hệ khỏi hàng đầu sổ và `retained` về false
toàn bộ qua validator exact.

## Phương án khác

- **Một bảng JSONB kế hoạch**: loại — mất FK/unique từng hạng
  mục, ma trận trạng thái từng nghĩa vụ và chuyển trạng thái
  đóng theo đích không thực thi được trong DB.
- **Cột deadline chuyển chủ trên nghĩa vụ**: loại — suy exact
  `closed_at + 604800`, nhân đôi trục mời lệch.
- **Cột policy `max_plan_items`**: loại — giá trị chưa ratify,
  lưu snapshot bịa trần; tầng gọi enforce tới khi chốt.
- **PK nghĩa vụ (account, item_kind, space) nulls not
  distinct**: loại — không biểu diễn được khóa sao lưu/transfer
  và PostgreSQL 17 không có PK cột nullable; ba unique partial
  đúng ba khóa tự nhiên.
- **Validator chỉ trên đầu sổ**: loại — ghi con độc lập
  (release `retained`, sửa trạng thái) phải xét lại tập tại
  commit của chính giao dịch đó.

## Ánh xạ còn lại → phần sau

| Aggregate còn lại | Ghi chú |
| --- | --- |
| Vòng đời space (`lifecycle`) | Xóa/chuyển chủ space, hạn chế chờ đổi email, bằng chứng provider; bundle đóng tài khoản chuyển vòng đời từng space trước confirm cuối cùng |
| Sao lưu két (`vault_backup`) | Disposition trong kế hoạch đóng là khai tường minh, không suy từ aggregate sao lưu; slice riêng ánh xạ bản ghi sao lưu |
| Vé truy cập / lease nâng cao | Sau vòng đời space |
| Registry danh tính email | Đặt chỗ/giải phóng danh tính, liên hệ giữ lại của tác vụ xóa |
| Role/grant/RLS + runner | Khi G1 có DB thật dùng-một-lần |

## Kế hoạch chia việc

Slice này là một phần schema duy nhất qua vòng vai Tech Lead →
Dev → Reviewer → Security Bug Hunter → Tester → refactor, commit
sau khi vòng vai xong; không áp DB thật, không tick gate. Phần
tiếp theo theo thứ tự phụ thuộc aggregate (vòng đời space hoặc
sao lưu két) do Tech Lead chốt brief riêng.

## Kiểm thử

- `python3 backend/db/check_static.py`: slice 0015 có 191 kiểm
  tra tĩnh và 105 fixture đột biến (số thật lúc viết note; README
  ghi cùng số). Checker chỉ đọc SQL như text — không parse,
  không áp dụng PostgreSQL.
- Test domain `account_closure` chạy độc lập để xác nhận hành
  vi domain slice ánh xạ không đổi (slice không sửa domain).
- `git diff --check` + quét secret trên diff trước khi báo cáo.
- Chưa kiểm: parse/áp dụng PostgreSQL 17 thật, tích hợp
  CAS/đua unique/trigger/deadlock, EXPLAIN index — chờ môi
  trường DB dùng-một-lần ở G1 dữ liệu giả.

## Residual

- Tính đầy đủ inventory kế hoạch, quyền sở hữu/tham gia space
  lúc đóng và tập kết nối đầy đủ là bất biến tầng gọi; DB chỉ
  bắt nhất quán nội bộ của kế hoạch đã ghi (một sao lưu, trùng
  space/transfer, kết nối tham chiếu trong tập + đúng chủ,
  retained/task/sàn generation exact).
- `max_plan_items` chưa ratify: không cột policy, tầng gọi
  enforce; cửa sổ grant 300/bằng chứng 900 phía tầng gọi, DB
  không lưu cửa sổ bằng chứng (fingerprint domain cũng không
  mang cửa sổ).
- Thẩm quyền Active/máy chính/không chuyển két active/hạn chế
  chờ đổi email không lưu ở DB; guard đầu sổ chỉ đọc
  `accounts.created_at` genesis, dấu vết con của thao tác trước
  và pre-state đích nghĩa vụ/kết nối lúc observe, guard con chỉ
  đọc đầu sổ (kết
  nối con còn đọc nghĩa vụ cho `retained`).
- Hiệu ứng đúng một lần đúng thứ tự (thu hồi
  phiên/thiết bị/passkey, hủy vật liệu broker, email kết quả
  0014, audit 0004) và khử trùng A-B-A thuộc tầng gọi; validator
  chỉ đòi mục sổ thao tác tồn tại, không so
  fingerprint/family/kind/outcome.
- Registry danh tính liên hệ + không giải phóng danh tính sau
  đóng thuộc slice registry/tầng gọi; schema chỉ giữ định danh
  mờ khi tác vụ chờ.
- Lỗi ngoài duy nhất `account.closure_not_available` + redact
  SQLSTATE/constraint/DETAIL/định danh + rate-limit endpoint
  đóng thuộc tầng gọi; lỗi unique/FK/CHECK vẫn là lỗi
  PostgreSQL riêng phải map.
- INSERT con chỉ bị chặn ngoài cửa sổ đồng hồ quanh mốc
  confirm (đầu sổ gen 2): trong cửa sổ đó, giao dịch riêng sau
  khi confirm commit vẫn thêm được hàng con trạng thái ban đầu
  và mở rộng kế hoạch, guard không phân biệt được với bundle
  confirm gốc (như residual INSERT con 0014). Kiểm dấu vết
  confirm ở bước đầu sổ kế tiếp chỉ đòi sao lưu đã tồn tại +
  mọi nghĩa vụ hiện có ở trạng thái ban đầu, nên observe/expiry
  không chạy trước khi INSERT kế hoạch bắt đầu, nhưng kế hoạch
  INSERT thiếu hạng mục (chỉ sao lưu, thiếu space/kết nối không
  tham chiếu) vẫn không phân biệt được với kế hoạch nhỏ hơn hợp
  lệ — độ đầy đủ inventory là residual tầng gọi ở trên. Hệ quả
  ở ACL-B3:
  validator chỉ giữ tập mở rộng nhất quán nội bộ exact, hạng
  mục chờ thêm vào giữ tác vụ/`retained` tới khi terminal như
  hạng mục gốc, và kế hoạch dựng lại từ hàng con là tập đã mở
  rộng. Ngược lại bundle confirm ghi thiếu hàng con mà
  validator không phân biệt được với kế hoạch nhỏ hơn (thiếu
  space/kết nối không tham chiếu) vẫn commit được — tính đầy
  đủ/đúng inventory là residual tầng gọi ở trên, tầng gọi phải
  trình kế hoạch đầy đủ đúng một lần trong bundle confirm và
  không ghi thêm hàng con sau đó.
- Thứ tự chuẩn kế hoạch/kết nối không lưu; dựng lại sắp xếp
  chuẩn phía tầng gọi. Không index worker cho job nền quét
  tác vụ chờ; chi phí validator (quét nghĩa vụ/kết nối mỗi
  snapshot) và tranh chấp khóa lớp 5 vị trí đầu chưa đo.
- Backfill hàng genesis cho tài khoản có trước 0015 chưa thiết
  kế; trần `generation` 1000000000 là nháp dùng chung các
  slice; purge hàng đóng/retention sau kết thúc chờ Smith/pháp
  lý. Chưa parse/EXPLAIN chờ PostgreSQL 17 thật G1 dữ liệu giả.
