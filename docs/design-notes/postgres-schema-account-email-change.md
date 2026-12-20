# Design note: PostgreSQL schema đổi email tài khoản (slice 0012)

- **Issue/Epic:** DuetVault backend persistence, slice đổi email
  tài khoản (`email_change`, FR-02b)
- **Tác giả:** Dev (phần schema account email change)
- **Người duyệt:** Tech Lead (đã duyệt thu hẹp slice này đúng
  aggregate đổi email của một tài khoản, brief slice 0012);
  Reviewer / Security Bug Hunter / Tester duyệt tiếp trong
  vòng vai
- **Trạng thái:** Nháp
- **Liên quan:** design note slice 0001
  (`postgres-schema-foundation.md`, giao thức CAS/giao dịch/thứ
  tự khóa và quy ước schema dùng lại; bảng `accounts`,
  `account_operation_ledger_entries` và `app.guard_fail` của
  slice đó là tiền điều kiện), design note slice 0011 (kết nối
  cloud đứng đầu lớp khóa 5; slice này đặt hàng đổi email lên
  trước cả hàng kết nối cloud, xem EC-B4), domain
  `email_change` (`AccountEmailChangeRecord`, hai trạng thái
  `Idle`/`PendingSafetyWait`, bốn loại thao tác cuối, sàn chờ
  an toàn `EMAIL_CHANGE_SAFETY_WAIT_SECS` = 259200 và trần cửa
  sổ khẳng định OTP `OTP_ASSERTION_WINDOW_SECS` = 600 của
  `cto_policy`), domain `operation_ledger` (họ `EmailChange`:
  áp dụng/khởi tạo cặp `ChangeEmail` đúng biến thể + cặp danh
  tính, hủy/hoàn tất không cặp, ngoại lệ tiêu hao cho thử lại
  exact), domain `sensitive_action` (grant §4.4 hai biến thể
  `WithOldEmailAccess`/`WithoutOldEmailAccess`, hạn chế
  `PendingEmailChangeWithoutOldEmail`, đường thử lại riêng
  `authorize_pending_email_change_retry`), domain
  `account_audit_log` (slice 0004, bốn kind audit đổi email và
  ma trận actor của chúng)

> **Giới hạn bằng chứng.** Đây là nháp thiết kế kèm một file
> SQL nháp
> (`backend/db/migrations/0012_account_email_change.sql`). Chưa
> có DB thật, chưa chạy container, SQL chưa được PostgreSQL
> parse hay áp dụng, và tài liệu này **không phải bằng chứng
> G0/G1**, không tick gate nào. Mọi khẳng định "DB bảo đảm X"
> dưới đây nghĩa là "schema nháp được viết để bảo đảm X khi
> được áp dụng đúng sau slice 0001", chưa được chứng minh trên
> PostgreSQL 17 thật.

## Vấn đề

Domain `email_change` đã chốt aggregate đổi email của một tài
khoản (FR-02b): email hiện tại chỉ dưới dạng `EmailIdentityId`
(định danh bản ghi phía server gắn địa chỉ đã chuẩn hóa ở tầng
gọi, domain không chứa địa chỉ email hay PII), tối đa một lần
đổi đang chờ an toàn khi mất email cũ, áp dụng ngay khi còn
truy cập email cũ, hủy chờ qua đúng hai kênh (OTP email cũ
hoặc thiết bị tin cậy), hoàn tất sau deadline, và thao tác
cuối cho idempotency thử lại. Nhưng bản ghi đổi email chưa có
nơi lưu: chưa hàng nào giữ danh tính hiện tại/CAS của
aggregate, chưa unique nào giữ một danh tính hiện tại cho một
tài khoản và một đặt chỗ đích cho một lần chờ, chưa guard nào
bắt máy trạng thái bốn chuyển đóng hay sàn `generation` của
`rehydrate` dưới ghi đồng thời. Domain thuần không thực thi
được các điều đó; slice này ánh xạ đúng aggregate đó, không
hơn: mỗi trục lưu đúng một lần, trục suy ra được không nhân
đôi cột, không cột `updated_at`, không cột
secret/plaintext/token/địa chỉ email/PII/name/filename/push/
public/attestation/assertion/digest/password/OTP/path/grant/
wipe/evidence (checker quét từ cấm trên code đã strip
comment/string và unquote identifier, gồm dạng `public_*`/
`*_token` và mọi identifier mang các mảnh đó; `email` chỉ
được phép bên trong gốc `account_email_change*` của tên
bảng/constraint/index/trigger/function, các literal đóng
`vault_password`/`old_email_otp`/kind đổi email bị strip cùng
string literal nên không là cột hay định danh nào; trục danh
tính đặt tên `*_identity_id`, không trục nào mang địa chỉ).

Ứng viên slice khác bị loại ở vòng này: danh tính tạo tài
khoản/đặt chỗ danh tính (registry địa chỉ chuẩn hóa) là
aggregate riêng lớn hơn và slice này cố ý chỉ giữ định danh
danh tính mờ + unique mức định danh, để registry trọng tài
địa chỉ ở slice sau (xem Residual); vòng đời space quá lớn
cho một slice và hiệu ứng của đổi email không chạm khóa
space; sao lưu két/chuyển cloud/đóng tài khoản, thông báo và
vé truy cập để slice sau, xem bảng ánh xạ.

## Đề xuất

### Phạm vi slice

Một bảng mới trong schema `app`, **không ALTER nào** (không
chạm bảng của slice 0001–0011, kể cả không thêm cột danh tính
hiện tại vào `accounts`: hàng rào kỳ vọng khi dựng lại suy từ
hàng tài khoản + hàng này ở tầng gọi), một file SQL thuần
PostgreSQL 17, `BEGIN … COMMIT`, không role/grant/runner/
dependency, áp dụng chỉ sau slice 0001 (cần `app.accounts`,
`app.account_operation_ledger_entries` và `app.guard_fail`;
slice 0002–0011 không phải tiền điều kiện của SQL này, chỉ là
các lớp khóa kề trong giao thức ghi):

| Đối tượng | Vai trò trong slice |
| --- | --- |
| `account_email_changes` | Một hàng mỗi tài khoản, trải phẳng `AccountEmailChangeRecord`: PK `account_id` FK tới `accounts`, `current_identity_id` UNIQUE riêng, `generation` 1..1000000000, `created_at`/`last_event_at` giây nguyên (không `updated_at`), `state_kind` đóng `idle`/`pending_safety_wait` + sáu trục chờ (change, đích, mốc hiệu lực, giây chờ, thiết bị khởi tạo, phương thức khởi tạo), và thao tác cuối trải phẳng mười trục all-or-none: định danh, kind đóng 4 giá trị, outcome đóng 4 giá trị khớp 1-1 kind, `recorded_at` bằng `last_event_at` khi có thao tác, thiết bị, method, change, kênh hủy, từ/tới danh tính. Partial unique `(pending_to_identity_id) WHERE state_kind = 'pending_safety_wait'`; partial index `(pending_effective_at) WHERE state_kind = 'pending_safety_wait'`. |

Genesis là INSERT trực tiếp hàng `idle` trong bundle tạo tài
khoản: `generation = 1`, sáu trục chờ null, mười trục thao
tác cuối null, `created_at = last_event_at` trong cửa sổ
đồng hồ DB và bằng đúng `accounts.created_at` đọc `FOR
SHARE`. Không mặc định nào trong DB: tầng gọi truyền tường
minh mọi trục như domain, schema không có `DEFAULT`.

### Dựng lại trục domain từ cột

Mọi trục của `AccountEmailChangeRecord` dựng lại được từ hàng
này, kể cả năm trục suy không có cột riêng:

| Trục domain | Nguồn trên hàng |
| --- | --- |
| `account_id` | `account_id` (PK/FK) |
| `current_email` | `current_identity_id` |
| `generation`, `created_at`, `last_event_at` | cột cùng tên |
| `state = Idle` | `state_kind = 'idle'`, sáu trục chờ null |
| `pending.change_id` / `pending.to` | `pending_change_id` / `pending_to_identity_id` |
| `pending.effective_at` / `pending.safety_wait_secs` | `pending_effective_at` / `pending_safety_wait_secs` |
| `pending.initiated_by_device` / `pending.initiation_method` | `pending_initiated_by_device_id` / `pending_initiation_method` |
| **suy 1:** `pending.from` | `current_identity_id` khi đang chờ (ma trận `recorded_floor` bắt `last_operation_from_identity_id = current_identity_id` ở khởi tạo và guard CAS giữ danh tính hiện tại bất biến suốt lần chờ) |
| **suy 2:** `pending.initiated_at` | `last_event_at` khi đang chờ, bằng luôn `last_operation_recorded_at` của thao tác khởi tạo (ma trận mốc bắt `recorded_at = last_event_at`; hiệu epoch `effective_at − last_event_at = safety_wait_secs` ghim mốc khởi tạo) |
| `last_operation.id` / `outcome` / `recorded_at` | `last_operation_id` / `last_operation_outcome` / `last_operation_recorded_at`, cả mười trục null đúng genesis |
| fingerprint áp dụng: device/method/from/to | `last_operation_device_id` / `last_operation_method` / `last_operation_from_identity_id` / `last_operation_to_identity_id`, kind `apply_with_old_email_access` mã hóa biến thể |
| fingerprint khởi tạo: device/method/from/to/change | các trục thao tác cuối cùng tên, kind `initiate_without_old_email_access` |
| **suy 3:** fingerprint khởi tạo `effective_at` | `pending_effective_at` khi đang chờ (thao tác cuối của hàng chờ luôn là khởi tạo của chính lần chờ đó, `recorded_floor` bắt pending khớp fingerprint từng trục) |
| fingerprint hủy: change/channel/device/from/to | `last_operation_change_id` / `last_operation_cancellation_channel` / `last_operation_device_id` / from / to |
| fingerprint hoàn tất: change/from/to | `last_operation_change_id` / from / to, device/method/channel null |
| **suy 4:** `resulting_current_email` | `current_identity_id` ở mọi hình dạng (áp dụng/hoàn tất: đích đã thành hiện tại, `recorded_floor` bắt `to = current`; khởi tạo/hủy: vẫn email cũ, bắt `from = current`; genesis: chưa thao tác) |
| **suy 5:** hạn chế `PendingEmailChangeWithoutOldEmail` | `state_kind = 'pending_safety_wait'`; `idle` suy hạn chế `None`. Không cột hạn chế riêng: một nguồn sự thật duy nhất là trạng thái, tầng gọi suy trong giao dịch của thao tác nhạy cảm, không cache/request |
| không trục nào | Không `base_generation`/`resulting_generation`: domain record không mang hai trục đó (khác kết nối cloud 0011) nên slice không bịa; `generation` của hàng là thế hệ duy nhất, CAS +1 ở guard là đủ |

### Trục đóng

- `state_kind` ∈ {`idle`, `pending_safety_wait`} đúng
  `EmailChangeState`; `pending_initiation_method` null hoặc ∈
  {`vault_password`, `recovery_key`} đúng phương thức khởi tạo
  biến thể mất email cũ (sinh trắc học/`Unknown` không có
  literal, bị từ chối fail-closed); `last_operation_kind` null
  hoặc ∈ {`apply_with_old_email_access`,
  `initiate_without_old_email_access`, `cancel_pending`,
  `complete_pending`} đúng bốn biến thể fingerprint;
  `last_operation_outcome` null hoặc ∈ {`applied`,
  `pending_initiated`, `pending_cancelled`,
  `pending_completed`} khớp 1-1 kind ở CHECK riêng
  `kind_outcome` (cả hai null đúng genesis);
  `last_operation_method` null hoặc ∈ {`vault_password`,
  `biometric_current_set`, `recovery_key`};
  `last_operation_cancellation_channel` null hoặc ∈
  {`old_email_otp`, `trusted_device`} đúng hai kênh hủy.
- Ma trận trạng thái hai chiều bằng `num_nonnulls` phản chiếu
  `rehydrate`: `idle` không trục chờ nào trong sáu trục;
  `pending_safety_wait` có change/đích/mốc hiệu lực/giây
  chờ/phương thức non-null, đích khác danh tính hiện tại,
  `pending_safety_wait_secs >= 259200` (sàn
  `EMAIL_CHANGE_SAFETY_WAIT_SECS`, **không trần bịa**: chặn
  trên chính sách chưa chốt, xem Residual), hiệu epoch
  `EXTRACT(EPOCH FROM pending_effective_at) − EXTRACT(EPOCH
  FROM last_event_at) = pending_safety_wait_secs` exact (không
  cộng interval, để mốc hiệu lực không trôi theo lịch/DST),
  khởi tạo `vault_password` bắt thiết bị non-null, khởi tạo
  `recovery_key` thiết bị tùy chọn (máy lạ không thiết bị đăng
  ký được), sinh trắc học không tồn tại ở nhánh chờ.
- Ma trận thao tác cuối all-or-none trên mười trục, hai chiều
  theo kind bằng `num_nonnulls`: chưa thao tác thì cả mười
  null; áp dụng mang thiết bị + method
  `vault_password`/`biometric_current_set`, change/kênh null;
  khởi tạo mang change + method/thiết bị đúng hình dạng chờ
  (`vault_password` bắt thiết bị, `recovery_key` tùy chọn,
  sinh trắc học bị loại bởi tập method của nhánh), kênh null;
  hủy mang change + kênh, method null, thiết bị null đúng kênh
  `old_email_otp` và non-null đúng kênh `trusted_device`;
  hoàn tất chỉ mang change, thiết bị/method/kênh null. Từ/tới
  danh tính non-null đúng khi có thao tác và luôn khác nhau.
  Thiết bị là UUID mờ không FK (độ tin cậy thiết bị là thẩm
  quyền tầng gọi suy từ sổ thiết bị, không phải FK ở slice
  này; FK cũng không chứng minh thiết bị còn trusted lúc ghi).
- Ma trận khả thi + sàn `generation` chính xác theo
  `rehydrate`, hai chiều (`recorded_floor`): chưa thao tác chỉ
  `idle` `generation = 1` `last_event_at = created_at`; áp
  dụng `idle` sàn 2 đích là danh tính hiện tại; khởi tạo
  `pending_safety_wait` sàn 2 nguồn là danh tính hiện tại và
  trục chờ khớp fingerprint exact (change/đích/method bằng,
  thiết bị `IS NOT DISTINCT FROM`); hủy `idle` sàn 3 nguồn là
  danh tính hiện tại; hoàn tất `idle` sàn 3 `recorded_at >
  created_at` đích là danh tính hiện tại. Hàng `idle` mà thao
  tác cuối là khởi tạo, và hàng chờ mà thao tác cuối khác khởi
  tạo, không khớp nhánh nào. `created_at ≤ last_event_at`,
  `recorded_at = last_event_at ≥ created_at` khi có thao tác,
  mọi mốc giây nguyên, mọi UUID non-nil kể cả trục nullable.
  Trần `generation` 1000000000 là trần nháp của slice.

### Unique trọng tài và index

- PK `account_id`: một hàng đổi email mỗi tài khoản, không
  hàng thứ hai, không tái dùng sau đóng tài khoản (DELETE cấm,
  xem EC-B2). Định danh thao tác khử trùng vĩnh viễn theo khóa
  `(account_id, operation UUID)` thuộc sổ thao tác tài khoản
  của tầng gọi, không phải unique trên hàng này (hàng chỉ nhớ
  thao tác cuối, A-B-A thuộc tầng gọi); định danh change cũng
  không unique trên hàng này vì hàng chỉ nhớ lần chờ/thao tác
  cuối, không tái dùng `change_id` là nghĩa vụ tầng gọi sinh
  phía server.
- UNIQUE `current_identity_id`: một danh tính là email hiện
  tại của tối đa một tài khoản. Partial unique
  `(pending_to_identity_id) WHERE state_kind =
  'pending_safety_wait'`: một danh tính là đích đặt chỗ của
  tối đa một lần chờ, suất giải phóng khi hủy/hoàn tất về
  `idle`. Partial index `(pending_effective_at) WHERE
  state_kind = 'pending_safety_wait'` cho quét hoàn tất tới
  hạn. Chưa EXPLAIN (không DB thật): chi phí ghi/validator
  chưa đo.
- **Giới hạn unique mức định danh, ghi rõ:** hai unique trên
  trọng tài `EmailIdentityId`, không chứng minh duy nhất địa
  chỉ đã chuẩn hóa (hai định danh khác nhau cho cùng một địa
  chỉ chuẩn hóa vẫn qua DB nếu tầng gọi mint sai — cấm mint
  danh tính thứ hai là nghĩa vụ tầng gọi/registry sau), không
  chặn chéo vai (một danh tính đang là hiện tại của tài khoản
  này vẫn có thể là đích chờ của tài khoản khác ở mức DB, và
  ngược lại: trọng tài chéo vai thuộc registry đặt chỗ danh
  tính slice sau, khả dụng ở tầng gọi phải suy đúng vai giữ
  đích trong cùng giao dịch), và không giải phóng danh tính
  khi đóng tài khoản (hàng không bị xóa, danh tính hiện tại
  vẫn giữ suất unique sau đóng: giải phóng/cách ly email cũ
  thuộc slice đóng tài khoản + registry sau, xem Residual).

Unique/FK/CHECK vi phạm là lỗi PostgreSQL riêng (SQLSTATE/tên
constraint/`DETAIL` riêng), **không** phải lỗi guard generic
qua `app.guard_fail`. Tầng gọi rollback, map các lỗi
constraint đó sang mã generic phía ngoài, redact tên
constraint/SQLSTATE/`DETAIL`/định danh khỏi API/log, rồi phân
loại lại trong giao dịch mới (thử lại exact, xung đột, hay
lỗi thật) bằng sổ khử trùng vĩnh viễn của nó. Không
`ON CONFLICT`/upsert ở đâu cả: va unique là tín hiệu phân
loại lại, không phải đường ghi tắt — đặc biệt va unique lúc
hoàn tất giữ nguyên lần chờ, không tự hủy (xem Nghĩa vụ tầng
gọi).

### Quy ước dùng lại từ slice 0001/0003–0011

UUID do ứng dụng cấp tường minh, cấm UUID nil mọi trục định
danh kể cả nullable; mốc `timestamptz` giây nguyên; tập đóng
là `text` + CHECK; FK duy nhất `ON DELETE RESTRICT ON UPDATE
NO ACTION`, không FK deferred nào trong slice này; guard raise
một thông điệp generic qua `app.guard_fail`, không `DETAIL`,
không giá trị hàng; cấm cột secret/plaintext/token/địa chỉ
email/PII/name/filename/push/public/attestation/assertion/
digest/password/OTP/path/grant/wipe/evidence (checker quét từ
cấm trên code đã strip comment/string và unquote identifier,
gồm dạng `public_*`/`*_token` và identifier mang mảnh cấm;
`email` chỉ trong gốc `account_email_change*`, literal đóng đã
strip); không role/grant/RLS, không runner, không `DEFAULT`
nào — mọi giá trị do tầng gọi cấp. Cửa sổ đồng hồ DB [−300
giây, +60 giây] tại đúng hai điểm: mốc sự kiện genesis và mốc
sự kiện của mỗi UPDATE, chống backdate/future-date một
genesis hay chuyển trạng thái. Giao dịch chờ quá cửa sổ phải
fail và thử lại mốc tươi, kết cục không-ghi (thử lại exact)
không bị ảnh hưởng.

## Guard trong DB (EC-B1..EC-B6)

### EC-B1 — Genesis

INSERT chỉ genesis: `generation = 1`, `state_kind = 'idle'`,
sáu trục chờ null, mười trục thao tác cuối null,
`created_at = last_event_at` với mốc sự kiện trong cửa sổ
đồng hồ, và `created_at` bằng đúng `accounts.created_at` đọc
`FOR SHARE` trong chính guard — hàng đổi email chỉ sinh cùng
bundle tạo tài khoản, không genesis muộn cho tài khoản cũ.
Genesis **không đòi mục sổ thao tác** (chưa thao tác nào, sổ
họ `EmailChange` không có mục genesis; validator EC-B5 bỏ qua
snapshot không thao tác). Genesis muộn không backdate/fresh-
date được; backfill là slice riêng thay guard tường minh,
ngoài phạm vi slice này. Guard genesis một mình không chứng
minh thẩm quyền tạo tài khoản, đặt chỗ danh tính email đầu
tiên hay phần còn lại của bundle — chúng thuộc giao dịch tầng
gọi.

### EC-B2 — CAS bốn chuyển đóng, cấm DELETE

UPDATE đúng +1 `generation`, định danh thao tác mới
`IS NOT DISTINCT FROM` cũ bị chặn (null-safe: hàng genesis
vẫn đòi thao tác đã ghi, tái dùng định danh thao tác cuối bị
chặn), `account_id` và `created_at` bất biến từng trục,
`last_event_at` không lùi và trong cửa sổ đồng hồ, đúng một
trong bốn chuyển đóng:

1. Áp dụng còn email cũ `idle → idle`: kind
   `apply_with_old_email_access`, danh tính hiện tại mới bằng
   `last_operation_to_identity_id`, nguồn ghi bằng danh tính
   hiện tại cũ, sáu trục chờ null.
2. Khởi tạo mất email cũ `idle → pending_safety_wait`: kind
   `initiate_without_old_email_access`, danh tính hiện tại
   không đổi và bằng nguồn ghi, trục chờ khớp fingerprint
   exact (change/đích/method bằng, thiết bị `IS NOT DISTINCT
   FROM`).
3. Hủy chờ `pending_safety_wait → idle`: kind
   `cancel_pending`, danh tính hiện tại không đổi và bằng
   nguồn ghi, đích ghi bằng `OLD.pending_to_identity_id`,
   change ghi bằng `OLD.pending_change_id`, sáu trục chờ bị
   xóa, **không điều kiện deadline** — hủy tại/sau
   `effective_at` được phép miễn lần chờ chưa hoàn tất, đua
   hủy/hoàn tất giải quyết bằng CAS `generation`.
4. Hoàn tất chờ `pending_safety_wait → idle`: kind
   `complete_pending`, danh tính hiện tại mới bằng
   `OLD.pending_to_identity_id` và bằng đích ghi, nguồn ghi
   bằng danh tính hiện tại cũ, change ghi bằng
   `OLD.pending_change_id`, sáu trục chờ bị xóa, và
   `NEW.last_event_at >= OLD.pending_effective_at` (biên bằng
   qua được, trước deadline không khớp nhánh).

Áp dụng/khởi tạo từ hàng đang chờ, hủy/hoàn tất từ hàng
`idle`, sai `change_id`, hủy đổi danh tính hiện tại và hoàn
tất trước deadline không khớp nhánh nào. DELETE cấm mọi trạng
thái. Thử lại exact là kết cục không-ghi của tầng gọi/domain,
không bao giờ tới UPDATE này; ghi phát lại fail ngay ở
`generation`.

### EC-B3 — Guard không đọc hàng khác ngoài genesis

Guard chỉ đọc đúng một hàng khác: `accounts.created_at` ở
genesis dưới `FOR SHARE` (EC-B1). Không trạng thái tài khoản
(`Active`/`Inactive`), không độ tin cậy thiết bị, không hàng
registry danh tính/đặt chỗ, không hàng space nào được đọc ở
UPDATE; validator EC-B5 là nơi duy nhất đọc sổ thao tác.
Thẩm quyền là tầng gọi/domain mint+kiểm cùng giao dịch (ảnh
chụp, grant §4.4, khẳng định OTP/hủy, khả dụng danh tính —
xem Nghĩa vụ tầng gọi). Đòi hàng rào sống ở DB sẽ cần tiền
điều kiện slice thiết bị/registry và vẫn không chứng minh
được khẳng định OTP/grant; ghi sai thẩm quyền mà hình dạng
đúng vẫn qua DB — residual của mọi slice schema, ghi rõ ở
Residual.

### EC-B4 — Giao thức ghi và thứ tự khóa

Đầu sổ lớp 1/2/4/4b/4c/4d mà bundle chạm tới khóa và ghi
theo thứ tự lớp trước aggregate nguồn lớp 5; trong lớp 5:
hàng đổi email **đứng đầu** (nhiều tài khoản theo `account_id`
tăng dần), rồi hàng kết nối cloud theo id tăng dần, hàng
space, membership, cấu hình, lời mời, upload, xóa tệp; mục
audit/outbox/sổ thao tác ghi sau lớp 5, không khóa đầu sổ lần
đầu ở bước đó. Một giao dịch mỗi bundle; nhiều chuyển trong
một giao dịch lặp bước CAS theo thứ tự hiệu ứng. Guard không
khóa hộ tầng gọi bất kỳ hàng nào khác ngoài khóa `FOR SHARE`
genesis của chính nó; giao thức trên là nghĩa vụ tầng gọi để
tránh deadlock và để snapshot đọc dưới khóa là bản sống tại
điểm ghi.

Lý do hàng đổi email đứng đầu lớp 5, trước cả hàng kết nối
cloud (thứ tự slice 0011 đã chốt cho bundle không chạm đổi
email): hạn chế chờ đổi email suy từ trạng thái hàng này chặn
thêm thiết bị và tạo/kết nối lại cloud trong cùng bundle phía
sau, và hoàn tất/hủy quyết danh tính hiện tại mà phần còn lại
của bundle đọc (phiên gắn danh tính cũ, thông báo phía còn
lại trong space liệt kê space sau khi trạng thái đã quyết),
nên bundle đổi email tự nhiên khóa hàng của nó trước rồi mới
tới kết nối/space. Một bundle phía cloud/space nếu khóa hàng
kết nối/space trước rồi mới đọc/khóa hàng đổi email để suy
hạn chế/danh tính hiện tại sẽ đảo thứ tự với bundle trên và
hai giao dịch deadlock nhau; chốt đổi email trước kết nối
cloud cho mọi bundle chạm cả hai là thứ tự toàn cục duy nhất
tránh được đảo đó. Nhiều tài khoản trong một bundle (đóng
tài khoản chạm nhiều hàng, chuyển chủ) khóa theo `account_id`
tăng dần vì cùng lý do A-B-A. Bundle không chạm đổi email giữ
nguyên thứ tự kết nối cloud → space → membership → cấu hình →
lời mời → upload → xóa tệp của các slice trước. Va unique
(PK, danh tính hiện tại, đích chờ) là lỗi PostgreSQL riêng:
rollback, map lỗi generic phía ngoài với chi tiết constraint
đã redact, phân loại lại trong giao dịch mới; không
`ON CONFLICT`/upsert ở đâu cả.

### EC-B5 — Validator deferred tại commit

Validator chạy tại commit, sau toàn bộ bundle, nên mục sổ
thao tác ghi quanh hàng đổi email theo thứ tự bundle đều
được. Mỗi snapshot xếp hàng **có** `last_operation_id`
non-null: mục `account_operation_ledger_entries` tồn tại với
`account_id` và `operation_id = last_operation_id` của chính
snapshot đó, nên thao tác trung gian bị bỏ khỏi sổ không
commit nấp sau thao tác sau được. Snapshot genesis không thao
tác bị bỏ qua — genesis không đòi mục sổ. Fingerprint/family/
kind/outcome/`resulting_generation`/`recorded_at` của mục sổ
không so: slice 0001 không đóng các trục text đó cho họ
`EmailChange`, chỉ pattern của chúng, nên không bịa taxonomy
chuỗi; khử trùng vĩnh viễn vẫn thuộc giao thức sổ của tầng
gọi (residual).

Validator một mình không phải toàn bộ `rehydrate` của domain:
lịch sử chuyển do guard giữ lúc ghi, không quét lại tại
commit; validator + guard + ma trận CHECK cùng phản chiếu
trạng thái đã commit. Trigger chỉ nằm trên bảng đổi email,
nên tài khoản không có hàng đổi email nào là vô hình ở đây:
account ⇒ hàng genesis là nghĩa vụ bundle tạo tài khoản của
tầng gọi, nhưng một bundle đã ghi hàng với thao tác đã ghi mà
thiếu mục sổ thao tác thì không commit qua validator được.

### EC-B6 — Quy ước slice và checker

Lỗi guard generic một mã qua `app.guard_fail`, không
`DETAIL`, không giá trị hàng, không phân biệt generation
lệch, chuyển cấm hay mục sổ thiếu; unique/FK/CHECK là lỗi
PostgreSQL riêng, tầng gọi map generic + redact như trên. Cửa
sổ đồng hồ đúng hai điểm genesis/UPDATE. Không
role/grant/RLS/runner, không `DEFAULT`, không `updated_at`,
không ALTER/`ON CONFLICT`/`gen_random_uuid`, không EXECUTE
động, không early RETURN, không `OR TRUE`. `check_static.py`
mở rộng theo mẫu slice 0011: inventory chính xác bảng/cột
(kiểu + nullability)/constraint/index/function/trigger gồm
deferred, hash chuẩn hoá đóng băng từng object + toàn file,
marker EC-B1..EC-B6 và mọi trần số (`generation`
1..1000000000, sàn chờ 259200, cửa sổ đồng hồ −300/+60) với số
lần xuất hiện chính xác; quét từ cấm trên code đã strip
comment/string và unquote identifier, gồm dạng `public_*`/
`*_token`, identifier mang mảnh cấm, và `email` chỉ được phép
bên trong gốc `account_email_change*` (literal đóng đã strip).
Chuẩn hoá hash chỉ gập khoảng trắng PostgreSQL
(space/tab/newline/CR/FF) và chữ thường ASCII: khoảng trắng
Unicode (non-breaking space, vertical tab, em space — kể cả
khi đứng cạnh dấu câu/`::` hay ở cuối file) và ký tự giống
chữ (Kelvin sign thay `k`) là ký tự định danh ở PostgreSQL
nên bị từ chối, không được coi là reformat. Mutation fixtures
chứng minh checker từ chối biến thể yếu đi và chấp nhận từ
cấm chỉ trong comment cùng reformat thuần túy.

## Nghĩa vụ tầng gọi

DB slice này không tự cấp quyền đổi email, không lưu hay
chứng minh khẳng định/bằng chứng nào, và không giữ địa chỉ
email nào. Tầng gọi/domain mint và kiểm mọi thẩm quyền trong
cùng giao dịch/CAS với lần ghi hàng đổi email:

- **Ảnh chụp `Active` fail-closed:** ảnh chụp (tài khoản,
  trạng thái tài khoản, danh tính hiện tại phía hàng tài
  khoản, hạn chế) suy từ CSDL/server trong cùng giao dịch,
  không trường nào từ request; tài khoản phải `Active` ở mọi
  chuyển kể cả hủy/hoàn tất, `Inactive`/`Unknown` fail-closed;
  danh tính hiện tại trên ảnh chụp khớp aggregate (thử lại:
  khớp kết cục đã ghi), hạn chế trên ảnh chụp khớp hạn chế suy
  từ trạng thái hàng này, lệch là `SnapshotMismatch` thay vì
  lấy phía thấp hơn. Hàng rào kỳ vọng khi dựng lại
  (`ExpectedEmailChangeBinding`: tài khoản/danh tính hiện
  tại/`generation`) suy độc lập từ hàng tài khoản + hàng này
  dưới khóa, không chép từ bản ghi/request; aggregate/bản ghi
  không `Clone`/cache qua request.
- **Hạn chế chờ đổi email:** khi hàng đang
  `pending_safety_wait`, hạn chế
  `PendingEmailChangeWithoutOldEmail` suy từ trạng thái để
  cổng §4.4 chặn **hợp hai danh sách** CTO-EMAIL-01: chỉ bốn
  enum phòng thủ `CancelEmailChange`/`LockAccount`/
  `RevokeDevice`/`RevokeMember` qua được hạn chế (cộng đường
  thử lại khởi tạo riêng ở bullet grant dưới đây), mọi enum
  §4.4 còn lại đều bị cổng chặn trong chờ, gồm `AddDevice`/
  `ConnectCloud`/`DisconnectCloud` — cả ba đều nằm trong enum
  §4.4 với `allowed_during_email_change_wait=false`, nên thêm
  thiết bị, kết nối cloud và **ngắt cloud đều bị chặn** khi
  đang chờ. Riêng enrollment thiết bị hiện chưa tiêu thụ grant
  `AddDevice` (enum chưa có aggregate tiêu thụ) nên tầng gọi
  vẫn tự chặn enrollment trong chờ tới khi đường đó tiêu thụ
  grant, không dựa vào cổng chặn hộ phần chưa qua cổng. Hạn
  chế trình cho cổng suy từ CSDL/aggregate trong giao dịch của
  thao tác nhạy cảm, không cache hay lấy từ request; phiên
  chỉ-OTP không bao giờ ánh xạ thành thiết bị tin cậy.
- **Grant §4.4 đúng biến thể/cặp/UUID/cờ thử lại:** áp dụng
  chỉ grant biến thể `WithOldEmailAccess` (thiết bị tin cậy +
  mật khẩu két/sinh trắc học), khởi tạo chỉ biến thể
  `WithoutOldEmailAccess` (mật khẩu két trên thiết bị tin cậy,
  hoặc khóa khôi phục kể cả máy lạ; sinh trắc học bị từ chối),
  gắn exact tài khoản/cặp danh tính hiện tại-đích/UUID thao
  tác trùng `EmailChangeOperationId`, nghĩa vụ đúng tập đóng
  của biến thể, phương thức/thiết bị nhất quán biến thể, cửa
  sổ chứa `now` và không quan sát trước mốc sự kiện cuối.
  **Cờ thử lại bất đối xứng có chủ đích:** thử lại khởi tạo
  đang chờ trình cờ `true` qua đường riêng
  `authorize_pending_email_change_retry` với binding suy từ
  bản ghi `last_operation`/`pending_change` trong cùng giao
  dịch, không chép request, và chỉ sau khi sổ + bản ghi đã
  nhận diện exact — đường thường ở cổng §4.4 vẫn chặn mọi
  `ChangeEmail` khi đang chờ kể cả thử lại exact; khởi tạo
  mới, áp dụng mới và thử lại áp dụng trình cờ `false` qua
  đường thường (sau áp dụng aggregate `Idle`/hạn chế `None`
  nên không cần đường riêng). Lệch cờ là `GrantMismatch` ngay
  ở bước gắn kết. Aggregate kiểm lại toàn bộ, không tin grant
  mù quáng. Hủy/hoàn tất không nhận grant.
- **OTP tươi đúng mục đích, tiêu hao một lần:** áp dụng đòi
  khẳng định OTP đã xác minh ở **cả** email cũ (mục đích
  `OldEmailForChange`) và email mới (`NewEmailForChange`),
  khởi tạo đòi OTP email mới, hủy kênh email cũ đòi OTP email
  cũ gắn exact `change_id`; hai mục đích là hai khẳng định
  riêng, khẳng định mục đích này không trình được cho mục đích
  kia kể cả cùng danh tính, OTP email mới/khóa khôi phục/
  passkey-only không hủy được. Chỉ mint khẳng định sau khi
  server xác minh thật mã đúng hộp thư của danh tính đó và
  đúng mục đích, `observed_at` là giờ server xác minh, cấm
  dựng từ cờ máy khách; cửa sổ checked không vượt trần chính
  sách 600 giây (`OTP_ASSERTION_WINDOW_SECS`), chứa `now`,
  không quan sát trước mốc sự kiện cuối. Mã OTP tiêu hao **một
  lần** ngay khi xác minh, kể cả khi aggregate sau đó từ chối,
  gắn hộp thư/mục đích/tài khoản/thao tác và giới hạn lần thử;
  khẳng định tươi ở thử lại phải là lần xác minh mã mới, không
  xác minh lại cùng mã. Khẳng định hủy thiết bị tin cậy chỉ
  mint khi thiết bị thuộc đúng tài khoản, chưa thu hồi, độ tin
  cậy `TrustedPrimary`/`TrustedSecondary` với phiên thiết bị
  tin cậy tại thời điểm xác minh trong CSDL (cơ chế G2); không
  đòi mật khẩu két/sinh trắc học cho hủy.
- **Khả dụng/đặt chỗ nguyên tử ở registry:** duy nhất trên
  email đã chuẩn hóa và đặt chỗ danh tính đích phải cùng giao
  dịch/CAS `generation` với lần ghi hàng này + audit + outbox
  hiệu ứng; hai unique mức định danh của slice này là trọng
  tài phụ, không thay registry. Khả dụng suy từ CSDL trong
  giao dịch đó, không từ request, theo đúng vai giữ đích:
  `Available` khi đích trống hoặc chính tài khoản này giữ đúng
  vai của chuyển đang xét (thử lại khởi tạo/hoàn tất: đặt chỗ
  của đúng lần chờ này; thử lại áp dụng/thử lại hoàn tất: danh
  tính hiện tại của chính tài khoản), `Unavailable` khi tài
  khoản khác hoặc lần chờ khác giữ đích — kể cả giữ chéo vai
  hiện tại/đích mà DB slice này không chặn — `Unknown` khi
  không xác định được; cấm ánh xạ đặt chỗ/danh tính của chính
  mình thành `Unavailable`. Chỉ `Available` qua được;
  `Unavailable`/`Unknown` từ chối và giữ nguyên lần chờ, không
  tự hủy. Hủy không nhận khả dụng. **Xung đột duy nhất phát
  hiện lúc hoàn tất giữ nguyên lần chờ** (không tự hủy, không
  đổi email) chờ xử lý ở tầng gọi/Smith; va unique ở DB cũng
  rollback + phân loại lại giao dịch mới, không upsert.
- **Chuẩn hóa một hàm, một danh tính mỗi địa chỉ:** chuẩn hóa
  phải là **một** hàm canonical duy nhất dùng chung cho đăng
  ký/đổi email/đăng nhập/lời mời, mỗi địa chỉ chuẩn hóa đúng
  một `EmailIdentityId` toàn cục (cấm mint danh tính thứ hai
  cho cùng địa chỉ chuẩn hóa để lách duy nhất/same-email);
  server tự phân giải danh tính đích từ địa chỉ chuẩn hóa và
  tự sinh `change_id`/`operation_id` CSPRNG không tái dùng —
  cấm nhận `EmailIdentityId`/`change_id`/`operation_id` từ
  request làm thẩm quyền. Cách ly email cũ và việc email cũ
  đăng ký lại tài khoản khác chờ Smith/registry sau, đóng
  fail-closed hiện tại.
- **Hoàn tất chỉ endpoint xác thực chủ/job nội bộ:**
  `complete_pending` cố ý không nhận grant/OTP nên endpoint/
  job gọi nó phải tự xác thực chủ tài khoản hoặc là job nội bộ
  chạy sau deadline trong cùng giao dịch/CAS; `change_id`/
  `operation_id` không phải capability và cấm endpoint không
  xác thực gọi hoàn tất/thử lại hoàn tất (oracle trạng thái +
  hoàn tất thay chủ). Job quét tới hạn dùng partial index mốc
  hiệu lực nhưng vẫn phải qua ảnh chụp `Active` + khả dụng +
  CAS từng hàng, không hoàn tất hàng loạt mù theo index.
- **Hiệu ứng đúng một lần, đúng thứ tự đóng, cùng bundle:**
  áp dụng ngay: audit, thay danh tính hiện tại, vô hiệu phiên
  gắn danh tính cũ, thông báo email cũ, thông báo email mới,
  thông báo phía còn lại trong space; khởi tạo chờ: audit,
  đặt chỗ danh tính mới, thông báo email cũ, thông báo mọi
  thiết bị tin cậy (email hiện tại chưa đổi, chưa vô hiệu
  phiên); hủy chờ: audit kèm kênh, giải phóng đặt chỗ, thông
  báo email cũ, mọi thiết bị tin cậy, email mới; hoàn tất chờ:
  audit, thay danh tính, vô hiệu phiên gắn danh tính cũ, thông
  báo email cũ, email mới, mọi thiết bị tin cậy, phía còn lại
  trong space. Outbox chốt địa chỉ/thiết bị/tài khoản phía còn
  lại cụ thể tại thời điểm sự kiện trong cùng giao dịch và
  dispatch đúng người đã chốt, không suy lại lúc gửi. Validator
  EC-B5 chỉ bắt mục sổ tồn tại, không chứng minh audit/outbox/
  đặt chỗ/vô hiệu phiên đã ghi.
- **Audit kind 0004, actor đúng:** hiệu ứng audit đích tới sổ
  nhật ký bảo mật cấp tài khoản slice 0004, nguồn
  `EmailChange(operation_id)`, chủ thể `None`, kind
  `ChangedWithOldEmailAccess` /
  `PendingChangeInitiatedWithoutOldEmailAccess` /
  `PendingChangeCancelled { channel }` /
  `PendingChangeCompleted`; actor tài khoản kèm thiết bị ở áp
  dụng/khởi tạo/hủy kênh thiết bị tin cậy, actor tài khoản
  không thiết bị ở hủy kênh OTP email cũ, actor hệ thống ở
  hoàn tất — đúng ma trận actor của `account_audit_log`,
  mốc/chủ thể của chính thao tác nguồn, cùng giao dịch.
- **Phi-hiệu-ứng tường minh:** đổi email không hủy lời mời
  đang chờ (lời mời vẫn dùng được, quan hệ thành viên/khóa gắn
  ID tài khoản nên không xác minh lại khóa, quyền/nội dung
  không đổi), không thu hồi thiết bị/passkey, không đổi
  khóa/két, gói thuê bao hay kết nối cloud; tầng gọi không tự
  thêm hiệu ứng ngoài danh sách đóng của domain.
- **Khử trùng A-B-A + ngoại lệ thử lại exact:** tầng gọi khử
  trùng định danh thao tác vĩnh viễn trên sổ thao tác tài
  khoản khóa `(account_id, operation UUID)`, tra trước khi gọi
  domain, ghi sau kết cục đã ghi trong cùng giao dịch, một
  UUID không dùng lại cho loại thao tác khác trên cùng tài
  khoản; định danh cũ không còn là thao tác cuối thì domain
  không nhận ra nên sổ chặn A-B-A **trước** khi mint grant.
  Ngoại lệ tiêu hao phía đổi email: chỉ thử lại exact cùng
  UUID + fingerprint mọi trục khi thao tác vẫn là thao tác
  cuối đã ghi (khởi tạo đang chờ còn đúng `change_id` của lần
  chờ, chính sách trình lại có `safety_wait_secs` bằng đúng
  gốc, trần OTP là trần hiện hành) trình grant tươi cùng UUID
  đúng cờ bất đối xứng ở trên kèm khẳng định OTP tươi mới nhận
  `AlreadyPending`/`AlreadyApplied`/`AlreadyCancelled`/
  `AlreadyCompleted`: không tiêu hao lại định danh nhạy cảm,
  sổ trả `ExactRetry` không ghi lại, không hiệu ứng mới,
  không sửa sổ/bản ghi/`generation`. Khác bất kỳ trục nào là
  xung đột. Bị từ chối ở cổng/aggregate không tiêu hao định
  danh thao tác, không đổi sổ/bản ghi, nhưng bằng chứng/grant/
  khẳng định đã trình bị cháy; thử lại bằng bằng chứng tươi
  cùng UUID được. Thứ tự kiểm cố định của domain (đồng hồ
  không lùi → thử lại/xung đột → ảnh chụp/trạng thái/hạn chế/
  khả dụng → chính sách/grant → khẳng định → điều kiện riêng)
  là hợp đồng tầng gọi không đảo.
- **Lỗi ngoài duy nhất, redact, rate-limit:** ra ngoài chỉ mã
  `email_change.not_available` duy nhất cho mọi lý do, không lộ
  email đích có tồn tại/thuộc tài khoản khác hay trạng thái
  chờ; cấm đưa `Display`/`Debug` của lỗi/aggregate/bản ghi/ảnh
  chụp/khẳng định ra API hay log. Unique/FK/CHECK/guard là lỗi
  PostgreSQL riêng: map sang mã generic đó và redact tên
  constraint/SQLSTATE/`DETAIL`/định danh khỏi API/log, nếu
  không va unique danh tính hiện tại/đích chờ sẽ lộ sự tồn tại
  của địa chỉ. Endpoint đổi email/OTP/hủy phải rate-limit và
  không lộ tồn tại email qua thời gian phản hồi (§4.4).
- **Không ép validator chạy sớm:** tầng gọi không bao giờ
  `SET CONSTRAINTS` (kể cả `ALL`) `IMMEDIATE` cho trigger
  validator đổi email rồi sửa mục sổ trong cùng giao dịch;
  kiểm EC-B5 chỉ được xét khi trigger chạy (xem Residual).
- **Thứ tự khóa EC-B4** và một giao dịch mỗi bundle; genesis
  cùng giao dịch tạo tài khoản + đặt chỗ danh tính email đầu
  tiên + kế hoạch genesis tài khoản, domain không tự cấp
  quyền tạo tài khoản.

## Bảo mật và riêng tư

Hàng đổi email chỉ mang định danh mờ, trục trạng thái/thao tác
cuối và mốc: không địa chỉ email, không bí mật OTP, không mật
khẩu két/khóa khôi phục/sinh trắc học, không PII. Lỗi guard
một mã generic không `DETAIL`; unique/FK/CHECK là lỗi
PostgreSQL riêng tầng gọi phải map mã generic
`email_change.not_available` và redact tên
constraint/SQLSTATE/`DETAIL`/định danh khỏi API/log, nếu không
va unique sẽ lộ địa chỉ đích thuộc tài khoản khác hay đang bị
đặt chỗ. Guard không chống role có quyền cao/tắt trigger —
role/grant/RLS thuộc slice sau với DB thật. PK/unique/index là
trọng tài toàn vẹn/quét, không phải kiểm quyền: tầng gọi vẫn
phải xét thẩm quyền trước mọi lần ghi, DB không biết ai đang
gọi. Partial index mốc hiệu lực chỉ là đường quét job nội bộ,
không phải endpoint liệt kê lần chờ.

## Phương án khác

- **Nhân đôi trục suy vào cột** (`pending_from`,
  `pending_initiated_at`, fingerprint `effective_at`,
  `resulting_current_email`, cột hạn chế): bị loại. Mỗi trục
  đó suy exact từ cột đã có + ma trận CHECK/guard giữ đẳng
  thức nền; nhân đôi chỉ tạo nguồn sự thật thứ hai phải giữ
  đẳng thức mà không chứng minh gì mới, và cột hạn chế riêng
  còn tạo nguy cơ lệch phía thấp hơn trạng thái.
- **Cột `base_generation`/`resulting_generation` như 0011:**
  bị loại. Domain record đổi email không mang hai trục đó;
  bịa thêm là trục không thuộc record/API phải giữ đẳng thức
  với `generation` mà domain không kiểm.
- **Unique chéo vai hiện tại/đích bằng index biểu thức/trigger
  quét:** bị loại ở slice này. Trọng tài đúng là registry địa
  chỉ chuẩn hóa (một danh tính mỗi địa chỉ, vai giữ đích, giải
  phóng khi đóng tài khoản) thuộc slice danh tính sau; một
  trigger quét chéo vai ở đây vẫn không chứng minh duy nhất
  địa chỉ và sẽ phải thay khi registry tới. Khả dụng tầng gọi
  + hai unique mức định danh là biên hiện tại, residual ghi
  rõ.
- **FK thiết bị/danh tính tới sổ thiết bị/registry:** bị loại.
  Slice này chỉ tiền điều kiện 0001; FK không chứng minh thiết
  bị còn trusted hay danh tính còn khả dụng lúc ghi. Thẩm
  quyền là ảnh chụp tầng gọi.
- **Đòi hàng rào sống (trạng thái tài khoản/thiết bị/registry)
  ở guard UPDATE:** bị loại, xem EC-B3. Chỉ genesis đọc
  `accounts.created_at` vì đó là đẳng thức mốc của chính
  bundle tạo tài khoản, không phải cổng thẩm quyền.
- **Validator tức thời thay vì deferred, và validator đòi mục
  sổ genesis:** bị loại. Bundle ghi mục sổ quanh hàng đổi
  email theo thứ tự khóa EC-B4; kiểm tức thời sẽ chặn thứ tự
  ghi hợp lệ và ép khóa đầu sổ muộn. Genesis không có thao tác
  nên không có mục sổ họ `EmailChange` nào để đòi.
- **Unique định danh thao tác/change trên hàng đổi email:** bị
  loại. Hàng chỉ nhớ thao tác cuối/lần chờ hiện tại; khử trùng
  vĩnh viễn A-B-A thuộc sổ thao tác tài khoản, unique ở đây
  chỉ chặn một cặp trùng ngẫu nhiên và tạo lỗi lộ tồn tại
  không cần thiết.
- **Cột `updated_at`:** bị loại. `last_event_at` là mốc sự
  kiện đã ghi của domain; cột thứ hai chỉ tạo trục lệch nhau
  phải giữ đẳng thức.
- **Registry danh tính hay vòng đời space làm slice 0012:** bị
  loại, xem Vấn đề — registry là aggregate riêng slice sau và
  slice này chốt biên định danh mờ trước; vòng đời quá lớn và
  hiệu ứng đổi email không chạm khóa space.

## Ánh xạ còn lại → phần sau

| Aggregate/phần | Trạng thái |
| --- | --- |
| Danh tính tạo tài khoản/đặt chỗ danh tính (registry địa chỉ chuẩn hóa, trọng tài chéo vai, giải phóng/cách ly khi đóng tài khoản), vòng đời space, thông báo, sao lưu két/chuyển cloud/đóng tài khoản, vé truy cập | Slice sau; slice này chỉ giữ định danh danh tính mờ + unique mức định danh, `spaces` chưa cột cặp đích như 0011 đã ghi |
| Chặn trên thời gian chờ an toàn, cách ly/chuẩn hóa email cũ và đăng ký lại, phạm vi thu hồi phiên gắn danh tính cũ, tập nhận thông báo từng sự kiện, căng thẳng AC-47 câu chung vs danh sách hẹp FR-02b | Chờ Smith/G1/G2, đóng fail-closed ở domain và schema (sàn chờ 259200 không trần bịa, không literal method/kênh nào ngoài tập đã chốt) |
| Backfill hàng đổi email cho tài khoản có trước slice này, purge/retention mục sổ | Chưa thiết kế; DELETE cấm, backfill cần slice riêng thay guard genesis |
| Role/grant/RLS, runner, parse/apply trên PostgreSQL 17 thật | G1 với DB dùng-một-lần, dữ liệu giả |

## Kế hoạch chia việc

Slice này là một phần lớn duy nhất qua vòng vai: Dev triển
khai đúng bốn file (migration, design note này, mở rộng
`check_static.py`, cập nhật `backend/db/README.md`), không
commit/push; Reviewer, Security Bug Hunter và Tester duyệt
tiếp; Tech Lead chốt commit sau các vòng duyệt. Hash/
inventory slice 0001–0011 không đổi một byte.

## Kiểm thử

- `python3 backend/db/check_static.py` thoát 0, gồm fixture
  slice 0012: genesis sai `generation`/không `idle`/có trục
  chờ/có thao tác cuối/`created_at` lệch `last_event_at`/lệch
  `accounts.created_at`/bỏ khóa `FOR SHARE`, CAS +2, tái dùng
  định danh thao tác, mốc sự kiện lùi một giây, áp dụng/khởi
  tạo từ hàng chờ, hủy/hoàn tất từ hàng `idle`, sai
  `change_id` ở hủy và hoàn tất, hoàn tất trước deadline và
  cấm biên bằng deadline, hủy đổi danh tính hiện tại, khởi tạo
  sinh trắc học/thiếu thiết bị ở `vault_password`, sàn chờ
  259199, hiệu epoch mốc hiệu lực nới, trạng thái chờ nửa vời,
  tuple thao tác nửa vời, kind×outcome chéo cặp, sàn
  `generation` hủy/hoàn tất hạ xuống 2, từ bằng tới, bỏ unique
  danh tính hiện tại, bỏ predicate partial unique đích chờ/
  partial index mốc hiệu lực, bỏ kiểm mục sổ validator/đòi mục
  sổ genesis, validator tức thời, DELETE, nới cửa sổ đồng hồ ở
  cả genesis lẫn update theo cả chiều backdate (−300 giây) lẫn
  future (+60 giây), fingerprint khởi tạo lệch đích, hàng
  `idle` mang sàn khởi tạo, hoàn tất mang method, cột
  `email_address`/`otp_code`/`password`/`access_token`/
  `public_key`/`digest`, ALTER, identifier quoted lẫn
  hoa/thường, khoảng trắng non-breaking/vertical-tab/em space
  (kể cả cạnh dấu câu/`::`/cuối file) và ký tự Kelvin giống
  `k` đều bị từ chối; từ cấm chỉ trong comment và reformat
  thuần túy được chấp nhận.
- Kiểm thử domain `email_change` xanh để chứng minh slice
  không chạm domain.
- Parse/apply/CAS đua/deadlock/EXPLAIN chờ PostgreSQL 17 thật
  ở G1; checker tĩnh không phải bằng chứng áp dụng.

## Residual

- Nháp chưa parse/áp dụng trên PostgreSQL 17 thật, không phải
  bằng chứng G0/G1, không tick gate nào; CAS đua unique/
  trigger/deadlock/EXPLAIN chờ DB dùng-một-lần ở G1 với dữ
  liệu giả.
- Thẩm quyền (ảnh chụp `Active`, grant §4.4 hai biến thể + cờ
  thử lại bất đối xứng, khẳng định OTP/hủy, độ tin cậy thiết
  bị, khả dụng danh tính) do domain/tầng gọi mint+kiểm cùng
  giao dịch; DB không lưu/chứng minh bằng chứng, guard chỉ đọc
  `accounts.created_at` ở genesis (EC-B3), nên tầng gọi ghi
  sai thẩm quyền mà hình dạng đúng vẫn qua DB — mint khẳng
  định sai là đổi email giả, aggregate chỉ kiểm gắn kết/cửa
  sổ/pha. Trần cửa sổ OTP 600 giây là trần chính sách tại
  điểm tiêu thụ của domain, không là cột.
- Unique mức định danh không chứng minh duy nhất địa chỉ đã
  chuẩn hóa, không chặn chéo vai hiện tại/đích giữa các tài
  khoản, và không giải phóng danh tính khi đóng tài khoản:
  registry danh tính tạo tài khoản/đặt chỗ danh tính, trọng
  tài chéo vai, cách ly email cũ/đăng ký lại và giải phóng khi
  đóng thuộc slice sau; tới lúc đó khả dụng đúng vai + một hàm
  chuẩn hóa + một `EmailIdentityId` mỗi địa chỉ là nghĩa vụ
  tầng gọi, và xung đột lúc hoàn tất giữ nguyên lần chờ.
- Account ⇒ hàng đổi email là nghĩa vụ bundle tạo tài khoản
  của tầng gọi (không trigger trên `accounts`, tài khoản không
  hàng là vô hình với validator); backfill tài khoản có trước
  slice này chưa thiết kế, genesis muộn bị guard chặn bởi đẳng
  thức `accounts.created_at` + cửa sổ đồng hồ, backfill cần
  slice riêng thay guard tường minh + role/grant.
- Chặn trên thời gian chờ an toàn chưa chốt: schema chỉ bắt
  sàn 259200, không trần bịa; chính sách cực lớn là cấu hình
  sai tầng cấu hình phải chặn khi Smith chốt số, và hàng chờ
  với giây chờ khổng lồ vẫn qua DB tới lúc đó.
- Fingerprint mục sổ không so ở validator EC-B5, nên mục sổ
  sai fingerprint/family/kind/outcome/`resulting_generation`/
  `recorded_at` vẫn qua nếu định danh + tài khoản đúng; khử
  trùng A-B-A trên sổ thao tác tài khoản thuộc tầng gọi, gồm
  ngoại lệ thử lại exact.
- Kiểm EC-B5 chỉ được xét khi validator deferred chạy, tức
  tại commit của giao dịch ghi hàng đổi email. Tầng gọi ép
  trigger chạy sớm bằng `SET CONSTRAINTS ... IMMEDIATE` rồi
  sửa mục sổ trong cùng giao dịch sẽ không bị xét lại cho tới
  lần ghi hàng đổi email tiếp theo — hàng không còn ghi nữa
  thì không bao giờ. Đây là residual giao thức tầng gọi của
  mọi validator deferred trong các slice: cấm
  `SET CONSTRAINTS` trên trigger này và giữ hiệu ứng đúng một
  lần cùng bundle; đóng hẳn cần trigger trên bảng sổ thuộc
  slice sau, ngoài phạm vi không-ALTER của slice này, và
  role/grant ở G1 không thu hồi được `SET CONSTRAINTS`.
- Trần `generation` 1000000000 là trần nháp chưa ratify; đổi
  email lặp vô hạn sẽ chạm trần và fail-closed, rate-limit
  endpoint thuộc tầng gọi.
- Chi phí validator deferred (đọc mục sổ tại commit), tranh
  chấp khóa lớp 5 vị trí đầu và va unique danh tính hiện
  tại/đích chờ chưa đo; quét hoàn tất qua partial index mốc
  hiệu lực chưa EXPLAIN.
- Hiệu ứng audit/outbox/đặt chỗ-giải phóng danh tính/vô hiệu
  phiên/thông báo đúng một lần đúng thứ tự cùng bundle thuộc
  tầng gọi; validator chỉ bắt mục sổ tồn tại, không chứng
  minh các hiệu ứng còn lại. Purge hàng/mục sổ và retention
  chưa chốt: purge mục sổ trong lúc hàng còn được ghi sẽ làm
  validator từ chối lần ghi sau, nên lịch purge phải giữ mục
  ít nhất tới khi hàng terminal theo chính sách purge sau này.
