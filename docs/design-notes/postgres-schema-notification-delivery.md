# Design note: PostgreSQL schema sổ giao thông báo (slice 0014)

> Historical slice 0014 contract. Claim expiry and outcome timing are
> superseded by [slice 0037](postgres-schema-notification-claim-expiry.md):
> the claim window is half-open and late outcomes are rejected.


- **Issue/Epic:** DuetVault backend persistence, slice sổ giao
  thông báo (`notification_delivery`, §11)
- **Tác giả:** Dev (phần schema notification delivery)
- **Người duyệt:** Tech Lead (đã duyệt có điều kiện slice này
  đúng aggregate `NotificationDelivery` + bảng con undeleted,
  brief slice 0014, marker ND-B1..ND-B6); Reviewer / Security
  Bug Hunter / Tester duyệt tiếp trong vòng vai
- **Trạng thái:** Nháp
- **Liên quan:** design note slice 0001
  (`postgres-schema-foundation.md`, giao thức CAS/giao dịch/thứ
  tự khóa và quy ước schema dùng lại; `accounts`, `spaces` và
  `app.guard_fail` của slice đó là tiền điều kiện; slice này
  không đụng `outbox_events`), domain `notification_delivery`
  (`NotificationDeliveryRecord`, mười họ nguồn, kind đóng bọc
  nguyên hiệu ứng nguồn, người nhận chốt lúc sự kiện, chính
  sách ảnh chụp CTO-NOTIFY-01, tám trạng thái, fingerprint năm
  kind, `validate_matrix`, `feasible_write_range`), các domain
  nguồn (vòng đời space, xóa tệp, tải lên, đổi email, sổ thiết
  bị, kết nối cloud, sao lưu két, chuyển két, chuyển cloud
  space, đóng tài khoản), `cto_policy` (trần chính sách giao)

> **Giới hạn bằng chứng.** Đây là nháp thiết kế kèm một file
> SQL nháp
> (`backend/db/migrations/0014_notification_delivery.sql`).
> Chưa có DB thật, chưa chạy container, SQL chưa được
> PostgreSQL parse hay áp dụng, chưa EXPLAIN index, và tài
> liệu này **không phải bằng chứng G0/G1**, không tick gate
> nào, không tuyên bố AC nào đạt. Mọi khẳng định "DB bảo đảm
> X" dưới đây nghĩa là "schema nháp được viết để bảo đảm X khi
> được áp dụng đúng sau slice 0001", chưa được chứng minh trên
> PostgreSQL 17 thật.
>
> **Bổ sung slice 0025:** ba họ nhân chứng mới (khóa tạm khóa
> khôi phục, đốt OTP, pha khóa tài khoản) + subkind
> `promote_initiated`, bốn cột payload trong khóa dedupe tạo
> lại, đóng ở slice ALTER 0025, file 0014 bất biến; xem
> `postgres-schema-audit-notification-kinds.md`.

## Vấn đề

Domain `notification_delivery` đã chốt aggregate sổ giao: một
bản ghi cho đúng một bộ ba (hiệu ứng thông báo nguồn, người
nhận cụ thể đã chốt tại thời điểm sự kiện, kênh suy từ dạng
người nhận), chính sách ảnh chụp lưu cùng bản ghi, máy trạng
thái claim/ghi kết cục/ức chế/quan sát thời gian/purge với
backoff mũ + jitter biên floor + sàn `retry_after`, giao
ít-nhất-một-lần, khử trùng lặp enqueue vĩnh viễn kể cả sau
purge tombstone. Nhưng bản ghi chưa có nơi lưu: chưa hàng nào
giữ khóa khử trùng lặp, chưa guard nào bắt năm chuyển đóng hay
khoảng `generation` khả thi của `rehydrate` dưới ghi đồng
thời, chưa validator nào bắt tập undeleted của email kết quả
đóng tài khoản khớp outcome. Domain thuần không thực thi được
các điều đó; slice này ánh xạ đúng aggregate đó, không hơn:
mỗi trục lưu đúng một lần, trục suy ra được (kênh, ưu tiên,
lớp đủ điều kiện) không nhân đôi cột, không cột `updated_at`,
không cột secret/plaintext/token/địa chỉ email/name/filename/
push/public/attestation/assertion/digest/hash/password/OTP/
PII/path/wipe/evidence/grant/payload/body/template/
provider-message/IP độc lập (checker quét từ cấm trên code đã
strip comment/string và unquote identifier, gồm mọi identifier
mang các mảnh đó; tên cột tránh `push`/`email`/`token`, các
literal đóng mang những từ đó — dạng người nhận, lý do ức chế
— bị strip cùng string literal; `channel`/`priority` vắng
hẳn khỏi code, `eligibility` chỉ ở trục fingerprint
`last_eligibility_class` mà domain ghi).

Ứng viên slice khác bị loại ở vòng này: vòng đời space, sao
lưu két/đóng tài khoản và vé truy cập để slice sau, xem bảng
ánh xạ.

## Đề xuất

### Phạm vi slice

Hai bảng mới trong schema `app`, **không ALTER nào** (không
chạm bảng của slice 0001–0013, kể cả không đụng
`outbox_events`: hiệu ứng còn lại của bundle nguồn đi outbox
như cũ, bản ghi giao là hàng riêng), một file SQL thuần
PostgreSQL 17, `BEGIN … COMMIT`, không role/grant/runner/
dependency, áp dụng chỉ sau slice 0001 (cần `app.accounts`,
`app.spaces` và `app.guard_fail`):

| Đối tượng | Vai trò trong slice |
| --- | --- |
| `notification_deliveries` | Một hàng mỗi người nhận đã chốt của một hiệu ứng nguồn, trải phẳng `NotificationDeliveryRecord` + fingerprint thao tác cuối: PK `delivery_id`, `source_kind` đóng mười họ + `source_operation_id` UUID mờ không FK, trục kind phẳng (`notify_target` chỉ vòng đời/xóa tệp/tải lên, `variant_kind` chỉ đổi email/thiết bị/cloud/sao lưu, `subkind` đóng theo nguồn — vòng đời 27, xóa tệp đúng 3, tải lên `item_added`, đổi email 3, cloud 4, sao lưu 3, chuyển két 8, chuyển cloud 5, null ở thiết bị/đóng tài khoản và ở biến thể phía còn lại đổi email — năm trục định danh kind mờ, `closure_outcome` chỉ đóng tài khoản), người nhận đóng bốn dạng + `recipient_account_id` FK `accounts` + ba trục mờ thiết bị/danh tính/đóng, ngữ cảnh space/account đúng một trục non-null FK `spaces`/`accounts`, bảy cột `policy_*` ảnh chụp dưới trần CTO, `occurred_at`/`created_at` giây nguyên, `state_kind` đóng tám giá trị + trục trạng thái (số lần thử, lịch hẹn, claim, lớp thất bại + sàn retry-after, lý do ức chế, mốc terminal, `terminal_kind` chỉ tombstone), `generation` 1..19 và fingerprint thao tác cuối trải phẳng năm kind. Không cột kênh/ưu tiên/đủ điều kiện độc lập, không `updated_at`. |
| `notification_delivery_undeleted_refs` | Một hàng mỗi nghĩa vụ chưa xóa của email kết quả đóng tài khoản: `delivery_id` FK hàng cha, `ref_kind` đóng `owned_space`/`backup`, `ref_space_id` FK `spaces` null đúng `backup`. Khóa là cả bộ ba `UNIQUE NULLS NOT DISTINCT` (xem lệch brief dưới), không cột thứ tự, không mảng/jsonb. Hàng con bất biến, chỉ INSERT trong bundle genesis, giữ nguyên qua purge tombstone. |
| Index | Một unique khử trùng lặp enqueue + tối đa ba partial index worker (đến hạn, claim hết hạn, terminal chưa purge), xem mục Unique và index. |

Genesis là INSERT trực tiếp hàng `pending` trong bundle nguồn:
`generation = 1`, `attempt_count = 0`, `next_attempt_at =
occurred_at`, không thao tác cuối/claim/terminal,
`occurred_at <= created_at <= occurred_at +
policy_max_delivery_age_seconds`, `created_at` trong cửa sổ
đồng hồ DB [−300 giây, +60 giây]. Không mặc định nào trong
DB: tầng gọi truyền tường minh mọi trục như domain, schema
không có `DEFAULT`.

**Lệch brief ghi rõ (1):** brief ghi khóa bảng con là "PK
(delivery_id, ref_kind, ref_space_id) NULLS NOT DISTINCT",
nhưng PostgreSQL 17 không có primary key cột nullable —
`PRIMARY KEY` không nhận `NULLS NOT DISTINCT` (chỉ `UNIQUE`
nhận) và cột PK luôn `NOT NULL`, trong khi `ref_space_id`
phải null ở hàng `backup`. Slice thực thi đúng ngữ nghĩa khóa
bằng `UNIQUE NULLS NOT DISTINCT` trên cả bộ ba và không PK
riêng; trùng space và backup thứ hai đều va khóa như brief.
Reviewer/Tech Lead xác nhận lại điểm này ở vòng duyệt.

**Lệch brief ghi rõ (2):** trục nguyên nhân của hai kind
`failed` (chuyển két `VaultTransferFailureCause`, chuyển
cloud `MigrationFailureCause`) không có cột trong danh sách
trục brief (subkind đóng 8/5 đúng số biến thể), nên nguyên
nhân không lưu ở slice này; dựng lại kind exact cần nguyên
nhân từ aggregate nguồn, và khóa khử trùng lặp vẫn phân biệt
được vì `source_operation_id` duy nhất theo thao tác nguồn.
Residual ở cuối note.

### Dựng lại trục domain từ cột

Mọi trục của `NotificationDeliveryRecord` và fingerprint thao
tác cuối dựng lại được từ hàng cha + hàng con, trừ nguyên nhân
`failed` ở trên và thứ tự tập undeleted:

| Trục domain | Nguồn trên hàng |
| --- | --- |
| `delivery_id`, nguồn | `delivery_id` (PK), `source_kind` + `source_operation_id` |
| kind vòng đời/xóa tệp/tải lên | `notify_target` + `subkind` |
| kind đổi email | `variant_kind` + `subkind` (phía còn lại: `variant_kind` + `kind_to_identity_id`, `subkind` null) |
| kind thiết bị | `variant_kind` + `kind_subject_device_id` (enrolled/revoked/cảnh báo tần suất), cặp `kind_from_device_id`/`kind_to_device_id` (chuyển máy chính), `kind_primary_device_id` (cảnh báo tần suất) |
| kind cloud/sao lưu | `variant_kind` (`owner`/`owner_security_event`) + `subkind` |
| kind chuyển két | `subkind` + cặp `kind_from_device_id` (máy nguồn)/`kind_to_device_id` (máy đích) |
| kind chuyển cloud | `subkind` |
| kind đóng tài khoản | `closure_outcome` + tập hàng con (`owned_space` + `ref_space_id`, `backup`); **thứ tự danh sách domain không lưu** |
| **suy 1:** đích `FormerOwnerEmail(account)` của vòng đời | `recipient_account_id` khi `notify_target = 'former_owner_email'` (ma trận bắt người nhận đúng dạng + đúng tài khoản đó) |
| người nhận | `recipient_kind` + `recipient_account_id` + trục mờ theo dạng (`recipient_device_id`/`recipient_identity_id`/`recipient_closure_id`) |
| **suy 2:** kênh | dạng người nhận: `push_device` là push, ba dạng còn lại là email; không cột kênh |
| ngữ cảnh | `context_kind` + `context_space_id`/`context_account_id` đúng một non-null |
| chính sách | bảy cột `policy_*` |
| `occurred_at`, `created_at`, `generation` | cột cùng tên |
| trạng thái | `state_kind` + `attempt_count` (pending 0, claimed lần đang bay, retry/terminal số lần đã tiêu hao) + `next_attempt_at`/`claim_id`/`claimed_at`/`claim_expires_at`/`failure_kind` + `failure_retry_after_seconds`/`suppression_reason`/`terminal_at`/`terminal_kind` theo ma trận hai chiều |
| **suy 3:** ưu tiên | kind đóng: mọi kind thiết bị/đổi email/chuyển két/đóng tài khoản, `owner_security_event` cloud/sao lưu và vòng đời `security_lock_set`/`security_lock_cleared`/`account_closed_deleting_space` là security, còn lại standard; không cột ưu tiên |
| **suy 4:** lớp đủ điều kiện | kind đóng: vòng đời đích cựu chủ/cựu thành viên/email chủ cũ, đổi email phía địa chỉ cũ và đóng tài khoản là cựu người nhận, còn lại còn đủ điều kiện; không cột độc lập, fingerprint claim ghi lớp tầng gọi khẳng định và CHECK/guard bắt exact lớp suy này |
| fingerprint lõi | `last_operation_id`/`last_operation_kind`/`last_operation_at`/`resulting_generation` all-or-none, `resulting_generation = generation`; genesis cả bốn null |
| fingerprint claim | `last_claim_id`, `last_eligibility_class`, `last_observed_at`, `last_attempt`, `last_claim_expires_at` (null đúng dead-letter thu hồi lần cuối), `last_reclaimed_attempt` |
| fingerprint record outcome | `last_claim_id`, `last_attempt`, `last_outcome_kind`, `last_failure_kind` + `last_failure_retry_after_seconds`, `last_jitter_seconds` (0 khi không hẹn lại), `last_applied_backoff_seconds`, `last_next_attempt_at` (lịch đã tính kể cả khi vượt tuổi thành expired; null đúng khi lịch vượt trần lịch chọn cuối năm 9999, xem ND-B2); `last_claim_expires_at` và mọi trục claim-only còn lại null |
| fingerprint suppress/observe | `last_reason` + `last_attempts_done` (suppress), chỉ `last_attempts_done` (observe) |
| fingerprint purge | chỉ trục lõi, mọi trục fingerprint còn lại null |

### Trục đóng

- `source_kind` ∈ {`lifecycle`, `item_deletion`, `upload`,
  `email_change`, `device_registry`, `cloud_connection`,
  `vault_backup`, `vault_transfer`, `space_cloud_migration`,
  `account_closure`}; `notify_target` null hoặc ∈ {`owner`,
  `member`, `former_owner`, `former_owner_email`,
  `former_member`} (xóa tệp/tải lên chỉ `owner`/`member`, họ
  khác null); `variant_kind` null hoặc ∈ {`old_address`,
  `new_address`, `all_trusted_devices`,
  `space_counterparts_display_changed`} (đổi email), {`enrolled`,
  `revoked`, `primary_transferred`,
  `enrollment_rate_limit_warning`} (thiết bị), {`owner`,
  `owner_security_event`} (cloud/sao lưu); `subkind` null hoặc
  đóng theo nguồn như bảng phạm vi (địa chỉ mới không nhận
  `pending_change_initiated`; `owner` cloud không mang
  `disconnected_by_owner` và `owner_security_event` chỉ mang
  đúng kind đó; tương tự sao lưu với `backup_disabled`);
  `closure_outcome` null hoặc ∈ {`all_obligations_completed`,
  `some_objects_undeleted`} chỉ đóng tài khoản. Mọi giá trị
  `Unknown` của domain bị từ chối fail-closed vì không có
  literal, kể cả lớp thất bại: `failure_kind`/
  `last_failure_kind` null hoặc ∈ {`transient_provider`,
  `rate_limited`, `permanent_provider`,
  `recipient_unreachable`, `unknown_outcome`,
  `claim_expired_unknown_outcome`} đúng sáu lớp, không literal
  `unknown` trần.
- `recipient_kind` ∈ {`push_device`, `email_identity`,
  `former_owner_email`, `retained_closure_contact`} với trục
  mờ đúng dạng; `context_kind` ∈ {`space`, `account`} đúng một
  trục ngữ cảnh non-null. Ma trận nguồn/kind/người nhận/ngữ
  cảnh hai chiều phản chiếu `validate_matrix`: kind cấp space
  (vòng đời/xóa tệp/tải lên/chuyển cloud) ngữ cảnh space +
  người nhận push/danh tính (trừ đích email chủ cũ đúng dạng
  đó); kind cấp tài khoản ngữ cảnh account và người nhận cùng
  tài khoản ngữ cảnh, trừ phía còn lại đổi email (khác tài
  khoản, danh tính người nhận khác danh tính đích); địa chỉ cũ
  nhận cả ba subkind đổi email, địa chỉ mới chỉ hủy/hoàn tất,
  thiết bị tin cậy cả ba; cảnh báo tần suất đăng ký chỉ email
  của tài khoản hoặc push đúng máy chính trong kind, hai máy
  chủ thể khác nhau; cặp máy chuyển máy chính/chuyển két khác
  nhau; đóng tài khoản chỉ người nhận liên hệ giữ lại đúng
  ngữ cảnh tài khoản. Ma trận kind này cùng ma trận trạng
  thái, thao tác cuối và khoảng `generation` khả thi dưới đây
  đều bọc `((...) IS TRUE)`: so sánh một nhánh với trục null
  (thiếu `subkind`/`variant_kind`/`notify_target`/
  `failure_kind`) làm cả ma trận thành null, mà CHECK trần
  cho null qua, nên chỉ ma trận đúng hẳn mới commit được —
  hàng vòng đời/xóa tệp/tải lên/đổi email/thiết bị/cloud/sao
  lưu/chuyển két/chuyển cloud thiếu trục kind của họ, pending
  thiếu lịch hẹn, retry/dead-letter/tombstone thiếu lớp thất
  bại, genesis mang sàn retry-after không có lớp thất bại, và
  chuyển claim-reclaim/observe/record tới dead-letter/retry
  thiếu lớp thất bại đều bị từ chối fail-closed.
- Chính sách: `policy_max_attempts` 1..8,
  `policy_initial_backoff_seconds` 1..60,
  `policy_max_backoff_seconds` từ initial tới 21600,
  `policy_jitter_percent` 0..20, `policy_claim_ttl_seconds`
  1..60, `policy_max_delivery_age_seconds` 1..259200,
  `policy_terminal_retention_seconds` 1..7776000 — đúng
  `validate()` domain + trần CTO-NOTIFY-01, không nới.
- `state_kind` ∈ {`pending`, `claimed`, `retry_scheduled`,
  `delivered`, `dead_letter`, `suppressed`, `expired`,
  `deleted`}; ma trận trạng thái hai chiều bằng `num_nonnulls`
  trên trục lịch/claim/thất bại/ức chế/terminal: pending lần 0
  hẹn tại `occurred_at`; claimed lần 1..max đủ claim, hết hạn
  claim sau mốc claim, mốc claim không quá tuổi giao; retry
  lần 1..max−1, lớp thất bại hẹn lại được, lịch không quá tuổi
  giao; delivered lần ≥1; dead-letter lớp thất bại khả thi
  (permanent mọi lần, cạn lần/claim hết hạn đúng lần cuối,
  unreachable không bao giờ); suppressed lý do theo ma trận
  lý do ↔ dạng người nhận/cấp kind/lớp suy (unreachable chỉ
  qua ghi kết cục, lần ≥1); expired lần < max (lần 0 thì mốc
  terminal quá tuổi giao); deleted tombstone giữ
  `terminal_kind` + đúng lớp thất bại/lý do của tóm tắt, xóa
  claim/lịch. Sàn `failure_retry_after_seconds` chỉ ở
  `rate_limited`, dương khi có, cả trục trạng thái lẫn
  fingerprint.
- Ma trận thao tác cuối hai chiều theo năm kind trên 14 trục
  fingerprint nullable, trói fingerprint exact vào trạng thái
  nó sinh ra: claim dispatch (claim/mốc/hết hạn exact, TTL
  exact, lớp exact lớp suy, quan sát bằng đúng mốc thao tác
  claim — dung sai 0 giây, CTO-NOTIFY-01 bổ sung 23/12/2026,
  quan sát cũ từ enqueue/lần trước bị CHECK + guard chối
  fail-closed — reclaimed null hoặc lần trước) hoặc dead-letter thu
  hồi lần cuối; record outcome (delivered/suppressed
  unreachable/dead-letter không hẹn lại jitter 0 không
  backoff/lịch; hẹn lại backoff exact
  `min(max_backoff, initial × 2^(attempt−1))`, jitter trong
  biên floor, lịch epoch exact
  `now + max(retry_after, backoff + jitter)`, trong tuổi giao
  thì retry, quá tuổi thì expired giữ lịch hoặc null khi
  vượt trần lịch chọn cuối năm 9999); suppress (lý do khác unreachable +
  ma trận lý do); observe (expired quá tuổi hoặc dead-letter
  claim lần cuối); purge (retention đã tới tại mốc thao tác).
  `claim_expired_unknown_outcome` không bao giờ là lớp trình
  ở record outcome.
- Khoảng `generation` khả thi exact theo
  `feasible_write_range`: sàn + trần theo trạng thái/kind/lần
  thử/chính sách từng đường (claim qua thu hồi/qua retry/lần
  đầu phân biệt bằng `last_reclaimed_attempt`, đường kết cục
  claim + kết cục mỗi lần, ức chế/hết hạn trực tiếp, purge trên
  cả hai), tối đa 19 với trần 8 lần thử. CHECK không mã hóa
  sàn mốc sự kiện sớm nhất theo lần thử của `rehydrate`
  (`earliest_attempt_event_at`): lịch sử chuyển đóng dưới
  guard + genesis bảo đảm đường đi, CHECK giữ quan hệ exact
  của snapshot; hàng rào dựng lại phía tầng gọi vẫn kiểm sàn
  đó khi đọc.

### Unique và index

- `uq_notification_deliveries_dedupe`: UNIQUE `NULLS NOT
  DISTINCT` trên (`source_kind`, `source_operation_id`, mọi
  trục kind — `notify_target`, `variant_kind`, `subkind`, năm
  trục định danh kind, `closure_outcome` — và mọi trục người
  nhận — `recipient_kind`, `recipient_account_id`, ba trục
  mờ). Ngữ cảnh ngoài khóa như brief. Đây là khóa khử trùng
  lặp enqueue vĩnh viễn kể cả sau purge tombstone (hàng không
  bao giờ bị DELETE); không `ON CONFLICT` ở bất kỳ đâu, va
  khóa là lỗi PostgreSQL riêng tầng gọi rollback + phân loại
  lại ở giao dịch mới. Với đóng tài khoản khóa chặt hơn domain
  vì tập undeleted không nằm trong khóa: cùng thao tác nguồn +
  người nhận + outcome nhưng tập undeleted khác vẫn va khóa —
  đúng ý brief, residual dưới.
- Ba partial index worker, không hơn: `ix_..._due`
  (`next_attempt_at`, `delivery_id`) WHERE pending/retry;
  `ix_..._claim_expiry` (`claim_expires_at`) WHERE claimed;
  `ix_..._terminal_purge` (`terminal_at`) WHERE bốn trạng thái
  terminal chưa purge. Ưu tiên security suy từ kind nên worker
  lọc/xếp phía tầng gọi trên tập đến hạn; index không mang cột
  ưu tiên. Chưa EXPLAIN, chi phí chưa đo.

### Quy ước dùng lại từ slice 0001

UUID ứng dụng sinh, giây nguyên `timestamptz`, text + CHECK
cho tập đóng, lỗi guard generic duy nhất `app.guard_fail`,
cửa sổ đồng hồ DB [−300, +60] giây tại genesis + mỗi update,
không `DEFAULT`, FK `ON DELETE RESTRICT ON UPDATE NO ACTION`,
checker inventory/hash/marker/fixture đóng băng. Vi phạm
unique/FK/CHECK là lỗi PostgreSQL riêng: tầng gọi map mã
generic duy nhất của domain
(`notification.delivery_not_available`) và redact tên
constraint/SQLSTATE/`DETAIL`/định danh khỏi API/log.

## Guard trong DB (ND-B1..ND-B6)

### ND-B1 — Genesis

INSERT chỉ hàng genesis: `pending`, `generation = 1`,
`attempt_count = 0`, `next_attempt_at` exact `occurred_at`
bằng `IS DISTINCT FROM` (lịch hẹn null bị từ chối, không lọt
qua so sánh `<>` với null trong `IF` của PL/pgSQL), không
thao tác cuối, `created_at` trong cửa sổ đồng hồ DB; CHECK
giữ `occurred_at <= created_at <= occurred_at + max_age` và
toàn bộ ma trận kind/người nhận/ngữ cảnh/chính sách. Backfill
hàng giao có trước slice này không thiết kế: genesis muộn
không backdate/fresh-date được, slice backfill sau phải thay
guard tường minh. Guard không chứng minh thẩm quyền enqueue,
người nhận chốt đúng vai trò hay phần còn lại của bundle
nguồn — đó là giao dịch tầng gọi; validator ND-B5 vẫn bắt tập
undeleted của đóng tài khoản.

### ND-B2 — CAS năm chuyển đóng, cấm DELETE

Mọi UPDATE: `generation` đúng +1, `last_operation_id` mới
khác thao tác ghi trước, khác `source_operation_id`,
`delivery_id`, claim đang bay của hàng trước
(`OLD.claim_id`) và claim đã ghi của thao tác trước
(`OLD.last_claim_id`) — hai so sánh sau null-safe
`IS NOT DISTINCT FROM` trong CAS chung nên mọi chuyển đều
không tái dùng được id claim làm id thao tác — mọi trục
genesis bất biến (nguồn, kind, người nhận, ngữ cảnh, chính
sách, `occurred_at`/`created_at`),
`last_operation_at` không lùi khỏi sự kiện trước và trong cửa
sổ đồng hồ DB. Kết cục không ghi exact-retry/NoChange không
bao giờ tới UPDATE. Đúng một trong năm chuyển, khóa theo
`last_operation_kind`, CHECK trói fingerprint vào trạng thái
đích và guard trói hàng đích vào hàng trước. Mọi so sánh
guard trên trục nullable đều null-safe: bất đẳng thức dùng
`IS DISTINCT FROM`, đẳng thức bị cấm dùng
`IS NOT DISTINCT FROM`, trục bắt buộc của nhánh được pin
`IS NULL` tường minh, và hai hình dạng chuyển claim/observe
bọc `NOT ((...) IS TRUE)` — một trục null không làm điều
kiện `IF` thành null rồi đi nhánh false để lọt qua:

- **claim**: từ pending/retry đến hạn (`next_attempt_at <=
  now`) chưa quá tuổi giao → claimed lần kế, reclaimed null;
  hoặc thu hồi claimed hết hạn (`now > claim_expires_at`):
  chưa lần cuối + chưa quá tuổi → claimed lần kế với
  `last_reclaimed_attempt` là lần cũ, lần cuối → dead-letter
  `claim_expired_unknown_outcome` kể cả đã quá tuổi. Claim id
  trình mới khác claim hiện hành, claim thao tác trước,
  nguồn, delivery và id thao tác; `claim_expires_at = now +
  claim_ttl`; lớp đủ điều kiện exact lớp suy từ kind;
  `last_observed_at` bằng đúng `last_operation_at` (kiểm lại
  đủ điều kiện tại chính mốc claim, dung sai 0 giây; người nhận
  bị thu hồi/rời space/đổi email sau enqueue thì suppress bản
  ghi đang chờ trong giao dịch kiểm lại, không dispatch).
- **record_outcome**: chỉ claimed đúng `claim_id` hiện hành
  (ghi muộn sau hết hạn claim chưa bị thu hồi vẫn nhận, tranh
  với thu hồi bằng CAS), lần thử exact hàng trước, đích
  delivered/retry/dead-letter/suppressed
  (`recipient_unreachable`)/expired theo ma trận CHECK:
  backoff exact `min(max_backoff, initial × 2^(attempt−1))`,
  jitter trong `[-floor(backoff × jitter_percent/100), +biên]`,
  lịch `now + max(retry_after, backoff + jitter)` tính epoch
  `numeric` chống tràn; lịch quá tuổi giao hoặc vượt trần
  lịch chọn của slice (epoch 253402300799, cuối năm 9999 —
  trần chọn này không phải trần `timestamptz` của
  PostgreSQL 17) → expired, `last_next_attempt_at` giữ lịch
  đã tính hoặc null đúng khi vượt trần chọn đó. Jitter ngoài biên, lớp
  `claim_expired_unknown_outcome` trình vào, kết cục không hẹn
  lại mang jitter khác 0 đều bị CHECK từ chối.
- **suppress**: pending/retry/claimed → suppressed, số lần
  thử giữ exact hàng trước (claim đang bay tính đã tiêu hao),
  lý do theo ma trận reason ↔ recipient/kind/lớp suy,
  `recipient_unreachable` cấm trình trực tiếp và lý do null
  bị pin `IS NULL` từ chối.
- **observe_time**: pending/retry quá tuổi giao → expired;
  claimed hết hạn ở lần cuối → dead-letter
  `claim_expired_unknown_outcome` (kể cả quá tuổi, như thu
  hồi claim); claimed hết hạn chưa lần cuối + quá tuổi →
  expired. Ngoài các hình dạng đó không có UPDATE observe hợp
  lệ (NoChange không ghi).
- **purge_terminal**: chỉ terminal (delivered/dead-letter/
  suppressed/expired) khi `terminal_at + retention <= now`
  tính epoch → deleted tombstone giữ khóa khử trùng, kind,
  người nhận, số lần thử, `terminal_at`, tóm tắt
  (`terminal_kind` exact trạng thái cũ bằng
  `IS DISTINCT FROM` nên tóm tắt null bị từ chối, lớp thất
  bại/lý do exact hàng cũ) và hàng con undeleted; xóa
  claim/lịch.

DELETE cấm ở cả hai bảng. Hàng con cấm UPDATE/DELETE; INSERT
chỉ trong bundle genesis: hàng cha đọc `FOR SHARE` còn
`pending` `generation = 1`, nguồn đóng tài khoản outcome
`some_objects_undeleted`, `created_at` cha còn trong cửa sổ
đồng hồ — thêm nghĩa vụ vào hàng đã chuyển bị chặn, và cửa sổ
genesis là giới hạn duy nhất cho INSERT con (residual dưới).

### ND-B3 — Guard đọc bảng khác

Guard hàng cha không đọc bảng nào khác: thẩm quyền enqueue,
đủ điều kiện thật của người nhận lúc claim, trạng thái tài
khoản/thiết bị/danh tính/tư cách thành viên đều phía tầng
gọi. Ngoại lệ duy nhất có chủ đích: guard hàng con đọc đúng
hàng cha `FOR SHARE` để bắt bundle genesis (không đọc được
cha thì không phân biệt được INSERT con muộn), và validator
ND-B5 đọc cả hai bảng. Checker khẳng định guard cha không có
`FROM app.` nào, guard con đúng một lần đọc cha kèm
`FOR SHARE`.

### ND-B4 — Giao thức ghi và thứ tự khóa

Một giao dịch mỗi bundle: đầu sổ lớp 1/2/4/4b/4c/4d khóa và
ghi theo thứ tự lớp trước aggregate nguồn lớp 5; hàng giao
của bundle theo sau aggregate nguồn, `delivery_id` tăng dần,
hàng con undeleted ngay sau hàng cha của nó; mục audit/outbox/
sổ thao tác ghi chỉ sau đó, không khóa đầu sổ lần đầu ở bước
đó. Worker claim/ghi kết cục nhiều hàng lấy cùng thứ tự
`delivery_id` tăng dần để hai worker không nghịch khóa. Guard
chỉ dựa thứ tự này cho hàng của chính nó. Nhiều chuyển trong
một giao dịch lặp bước CAS theo thứ tự hiệu ứng. PK + khóa
khử trùng là trọng tài cuối dưới đồng thời; không upsert.

### ND-B5 — Validator deferred tại commit

Constraint trigger deferred trên cả hai bảng (hàng cha sau
INSERT/UPDATE, hàng con sau INSERT), xét mọi snapshot đã xếp
hàng tại commit: số hàng con > 0 ⟺ `closure_outcome =
'some_objects_undeleted'`, = 0 ⟺ `all_obligations_completed`
và mọi kind khác. Bundle ghi con quanh cha theo thứ tự nào
cũng được; snapshot trung gian thiếu/thừa con không commit
qua mặt snapshot sau được. Validator không đòi mục sổ thao
tác nào: slice này không có họ sổ riêng, khử trùng vĩnh viễn
id thao tác ngoài thao tác cuối (A-B-A) thuộc giao thức sổ
tầng gọi. Cấm ép constraint trigger immediate rồi sửa hàng
con cùng giao dịch: mỗi snapshot xét khi trigger chạy, sửa
sau chỉ xét lại ở lần ghi hàng giao/con kế tiếp. Validator
không phải toàn bộ `rehydrate`: lịch sử chuyển do guard bắt
lúc ghi, không quét lại tại commit.

### ND-B6 — Quy ước slice và checker

`check_static.py` mở rộng mẫu 0013: inventory cột/constraint/
index/function/trigger, hash đóng băng từng đối tượng + toàn
file, marker ND-B1..ND-B6 + marker ngữ nghĩa/trần số đếm
chính xác, quét từ cấm gồm mảnh identifier, fixture đột biến
từng họ ma trận/chính sách/chuyển/khóa/cột cấm/lexing và chấp
nhận comment/reformat. Inventory 0001–0013 + whitelist ALTER
không đổi. Lexing checker sửa đúng một điểm ở vòng review
slice này: block comment lồng theo độ sâu như PostgreSQL
(`_scan_comment` dùng chung cho `strip_sql`/`_lex_sql`), nên
đối tượng bọc `/* /* */ … -- */` là text comment chứ không
phải đối tượng sống — fixture bọc index khử trùng, trigger
guard và constraint ma trận kind trong nested comment đều bị
từ chối. Không migration nào chứa `/*` và mọi hash đối tượng
0001–0013 kiểm chứng giống hệt trước/sau sửa lexing, nên
không re-freeze hash cũ nào; chỉ 5 hash 0014 (constraint ma
trận thao tác, bảng giao, function + thân guard, toàn file)
đổi do hai invariant F2/F3 của vòng này. Riêng 0014 có 197
kiểm tra và 127 fixture đột biến; số này cũng ghi ở README
như ND-B6 hứa.

## Nghĩa vụ tầng gọi

- Enqueue chỉ từ kết cục `Applied` của aggregate nguồn trong
  cùng giao dịch: mint khẳng định enqueue sau khi kiểm hiệu
  ứng đúng kind, chốt người nhận/ngữ cảnh/chính sách tại thời
  điểm sự kiện, fan-out tất-cả-hoặc-không mọi người nhận ×
  kênh của hiệu ứng trong giao dịch đó; đường nguồn không
  mang id thao tác mint đúng một id nguồn cho giao dịch, tiêu
  hao vĩnh viễn. Domain/DB không fan-out ẩn, không suy người
  nhận từ trục chủ thể, không chọn tập người nhận/kênh theo
  kind — nối dây sản phẩm đóng fail-closed chờ Smith chốt tập
  thông báo.
- Claim trong giao dịch kiểm lại đủ điều kiện thật của người
  nhận tại chính mốc `now` của claim (tài khoản hoạt động,
  thiết bị tin cậy + còn địa chỉ dispatch, danh tính hiện tại,
  tư cách thành viên — hoặc lớp cựu người nhận theo ma trận),
  mint khẳng định đúng lớp suy + `observed_at` bằng đúng mốc
  claim (dung sai 0 giây, domain + CHECK/guard 0014 cùng ép,
  không grandfather); không đủ điều kiện thì suppress bản ghi
  `pending`/`retry_scheduled`/`claimed` trong chính giao dịch
  đó, không gửi. Chỉ gửi sau khi ghi
  claim nguyên tử CAS; địa chỉ/token dispatch giải quyết lúc
  gửi từ CSDL ngoài schema này, token xoay thì gửi token hiện
  tại của đúng thiết bị, hiệu ứng vô hiệu token chỉ xóa token
  còn đúng phiên bản đã dùng.
- Giao ít-nhất-một-lần: crash giữa claim và ghi kết cục làm
  lần sau có thể trùng phía người nhận; khóa khử trùng phía
  provider suy từ `delivery_id` nếu provider hỗ trợ, không
  hứa provider khử trùng được. Jitter sinh ngẫu nhiên đều
  trong biên bằng nguồn ngẫu nhiên server; domain/DB chỉ kiểm
  biên, phân phối đều là residual tầng gọi. Cảnh báo tần suất
  đăng ký enqueue email + push máy chính cùng giao dịch đăng
  ký; máy chính đã thu hồi thì chỉ email.
- Hiệu ứng mỗi lần ghi đúng một, trừ cặp dead-letter +
  cảnh báo vận hành và suppressed unreachable trên push + vô
  hiệu token, thực thi đúng thứ tự; dead-letter phải tới cảnh
  báo vận hành thật khi nối dây. Không đánh dấu đã đọc/mở,
  không thu hồi phiên/thiết bị/lease, không xoay epoch, không
  hủy lời mời, không giải phóng quota, không xóa nội dung
  provider, không đổi tùy chọn thông báo ngoài các hiệu ứng
  đóng của domain.
- Khử trùng A-B-A ngoài thao tác cuối, rate-limit
  enqueue/dispatch, trần fan-out, payload allowlist phía
  provider (chỉ mã loại + ID nội bộ; email chỉ địa chỉ nhận +
  mẫu cố định theo kind; cấm ảnh/tên tệp/tên space/tên thành
  viên/pixel theo dõi), log allowlist không định danh, và
  map mọi lỗi DB về mã generic duy nhất + redact đều thuộc
  tầng gọi.

## Bảo mật và riêng tư

Hàng giao là metadata giao thông báo: kind đóng, định danh nội
bộ người nhận/ngữ cảnh/chủ thể, chính sách và lịch thử lại —
không địa chỉ, không token, không nội dung, không tên. Địa
chỉ/token dispatch nằm ngoài schema, giải quyết lúc gửi.
Metadata này là dữ liệu cá nhân: retention bản ghi terminal +
số phận hàng tombstone (khóa khử trùng + tóm tắt + tập
undeleted giữ vĩnh viễn trong thiết kế hiện tại) phải vào
data map công bố trước G6, xóa hàng tombstone là quyết định
vận hành/pháp lý sau. Guard không chống role quyền cao/tắt
trigger; role/grant/RLS thuộc slice sau có DB thật.

## Phương án khác

- **Dùng lại `outbox_events`:** loại — brief cấm đụng outbox,
  và outbox không mang ma trận kind/người nhận/chính sách/
  fingerprint của aggregate này; hai sổ song song trong cùng
  bundle là thiết kế domain đã chốt.
- **Cột kênh/ưu tiên/đủ điều kiện lưu sẵn:** loại — cả ba suy
  đóng từ kind/người nhận, cột riêng chỉ thêm đường lệch;
  fingerprint claim ghi lớp khẳng định và bắt exact lớp suy.
- **Mảng/jsonb undeleted trên hàng cha:** loại — brief cấm,
  hàng con cho FK space + khóa chống trùng từng phần tử +
  validator đếm exact.
- **PK nullable cho hàng con:** không biểu diễn được ở
  PostgreSQL 17, xem lệch brief (1); `UNIQUE NULLS NOT
  DISTINCT` giữ đúng ngữ nghĩa khóa.
- **Validator đòi mục sổ thao tác:** loại theo brief — slice
  không có họ sổ riêng; A-B-A thuộc giao thức tầng gọi.

## Ánh xạ còn lại → phần sau

| Aggregate/chủ đề | Slice sau |
| --- | --- |
| Vòng đời space (chuyển chủ/xóa/epoch) | slice vòng đời |
| Sao lưu két, đóng tài khoản (tác vụ xóa, liên hệ giữ lại) | slice sao lưu/đóng |
| Vé truy cập, registry danh tính | slice tương ứng |
| Hàng đợi thật (ADR-0004), provider email/push, mẫu thư, sổ token dispatch, bounce/complaint, tùy chọn thông báo, hộp thư/gom nhóm | G1/G2 + quyết định Smith D11 |

## Kế hoạch chia việc

Một phần schema duy nhất qua vòng Tech Lead → Dev → Reviewer
→ Security Bug Hunter → Tester → refactor như các slice
trước; không commit/push ở bước Dev này theo chỉ đạo vòng
hiện tại.

## Kiểm thử

- `python3 backend/db/check_static.py`: inventory/hash/
  marker/fixture đóng băng cho cả mười bốn slice; riêng 0014
  fixture gồm genesis sai mọi trục, ma trận lệch từng họ
  nguồn, chính sách vượt từng trần, CAS +2/tái dùng id/đổi
  trục genesis/mốc lùi, claim/reclaim/record/suppress/
  observe/purge sai từng hình dạng, `generation` ngoài khoảng
  khả thi, undeleted rỗng/thừa/trùng/sai kind/INSERT sau
  genesis, trùng khóa khử trùng qua null/ngữ cảnh vào khóa,
  predicate worker bị bỏ/nới, gỡ `IS TRUE` khỏi từng ma trận
  kind/state/operation/feasible và từng hình dạng guard
  claim/observe, revert từng so sánh guard nullable về
  `=`/`<>` trần và bỏ từng pin `IS NULL` (mutation NULL-leak),
  cột cấm (token/địa chỉ/channel/
  priority/digest/OTP), ALTER, quoted lẫn hoa/thường, khoảng
  trắng non-breaking/vertical-tab, ký tự Kelvin, comment
  `$$` dùng chung, case-flip literal sau comment apostrophe;
  chấp nhận từ cấm trong comment và reformat thuần túy (từ
  cấm trong string literal đóng đã có sẵn trong SQL và qua
  checker vì scan strip string).
- `git diff --check` + quét secret/PII trên diff.
- Chưa parse/áp dụng PostgreSQL 17, chưa kiểm thử tích hợp
  CAS/đua unique/trigger/deadlock, chưa EXPLAIN — chờ môi
  trường DB dùng-một-lần ở G1 với dữ liệu giả. Đặc biệt cần
  parse-verified ở G1: `UNIQUE NULLS NOT DISTINCT` trên khóa
  con + khóa khử trùng, epoch `numeric` trong CHECK/guard,
  constraint trigger deferred hai bảng.

## Residual

- Enqueue/đủ điều kiện thật/fan-out thuộc tầng gọi: DB bắt
  ma trận cấu trúc + lớp suy, không chứng minh người nhận
  đúng vai trò lúc sự kiện hay còn đủ điều kiện lúc claim.
- Địa chỉ/token dispatch ngoài schema; giao ít-nhất-một-lần,
  trùng phía người nhận có thể xảy ra sau crash; phân phối
  đều của jitter thuộc tầng gọi.
- A-B-A id thao tác không có sổ DB ở slice này: chỉ thao tác
  cuối + khóa khử trùng enqueue là DB giữ; khử trùng vĩnh
  viễn mọi id thao tác thuộc giao thức sổ tầng gọi.
- Unique đóng tài khoản chặt hơn domain (tập undeleted ngoài
  khóa) và thứ tự undeleted không lưu; nguyên nhân `failed`
  chuyển két/chuyển cloud không lưu (lệch brief (2)).
- INSERT hàng con chỉ chặn ngoài cửa sổ genesis của cha:
  trong cửa sổ đó, bundle khác ghi thêm con vào hàng closure
  còn pending generation 1 không bị guard phân biệt — validator
  vẫn bắt tập không rỗng exact outcome, nhưng tính đầy đủ của
  tập là nghĩa vụ bundle genesis tầng gọi.
- Tập thông báo/mẫu/provider (D11), hành vi thông báo bảo mật
  hết tuổi, kênh cảnh báo dead-letter, tùy chọn/bật-tắt thông
  báo, bounce muộn, thông báo cấu hình trước lần xem kế tiếp
  chờ Smith; ADR-0004 hàng đợi PostgreSQL chờ xác nhận G1
  trước khi nối worker thật.
- Retention tombstone/metadata giao chờ data map G6; số phận
  hàng tombstone + tập undeleted giữ vĩnh viễn chưa chốt
  pháp lý.
- Chưa parse/áp dụng PostgreSQL 17, chưa EXPLAIN, không tick
  gate/AC, không bằng chứng G1. Trần lịch 253402300799 là
  trần chọn cuối năm 9999 của slice, không phải trần
  `timestamptz` của PostgreSQL 17: lịch hẹn lại vượt trần
  chọn đó (chỉ qua `retry_after` cực lớn) lưu
  `last_next_attempt_at` null + expired, fingerprint domain
  mang mốc exact i64 thì tầng gọi giữ ngoài hàng này.
