# backend/db — PostgreSQL schema (nháp)

## Chính sách migration bất biến từ 25/12/2026

Ngoại lệ do Ember chốt ngày **25/12/2026**: `0019` và
`0025–0032` đã được sửa tại chỗ vì chưa có CSDL nào cần giữ
dữ liệu. CSDL tạo trước commit `2afd837` phải **tạo lại**,
không repair/ghi lại checksum sổ migration. Từ nay mọi
migration đã vào `main` là bất biến; sửa bằng migration mới.
Ngoại lệ này không thành tiền lệ, không áp dụng cho CSDL có
dữ liệu cần giữ, và không phải bằng chứng gate/AC.

Trạng thái: **schema nháp; đã chạy trên PostgreSQL 17 dùng một lần,
chưa triển khai production**. Bootstrap 0000 và chuỗi 0001–0022 đã
qua lượt áp dụng sạch, đối chiếu lịch sử và lượt kết nối lại không
còn migration pending. Kiểm trên cả các bảng và hàm bổ sung từ
0020–0022; không phải bằng chứng kiểm thử mọi nghiệp vụ.
Slice 0023 (chuyển két, append-after-grants thứ tư),
slice 0024 (nhận phiên relay, append-after-grants thứ năm),
slice 0025 (kind audit + thông báo, append-after-grants
thứ sáu và slice ALTER đầu tiên của chuỗi), slice 0026
(pending device, append-after-grants thứ bảy và slice ALTER
thứ hai), slice 0027 (former-recipient + kind thông báo
pending, append-after-grants thứ tám và slice ALTER thứ ba),
slice 0028 (audit ACL append-after-grants, thứ chín,
audit-only không grant/revoke/alter/create), slice 0029
(sửa validator nhận phiên relay, append-after-grants thứ
mười, function-replace repair một body), slice 0030
(sửa validator khóa tài khoản, append-after-grants thứ
mười một, function-replace repair một body) và slice 0031
(thu hồi máy chính bằng khóa khôi phục, append-after-grants
thứ mười hai, ALTER ma trận cộng function-replace validator)
là nháp, chưa triển khai ở đâu. Ngày 25/12/2026 cả chuỗi
0001–0032 đã áp sạch trên một PostgreSQL 17 tạm, 258 plant đều
bị preflight từ chối; phạm vi và giới hạn ở link cuối đoạn này.
Slice 0033 (đăng nhập email OTP) áp sạch trên PostgreSQL 17 tạm
cùng ngày, kèm 7 plant và ca hàng thật ở
`tools/db/login_checks.py`.
Slice 0034 sửa role app thiếu quyền khóa hàng: chín khóa dư
trên năm bảng append-only và một khóa trên notification parent.
Thay sáu hàm tại chỗ, không thêm quyền/không SECURITY DEFINER,
tổng bảng/hàm/index/trigger không đổi. Notification refs chỉ
được tạo cùng giao dịch cấp cao nhất sinh parent; không bọc
parent genesis trong SAVEPOINT. Xem
[design note 0034](../../docs/design-notes/postgres-schema-app-lock-privileges.md).
Slice 0035 bổ sung đúng một constraint trigger trên thay đổi
chủ space, tái dùng nguyên hàm `app.validate_space_membership()`
để kiểm trạng thái tại COMMIT. Không thay quyền, hàm hay hàng dữ
liệu; không sửa hồi tố trạng thái có sẵn. Fixture PG17 yêu cầu
owner transfer đủ bundle và UPDATE không đổi chủ không queue
validator mới. Xem [design note 0035](../../docs/design-notes/postgres-schema-space-owner-membership-trigger.md).
Fixture PG17 đã bump `LAST_MIGRATION` 22→35
kèm assert ledger/catalog exact và plant-test preflight 0025
(29 plant trên bốn bảng đích, gồm plant PK bảng tham chiếu ngoài target bị thay bằng UNIQUE cùng cột/cùng tên `pk_`), 0026 (27 plant trên hai
bảng đích, function pin, bảng begin-refs có sẵn và hai plant
default-privileges owner schema `app` grant SELECT
bảng→worker / UPDATE bảng→app, gồm plant PK→UNIQUE như 0025) cùng 0027 (19 plant preflight
trên một bảng đích, function pin, cột canceller có sẵn và hai
plant default-privileges như 0026, cộng sau lượt áp sạch hai
plant hàng thật trục canceller bị `kind_values` reject đúng
tên constraint cùng hai hàng đối chứng được nhận, trong một
transaction rollback) cùng 0028 (33 plant ACL/inventory trên
object 0020–0024: worker/app/PUBLIC/migrator/
`pg_read_all_data` thừa, app grantable, worker EXECUTE/USAGE
type, column ACL, default-privileges plant, revoke grant app
hợp lệ, revoke owner-entry, sequence trồng, rename bảng
đích, view + function security-definer grant worker, bảng/
index/trigger thừa, rewrite rule, policy, inheritance
child, swap hai bảng cùng ACL profile, drop-recreate rỗng
cùng tên + grant, publication `FOR TABLES IN SCHEMA app`,
view + function security-definer trong schema `migration`,
disable guard trigger, add-then-drop column, schema
non-system mới, composite type standalone, FK retarget
sang bảng giả cùng tên `migration.accounts`, FK ngoài từ
bảng giả cùng tên `migration.account_locks`) cùng 0029 (34
plant preflight trên object nó pin: body validator/guard
thay trivial, `guard_fail` drift, PUBLIC/worker EXECUTE,
overload cùng tên, disable guard/constraint trigger,
constraint trigger meter tạo lại `INITIALLY IMMEDIATE`,
guard trigger tạo lại kèm `WHEN`/`UPDATE OF`, worker/app
thừa trên relacl/column ACL, check nới, cột thêm, RLS/
policy/rule/trigger thừa/inheritance/FK drop, hàng trồng
sẵn trong bảng relay, ACL schema `migration`/state thừa,
object thừa ở `app`/`migration`, sequence,
default-privileges plant; cộng sau lượt áp sạch plant hàng
genesis đầu sổ, bundle admission hợp lệ phán tại trạng
thái commit và bundle thiếu meter bị reject, ép validator
immediate trong transaction rollback — snapshot đầu sổ
dưới body 0024 lỗi đọc `NEW.transfer_id`, trường hàng đầu
sổ không có, nên plant genesis là regression proof của
bản sửa) cùng 0030 (38 plant preflight trên object nó
pin như 0029: body validator/guard thay trivial,
`guard_fail` drift, PUBLIC/worker EXECUTE, overload cùng
tên, disable guard/constraint trigger, constraint trigger
lịch sử tạo lại `INITIALLY IMMEDIATE`, guard trigger tạo
lại thiếu DELETE/`UPDATE OF`, worker/app thừa trên
relacl/column ACL, check nới, cột thêm, RLS/policy/rule/
trigger thừa/inheritance/FK drop, hàng operation/lịch
sử/đầu qua genesis, đầu genesis lệch mốc tạo tài khoản
một giây trồng qua guard tắt-rồi-bật lại (validator-valid,
chỉ pin mốc tài khoản của preflight reject được) cạnh đầu
genesis seed và mốc tạo tài khoản seed bị null hoá qua
drop NOT NULL + guard tài khoản tắt-rồi-bật lại (không
insert nên không queue validator deferred, `<>` trần cho
kết quả null mà qua, chỉ so sánh null-safe
`IS DISTINCT FROM` của preflight reject được), ACL schema
`migration`/state thừa, object thừa ở
`app`/`migration`, sequence, default-privileges plant;
trước khi 0030 áp, một bundle genesis seed (tài khoản,
sổ thao tác tài khoản genesis và đầu khóa genesis) commit
thật đứng suốt fixture để lượt áp sạch chứng minh
preflight nhận genesis chứ không chỉ bảng rỗng — sổ
thao tác genesis là phần qua `validate_account_ledger`
tại COMMIT, thiếu nó seed không commit được và ba plant
operation/lịch sử/đầu qua genesis bị validator sổ che
thay vì bị preflight genesis-only reject — và một
bundle chuyển khóa hợp lệ ép snapshot operation
immediate dưới body
0020 đòi lỗi — hai IF per-snapshot AND-guard của 0020 đọc
`NEW.last_operation_*`, trường hàng operation/lịch sử
không có và DELETE lịch sử không có `NEW`, nên không
chuyển khóa nào commit được, genesis đơn độc commit
được; cộng sau lượt áp sạch plant hàng genesis, bundle
khóa hợp lệ phán tại trạng thái commit (regression proof
của bản sửa), bundle initiate kèm hàng lịch sử, bundle
thiếu hàng operation/lịch sử, bundle initiate-cancel-
reinitiate thiếu riêng hàng lịch sử initiate đầu (đầu
pending cuối qua xét đầu hiện tại, chỉ đòi lịch sử
per-snapshot reject được) và snapshot DELETE lịch sử
bị reject, ép validator immediate trong transaction
rollback trừ đầu genesis seed) cùng 0031 (trước khi 0031 áp,
bundle thu hồi máy chính bằng khóa khôi phục bởi máy phụ
active phải fail đúng CHECK ma trận 0002 theo tên, rollback;
38 plant preflight trên object nó pin như 0029/0030: body
validator/guard thay trivial, `guard_fail` drift,
PUBLIC/worker EXECUTE, overload cùng tên, disable
guard/constraint trigger, constraint trigger mục tạo lại
`INITIALLY IMMEDIATE`, guard trigger tạo lại thiếu
DELETE/`UPDATE OF`, worker/app thừa trên relacl/column
ACL/type, check nới, ma trận nới/chưa validate, constraint
`_0031` sót, cột thêm, RLS/policy/rule/trigger thừa/
inheritance/FK drop, hàng đầu revoke `recovery_key` trồng
qua ma trận đã drop, ACL schema `migration`/state thừa,
object thừa ở `app`/`migration`, sequence,
default-privileges plant; cộng sau lượt áp sạch thu hồi
máy chính bằng khóa khôi phục và thu hồi máy phụ bằng mật
khẩu két được nhận ở trạng thái commit, thu hồi máy phụ
bằng khóa khôi phục bị ma trận theo tên và validator đơn
độc reject, actor đã thu hồi bị guard reject, actor là
chính đích/vắng mặt và `was_primary` false bị ma trận theo
tên reject, transaction rollback),
đòi reject, rollback từng plant (riêng publication 0028 do
admin disposable của container trồng committed rồi drop
trong `finally`, vì `FOR TABLES IN SCHEMA` cần superuser
mà migrator/owner NOSUPERUSER). Kind
audit pending vẫn ngoài scope 0027, chờ quyết domain riêng;
consumer `SendFormerMemberNotice`, fan-out và endpoint chưa
có. Gap 0020–0024 (năm slice đó tạo bảng/function mới mà không
pin `pg_default_acl` và chỉ revoke PUBLIC, nên
default-privileges plant trước lúc chúng áp dụng có thể đã tự
cấp worker/app thừa; pin 0026 chỉ chặn plant còn hiện diện
lúc 0026 chạy, không hồi tố chứng minh ACL 0020–0024) nay có
slice 0028 audit-only đối chiếu exact ACL 12 bảng/17
function/24 type row+array của 0020–0024, schema `app`,
`pg_default_acl`, attacl/TOAST, fail-closed không auto-revoke
(repair theo runbook ops trong design note). 0028 đã áp sạch
trên PG17 tạm; pin ACL kiểu được sửa theo thực tế: kiểu hàng và
kiểu mảng của bảng luôn giữ quyền mặc định, PUBLIC có `USAGE`.
Gap chỉ đóng trên một DB cụ thể khi 0028 chạy qua ở chính DB đó.
[Xem lệnh, kết quả và giới hạn của fixture](../../docs/verification/pg17-disposable-apply.md).
`migration_runner.py` vẫn chỉ có plan/verify; `migration_executor.py`
là executor áp migration lên DB thật (mục Nội dung). Các chỗ ghi
"executor G1 tương lai/chưa code" bên dưới là lịch sử.
Không tick G0/G1. Các mô tả "chưa chạy" dưới đây và trong từng slice
là trạng thái lịch sử ở thời điểm viết slice.

## Nội dung

- `migrations/0001_foundation.sql` — SQL thuần PostgreSQL 17,
  `BEGIN … COMMIT`, schema `app`, 13 bảng nền: accounts, spaces,
  leases, lease_lineage, owner_approval_consumptions, space_invites,
  space_invite_slots, hai đầu sổ thao tác + hai bảng mục sổ
  append-only, outbox_events, tombstones. Không role/grant, không
  migration runner, không dependency.
- `migrations/0002_device_registry.sql` — slice thiết bị tin cậy,
  áp dụng chỉ sau 0001: hai bảng `account_device_registries`
  (đầu sổ một hàng mỗi tài khoản, con trỏ máy chính, thao tác
  cuối trải phẳng theo fingerprint domain, không `updated_at`)
  và `account_devices` (mục thiết bị active/revoked, UNIQUE
  `device_id` toàn cục), cộng đúng hai `ALTER TABLE ADD
  CONSTRAINT` FK composite (`account_id`, `device_id`) →
  `account_devices` trên `leases` và
  `owner_approval_consumptions`. Không cột
  secret/plaintext/token/email/name/filename/push token/public
  key/attestation/assertion/wipe/digest, không cột
  vai/tên/model/nền tảng thiết bị (checker quét từ cấm gồm
  `public`; `key` không cấm được vì `PRIMARY`/`FOREIGN KEY`,
  cột `public_key` bị inventory cột + hash chặn).
- `migrations/0003_device_directive.sql` — slice sổ chỉ thị
  thiết bị, áp dụng chỉ sau 0001 và 0002, không ALTER nào: hai
  bảng `account_device_directive_ledgers` (đầu sổ một hàng mỗi
  tài khoản, chính sách bất biến trần mục 50000/retention dương
  không trần/cửa sổ khẳng định 900, trục thao tác cuối
  DB-only không thuộc domain record/API — gồm trục
  `last_operation_delivered_total` khóa tổng `delivered_count`
  chưa ack của thiết bị sau bundle deliver — không
  `updated_at`)
  và `account_device_directive_entries` (mục chỉ thị
  pending/delivered/acknowledged, ma trận kind/nguồn/nguyên
  nhân/phạm vi đóng, dấu generation giao DB-only
  `last_delivered_generation` không thuộc domain record/API
  (null khi pending, bằng generation đầu sổ của bundle
  deliver khi delivered/acknowledged), FK composite thiết bị
  không đòi active,
  FK space + index partial, item chưa FK, unique tuple nguồn
  và trục gộp pending `NULLS NOT DISTINCT`). Không cột
  secret/plaintext/token/email/name/filename/push/public/
  attestation/assertion/digest; wipe chỉ trong string literal.
- `migrations/0004_account_audit_log.sql` — slice sổ nhật ký
  bảo mật tài khoản, áp dụng chỉ sau 0001 và 0002, không ALTER
  nào: hai bảng `account_audit_logs` (đầu sổ một hàng mỗi tài
  khoản, pha open/closed/finished/deleted, chính sách bất biến
  trần mục 50000/retention 31536000 không default, genesis
  INSERT trực tiếp trạng thái sau append `generation = 2` entry
  sequence 1, trục thao tác cuối trải phẳng append/purge,
  không `updated_at`)
  và `account_audit_log_entries` (mục bất biến, 34 kind đóng
  theo ma trận nguồn/actor/chủ thể/trục phụ của domain,
  `account_created` iff sequence 1, FK composite actor thiết
  bị không đòi active, chủ thể thiết bị kiểm tồn tại bằng
  guard, chủ thể họ khác chưa FK, unique
  (`account_id`, `source_operation_id`) + hai unique partial
  kind đóng + index partial actor/chủ thể thiết bị). Không
  cột secret/plaintext/token/email/name/filename/push/public/
  attestation/assertion/digest/password/PII/IP/byte/path.
- `migrations/0005_space_audit_log.sql` — slice sổ nhật ký
  space, áp dụng chỉ sau 0001, không ALTER nào: hai bảng
  `space_audit_logs` (đầu sổ một hàng mỗi space, pha
  open/deleted, chính sách bất biến trần mục 50000 không
  default, retention hằng cố định 7776000 giây không là cột,
  genesis INSERT trực tiếp trạng thái sau append
  `generation = 2` entry sequence 1 `space_created` actor chủ
  space, trục thao tác cuối trải phẳng append/purge/close,
  không `updated_at`, không cột fence)
  và `space_audit_log_entries` (mục bất biến, 43 kind mục của
  union 44 kind — `space_deleted` chỉ ở fingerprint đóng,
  không hàng mục — theo ma trận nguồn/actor/item/trục phụ của
  domain, `space_created` iff sequence 1, FK actor tài khoản,
  item chưa FK, unique (`space_id`, `source_operation_id`,
  `kind`) cho ba cặp audit dùng chung một UUID nguồn + index
  partial actor/item). Không cột
  secret/plaintext/token/email/name/filename/push/public/
  attestation/assertion/digest/password/PII/IP/byte/path.
- `migrations/0006_account_quota_ledger.sql` — slice sổ quota
  tài khoản, áp dụng chỉ sau 0001, không ALTER nào: ba bảng
  `account_quota_ledgers` (đầu sổ một hàng mỗi tài khoản, pha
  open/closed/deleted, chính sách bất biến trần mục
  1..200000/retention 1..315360000 chưa ratify, genesis rỗng
  `generation = 1` bằng mốc tạo tài khoản, 15 bộ đếm tích lũy,
  trục thao tác cuối trải phẳng fingerprint 10 kind cộng hai
  trục DB-only limit/provider_available chỉ ở reserve/hold
  không thuộc domain record/API, không `updated_at`),
  `account_quota_ledger_entries` (mục item/migration_copy một
  miền khóa, ma trận trạng thái/nguyên nhân đóng, byte
  `numeric` 0..2^64-1, unique partial upload/reserve-op/
  held-mỗi-space) và `account_quota_ledger_markers`
  (space_release/transfer_in/transfer_out, PK tài khoản +
  space + kind). Không cột
  secret/plaintext/token/email/PII/plan/price/name/digest/
  attestation/assertion/push/public/path.
- `migrations/0007_space_membership.sql` — slice tư cách thành
  viên space, áp dụng chỉ sau 0001, không ALTER nào: một bảng
  `space_memberships` (một hàng mỗi space, trải phẳng
  `SpaceMembershipRecord`: genesis rỗng `generation = 1` bằng
  mốc tạo space, tuple current/departure all-or-none, cause rời
  đóng 7 giá trị, trục thao tác cuối fingerprint 4 kind
  join/revoke/leave/system_departure với method chỉ ở revoke,
  choice chỉ ở leave/system, system cause chỉ ở system và
  withdraw hệ thống chỉ ở đóng tài khoản, hàng rào
  base/expected epoch + policy-version, không `updated_at`,
  không trần joined), unique partial lời mời current/departure
  + index partial current account; thiết bị/lời mời/lần
  thử/bí danh là UUID mờ không FK, tuple lời mời kiểm trên
  `space_invites` bằng guard/validator. Không cột
  policy/assertion/grant/secret/plaintext/token/email/PII/
  name/digest/attestation/push/public/path.
- `migrations/0008_space_configuration.sql` — slice cấu hình
  space, áp dụng chỉ sau 0001 và 0007, không ALTER nào: một
  bảng `space_configurations` (một hàng mỗi space, trải phẳng
  `SpaceConfigurationRecord`: genesis `generation = 1` bằng mốc
  tạo space + chủ khớp dưới `FOR SHARE`, bốn trục quyền thành
  viên, `access_mode` đóng free/co_online ba yêu cầu/
  time_limited, triple thời hạn all-or-none với
  `time_limited` bắt buộc có hạn và trần duration nháp
  315360000, watermark/cache, chính sách thiết bị lạ đóng,
  thao tác cuối all-or-none applied/no_change +
  resulting policy version, FK composite chủ deferrable, unique
  duy nhất PK, không `updated_at`/`delete_mode`/
  `changed_fields`/evidence/`policy_version` hiện tại); thiết
  bị thao tác cuối là UUID mờ không FK, cổng thời hạn đọc
  `current_joined_at` từ `space_memberships` 0007. Không cột
  secret/plaintext/token/email/name/filename/push/public/
  attestation/assertion/digest/password/PII/path/grant/wipe
  (`policy` được phép trong trục kết cục).
- `migrations/0009_space_item_upload.sql` — slice upload tệp
  vào space, áp dụng chỉ sau 0001 và 0006, không ALTER nào:
  một bảng `space_item_uploads` (một hàng mỗi upload, trải
  phẳng `SpaceItemUploadRecord`: genesis `reserved`
  `generation = 0` — phá lệ generation từ 1 tường minh, không
  dịch +1 — snapshot chủ/epoch/`policy_version` khớp hàng
  `spaces` sống dưới `FOR SHARE`, bundle ba trục `numeric`
  ít nhất original/optimized + `quota_bytes` bằng đúng tổng
  trong miền `u64`, cửa sổ đặt chỗ 1..86400 không cột TTL,
  trần cửa sổ bằng chứng 900, trạng thái đóng
  reserved/committed/cleanup_pending/closed với `generation`
  chính xác 0/1/1/2, ma trận trạng thái/cause/thao tác cuối
  hai chiều, unique `(space_id, reserve_operation_id)` +
  partial unique `(space_id, item_id)` khi committed + index
  partial deadline khi reserved, không `updated_at`/tham số
  commit/verification/integrity/evidence); item/thiết bị/đích
  là UUID mờ không FK, hàng rào sống chỉ đòi lại tại commit,
  validator deferred đối chiếu mục sổ thao tác từng snapshot
  + binding mục quota 0006 exact từng trục + hàng rào sống
  đòi lại cho snapshot committed tại commit + tương ứng
  trạng thái quota chỉ ở hàng cuối. Không cột
  secret/plaintext/token/email/name/filename/push/public/
  attestation/assertion/digest/password/PII/path/grant/wipe
  (`provider`/`destination` được phép trong trục bản ghi,
  `evidence` chỉ bên trong `max_evidence_window_secs`).
- `migrations/0010_space_item_deletion.sql` — slice xóa tệp
  trong space, áp dụng chỉ sau 0001, 0006 và 0009, không ALTER
  nào: một bảng `space_item_deletions` (một hàng mỗi tệp trong
  một space, PK `(space_id, item_id)`, trải phẳng
  `ItemDeletionRecord`: genesis `present` `generation = 0`
  bằng mốc commit của hàng upload `committed` khớp exact
  space/tệp/người thêm/quota dưới `FOR SHARE`, `quota_bytes`
  `numeric` dương miền `u64`, trạng thái đóng
  present/recovery_hold/delete_pending_provider/deleted với
  ma trận trạng thái/thao tác cuối hai chiều `num_nonnulls`
  (hold đếm đúng bốn trục yêu cầu non-null, `delete_mode`
  null trong hold, hết hold mới đặt `recovery_24h`), deadline
  hold đúng `requested_at + 86400`, lỗi provider chỉ
  kèm tiến độ đã ghi trong `0..quota_bytes`, rút tệp khi rời
  do chính người thêm yêu cầu, sàn `generation` chính xác
  theo hình dạng, hai index partial deadline hold/event chờ
  provider, không unique ngoài PK, không
  `updated_at`/fence/evidence/tổng provider); CAS bảy chuyển
  đóng (present→hold `delete_mode` null tường minh,
  present→chờ `immediate`, hold→present khôi phục trước
  deadline, hold→chờ tại/sau deadline đặt `recovery_24h` giữ
  các trục yêu cầu còn lại/deadline/thao tác cuối exact, ghi
  provider và chờ→deleted giữ `delete_mode` exact, quan sát
  tự vòng mọi trục exact mốc lớn hơn hẳn), chủ hiện tại chỉ
  đòi tại khôi phục, validator deferred đối chiếu mục sổ thao
  tác từng snapshot + binding upload committed exact + tương
  ứng trạng thái quota chỉ ở hàng cuối (đúng một mục quota
  bind đầy đủ vào hàng upload committed đó — kind/tệp/space/
  bytes cùng `upload_id`/`reserve_operation_id`/
  `actor_account_id`/`owner_at_reserve_account_id` bằng hàng
  upload — trên mọi sổ, và đúng một mục ở trạng thái đòi:
  present/hold/chờ → used, deleted →
  released/`item_deleted`, không pin trục sổ `account_id` vì
  transfer 0006 chỉ đổi trục đó). Không cột
  secret/plaintext/token/email/name/filename/push/public/
  attestation/assertion/digest/password/PII/path/grant/wipe
  (`provider` được phép trong trục bản ghi).
- `migrations/0011_account_cloud_connection.sql` — slice kết
  nối cloud tài khoản, áp dụng chỉ sau 0001, không ALTER nào:
  một bảng `account_cloud_connections` (một hàng mỗi kết nối,
  trải phẳng `AccountCloudConnectionRecord`: genesis
  `connected` `generation = 1` ba mốc tạo/sự kiện/ghi thao tác
  bằng nhau trong cửa sổ đồng hồ, trục gắn kết bất biến chủ/
  cặp định danh cloud-storage/provider đóng
  google_drive/one_drive/tham chiếu tài khoản provider + gắn
  kết phạm vi OAuth UUID mờ không FK, trạng thái đóng
  connected/degraded/authorization_lost/disconnected_by_owner
  với ma trận since/nguyên nhân hai chiều `num_nonnulls`,
  thao tác cuối trải phẳng kind create/health/disconnect/
  reconnect + outcome applied/no_change + thiết bị mờ chỉ ở
  create/disconnect/reconnect + method chỉ ở disconnect tập
  đóng vault_password/biometric_current_set + kết luận sức
  khỏe chỉ ở health, trục gắn kết fingerprint không nhân đôi
  cột, resulting state exact trục hàng `IS NOT DISTINCT
  FROM`, resulting generation = generation = base + 1, ma
  trận khả thi + sàn generation exact `recorded_floor`
  create 1/health healthy no_change 2-applied 3/refresh
  failing applied 2-no_change 3/mất ủy quyền applied
  2-no_change 3/disconnect 2/reconnect 3, PK cloud +
  UNIQUE storage + partial unique hiệu lực (owner, provider,
  tham chiếu) khi chưa disconnected_by_owner + index
  (owner, cloud), không `updated_at`); CAS sáu chuyển đóng
  (health suy giảm/khôi phục/mất ủy quyền khớp nguyên nhân/
  NoChange tự vòng giữ exact since-cause mốc bằng cũ được,
  disconnect, reconnect; cấm health trên disconnected, đổi
  cause, create là UPDATE, DELETE), không đòi hàng rào sống
  (thẩm quyền tầng gọi), validator deferred mục sổ thao tác
  tài khoản của từng snapshot kể cả genesis không so
  fingerprint/family/kind/outcome. Không cột
  secret/plaintext/token/email/name/filename/push/public/
  attestation/assertion/digest/password/PII/path/grant/wipe
  (`provider`/`oauth` được phép trong trục bản ghi, `token`
  chỉ trong literal nguyên nhân/kết luận đóng).
- `migrations/0012_account_email_change.sql` — slice đổi email
  tài khoản, áp dụng chỉ sau 0001, không ALTER nào: một bảng
  `account_email_changes` (một hàng mỗi tài khoản, trải phẳng
  `AccountEmailChangeRecord`: genesis `idle` `generation = 1`
  sáu trục chờ + mười trục thao tác cuối null,
  `created_at = last_event_at` bằng `accounts.created_at` dưới
  `FOR SHARE` trong cửa sổ đồng hồ, genesis không đòi mục sổ,
  danh tính hiện tại UNIQUE + partial unique đích chờ +
  partial index mốc hiệu lực khi `pending_safety_wait` (unique
  mức định danh không chứng minh duy nhất địa chỉ chuẩn hóa,
  không chặn chéo vai hiện tại/đích, không giải phóng khi đóng
  tài khoản), trạng thái đóng idle/pending_safety_wait với ma
  trận sáu trục chờ hai chiều `num_nonnulls` đích khác hiện
  tại/sàn chờ 259200 không trần bịa/hiệu epoch mốc hiệu lực
  exact/`vault_password` bắt thiết bị-`recovery_key` tùy chọn-
  không sinh trắc học, thao tác cuối all-or-none mười trục
  kind đóng 4 giá trị outcome khớp 1-1 + ma trận theo kind
  (áp dụng thiết bị+method vault/sinh trắc change/kênh null,
  khởi tạo change+method/thiết bị như chờ kênh null, hủy
  change+kênh method null thiết bị đúng kênh trusted_device,
  hoàn tất chỉ change) từ/tới non-null khi có thao tác và khác
  nhau, trục suy không nhân đôi cột (pending.from = hiện tại,
  pending.initiated_at = last_event = recorded, fingerprint
  effective = pending effective, resulting current = hiện tại,
  hạn chế suy từ trạng thái, không base/resulting generation
  bịa), sàn `recorded_floor` exact genesis 1/áp dụng-khởi tạo
  2/hủy-hoàn tất 3, không `updated_at`); CAS bốn chuyển đóng
  (áp dụng idle→idle, khởi tạo idle→chờ fingerprint khớp,
  hủy chờ→idle không điều kiện deadline, hoàn tất chờ→idle
  tại/sau mốc hiệu lực; cấm áp dụng/khởi tạo từ chờ, hủy/hoàn
  tất từ idle, DELETE), guard chỉ đọc `accounts.created_at`
  genesis (thẩm quyền tầng gọi), validator deferred mục sổ
  thao tác tài khoản từng snapshot có thao tác, genesis bỏ
  qua, không so fingerprint/family/kind/outcome. Không cột
  secret/plaintext/token/địa chỉ email/PII/name/filename/push/
  public/attestation/assertion/digest/password/OTP/path/grant/
  wipe/evidence (`email` chỉ trong gốc `account_email_change*`,
  literal đóng đã strip, trục danh tính `*_identity_id`).
- `migrations/0013_space_cloud_storage.sql` — slice lưu trữ
  cloud của space, áp dụng chỉ sau 0001, 0011 và 0012, không
  ALTER nào: một bảng `space_cloud_storages` (một hàng mỗi
  space, trải phẳng `SpaceCloudStorageRecord` + fingerprint
  thao tác cuối chín kind genesis/begin/progress/verify/abort/
  commit/confirm_cleanup/observe_authorization_lost/
  observe_ownership_transfer: genesis idle `generation = 1`
  base 0 không last migration `created_at = last_event_at`
  bằng `spaces.created_at` + chủ khớp hàng `spaces` dưới
  `FOR SHARE` trong cửa sổ đồng hồ, FK space + FK composite
  deferrable `(space_id, owner_account_id)` tới `spaces` +
  FK từng trục đích/nguồn/đích chuyển tới PK/UNIQUE 0011 +
  actor/chủ cũ FK `accounts`, thiết bị/tham chiếu/gắn kết
  provider UUID mờ không FK, pha đóng sáu giá trị ma trận
  active đủ 11 trục route khác cả hai định danh chép không
  vượt tổng verified/source_cleanup chép đủ last migration
  exact, idle null trừ route giữ khi confirm confirmed, con
  trỏ đích theo pha/kind, số đếm `numeric` nguyên u64
  trunc + chặn Infinity, hàng rào epoch 1..4294967295/
  policy 1..1000000000, resulting generation = generation =
  base + 1 resulting phase/destination/copied exact idle
  0/0, ma trận thao tác cuối hai chiều theo kind mode chỉ
  begin manual actor là chủ + thiết bị + method/automatic
  actor-thiết bị-method null nguồn usable_degraded, trục
  nguồn + free/quota chỉ begin free ≥ total quota
  used + reserved ≤ limit không cộng total cấm cùng
  provider + cùng tham chiếu, trục đích chỉ genesis/begin/
  commit/observe ownership, operation epoch/policy null đúng
  genesis bằng hàng rào begin/progress/verify/commit/confirm
  (guard trói confirm cả hai kết luận vào hàng rào cũ) ảnh
  chụp tự do abort/observe, trục suy không nhân đôi cột
  (fence owner/fingerprint owner = chủ hàng, fingerprint
  migration = migration active hoặc last migration khi
  confirmed, route fingerprint = cột route, totals/copied
  begin-progress-verify = cột hàng, cleanup destination suy
  từ kind + route, recorded = last_event, provider genesis/
  observe đi trục đích), sàn `recorded_floor` exact genesis
  1/begin 2/progress 3/verify-abort-observe-auth 3 + progress
  khi chép khác 0/commit 4 + progress/confirm confirmed 4
  partial-5 source/confirm auth-lost 4-5 + progress/observe
  ownership 2 chưa chuyển-5 còn dấu, chỉ PK unique không
  index phụ, không `updated_at`); CAS tám chuyển đóng (begin
  idle→copying migration mới khác last cũ hàng rào khớp
  `spaces` `FOR SHARE`, progress copying→copying đơn điệu
  từng trục cặp khác cũ, verify copying→verified/failed,
  abort/observe-auth copying|verified→aborted/failed, commit
  verified→source_cleanup con trỏ nguồn→đích, confirm từ ba
  pha chờ epoch/policy exact hàng rào cũ cả hai kết luận
  confirmed→idle xóa active giữ route + last migration hoặc
  auth-lost tự vòng exact, observe ownership
  idle→idle chủ cũ exact chủ mới khớp `spaces` `FOR SHARE`
  last migration/created exact; cấm DELETE/NoChange/
  AlreadyApplied ghi), guard chỉ đọc `spaces` genesis/begin/
  observe ownership (thẩm quyền tầng gọi), validator deferred
  mục sổ thao tác space từng snapshot kể cả genesis sequence
  2 không so family/kind/fingerprint + cặp đích/nguồn/đích
  chuyển tồn tại exact một hàng kết nối thuộc chủ hàng.
  Không cột secret/plaintext/token/email/name/filename/push/
  public/attestation/assertion/digest/password/PII/path/
  wipe/evidence/grant độc lập (`provider`/`oauth` được phép
  trong trục bản ghi, `verify_conclusion` tránh
  `verification`).
- `migrations/0014_notification_delivery.sql` — slice sổ giao
  thông báo, áp dụng chỉ sau 0001, không ALTER nào, không đụng
  `outbox_events`: hai bảng `notification_deliveries` (một hàng
  mỗi người nhận chốt lúc sự kiện, trải phẳng
  `NotificationDeliveryRecord` + fingerprint năm kind: nguồn
  đóng mười họ + id thao tác nguồn UUID mờ, kind phẳng
  notify_target/variant/subkind đóng theo nguồn — vòng đời 27,
  xóa tệp 3, tải lên `item_added`, đổi email 3, cloud 4, sao
  lưu 3, chuyển két 8, chuyển cloud 5, null thiết bị/đóng tài
  khoản — năm trục định danh kind mờ, `closure_outcome` chỉ
  đóng tài khoản, người nhận đóng bốn dạng FK tài khoản + trục
  mờ, ngữ cảnh space/account đúng một non-null, bảy cột
  `policy_*` trần CTO attempts 8/initial 60/max backoff
  initial..21600/jitter 20/claim ttl 60/tuổi giao 259200/
  retention 7776000, trạng thái đóng tám giá trị ma trận hai
  chiều attempt/lịch/claim/failure + retry-after chỉ
  rate_limited/reason/terminal, `terminal_kind` chỉ tombstone,
  kênh/ưu tiên/lớp đủ điều kiện suy đóng không cột riêng,
  fingerprint lõi all-or-none resulting = generation, ma trận
  thao tác cuối exact từng kind (fingerprint record outcome
  không mang `last_claim_expires_at`) backoff mũ/jitter biên
  floor/lịch epoch
  `now + max(retry_after, backoff + jitter)` quá tuổi giao
  hoặc vượt trần lịch chọn cuối năm 9999 (epoch 253402300799,
  không phải trần `timestamptz` PostgreSQL 17) thành expired,
  khoảng `generation` khả thi exact sàn + trần tối đa 19,
  không `updated_at`; ma trận kind/state/operation/feasible
  bọc `((...) IS TRUE)` nên trục null thiếu ở bất kỳ nhánh
  nào cũng fail-closed thay vì cho CHECK null qua) và
  `notification_delivery_undeleted_refs` (owned_space FK space/
  backup null, khóa cả bộ ba `UNIQUE NULLS NOT DISTINCT` —
  PostgreSQL 17 không có PK cột nullable — không cột thứ tự/
  mảng/jsonb, bất biến, INSERT chỉ bundle genesis cha pending
  generation 1 closure còn cửa sổ, giữ qua purge); genesis
  pending generation 1 attempt 0 next exact occurred bằng
  `IS DISTINCT FROM` cửa sổ đồng hồ, CAS năm chuyển đóng id
  thao tác mới khác cả claim hiện hành/claim đã ghi hàng trước
  (mọi so sánh guard nullable null-safe `IS DISTINCT FROM`/
  `IS NOT DISTINCT FROM` + pin `IS NULL`, hình dạng
  claim/observe bọc `NOT ((...) IS TRUE)`): claim đến hạn/
  thu hồi hết hạn (lần cuối dead-letter; kiểm lại đủ điều kiện
  đúng mốc claim, `last_observed_at = last_operation_at` exact
  dung sai 0 giây ở CHECK + guard, quan sát cũ từ enqueue/lần
  trước fail-closed, không đủ điều kiện thì suppress bản ghi
  đang chờ)/record outcome đúng claim/suppress ma
  trận reason cấm unreachable trực tiếp/observe hết tuổi +
  dead-letter claim cuối/purge terminal hết retention giữ
  khóa-kind-người nhận-attempt-terminal-tóm tắt-con, cấm
  DELETE hai bảng, guard cha không đọc bảng khác (guard con
  đọc cha `FOR SHARE`), validator deferred hai bảng con > 0 ⟺
  `some_objects_undeleted` mọi snapshot không đòi mục sổ thao
  tác, unique khử trùng `NULLS NOT DISTINCT` nguồn + mọi trục
  kind + mọi trục người nhận ngữ cảnh ngoài khóa không
  `ON CONFLICT`, ba partial index worker due/claim-expiry/
  terminal-purge. Không cột
  secret/plaintext/token/địa chỉ/name/filename/push/public/
  attestation/assertion/digest/hash/password/OTP/PII/path/
  wipe/evidence/grant/payload/body/template/provider-message/
  IP/channel/priority (tên cột tránh push/email/token, literal
  đóng đã strip, eligibility chỉ trục fingerprint).
- `migrations/0015_account_closure.sql` — slice đóng tài
  khoản + tác vụ xóa nền, áp dụng chỉ sau 0001 và 0011, không
  ALTER nào: ba bảng `account_closures` (một hàng mỗi tài
  khoản, trải phẳng `AccountClosureRecord` + fingerprint ba
  kind confirm/observe outcome/revoked, trục suy
  recorded/resulting/base/outcome/closure fingerprint không
  nhân đôi cột, ma trận trạng thái hai chiều active gen 1 /
  closed deadline exact `closed_at + 2592000` tác vụ
  pending-liên hệ/finished/not_required, ma trận thao tác cuối
  hai chiều confirm chỉ thiết bị-phương thức-liên hệ gen 2 /
  observe chỉ loại nghĩa vụ + đúng một đích space-hoặc-sao-lưu
  `true` / revoked chỉ kết nối / không thao tác cuối chỉ
  genesis hoặc kết thúc hết hạn, không `updated_at`, không cột
  policy vì trần kế hoạch chưa ratify),
  `account_closure_obligations` (một hàng mỗi hạng mục kế
  hoạch, ma trận hạng mục bốn kind + trạng thái tương thích
  exact domain rời chỉ departed/sao lưu theo disposition/xóa
  họ chờ xóa/chuyển đủ pha, không cột thứ tự/deadline hạn
  chuyển suy `closed_at + 604800`, ba unique partial
  space-một-hàng-cả-hai-vai/sao-lưu-một/transfer-một) và
  `account_closure_connections` (PK tài khoản + kết nối FK
  0011, `retained` exact nghĩa vụ chờ trên kết nối); genesis
  active gen 1 bằng `accounts.created_at` `FOR SHARE` cửa sổ
  đồng hồ, CAS bốn chuyển đóng confirm active→closed gen 2 /
  observe outcome + revoked pending→pending|finished trước
  deadline biên commit-timeout quanh hạn chuyển, guard đầu sổ
  đọc pre-state đích `FOR SHARE` đòi pha nguồn exact từng kind
  (revoked: kết nối trong tập + ≥1 nghĩa vụ chờ share-lock
  space tăng dần sao lưu cuối) chặn observe phantom đích đã ở
  kết quả không UPDATE con, kiểm dấu vết con của thao tác trước
  ở mọi bước đầu sổ observe/expiry kế tiếp (share-lock nghĩa vụ
  space tăng dần sao lưu cuối rồi kết nối id tăng dần; confirm
  sao lưu tồn tại + mọi nghĩa vụ hiện có trạng thái ban đầu,
  provider completed/deleted, transfer committed
  pending_source_deletion, source completed/transferred,
  timeout pending_deletion, revoked kết nối trong tập + ≥1 dấu
  + không còn chờ) chặn hai observe liên tiếp không ghi con ở
  giữa phình generation/che phantom trung gian bằng fingerprint
  ghi đè — validator chỉ xét dấu vết thao tác cuối / observe
  time pending→finished
  tại/sau deadline xóa thao tác cuối, cấm đóng lại/rời
  closed/ghi NoChange-AlreadyApplied/DELETE ba bảng, INSERT
  con chỉ khi đầu sổ closed gen 2 confirm trong cửa sổ đồng hồ
  trạng thái ban đầu exact + retained exact (giao dịch riêng
  trong cửa sổ sau confirm vẫn mở rộng được kế hoạch —
  residual tường minh, validator chỉ giữ tập nhất quán nội bộ
  exact), UPDATE nghĩa vụ chỉ trạng thái theo kind/đích thao
  tác cuối đầu sổ revoked đúng kết nối/hết hạn mọi chờ, UPDATE
  kết nối chỉ retained true→false, validator deferred ba bảng
  đúng một sao lưu/kết nối tham chiếu trong tập + đúng chủ
  0011/retained exact/tác vụ exact tập chờ-thất bại/sàn
  `minimum_generation` exact revoked gộp kết nối + hết hạn một
  chung/dấu revoked không còn chờ/chuyển xóa chỉ tại/sau hạn
  chuyển/khả thi thao tác cuối từng kind + mục sổ thao tác
  snapshot đầu sổ genesis-hết hạn bỏ qua không so
  fingerprint/family/kind/outcome. Không cột
  secret/plaintext/token/email/name/filename/push/public/
  attestation/assertion/digest/password/OTP/PII/path/wipe/
  evidence/grant (liên hệ chỉ định danh mờ, literal phương
  thức đóng đã strip, `name` chỉ `tg_table_name`, `path` chỉ
  `search_path`).
- `migrations/0016_account_vault_backup.sql` — slice sao lưu
  két tài khoản, áp dụng chỉ sau 0001, không ALTER nào: ba
  bảng `account_vault_backups` (một hàng mỗi tài khoản, 31
  cột trải phẳng `AccountVaultBackupRecord` + fingerprint
  mười hai kind create/configure/disable/start/complete/fail/
  abort/confirm_cleanup/begin_restore/complete_restore/
  abort_restore/observe_time, trục suy recorded/resulting/
  base không nhân đôi cột, cấu hình configure là trục đầu sổ,
  tập prune complete là hàng dấu mang operation id, ma trận
  trạng thái not_configured gen 1/disabled/enabled + pin
  all-or-none + thao tác cuối hai chiều no_change chỉ
  configure, không `updated_at`, không cột policy),
  `account_vault_backup_snapshots` (11 cột một hàng mỗi
  snapshot theo dõi, PK tài khoản + sequence, unique tài
  khoản + snapshot, không cột `state_kind` — bốn trạng thái
  là bốn mẫu null exact đang ghi/hoàn tất/chờ prune/thất bại
  bốn nguyên nhân) và `account_vault_backup_pruned_marks` (5
  cột insert-only mỗi snapshot từng đánh dấu prune, sống sót
  sau confirm-delete, snapshot id không unique vì domain tái
  dùng được); genesis not_configured gen 1 bằng
  `accounts.created_at` `FOR SHARE` cửa sổ đồng hồ không đòi
  sổ, CAS mười một chuyển đóng id mới đích bất biến sau
  snapshot đầu/next chỉ +1 ở start/watermark chỉ tiến
  confirm_cleanup prune tới tiền tố exact/pin sinh
  begin_restore gỡ finish-observe, guard đầu sổ share-lock
  snapshot seq tăng dần rồi dấu seq tăng dần đọc pre-state
  đích pha nguồn exact + dấu vết con thao tác trước hình dạng
  `recorded_floor` từng kind chặn phantom/phình generation,
  INSERT snapshot writing chỉ start/UPDATE complete-prune
  pending-failed khớp fingerprint/DELETE chỉ
  confirm_cleanup, cả ba trong cửa sổ đồng hồ so mốc sự kiện
  đầu sổ, INSERT dấu chỉ complete trong cửa sổ, cấm sửa/xóa
  dấu + DELETE đầu sổ,
  validator deferred ba bảng gương rehydrate +
  `recorded_floor` exact sàn generation công thức nguyên/
  retention hoàn tất ≥2 khi prune/trần hoàn tất 5-theo dõi 6/
  dấu nhất quán/khả thi thao tác cuối + mục sổ thao tác
  snapshot đầu sổ kind khác create không so fingerprint/
  family/kind/outcome. Không cột secret/plaintext/token/
  email/name/filename/push/public/attestation/assertion/
  digest/password/PII/path/wipe/evidence/grant/manifest/
  address/provider/content/payload/credential/session/
  cookie/seed/mnemonic/auth/bearer/jwt/salt/nonce/endpoint/
  url/phone/location/private/label/material/blob/
  key_material/master_key/wrapped_key/private_key/api_key
  (đích/thiết bị/snapshot UUID mờ không FK, ciphertext chỉ
  kích thước và loại khóa chỉ trục đóng nên mảnh trần
  `key`/`ciphertext` không quét, literal phương thức/loại
  khóa đóng đã strip, `name` chỉ `tg_table_name`, `path` chỉ
  `search_path`).
- `migrations/0017_space_lifecycle.sql` — slice vòng đời
  space, áp dụng chỉ sau 0001, không ALTER nào: một bảng
  `space_lifecycles` (một hàng mỗi space, 67 cột trải phẳng
  `SpaceLifecycleRecord` + fingerprint mười tám kind
  request_delete/recover/request_transfer/cancel_transfer/
  begin_transfer_copy/commit_transfer/
  begin_account_closure_transfer/close_account_delete_space/
  observe_space_expiry/extend_space/resolve_over_limit/
  set_security_lock/clear_security_lock/set_cloud_lock/
  clear_cloud_lock/member_joined/member_departed/
  change_delete_mode, trục trạng thái cloud fingerprint tường
  minh là cột thứ 67, chủ cũ chuyển suy từ chủ hàng không
  nhân đôi, ba nghĩa vụ giữ trải phẳng một mục đích một nhóm
  trục, ma trận pha bảy pha hai chiều + điều kiện nền/vượt
  hạn mức/chờ nguồn/giữ + khả thi thao tác cuối gương
  `rehydrate` kể cả pha tiến qua hệ thống, không
  `updated_at`/`created_at`/`effective_status`/
  `state_version`/`membership_version`/`manifest_version`);
  genesis generation 0 mở chưa thành viên epoch/policy 1 bằng
  `spaces.created_at` `FOR SHARE` cửa sổ đồng hồ không đòi
  sổ, CAS mười tám kind id mới `spaces` đã mang chủ/epoch/
  policy mới `FOR SHARE` policy +1 trừ yêu cầu chuyển/hủy lúc
  chờ/no-change epoch +1 chỉ khôi phục/commit/thành viên rời
  trục không nêu exact, hệ thống không id thao tác cuối exact
  quan sát mốc lớn hơn hẳn/observe time due cả pha lẫn vượt
  hạn/provider tiến độ đơn điệu definitive chỉ gỡ khi deleted
  tăng thật/hoàn tất về đã xóa xóa điều kiện/nguồn failure-
  hoàn tất, đồng bộ hàng rào DB-only generation/policy +1
  trạng thái/thao tác cuối/mốc exact `spaces.updated_at` cửa
  sổ đồng hồ không sổ/audit, cấm DELETE, validator deferred
  mục sổ thao tác space cho thao tác cuối non-null không so
  family/kind/fingerprint/kết cục/snapshot `spaces` cuối.
  Không cột secret/plaintext/token/email/name/filename/push/
  public/attestation/assertion/digest/password/OTP/PII/path/
  wipe/evidence/grant/manifest/address/content/payload/
  credential/session/cookie/seed/mnemonic/auth/bearer/jwt/
  salt/nonce/endpoint/url/phone/location/private/label/
  material/blob/key_material/master_key/wrapped_key/
  private_key/api_key (`provider`/`policy` chỉ trục domain
  exact, transfer/operation UUID mờ không FK, `name` vắng,
  `path` chỉ `search_path`).
- `migrations/0018_account_access_tickets.sql` — slice vé
  truy cập tài khoản, áp dụng chỉ sau 0001 và 0002, không
  ALTER nào: sáu bảng `account_access_tickets` (một hàng mỗi
  tài khoản, 16 cột đầu sổ chính sách bất biến TTL 1..90/
  khoảng 1..67108864/outstanding 1..4-1..20/cấp 1..60 phút/
  H1 khóa 1..268435456-dấu 1..1342177280 quan hệ H1 ≤
  outstanding × khoảng, generation/next sequence, bốn trục
  mutation cuối DB-only sáu kind issue/consume/finish/
  mark_revocation/observe_time/purge_terminal, không
  `updated_at`), `account_access_ticket_entries` (42 cột
  binding/fence năm trục/issued-expires/trạng thái sáu kind
  bốn nguyên nhân hủy/tiêu thụ bảy trục/phá hủy năm trục
  kind-vai trò-ngữ cảnh-cửa sổ/hoàn tất ba trục, method suy
  từ operation, digest `bytea` 32 byte khác 0 phiên bản suy
  ra 1, FK composite thiết bị + FK space, lease/item UUID mờ
  không FK, unique vé/issue-op/partial consume-op-finish-op-
  thiết bị-challenge + hai index phụ outstanding/issued_at),
  `account_access_ticket_revocation_marks` (13 cột phạm vi
  năm giá trị member/device/account/account_unlock/
  space_locked ba nguyên nhân khóa, fence năm trục,
  recorded_at, unique operation, insert-only),
  `account_access_ticket_mark_served` (4 cột served
  `numeric`, insert-only), `account_access_ticket_mark_charges`
  (8 cột trục khóa thiết bị/space/membership/epoch, charge
  `numeric` khoản 0 vẫn ghi, insert-only) và
  `account_access_ticket_refs` (3 cột đúng một trục
  vé/thao tác, hai unique partial chống A-B-A vĩnh viễn,
  insert-only không purge; không đòi mục sổ thao tác tài
  khoản cho mutation vé); genesis lười generation 1 bằng
  mốc tạo/last event trong cửa sổ đồng hồ chỉ đòi `accounts`
  tồn tại `FOR SHARE` không so `created_at`/bundle/sổ, CAS
  sáu kind id/sequence exact observe-purge không đổi next
  dấu vết bundle trước + pre-state đích share-lock chặn
  phantom/NoChange/AlreadyApplied cấm DELETE đầu sổ, entry
  INSERT issued chỉ issue fence `spaces` bốn trục + lease
  active chưa hết hạn exact + thiết bị active `FOR SHARE`
  dấu cũ chặn cấp luật mở lại thiết bị vĩnh viễn/thành viên
  membership-epoch/khóa space epoch-state/khóa tài khoản
  tới account_unlock trần outstanding hai phạm vi + tần
  suất (now−60, now], entry UPDATE chỉ consume/finish/mark/
  observe đúng chuyển cửa sổ PoP/phá hủy ≤ TTL dấu ân hạn
  chỉ read vừa trần H1, DELETE chỉ purge terminal
  now ≥ expires và now ≥ issued+60, dấu member/space_locked
  fence `spaces` `FOR SHARE` bất biến, served/charge/refs
  insert đúng đường bất biến charge exact khoảng-served/
  toàn khoảng trần H1 khóa-dấu, validator deferred sáu bảng
  gương rehydrate tập còn giữ sàn generation/sequence duy
  nhất-thứ tự/outstanding-tần suất lịch sử/cấp sau dấu/dấu
  cắt ngay exact/served-charge exact + prefix/refs/bundle
  cuối chỉ đọc sáu bảng slice hai giới hạn dựng lại domain
  giữ nguyên. Không cột secret/plaintext/token/email/name/
  filename/push/public/attestation/assertion/signature/
  password/OTP/PII/path/wipe/evidence/grant/address/content/
  payload/credential/session/cookie/seed/mnemonic/auth/
  bearer/jwt/salt/nonce/endpoint/url/phone/location/private/
  label/material/blob/key_material/master_key/wrapped_key/
  private_key/api_key/verification/kid (`digest`/`manifest`/
  `policy`/`challenge`/`audience`/`ciphertext`/`body` chỉ
  tập token trục domain exact, `name` vắng, `path` chỉ
  `search_path`).
- `bootstrap/0000_roles.sql` — không phải migration: admin chạy
  một lần trên DB đích còn trống trước 0001, tạo đúng bốn role
  `duetvault_owner` (NOLOGIN, sở hữu schema `app`/`migration`,
  `CREATE` trên database không `CONNECT`/`TEMP`/grant option),
  `duetvault_migrator` (LOGIN, thành viên duy nhất của owner với
  INHERIT FALSE/SET TRUE/ADMIN FALSE), `duetvault_app` và
  `duetvault_worker` (LOGIN, không thành viên role nào); cả bốn
  NOSUPERUSER/NOCREATEDB/NOCREATEROLE/NOREPLICATION/NOBYPASSRLS/
  NOINHERIT, không password/credential trong SQL; credential
  migrator là owner-equivalent, chỉ ở migration job offline,
  không env runtime/pooler, rotate + `NOLOGIN` giữa đợt, mật khẩu
  riêng từng role, khóa pg_hba/TLS trước khi tạo role LOGIN/cấp
  credential. Đúng một DO block assert fail-closed (không DB
  template/`postgres`, UTF8, chưa có schema `app` lẫn `migration`
  (admin không tạo sẵn hai schema này; nên chưa assert
  `pg_rewrite` ở đây — chưa bảng `app` nào mang rule được; rule
  trong chuỗi bị 0019 bắt, checker từ chối `CREATE RULE` cả hai
  file), không event
  trigger/subscription, không grantee lạ trên `datacl` DB hiện
  tại (chỉ `PUBLIC`/`datdba`; CONNECT/CREATE/TEMP lạ fail, không
  thu hồi hộ), schema `public` thuộc `pg_database_owner` không
  grantee lạ trong `nspacl` (chỉ `pg_database_owner`/`PUBLIC`;
  USAGE/CREATE lạ fail, không thu hồi hộ), không grant
  `PUBLIC`/4 role ngoài schema hệ thống (riêng schema `public`
  loại khỏi scan generic vì đã assert exact + thu hồi ở dưới,
  object trong `public` vẫn scan) kể cả grant ngầm
  `proacl`/`typacl` null, foreign
  wrapper/server, user mapping, large object, publication/
  tablespace/language, DB khác, `pg_parameter_acl`, GUC all-roles;
  extension nhà cung cấp xét theo grant, không theo tồn tại) rồi
  `format %I`/`current_database()` (ba `EXECUTE format`, dynamic
  SQL duy nhất, không hardcode DB) thu hồi ALL trên DB hiện tại
  khỏi PUBLIC, cấp CONNECT cho ba role login (không TEMP/CREATE)
  và CREATE cho riêng owner (không CONNECT/TEMP/grant option —
  `CREATE SCHEMA app`/`migration` chạy dưới `SET ROLE` owner với
  INHERIT FALSE; CREATE không đủ tạo extension, owner không bao
  giờ là `datdba`), thu hồi schema `public` khỏi PUBLIC/cả bốn
  role, pin `search_path = ''` cho cả bốn role gồm owner. Role đã
  tồn tại thì fail có chủ đích. pg_hba/TLS/cấp credential từ
  secret manager là residual vận hành; ownership database bởi
  admin/superuser cũ không được slice này sửa — DB cũ chạy
  migration bằng superuser sẽ fail ở preflight 0019, đường đúng
  là DB trống mới. Runbook executor-only: executor G1 tương lai
  (chưa code) kết nối migrator, `SET ROLE` owner, advisory lock,
  đọc ba sự kiện catalog riêng (`migration_schema_exists`/
  `state_table_exists`/`app_schema_exists`), mỗi lần bảng state
  tồn tại (resume rỗng/một phần/đủ 23 gồm cả) chạy hằng đóng băng
  `STATE_INVENTORY_ASSERT_SQL` (đúng IF inventory state của 0019
  cộng assert kề chạm state, không đọc hàng, chỉ raise
  `inconsistent_state`) **trước khi đọc/tin hàng** và trước plan
  — bảng giả đủ 25 hàng nhưng owner lạ/trigger trồng hàng fail
  ngay, không bỏ qua chuỗi tới 0019/0027 — chỉ tạo state khi schema
  `migration` vắng + state vắng + `app` vắng + applied rỗng
  trong transaction riêng rồi assert lại/re-read/plan/apply
  0001 kèm hàng state; resume state có/`app` chưa/applied rỗng
  đi tiếp sau assert, `app` có/state vắng là
  `baseline_forbidden`, schema `migration` có/bảng vắng là
  `inconsistent_state`, state có + `app` có + applied rỗng cũng
  là `inconsistent_state` (`app` chỉ tồn tại sau khi 0001 commit
  kèm hàng state; ledger rỗng cạnh `app` là state bị trồng/bị
  cắt, không phải resume; `applied_count` phải là số hàng thật
  đọc sau assert inventory, cấm placeholder `0` trước khi đọc
  hàng của bảng state đang tồn tại — cổng pre-read chỉ chạy khi
  bảng state vắng), cấm repair/baseline/backfill/force/skip.
  Chạy tay 0001–0027 không còn hợp lệ, thiếu state thì 0019 và
  slice append-after-grants sau nó fail có chủ đích.
- `migrations/0019_grants.sql` — chạy cuối sau 0001–0018 trong
  session migrator đã `SET ROLE duetvault_owner`: DO preflight
  fail-closed (không dynamic SQL) khẳng định session/role/membership
  exact (kể cả `search_path` rỗng ở session với
  `setconfig`/`proconfig` bằng exact `ARRAY['search_path=""']`
  chứ không containment, không override all-roles
  `pg_parameter_acl` không grant cho 4
  role/`PUBLIC` nên không `SET session_replication_role`
  được, ACL database chỉ `datdba` (admin, không thuộc bốn role)
  + đúng một CONNECT mỗi role login + đúng một CREATE cho owner
  không grant option (distinct grantee = tổng entry bốn role =
  4, không PUBLIC/unknown/TEMP/CONNECT cho owner, 0019 không thu
  hồi CREATE), schema `public`
  đúng entry `pg_database_owner` đủ `USAGE`+`CREATE` không
  grantable, session không phải DB template, UTF8,
  `session_replication_role = 'origin'`, pin `search_path` exact
  cho cả bốn role gồm owner), inventory state exact trong một IF
  riêng (17 raise toàn preflight: schema `migration` thuộc owner
  — owner sở hữu đúng `app`+`migration` — đúng một bảng
  `applied_migrations`/index `pk_applied_migrations`/row+array
  type + TOAST, bốn cột/constraint/default exact gồm deparse
  `pg_get_constraintdef` với `\A`/`\Z` và
  `clock_timestamp()`, không trigger/rule/policy/inheritance/
  FK/statistics/publication chạm state, ACL migration chỉ
  grantee=grantor=owner với ACL null hợp lệ, đúng 19 hàng
  version:name không checksum), inventory đúng 46 bảng/69 function
  plpgsql volatile (`prosupport = '0'::oid`, không `proleakproof`
  đủ 69)/136 index (76 tường minh + 60
  constraint-backed 43 PK + 17 UNIQUE, hai mảng tên exact
  `COLLATE "C"`, `indrelid` của mọi index trong `app` và
  `conindid` của PK/UNIQUE trong `app` trên đúng bảng của
  constraint)/92 trigger (mảng exact tên:bảng:`app.function`
  với `pronamespace` của function trigger bằng schema `app`
  — function trùng tên ngoài `app`, `SECURITY DEFINER` hay
  không, `PUBLIC` đã thu hồi hay không, không thay được
  guard/validator — không disable; chiều ngược cũng reject:
  trigger không internal thừa neo bảng `app` chạy function
  ngoài `app` (`tgrelid` trong/`pronamespace` ngoài) và index
  neo bảng `app` nằm ngoài `app` (`indrelid` trong/
  `relnamespace` của index ngoài) — mảng tên lọc namespace
  của chính object nên hai assert `EXISTS` neo bảng mới bắt
  được object thừa từ schema khác) thuộc owner, hash định
  nghĩa prosrc/schema-qualified return-type
  (`pg_catalog.trigger`/`void`), trigger
  `app.function`/`tgtype`/deferrable +
  `tgqual`/`tgargs`, 846 cột với collation
  `schema.name:provider:deterministic`
  (`pg_catalog.default:d:true` cho text), 618
  constraint tên/loại (401 `c`/113 `f`/43 `p`/17 `u`/44 `t`,
  neo `conrelid` trong `app`, FK thêm biên `confrelid`),
  index `app.table` binding — không phải tương đương định
  nghĩa đầy đủ, phần
  còn lại dựa chuỗi migration — không object thừa schema `app`,
  không rewrite rule trên bảng `app` (`pg_rewrite`, `DO INSTEAD`/
  `DO ALSO`), không extended statistics trong/trên `app`
  (`pg_statistic_ext`), không inheritance parent/child với bảng
  `app` (`pg_inherits`), không FK xuyên biên schema theo cả hai
  chiều (`confrelid` ngoài vào `app` bị reject) và internal RI
  trigger của 113 FK inventory exact (bốn function RI `pg_catalog`
  mỗi FK, tổng 452, không internal trigger lạ),
  không SECURITY DEFINER, không RLS/policy, không publication
  nào chạm bảng `app`/state (bảng/schema `app`/`migration`/
  `puballtables`), owner ngoài `app` chỉ được state/PK/type của
  nó và TOAST đúng của bảng `app`/state, không grant drift có
  sẵn trong `app` (kể cả `typacl`) hay ngoài `app`+`migration`
  (carve-out `n.oid NOT IN (app, migration)` exact ở năm scan
  sau inventory/ACL exact; event
  trigger/subscription/grant `PUBLIC`/4 role kể cả ngầm, foreign
  server/user mapping/large object/publication/tablespace/
  language/DB khác; extension xét theo grant); rồi thu hồi
  PUBLIC trước và cấp ma trận tối thiểu: app/worker USAGE schema
  `app`; app SELECT+INSERT 46 bảng nêu tên (cấm GRANT ON ALL TABLES
  cho app/worker), UPDATE 30 bảng mutable (trừ 16 append-only/
  worker-owned), DELETE đúng 7 bảng purge có guard; worker
  SELECT+UPDATE `outbox_events`/`notification_deliveries` + SELECT
  `notification_delivery_undeleted_refs` (toàn bảng: worker đọc
  được payload outbox + metadata giao, không chạm 43 bảng còn
  lại), không INSERT/DELETE khác;
  EXECUTE chỉ `app.guard_fail()` cho app/worker, không grant
  sequence, không TRUNCATE/REFERENCES/TRIGGER/MAINTAIN/CREATE/GRANT
  OPTION trong ma trận, không grant nào trên `migration`; default
  privileges FOR ROLE owner chỉ thu hồi PUBLIC: TABLES/SEQUENCES
  trong `app` và `migration`, FUNCTIONS/TYPES/SCHEMAS toàn cục (hàm
  và kiểu không thu hồi được theo schema; 7 câu, 22 statement toàn
  0019), không auto-grant,
  không restate revoke state — object mới phải grant tường minh
  + cập nhật ma trận checker cùng review.
  RLS hoãn có chủ đích (GUC không tin cậy với credential app tập
  trung metadata mọi tài khoản + bundle đa tài khoản, validator
  invoker, deny-all/USING true tự vô hiệu; điều kiện mở lại trong
  design note), broker schema riêng sau, proxy/relay qua API nội
  bộ, readonly hoãn vì metadata. Thiết kế:
  `docs/design-notes/postgres-schema-roles-grants.md`.
- `migrations/0020_account_lock.sql` — slice khóa tài khoản
  phòng thủ, append-after-grants đầu tiên chạy sau 0001–0019
  (0019 không sửa để thêm bảng/grant; xem ngoại lệ ngày 25/12/2026), không ALTER nào: preflight fail-closed
  session/role exact + đúng 20 hàng state gồm hàng của chính
  nó (inventory bump 19→20) + tiền điều kiện
  `accounts`/`account_devices`/`guard_fail` + không object
  khóa có sẵn; ba bảng `account_locks` (đầu sổ một hàng/tài
  khoản trải phẳng `AccountAccountLockRecord` ba pha
  unlocked/locked/unlock_pending, episode/lý do đóng 3/thẩm
  quyền đóng 3/initiator đóng 2, deadline hiệu epoch đúng
  86400, epoch chẵn/lẻ theo pha, thao tác cuối sáu trục
  all-or-none ghim fingerprint, ba FK composite actor, partial
  index deadline), `account_lock_operations` (append-only PK
  tài khoản+thao tác một namespace A-B-A vĩnh viễn,
  fingerprint + kết quả exact, không update/delete/purge) và
  `account_unlock_initiate_history` (một hàng/mốc khởi tạo còn
  giữ khóa theo thao tác, trần 3/span <86400, sàn retention
  xóa chỉ trong bundle initiate sau khi ngoài cửa sổ nửa mở);
  genesis chỉ trong bundle tạo tài khoản đúng hình unlocked
  `created_at` bằng `accounts` trong cửa sổ đồng hồ, vắng hàng
  là unknown không suy unlocked, không backfill/default/trigger
  tự tạo; CAS bốn chuyển đóng khóa/khởi tạo/hủy trước
  deadline/effectuate tại-sau deadline, validator deferred ba
  bảng gương rehydrate gồm sàn generation + lịch sử, đòi hàng
  lịch sử exact cho từng snapshot initiate xếp hàng (ngoại lệ
  prune hợp lệ khi có initiate operation sau cách ≥86400 giây)
  nên bỏ lịch sử initiate trung gian sau cancel không lách
  trần 3/24h; ACL tự mang cuối file: REVOKE PUBLIC ba
  bảng/bốn function, app
  SELECT/INSERT/UPDATE đầu + SELECT/INSERT operations +
  SELECT/INSERT/DELETE lịch sử, worker không gì, không grant
  option. Không cột secret/plaintext/token/email/password/
  digest/session/payload/content/PII. Thiết kế:
  `docs/design-notes/postgres-schema-account-lock.md`.
- `migrations/0021_account_recovery_key_attempts.sql` — slice
  giới hạn lần thử khóa khôi phục, append-after-grants thứ hai
  chạy sau 0001–0020 (không sửa 0019/0020 trong slice này), không ALTER nào:
  preflight fail-closed session/role exact + đúng 21 hàng state
  gồm hàng của chính nó (inventory bump 20→21) + tiền điều kiện
  `accounts`/`guard_fail` + không object recovery có sẵn, không
  khẳng định inventory 46/0019; hai bảng
  `account_recovery_key_attempts` (đầu sổ một hàng/tài khoản
  trải phẳng mười hai trục record + hai trục `last_mutation_*`
  DB-only kind đóng 5, chuỗi sai/cooldown lịch exact
  0/900/3600/14400/43200/86400, lần đang bay/lần cuối
  all-or-none, sàn generation rehydrate (chuỗi dương n + 2;
  chuỗi 0 đang bay + lần cuối `failed` sàn 3 do
  begin-after-expire decay muộn gộp một mutation, +
  `succeeded` sàn 4), trần version/generation
  1000000000 + failures 4294967295, không `created_at`/
  `updated_at`) và `account_recovery_key_attempt_refs`
  (append-only PK tài khoản+identifier một namespace UUID thô
  chung attempt/xoay chống A-B-A chéo, purpose đóng 6 chỉ
  attempt, không update/delete/purge); genesis lười hình rỗng
  generation 1 trong cửa sổ đồng hồ, `accounts` đọc `FOR SHARE`
  chỉ đòi hiện diện không so `created_at`, vắng hàng là unknown
  fail-closed, không backfill/default/trigger tự tạo; CAS bảy
  chuyển gộp begin tươi (giữ chuỗi qua cooldown hoặc decay
  2592000 về 0)/begin sau expire (đếm sai tại begun+120, decay
  tại mốc hết TTL rồi tại mốc quan sát, admission sau cooldown
  hoặc expire-only)/thành công/thất bại decay trước đếm/
  expire-only/xoay qua cooldown/xoay sau expire, tràn trần
  chuỗi chỉ rotation qua được; validator deferred hai bảng,
  xét từng snapshot đầu sổ xếp hàng có mutation (genesis bỏ
  qua): snapshot mang lần đang bay đòi ref attempt exact
  định danh/mục đích/version/`resulting_generation` =
  generation snapshot/mốc begun, snapshot `key_rotated`
  đòi ref rotation exact định danh/version mới/
  `resulting_generation` = generation snapshot/mốc sự kiện,
  snapshot expire/outcome đòi ref attempt của lần cuối
  exact version + `resulting_generation` = generation
  snapshot − 1, và mọi snapshot có lần cuối đòi ref attempt
  của lần cuối đó tồn tại; hàng ref xếp hàng không được đi
  trước đầu hiện tại về `resulting_generation`/version/
  `recorded_at`; thứ tự khóa lớp 5 theo pha không xen kẽ
  theo tài khoản: mọi đầu khóa tài khoản `account_id` tăng
  dần (mỗi đầu kèm operation/history) xong mới mọi đầu
  recovery `account_id` tăng dần (mỗi đầu kèm ngay ref),
  trước đổi email/cloud/space, audit/outbox sau; ACL tự
  mang cuối file:
  REVOKE PUBLIC hai bảng/ba function, app SELECT/INSERT/UPDATE
  đầu + SELECT/INSERT refs, worker không gì, không grant
  option. Không cột secret/plaintext/digest/password/token/PII.
  Thiết kế:
  `docs/design-notes/postgres-schema-account-recovery-key-attempts.md`.
- `migrations/0022_account_otp_defence.sql` — slice phòng thủ
  OTP, append-after-grants thứ ba chạy sau 0001–0021
  (không sửa 0019/0020/0021 trong slice này), không ALTER nào, không chạm bảng
  passkey/nối endpoint-audit-notify: preflight fail-closed
  session/role exact + đúng 22 hàng state gồm hàng của chính
  nó (inventory bump 21→22) + tiền điều kiện
  `accounts`/`guard_fail` + không object OTP có sẵn, không
  khẳng định inventory 46/0019; hai bảng
  `account_otp_defences` (đầu sổ một hàng/tài khoản trải phẳng
  năm slot mục đích cố định sign_in/account_creation/
  old_email_for_change/new_email_for_change/
  defensive_old_email, mỗi slot challenge/danh tính email mờ
  không FK/mốc phát hành-hết hạn 600/sai 0..4/attempt đang
  bay all-or-none, năm issue compact sắp xếp
  (issued_at, thứ tự mục đích, danh tính) cooldown 60/trần
  5/giờ, terminal/lần thử cuối/witness/nén bão hòa, hai trục
  `last_mutation_*` DB-only kind đóng 5 gồm `time_observed`
  không định danh, sàn generation exact
  1+6×burns+Σ(1+sai+đang bay)+closing, trần generation
  1000000000 + suppressed 4294967295, không `created_at`/
  `updated_at`) và `account_otp_defence_refs` (append-only PK
  tài khoản+identifier một namespace UUID thô chung
  challenge/attempt chống A-B-A chéo, mục đích đóng 5,
  `challenge_id` chỉ attempt, không update/delete/purge);
  genesis lười hình rỗng generation 1 trong cửa sổ đồng hồ,
  `accounts` đọc `FOR SHARE` chỉ đòi hiện diện không so
  `created_at`, vắng hàng là unknown fail-closed, không
  backfill/default/trigger tự tạo, `account_creation` không
  aggregate tiền-tài-khoản; CAS một chuyển gộp tại
  `t = last_event_at`: quan sát thời gian thứ tự mục đích
  trước (admission stale `t ≥ expires` hoặc `t − begun ≥ 30`
  tính sai fail-closed chạm 5 đốt+terminal, challenge hết hạn
  gỡ+terminal, ghi đè lần thử cuối/terminal thứ tự mục đích)
  rồi nhánh mutation — `time_observed` chỉ quan sát và bắt
  buộc mutate (giữ `last_event_at` miễn cận dưới cửa sổ đồng
  hồ), `challenge_issued` cooldown 60 cùng mục đích bất kể
  danh tính + trần 5/giờ xét trước prune, supersede cũ vào
  terminal, prune gap<3600 sắp compact, `verification_begun`
  đúng slot đang bay tại `t`, `outcome_verified` tiêu thụ
  challenge vào terminal, `outcome_failed` sai+1 chạm 5 đốt;
  witness/nén toàn bộ lần đốt của lần gọi thứ tự mục đích,
  cửa sổ nửa mở 86400, thành công không reset; no-write
  exact-retry/rejected không mutate không UPDATE, replay fail
  generation/transition; validator deferred hai bảng, xét
  từng snapshot đầu sổ xếp hàng (genesis bỏ qua): snapshot
  issued/begun đòi ref exact `resulting_generation` =
  generation snapshot, mọi snapshot đòi ref khớp
  active/đang bay/lần thử cuối, ref xếp hàng không trước đầu
  hiện tại, bỏ ref trung gian mutate tiếp cùng transaction
  không commit; thứ tự khóa lớp 5 theo pha không xen kẽ theo
  tài khoản: mọi đầu khóa tài khoản `account_id` tăng dần
  (mỗi đầu kèm operation/history) xong mọi đầu recovery
  (mỗi đầu kèm ref) rồi mới mọi đầu OTP (mỗi đầu kèm ngay
  ref), trước đổi email/cloud/space, audit/outbox sau; ACL tự
  mang cuối file: REVOKE PUBLIC hai bảng/ba function, app
  SELECT/INSERT/UPDATE đầu + SELECT/INSERT refs, worker không
  gì, không grant option. Không cột
  code/HMAC/pepper/email/passkey/IP/thiết bị/session/token/
  payload, chỉ `email_identity_id` mờ; audit/thông báo nhân
  chứng + người nhận là nghĩa vụ tầng gọi cùng transaction
  (chỉ đốt đủ witness mới cặp audit+thông báo, đúng sau ≥1
  sai chỉ audit), ra ngoài chỉ `otp.not_available` generic,
  `retry_after` chỉ phiên đã xác thực của chính tài khoản.
  Thiết kế:
  `docs/design-notes/postgres-schema-account-otp-defence.md`.
- `migrations/0023_account_vault_transfers.sql` — slice chuyển
  két, append-after-grants thứ tư chạy sau 0001–0022
  (không sửa 0019–0022 trong slice này), không ALTER nào, không nối relay
  admission/endpoint-audit-notify: preflight fail-closed
  session/role exact + đúng 23 hàng state gồm hàng của chính
  nó (inventory bump 22→23) + tiền điều kiện
  `accounts`/`account_device_registries`/`account_devices`/
  `account_operation_ledger_entries`/`guard_fail` + không
  object chuyển két có sẵn (hai bảng/năm index/ba function),
  không khẳng định inventory 46/0019; hai bảng
  `account_vault_transfers` (một hàng/lần chuyển không DELETE,
  39 cột trải phẳng record + trục thao tác cuối khử suy ra
  kind đóng 14/actor nullable/method chỉ initiate/reason chỉ
  cancel `user_cancelled`/cause chỉ fail đóng ba, byte
  `numeric` nguyên u64, relay khai báo ≤5368709120 + tổng ≤
  khai báo+floor(5%)+16777216, local không trần,
  `manifest_digest` bytea 32 khác 0 mọi kênh allowlist duy
  nhất app-only cấm API/log chỉ ràng nhất quán, năm TTL trần
  CTO 900/86400/604800/604800/86400, CHECK null-safe gương
  rehydrate phương trình deadline/ma trận trường-tiến
  trình-cleanup-đồng hồ pha/kind khả thi/sàn generation exact
  +1 cleanup confirmed, PK tài khoản+chuyển + UNIQUE chuyển +
  FK composite nguồn/đích/actor cùng tài khoản, partial
  unique một active sáu pha hoặc cleanup pending + bốn index
  deadline partial pairing/relay/retention/received) và
  `account_vault_transfer_operations` (append-only PK tài
  khoản+operation chống A-B-A, FK composite hàng chuyển,
  không update/delete/purge); genesis generation 1 paired
  not_required 0/0 nulls trong cửa sổ đồng hồ, `accounts`
  `FOR SHARE` hiện diện không so created, đầu sổ thiết bị
  `FOR SHARE` trước mục: primary=nguồn + cặp máy active, định
  danh tươi cả refs lẫn sổ chung, vắng hàng unknown
  fail-closed, vắng active chỉ chứng minh khi khóa đầu sổ
  thao tác; CAS mười ba chuyển pin OLD→NEW exact trục không
  nêu giữ nguyên (begin/progress tăng nghiêm ngặt/mark
  stored/begin receipt/confirm lưu tạm cleanup pending
  ngay/initiate trong cửa sổ hủy/effectuate hai biên/
  complete registry con trỏ=đích+đích active/cancel actor thứ
  ba chỉ đã nhận đủ + chưa effectuated/fail bốn pha trước
  received/invalidate đích revoked/observe đúng điều kiện
  governing promote chưa effectuated chỉ sau deadline/
  confirm cleanup pending→confirmed không cổng deadline),
  cleanup-khi-kết-thúc chung chỉ từ not_required relay đã
  gửi/lưu, NoChange/exact-retry không ghi; validator
  deferred hai bảng từng snapshot: ref exact + mục sổ chung
  tại commit, ref không trước hàng hiện tại, snapshot
  effectuate đòi hàng hiện tại completed/invalidated chống
  kẹt token, cấm ép immediate rồi mutate; thứ tự khóa lớp 5
  pha vault_transfer sau lock/recovery/OTP/closure/email/
  cloud/vault_backup trước space, hàng (tài khoản, chuyển)
  tăng + ref sau từng ghi, audit/outbox/directive/
  notification + sổ sau, sổ cuối, bundle promote khóa đầu sổ
  thiết bị→effectuate→ref effectuate ngay sau→promote con
  trỏ→complete→ref complete ngay sau→audit/outbox→hai mục
  sổ; ACL tự mang cuối file: REVOKE PUBLIC hai bảng/ba
  function, app SELECT/INSERT/UPDATE hàng + SELECT/INSERT
  refs, worker không gì, không grant option. Không cột
  khóa/mã ghép cặp/tên tệp/IP/token relay/email/session/
  payload; grant/khẳng định/hiệu ứng/đóng băng chéo aggregate
  tầng gọi, relay admission slice 0024, chưa PostgreSQL 17
  thật, không đóng #17. Thiết kế:
  `docs/design-notes/postgres-schema-account-vault-transfers.md`.
- `migrations/0024_account_relay_admission.sql` — slice nhận
  phiên relay, append-after-grants thứ năm chạy sau
  0001–0023 (không sửa 0019–0023 trong slice này), không ALTER nào, không chạm
  object 0001–0023, không nối endpoint/role relay: preflight
  fail-closed session/role exact + đúng 24 hàng state gồm
  hàng của chính nó (inventory bump 23→24) + tiền điều kiện
  `accounts`/`account_vault_transfers`/`guard_fail` + không
  object admission có sẵn (ba bảng/ba index gồm hai unique
  index transfer/bốn function), không khẳng định inventory
  46/0019; ba bảng `account_relay_admissions` (record
  append-only PK tài khoản+chuyển + UNIQUE chuyển + FK
  composite hàng chuyển cùng tài khoản, index cửa sổ
  `(account_id, admitted_at)`, không cột
  channel/declared/digest suy ra từ hàng chuyển),
  `account_relay_admission_ledgers` (đầu sổ PK tài khoản +
  FK accounts, `last_observed_at` nullable, holder lưu tạm
  nullable FK composite record cùng tài khoản, generation
  1..1000000000, ma trận trạng thái genesis) và
  `account_relay_admission_meters` (PK tài khoản+chuyển +
  UNIQUE chuyển + FK composite record, `used_bytes` numeric
  nguyên u64, ngân sách không lưu tính trong guard);
  genesis đầu sổ generation 1 holder/`last_observed` null,
  `accounts` `FOR SHARE` hiện diện, vắng đầu sổ fail-closed;
  record guard khóa hàng chuyển `FOR SHARE` trước đầu sổ
  `FOR UPDATE` sau: kênh khác local, pha
  paired/transferring, `created ≤ admitted < pairing
  deadline`, cửa sổ đồng hồ DB [−300, +60] giây,
  `admitted ≥ last_observed` và `admitted ≥ max(admitted)`
  mọi record hiện có của tài khoản cả hai kênh (đơn điệu
  không giảm theo thứ tự record, đọc dưới khóa đầu sổ nên
  record cùng transaction ghi giảm dần trước head CAS không
  lách được trần), đếm phiên cùng kênh cửa sổ
  nửa mở `(admitted − window, admitted]` < 3 (realtime
  86400, lưu tạm 2592000, tách kênh qua join, tính bất kể
  kết cục), lưu tạm holder null, update/delete chặn cứng,
  exact-retry ghi lại va chạm PK/UNIQUE; đầu sổ CAS ba
  chuyển generation +1 (admit realtime holder giữ +
  `last_observed` tiến tới record vừa ghi trong cửa sổ
  đồng hồ, admit lưu tạm holder null→transfer + record tồn
  tại + `last_observed` tiến, release holder→null giữ
  `last_observed` khi hàng chuyển completed/terminal
  `FOR SHARE`), khác chặn, delete chặn; meter genesis
  used 0 generation 1 chỉ khi record tồn tại, CAS tăng
  nghiêm ngặt ≤ ngân sách numeric exact
  cap = khai báo + floor(5%) + 16777216, realtime +
  floor(cap 10%), lưu tạm = cap, không cổng pha, delete
  chặn; validator deferred một function/ba constraint
  trigger từng snapshot theo trạng thái commit: generation
  đầu sổ = 1 + số record + số record lưu tạm
  completed/terminal, `last_observed ≥ max(admitted)`,
  holder là record lưu tạm mới nhất chưa terminal, số
  meter = số record, snapshot record đòi meter/snapshot
  meter đòi record, cấm ép immediate rồi mutate; thứ tự
  khóa lớp 5 pha relay admission sau vault_transfer trước
  space, bundle admit hàng chuyển → genesis/khóa đầu sổ
  `FOR UPDATE` → record → meter → head CAS → audit/outbox,
  bundle release CAS terminal → ref → head release cùng
  transaction (nghĩa vụ tầng gọi: validator chỉ ngồi trên
  ba bảng 0024 nên transaction chỉ kết thúc hàng chuyển
  không bị ép release tại commit, quên release là slot kẹt
  chặn admission lưu tạm kế và lần ghi 0024 kế tiếp bị
  phương trình generation phán), meter-only transaction
  riêng được, không upsert; ACL tự mang cuối file: REVOKE
  PUBLIC ba bảng/bốn function, app
  SELECT/INSERT/UPDATE đầu sổ + meter,
  SELECT/INSERT record, worker không gì, không role relay,
  không grant option; mọi khóa hàng của guard chỉ trên bảng
  app được UPDATE (accounts/hàng chuyển/đầu sổ), record
  append-only đọc không khóa ở genesis meter vì FOR SHARE
  đòi quyền UPDATE app không có trên record. Không cột khóa/mã ghép cặp/tên
  tệp/IP/token relay/email/session/payload; purge/
  retention, `last_observed` lần từ chối, chunk replay,
  khai báo/manifest G2, ratify làm tròn/tách kênh, cổng pha
  chờ wiring, endpoint/đóng băng chéo là residual, chưa
  PostgreSQL 17 thật/đồng thời, không đóng #17. Thiết kế:
  `docs/design-notes/postgres-schema-account-relay-admission.md`.
- `migrations/0025_audit_notification_kinds.sql` — slice
  kind audit + thông báo, append-after-grants thứ sáu và
  slice ALTER đầu tiên của chuỗi, chạy sau 0001–0024
  (không sửa 0004/0014/0019 trong slice này):
  preflight fail-closed session/role exact + đúng 25 hàng
  state gồm hàng của chính nó + catalog tiền trạng exact
  bốn bảng đích theo định nghĩa, không chỉ theo tên (hash
  định nghĩa constraint gồm `conkey`/`confkey`/`confrelid`/
  action + token stream `conbin` chuẩn hoá (chỉ xoá cast
  ngay sau string literal, giữ cast cột/biểu thức; hằng
  nguyên có quote chỉ bỏ quote cạnh cast `bigint`/`numeric`,
  cạnh cast `text` giữ quote + mục literal multiset) và
  literal multiset, index gồm `indkey`/`indclass`/
  `indcollation`/`indoption`/`indpred`/`indexprs`, trigger
  gồm `tgtype`/deferrable/`tgqual`/`tgattr` + RI nội bộ, cột
  theo kiểu qualify namespace (`pg_catalog.text`, chặn domain
  `app.text`) + `attcollation`/`attacl`, `relacl`/`nspacl`/
  `proacl` exact, không rule `pg_rewrite`, `guard_fail` + bốn
  function thay thế + hai function thông báo 0014 không thay
  thế (`validate_notification_delivery`,
  `guard_notification_delivery_undeleted_refs`) theo thuộc
  tính/kiểu trả về/`proacl` + `md5(prosrc)`; hash do checker
  suy từ text nguồn 0004/0014, canonicalizer Python/SQL khớp
  nhau gồm spacing cast `::uuid`); audit 34→46 kind (restore_failed, hai
  promote chuyển két, ba khóa khôi phục, hai OTP, bốn khóa
  tài khoản) trên bốn nguồn mới, mười một cột payload mục +
  mười một cột fingerprint đầu sổ (mục đích/lý do/thẩm
  quyền tái dùng literal 0020–0022, failures ≥1 trần u32,
  version 2..1000000000, OTP previous 1..4, suppressed
  0..u32), ma trận actor/chủ thể exact domain (restore chủ
  thể snapshot, promote chủ thể chuyển, recovery/OTP/lock
  chủ thể none, hết TTL hệ thống, OTP không thiết bị duy
  nhất, lock theo thẩm quyền, defensive-pair initiate không
  khả thi); thông báo ba họ mới (lockout failures đúng
  {5, 9}, OTP purpose + suppressed, lock phase bốn giá trị
  không reason) + subkind `promote_initiated`, payload bốn
  cột trong khóa dedupe tạo lại `NULLS NOT DISTINCT`;
  giao thức ALTER một transaction: cột nullable không
  default/cấm backfill, mười lăm constraint `NOT VALID` tên
  `_0025` → drop mười bản gốc → validate → rename canonical,
  bốn function guard/validator `CREATE OR REPLACE` (thân
  tiền nhiệm chèn đúng trục payload) + `REVOKE PUBLIC`, không
  grant mới; ngoài scope pending-device/H4/failure-cause/
  endpoint, chưa PostgreSQL 17 thật. Thiết kế:
  `docs/design-notes/postgres-schema-audit-notification-kinds.md`.
- `migrations/0026_pending_device.sql` — slice pending
  device, append-after-grants thứ bảy và slice ALTER thứ hai
  của chuỗi, chạy sau 0001–0025 (không sửa 0002/0019 trong slice này, không
  sửa file của chúng): preflight fail-closed session/role
  exact + đúng 26 hàng state gồm hàng của chính nó + catalog
  tiền trạng exact hai bảng đích (`account_device_registries`,
  `account_devices`) theo định nghĩa như mẫu 0025 (hash
  constraint/index/trigger/RI nội bộ của bốn FK chạm bảng
  đích/cột, kiểu cột qualify namespace, `relacl`/`nspacl`/
  `proacl` exact, không rule `pg_rewrite`, `guard_fail` + ba
  function thay thế theo `md5(prosrc)` suy từ text 0001/0002,
  không object pending có sẵn, pin exact hàng
  `pg_default_acl` slice 0019 cho bốn role
  owner/migrator/app/worker để plant auto-grant worker/app
  thừa trong schema `app` fail-closed trước CREATE); mười cột
  slot nullable không
  default/cấm backfill trên đầu sổ (pending/candidate uuid
  khác nil, candidate khác máy chính khi pending/cancelled
  và chỉ bằng máy chính khi consumed (promote thiết bị vừa
  enroll qua slot consumed, slot giữ exact), digest
  fingerprint/nền tảng `bytea` đúng 32 byte khác 0,
  `digest_version = 1`, trạng thái pending/consumed/
  cancelled, tạo/hết hạn đúng
  hiệu epoch 900 giây/terminal trong `[created, expires)`/
  cancelled_by, ma trận null/present hai chiều, giây nguyên;
  đầu sổ cũ giữ slot rỗng là trạng thái legacy khả thi cạnh
  thiết bị đăng ký trước slice); bốn constraint mới
  `NOT VALID` tên `_0026` → validate → rename canonical,
  không drop/nới constraint 0002 nào; bảng mới
  `account_pending_device_begin_refs` append-only vĩnh viễn
  (PK account+pending khử trùng lặp, FK đầu sổ, unique
  account+generation, index account+begun, không trục
  candidate/digest/IP/email/token); guard/validator
  `CREATE OR REPLACE` suy từ 0002 cộng trục pending: đầu sổ
  đúng một transition recorded-op/begin/cancel, generation
  +1, thao tác cuối bất biến ở begin/cancel, máy chính chỉ
  đổi ở promote, begin từ slot rỗng/terminal/pending hết hạn
  với candidate chưa từng trong `account_devices`, trần
  begin (now−3600, now] ≤5 và (now−86400, now] ≤10 đếm trên
  refs ở guard đầu sổ + guard refs + validator, refs insert
  ngay sau head-begin khớp slot/generation, cancel
  pending→cancelled bởi candidate hoặc máy chính Active,
  enroll chỉ qua slot pending khớp target trong cửa sổ và
  tiêu hao cùng transaction, revoke/promote giữ slot exact;
  validator deferred gương rehydrate khả thi (slot/refs/
  trần/sàn generation, legacy slot rỗng gồm cả); ACL grant
  0019 cũ nguyên, refs revoke mọi quyền PUBLIC/worker/app rồi
  cấp lại app đúng SELECT/INSERT, worker không grant, function
  `REVOKE PUBLIC`; ngoài scope
  kind audit/thông báo pending + H4 (để 0027), chưa
  PostgreSQL 17 thật. Thiết kế:
  `docs/design-notes/postgres-schema-device-registry.md`.
- `migrations/0027_former_recipient_notification.sql` — slice
  former-recipient + kind thông báo pending,
  append-after-grants thứ tám và slice ALTER thứ ba của
  chuỗi, một bảng đích `notification_deliveries`, chạy sau
  0001–0026 (0014/0025 bất biến, không sửa file của chúng):
  preflight fail-closed session/role exact + đúng 27 hàng
  state gồm hàng của chính nó + catalog tiền trạng exact của
  bảng đích theo định nghĩa suy từ text 0014+0025 (hash
  constraint/index/trigger/RI nội bộ của bốn FK chạm bảng
  đích/cột, `relacl`/`nspacl`/`proacl` exact, không rule
  `pg_rewrite`, `guard_fail` + guard thân 0025 +
  validator/refs-guard thân 0014 theo `md5(prosrc)`, pin
  exact hàng `pg_default_acl` như 0026); một cột mới duy
  nhất `kind_pending_cancelled_by text` nullable không
  default/cấm backfill, giá trị `{candidate, primary}`,
  present ⟺ `variant_kind = 'pending_cancelled'`
  (`source_operation_id` mang pending_id,
  `kind_subject_device_id` mang candidate); ba constraint
  thay thế giao thức `_0027 NOT VALID` → DROP bản gốc →
  VALIDATE → RENAME canonical: `closed_sets` thêm source
  `pending_device` + variant `pending_begun`/
  `pending_cancelled` (giữ literal `former_member`),
  `kind_matrix` thêm nhánh pending (notify_target/subkind/
  closure_outcome NULL, subject NOT NULL,
  from/to/primary/to_identity NULL, bốn cột payload 0025
  NULL, context account = recipient account, recipient
  push_device/email_identity, recipient_device khác
  candidate) + siết H4 lifecycle không grandfather
  ((owner|member)×27 subkind×push/email ∪
  former_owner×{transfer_committed,
  source_deletion_confirmed, source_deletion_failed}×
  push/email ∪ former_owner_email×9 subkind×recipient
  former_owner_email; former_member không nhánh nào) +
  cấm push chủ thể enrolled/revoked và push from/to ở
  primary_transferred, `kind_values` thêm trục
  cancelled_by và bọc toàn check `IS TRUE` như `kind_matrix`
  (không bọc thì `pending_cancelled` + canceller NULL và
  variant NULL + canceller cho kết quả NULL, CHECK trần vẫn
  nhận, dedupe nhân hàng canceller thứ ba không người hủy);
  không đụng state/operation/
  feasible_generation; dedupe index drop/tạo lại
  `NULLS NOT DISTINCT` thêm `kind_pending_cancelled_by`;
  guard `CREATE OR REPLACE` = thân 0025 + trục cột mới bất
  biến genesis, `REVOKE PUBLIC`, không grant/bảng/function
  mới, worker không grant; ngoài scope kind audit pending
  (chờ quyết domain), consumer `SendFormerMemberNotice`,
  fan-out, endpoint, chưa PostgreSQL 17 thật. Thiết kế:
  `docs/design-notes/postgres-schema-former-recipient-notification.md`.
- `migrations/0028_append_acl_audit.sql` — slice audit ACL
  append-after-grants thứ chín, audit-only (`BEGIN;` một DO
  block; `COMMIT;`, không GRANT/REVOKE/ALTER/CREATE/dynamic
  SQL, không sửa 0000–0027): preflight fail-closed
  session/role/search_path + đúng 28 hàng state gồm hàng của
  chính nó, pin danh tính rẻ (12 bảng relkind `r`/owner/
  `relrowsecurity` false, 17 function pronargs 0/owner/return
  trigger/prosecdef false + không overload, 12 row type nối
  `typrelid`, 12 array type nối `typelem`, không
  sequence/domain trong `app`/`migration`/`public`, schema
  inventory không schema non-system ngoài ba schema đó
  (temp family miễn trừ bằng prefix `left()` exact,
  fail-closed, không `LIKE`), owner không sở hữu schema
  thứ ba, ACL `public` exact như
  0019, inventory ban không view/matview/partitioned
  table-or-index/foreign table/composite standalone, không
  function security-definer, không composite type lạ ngoài
  row type kỳ vọng trong cả ba schema, name inventory exact
  59 bảng/87 function/162 index/118 user trigger theo tên
  (drop+add bù trừ count vẫn reject), các đường gián tiếp
  đã pin trên 12 bảng (rewrite rule, policy, inheritance
  hai chiều, publication explicit/theo schema
  `pg_publication_namespace`/all-tables), pin sâu 181 cột
  đúng thứ tự + không cột dropped + 24 trigger profile
  (function/`tgtype`/`tgenabled`/không WHEN/không column
  list) + 20 FK (cả hai phía bảng thường schema `app`:
  referencing relkind `r`, referenced namespace `app` +
  relkind `r`, FK ngoài xét cả schema lẫn tên nên bảng
  cùng tên ở schema khác vẫn là ngoài, internal trigger
  chỉ link key đã pin ở một trong hai phía)/56 internal
  trigger + TOAST hiện diện ở
  tám bảng text/bytea — swap hai bảng cùng ACL profile,
  disable/retarget guard trigger hay drop-recreate rỗng
  cùng tên/grant đều reject; body guard `CREATE OR REPLACE`
  tại chỗ và recreate khôi phục full pinned profile là
  residual ngoài scope, không tuyên bố no-indirect tuyệt
  đối ngoài trục đã pin), mảng
  ACL exact explode gồm
  grantor + `is_grantable` (ACL rỗng render dòng `-` qua LEFT
  JOIN): bảng owner đủ 8 quyền, app SELECT/INSERT/UPDATE sáu
  bảng đầu, SELECT/INSERT năm bảng append-only,
  SELECT/INSERT/DELETE riêng `account_unlock_initiate_history`,
  worker/PUBLIC/migrator/khác không entry; function owner
  EXECUTE duy nhất; type owner USAGE duy nhất; attacl IS NULL
  mọi cột 12 bảng; TOAST owner đúng + relacl NULL; schema
  `app` ACL exact; `pg_default_acl` exact như 0026/0027.
  Chứng minh end-state lúc chạy, không chứng minh chưa từng
  plant; BLOCK auto-revoke, repair theo runbook ops ngoài
  migration trong design note (điều tra trước, revoke exact
  12 bảng/17 function/12 row type từ PUBLIC/worker/migrator/app
  — array type không GRANT/REVOKE được, `typacl` của nó không
  set bằng GRANT/REVOKE, quyền theo element/row type — + cấp
  lại ma trận app, column từng cột, repair exact ACL schema
  `app`, drop overload trồng thêm đích danh sau điều tra, TOAST
  drift ngoài runbook (break-glass/superuser), không
  CASCADE/dynamic, grantee lạ đích danh sau điều tra, re-grant
  `pg_default_acl` hợp lệ bị revoke, owner entry grantable/
  grantor lạ (kể cả grantor lạ trên schema `app`), `DISABLE
  ROW LEVEL SECURITY` sau drop policy, repair publication
  theo schema, dump inventory + FK schema cả hai phía ở bước
  điều tra, repair FK retarget/drop bảng giả cùng tên,
  internal RI trigger bị disable là break-glass/superuser,
  áp lại 0028). Residual:
  PUBLIC giữ `USAGE` trên kiểu hàng/mảng của bảng (mặc định của
  PostgreSQL, 0019 đã chấp nhận). Thiết kế:
  `docs/design-notes/postgres-schema-append-acl-audit-0028.md`.
- `migrations/0029_account_relay_admission_validator.sql` —
  slice sửa validator nhận phiên relay, append-after-grants
  thứ mười, function-replace repair chạy sau 0001–0028
  (không sửa file slice nào trước, đặc biệt 0024 bất biến
  và pin audit 0028 giữ nguyên): defect là hai disjunct
  pairing của validator 0024 nằm trong main IF OR-chain và
  đọc `NEW.transfer_id`, trường bảng đầu sổ
  `account_relay_admission_ledgers` không có, nên snapshot
  đầu sổ xếp hàng lỗi tại commit thay vì được phán — mọi
  bundle admission đều xếp snapshot đầu sổ (genesis/head
  CAS, release CAS cũng vậy) nên không bundle nào commit
  được dưới body 0024, genesis đơn độc đã lỗi. Fix dời
  đúng hai disjunct đó ra khỏi main chain vào nhánh lồng
  `IF TG_TABLE_NAME = 'account_relay_admissions'` đòi meter
  của record / `ELSIF ..._meters` đòi record của meter,
  sau main IF và trước holder check, mỗi nhánh chỉ vào
  khi hàng xếp hàng mang `transfer_id`, snapshot đầu sổ
  không vào nhánh nào và vẫn bị main chain (đếm meter =
  đếm record) + holder check phán; mọi dòng còn lại của
  validator là body 0024 nguyên văn (phương trình
  generation, `last_observed_at`, holder mới nhất, release
  vẫn nghĩa vụ tầng gọi cùng transaction terminal,
  genesis vẫn nghĩa vụ tầng gọi), `guard_fail` trong body
  2→4. Preflight fail-closed session/role/membership/
  search_path/parameter ACL exact như 0027 + đúng 29 hàng
  state gồm hàng của chính nó + schema `app`/`migration`
  owner đúng và ACL schema `app`/`migration` + state table
  exact + hàng `pg_default_acl` exact như 0026/0027 +
  `guard_fail`, ba guard function và validator bị thay
  theo full profile `pg_proc`, `proacl` + return type
  exact và `md5(prosrc)` body cũ (guard/validator theo
  body 0024, checker suy độc lập từ text 0024 đóng băng),
  không overload cùng tên + ba bảng theo relacl/type ACL/
  cột exact và hash định nghĩa constraint/index/trigger/
  internal RI/column (checker suy từ text + inventory 0024
  đóng băng như 0025–0027), không policy/rule/inheritance/
  publication trên ba bảng + sáu user trigger (ba guard
  `tgtype` 31, ba constraint trigger 21/21/5) theo profile
  exact gồm identity constraint (`conname`/`contype`,
  không chỉ `tgconstraint` nonzero) và không transition
  table + inventory tên schema `app` exact 59/87/162/118
  như 0028, không object thừa ở `migration`/`public`,
  không event trigger, và ba bảng được assert rỗng. Một
  `CREATE OR REPLACE FUNCTION`, `REVOKE ALL ... FROM
  PUBLIC` lại trên validator, không bảng/cột/constraint/
  index/trigger/function/grant mới, worker không grant,
  ACL 0019/0024 nguyên; không backfill và không sửa dữ
  liệu — ba bảng 0024 tất yếu rỗng dưới chuỗi đã duyệt vì
  không bundle ghi đầu sổ/record/meter nào commit qua
  được snapshot đầu sổ, và tính rỗng đó được assert trong
  preflight chứ không chỉ ghi trong header. Residual:
  nháp chưa áp dụng ở đâu; defect tái hiện và hết trên PG17
  tạm ngày 25/12/2026 (34 plant preflight + plant hàng
  genesis/bundle hợp lệ/thiếu meter). Thiết kế:
  `docs/design-notes/postgres-schema-account-relay-admission.md`.
- `migrations/0030_account_lock_validator.sql` —
  slice sửa validator khóa tài khoản, append-after-grants
  thứ mười một, function-replace repair chạy sau
  0001–0029 (không sửa file slice nào trước, đặc biệt
  0020 bất biến, pin audit 0028 và bản sửa relay 0029 giữ
  nguyên): defect là hai IF per-snapshot đầu validator
  0020 gác dạng `TG_TABLE_NAME = 'account_locks' AND
  NEW.last_operation_*` và đọc trường chỉ hàng đầu sổ
  `account_locks` mang, nên snapshot operation/lịch sử
  xếp hàng và DELETE lịch sử (không có `NEW`) lỗi tại
  commit thay vì được phán — mọi bundle chuyển khóa đều
  xếp snapshot operation cạnh snapshot đầu sổ, bundle
  initiate xếp thêm snapshot lịch sử, nên không chuyển
  khóa nào commit được dưới body 0020, genesis đơn độc
  commit được. Fix bọc đúng hai IF đó vào một nhánh ngoài
  `IF TG_TABLE_NAME = 'account_locks' THEN ... END IF`, bỏ
  conjunct tên bảng thừa ở mỗi IF trong, nên trường
  `last_operation` chỉ đọc cho snapshot đầu sổ; snapshot
  operation/lịch sử và DELETE lịch sử không vào nhánh
  per-snapshot nào và vẫn bị xét đầu hiện tại phán. Mọi
  dòng còn lại là body 0020 nguyên văn (đòi hàng operation
  exact từng snapshot đầu có thao tác cuối, genesis bỏ
  qua; đòi hàng lịch sử exact từng snapshot initiate trừ
  ngoại lệ prune hợp lệ ≥ 86400 giây; xét đầu hiện tại
  với lịch sử còn giữ đúng `rehydrate`). Preflight
  fail-closed session/role/membership/search_path/
  parameter ACL exact như 0029 + đúng 30 hàng state gồm
  hàng của chính nó + schema `app`/`migration` owner đúng
  và ACL schema `app`/`migration` + state table exact +
  hàng `pg_default_acl` exact như 0026/0027 +
  `guard_fail`, ba guard function và validator bị thay
  theo full profile `pg_proc`, `proacl` + return type
  exact và `md5(prosrc)` body cũ (guard/validator theo
  body 0020, checker suy độc lập từ text 0020 đóng băng),
  không overload cùng tên + ba bảng theo relacl/type ACL/
  cột exact và hash định nghĩa constraint/index/trigger/
  internal RI/column (checker suy từ text + inventory
  0020 đóng băng như 0025–0027 và 0029), không
  policy/rule/inheritance/publication trên ba bảng + sáu
  user trigger (ba guard `tgtype` 31, ba constraint
  trigger 21/5/13) theo profile exact gồm identity
  constraint (`conname`/`contype`, không chỉ
  `tgconstraint` nonzero) và không transition table +
  inventory tên schema `app` exact 59/87/162/118 như
  0028/0029, không object thừa ở `migration`/`public`,
  không event trigger, và hình dạng đã commit tất yếu
  genesis-only được assert (bảng operation + lịch sử
  rỗng, mọi hàng đầu nếu có đúng hình genesis: generation
  1, `lock_epoch` 0, unlocked, mọi trục
  episode/chờ/thao tác cuối null, mốc tạo = mốc sự kiện
  = mốc tạo của hàng `accounts`, join trái thiếu hàng tài
  khoản và mốc tạo tài khoản null đều fail-closed nhờ so
  sánh null-safe `IS DISTINCT FROM` — đẳng thức guard
  genesis 0020 đòi mà validator không phán lại).
  Một `CREATE OR REPLACE FUNCTION`, `REVOKE ALL ... FROM
  PUBLIC` lại trên validator, không bảng/cột/constraint/
  index/trigger/function/grant mới, worker không grant,
  ACL 0019/0020 nguyên; không backfill và không sửa dữ
  liệu — trạng thái khóa đã commit tất yếu genesis-only
  dưới chuỗi đã duyệt vì không bundle chuyển nào commit
  qua được snapshot operation, và hình dạng đó được assert
  trong preflight chứ không chỉ ghi trong header, còn
  hàng đầu genesis là trạng thái duy nhất body cũ nhận
  nên không bị reject. Residual: nháp chưa áp dụng, chưa
  chứng minh trên PostgreSQL 17 thật, fixture PG17
  (bundle genesis seed kèm sổ thao tác tài khoản genesis
  + plant lỗi body cũ + 38 plant preflight +
  plant hàng genesis/bundle khóa/bundle initiate/thiếu
  operation/thiếu lịch sử/thiếu lịch sử per-snapshot/
  DELETE lịch sử) mới là bằng
  chứng đóng defect. Thiết kế:
  `docs/design-notes/postgres-schema-account-lock.md`.
- `migrations/0031_device_registry_recovery_revoke.sql` —
  slice thu hồi máy chính bằng khóa khôi phục,
  append-after-grants thứ mười hai, ALTER cộng
  function-replace chạy sau 0001–0030 (không sửa file
  slice nào trước): defect là ma trận 0002 và validator
  0026 chỉ nhận `vault_password`/`biometric_current_set`
  ở nhánh revoke, nên thao tác domain thừa nhận — thu hồi
  máy chính bằng `recovery_key` bởi thiết bị phụ `active`
  — không commit được, trong khi khóa khôi phục thu hồi
  máy phụ vẫn phải bị chặn. Fix thay constraint ma trận
  bằng giao thức thêm bản `_0031` `NOT VALID` (toàn văn
  ma trận 0002, đúng một hunk nhánh revoke: thêm
  `recovery_key` kèm `was_primary IS TRUE` và đích bằng
  con trỏ kết quả) → DROP bản cũ → `VALIDATE` → RENAME
  canonical, và `CREATE OR REPLACE` validator bằng body
  0026 nguyên văn trừ hunk gương phủ định cùng
  disjunction (`head_was_primary IS TRUE`, đích bằng con
  trỏ đầu sổ, disjunct reauth null giữ fail-closed), rồi
  `REVOKE ALL ... FROM PUBLIC` lại; actor vẫn NOT NULL,
  khác đích và `active` theo guard đầu sổ, mọi trục khác
  nguyên văn, không bảng/cột/index/trigger/guard/grant
  mới, worker không grant, không backfill. Preflight
  fail-closed session/role/membership/search_path/
  parameter ACL/advisory lock của chính session exact như
  0029/0030 + đúng 31 hàng state gồm hàng của chính nó +
  schema `app`/`migration` owner đúng và ACL schema
  `app`/`migration` + state table exact + hàng
  `pg_default_acl` exact như 0026/0027 + `guard_fail`,
  hai guard function và validator bị thay theo full
  profile `pg_proc`, `proacl` + return type exact và
  `md5(prosrc)` body 0026 (checker suy độc lập từ text
  0026 đóng băng), không overload cùng tên + ba bảng
  `account_device_registries`/`account_devices`/
  `account_operation_ledger_entries` theo relacl/type
  ACL/cột exact và hash định nghĩa constraint/index/
  trigger/internal RI/column (checker suy từ text +
  inventory đóng băng), không policy/rule/inheritance/
  publication trên ba bảng + bảy user trigger theo
  profile exact gồm identity constraint + ma trận cũ đã
  validate với hash định nghĩa khớp bản đóng băng 0002
  và không constraint `_0031` sót + inventory tên schema
  `app` exact 59/87/162/118 như 0028–0030, không object
  thừa ở `migration`/`public`, không event trigger, và
  không hàng đầu sổ committed nào mang revoke
  `recovery_key`. Residual: nháp chưa áp dụng, chưa
  chứng minh trên PostgreSQL 17 thật, fixture PG17
  (plant lỗi ma trận cũ trước khi áp + 38 plant
  preflight + plant hàng thu hồi máy chính/máy phụ,
  thu hồi máy phụ bằng khóa khôi phục ở ma trận và
  validator đơn độc, actor đã thu hồi/chính đích/vắng
  mặt, `was_primary` false) mới là bằng chứng đóng
  defect. Thiết kế:
  `docs/design-notes/postgres-schema-device-registry.md`.
- `migrations/0032_device_registry_last_operation_axes.sql` —
  slice trục thao tác cuối của sổ thiết bị,
  append-after-grants thứ mười ba, ALTER cộng
  function-replace chạy sau 0001–0031 (không sửa file
  slice nào trước): defect là đầu sổ chỉ lưu mười hai
  trục thao tác cuối cũ nên enroll thường và promote
  `backup_restore` thường không dựng lại exact được từ
  hàng đầu (adapter phải từ chối thay vì suy từ slot
  pending), ma trận cũ chặn lần begin đầu tiên trên
  đầu genesis (kind null mà generation đã qua 1) và
  begin/cancel sau thao tác đã ghi ở giây muộn hơn
  (`recorded_at = last_event_at` trong khi domain
  `last_event_at = max(recorded_at, pending_event_at)`),
  và enroll tin cậy legacy/grandfather do máy phụ duyệt
  lọt ma trận/validator cũ trong khi domain đòi approver
  bằng máy chính kết quả. Fix
  thêm mười hai cột nullable không default/không
  backfill trên `account_device_registries` (bốn trục
  enroll: pending id, fingerprint/platform digest,
  digest version; tám trục promote: snapshot sequence,
  begin/complete operation id, manifest digest, restore
  completed at, latest complete sequence, writing
  present, newer complete all unusable), thay ma trận
  bằng giao thức `_0032` NOT VALID → DROP bản cũ →
  VALIDATE → RENAME canonical cạnh hai constraint mới
  ids không nil và whole-seconds cho restore, và
  `CREATE OR REPLACE` guard đầu sổ (body 0026 cộng hunk:
  genesis mười hai cột null, begin/cancel exact OLD,
  enroll ghi axes exact từ slot OLD và actor tin cậy
  bằng máy chính OLD, promote backup đòi
  `revoked_at(from) <= restore_completed_at`, ghi thao
  tác recorded vẫn `recorded_at = last_event_at` exact,
  bundle trước phải có begin ref khớp, actor tin cậy
  bằng máy chính kết quả và `last_event_at` exact bằng
  max(recorded, pending event) nên grandfather hợp lệ
  được nhận còn grandfather actor máy phụ bị chặn) và
  validator (body 0031 cộng hunk: legacy-provable thì
  axes null hết, grandfather null axes cho qua, actor
  tin cậy bằng máy chính ở cả legacy/grandfather/đủ
  axes, `last_event_at` exact bằng max(recorded,
  pending event) ở mọi nhánh recorded với slot
  consumed/pending/cancelled/trống, đủ axes kiểm ref
  tồn tại và recorded−begun trong [0, 900), quan hệ
  slot như domain, promote backup đủ axes kiểm from đã
  thu hồi, revoked ≤ completed ≤ recorded, elapsed
  dưới 2.592.000 giây và freshness), rồi REVOKE PUBLIC
  lại cả hai; ma trận mới nhận begin đầu tiên trên
  genesis (kind null, generation ≥ 2, pending slot),
  `created_at <= recorded_at <= last_event_at` để
  begin/cancel giây muộn hơn đứng được, enroll
  grandfather/legacy axes
  null reauth null, enroll thường đủ bốn axes (digest
  32 byte khác 0, version 1; tin cậy reauth
  vault/biometric và actor bằng máy chính kết quả ở cả
  grandfather lẫn đủ axes, khôi phục reauth/actor
  null), revoke axes null, promote
  direct axes null, promote backup grandfather axes
  null chỉ reauth `recovery_key`, promote backup thường
  đủ tám axes trong bound sequence/latest 1..10^9,
  manifest 32 byte khác 0, writing false, freshness và
  restore trong cửa sổ; axes một phần bị reject mọi
  nhánh. Không bảng/index/trigger/grant mới, worker
  không grant. Preflight clone mẫu 0031: 32 hàng state
  gồm chính 0032, pin `guard_fail`, body guard đầu sổ
  và guard mục 0026, body validator 0031, ba bảng tiền
  trạng exact (đầu sổ 27 cột/12 constraint), hash ma
  trận cũ suy từ text 0031, không constraint `_0032`
  sót, inventory/ACL/default ACL như 0031, và cấm hàng
  committed kind null generation > 1, promote backup
  reauth `vault_password` cùng enroll tin cậy actor
  khác máy chính kết quả (assert này làm ma trận pin
  actor grandfather validate an toàn trên hàng cũ).
  Adapter bundle đọc
  mười hai trục: đủ axes dựng Enroll/Promote exact từ
  đầu sổ không suy slot, grandfather thường/backup
  vẫn `UnsupportedLastOperationAxes` (không hạ cấp),
  legacy axes null là `LegacyEnroll`, một phần/thừa/
  sai bound là `InvalidBundle`. Residual: nháp chưa áp
  dụng ở đâu; đã áp sạch trên PG17 tạm ngày 25/12/2026, fixture
  PG17 (seed grandfather enroll commit trước khi áp,
  plant lỗi begin đầu tiên trên ma trận cũ, 40 plant
  preflight gồm enroll tin cậy do máy phụ duyệt, plant
  hàng begin đầu tiên/enroll đủ axes tin cậy và khôi
  phục/promote backup đủ axes/begin trên đầu
  grandfather/begin và cancel sau enroll ở giây muộn
  hơn và reject axes một phần/biometric backup/writing/
  stale restore (axes một phần và stale restore tắt
  guard trong plant để isolate ma trận theo tên)/actor
  sai máy chính) mới là bằng chứng đóng defect. Quyết
  định hướng đóng residual grandfather (residual còn mở
  tới G1; commit khóa quyết định này chỉ khóa quyết định
  + fail-closed hiện tại, không tick gate, không nâng
  AC): không backfill/heal ở adapter mọi biến thể (không
  nguồn provenance exact — sổ thao tác chỉ digest mờ,
  slot `consumed` không phải provenance, vault-backup
  không giữ trục freshness lịch sử; sealed wrapper hoặc
  vòng tròn hoặc cửa heal; không có grandfather
  classifier nào dùng để duyệt; preflight SQL/evaluator
  thuần ở (b) chưa có executor nối dây nên không phải
  đường duyệt/heal). Doctest `compile_fail` ở header bundle
  chỉ là tripwire hẹp cho đúng tên
  `backfill_last_operation_axes`, không chứng minh vắng
  mặt API backfill (xem header bundle); BLOCK trigger
  grandfather cũng canonical ở header đó, README này chỉ
  trỏ tới. Exact-retry đúng `operation_id` last-op
  grandfather không `AlreadyApplied`/ack. (a) Quần thể
  grandfather hiện rỗng theo cấu trúc (seed `cfg(test)`,
  store in-memory, chưa user thật). (b) Preflight G1
  (canonical tại đây và header bundle; design-note chỉ
  trỏ tới) đếm hai nhánh grandfather-unsupported, tổng
  > 0 là fail-closed, không backfill tại chỗ. SQL đếm exact
  là hằng `GRANDFATHER_PREFLIGHT_COUNT_SQL` trong
  `migration_runner.py` (một SELECT trả hai count, không định
  danh) cùng evaluator thuần
  `evaluate_grandfather_preflight_counts`; hợp đồng executor
  (prefix gồm 0032, pinned session dưới advisory lock sau
  `STATE_INVENTORY_ASSERT_SQL` + plan, trước traffic
  enroll/backup-promote thật đầu tiên; chạy lại lúc mở G1,
  trước mọi device traffic)
  canonical ở comment/docstring tại đó. Enroll
  grandfather khi `last_operation_kind = 'enroll'` VÀ
  non-legacy-provable (có begin ref trong
  `account_pending_device_begin_refs` VÀ
  `candidate.enrolled_at >= min(begun_at)` của các ref
  đó; legacy-provable là không begin ref hoặc
  `candidate.enrolled_at < min(begun_at)`, candidate là
  mục `account_devices` cùng `account_id` với đầu sổ
  (`candidate.account_id = head.account_id`) và là
  `last_operation_target_device_id`
  (`candidate.device_id =
  head.last_operation_target_device_id`); không có
  candidate hoặc mục của `account_id` khác thì không
  đếm) VÀ 4 trục pending
  NULL (`last_operation_pending_id`,
  `last_operation_pending_fingerprint_digest`,
  `last_operation_pending_platform_digest`,
  `last_operation_pending_digest_version`) VÀ 8 trục
  promote NULL cross-axis (danh sách ở nhánh backup; trục
  promote non-`NULL` là partial/invalid, không đếm) VÀ
  `last_operation_reauth_method IS NULL`. Backup-restore
  grandfather khi `last_operation_kind = 'promote'` VÀ
  `last_operation_transfer_path = 'backup_restore'` VÀ 8
  trục promote NULL (`last_operation_snapshot_sequence`,
  `last_operation_begin_operation_id`,
  `last_operation_complete_operation_id`,
  `last_operation_manifest_digest`,
  `last_operation_restore_completed_at`,
  `last_operation_latest_complete_sequence`,
  `last_operation_writing_present`,
  `last_operation_newer_complete_all_unusable`) VÀ 4 trục
  pending NULL cross-axis (danh sách ở nhánh enroll; trục
  pending non-`NULL` là partial/invalid, không đếm) VÀ
  `last_operation_reauth_method = 'recovery_key'` bắt
  buộc. Cấm dùng `last_operation_reauth_method IS NULL`
  chung cho hai nhánh: nhánh backup sẽ đếm 0 vĩnh viễn
  (fail-open). Reauth khác/`NULL` ở backup axes-null
  hoặc reauth non-`NULL` ở enroll axes-null là
  `InvalidBundle`, không phải grandfather, không đếm vào
  preflight này. Preflight = 0 chỉ chứng minh không còn
  đầu grandfather-unsupported, không chứng minh mọi đầu
  sổ load được; partial/invalid vẫn fail-closed riêng
  qua validator/derivation. Áp 0032 trước
  enroll/backup-promote thật đầu tiên thì guard/matrix
  0032 nhằm ngăn grandfather sinh thêm (khẳng định chưa
  chứng minh tới khi có bằng chứng PostgreSQL thật).
  Residual chỉ đóng khi G1 đã implement
  preflight này và chứng minh được trên PostgreSQL
  thật/quần thể thật, hoặc chứng minh quần thể rỗng lúc
  áp 0032 trước enroll/backup-promote thật đầu tiên; tới
  lúc đó residual còn mở. (c) Rollout giai đoạn tạo quần
  thể > 0 là quyết định của Smith + slice migration riêng
  thiết kế nguồn provenance, adapter không dựng trước.
  (d) Ma trận/validator DB 0032 nhận đầu grandfather
  trong khi adapter chặn `UnsupportedLastOperationAxes`
  là lệch chủ ý hai tầng, không phải bug. Tài khoản grandfather nếu
  tồn tại kẹt cả revoke (không thu hồi được máy nghi
  compromise) nên preflight rỗng ở G1 là bắt buộc. Thiết
  kế:
  `docs/design-notes/postgres-schema-device-registry.md`.
- `migrations/0033_email_otp_login.sql` — đăng nhập email OTP,
  slice đầu tiên theo mẫu gọn: `email_identities`,
  `otp_login_requests`, `account_auth_sessions` (tối đa 5 phiên
  chưa thu hồi bằng `slot` và chỉ mục duy nhất),
  `auth_rate_limits`, một hàm trigger; chỉ `duetvault_app` có
  quyền. Thiết kế, thứ tự khóa và câu lệnh cho app:
  `docs/design-notes/postgres-schema-email-otp-login.md`.
- `migrations/0034_app_lock_privileges.sql` — role app thiếu
  quyền khóa hàng: thay sáu guard invoker theo preflight pin,
  giữ owner/ACL/search_path, không đổi catalog inventory;
  notification parent và refs phải cùng giao dịch cấp cao nhất.
  Test ghi thật bằng SET ROLE trong
  `tools/db/lock_privilege_checks.py` cùng fixture PG17.
- `migrations/0035_space_owner_membership_trigger.sql` — thêm
  constraint trigger deferred chỉ khi `owner_account_id` thật sự
  thay đổi, gọi validator 0007 không sửa body hoặc ACL. Fixture
  `tools/db/space_owner_checks.py` kiểm incomplete/complete transfer,
  same-owner update, fingerprint app-role; tổng 120 user triggers.
- `check_static.py` — kiểm tra tĩnh đa file bằng Python stdlib,
  chỉ đọc các file SQL như text (không kết nối DB, không parse
  SQL). Slice 0001/0002/0003 giữ nguyên inventory đóng băng;
  slice 0004, 0005, 0006, 0007, 0008, 0009, 0010, 0011, 0012,
  0013, 0014, 0015, 0016, 0017 và 0018 có inventory/hash/marker/fixture riêng;
  slice 0020, 0021, 0022, 0023, 0024, 0025, 0026, 0027, 0028, 0029, 0030, 0031 và 0032 append-after-grants có inventory/hash/
  marker/fixture riêng cộng hash DO preflight/từng câu
  grant-revoke theo vị trí và ma trận grant/revoke parse exact
  (worker không grant; riêng 0025 whitelist ALTER exact: thêm
  cột nullable không default, ADD CONSTRAINT NOT VALID tên
  `_0025` → DROP bản gốc → VALIDATE → RENAME canonical, một
  DROP INDEX cạnh dedupe tạo lại, bốn CREATE OR REPLACE
  FUNCTION với PUBLIC revoke lại, không grant mới; riêng
  0026 whitelist ALTER thêm kiểu cột uuid/bytea/timestamptz,
  bốn constraint `_0026` NOT VALID → VALIDATE → RENAME không
  drop bản gốc, ba CREATE OR REPLACE + một bảng/hai trigger
  refs mới, ma trận grant/revoke exact; riêng 0027 whitelist
  ALTER một cột text nullable không default, ba constraint
  `_0027` NOT VALID → DROP bản gốc → VALIDATE → RENAME
  canonical, một DROP INDEX cạnh dedupe tạo lại, một CREATE
  OR REPLACE FUNCTION với PUBLIC revoke lại, không grant
  mới, kèm parse semantic ma trận H4 27/3/9/0, nhánh
  pending, trục canceller iff, cấm push chủ thể và hash
  định nghĩa tiền trạng suy độc lập từ text 0014+0025;
  riêng 0029 một CREATE OR REPLACE FUNCTION sửa validator
  0024 với PUBLIC revoke lại, không grant mới, kèm parse
  semantic nhánh pairing lồng (`TG_TABLE_NAME` và
  `NEW.transfer_id` đúng hai lần, chỉ trong nhánh lồng
  sau main IF trước holder check, main OR-chain không
  mang cả hai), parse semantic exact toàn body còn lại
  (query trạng thái commit, main chain, holder check —
  nới bất kỳ disjunct nào cũng đỏ semantic, không chỉ
  hash), `md5(prosrc)` body cũ và hash định nghĩa ba
  bảng suy độc lập từ text 0024 đóng băng, mọi pin
  exact-array được parse nguyên mảng theo thứ tự (thêm/
  bỏ/trùng hàng trong mảng hay thêm pin mảng đều đỏ,
  không còn lỗ subset), pin profile sáu trigger/ACL
  bảng + schema + state + type + function/
  `pg_default_acl`/inventory exact; riêng 0030 một CREATE
  OR REPLACE FUNCTION sửa validator 0020 với PUBLIC revoke
  lại, không grant mới, kèm so semantic body thay thế với
  body 0020 đóng băng chỉ khác nesting (`TG_TABLE_NAME`
  đúng một lần, không IF AND-guard nào còn; revert
  AND-guard, nới nhánh ngoài sang bảng khác/phủ định/bỏ
  nhánh, nới từng đòi per-snapshot hay xét đầu hiện tại
  đều đỏ semantic, không chỉ hash), `md5(prosrc)` body cũ
  và hash định nghĩa ba bảng suy độc lập từ text 0020
  đóng băng, mọi pin exact-array parse nguyên mảng theo
  thứ tự, pin profile sáu trigger/ACL bảng + schema +
  state + type + function/`pg_default_acl`/inventory và
  hình genesis-only exact; riêng 0031 whitelist ALTER
  exact một dãy ADD ma trận `_0031` NOT VALID → DROP bản
  gốc → VALIDATE → RENAME canonical cạnh một CREATE OR
  REPLACE FUNCTION với PUBLIC revoke lại, không grant
  mới, kèm so semantic ma trận với text 0002 đóng băng
  chỉ khác hunk revoke và body validator với body 0026
  đóng băng chỉ khác hunk gương (bỏ `was_primary`/đích
  bằng con trỏ, actor null/bằng đích, reauth null, nới
  promote `backup_restore`, enroll `recovery_key` có
  actor, yếu từng conjunct validator đều đỏ semantic,
  không chỉ hash), `md5(prosrc)` body cũ, hash định
  nghĩa ba bảng và hash ma trận cũ suy độc lập từ text
  0002/0026 đóng băng, mọi pin exact-array parse nguyên
  mảng theo thứ tự, pin profile bảy trigger/ACL bảng +
  schema + state + type + function/`pg_default_acl`/
  inventory, ma trận cũ đã validate, không `_0031` sót
  và không hàng revoke `recovery_key` committed; riêng
  0032 whitelist ALTER exact mười hai cột nullable không
  default, ba constraint `_0032` NOT VALID (ma trận, ids,
  whole-seconds) → DROP ma trận gốc → VALIDATE cả ba →
  RENAME canonical cạnh hai CREATE OR REPLACE FUNCTION
  với PUBLIC revoke lại, không grant mới, kèm so semantic
  ma trận với text 0031 đóng băng chỉ khác hunk trục
  thao tác cuối, body guard với body 0026 đóng băng chỉ
  khác hunk guard và body validator với body 0031 đóng
  băng chỉ khác hunk validator (axes một phần, digest 0,
  version khác 1, sequence ngoài bound, writing true,
  freshness sai, restore stale, backup null axes cạnh
  vault, backup đủ axes cạnh biometric, begin đầu tiên
  bị chặn lại, `recorded_at = last_event_at` khôi phục
  lại, actor tin cậy grandfather/đủ axes nới khỏi máy
  chính kết quả, bundle trước actor/`last_event_at`
  exact nới, ghi recorded nới khỏi `last_event_at`,
  validator `last_event_at` exact nới, yếu từng
  conjunct guard/validator đều đỏ semantic, không chỉ
  hash), `md5(prosrc)` body cũ guard/validator, hash
  định nghĩa ba bảng và hash ma trận cũ suy độc lập từ
  text 0031 đóng băng, mọi pin exact-array parse nguyên
  mảng theo thứ tự, pin profile bảy trigger/ACL bảng +
  schema + state + type + function/`pg_default_acl`/
  inventory, ma trận cũ đã validate, không `_0032` sót
  và cấm hàng committed kind null generation > 1,
  promote backup reauth `vault_password` cùng enroll
  tin cậy actor khác máy chính kết quả);
  bootstrap 0000 và slice 0019 có validator whitelist statement
  đóng riêng, hằng `STATE_INVENTORY_ASSERT_SQL` trong
  `migration_runner.py` có validator hash/marker riêng đối chiếu
  từng fragment với preflight 0019 (nới assert/ thêm GRANT/đọc
  hàng đều reject), parse ma trận grant/revoke exact
  (privilege/object/grantee), hash statement/file đóng băng, đối
  chiếu ngược inventory 46/69/76+60 (43 PK + 17 UNIQUE)/92 và
  30/16/7, parse explicit 19 hàng state (regex mảng tên không
  bắt digits), fixture đột biến phân quyền/RLS/password/role lạ
  và từng assert state/ACL database/default `migration`/
  `INSERT INTO migration` ở cả hai file
  (gồm `duetvault_relay` và từng assert preflight mới: tách
  index, TOAST, `COLLATE "C"`, grantee lạ, `setrole = 0`,
  publication, mảng trigger exact tên:bảng:`app.function`
  (bỏ/đổi `pronamespace` ở mảng lẫn hash, bỏ schema khỏi
  chuỗi so, đổi namespace RI `pg_catalog`, đảo `indrelid`,
  bỏ schema bảng khỏi hash index, làm yếu `conindid`, đảo/làm
  yếu assert reverse-namespace trigger/index thừa ngoài `app`
  (`pronamespace`/`tgrelid`/`tgisinternal`,
  `relnamespace`/`indrelid`/`indexrelid`)),
  `tgenabled`, `prolang`, `provolatile`, làm yếu
  `setconfig`/`proconfig` equality xuống containment `@>`,
  bỏ assert `pg_parameter_acl`/cho `PUBLIC` vào đó, làm yếu
  đếm CONNECT distinct/tổng, ACL `public` grantable hoặc
  thiếu/trùng `USAGE`/`CREATE`, drift ngoài `app`/DB template,
  hash định nghĩa, default `TYPES`/`SCHEMAS`, pin owner,
  `session_replication_role`, mép statement NBSP/NEL/LS/EM-space
  vì `split_statements` chỉ strip whitespace PostgreSQL,
  `pg_rewrite`/`CREATE RULE DO INSTEAD`/`DO ALSO`,
  `pg_statistic_ext`/`CREATE STATISTICS`, `pg_inherits`
  parent/child, FK xuyên biên `confrelid`, inventory RI trigger
  452, `prosupport`/`proleakproof`, bỏ schema/provider/
  deterministic khỏi hash collation hay schema khỏi hash return
  type; tương đương comment/reformat hẹp có chủ đích —
  `normalize()` không gấp đổi tên dollar-quote tag, `E''`, `U&''`,
  nối string literal qua dòng hay BOM, mỗi thứ reject fail-closed
  có fixture) (0006 mở rộng
  `COLUMN_SEGMENT` nhận kiểu `numeric`; thêm slice mới không
  đổi inventory của các slice trước). Riêng sửa lexing
  dollar-quote ở vòng 0013 — thân hàm lấy verbatim tới `$$`
  đóng đầu tiên đúng như PostgreSQL, kể cả khi `$$` nằm trong
  comment/string trong thân, rồi mới strip comment/string ở
  pass riêng trên thân đã trích cho marker/forbidden-scan —
  buộc re-freeze 67 hash function/function-body/migration của
  các thân có comment trên 0001–0013 (64 hash của 0001–0012);
  đó là thay đổi hash cũ duy nhất và chỉ do chuẩn hoá đúng
  hơn: inventory, mọi hash còn lại và text ngữ nghĩa sau khi
  strip interior thân hàm đều không đổi so với trước. Sửa
  tiếp `normalize()` lex-aware như `strip_sql` — trong thân
  dollar-quote tokenize comment/string/quoted identifier,
  comment và string literal verbatim, chỉ code ngoài string
  mới lowercase/collapse, dollar-quote ngoài vị trí thân hàm
  là string literal verbatim nguyên khối — để apostrophe lẻ
  trong comment thân (`caller's`) không lệch pairing và
  literal guard đổi hoa/thường (`'idle'`→`'IDLE'`) không qua
  mặt hash; re-freeze đúng 67 hash đó (27 thân có comment +
  27 function + 13 migration), không hash nào khác, và
  fixture dùng chung case-flip literal sau comment
  apostrophe trong thân chạy ở 8 slice có cặp comment/literal
  lệch pairing (0004, 0005, 0007, 0009–0013). Sửa lexing
  block comment ở vòng review 0014 — `_scan_comment` lồng
  `/* */` theo độ sâu như PostgreSQL, dùng chung cho
  `strip_sql`/`_lex_sql`, nên `/* /* */ <đối tượng> -- */`
  giấu đối tượng trong comment thay vì để checker thấy đối
  tượng sống — không re-freeze hash cũ nào: không migration
  nào chứa `/*`, mọi hash đối tượng 0001–0013 kiểm chứng
  giống hệt trước/sau và inventory không đổi.
- `migration_runner.py` + `test_migration_runner.py` — runner thuần
  logic Python stdlib: không kết nối DB/socket/driver, không nhận
  credential/DSN. Discovery đúng `migrations/` không đệ quy, tên
  `NNNN_name.sql`, dãy liên tục từ 0001, cấm symlink/trùng/gap/0000
  (bootstrap 0000 không bao giờ vào plan/state, runner không có
  credential admin); envelope từng file trần 2 MiB/UTF-8
  strict/LF/không BOM-NUL-C0-control (trừ tab; `\f`/`\v` là
  whitespace với PostgreSQL)/kết thúc newline/đúng một `BEGIN;`
  và một `COMMIT;` ở code cấp cao nhất cuối file (dòng trong thân
  dollar-quoted/block comment không đếm; identifier chứa `$` như
  `a$$`/`a$fn$` không mở dollar-quote), cấm mọi
  transaction-control khác mọi cách viết (tách `;` xuống dòng,
  block-comment prefix, `START TRANSACTION` giữa dòng,
  dollar-quote không đóng), cấm two-phase commit
  (`PREPARE TRANSACTION`/`COMMIT PREPARED`/`ROLLBACK PREPARED`),
  cấm statement phá session (`SET ROLE`, `RESET ALL`,
  `DISCARD ALL`, `COPY`, `pg_advisory_unlock*` quét cả text thô)
  và psql meta-command kể cả backslash giữa dòng ở code cấp cao
  nhất (`END;` trong thân dollar-quoted plpgsql là kết thúc
  block, được phép; `COMMIT`/`ABORT`/2PC/session-statement trong
  thân vẫn cấm; dynamic SQL từ string là residual đã ghi),
  checksum SHA-256 raw bytes không chuẩn hoá. Plan đòi
  applied là prefix exact khớp tên+checksum; checksum drift/thiếu
  file đã apply/tên lạ/không prefix/trùng/baseline đều là lỗi riêng
  fail-closed, không force/skip/baseline/repair/down. Hằng số hợp
  đồng executor G1: advisory lock key pin `2276133293282926388`
  (8 byte đầu SHA-256 `duetvault:migration-runner:v1`, big-endian
  `2276133293282926388`, session setup verify `session_user` migrator +
  `SET ROLE duetvault_owner` mọi file + pin `search_path=''`,
  `TimeZone=UTC`, verify-only `client_encoding=UTF8` và
  `session_replication_role='origin'` (cấm SET hai setting sau),
  `pg_try_advisory_lock` fail-dừng cấm chờ; DDL schema trạng thái
  `migration.applied_migrations` đóng băng exact (không
  AUTHORIZATION/ALTER OWNER/GRANT/`public.`/`app.`, version PK
  `CHECK >= 1`, name, sha256 `CHECK \A[0-9a-f]{64}\Z` neo
  `\A`/`\Z` chống newline cuối, `applied_at` default
  `clock_timestamp()`, revoke PUBLIC schema/bảng) chỉ là dữ
  liệu, chưa thực thi — executor G1 tạo nó trước 0001 chỉ khi
  schema `migration` vắng + state vắng + `app` vắng + applied
  rỗng, đọc sự kiện schema `migration` riêng ngoài hợp đồng
  JSON và truyền vào `plan_migrations`; hằng
  `STATE_INVENTORY_ASSERT_SQL` đóng băng exact inventory state
  của 0019 (không đọc hàng/INSERT/GRANT/DDL/credential, chỉ
  raise `inconsistent_state`) phải chạy dưới lock trước khi đọc
  hàng mỗi lần bảng state tồn tại, resume gồm cả; bước
  apply trừu tượng begin → insert state tham số `$1..$3` → gửi file
  nguyên văn một simple-query (`BEGIN;` trong file là no-op warning,
  `COMMIT;` commit cả hàng trạng thái lẫn DDL, lỗi thì ROLLBACK dừng
  run, mất kết nối lúc COMMIT là kết cục không biết phải đọc lại
  dưới lock). CLI chỉ `plan` (mặc định) + `verify` đối chiếu
  applied-state JSON operator xuất (chỉ regular file trần 1 MiB,
  FIFO fail không treo, `--applied-json` trỏ thư mục là lỗi IO,
  `applied_at: null` bị reject vì cột `NOT NULL`; sự kiện catalog
  phải là bool thật, sai type fail-closed), từ chối
  password/DSN/arg lạ/option lặp/option
  rỗng và không echo giá trị, đường dẫn người dùng cấp hay nội
  dung applied-JSON vào stderr, exit code
  phân biệt usage/drift/IO/invalid,
  JSON plan deterministic không chứa SQL và ghi rõ plan không bảo
  đảm, apply phải re-validate dưới lock. Không lệnh apply. Thiết
  kế + residual: `docs/design-notes/postgres-migration-runner.md`.
- `migration_executor.py` + `test_migration_executor.py` — executor:
  `plan` (mặc định, chỉ đọc) và `apply`, chạy `psql` qua socket trong
  container postgres bằng `duetvault_migrator`; dùng lại toàn bộ logic
  và hằng số của `migration_runner.py`, không dependency. Vận hành qua
  `infra/scripts/db-migrate.sh` (`infra/README.md`); quyết định và
  giới hạn ở mục "Executor" của
  `docs/design-notes/postgres-migration-runner.md`. Kiểm trên
  PostgreSQL 17 thật bởi `tools/db/executor_checks.py`, chạy trong
  `tools/db/test_pg17.py`.
- Thiết kế và giao thức CAS/giao dịch/thứ tự khóa:
  `docs/design-notes/postgres-schema-foundation.md` (slice 0001)
  `docs/design-notes/postgres-schema-device-registry.md`
  (slice 0002, guard D-B1..D-B6, giao thức ghi đầu sổ trước mục
  sau ở lớp khóa 4, hiệu ứng thu hồi xuyên space thuộc tầng gọi)
  `docs/design-notes/postgres-schema-device-directive.md`
  (slice 0003, guard DD-B1..DD-B6, đầu sổ chỉ thị ở lớp khóa 4
  theo UUID tăng dần trước aggregate nguồn, kết cục không ghi
  AlreadyPending/AlreadyApplied/NoChange)
  và `docs/design-notes/postgres-schema-account-audit-log.md`
  (slice 0004, guard AA-B1..AA-B6, đầu sổ nhật ký ở lớp khóa
  4b sau sổ chỉ thị lớp 4 và trước aggregate nguồn lớp 5, bảng
  truy vết 34 kind, nghĩa vụ tầng gọi mint khẳng định/khử
  trùng vĩnh viễn A-B-A/quyền xem/lịch purge/rate-limit)
  và `docs/design-notes/postgres-schema-space-audit-log.md`
  (slice 0005, guard SA-B1..SA-B6, đầu sổ nhật ký space ở lớp
  khóa 4c sau nhật ký tài khoản lớp 4b và trước aggregate
  nguồn lớp 5, bảng truy vết 44 kind, ba cặp audit dùng chung
  UUID nguồn, nghĩa vụ tầng gọi mint khẳng định/khử trùng
  vĩnh viễn A-B-A/cổng pha vòng đời cho purge/quyền xem/lịch
  purge/rate-limit)
  và `docs/design-notes/postgres-schema-account-quota-ledger.md`
  (slice 0006, guard Q-B1..Q-B6, đầu sổ quota ở lớp khóa 4d
  sau nhật ký space lớp 4c và trước aggregate nguồn lớp 5,
  bảng truy vết fingerprint 10 kind, admission exact numeric
  + fence space `FOR SHARE` + transfer hai đầu sổ UUID tăng
  dần, nghĩa vụ tầng gọi mint khẳng định/khử trùng vĩnh viễn
  A-B-A/limit-provider thẩm quyền/lịch purge/rate-limit)
  và `docs/design-notes/postgres-schema-space-membership.md`
  (slice 0007, guard M-B1..M-B6, đầu sổ lớp 1/2/4/4b/4c/4d
  khóa trước lớp 5, trong lớp 5 hàng space → membership →
  lời mời, mục audit/outbox/sổ thao tác ghi sau lớp 5, bảng
  truy vết fingerprint 4 kind + cause rời 7 giá
  trị, nghĩa vụ tầng gọi mint khẳng định/grant/suất joined/bí
  danh toàn lịch sử/khử trùng vĩnh viễn A-B-A/rate-limit)
  và `docs/design-notes/postgres-schema-space-configuration.md`
  (slice 0008, guard SC-B1..SC-B6, đầu sổ lớp 1/2/4/4b/4c/4d
  khóa trước lớp 5 — gồm đầu sổ chỉ thị cache lớp 4 — trong
  lớp 5 hàng space → membership → cấu hình → lời mời, mục
  audit/outbox/sổ thao tác ghi sau lớp 5, CAS hai chuyển đổi
  cấu hình/chuyển chủ thuần + cổng thời hạn fail-closed,
  nghĩa vụ tầng gọi bundle `policy_version` +1/hiệu ứng đúng
  một lần/bằng chứng/khử trùng vĩnh viễn A-B-A/rate-limit)
  và `docs/design-notes/postgres-schema-space-item-upload.md`
  (slice 0009, guard UP-B1..UP-B6, đầu sổ lớp 1/2/4/4b/4c/4d
  khóa trước lớp 5, trong lớp 5 hàng space → membership →
  cấu hình → lời mời → upload thứ năm, mục audit/outbox/sổ
  thao tác ghi sau lớp 5, CAS ba chuyển đóng + hàng rào sống
  chỉ tại commit, validator deferred binding quota exact +
  hàng rào sống snapshot committed tại commit + tương ứng
  trạng thái quota hàng cuối, nghĩa vụ tầng gọi
  thẩm quyền/bằng chứng/hiệu ứng đúng một lần/khử trùng vĩnh
  viễn A-B-A/rate-limit)
  và `docs/design-notes/postgres-schema-space-item-deletion.md`
  (slice 0010, guard DEL-B1..DEL-B6, đầu sổ lớp 1/2/4/4b/4c/4d
  khóa trước lớp 5, trong lớp 5 hàng space → membership →
  cấu hình → lời mời → upload → xóa tệp thứ sáu, mục
  audit/outbox/sổ thao tác ghi sau lớp 5, CAS bảy chuyển đóng
  + chủ hiện tại chỉ tại khôi phục, validator deferred binding
  upload committed exact + đúng một mục quota bind đầy đủ vào
  hàng upload đó ở trạng thái tương ứng hàng cuối không pin
  `account_id`, nghĩa vụ tầng gọi ủy quyền vòng đời/bằng
  chứng/hiệu ứng đúng một lần đúng thứ tự/khử trùng vĩnh viễn
  A-B-A/đóng băng space deleted-chuyển cloud/rate-limit)
  và `docs/design-notes/postgres-schema-account-cloud-connection.md`
  (slice 0011, guard CC-B1..CC-B6, đầu sổ lớp 1/2/4/4b/4c/4d
  khóa trước lớp 5, trong lớp 5 hàng kết nối cloud đứng đầu
  nhiều kết nối theo id tăng dần → space → membership → cấu
  hình → lời mời → upload → xóa tệp, mục audit/outbox/sổ thao
  tác ghi sau lớp 5, CAS sáu chuyển đóng + không đòi hàng rào
  sống, validator deferred mục sổ thao tác tài khoản từng
  snapshot kể cả genesis, nghĩa vụ tầng gọi khẳng định
  broker/grant ngắt/bằng chứng health nội bộ ≤900s/chủ
  Active+thiết bị chính/chặn chờ đổi email/token dàn dựng
  broker-hủy idempotent/hiệu ứng đúng một lần/khử trùng A-B-A
  + ngoại lệ thứ tư/rate-limit)
  và `docs/design-notes/postgres-schema-account-email-change.md`
  (slice 0012, guard EC-B1..EC-B6, đầu sổ lớp 1/2/4/4b/4c/4d
  khóa trước lớp 5, trong lớp 5 hàng đổi email đứng đầu nhiều
  tài khoản `account_id` tăng dần → kết nối cloud id tăng dần
  → space → membership → cấu hình → lời mời → upload → xóa
  tệp, mục audit/outbox/sổ thao tác ghi sau lớp 5, CAS bốn
  chuyển đóng + guard chỉ đọc `accounts.created_at` genesis,
  validator deferred mục sổ thao tác tài khoản từng snapshot
  có thao tác genesis bỏ qua, bảng dựng lại trục domain kể cả
  năm trục suy, nghĩa vụ tầng gọi ảnh chụp Active fail-closed/
  hạn chế chờ chặn hợp hai danh sách CTO-EMAIL-01 (thêm thiết
  bị + kết nối/ngắt cloud; chỉ bốn enum phòng thủ qua)/grant
  đúng biến thể-cặp-UUID-cờ thử lại bất đối xứng/OTP tươi đúng
  mục đích ≤600 tiêu hao một lần kể cả từ chối/khả dụng-đặt chỗ
  nguyên tử registry xung đột hoàn tất giữ chờ/chuẩn hóa một
  hàm một danh tính mỗi địa chỉ server sinh change-operation
  id/hoàn tất chỉ endpoint xác thực chủ-job nội bộ/hiệu ứng
  đúng một lần đúng thứ tự audit 0004 actor đúng phi-hiệu-ứng
  không hủy mời-thu hồi thiết bị-passkey-đổi khóa-gói-cloud/
  khử trùng A-B-A + ngoại lệ thử lại exact/lỗi ngoài duy nhất
  `email_change.not_available` redact SQLSTATE-constraint-
  DETAIL-định danh rate-limit không lộ tồn tại)
  và `docs/design-notes/postgres-schema-space-cloud-storage.md`
  (slice 0013, guard SCM-B1..SCM-B6, đầu sổ lớp 1/2/4/4b/4c/4d
  khóa trước lớp 5, trong lớp 5 hàng đổi email → kết nối
  cloud id tăng dần → space → lưu trữ cloud → membership →
  cấu hình → lời mời → upload → xóa tệp, mục audit/outbox/sổ
  thao tác ghi sau lớp 5, CAS tám chuyển đóng + guard chỉ đọc
  `spaces` genesis/begin/observe ownership, validator
  deferred mục sổ thao tác space từng snapshot kể cả genesis
  sequence 2 sau genesis cấu hình sequence 1 của sổ thao tác
  space + cặp route exact một hàng kết nối thuộc chủ,
  bảng dựng lại trục domain kể cả trục suy, nghĩa vụ tầng gọi
  ảnh chụp thẩm quyền/khẳng định broker/serving/lifecycle/
  hạn chế/quota hold-release/đóng băng ghi chưa
  terminal/hiệu ứng đúng một lần/khử trùng A-B-A migration +
  operation/rate-limit/lỗi generic duy nhất
  `space.cloud_migration_not_available` redact
  SQLSTATE-constraint-DETAIL-định danh)
  và `docs/design-notes/postgres-schema-notification-delivery.md`
  (slice 0014, guard ND-B1..ND-B6, đầu sổ lớp 1/2/4/4b/4c/4d
  khóa trước lớp 5 nguồn, hàng giao `delivery_id` tăng dần con
  undeleted ngay sau cha, mục audit/outbox/sổ thao tác ghi sau
  đó, CAS năm chuyển đóng + guard cha không đọc bảng khác,
  validator deferred tập undeleted exact outcome hai bảng
  không mục sổ, bảng dựng lại trục domain kể cả trục suy
  kênh/ưu tiên/lớp, nghĩa vụ tầng gọi enqueue từ Applied/
  fan-out/đủ điều kiện thật/địa chỉ dispatch ngoài schema/
  jitter đều/A-B-A/rate-limit/lỗi generic duy nhất
  `notification.delivery_not_available` redact
  SQLSTATE-constraint-DETAIL-định danh)
  và `docs/design-notes/postgres-schema-account-closure.md`
  (slice 0015, guard ACL-B1..ACL-B6, đầu sổ lớp 1/2/4/4b/4c/4d
  khóa trước lớp 5, trong lớp 5 mọi bundle chạm đóng tài khoản
  cùng đổi email/lưu trữ space theo thứ tự 0015: đầu sổ đóng
  tài khoản → nghĩa vụ space tăng dần sao lưu cuối → kết nối
  id tăng dần → đổi email → kết nối cloud → space → lưu trữ
  cloud → membership → cấu hình → lời mời → upload → xóa tệp
  (sau space đúng thứ tự 0013), mục audit/outbox/sổ thao tác
  ghi sau lớp 5, CAS bốn chuyển đóng + pre-state đích observe
  `FOR SHARE` pha nguồn exact chặn phantom + dấu vết con thao
  tác trước kiểm ở bước đầu sổ kế tiếp chặn masking phantom
  trung gian/phình generation + INSERT con trong
  cửa sổ confirm (giao dịch riêng trong cửa sổ mở rộng được kế
  hoạch, residual), validator deferred ba bảng tập nghĩa vụ/kết
  nối exact + sàn generation + mục sổ snapshot, bảng dựng lại
  trục domain kể cả trục suy, nghĩa vụ tầng gọi inventory kế
  hoạch đầy đủ/trần chưa ratify + grant 300-bằng chứng
  900/thẩm quyền Active-máy chính-không chuyển két
  active/hiệu ứng đúng một lần thu hồi phiên-thiết bị-passkey
  hủy vật liệu broker email kết quả 0014 audit 0004/khử trùng
  A-B-A/registry liên hệ không giải phóng/lỗi generic duy nhất
  `account.closure_not_available` redact
  SQLSTATE-constraint-DETAIL-định danh rate-limit) và
  `docs/design-notes/postgres-schema-account-vault-backup.md`
  (slice 0016, guard VB-B1..VB-B6, đầu sổ lớp 1/2/4/4b/4c/4d
  khóa trước lớp 5, trong lớp 5 mọi bundle chạm sao lưu két
  cùng đóng tài khoản/đổi email/kết nối cloud/lưu trữ space
  theo thứ tự 0016: đầu sổ đóng tài khoản → nghĩa vụ → kết
  nối kế hoạch → đổi email → kết nối cloud → đầu sổ sao lưu
  két → snapshot seq tăng dần → dấu prune seq tăng dần →
  space → lưu trữ cloud → membership → cấu hình → lời mời →
  upload → xóa tệp (sau space đúng thứ tự 0013), mục
  audit/outbox/sổ thao tác ghi sau lớp 5, CAS mười một chuyển
  đóng + pre-state đích `FOR SHARE` pha nguồn exact chặn
  phantom + dấu vết con thao tác trước kiểm ở bước đầu sổ kế
  tiếp chặn masking phantom trung gian/phình generation +
  hàng con chỉ ghi khớp fingerprint/dấu insert-only, validator
  deferred ba bảng gương rehydrate/`recorded_floor` exact sàn
  generation nguyên + retention ≥2 + dấu nhất quán + mục sổ
  snapshot kind khác create, bảng dựng lại trục domain kể cả
  trục suy, nghĩa vụ tầng gọi thẩm quyền/grant-khẳng định
  300/chính sách hiện hành sàn-trần-TTL/hiệu ứng đúng một lần
  audit-thông báo-dọn đích/khử trùng A-B-A/lỗi generic duy
  nhất `vault.backup_not_available` redact
  SQLSTATE-constraint-DETAIL-định danh rate-limit) và
  `docs/design-notes/postgres-schema-space-lifecycle.md`
  (slice 0017, guard LC-B1..LC-B6, đầu sổ lớp 1/2/4/4b/4c/4d
  khóa trước lớp 5, trong lớp 5 mọi bundle chạm vòng đời theo
  thứ tự 0017: đầu sổ đóng tài khoản → nghĩa vụ → kết nối →
  đổi email → kết nối cloud → đầu sổ sao lưu két → snapshot →
  dấu prune → space → vòng đời → lưu trữ cloud → membership →
  cấu hình → lời mời → upload → xóa tệp, nhiều space khóa
  space rồi vòng đời `space_id` tăng dần, bundle cấu hình
  space → đồng bộ hàng rào vòng đời → cấu hình, mục
  audit/outbox/sổ thao tác ghi sau lớp 5, CAS mười tám kind +
  hệ thống không id + đồng bộ hàng rào DB-only, validator
  deferred mục sổ thao tác cuối non-null không so
  family/kind/fingerprint/kết cục/snapshot `spaces`, bảng
  dựng lại trục domain kể cả trục suy, nghĩa vụ tầng gọi thẩm
  quyền/grant 300/bằng chứng 900/chép thật/quota-closure-
  cloud-membership-config bundle/hiệu ứng đúng một lần/khử
  trùng A-B-A/lỗi generic duy nhất
  `space.lifecycle_not_available` redact
  SQLSTATE-constraint-DETAIL-định danh rate-limit) và
  `docs/design-notes/postgres-schema-account-access-tickets.md`
  (slice 0018, guard AT-B1..AT-B6, đầu sổ lớp 1/2/4/4b/4c/4d
  khóa trước lớp 5, trong lớp 5 hàng vé cuối cùng sau xóa
  tệp: đầu sổ đóng tài khoản → nghĩa vụ → kết nối → đổi
  email → kết nối cloud → đầu sổ sao lưu két → snapshot →
  dấu prune → space → vòng đời → lưu trữ cloud → membership
  → cấu hình → lời mời → upload → xóa tệp → đầu sổ vé →
  entries sequence tăng dần → dấu sequence tăng dần → served
  → charge → refs, fanout nhiều tài khoản đầu sổ vé
  `account_id` tăng dần, bundle dấu đầu sổ → dấu → served →
  charge → entry update → refs, mục audit/outbox/sổ thao tác
  ghi sau lớp 5, CAS sáu kind + dấu vết bundle trước/
  pre-state đích, validator deferred sáu bảng gương
  rehydrate không mục sổ thao tác vé, bảng dựng lại trục
  domain kể cả trục suy method/committed_at, nghĩa vụ tầng
  gọi thẩm quyền ảnh chụp vòng đời-lease/mint PoP-phá hủy
  G1-G2/fanout dấu cùng giao dịch nguồn/proxy abort-served
  thật/hiệu ứng đúng một lần/khử trùng A-B-A refs/lỗi
  generic duy nhất `access_ticket.not_available` redact
  SQLSTATE-constraint-DETAIL-định danh rate-limit).

## Chạy kiểm tra tĩnh

```sh
python3 backend/db/check_static.py
```

Mã thoát 0 khi mọi kiểm tra đạt (bootstrap 0000 + ba mươi hai
migration + hằng assert của runner; tổng 6427 kiểm
tra/2642 fixture, test runner 67 test). Slice 0020 có 162 kiểm tra và
54 fixture đột biến, slice 0021 có 178 kiểm tra và 94 fixture
đột biến, slice 0022 có 214 kiểm tra và 95 fixture đột biến
(marker/fixture semantic từng slot mục đích của 0022:
`burn_present[i]` ghi + xét witness, gán terminal,
conflict-before, exact-compare bảy trục, hạng sàn generation
từng purpose, purpose validator challenge/attempt, observe-burn
— đột biến slot 2–5 đỏ semantic không chỉ hash), slice 0023 có
215 kiểm tra và 104 fixture đột biến (gồm marker/fixture
semantic nhánh complete non-realtime giữ nguyên cleanup),
slice 0024 có 215 kiểm tra và 104 fixture đột biến (gồm
marker/fixture semantic trần phiên biên hai kênh, mốc nhận
đơn điệu chống ghi giảm dần trong một transaction, ngân
sách exact/+1, validator phương trình generation và đối
chiếu lock clause với quyền UPDATE của role gọi (record
append-only không khóa share, kể cả khóa lén qua danh sách
`OF t, a` hay `FOR SHARE` trần trên join record/chuyển —
parser mở rộng mọi tên trong `OF` và khóa trần tính mọi
source trong statement); fixture
semantic đỏ ở marker/bound/matrix/inventory nghĩa thật,
không chỉ hash), slice 0026 có 207 kiểm tra và 46 fixture
đột biến (TTL/digest version/độ dài digest, candidate=máy
chính ở pending/bỏ ngoại lệ consumed, shape begin/cancel
NULL fail-closed, cửa sổ terminal, cột DEFAULT/NOT NULL,
giao thức `_0026`, trần begin hai cửa sổ ở guard đầu
sổ/refs/validator,
actor hủy, enroll không pending/không tiêu hao, revoke đổi
slot, refs update/trục candidate, sàn generation, preflight
state/hash, grant worker/app UPDATE, PUBLIC revoke, bỏ pin
`pg_default_acl`/cho hàng worker vào pin, bỏ revoke
worker/app thừa trên refs, cửa sổ đồng hồ; fixture đỏ ở
marker/bound/inventory/matrix thật,
không chỉ hash), slice 0025 có 229 kiểm tra và 100 fixture
đột biến (gồm marker/fixture semantic từng literal
kind/nguồn/mục đích/lý do/thẩm quyền/pha, biên
failures/version/OTP/lockout, giao thức
NOT VALID→DROP→VALIDATE→RENAME, cột NOT NULL/DEFAULT,
backfill, dedupe thiếu trục payload, grant mới, preflight
catalog/định nghĩa/ACL/digest gồm hai function thông báo pin
thêm, cast chỉ sau string literal/hằng nguyên cạnh cast
text/kiểu cột qualify namespace, và chứng minh canonicalizer
nguồn↔deparse khớp mà cast cột bị reject, derivation
conkey thứ tự tham chiếu đầu tiên (PG17 thật: 16/64 record
lệch attnum) + simple CASE cột bigint giữ nguyên dạng simple,
`IS NOT DISTINCT FROM` deparse thành `NOT ... IS DISTINCT
FROM`, hằng nguyên bị ép `::numeric`/`::bigint` theo rule kiểu
(PG17 thật lần ba: 1/64 record lệch),
shape khác fail closed/danh tính constraint FK tham chiếu
(contype/conkey/conindid, plant PK→UNIQUE cùng cột/cùng
tên `pk_` bị reject)/`::numeric` cạnh EXTRACT(EPOCH)
chèn theo rule kiểu và plant `::numeric` thủ công bị reject;
fixture bị reject
đỏ ở marker/bound/inventory/matrix thật, không chỉ hash),
slice 0027 có 189 kiểm tra và 78 fixture đột biến (gồm
marker/fixture semantic từng literal pending/former/candidate/
primary, nới/cắt nhánh H4 27/3/9/0, shape nhánh pending,
trục canceller iff/giá trị/backfill và mô hình NULL ba trị
bỏ bọc `IS TRUE` của `kind_values` đỏ ở marker/matrix,
cấm push chủ thể,
giao thức `_0027`, dedupe thiếu trục canceller, guard trục
mới, grant mới, preflight state/hash định nghĩa/body
digest/ACL/rule/`pg_default_acl`; fixture bị reject đỏ ở
marker/bound/inventory/matrix/definition/ACL thật, không
chỉ hash), slice 0028 có 223 kiểm tra và 62 fixture đột
biến (audit-only ACL/`pg_default_acl`/inventory gián tiếp
object 0020–0024, name inventory 59/87/162/118, FK
referenced-schema; fixture bị reject đỏ ở marker/inventory
thật, không chỉ hash), slice 0029 có 205 kiểm tra và 60
fixture đột biến (nhánh pairing xóa/đảo tên bảng/revert
vào main OR-chain, nới từng disjunct main chain/holder/
query, `md5` body cũ guard/validator flip/invert, hash
định nghĩa flip, state 29→28, SECURITY DEFINER, đổi
`search_path`, bỏ revoke/thêm grant worker, pin guard
trigger/relacl/column ACL/emptiness/event trigger/
inventory, exact-array thêm/bỏ/trùng hàng và thêm pin;
fixture bị reject đỏ ở marker/pairing/main-chain/
exact-array/definition/ACL thật, không chỉ hash), slice
0030 có 213 kiểm tra và 76 fixture đột biến (hai IF
per-snapshot revert AND-guard, nhánh ngoài bỏ/nới sang
bảng khác/phủ định, nới đòi operation/initiate từng
snapshot và xét đầu hiện tại, `md5` body cũ
guard/validator flip/invert, hash định nghĩa flip, state
30→29, SECURITY DEFINER, đổi `search_path`, bỏ revoke/
thêm grant worker, pin guard trigger/relacl/column ACL/
genesis-only gồm đẳng thức mốc tạo tài khoản join trái
fail-closed và so sánh null-safe `IS DISTINCT FROM`
(revert về `<>` trần đỏ riêng), `num_nonnulls` = 0 hai trục,
`session_replication_role` origin và membership sole
migrator-in-owner set-only/event trigger/inventory,
exact-array thêm/bỏ/trùng hàng và thêm pin; fixture bị reject đỏ ở
marker/nesting/verbatim/exact-array/definition/ACL thật,
không chỉ hash), slice 0031 có 210 kiểm tra và 83 fixture
đột biến (ma trận bỏ `was_primary`/đích bằng con trỏ, nới
method recovery, actor null/bằng đích, reauth null, nới
promote `backup_restore`, enroll `recovery_key` có actor,
bỏ NOT VALID/drop/validate/rename, validator bỏ/yếu từng
conjunct, bỏ disjunct reauth null, nới tập đóng, bỏ NOT,
yếu đòi actor active, flip `md5` body cũ, state 31→30/
thiếu hàng của chính nó/overload, pin advisory
classid/objid/granted, hash ma trận/convalidated/
constraint `_0031` sót, yếu cấm committed, ACL/
`pg_default_acl`/relacl/type ACL/cột, hash định nghĩa,
rule/inheritance/publication/event trigger/inventory/
`public`/`migration`, exact-array thêm/bỏ/trùng hàng và
thêm pin, plain CREATE FUNCTION, SECURITY DEFINER, sai
`search_path`, bỏ revoke/thêm grant worker; fixture bị
reject đỏ ở marker/semantic/exact-array/definition/ACL
thật, không chỉ hash), slice 0032 có 235 kiểm tra và 91
fixture đột biến (ma trận axes một phần/thừa, digest 0,
version khác 1, sequence/latest ngoài bound, writing
true, freshness sai, restore stale/sau recorded, backup
null axes cạnh vault/biometric, backup đủ axes cạnh
biometric, enroll tin cậy reauth recovery, enroll khôi
phục reauth/actor có mặt, begin đầu tiên bị chặn lại,
`recorded_at = last_event_at` khôi phục lại, actor tin
cậy grandfather/đủ axes nới, bỏ NOT VALID/drop/
validate/rename từng constraint, guard bỏ exact OLD/
actor máy chính/restore sau revoked/begin ref bundle
trước/actor bundle trước/`last_event_at` exact bundle
trước/ghi recorded bằng `last_event_at`, validator bỏ
legacy-provable/ref/cửa sổ 900/quan hệ slot/freshness/
elapsed/`last_event_at` exact, flip `md5`
body cũ, state 32→31/thiếu hàng của chính nó/overload,
hash ma trận/convalidated/constraint `_0032` sót, yếu
cấm committed, ACL/`pg_default_acl`/relacl/type ACL/cột,
hash định nghĩa, rule/inheritance/publication/event
trigger/inventory/`public`/`migration`, exact-array
thêm/bỏ/trùng hàng và thêm pin, plain CREATE FUNCTION,
SECURITY DEFINER, sai `search_path`, bỏ revoke/thêm
grant worker; fixture bị reject đỏ ở marker/semantic/
exact-array/definition/ACL thật, không chỉ hash). Suite recfield cross-file (không slice mới)
suy lại cột của 63 bảng, 120 trigger và 87 trigger function
từ toàn chuỗi, pin exact, và kiểm mọi đọc `NEW.`/`OLD.` chỉ
chạm cột có trên bảng mà nhánh `IF TG_TABLE_NAME` của nó cho
phép — guard AND/OR cùng biểu thức không được tính là bảo vệ
(anti-pattern 0024/0020 đã sửa ở 0029/0030); 268 kiểm tra và
7 fixture đột biến.
Riêng bootstrap 0000 có 67 kiểm tra và 73 fixture đột biến,
slice 0019 có 241 kiểm tra và 216
fixture đột biến, hằng `STATE_INVENTORY_ASSERT_SQL` có 51 kiểm
tra và 17 fixture đột biến,
slice 0014 có 197 kiểm tra và 127 fixture đột biến, slice
0015 có 191 kiểm tra và 105 fixture đột biến, slice 0016 có
216 kiểm tra và 122 fixture đột biến, slice 0017 có
214 kiểm tra và 131 fixture đột biến, slice 0018 có
251 kiểm tra và 113 fixture
đột biến. Checker khẳng
định, trong số khác: header nháp/chưa áp dụng/chưa
parser-verified; mọi statement/segment phân loại được bất kể
indent/xuống dòng/quoted identifier và inventory chính xác
bảng/cột (kiểu + nullability)/constraint/index/function/trigger
(kể cả deferred) trên SQL đã strip comment/string — riêng
thân dollar-quote lấy verbatim tới tag đóng đầu tiên trước khi
strip interior ở pass riêng, nên `$$` trong comment trong thân
kết thúc thân và code sau nó là statement ngoài; block comment
lồng theo độ sâu đúng như PostgreSQL nên đối tượng bọc
`/* /* */ … -- */` là text comment, không phải đối tượng sống;
**hash chuẩn hoá đóng băng** từng
table/constraint/function/index/trigger/
alter và toàn file, comment trong thân hàm là text đóng băng
và normalize lex-aware nên apostrophe trong comment thân
không lệch pairing literal (reformat và comment ngoài
dollar-quote qua, sửa ngữ nghĩa fail); marker
guard S-B1..S-B6 của 0001, D-B1..D-B6 của 0002,
DD-B1..DD-B6 của 0003, AA-B1..AA-B6 của 0004 và
SA-B1..SA-B6 của 0005, Q-B1..Q-B6 của 0006 và
M-B1..M-B6 của 0007, SC-B1..SC-B6 của 0008,
UP-B1..UP-B6 của 0009, DEL-B1..DEL-B6 của 0010,
CC-B1..CC-B6 của 0011, EC-B1..EC-B6 của 0012 và
SCM-B1..SCM-B6 của 0013 và
ND-B1..ND-B6 của 0014,
ACL-B1..ACL-B6 của 0015, VB-B1..VB-B6 của 0016 và
LC-B1..LC-B6 của 0017, AT-B1..AT-B6 của 0018 cùng mọi trần
số với số lần xuất hiện chính xác (genesis, `generation` +1 và
trần 1000000000, ma trận chuyển đóng, mốc sự kiện trong cửa sổ
đồng hồ DB [−300 giây, +60 giây] chống backdate, cấm DELETE;
riêng 0002: bundle genesis + con trỏ máy chính deferred, trần
10 thiết bị active tức thời lúc enroll + deferred tại commit,
bundle thao tác trước hoàn chỉnh (kể cả mục sổ thao tác của
thao tác trước, và validator bắt mục sổ của thao tác cuối tại
commit nên bỏ mục sổ không qua mặt được kiểm tái dùng), mốc
genesis bằng mốc tạo tài
khoản, id thao tác không tái dùng qua sổ thao tác, đăng ký tối
đa 3 lần trong cửa sổ
24 giờ nửa mở trừ mốc genesis dưới khóa đầu sổ, con trỏ chỉ đổi
khi promote, ma trận nullability thao tác cuối đóng theo kind,
không `updated_at`; riêng 0003: genesis bằng mốc tạo tài
khoản, CAS + delta sequence/purged exact theo kind, bundle
thao tác trước hoàn chỉnh, INSERT chỉ pending khớp record dưới
khóa đầu sổ, chống tái dùng chéo directive/source UUID, chặn
clear-item dưới clear-space pending, trần non-wipe tức thời
với wipe miễn trần/không tính, deliver đủ mọi mục chưa ack của
thiết bị đúng một lần (dấu generation từng mục là cơ chế
không bù trừ: guard deliver bắt dấu cũ khác generation bundle
và ghi dấu bằng generation đó nên cập nhật lần hai bị chặn
ngay, bundle trước + validator deferred bắt mọi mục chưa ack
mang đúng dấu generation đầu sổ của bundle nên mục bị bỏ qua
khi giao lại cùng giây giữ dấu cũ và bị từ chối kể cả khi
cập nhật hai lần mục khác bù trừ trong tổng; trục
delivered-total giữ exact làm khóa phụ: tiền điều kiện đầu sổ
tính kỳ vọng `sum(delivered_count) + count(*)` mục chưa ack
trước ghi dưới khóa bằng `numeric` và bắt trục exact, bundle
trước + validator bắt `sum(delivered_count)` chưa ack bằng
exact trục), ack chỉ từ delivered và giữ dấu, INSERT/record
dấu null, ma trận CHECK state/dấu/count/mốc (dấu
2..1000000000 khi delivered/acknowledged, không vượt
generation đầu sổ ở validator), DELETE chỉ mục đã ack hết
retention dưới purge, validator deferred phương trình đếm/
trần/generation floor/phản ánh thao tác cuối, ma trận
last-operation DB-only với purge ghi đè directive null và
delivered-total chỉ có ở deliver (`>= 1`, null ở
genesis/record/ack/purge), không
`updated_at`/`scope_kind`; riêng 0004: genesis sau-append
`generation = 2` bằng mốc tạo tài khoản + entry sequence 1
khớp exact, CAS + delta sequence/purged/pha exact theo kind
(thường chỉ open, account_closed open→closed,
deletion_task_finished closed→finished, purge rỗng
closed/finished→deleted còn open vẫn open), bundle thao tác
trước hoàn chỉnh, trần tức thời hai điểm (kind thường đạt/vượt
trần bị từ chối, hai kind đóng miễn trần vô điều kiện như
domain `may_exceed_cap()`, không cap `max + 2` — +2 chỉ là hệ
quả khi chưa thu hẹp chính sách, partial unique vẫn chặn mỗi
kind một lần), INSERT mục khớp mọi trục fingerprint + chủ
thể thiết bị tồn tại, mục bất
biến và DELETE chỉ tiền tố hết retention dưới purge, ma trận
CHECK 34 kind/nguồn/actor/chủ thể/trục phụ với
`account_created` iff sequence 1 và chủ thể none không mang
định danh, validator deferred phương trình đếm/liên tục/
generation khả thi `last+1..last+1+purged`/fingerprint purge
khả thi theo retention và cố ý không trần theo pha (trần chỉ
tức thời tại append, để sổ tạm vượt trần sau thu hẹp chính
sách vẫn purge dần được), cửa sổ đồng hồ đúng 3 điểm tạo đầu
sổ/occurred append/now purge, không `updated_at`; riêng
0005: genesis sau-append `generation = 2` bằng mốc tạo space
+ actor chủ space dưới `FOR SHARE` + entry sequence 1 khớp
exact, CAS + delta sequence/purged/pha exact theo kind
(append/purge chỉ từ open, close open→deleted xóa toàn bộ
mục cùng giao dịch, không thao tác nào rời tombstone),
bundle thao tác trước hoàn chỉnh, ba cặp audit dùng chung
UUID nguồn đúng thứ tự/sequence liên tiếp/cùng mốc/cùng
nguồn (cặp ngược/mục thứ ba/nửa cặp sau thao tác chen giữa
bị chặn), trần tức thời hai điểm với close miễn trần, INSERT
mục khớp mọi trục fingerprint, mục bất biến và DELETE chỉ
tiền tố hết retention 7776000 cố định dưới purge hoặc toàn
bộ dưới close, ma trận CHECK 44/43 kind/nguồn/actor/item/
trục phụ iff-kind (bits 1..63, deadline đúng occurred+86400
chỉ ở item_deletion_requested, system không mang tài khoản,
side authorization-lost null-safe `IS NOT DISTINCT FROM` ở cả
đầu sổ lẫn mục nên cause NULL không cho side sót lọt qua CHECK
NULL, close bắt `IS NOT NULL` tường minh ở source/entry kind)
với `space_created` iff sequence 1 và `space_deleted` không
hàng mục, validator deferred phương trình đếm/liên tục/trần
commit/generation khả thi
`1+last+(purged>0)..1+last+purged`/cặp audit/fingerprint
purge khả thi theo hằng retention, cửa sổ đồng hồ đúng 4
điểm tạo đầu sổ/occurred append/now purge/mốc đóng, giây
nguyên mọi mốc, không `updated_at`/cột retention/cột fence);
riêng 0006: genesis rỗng generation 1 bằng mốc tạo tài
khoản, CAS +1 và delta pha/15 bộ đếm exact theo 10 kind
(purge giữ pha open/closed, delete chỉ closed rỗng), bundle
thao tác trước hoàn chỉnh, trần theo dõi chỉ chặn reserve/
hold mới, admission exact numeric (reserve
used+reserved+held-hết-TTL-604800+byte<=limit và provider
theo destination, hold không cộng byte, rate bắt đầu di
chuyển 3/2592000 cửa sổ nửa mở), fence space `FOR SHARE`
(release_item upload_closed khóa space của mục), transfer hai
đầu sổ khóa/ghi UUID tăng dần, nguồn chưa marker
space_release/transfer_out của space, va khóa đích miền hợp
nhất item/upload/reserve-op kể cả chéo trục, + marker hai
phía + UPDATE
`account_id` mục used, purge exact tập đủ tuổi với sàn
migration `held_at + 2592000`, ma trận CHECK fingerprint/
mục/marker với limit chỉ reserve/hold và provider chỉ
reserve iff flag, validator deferred phương trình bộ đếm/
pha/marker/tần suất/phản ánh thao tác cuối và cố ý không
kiểm lại admission/trần tại commit, byte `numeric` nguyên
(`trunc` + chặn `Infinity` loại `NaN`/vô cực mọi
trục), cửa sổ đồng hồ đúng 3 điểm
genesis/occurred/last_operation_at với purge/delete
occurred bằng last_operation_at, không `updated_at`); riêng
0007: genesis rỗng generation 1 bằng mốc tạo space dưới
`FOR SHARE`, CAS +1 + id thao tác mới + mốc sự kiện không lùi,
đúng một trong bốn chuyển đóng (join từ current rỗng giữ
departure từng trục, rời từ current exact thành departure
mới), chủ liên tục dưới `FOR SHARE` hàng space với ngoại lệ
chuyển chủ, hàng rào sống >= expected, tuple lời mời đúng
space/người tiêu hao/lần thử kết cục pending|accepted lúc ghi
và accepted exact tại commit cho cả current lẫn departure,
ma trận CHECK all-or-none + trục theo kind hai chiều
`num_nonnulls` + fence join/rời + sàn generation theo hình
dạng 1/2/3/4 + trạng thái phản ánh thao tác cuối exact tuple +
chống dùng lại bí danh/lời mời/lần thử departure và join sau
space_deleted/cùng tài khoản sau đóng tài khoản/chuyển chủ,
validator deferred chủ liên tục/fence/current khác
chủ/lời mời accepted/phản ánh thao tác cuối, cửa sổ đồng hồ
đúng 2 điểm genesis/chuyển trạng thái, giây nguyên mọi mốc,
không `updated_at`/trần joined/unique bí danh-lần thử-thao
tác); riêng 0008: genesis generation 1 bằng mốc tạo space +
chủ khớp dưới `FOR SHARE`, CAS +1 đúng một trong hai chuyển
(đổi cấu hình: chủ/`created_at` bất biến, id thao tác mới, mốc
sự kiện không lùi trong cửa sổ đồng hồ, actor là chủ hiện tại,
applied iff trục khác/no_change iff trục bằng, resulting
policy version đơn điệu, tăng thật khi applied và ghim vào
`policy_version` sống đọc `FOR SHARE` hàng `spaces` (no_change
bằng bản sống, applied bằng bản sống khi tăng trước hoặc bản
sống + 1 khi tăng sau hàng cấu hình, tiến thêm sau đó không vỡ
validator); chuyển chủ
thuần: chỉ chủ theo hàng `spaces`, trục/thao tác cuối/mốc sự
kiện exact), cổng thời hạn fail-closed (membership đọc
`FOR SHARE` sau hàng `spaces` đúng thứ tự spaces → membership,
deadline tính được
phải sau mốc sự kiện mới, không sửa triple sau khi deadline
hiện tại tới, có thành viên thì không đổi mốc đếm và hạn thêm
mới chỉ `from_join`, epoch `numeric` chống tràn), ma trận
CHECK access mode 5 giá trị/triple all-or-none +
`time_limited` bắt buộc hạn/trần duration nháp/thao tác cuối
all-or-none/sàn generation theo hình dạng, validator deferred
chủ khớp/resulting không vượt hàng rào sống/sàn hình dạng/mục
sổ thao tác space của từng snapshot thao tác tồn tại, kể cả
trung gian, null bỏ qua (không so fingerprint/family/kind/
outcome/resulting generation/recorded instant, không so actor
với chủ hiện tại), FK composite
chủ deferrable, cửa sổ đồng hồ đúng 2 điểm genesis/đổi cấu
hình, giây nguyên mọi mốc, không `updated_at`/`delete_mode`/
`changed_fields`/evidence/index phụ); riêng 0009: genesis
reserved `generation = 0` snapshot chủ/epoch/`policy_version`
khớp hàng `spaces` sống dưới `FOR SHARE` trong cửa sổ đồng
hồ, CAS +1 đúng một trong ba chuyển đóng (reserved→committed,
reserved→cleanup_pending bốn cause, cleanup_pending→closed
giữ cause/mốc dọn/thao tác cuối exact) với mọi trục
định danh/bundle/quota/hàng rào snapshot bất biến, hàng rào
sống chỉ đòi lại tại commit (hủy/abort/hết hạn/đóng không
đòi), ma trận CHECK bundle ít nhất original/optimized + tổng
bằng `quota_bytes` miền `u64` nguyên (`trunc` + chặn
`Infinity`)/cửa sổ đặt chỗ 1..86400/trần bằng chứng 900/
`generation` chính xác 0/1/1/2/trạng thái-cause-thao tác
cuối hai chiều `num_nonnulls` + `last_operation_id` khác
`reserve_operation_id`, unique đặt chỗ theo space + partial
unique committed + partial index reserved deadline,
validator deferred mục sổ thao tác của reserve và thao tác
cuối từng snapshot (không so fingerprint) + binding mục
quota 0006 exact từng trục + hàng rào sống đòi lại cho
snapshot committed tại commit (chặn commit rồi chuyển
chủ/tiến policy cùng giao dịch) + tương ứng trạng thái
quota chỉ xét hàng cuối khi `generation` đọc lại bằng
snapshot
(reserved/cleanup_pending→quota reserved, committed→used
hoặc released đã converted, closed→released/upload_closed,
không so `converted_at`/`released_at`), không FK deferred,
cửa sổ đồng hồ đúng 2 điểm genesis/UPDATE, giây nguyên mọi
mốc, không `updated_at`/`reservation_ttl`/tham số commit;
riêng 0010: genesis present `generation = 0` bằng mốc commit
hàng upload `committed` khớp exact space/tệp/người thêm/quota
dưới `FOR SHARE` trong cửa sổ đồng hồ, CAS +1 đúng một trong
bảy chuyển đóng (present→hold `delete_mode` null tường minh,
present→chờ `immediate`, hold→present khôi phục trước
deadline mang tường minh thao tác `restore` với chủ thể là
chủ hiện tại dưới `FOR SHARE` (không thao tác cuối nào cũng
không qua được như một lần khôi phục),
hold→chờ tại/sau deadline đặt `delete_mode` `recovery_24h`
giữ các trục yêu cầu còn lại/deadline/thao tác cuối exact,
ghi provider giữ `delete_mode` exact tiến độ không lùi ghi
lần đầu kể cả 0/tăng hoặc lỗi đổi với cấm hạ cấp lỗi vĩnh
viễn và cấm cùng số đã xóa xóa lỗi, chờ→deleted giữ
`delete_mode` exact xóa tiến độ/lỗi/deadline, quan sát tự
vòng mọi trục exact mốc lớn hơn hẳn) với space/tệp/người
thêm/quota bất biến, ma trận CHECK trạng thái/thao tác cuối
hai chiều `num_nonnulls` (hold đúng bốn trục yêu cầu
non-null, `delete_mode` null) + deadline
đúng `requested_at + 86400` + lỗi chỉ kèm tiến độ +
`withdraw_on_leave` do người thêm yêu cầu + sàn `generation`
chính xác theo hình dạng + quota miền `u64` nguyên (`trunc` +
chặn `Infinity`) và số đã xóa trong `0..quota_bytes`, hai
index partial hold deadline/chờ event, không unique ngoài PK,
validator deferred mục sổ thao tác của thao tác cuối từng
snapshot (không so fingerprint) + binding upload committed
exact `committed_at ≤ last_event_at` từng snapshot + tương
ứng trạng thái quota chỉ xét hàng cuối khi `generation` đọc
lại bằng snapshot (đúng một mục quota bind đầy đủ vào hàng
upload committed đó — `entry_kind`/`entry_id`/`space_id`/
`bytes` cùng `upload_id`/`reserve_operation_id`/
`actor_account_id`/`owner_at_reserve_account_id` bằng hàng
upload — trên mọi sổ và đúng một mục ở trạng thái đòi thay
kiểm EXISTS: present/hold/chờ→used,
deleted→released/`item_deleted` chỉ nguyên nhân đó, không
pin trục sổ `account_id` vì transfer 0006 chỉ đổi trục đó
giữ nguyên binding, không so `converted_at`/`released_at`),
không FK deferred, cửa sổ đồng hồ đúng 2
điểm genesis/UPDATE, giây nguyên mọi mốc, không
`updated_at`/fence/evidence/tổng provider; riêng 0011:
genesis connected `generation = 1` ba mốc bằng nhau trong
cửa sổ đồng hồ create/applied base 0 resulting 1 thiết bị
non-null method/kết luận null, CAS +1 id thao tác mới mốc sự
kiện không lùi trong cửa sổ đồng hồ trục gắn kết + `created_at`
bất biến đúng một trong sáu chuyển đóng (health
connected→degraded refresh_failing applied since bằng mốc
mới, degraded→connected healthy applied,
connected|degraded→authorization_lost kết luận khớp nguyên
nhân applied, health NoChange tự vòng giữ exact since/cause
mốc bằng cũ được, disconnect từ
connected|degraded|authorization_lost mang thiết bị+method,
reconnect từ degraded|authorization_lost|disconnected;
cấm health trên disconnected/đổi cause/create là UPDATE/
DELETE), ma trận CHECK UUID non-nil/giây nguyên/
created≤last_event/state_since trong [created,last_event]/
hình dạng trạng thái + thao tác cuối hai chiều
`num_nonnulls`/recorded=last_event/resulting
generation=generation=base+1/resulting state exact
`IS NOT DISTINCT FROM`/ma trận khả thi + sàn
`recorded_floor` exact từng cặp/since=recorded ở applied vào
trạng thái mới và ≤recorded ở NoChange, PK + UNIQUE storage
+ partial unique hiệu lực predicate chưa
disconnected_by_owner + index (owner, cloud), không
`ON CONFLICT`/upsert, validator deferred mục sổ thao tác
tài khoản từng snapshot kể cả genesis không so
fingerprint/family/kind/outcome, không đòi hàng rào sống
(không `FOR SHARE`, không đọc accounts/spaces), cửa sổ đồng
hồ đúng 2 điểm genesis/UPDATE, giây nguyên mọi mốc, không
`updated_at`/fence; riêng 0012:
genesis idle `generation = 1` sáu trục chờ + mười trục thao
tác cuối null `created_at = last_event_at` bằng
`accounts.created_at` dưới `FOR SHARE` trong cửa sổ đồng hồ
genesis không đòi mục sổ, CAS +1 id thao tác mới null-safe mốc
sự kiện không lùi trong cửa sổ đồng hồ `account_id`/`created_at`
bất biến đúng một trong bốn chuyển đóng (áp dụng idle→idle
hiện tại bằng đích ghi nguồn bằng hiện tại cũ, khởi tạo
idle→chờ hiện tại không đổi bằng nguồn ghi trục chờ khớp
fingerprint exact, hủy chờ→idle hiện tại không đổi đích/change
ghi bằng trục chờ cũ không điều kiện deadline, hoàn tất
chờ→idle hiện tại bằng đích chờ cũ tại/sau mốc hiệu lực biên
bằng qua; cấm áp dụng/khởi tạo từ chờ, hủy/hoàn tất từ idle,
sai change_id, DELETE), ma trận CHECK UUID non-nil kể cả
nullable/giây nguyên/created≤last_event/recorded=last_event
khi có thao tác/trạng thái chờ hai chiều `num_nonnulls` đích
khác hiện tại sàn 259200 không trần hiệu epoch exact vault bắt
thiết bị-recovery tùy chọn/thao tác cuối all-or-none mười trục
+ ma trận theo kind + kind×outcome 1-1 từ khác tới/sàn
`recorded_floor` genesis 1-áp dụng-khởi tạo 2-hủy-hoàn tất 3
hàng idle-khởi tạo và chờ-kind khác không đạt, PK + UNIQUE
danh tính hiện tại + partial unique đích chờ + partial index
mốc hiệu lực predicate đang chờ, không `ON CONFLICT`/upsert,
validator deferred mục sổ thao tác tài khoản từng snapshot có
thao tác genesis bỏ qua không so fingerprint/family/kind/
outcome/resulting generation/recorded instant, guard chỉ đọc
`accounts.created_at` genesis, cửa sổ đồng hồ đúng 2 điểm
genesis/UPDATE, giây nguyên mọi mốc, không
`updated_at`/base-resulting generation bịa; riêng 0013:
genesis idle `generation = 1` base 0 kind genesis không last
migration `created_at = last_event_at` bằng
`spaces.created_at` + chủ khớp `spaces` dưới `FOR SHARE`
trong cửa sổ đồng hồ, CAS +1 id thao tác mới mốc sự kiện
không lùi trong cửa sổ đồng hồ space/`created_at` bất biến
đúng một trong tám chuyển đóng (begin idle→copying migration
mới khác last cũ hàng rào epoch/policy khớp `spaces` `FOR
SHARE` nguồn bằng đích cũ, progress copying→copying đơn điệu
từng trục cặp khác cũ, verify copying→verified/failed chép
exact, abort/observe-auth copying|verified→aborted/failed,
commit verified→source_cleanup con trỏ sang đích chuyển,
confirm ba pha chờ confirmed→idle xóa active giữ route +
last migration loại dọn khớp pha cũ hoặc auth-lost tự vòng
exact, observe ownership idle→idle chủ cũ exact chủ mới khớp
`spaces` `FOR SHARE` last migration exact; cấm DELETE/ghi
NoChange-AlreadyApplied), ma trận CHECK UUID non-nil kể cả
nullable/giây nguyên/created≤last_event/pha active đủ 11
trục route khác cả hai định danh chép ≤ tổng verified/
source_cleanup chép đủ last migration exact/idle null trừ
route confirm confirmed/con trỏ đích theo pha-kind/
resulting exact idle copied 0/0/`numeric` nguyên u64 trunc +
chặn Infinity/hàng rào epoch-policy khoảng đóng/ma trận
thao tác cuối theo kind mode-method-actor-device-source-
destination-conclusion-aborter-cleanup-side all-or-none/
begin free ≥ total quota không cộng total cấm cùng
provider-account/operation epoch-policy bằng hàng rào hoặc
ảnh chụp tự do đúng kind/sàn `recorded_floor` exact từng
kind kể cả cộng progress khi chép khác 0, PK `space_id` chỉ
unique duy nhất không index phụ, FK composite deferrable
(space, owner), không `ON CONFLICT`/upsert, validator
deferred mục sổ thao tác space từng snapshot kể cả genesis
không so family/kind/fingerprint + cặp đích/nguồn/đích
chuyển exact một hàng kết nối thuộc chủ, guard chỉ đọc
`spaces` ba điểm, cửa sổ đồng hồ đúng 2 điểm genesis/UPDATE,
giây nguyên mọi mốc, không `updated_at`/fence owner/cleanup
destination/outcome/recorded_at nhân đôi;
whitelist đúng hai ALTER FK composite của 0002 và không ALTER
nào trong 0001/0003/0004/0005/0006/0007/0008/0009/0010/0011/
0012/0013/0014/0015/0016/0017/0018 (ALTER khác bị từ chối ở cả mười tám file); cấm EXECUTE
động/early RETURN/`OR TRUE` và vắng
DISABLE/RULE/GRANT/DROP/TRUNCATE/CASCADE/`ON CONFLICT`/
`gen_random_uuid`/cột password/token (0002 cấm thêm
email/name/digest/wipe/attestation/assertion/vai/model/nền
tảng/push/public; 0003 cấm thêm
name/push/public/attestation/assertion/digest/wipe; 0004 cấm
thêm name/push/public/attestation/assertion/digest; 0005 cấm
thêm name/push/public/attestation/assertion/digest; 0006 cấm
thêm name/push/public/attestation/assertion/digest/pii/plan/
price/path; 0007 cấm thêm
name/push/public/attestation/assertion/digest/pii/policy/
path/wipe, literal phương thức xác thực lại chỉ trong CHECK;
0008 cấm thêm name/push/public/attestation/assertion/digest/
pii/path/wipe, `policy` được phép trong trục kết cục; 0009
cấm thêm name/push/public/attestation/assertion/digest/pii/
path/wipe/evidence/verification/integrity dạng từ độc lập
cùng dạng `public_*`/`*_token`, `provider`/`destination`
được phép trong trục bản ghi; 0010 cấm thêm
name/push/public/attestation/assertion/digest/pii/path/wipe/
evidence/verification/integrity dạng từ độc lập cùng dạng
`public_*`/`*_token`, `provider` được phép trong trục bản
ghi; 0011 cấm thêm
name/push/public/attestation/assertion/digest/pii/path/wipe/
evidence/verification/integrity dạng từ độc lập cùng dạng
`public_*`/`*_token`, `provider`/`oauth` được phép trong
trục bản ghi và `token` chỉ trong literal nguyên nhân/kết
luận đóng; 0012 cấm thêm
name/push/public/attestation/assertion/digest/pii/path/wipe/
evidence/verification/integrity/otp/address dạng từ độc lập
cùng dạng `public_*`/`*_token` và identifier mang mảnh
secret/plaintext/token/password/digest/otp/address/
attestation/assertion/evidence/filename/name/push/wipe/pii/
grant, `email` chỉ trong gốc `account_email_change*` và
literal đóng đã strip; 0013 cấm thêm
name/push/public/attestation/assertion/digest/pii/path/wipe/
evidence/verification dạng từ độc lập cùng dạng
`public_*`/`*_token` và identifier mang mảnh
secret/plaintext/token/email/filename/push/public/
attestation/assertion/digest/password/pii/wipe/evidence/
grant/verification/name, `path` chỉ trong `search_path`,
`provider`/`oauth` được phép trong trục bản ghi; 0014 cấm
thêm name/push/public/attestation/assertion/digest/pii/path/
wipe/evidence/verification/channel/priority/otp dạng từ độc
lập cùng identifier mang mảnh secret/plaintext/token/email/
filename/push/public/attestation/assertion/digest/password/
pii/wipe/evidence/grant/verification/name/otp/channel/
priority, `path` chỉ trong `search_path`, eligibility chỉ
trục fingerprint, literal đóng mang push/email/token đã
strip; 0015 cấm thêm name/push/public/attestation/assertion/
digest/pii/path/wipe/evidence/otp dạng từ độc lập cùng
identifier mang mảnh secret/plaintext/token/email/filename/
push/public/attestation/assertion/digest/password/pii/wipe/
evidence/grant/otp, `name` chỉ trong `tg_table_name`, `path`
chỉ trong `search_path`, liên hệ chỉ trục định danh mờ,
literal phương thức đóng đã strip; 0016 cấm thêm
name/push/public/attestation/assertion/digest/pii/path/wipe/
evidence/otp/manifest dạng từ độc lập cùng identifier mang
mảnh secret/plaintext/token/email/filename/push/public/
attestation/assertion/digest/password/pii/wipe/evidence/
grant/otp/manifest/address/provider/content/payload/
credential/session/cookie/seed/mnemonic/auth/bearer/jwt/
salt/nonce/endpoint/url/phone/location/private/label/
material/blob/key_material/master_key/wrapped_key/
private_key/api_key, `name` chỉ trong `tg_table_name`,
`path` chỉ trong `search_path`, mảnh trần `key`/`ciphertext`
không quét vì trục loại khóa/kích thước hợp lệ, đích/thiết
bị/snapshot chỉ định danh mờ, literal phương thức/loại khóa
đóng đã strip; 0017 cấm thêm
name/push/public/attestation/assertion/digest/pii/path/wipe/
evidence/otp/manifest dạng từ độc lập cùng identifier mang
mảnh secret/plaintext/token/email/filename/push/public/
attestation/assertion/digest/password/pii/wipe/evidence/
grant/otp/manifest/address/content/payload/credential/
session/cookie/seed/mnemonic/auth/bearer/jwt/salt/nonce/
endpoint/url/phone/location/private/label/material/blob/
key_material/master_key/wrapped_key/private_key/api_key/
verification/name, `provider`/`policy` chỉ tập token trục
domain exact, `name` vắng, `path` chỉ trong `search_path`,
`created_at`/`updated_at` chỉ đọc hàng `spaces` genesis/đồng
bộ hàng rào không là cột; 0018 cấm thêm
name/push/public/attestation/assertion/pii/path/wipe/
evidence/otp/verification/signature dạng từ độc lập cùng
identifier mang mảnh secret/plaintext/token/email/filename/
push/public/attestation/assertion/password/pii/wipe/
evidence/grant/otp/address/content/payload/credential/
session/cookie/seed/mnemonic/auth/bearer/jwt/salt/nonce/
endpoint/url/phone/location/private/label/material/blob/
key_material/master_key/wrapped_key/private_key/api_key/
verification/signature/kid, `digest`/`manifest`/`policy`/
`challenge`/`audience`/`ciphertext`/`body` chỉ tập token
trục domain exact, `name` vắng, `path` chỉ `search_path`)
trong code. Mutation fixtures tự kiểm checker từ
chối biến thể yếu đi (trần ×10, đổi loại PK/UNIQUE/FK giữ tên,
FK đổi đích, GRANT động, bảng/cột quoted-indent lạ, nới
enum/regex…; riêng 0002: bỏ một FK composite, trần active
10→100, nới cửa sổ đăng ký 24 giờ, cho `revoked → active`, đổi
con trỏ không promote, bỏ guard DELETE mục, thêm cột
token/email/name, nới ma trận nullability, gỡ `IS NOT NULL`
của reauth ở nhánh revoke/promote, ALTER ngoài whitelist,
chặn nguồn `revoked` ở direct-promote, nới bundle thao tác
trước/mốc genesis/id thao tác/trần active tức thời, nới bắt
buộc mục sổ thao tác của thao tác cuối/thao tác trước,
identifier quoted lẫn hoa/thường; riêng 0003: trần mục
50000→500000, cửa sổ khẳng định 900→3600, bỏ partial pending,
pending→ack, update mục đã ack, xóa pending/xóa ack chưa hết
retention, wipe bị trần/non-wipe miễn trần, nguồn/nguyên nhân
ngoài ma trận, nới nullability phạm vi, bỏ/đổi FK composite,
bỏ `NULLS NOT DISTINCT` tuple nguồn, generation +2, nới
equality delivered-total ở tiền điều kiện/bundle
trước/validator, bỏ `IS NOT NULL`/nới nullability trục
delivered-total, bỏ cột dấu generation/nới nullability dấu
trong CHECK/cho mục sinh mang dấu/bỏ kiểm dấu cũ-ghi dấu ở
guard deliver/cho ack đổi dấu/nới kiểm dấu bundle
trước-validator, sửa chính
sách, genesis sequence khác 0, nới ma trận last-operation,
validator immediate, nới backdating, cột email/token, ALTER,
quoted lẫn hoa/thường; riêng 0004: trần mục
50000→500000, retention 31536000→315360000, genesis
generation 1, account_created ngoài sequence 1, append từ
finished, purge trên deleted, nới trần kind thường/thêm lại
cap `max + 2` cho kind đóng ở cả hai điểm ghi append, thêm
lại trần theo pha vào validator, bỏ unique UUID
nguồn/predicate partial
account_closed, nới ma trận actor/chủ thể none/trục phụ sót,
xóa chưa hết retention, nới equality count purge, UPDATE mục,
DELETE đầu sổ, sửa chính sách, generation +2, nới
first=purged+1/bundle trước, bỏ kiểm tồn tại chủ thể thiết
bị, validator immediate, nới backdating, cột email/token,
ALTER, quoted lẫn hoa/thường; riêng 0005: trần mục
50000→500000, hằng retention 7776000 yếu đi, genesis
generation 1, space_created ngoài sequence 1, hàng mục
space_deleted, cặp audit ngược/mục thứ ba cùng UUID, unique
bỏ kind, purge mục chưa hết hạn, close không xóa hết mục,
append sau deleted, bits 0/64, trục phụ sót/thiếu, side
authorization-lost sót khi cause NULL ở đầu sổ/mục (fixture
riêng, gỡ `IS NOT DISTINCT FROM`), close thiếu `IS NOT NULL`
source/entry kind (fixture riêng từng trục), system mang tài
khoản, item trên kind vòng đời, deadline lệch
86400, sửa chính sách, generation +2, validator immediate,
nới backdating, cột email/token, ALTER, quoted lẫn
hoa/thường; riêng 0006: trần mục
200000→2000000, retention 315360000→3153600000, genesis
generation 2, CAS +2, admission reserve/provider bỏ byte,
hold cộng byte, rate 3→4, TTL miễn trừ 604800→6048000, sàn
purge migration yếu đi, bỏ predicate unique partial
upload/reserve-op/held, PK marker bỏ kind, trần byte nới,
ma trận nguyên nhân nới, bỏ thứ tự transfer tăng dần,
transfer mục reserved, transfer sau marker space_release
phía nguồn, bỏ va khóa chéo trục phía đích, sửa marker, xóa
mục trong retention,
validator immediate, nới backdating, occurred backdate
nới, bỏ đẳng thức occurred purge/delete, byte phân số/vô cực,
sửa chính sách, delete
từ open, bỏ bundle trước, bỏ fence share-lock, delta bộ đếm
nới, cột email/token/plan/price, ALTER, quoted lẫn
hoa/thường; riêng 0007: genesis generation 2/có
current/lệch mốc tạo space, CAS +2, join khi có current, rời
khi không current, departure lệch tuple, tái dùng bí
danh/lời mời/lần thử departure, join sau space_deleted,
method ngoài tập đóng/trên leave, withdraw hệ thống sai
cause, fence join/rời sai, id thao tác tái dùng, DELETE, sửa
space_id, backdate nới, sàn hình dạng/trần generation yếu
đi, bỏ ngoại lệ chủ chuyển chủ, kết cục lời mời nới lúc
ghi/validator, bỏ predicate unique partial, validator
immediate, cột email/token/name, ALTER, quoted lẫn
hoa/thường; riêng 0008: genesis generation 2/có thao tác
cuối/lệch mốc tạo space/lệch chủ, CAS +2, applied không đổi
trục hoặc no_change đổi trục, resulting policy version lùi/
không tăng khi applied/vượt hàng rào sống, chuyển chủ kèm
trục/thao tác cuối/mốc sự kiện, sửa thời hạn sau hạn, đổi mốc
đếm sau tham gia, thêm hạn from_creation sau tham gia,
deadline đề xuất đã tới, time_limited thiếu triple, triple
nửa vời, id thao tác tái dùng, actor không phải chủ, DELETE,
sửa space_id, backdate nới, trần duration/sàn applied yếu đi,
bỏ kiểm mục sổ validator, mục sổ trung gian nấp sau hàng cuối,
đảo kiểm snapshot sang null, bỏ khóa `FOR SHARE` membership,
bỏ khóa `FOR SHARE` đọc policy version sống, no_change lệch
bản sống, applied nhảy qua một lần tăng/stale dưới bản sống,
FK chủ thành tức thời, validator
immediate, cột email/token/name, ALTER, quoted lẫn hoa/thường;
riêng 0009: genesis `generation` 1/có thao tác cuối/lệch hàng
rào sống/lệch chủ, CAS +2, reserved nhảy thẳng closed,
commit tại/sau deadline, commit lệch hàng rào sống, đòi hàng
rào sống ở hủy/abort/đóng, hết hạn trước deadline, đóng
trước mốc dọn/đổi cause/đổi thao tác cuối, sửa trục
bundle/quota/epoch/đích sau genesis, tổng bundle lệch quota,
bundle chỉ preview, trục bundle 0/phân số/vô cực, trần bằng
chứng 901, cửa sổ đặt chỗ 86401, trần generation/epoch/
policy nới, `last_operation_id` trùng reserve, abort mang
actor, abort cause lệch cause, expired mang thao tác cuối,
actor commit lệch, bỏ predicate partial unique committed/
partial index reserved, bỏ kiểm mục quota/mục sổ validator,
validator xét snapshot trung gian, đảo kiểm hàng rào sống
validator tại commit, committed quota released
chưa converted, closed quota released sai cause, validator
immediate, DELETE, backdate nới, cột email/token/filename/
`public_key`/`access_token`, ALTER thêm FK quota→upload,
quoted lẫn hoa/thường, khoảng trắng non-breaking/
vertical-tab/em-space kể cả cạnh dấu câu/`::`/cuối file,
ký tự Kelvin giống `k`; riêng 0010: genesis `generation` 1/
không present/có thao tác cuối/lệch binding upload chủ thể-
quota-mốc commit, CAS +2, present nhảy thẳng deleted,
deadline lệch 86400, hold mang `delete_mode` tường minh, hết
hold đặt `immediate`, khôi phục tại/sau deadline, khôi phục
không mang thao tác `restore`, kiểm chủ khôi phục lọt chủ
thể null, hết hold trước deadline, quan sát hold tại
deadline, tiến độ lùi, lỗi
không tiến độ, hạ cấp lỗi vĩnh viễn, cùng số đã xóa xóa lỗi,
quan sát cùng mốc, deleted→present, rút tệp lệch chủ thể,
tái dùng định danh thao tác, sửa người thêm/quota sau
genesis, quota 0/phân số/vô cực, số đã xóa vượt quota, bỏ
predicate hai index partial, bỏ kiểm mục sổ/binding upload/
tương ứng quota validator, bỏ từng trục binding mục quota
so với hàng upload committed, nới đếm exact đúng-một mục
binding/đúng trạng thái thành cho phép mục trùng ở sổ khác,
pin `account_id` mục quota, validator xét snapshot trung
gian, validator immediate, DELETE, backdate nới, cột email/
token/filename/`public_key`/`access_token`, ALTER thêm FK
quota→xóa, quoted lẫn hoa/thường, khoảng trắng non-breaking/
vertical-tab/em-space kể cả cạnh dấu câu/`::`/cuối file, ký
tự Kelvin giống `k`; riêng 0011: genesis sai generation/
không connected/có since/thiếu thiết bị/base khác 0, CAS +2,
healthy trên authorization_lost, đổi cause, health trên
disconnected, NoChange đổi since, disconnect từ
disconnected, disconnect thiếu method, method ngoài tập/trên
kind khác, reconnect từ connected, mốc sự kiện lùi/cấm cùng
giây, sửa trục gắn kết/created_at, resulting lệch, sàn
yếu từng cặp, bỏ/nới predicate partial unique (kể cả
authorization_lost thoát suất), bỏ unique
storage, bỏ kiểm mục sổ validator/miễn genesis, validator
immediate, DELETE, nới cửa sổ đồng hồ genesis/update cả
backdate lẫn future, cột token/email/`public_key`/
`access_token`, ALTER, quoted lẫn hoa/thường, khoảng trắng
non-breaking/vertical-tab/em-space kể cả cạnh dấu câu/`::`/
cuối file, ký tự Kelvin giống `k`; riêng 0012: genesis sai
generation/không idle/có trục chờ/có thao tác cuối/created
lệch last_event-lệch `accounts.created_at`/bỏ `FOR SHARE`,
CAS +2, tái dùng id thao tác, mốc sự kiện lùi, áp dụng/khởi
tạo từ chờ, hủy/hoàn tất từ idle, sai change_id hủy-hoàn tất,
hoàn tất trước deadline/cấm biên bằng, hủy đổi hiện tại, khởi
tạo sinh trắc/thiếu thiết bị vault, sàn chờ 259199, hiệu epoch
nới, chờ nửa vời, tuple thao tác nửa vời, kind×outcome chéo,
sàn hủy-hoàn tất xuống 2, từ bằng tới, bỏ unique hiện tại, bỏ
predicate partial unique/index, bỏ kiểm mục sổ validator/đòi
genesis, validator immediate, DELETE, nới cửa sổ đồng hồ
genesis/update cả backdate lẫn future, fingerprint khởi tạo
lệch đích, idle mang sàn khởi tạo, hoàn tất mang method, cột
`email_address`/`otp_code`/`password`/`access_token`/
`public_key`/`digest`, ALTER, quoted lẫn hoa/thường, khoảng
trắng non-breaking/vertical-tab/em-space kể cả cạnh dấu
câu/`::`/cuối file, ký tự Kelvin giống `k`; riêng 0013:
genesis sai generation/có last migration/lệch mốc-lệch chủ/bỏ
`FOR SHARE`, CAS +2, tái dùng id thao tác, mốc sự kiện lùi,
begin từ copying/tái dùng migration/hàng rào lệch/automatic
mang actor/manual actor không phải chủ/free dưới tổng/quota
cộng total/cùng provider-account, progress lùi/bằng cũ/vượt
tổng, verify chưa đủ/missing về verified, abort từ idle/từ
chờ dọn, observe-auth từ chờ dọn, commit từ copying/con trỏ
sai, confirm còn active/sai loại dọn/auth-lost đổi pha,
observe ownership khi active/chủ cũ bằng chủ mới, con trỏ
đích sai pha, resulting lệch, sàn yếu từng kind, conclusion/
provider/method ngoài tập đóng, validator immediate/bỏ mục
sổ/miễn genesis/ghép chéo cặp, DELETE, nới cửa sổ đồng hồ,
cột token/email, ALTER, quoted lẫn hoa/thường, khoảng trắng
non-breaking/vertical-tab, ký tự Kelvin giống `k`, comment
dòng/block chứa `$$; DROP …; SELECT $$` sau `END;` hoặc giữa
thân hàm, fixture dùng chung mọi slice; riêng 0014: genesis
sai mọi trục, ma trận lệch từng họ nguồn, chính sách vượt từng
trần CTO, CAS +2/tái dùng id thao tác kể cả tái dùng id claim
hiện hành/đã ghi/đổi trục genesis/mốc lùi, claim
chưa đến hạn/lớp lệch/observed lệch/thu hồi claim sống/sai
reclaimed, record sai claim/sai attempt/fingerprint mang
`last_claim_expires_at`/backoff-jitter-sàn
retry-after-trần lịch chọn lệch, gỡ `IS TRUE` từng ma trận
kind/state/operation/feasible + hình dạng guard
claim/observe, revert so sánh guard nullable về `=`/`<>`
trần/bỏ pin `IS NULL` (NULL-leak), suppress
terminal/unreachable
trực tiếp, observe trước tuổi, purge trước retention/sửa tóm
tắt, `generation` ngoài khoảng khả thi, undeleted
rỗng/thừa/trùng backup/sai kind/INSERT sau genesis/bỏ
`FOR SHARE`, validator immediate, trùng khử trùng qua null/
ngữ cảnh vào khóa, predicate worker bỏ/nới, cột
token/địa chỉ/push/channel/priority/digest/OTP, ALTER, quoted
lẫn hoa/thường, khoảng trắng non-breaking/vertical-tab, ký tự
Kelvin giống `k`, index khử trùng/trigger guard/constraint
ma trận kind bọc nested block comment
`/* /* */ … -- */`; riêng 0015: genesis sai mọi trục/lệch
`accounts.created_at`/bỏ `FOR SHARE`, deadline ±1, liên hệ ở
finished/not_required/thiếu khi pending, fingerprint confirm
thiếu trục/đích observe cả hai/thao tác cuối null trước
deadline, CAS +2/tái dùng id/đóng lại/observe từ
finished-tại deadline/observe time sớm/commit-timeout sai biên
hạn chuyển/sửa trục đóng, phantom observe từng kind pha nguồn
nới thành kết quả/revoked 0 pending-kết nối ngoài tập/bỏ
share-lock đích/đảo thứ tự share-lock pending, dấu vết thao
tác trước từng kind đảo cổng-fail che phantom-trùng lặp/đảo
thứ tự share-lock nghĩa vụ-kết nối/confirm trước INSERT kế
hoạch-thiếu sao lưu-trạng thái ban đầu nới/provider-commit-
source-timeout thiếu ghi con/revoked không dấu-thiếu một phần
còn chờ-dấu sai kind-kết nối ngoài tập, trạng thái
không tương thích từng hạng mục/sao lưu thứ hai/trùng space
hai vai/trùng
transfer/INSERT con sau confirm/trạng thái ban đầu sai/sửa trục
kế hoạch/kết cục sai kind/revoked sai kết nối/hết hạn sớm,
retained lệch insert-validator/false→true, validator không sao
lưu/kết nối tham chiếu ngoài tập/sai chủ/tác vụ pending không
chờ/outcome finished ngược dấu thất bại/sàn generation
hạ-revoked không gộp/còn chờ trên kết nối revoked/chuyển xóa
sớm/bỏ mục sổ/confirm gen widened/validator immediate, DELETE
từng bảng, cột token/địa chỉ/password/digest/OTP/push, ALTER,
quoted lẫn hoa/thường, khoảng trắng non-breaking/vertical-tab,
ký tự Kelvin giống `k`, index sao lưu/trigger guard/constraint
ma trận trạng thái bọc nested block comment
`/* /* */ … -- */`; riêng 0016 fixture đại diện: genesis
sai trục đại diện/lệch `accounts.created_at`/bỏ `FOR SHARE`,
literal unknown enum đại diện/no-change ngoài
configure/pin relation đảo, CAS +2/tái
dùng id/mốc lùi/đích đổi sau snapshot/configure no-change
đảo/disable từ disabled/start còn writing-trần theo dõi
nới-mạng nới-tái dùng snapshot/complete format tụt-thiết bị
lệch-phantom đích hoàn tất/confirm chờ prune trẻ/watermark
lệch-động ở dọn thất bại/begin còn pin-format trên trần/
finish sai thiết bị pin-pin hết hạn/observe sớm/create ở
UPDATE, dấu vết thao tác trước đảo cổng/thứ tự share-lock
snapshot-dấu/create còn con/disable còn writing/start lệch
thiết bị/complete retention hạ-dấu xấu/fail lệch nguyên
nhân/confirm còn hàng/restore đích chờ prune, ghi con sai
kind-pha-trục/nới cửa sổ INSERT-UPDATE snapshot/dấu sai
thao tác-sequence/sửa dấu, validator
đòi sổ genesis-bỏ mục sổ/trần hoàn tất-theo dõi-đang ghi
nới/entry tại watermark/format tụt/pin trên chờ prune/dấu
lệch-thiếu/tập prune lệch/retention hạ/skipped hai/sàn
generation hạng đại diện hạ/validator immediate, DELETE đầu
sổ-dấu, cột secret/plaintext/token/địa chỉ/digest/manifest/
path/provider_endpoint/destination_url/content_payload/
session_cookie/mnemonic_seed/key_material/master_key,
DEFAULT, ALTER, SECURITY DEFINER, EXECUTE động,
CASCADE, quoted lẫn hoa/thường, khoảng trắng lạ, ký tự
Kelvin, index snapshot/trigger guard/constraint ma trận
trạng thái bọc nested block comment `/* /* */ … -- */`;
122 fixture 0016 là đại diện, không phủ mọi trục/literal
unknown từng enum/sàn từng hạng — phần văn bản còn lại dựa
hash chuẩn hoá đóng băng; riêng 0017: genesis sai/thiếu
`FOR SHARE`/nới cửa sổ, trần generation/epoch/owned/u64 nới,
literal unknown enum đại diện, deadline giữ/closure/giữ
provider ±1, cờ thành viên giữ đảo, tiến độ deleted trên
total, đã xóa giữ khóa, người nhận chờ lệch thành viên, vượt
hạn resolve nới, chủ cũ chờ nguồn trùng chủ, giữ nguồn lệch
chờ, generation 0 mang thao tác cuối, khả thi thao tác cuối
nới pha, no-change ngoài kind đóng, CAS +2/tái dùng id/mốc
lùi/policy kết quả lệch/`spaces` chủ lệch, từng họ kind nới
pha/actor/deadline/exact/policy-epoch delta, hệ thống ghi đè
thao tác cuối, quan sát cùng mốc, observe due nới/vượt hạn
policy bump/timeout mốc giữ thu, provider lùi/definitive gỡ
khi tăng total/hoàn tất giữ khóa-policy, nguồn failure lặp/
hoàn tất giữ retained-xác nhận lệch, đồng bộ hàng rào đổi
trạng thái/policy +2/`spaces.updated_at` cũ, validator bỏ
sổ/đòi genesis/immediate, FK composite immediate, DELETE,
cột cấm từng mảnh kể cả updated_at/effective_status,
DEFAULT, ALTER, SECURITY DEFINER, EXECUTE động, CASCADE,
quoted lẫn hoa/thường, khoảng trắng lạ, ký tự Kelvin, bảng/
trigger/constraint ma trận pha bọc nested block comment
`/* /* */ … -- */`; riêng 0018: genesis sai/thiếu
`FOR SHARE`/nới cửa sổ, CAS +2/chính sách sửa/mốc lùi/
sequence trục nới/observe next tiến, trần chính sách
TTL-khoảng-outstanding-tần suất-H1 và quan hệ nới, literal
unknown enum đại diện, prefetch ghi/delete mang khoảng/
khoảng vượt đối tượng/hạn nới, issued mang consume/
completed tại hạn/phá hủy trên read/cửa sổ nới, phạm vi
dấu sai trục/refs hai trục/served-charge trần nới, cấp
fence-lease-thiết bị nới/trần outstanding-tần suất biên nới,
consume từ in_flight-tại hạn/grace ghi, finish tại deadline
nới, dấu cắt sai trạng thái, observe sớm, purge sớm/thiếu
sàn 60, dấu sửa/served vượt khoảng-charge sai bytes-trần/
refs sai kind, validator sàn generation hạ/trần
outstanding-tần suất-charge nới/bundle observe nới/
immediate, DELETE/ALTER/SECURITY DEFINER/EXECUTE động/
CASCADE/quoted lẫn hoa/thường/khoảng trắng lạ/ký tự Kelvin,
trigger/constraint ma trận trạng thái/bảng refs bọc nested
block comment `/* /* */ … -- */`) và chấp nhận từ cấm
cùng `$$` chỉ trong comment ngoài dollar-quote và reformat
thuần túy.

## Chưa làm (cố ý)

- Áp dụng/parse trên PostgreSQL 17 thật, kiểm thử tích hợp
  CAS/đua unique/trigger/deadlock, EXPLAIN index — chờ môi trường
  DB dùng-một-lần ở G1.
- Áp dụng bootstrap 0000 + 0019 trên PostgreSQL 17 thật và kiểm
  thử âm/dương tính phân quyền ở G1, gồm âm tính
  `SET session_replication_role` từ app/worker/migrator phải
  fail, rule `DO INSTEAD`/`DO ALSO` trên bảng `app`, trigger
  không internal thừa trên bảng `app` chạy function ngoài
  `app` và index trên bảng `app` nằm ngoài `app`, extended
  statistics/inheritance/FK ngoài `confrelid` vào `app`, RI
  trigger thiếu/trùng/disable, `prosupport`/`proleakproof`,
  collation/return-type trùng tên khác schema/provider, drift
  ngoài `app` từng loại, drift định nghĩa trùng tên,
  enum/schema mới không grant mặc định (nháp hiện tại chưa
  parser-verified, không phải bằng chứng gate); RLS hoãn có chủ
  đích, broker/proxy/relay/readonly role hoãn, pg_hba/TLS/secret
  manager/rotation/`NOLOGIN` migrator giữa đợt và ownership
  database bởi admin là residual vận hành (guard không chống role
  có quyền cao/tắt trigger — biên là credential app/worker không
  DDL/membership và ma trận grant 0019; migrator là
  owner-equivalent), `rolconnlimit = -1`/timeout theo role chưa
  pin, catalog baseline `pg_catalog`/`information_schema` gồm
  `pg_sleep`/advisory lock/`lo_create`/`LISTEN`-`NOTIFY`, định
  nghĩa check/FK/index-key chưa khẳng định lại đầy đủ, redact
  log/`DETAIL`, rate-limit cấp
  lease/invite/approval/append/claim và ngoài hai trần thiết bị
  CTO-DEVICE-01, executor/driver migration ở G1 (runner
  plan/verify thuần logic đã có, xem mục runner ở trên),
  backup/PITR, connection pooling.
- Migration runner residual: inventory state exact + quyền
  `CREATE` trên database cho owner đã chốt ở bootstrap/0019/
  checker (blocker cũ đã gỡ), nhưng executor/driver G1 chưa code
  (simple-query nguyên văn + insert tham số hoá cùng session,
  chính sách warning `BEGIN` no-op/notice, timeout), PostgreSQL
  thật chưa parse/áp dụng, parser verify deparse
  `pg_get_constraintdef`/`pg_get_expr` và ACL null/materialize
  còn nợ G1 (cấm nới assert), pg_hba/TLS/secret manager/rotate/
  `NOLOGIN` migrator, advisory lock bị session app/worker giữ gây
  DoS qua `pg_catalog` (thu hồi EXECUTE họ hàm advisory lock là
  quyết định catalog-baseline phần riêng), owner/migrator sửa
  được hàng/checksum trạng thái nên bảng không chống giả mạo
  trước chính credential đó, audit ngoài DB/backup/PITR chưa
  chốt, cấm DDL non-transactional (`CREATE INDEX CONCURRENTLY`,
  `VACUUM`, …) trong migration, symlink thành phần cha của
  đường dẫn runner không bị chặn (executor G1 phải resolve + pin
  thư mục), giá/quyết định O11/O12 vẫn của Smith — xem residual
  design note migration runner. Chưa PostgreSQL thật, không bằng
  chứng G1, không tick gate.
- Registry allowlist kind/khóa payload outbox, cách dựng digest
  có khóa/tách miền, và chốt lại các trần nháp (generation,
  approval 24 giờ, claim 300 giây) trước dữ liệu thật.
- Con trỏ máy chính của 0002 thực thi bằng validator deferred,
  không phải FK khai báo (vòng đầu sổ ↔ mục + whitelist hai
  ALTER); FK composite leases/approval không chứng minh mục
  thiết bị còn `active` lúc cấp — tầng gọi kiểm dưới khóa.
  DB slice này cũng không chứng minh account ⇒ registry (không
  trigger trên `accounts`): genesis cùng giao dịch tạo tài
  khoản là nghĩa vụ tầng gọi; late-genesis bị thu hẹp còn cửa
  sổ đồng hồ quanh mốc tạo tài khoản (guard bằng mốc
  genesis/tài khoản), backfill thuộc slice riêng + role/grant. Backfill sổ thiết bị cho tài
  khoản/lease có trước 0002 chưa thiết kế; áp dụng 0002 lên dữ
  liệu lease/approval trỏ thiết bị chưa đăng ký sẽ fail tại
  ALTER (fail-closed).
- Sổ nhật ký 0004: hành vi khi sổ đầy, nhịp job purge, quyền
  xem, số phận tombstone/retention sau đóng tài khoản chờ
  Smith/pháp lý; chủ thể họ khác chưa FK, khử trùng vĩnh viễn
  A-B-A + mint khẳng định + rate-limit thuộc tầng gọi, chi phí
  validator và tranh chấp khóa lớp 4b chưa đo — xem residual
  design note 0004.
- Sổ nhật ký space 0005: hành vi khi sổ đầy, nhịp job purge,
  quyền xem, bằng chứng xóa nguồn sau `Deleted` chờ
  Smith/pháp lý; item chưa FK, khử trùng vĩnh viễn A-B-A +
  mint khẳng định + cổng pha vòng đời cho purge + rate-limit
  thuộc tầng gọi, chi phí validator và tranh chấp khóa lớp 4c
  chưa đo — xem residual design note 0005.
- Sổ chỉ thị 0003: retention terminal chưa chốt giá trị/trần,
  chi phí validator deferred và tranh chấp khóa/FK chưa đo, FK
  thiết bị/space chặt hơn domain, backdate trong cửa sổ 300
  giây, `u64` domain vs `bigint`/trần DB, account ⇒ ledger là
  nghĩa vụ tầng gọi (backfill thuộc slice riêng), ack thật và
  xác thực thiết bị thuộc G2 — xem residual design note 0003.
- Sổ quota 0006: giá trị + chặn trên chính sách chưa ratify
  (trần DB 200000/315360000 là nháp), hành vi khi sổ đầy,
  limit gói trả phí O12 + downgrade O11, chi phí quét
  admission/validator và tranh chấp khóa lớp 4d chưa đo,
  validator DB yếu hơn rehydrate domain ở vài trục khả thi,
  account ⇒ sổ quota + khử trùng vĩnh viễn A-B-A + mint khẳng
  định + lịch purge + xóa bản sao provider hết TTL thuộc tầng
  gọi, backfill tài khoản có trước 0006 chưa thiết kế — xem
  residual design note 0006.
- Tư cách thành viên 0007: hàng rào base/pha vòng đời/trạng
  thái tài khoản-thiết bị không kiểm ở DB (hàng rào sống >=
  expected chỉ chặn khi chưa đạt expected, không chứng minh
  bundle đã chuyển vòng đời), vi phạm unique/FK/CHECK là lỗi
  PostgreSQL riêng tầng gọi phải map mã generic + redact,
  space ⇒ membership + bundle chuyển chủ + suất joined + bí
  danh toàn lịch sử + khử trùng vĩnh viễn A-B-A + mint khẳng
  định/grant thuộc tầng gọi, backfill space có trước 0007
  chưa thiết kế — xem residual design note 0007.
- Cấu hình space 0008: bundle tăng `policy_version` +1 từ đúng
  `from` (tăng áp trước hàng cấu hình không phân biệt được với
  hàng rào đã cao sẵn) + hiệu ứng đúng một lần, bằng chứng ủy
  quyền/xác thực lại, pha vòng đời/trạng thái tài khoản-thiết
  bị không kiểm ở DB, space ⇒ cấu hình + bundle chuyển chủ +
  khử trùng vĩnh viễn A-B-A thuộc tầng gọi, genesis sau chuyển
  chủ/born-expired trong cửa sổ 300 giây không bị DB phân biệt,
  trần duration 315360000 nháp chưa ratify, backfill space có
  trước 0008 chưa thiết kế — xem residual design note 0008.
- Upload tệp 0009: thẩm quyền reserve/commit + bằng chứng
  kiểm chứng/dọn + ảnh chụp quota/admission/provider không
  kiểm ở DB, hiệu ứng quota/provider/audit/outbox/
  `manifest_version` đúng một lần + khử trùng A-B-A thuộc
  tầng gọi, fingerprint mục sổ không so ở validator, cấm
  `SET CONSTRAINTS ... IMMEDIATE` rồi sửa quota/sổ/`spaces`
  cùng giao dịch (tương ứng validator chỉ xét khi trigger
  chạy), backfill
  upload có trước 0009 + purge hàng closed/retention mục
  quota-mục sổ + đẳng thức `converted_at`/`released_at` chưa
  chốt, chi phí validator và tranh chấp khóa lớp 5 chưa đo —
  xem residual design note 0009.
- Xóa tệp 0010: ủy quyền vòng đời + bằng chứng nhạy cảm/
  provider không kiểm ở DB, hiệu ứng audit/thông báo/vô hiệu
  truy cập/chỉ thị xóa cache/bắt đầu xóa provider/giải phóng
  quota đúng một lần đúng thứ tự + khử trùng A-B-A + đóng
  băng space deleted/chuyển cloud thuộc tầng gọi, fingerprint
  mục sổ không so ở validator, cấm `SET CONSTRAINTS ...
  IMMEDIATE` rồi sửa quota/sổ/upload cùng giao dịch (tương
  ứng validator chỉ xét khi trigger chạy), backfill tệp có
  trước 0010 + purge hàng deleted/retention mục quota-mục sổ
  + đối tượng dùng chung/manifest + đẳng thức
  `converted_at`/`released_at` chưa chốt, trần `generation`
  1000000000 nháp, chi phí validator và tranh chấp khóa lớp 5
  chưa đo — xem residual design note 0010.
- Kết nối cloud 0011: thẩm quyền khẳng định broker/grant
  ngắt/bằng chứng health/chủ-thiết bị/chờ đổi email không
  lưu ở DB, hiệu ứng khóa-mở khóa space/hủy vật liệu broker
  đúng một lần + khử trùng A-B-A + ngoại lệ thứ tư thuộc tầng
  gọi, fingerprint mục sổ không so ở validator, cấm
  `SET CONSTRAINTS ... IMMEDIATE` rồi sửa sổ cùng giao dịch
  (kiểm validator chỉ xét khi trigger chạy), predicate hiệu
  lực chưa disconnected là diễn giải slice chờ Tech Lead xác
  nhận nếu domain nghĩa khác, iCloud/cloud ứng dụng chờ
  Smith/G1, spaces chưa cột cặp đích, backfill/purge chưa
  thiết kế, trần `generation` 1000000000 nháp, chi phí
  validator và tranh chấp khóa lớp 5 vị trí đầu chưa đo —
  xem residual design note 0011.
- Đổi email 0012: thẩm quyền ảnh chụp Active/grant hai biến
  thể + cờ thử lại bất đối xứng/khẳng định OTP-hủy/thiết bị/
  khả dụng danh tính không lưu ở DB (guard chỉ đọc
  `accounts.created_at` genesis), unique mức định danh không
  chứng minh duy nhất địa chỉ chuẩn hóa/không chặn chéo vai
  hiện tại-đích/không giải phóng khi đóng tài khoản (registry
  + đóng tài khoản slice sau), account ⇒ hàng genesis là nghĩa
  vụ bundle tạo tài khoản backfill chưa thiết kế, chặn trên
  chờ an toàn chưa chốt (chỉ sàn 259200), fingerprint mục sổ
  không so ở validator, cấm `SET CONSTRAINTS ... IMMEDIATE`
  rồi sửa sổ cùng giao dịch (kiểm validator chỉ xét khi
  trigger chạy), trần `generation` 1000000000 nháp, chi phí
  validator/khóa lớp 5 vị trí đầu/va unique chưa đo, chờ
  PostgreSQL 17 thật G1 dữ liệu giả — xem residual design note
  0012.
- Lưu trữ cloud 0013: A-B-A migration/operation thuộc sổ
  tầng gọi, quota binding không validator, thẩm quyền/
  serving/lifecycle/đóng băng ghi thuộc tầng gọi (guard chỉ
  đọc `spaces` ba điểm, trục provider không so hàng kết
  nối), lần chuyển treo không TTL chờ Smith, family/kind/
  fingerprint mục sổ không so ở validator, backfill space có
  trước 0013 chưa thiết kế, trần `generation` 1000000000
  nháp, chi phí validator/khóa lớp 5 chưa đo, chờ PostgreSQL
  17 thật G1 dữ liệu giả — xem residual design note 0013.
- Sổ giao thông báo 0014: enqueue/đủ điều kiện thật/fan-out/
  địa chỉ dispatch ngoài schema/A-B-A không sổ DB thuộc tầng
  gọi, unique đóng tài khoản chặt hơn domain + thứ tự
  undeleted + nguyên nhân `failed` chuyển két/chuyển cloud
  không lưu, INSERT con chỉ chặn ngoài cửa sổ genesis, tập
  thông báo/mẫu/provider D11 + ADR-0004 chờ Smith/G1,
  retention tombstone/metadata chờ data map G6, khóa con
  `UNIQUE NULLS NOT DISTINCT` thay PK nullable không biểu diễn
  được ở PostgreSQL 17 chờ Tech Lead xác nhận, chưa
  parse/EXPLAIN chờ PostgreSQL 17 thật G1 dữ liệu giả — xem
  residual design note 0014.
- Đóng tài khoản 0015: tính đầy đủ inventory kế hoạch + chủ
  space sở hữu lúc đóng, INSERT con giao dịch riêng trong cửa
  sổ đồng hồ sau confirm mở rộng được kế hoạch (validator chỉ
  giữ tập nhất quán nội bộ exact), trần `max_plan_items` chưa
  ratify + cửa sổ grant-bằng chứng/thẩm quyền Active-máy
  chính-không
  chuyển két active/hiệu ứng đúng một lần + khử trùng
  A-B-A/registry liên hệ không giải phóng/lỗi generic +
  rate-limit thuộc tầng gọi, thứ tự chuẩn kế hoạch không lưu,
  không index worker job nền, backfill genesis + purge hàng
  đóng chưa thiết kế, trần `generation` 1000000000 nháp, chi
  phí validator/khóa lớp 5 vị trí đầu chưa đo, chờ PostgreSQL
  17 thật G1 dữ liệu giả — xem residual design note 0015.
- Sao lưu két 0016: thẩm quyền/grant-khẳng định 300/chính
  sách hiện hành sàn retention-trần theo dõi-TTL pin thuộc
  tầng gọi (DB chỉ biên cần trần ratify hoàn tất 5/theo dõi
  6/pin 2592000), đích UUID mờ không FK không chứng minh
  ciphertext/format thật ở đích, hiệu ứng đúng một lần +
  khử trùng A-B-A/lỗi generic + rate-limit thuộc tầng gọi,
  guard con không phân biệt bundle gốc với giao dịch con
  riêng trong cửa sổ đồng hồ sau complete commit (giao dịch
  riêng vẫn mở rộng được tập prune xuống sàn complete 2:
  UPDATE complete cũ nhất kế tiếp + INSERT dấu mang
  operation đầu sổ, không tăng generation và không sinh bản
  ghi ledger/hiệu ứng/audit: bản chờ prune mất quyền khôi
  phục và nghĩa vụ xóa ở đích phát sinh không audit; tầng
  gọi không trình ghi con ngoài bundle, như residual 0015),
  dấu prune insert-only tích lũy vô hạn purge chờ
  quyết định, không index worker job sao lưu/dọn, backfill
  genesis chưa thiết kế, trần `generation` 1000000000 nháp,
  chi phí
  validator/khóa lớp 5 sau kết nối cloud chưa đo, chờ
  PostgreSQL 17 thật G1 dữ liệu giả — xem residual design
  note 0016.
- Vòng đời space 0017: thẩm quyền/ảnh chụp chủ-thành viên-
  thiết bị chính/grant 300/bằng chứng 900/readiness-copy thật/
  quota-closure-cloud-membership-config bundle/hiệu ứng đúng
  một lần thuộc tầng gọi, khử trùng A-B-A sổ tầng gọi validator
  chỉ đòi mục sổ tồn tại không so family/kind/fingerprint/kết
  cục, provider hoàn tất không bằng chứng tổng, đồng bộ hàng
  rào giả/phình generation rate-limit bundle nguyên tử tầng
  gọi, cấm `SET CONSTRAINTS ... IMMEDIATE` rồi sửa sổ/`spaces`
  cùng giao dịch, backfill/purge/index worker/chi phí khóa
  chưa đo, trần `generation` 1000000000 nháp, điểm chờ Smith
  fail-closed chủ cũ không thành viên/khóa bảo mật đóng
  chuyển/epoch hết hạn-gia hạn/hạn gia hạn sau commit/nhiều
  chờ nguồn/audit xóa nguồn sau đã xóa — xem residual design
  note 0017.
- Vé truy cập 0018: mint PoP/phá hủy + định dạng/ký vé chờ
  ADR G1/G2, `fence_state_version` không bảng sở hữu chỉ đối
  chiếu bốn trục fence `spaces`, thẩm quyền ảnh chụp vòng
  đời/lease/item không FK, fanout nhiều tài khoản + giao
  dịch con riêng trong cửa sổ đồng hồ, proxy abort/served
  thật, dấu/served/charge/refs giữ vĩnh viễn retention-xóa
  hợp pháp chưa chốt, backfill genesis lười, đóng tài khoản
  fanout dấu thuộc bundle tầng gọi, không sổ thao tác vé
  refs thay thế, hai giới hạn dựng lại domain, trần
  generation nháp, chi phí validator/khóa lớp 5 cuối chưa
  đo, chờ PostgreSQL 17 thật G1 dữ liệu giả — xem residual
  design note 0018.
- Ánh xạ các aggregate còn lại (danh tính tạo tài khoản/đặt
  chỗ danh tính) —
  xem bảng ánh xạ trong các design note.
- Thuật toán digest và vật liệu mật mã — chờ G2. Digest trong
  schema là `bytea` mờ, tên cột không gợi thuật toán; slice
  0002, 0003, 0004, 0005, 0006, 0007, 0008, 0009, 0010, 0011,
  0012, 0013, 0014, 0015, 0016 và 0017 không có cột digest nào;
  0018 có digest `bytea` mờ 32 byte khác 0 phiên bản suy ra 1.

Không áp dụng các file migration này vào bất kỳ môi trường nào
có dữ liệu thật. Khi G1 có DB thật, việc áp dụng đầu tiên phải
diễn ra trên môi trường dùng-một-lần kèm kiểm thử tích hợp, và
kết quả mới là bằng chứng — không phải checker tĩnh.
