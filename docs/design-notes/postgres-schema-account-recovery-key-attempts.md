# Design note: PostgreSQL schema giới hạn lần thử khóa khôi phục (slice 0021)

- **Issue/Epic:** DuetVault backend persistence, slice giới hạn
  lần thử khóa khôi phục (`recovery_key_attempts`, residual
  §16#26)
- **Tác giả:** Dev (phần schema recovery key attempts)
- **Người duyệt:** Tech Lead (đã chốt slice 0021
  `recovery_key_attempts`, không BLOCK; quyết CTO:
  0019 không sửa để thêm bảng/grant (ngoại lệ 25/12/2026 tại backend/db/README.md), slice sau 0019 tự mang ACL/grant bảng mình +
  bump inventory state theo mẫu append-after-grants); Reviewer /
  Security Bug Hunter / Tester duyệt tiếp trong vòng vai
- **Trạng thái:** Nháp
- **Liên quan:** design note slice 0001
  (`postgres-schema-foundation.md`, giao thức CAS/giao
  dịch/thứ tự khóa và quy ước schema dùng lại; bảng
  `accounts` và `app.guard_fail` là tiền điều kiện), slice
  0018 (mẫu genesis lười + trục `last_mutation_*` DB-only +
  validator deferred từng snapshot), slice 0019
  (`postgres-schema-roles-grants.md`, ma trận grant và
  default privileges mà slice này nối tiếp), slice 0020
  (`postgres-schema-account-lock.md`, mẫu append-after-grants
  đầu tiên: preflight tự mang + ACL cuối file + checker ma
  trận grant; đầu khóa đứng trước đầu này trong lớp 5, xem
  RK-B5), design note runner
  (`postgres-migration-runner.md`, executor/state), domain
  `recovery_key_attempts`
  (`AccountRecoveryKeyAttemptsRecord`, sáu mục đích đóng, hai
  kết cục đóng, hằng `RECOVERY_KEY_*` của `cto_policy`: TTL
  120 giây, lịch cooldown 0/900/3600/14400/43200/86400, decay
  2592000 giây), quyết định CTO mục 4/16#26

> **Giới hạn bằng chứng.** Đây là nháp thiết kế kèm một file
> SQL nháp
> (`backend/db/migrations/0021_account_recovery_key_attempts.sql`).
> Chưa áp dụng vào bất kỳ cơ sở dữ liệu nào, SQL chưa được
> PostgreSQL parse hay áp dụng trong phần này, và tài liệu
> này **không phải bằng chứng G0/G1**, không tick gate nào,
> không nâng AC, không khóa crypto. Mọi khẳng định "DB bảo
> đảm X" dưới đây nghĩa là "schema nháp được viết để bảo
> đảm X khi được áp dụng đúng sau slice 0020", chưa được
> chứng minh trên PostgreSQL 17 thật. Dữ liệu trong mọi ví
> dụ là giả.

## Vấn đề

Domain `recovery_key_attempts` đã chốt aggregate giới hạn
lần thử trình khóa khôi phục cấp tài khoản: một bộ đếm sai
liên tiếp dùng chung mọi mục đích, lịch cooldown 1–4 không
chờ / 5→900 / 6→3600 / 7→14400 / 8→43200 / từ 9→86400 giây
nạp lại mỗi sai tiếp, reset khi thành công, khi xoay khóa
`version + 1` (đi được trong cooldown) hoặc decay 30 ngày
không sai xét tại thời điểm kết cục trước khi đếm, tối đa
một lần thử đang bay TTL 120 giây nửa mở, hết TTL chưa kết
cục tính một sai fail-closed tại mốc hết TTL không đếm đôi
khi quan sát lặp, genesis lười duy nhất mỗi tài khoản. Nhưng
bản ghi chưa có nơi lưu: chưa hàng đầu sổ nào giữ chuỗi sai/
cooldown/lần đang bay/lần cuối/CAS, chưa namespace nào khử
trùng lặp vĩnh viễn `attempt_id` và định danh xoay (kể cả
chéo hai không gian, A-B-A), và chưa guard nào bắt bảy
chuyển gộp của domain hay bất biến `rehydrate`. Slice này
ánh xạ đúng aggregate đó, không hơn: mười hai trục record
lưu đúng một lần, cộng hai trục DB-only `last_mutation_*`
gọi tên chuyển gộp đã tạo hàng (trục này không thuộc domain
record/API), không cột `created_at`/`updated_at`, không cột
secret/plaintext/digest/password/token/PII/session/payload/
content (checker quét từ cấm + mảnh identifier trên code đã
strip comment/string và unquote identifier, allowlist duy
nhất họ identifier `recovery_key_*` sau khi strip tiền tố
đó; khóa khôi phục và vật liệu suy ra từ khóa không bao giờ
chạm bảng này — domain chỉ nhận kết cục đóng đúng/sai từ
tầng gọi).

Slice này là slice **append-after-grants thứ hai** theo mẫu
0020 chốt: 0019 không sửa để thêm bảng/grant (ngoại lệ 25/12/2026 tại backend/db/README.md), không sửa để thêm bảng mới; slice
tự mang (1) preflight fail-closed khẳng định session/role
exact, đúng 21 hàng state gồm hàng của chính nó (inventory
bump 20→21 ở 0021), tiền điều kiện `accounts` + `guard_fail`
thuộc owner và không object trùng tên có sẵn, không khẳng
định lại inventory 46 bảng của 0019 hay ma trận grant của
nó; (2) khối ACL cuối file thu hồi PUBLIC trên object của
mình và cấp đúng privilege guard đã gác cho app, worker
không gì; (3) checker cập nhật cùng review
(inventory/hash/marker RK-B1..B7/fixture + ma trận
grant/revoke parse exact), runner discovery/test bump theo
chuỗi mới, runner chỉ sửa comment 20→21, hằng
`STATE_INVENTORY_ASSERT_SQL` không chạm. Drift
inventory/grant của 0001–0020 sau khi các slice đó đã chạy
không được khẳng định lại ở đây — nó dựa chuỗi migration đã
review, state assert của executor và vận hành, ghi rõ ở
Residual.

Ứng viên bị loại ở vòng này: endpoint/kiểm khóa thật/mint
khẳng định đã xác minh/audit/outbox/thông báo khóa tạm là
tầng gọi/G1 (cơ chế kiểm khóa/crypto/KDF/entropy là G2);
backfill đầu sổ cho tài khoản cũ bị loại fail-closed (xem
genesis lười); họ sổ thao tác tài khoản chung không bịa
taxonomy ở đây — namespace ref của chính aggregate là nguồn
khử trùng lặp, sổ thao tác chung là nghĩa vụ tầng gọi như
các slice trước.

## Đề xuất

### Phạm vi slice

Hai bảng mới trong schema `app`, **không ALTER nào** (không
chạm bảng slice 0001–0020), một file SQL thuần PostgreSQL
17, `BEGIN … COMMIT`, chạy chỉ sau bootstrap 0000 +
0001–0020 trong session executor đã pin (migrator
`SET ROLE duetvault_owner`, `search_path=''`, advisory
lock, `session_replication_role='origin'`):

| Đối tượng | Vai trò trong slice |
| --- | --- |
| `account_recovery_key_attempts` | Một hàng mỗi tài khoản, trải phẳng mười hai trục `AccountRecoveryKeyAttemptsRecord` đúng thứ tự record (`account_id` PK FK tới `accounts`, `recovery_key_version` 1..1000000000, `consecutive_failures` 0..4294967295, `last_failure_at`/`cooldown_until`, ba trục lần đang bay `in_flight_attempt_id`/`in_flight_purpose` đóng 6/`in_flight_begun_at`, hai trục lần cuối `last_attempt_id`/`last_attempt_outcome` đóng 2, `last_event_at`, `generation` 1..1000000000, mọi mốc giây nguyên, không `created_at`/`updated_at`) cộng hai trục DB-only `last_mutation_kind` đóng 5 (`attempt_begun`/`attempt_expired`/`outcome_succeeded`/`outcome_failed`/`key_rotated`) + `last_mutation_id`, bắt buộc khi `generation > 1`, null đúng genesis. |
| `account_recovery_key_attempt_refs` | Append-only, một hàng mỗi lần thử được admission và mỗi lần xoay đã áp, một namespace UUID thô chung cho cả hai kind: PK (`account_id`, `identifier`), FK đầu sổ, `identifier_kind` đóng `attempt`/`rotation`, `purpose` đóng 6 chỉ cho attempt (rotation null), `recovery_key_version`, `resulting_generation` 2..1000000000, `recorded_at` giây nguyên. Không update/delete/purge. |

Genesis lười theo mẫu 0018: INSERT trực tiếp hàng rỗng khi
tài khoản lần đầu trình khóa khôi phục — `generation = 1`,
`consecutive_failures = 0`, mọi trục lần thử/mutation null,
`recovery_key_version` là phiên bản hiện hành bất kỳ trong
trần, `last_event_at` trong cửa sổ đồng hồ DB
[đồng hồ − 300 giây, đồng hồ + 60 giây], hàng `accounts` đọc
`FOR SHARE` chỉ đòi hiện diện, **không so
`accounts.created_at`**, không bundle tạo tài khoản, không
mục sổ thao tác. Không mặc định nào trong DB, không trigger
tự tạo hàng, không backfill: tầng gọi truyền tường minh mọi
trục. **Vắng hàng ≠ chuỗi 0**: tài khoản chưa có hàng đầu là
unknown fail-closed, tầng gọi phải hạn chế đường trình khóa
tới khi bundle genesis lười tạo hàng; guard genesis (cửa sổ
đồng hồ + hình rỗng exact) làm backfill lén bằng mốc cũ
không thể.

### Dựng lại trục domain từ cột

| Trục domain | Nguồn |
| --- | --- |
| Mười hai trục record | cột cùng tên trên `account_recovery_key_attempts`, đúng thứ tự record |
| Chuyển gộp đã tạo hàng | `last_mutation_kind`/`last_mutation_id` DB-only; null đúng genesis |
| Khử trùng lặp attempt/xoay + phân loại retry cũ | hàng `account_recovery_key_attempt_refs` theo (`account_id`, `identifier`) thô, một namespace hai kind |
| Admission đang bay còn hạn | trục `in_flight_*` + `in_flight_begun_at + 120` là mốc hết TTL nửa mở, suy exact không lưu cột thứ hai |

Không trục nào lưu hai lần: mốc hết TTL, `retry_after` và
lịch cooldown suy exact từ trục đã lưu; hàng ref là dấu vết
namespace, không phải trục record thứ hai.

### Trục đóng và ma trận CHECK

Enum đóng khớp domain, không literal `Unknown` nào: mục
đích 6 (`enroll_device`, `promote_primary`,
`reauthentication`, `email_change_lost_old`,
`rotate_recovery_key`, `verify_check`), kết cục 2
(`succeeded`, `failed`), kind mutation 5, kind ref 2. Mọi
CHECK ma trận null-safe dạng `((...) IS TRUE)` — disjunction
phải đúng, không chỉ "không sai" — gương `rehydrate`:

- Nil UUID bị chặn mọi trục định danh; mọi mốc giây nguyên;
  hiệu epoch exact, không cộng interval nên không lệch
  timezone/DST.
- Chuỗi sai: `consecutive_failures = 0` khi và chỉ khi
  `last_failure_at`/`cooldown_until` null; dương thì cả hai
  có mặt, `cooldown_until − last_failure_at` đúng lịch
  1–4:0, 5:900, 6:3600, 7:14400, 8:43200, ≥9:86400,
  `last_failure_at ≤ last_event_at`, lần cuối là `failed`.
- Lần đang bay all-or-none, `in_flight_begun_at =
  last_event_at` exact, không trước `last_failure_at`/
  `cooldown_until` (admission không cấp trong cooldown),
  định danh khác lần cuối; lần cuối all-or-none.
- Ma trận mutation hai chiều theo kind: null = đúng hình
  genesis rỗng `generation = 1`; `attempt_begun` gọi tên
  đúng lần đang bay; `attempt_expired`/`outcome_*` gọi tên
  đúng lần cuối với kết cục của nó (`outcome_failed` thêm
  chuỗi dương và `last_failure_at = last_event_at`,
  `outcome_succeeded` chuỗi 0); `key_rotated` định danh khác
  lần cuối, chuỗi 0, không lần đang bay. Mọi hình
  không-genesis `generation > 1` — `generation = 1` khi và
  chỉ khi genesis.
- Sàn generation `rehydrate`: chuỗi dương n đòi
  `generation ≥ n + 2`; chuỗi 0 đang bay + lần cuối
  `failed` ≥ 3 — sàn dưới vì một mutation từ genesis chỉ
  tạo lần đang bay hoặc xoay, và 3 đạt được bằng đường gộp
  begin-after-expire decay muộn lần đầu (`create`
  generation 1 → `begin_attempt(F)` tại `t0` generation 2
  → `begin_attempt(A)` tại `t0 + 120 + 2592000` đếm lần
  sai hết TTL của `F` tại `t0 + 120`, decay ngay chuỗi vừa
  đếm về 0 rồi admission `A` trong cùng mutation
  generation 3, lần cuối `(F, failed)`); chuỗi 0 đang bay
  + lần cuối `succeeded` ≥ 4 vì lần cuối thành công cần
  admission của chính nó + mutation ghi kết cục riêng
  (đường đó xóa lần đang bay) rồi admission hiện tại mới
  (1 + 3 mutation), không đường gộp nào tạo cả hai trong
  một mutation; chỉ lần đang bay ≥ 2; chỉ lần cuối ≥ 3.
- Trần: version/generation 1..1000000000, failures
  0..4294967295 (trần `u32` domain), ref
  `resulting_generation` 2..1000000000.

### Unique trọng tài

PK đầu sổ trọng tài một hàng/tài khoản. PK (`account_id`,
`identifier`) trên refs là namespace khử trùng lặp vĩnh
viễn **một không gian UUID thô cho cả attempt và rotation**:
thử lại exact lần cuối tầng gọi nhận diện từ đầu sổ không
ghi; A-B-A va PK kể cả chéo kind (attempt_id cũ trình làm
định danh xoay hay ngược lại), tầng gọi đọc hàng ref đã lưu
để phân loại already-applied (exact) hay conflict (khác
kind/mục đích/version/generation/mốc) trong transaction
mới, không ghi đè. Không index nào ngoài PK: tra cứu
validator/guard đều theo khóa PK, không quét deadline nào
cần index riêng (quan sát hết TTL là mutation tầng gọi khi
trình khóa/xoay, không scheduler quét bảng này).

### Quy ước dùng lại

UUID tầng gọi sinh (server CSPRNG, không nhận từ client —
nghĩa vụ tầng gọi), nil UUID bị chặn; `bigint` cho
version/generation/failures theo trần trên (domain `u64`
cực đại không biểu diễn được ở đây — tầng gọi cách ly bản
ghi cực đại, không ghi đè cùng generation); `timestamptz`
giây nguyên mọi mốc; text + CHECK cho tập đóng; FK
`ON DELETE RESTRICT ON UPDATE NO ACTION`; lỗi guard một mã
generic `app.guard_fail`, vi phạm unique/FK/CHECK là lỗi
PostgreSQL phân biệt tầng gọi map generic + redact.

## Guard trong DB (RK-B1..RK-B7)

### RK-B1 — Genesis lười fail-closed

Chỉ INSERT đúng hình genesis rỗng mô tả ở Phạm vi, cửa sổ
đồng hồ DB là một trong hai điểm duy nhất của slice
(genesis + update đầu sổ). Genesis không đòi hàng ref. Vắng
hàng là unknown, không suy chuỗi 0 ở bất kỳ đâu trong slice.

### RK-B2 — CAS bảy chuyển gộp đóng, cấm DELETE đầu sổ

Update: generation +1 đúng một bước, tài khoản bất biến,
version bất biến trừ xoay +1, `last_event_at` không lùi +
cửa sổ đồng hồ. Đúng một trong bảy nhánh, gương exact các
lần gọi domain có mutate (mọi từ chối thuần/idempotent/
already-recorded không ghi, không chạm update). Ký hiệu:
`F` lần đang bay cũ (begun `b`, hết TTL `e = b + 120`),
`L` lần cuối cũ, `t` mốc sự kiện mới, chuỗi cũ `f` với
`last_failure_at`/`cooldown_until` của nó; decay tại mốc
`x` nghĩa `f > 0` và `x − last_failure_at ≥ 2592000` thì
chuỗi về 0 trước khi xét tiếp:

1. **Begin tươi, không F:** admission `A` mới tại `t`
   (`A ≠ L`, `A ≠` mutation đã ghi), chuỗi giữ exact qua
   cooldown hoặc decay tại `t` về 0, chỉ admission khi
   chuỗi sau decay là 0 hoặc `t ≥ cooldown_until` cũ; lần
   cuối giữ nguyên, mutation `attempt_begun/A`.
2. **Begin sau expire F:** `t ≥ e`; lần sai hết TTL đếm tại
   `e` với decay xét tại `e` trước khi đếm, rồi decay xét
   tại `t` sau khi đếm có thể đưa chuỗi vừa đếm về 0; lần
   cuối thành `(F, failed)`; admission `A` mới (`A ≠ F`,
   `A ≠ L`) chỉ khi chuỗi kết quả 0 hoặc `t` đạt cooldown
   kết quả; mutation `attempt_begun/A`.
3. **Outcome succeeded F còn hạn:** `t < e`, chuỗi reset 0,
   lần cuối `(F, succeeded)`, mutation
   `outcome_succeeded/F`. Decay tại `t` không đổi kết quả
   ghi (chỉ đổi audit phía tầng gọi).
4. **Outcome failed F còn hạn:** `t < e`, decay tại `t`
   trước khi đếm, chuỗi +1, `last_failure_at = t`,
   cooldown theo lịch exact, lần cuối `(F, failed)`,
   mutation `outcome_failed/F`.
5. **Expire-only:** `t ≥ e`, đếm lần sai hết TTL như nhánh
   2 (decay tại `e` rồi tại `t`) nhưng không admission —
   hình kết quả của quan sát hết TTL kèm từ chối cooldown/
   xung đột định danh hay kết cục trình muộn; lần cuối
   `(F, failed)`, mutation `attempt_expired/F`.
6. **Rotation không F:** version +1, chuỗi reset 0 qua mọi
   cooldown, lần cuối giữ nguyên, định danh xoay `R ≠ L` và
   `≠` mutation đã ghi, mutation `key_rotated/R`.
7. **Rotation sau expire F:** `t ≥ e`, version +1, chuỗi
   reset 0, lần cuối `(F, failed)`, `R ≠ F` và `R ≠ L`,
   mutation `key_rotated/R`.

Đếm một lần sai tại trần chuỗi 4294967295 (sau decay tại
mốc đếm) là lỗi tràn domain và không khớp nhánh đếm nào
(2/4/5); riêng rotation nhánh 7 đi qua trần được vì nó
reset thay vì đếm — tràn bộ đếm không khóa vĩnh viễn đường
xoay, đúng ngoại lệ domain. Định danh cũ hơn lần cuối/
mutation đã ghi do namespace ref + validator đóng (RK-B3/
RK-B6): hàng ref cũ dưới định danh trình lại có
`resulting_generation` nhỏ hơn generation snapshot mới nên
không thỏa đòi exact, insert mới va PK.

### RK-B3 — Namespace ref append-only

Insert hàng ref chỉ exact với snapshot đầu sổ nó ghi, đọc
đầu `FOR SHARE`: ref attempt chỉ khi đầu
`last_mutation = (attempt_begun, identifier)` và khớp mục
đích/version/generation/mốc begun của lần đang bay; ref
rotation chỉ khi đầu `last_mutation = (key_rotated,
identifier)` và khớp version mới/generation/mốc sự kiện,
chuỗi 0, không lần đang bay. Update/delete cấm tuyệt đối,
không purge: namespace vĩnh viễn. Thứ tự ghi trong bundle:
đầu sổ trước, hàng ref ngay sau — guard ref đọc đầu đã cập
nhật của chính transaction.

### RK-B4 — CHECK gương rehydrate

Ma trận/trần/sàn ở mục Trục đóng và ma trận CHECK: CHECK
giữ mọi hàng đã commit trong hình `rehydrate` chấp nhận,
guard RK-B2 giữ chuyển giữa các hình exact, validator
RK-B6 giữ dấu vết ref. Ba lớp cùng gương trạng thái đã
commit; lịch sử chuyển không quét lại ở validator.

### RK-B5 — Giao thức ghi và thứ tự khóa

Đầu sổ ledger các lớp trước khóa+ghi theo thứ tự lớp trước
aggregate nguồn lớp 5. Trong lớp 5, thứ tự là theo pha,
không xen kẽ theo tài khoản: trước hết mọi đầu khóa tài
khoản theo `account_id` tăng dần, mỗi đầu kèm ngay
operation/history của nó; chỉ khi pha đầu khóa xong mới
tới mọi đầu recovery theo `account_id` tăng dần, mỗi đầu
kèm ngay hàng ref của nó; rồi hàng đổi email, cloud, space
và phần còn lại lớp 5 theo thứ tự đã lập; audit/outbox/mục
sổ thao tác chỉ sau lớp 5. Bundle nhiều tài khoản không
khóa theo cặp (khóa + recovery) của từng tài khoản rồi mới
sang tài khoản kế — hai pha đầu sổ tách hẳn để mọi bundle
cùng một thứ tự toàn cục. Pha đầu recovery đứng ngay sau pha
đầu khóa vì khóa tài khoản quyết hạn chế phần còn lại của
bundle đọc và lần trình khóa được xét theo hạn chế đó,
trong khi chuyển
đổi email/cloud/space phía sau có thể tiêu thụ khẳng định
đã xác minh khóa cùng bundle ghi — khóa email/space trước
rồi đầu recovery sau sẽ đảo với bundle trình khóa khóa đầu
trước hàng tiêu thụ sau và deadlock. Đây là mở rộng thứ tự
AL-B5 của 0020; không bundle cũ nào chạm bảng mới nên không
đảo với đường ghi đã lập. Guard chỉ dựa thứ tự này cho hàng
của mình: đầu guard chỉ đọc hiện diện `accounts` lúc
genesis, guard ref chỉ đọc đầu của mình `FOR SHARE`, không
guard nào đọc trạng thái khóa/tài khoản/vật liệu khóa.

### RK-B6 — Validator deferred tại commit

Constraint trigger deferred trên cả hai bảng. Mỗi snapshot
đầu sổ xếp hàng có mutation: đòi hàng ref exact của lần
đang bay (định danh/mục đích/version/generation/mốc begun)
khi snapshot mang lần đang bay, hàng ref rotation exact
(định danh/version/generation/mốc sự kiện) khi snapshot là
`key_rotated`, hàng ref attempt của lần cuối đã ghi, và với
snapshot expire/outcome hàng ref attempt đó exact thêm
version + `resulting_generation = generation − 1` (lần thử
đó là lần đang bay của mutation ngay trước). Snapshot
genesis bỏ qua. Xét từng snapshot xếp hàng, không chỉ đầu
hiện tại, giữ begin/rotation trung gian bị bỏ hàng ref
không commit lén sau mutation sau trong cùng transaction.
Mỗi hàng ref xếp hàng: đòi ref không đi trước đầu hiện tại
về `resulting_generation`/version/`recorded_at`. Cấm ép
trigger immediate (`SET CONSTRAINTS`) rồi mutate tiếp trong
cùng transaction — bundle xét lúc trigger chạy, mutate sau
chỉ xét lại ở lần ghi kế vào một trong hai bảng.

### RK-B7 — Quy ước slice, preflight và ACL append-after-grants

Preflight DO một block fail-closed một thông điệp generic:
session migrator/owner exact, không DB template/`postgres`,
UTF8, `session_replication_role` origin, `search_path`
rỗng ở session và pin exact bốn role (không hàng
per-database/all-roles, không `pg_parameter_acl` cho bốn
role/PUBLIC), thuộc tính role + membership duy nhất như
0019, schema `app`/`migration` thuộc owner, state thuộc
owner và đúng 21 hàng version:name gồm
`21:0021_account_recovery_key_attempts.sql` (checksum là
việc plan của executor), tiền điều kiện `accounts`/
`guard_fail` (không SECURITY DEFINER) thuộc owner, không
bảng/function recovery có sẵn; không khẳng định inventory
46 bảng hay ma trận grant 0019. ACL cuối file: REVOKE ALL
khỏi PUBLIC trên hai bảng + ba function (restate default
privileges 0019 tường minh), GRANT app
SELECT/INSERT/UPDATE đầu sổ, SELECT/INSERT refs; worker
không gì (trạng thái lần thử là metadata bảo mật tài khoản
worker không đọc); function guard/validator chạy trigger
không cần EXECUTE grant; không DELETE/TRUNCATE/REFERENCES/
TRIGGER/MAINTAIN/CREATE/GRANT OPTION. Checker: inventory
cột/constraint/function/trigger exact (không index),
hash đóng băng mọi object gồm DO preflight và từng câu
grant/revoke theo vị trí, marker RK-B1..B7 + bound
120/2592000/900/3600/14400/43200/86400/1000000000/
4294967295/cửa sổ đồng hồ đếm exact, marker ngữ nghĩa đếm
exact cho các nhóm validator đòi ref từng snapshot (cổng
đòi + predicate exact lần đang bay/rotation/lần cuối +
ref xếp hàng không đi trước đầu), guard ref pin exact
attempt/rotation, PK refs composite (`account_id`,
`identifier`), distinctness (CHECK lần đang bay/lần cuối/
mutation + từng nhánh guard) và sàn generation exact
(chuỗi dương n + 2, đang bay + lần cuối `failed` sàn 3,
`succeeded` sàn 4) để fixture các nhóm đó đỏ vì marker
ngữ nghĩa chứ không chỉ vì hash — checker tự khẳng định
điều đó cho các fixture được liệt kê — ma trận grant/revoke
parse exact, từ cấm + mảnh identifier allowlist
`recovery_key_*`, fixture đột biến từng nhánh/guard/
validator/preflight/ACL.

## Nghĩa vụ tầng gọi

- Genesis lười ghi đầu sổ cùng transaction với lần trình
  khóa đầu tiên ở version hiện hành; tài khoản không đầu sổ
  = unknown/hạn chế, không suy chuỗi 0, không backfill lén.
- Dựng aggregate bằng `rehydrate` từ đầu sổ trong
  transaction, đối chiếu `account_id` kỳ vọng, CAS
  generation khi ghi; kết cục `Rejected` kèm hiệu ứng quan
  sát hết TTL vẫn phải ghi đầu + hiệu ứng cùng transaction,
  không rollback mất lần sai fail-closed.
- Mỗi mutation đã áp ghi đầu trước, hàng ref ngay sau (begin/
  rotation), cùng transaction với hiệu ứng audit → thông
  báo → outbox; bất kỳ hiệu ứng nào fail rollback toàn
  bundle. Outcome/expire không ghi ref mới — ref của lần thử
  đã ghi lúc admission.
- Một admission = đúng một lần kiểm khóa trên đúng vật liệu
  trình bày của lần thử đó; không mint khẳng định đã xác
  minh nếu chưa admission + ghi `Succeeded` cho đúng lần
  thử đó trong cùng giao dịch với thao tác tiêu thụ;
  `attempt_id`/định danh xoay server sinh CSPRNG, không nhận
  từ client, idempotency-key client nếu có bind đúng một
  lần trình; exact-retry không ghi, A-B-A phân loại từ hàng
  ref đã lưu.
- `retry_after` chỉ hiển thị cho phiên đã xác thực của
  chính tài khoản; map mọi lỗi DB (guard generic, unique/
  FK/CHECK) ra `recovery_key.not_available` generic, redact
  constraint/SQLSTATE/detail/định danh khỏi response và log.
- Kiểm khóa đúng/sai, crypto/KDF/entropy, người nhận thông
  báo khóa tạm, họ sổ thao tác/audit/outbox nối dây: tầng
  gọi/G1/G2, slice này không bịa taxonomy.

## Bảo mật và riêng tư

Đầu sổ + refs là metadata bảo mật tài khoản: version khóa,
chuỗi sai/cooldown, mục đích trình, mốc thời gian, định
danh lần thử/xoay. Không khóa/plaintext/digest/email/
credential/token/session/nội dung két/PII. Credential app
đọc được cả hai bảng (residual kiến trúc credential tập
trung như 0019); worker không đọc được gì của slice. Chuỗi
sai/cooldown là oracle trạng thái khóa — không ra API ngoài
mã generic, `retry_after` chỉ phiên đã xác thực của chính
tài khoản. Hàng ref giữ vĩnh viễn theo namespace khử trùng
lặp, chỉ trục đóng + mốc/generation, không nội dung. RLS
vẫn hoãn theo quyết 0019, điều kiện mở lại không đổi.

## Phương án khác

- **Sửa 0019/0020 thêm bảng/grant:** bị loại — các slice đã
  chốt bất biến, append-after-grants là mẫu cho mọi slice
  sau.
- **Chỉ đầu sổ, không bảng ref:** lần cuối trên đầu đủ
  exact-retry gần nhất nhưng A-B-A (kể cả chéo attempt/xoay)
  không khử được vĩnh viễn — residual domain giao đúng việc
  này cho DB.
- **Hai namespace ref tách attempt/rotation:** bị loại —
  UUID thô tái dùng chéo hai không gian sẽ cho hai entry
  audit khác kind chung một UUID, domain cấm tường minh.
- **Không trục `last_mutation_*`, suy chuyển từ hình đầu:**
  hình đầu sau expire-only và sau outcome-failed/decay có
  thể trùng nhau, validator không đòi được ref exact từng
  snapshot; trục DB-only theo mẫu 0018 gọi tên chuyển gộp
  không nhân trục record.
- **Backfill đầu chuỗi 0 cho tài khoản cũ trong
  migration:** bị loại fail-closed — suy chuỗi 0 cho tài
  khoản chưa từng có bản ghi phá quyết genesis lười;
  genesis tại lần trình đầu tiên là đường đã chốt.
- **Grant worker đọc đầu sổ:** bị loại — quan sát hết TTL
  là mutation tầng app lúc trình khóa/xoay, worker không
  cần metadata lần thử.

## Ánh xạ còn lại → phần sau

Endpoint + kiểm khóa thật + mint khẳng định + audit/outbox/
thông báo nối dây + hiển thị `retry_after`: G1 tầng gọi.
Cơ chế kiểm khóa/crypto/KDF/entropy: G2. Áp PostgreSQL 17
thật + kiểm chứng catalog preflight/ACL: lượt G1 disposable
như các slice trước, không tuyên bố ở đây.

## Kế hoạch chia việc

Dev slice này: SQL + checker + runner/test bump + README +
design note + cập nhật CTO §16#26 + doc-comment lib.rs.
Reviewer/Security/Tester duyệt vòng vai trước merge; Dot
không chồng phần này.

## Kiểm thử

- `python3 backend/db/check_static.py`: suite 0021
  inventory/hash/marker RK-B1..B7/ma trận grant + fixture
  đột biến (genesis/backfill, bảy nhánh decay/expire/
  cooldown lệch/xoay, bỏ ref, ref sai mục đích/version/mốc,
  A-B-A chéo kind, ACL worker/delete/update/grant-option,
  preflight 20/22, cột secret/`updated_at`, ALTER, comment/
  reformat chấp nhận, dollar-quote/apostrophe dùng chung).
- `python3 -m unittest backend.db.test_migration_runner`:
  discovery thật 0001–0021 liên tục.
- `cargo test --workspace`, `cargo fmt --check`, clippy:
  doc-comment lib.rs không đổi logic.
- Secret scan diff.
- Chưa áp PostgreSQL thật trong phần này; không tuyên bố
  parser-verified.

## Residual

- Chưa parse/áp PostgreSQL 17 thật: cú pháp catalog
  preflight (`pg_auth_members` inherit/set option,
  `aclexplode`, `pg_db_role_setting`, `pg_parameter_acl`),
  constraint trigger deferred hai bảng, ACL materialize sau
  REVOKE/GRANT chờ lượt G1 xác minh, cấm nới assert để cho
  qua.
- Preflight 0021 không khẳng định lại inventory 46 bảng hay
  ma trận grant 0019/0020: drift bởi role đặc quyền sau các
  slice đó nằm ngoài slice, chặn bằng vận hành (credential
  migrator offline/`NOLOGIN` giữa đợt, state assert
  executor, audit). Slice append-after-grants sau này theo
  cùng mẫu, bump số hàng state của chính nó.
- Tài khoản vắng đầu sổ: unknown fail-closed tới genesis
  lười tại lần trình đầu tiên; tầng gọi phải hạn chế, không
  suy chuỗi 0.
- Generation/version trần 1000000000 ở DB so `u64` domain:
  bản ghi cực đại cách ly phía tầng gọi.
- Endpoint/kiểm khóa/mint khẳng định/audit/outbox/thông
  báo thật, crypto G2: residual §16#26 còn lại, không tick
  gate/nâng AC/khóa crypto.
