# Design note: PostgreSQL schema kind audit + thông báo (slice 0025)

- **Issue/Epic:** DuetVault backend persistence, đóng độ trễ
  persistence của sổ nhật ký tài khoản (slice 0004) và sổ
  thông báo (slice 0014) sau domain
- **Tác giả:** Dev (phần schema audit/notification kinds)
- **Người duyệt:** Tech Lead (đã chốt slice 0025 theo verdict
  NARROW; quyết CTO: 0004/0014/0019 bất biến, slice sau 0019
  tự mang preflight + bump inventory state theo mẫu
  append-after-grants); Reviewer / Security Bug Hunter /
  Tester duyệt tiếp trong vòng vai
- **Trạng thái:** Nháp
- **Liên quan:** design note slice 0004
  (`postgres-schema-account-audit-log.md`, sổ audit 34 kind
  tiền nhiệm), slice 0014
  (`postgres-schema-notification-delivery.md`, sổ thông báo
  tiền nhiệm), slice 0019 (`postgres-schema-roles-grants.md`,
  ma trận grant đứng nguyên), slice 0020/0021/0022 (literal
  lý do/thẩm quyền khóa, mục đích khóa khôi phục, mục đích
  OTP tái dùng nguyên văn), slice 0023/0024 (mẫu
  append-after-grants thứ tư/năm), design note runner
  (`postgres-migration-runner.md`, executor/state), domain
  `account_audit_log` (union 46 kind), `notification_delivery`
  (ba họ thông báo mới + subkind promote), `account_lock`,
  `recovery_key_attempts`, `otp_passkey_defence`,
  `vault_backup`, `vault_transfer`

> **Giới hạn bằng chứng.** Đây là nháp thiết kế kèm một file
> SQL nháp
> (`backend/db/migrations/0025_audit_notification_kinds.sql`).
> Chưa áp dụng vào bất kỳ cơ sở dữ liệu nào, SQL chưa được
> PostgreSQL 17 thật parse hay áp dụng trong phần này, và tài
> liệu này **không phải bằng chứng G0/G1**, không tick gate
> nào, không nâng AC, không khóa crypto. Mọi khẳng định "DB
> bảo đảm X" dưới đây nghĩa là "schema nháp được viết để bảo
> đảm X khi được áp dụng đúng sau slice 0024", chưa được
> chứng minh trên PostgreSQL 17 thật. Dữ liệu trong mọi ví dụ
> là giả. Fixture PG17 (`tools/db/test_pg17.py`) đã bump
> `LAST_MIGRATION` 22→25 kèm assert ledger/catalog exact vì
> fixture tụt sau chuỗi 0023–0025; lượt chạy PG17 thật của
> fixture mới vẫn là residual (máy Dev không có Docker).

## Vấn đề

Domain sổ audit đã có **46 kind** (genesis cộng union chín
enum kind nguồn), nhưng slice 0004 chỉ đóng **34 kind**: 12
kind thiếu là `restore_failed`, hai kind promote chuyển két
(`transfer_promote_initiated`/`transfer_promote_effectuated`),
ba kind khóa khôi phục, hai kind OTP và bốn kind khóa tài
khoản, trên bốn nguồn mới (`recovery_key_attempt`,
`recovery_key_rotation`, `otp_attempt`, `account_lock`).
Payload đóng của các kind mới (mục đích, số đếm, cờ hết TTL,
phiên bản khóa, lý do/thẩm quyền khóa) cũng chưa có cột ở
mục audit lẫn fingerprint thao tác cuối trên đầu sổ, nên
append các kind đó không ghi được xuống DB mà không mất trục
đối chiếu thử lại exact. Sổ thông báo slice 0014 tương tự
thiếu ba họ nhân chứng (khóa tạm khóa khôi phục, đốt
challenge OTP, pha khóa tài khoản) và subkind
`promote_initiated` của họ chuyển két. Slice này đóng đúng
độ trễ đó, không hơn: không kind pending-device, không họ
người nhận cũ H4, không trục nguyên nhân fail chuyển két,
không endpoint/fan-out.

## Quyết định

### Hình dạng append-after-grants ALTER (preflight + pin catalog)

Slice chạy sau 0001–0024 trong session executor đã pin
(migrator `SET ROLE` owner, `search_path=''`, advisory lock,
`session_replication_role='origin'`), là slice
append-after-grants thứ sáu và slice `ALTER` đầu tiên của
chuỗi. 0004/0014/0019 bất biến: không sửa file của chúng,
không khẳng định lại inventory/ma trận grant 0019. Preflight
fail-closed: session/role/membership/`search_path` exact,
đúng **25 hàng state** `1:0001_foundation.sql` …
`25:0025_audit_notification_kinds.sql` gồm hàng của chính nó
(executor chèn cùng transaction trước khi gửi file), schema
`app`/`migration` + bảng state thuộc owner, và **catalog
tiền trạng exact của bốn bảng đích**
(`account_audit_logs`, `account_audit_log_entries`,
`notification_deliveries`,
`notification_delivery_undeleted_refs`): cột theo tên/kiểu/
nullability đúng thứ tự vị trí, không default/identity/
generated ở cột đích nào, constraint theo tên/loại/cờ
validated, index và trigger theo tên (trigger kèm function,
không trigger tắt), index dedupe theo đúng danh sách cột cũ
ở dạng unique `NULLS NOT DISTINCT` không predicate/expression,
không RLS/policy, không quyền `PUBLIC` trên bảng đích hay
function thay thế, và bốn function thay thế theo owner/thuộc
tính/`md5(prosrc)` thân đóng băng. Cột/constraint/index/
trigger/thân function trồng trên bảng đích fail tại
preflight thay vì được nhận nuôi hay nới lặng lẽ. Drift
ngoài bốn bảng đích sau khi các slice trước chạy không khẳng
định lại ở đây: nó dựa trên chuỗi đã duyệt, assert state của
executor và vận hành. Chạy tay chuỗi không hợp lệ: thiếu
state executor thì file fail preflight có chủ đích.

### AN-B1: trục payload audit (mục + fingerprint đầu sổ)

Mười một cột nullable trên mục (`recovery_purpose`,
`recovery_consecutive_failures`, `recovery_attempt_expired`,
`recovery_previous_consecutive_failures`,
`recovery_key_version`, `otp_purpose`,
`otp_suppressed_burns`, `otp_attempt_expired`,
`otp_previous_failed_attempts`, `account_lock_reason`,
`account_lock_authority`) và mười một cột gương
`last_operation_*` trên đầu sổ. Mỗi trục có mặt đúng ở kind
của nó và vắng ở mọi kind khác, ở purge và ở hàng cũ (ma
trận iff trục phụ mở rộng trên cả mục lẫn fingerprint).
Tập đóng tái dùng literal slice 0020–0022 nguyên văn: mục
đích khóa khôi phục sáu giá trị, mục đích OTP năm giá trị,
lý do khóa ba giá trị, thẩm quyền khóa ba giá trị. Biên khả
thi: số sai khóa khôi phục và số sai trước `1..4294967295`,
phiên bản khóa sau xoay `2..1000000000`, số đốt OTP bị nén
`0..4294967295`, số sai OTP trước `1..4`. Không cột
secret/mã OTP/email/IP/thiết bị/challenge nào; định danh
nguồn vẫn là trục khử trùng lặp duy nhất.

### AN-B2: ma trận actor/chủ thể exact theo domain

Ma trận mục mở rộng là văn bản đóng băng 0004 chèn thêm
nhánh mới: `restore_failed` actor tài khoản mang thiết bị,
chủ thể snapshot; promote initiated actor tài khoản mang
thiết bị, promote effectuated hệ thống, chủ thể chuyển két;
trình khóa khôi phục (sai không hết TTL/thành công sau sai)
actor tài khoản có hoặc không thiết bị, dạng hết TTL chỉ hệ
thống, xoay khóa actor tài khoản mang thiết bị xoay trên
nguồn xoay tách rời; trình OTP actor tài khoản **không**
thiết bị duy nhất, đốt hết TTL chỉ hệ thống; khóa tài khoản
actor exact theo lớp thẩm quyền (thiết bị tin cậy mang thiết
bị, cặp phòng thủ/khóa khôi phục không thiết bị), khởi tạo
mở từ cặp phòng thủ không khả thi, effectuate chỉ hệ thống;
mọi kind khóa khôi phục/OTP/khóa tài khoản chủ thể `none`.
Ma trận thao tác cuối trên đầu sổ giữ dạng pin trục thiết bị
thô như 0004 (ma trận đầy đủ chứng minh trên hàng mục mà
fingerprint phải khớp exact), với danh sách ngoại lệ không
thiết bị mở rộng đúng các dạng actor tài khoản mới không
mang thiết bị và nhánh có thiết bị loại các dạng cấm thiết
bị (OTP, khóa thẩm quyền cặp phòng thủ/khóa khôi phục).

### AN-B3: trục payload thông báo

Bốn cột nullable trên `notification_deliveries`:
`kind_recovery_consecutive_failures` đúng `{5, 9}` ở họ
khóa tạm khóa khôi phục, `kind_otp_purpose` +
`kind_otp_suppressed_burns` (`0..4294967295`) ở họ đốt
challenge OTP, `kind_account_lock_phase` bốn pha
(`locked`/`unlock_initiated`/`unlock_cancelled`/
`unlock_effectuated`) ở họ khóa tài khoản — **không lý do
khóa** trong payload thông báo. Mỗi trục có mặt đúng họ của
nó và vắng ở mọi họ khác; ba họ mới ngữ cảnh tài khoản,
người nhận pin đúng tài khoản ngữ cảnh, chỉ push/email.
Subkind `promote_initiated` vào họ chuyển két với trục cặp
thiết bị giữ nguyên; không subkind promote effectuated.

### AN-B4: index dedupe tạo lại

`uq_notification_deliveries_dedupe` drop và tạo lại trong
cùng transaction với bốn trục payload mới **trong** khóa
enqueue, `NULLS NOT DISTINCT`, nên fan-out phát lại của họ
mới va chạm trên đúng trục payload + người nhận kể cả sau
purge tombstone. Trục ngữ cảnh vẫn ngoài khóa; không upsert.

### AN-B5: giao thức ALTER trong một transaction

Cột thêm nullable, **không default, không backfill**: hàng
cũ giữ mọi trục mới null, đúng điều ma trận mở rộng đòi ở
mọi kind/họ cũ, nên không hàng cũ nào fail validation và
không hàng nào bị ghi lại. Mười lăm constraint thay thế/mới
thêm `NOT VALID` dưới tên `_0025` khi bản gốc còn đứng, mười
bản gốc drop, cả mười lăm `VALIDATE` trên hàng hiện có, rồi
`RENAME` về tên canonical: không trạng thái commit nào mang
constraint chưa validate hay tên `_0025`, và khóa
access-exclusive của thêm cột giữ tới commit nên writer đồng
thời không thấy trạng thái constraint trung gian. Năm
constraint giá trị/biên là mới hẳn, không bản gốc để drop.

### AN-B6: bốn function thay thế

Ba function guard/validator 0004 và guard giao hàng 0014
`CREATE OR REPLACE`: mỗi thân là tiền nhiệm đóng băng chèn
thêm đúng trục payload (đối chiếu bundle trước trên đầu sổ,
khớp mục và fingerprint validator trên mười một trục audit,
bất biến trục genesis trên bốn trục thông báo), mọi dòng
khác giữ nguyên nên không guard nào bị nới và không bảng mới
nào bị đọc. Trigger 0004/0014 đứng nguyên và chạy thân mới;
guard bảng con và validator thông báo không thay vì tập
nghĩa vụ undeleted không đổi. `PUBLIC` revoke lại trên từng
function; **không grant mới** trên bảng hay function nào,
ACL 0019 đứng nguyên.

### AN-B7: quy ước slice + checker

Tập text đóng + CHECK, lỗi guard generic duy nhất, không
default, không cột secret/nội dung, không lý do khóa trong
payload thông báo. Checker tĩnh có inventory/hash/marker/
fixture riêng cho 0025 cộng whitelist `ALTER` exact (thêm cột
nullable kiểu đóng, `ADD CONSTRAINT NOT VALID` tên `_0025`,
`DROP`/`VALIDATE`/`RENAME CONSTRAINT`, một `DROP INDEX` cạnh
index dedupe tạo lại, bốn `CREATE OR REPLACE FUNCTION` với
`PUBLIC` revoke lại và không grant): mọi dạng `ALTER`/`DROP`/
replace khác bị reject ở file này và mọi file khác. Fixture
đột biến gồm từng literal kind/nguồn/mục đích/lý do/thẩm
quyền/pha/subkind, biên số, giao thức constraint, cột
`NOT NULL`/`DEFAULT`, backfill, dedupe, grant mới, preflight
và đối chiếu guard; fixture bị reject phải đỏ ở
marker/bound/inventory/matrix thật, không chỉ hash.

## Residual / ngoài phạm vi

- Áp dụng PostgreSQL 17 thật của chuỗi 0000–0025 (fixture đã
  bump 22→25, chưa chạy lại trên máy Dev không Docker), gồm
  parse PL/pgSQL thân thay thế, `VALIDATE` trên dữ liệu cũ
  thật và hành vi khóa access-exclusive dưới tải.
- Nối endpoint/fan-out thật: mint khẳng định audit, khử trùng
  lặp vĩnh viễn, pin người nhận và đủ điều kiện tại claim là
  phía tầng gọi; tính chân thật của kết cục nguồn không do
  schema chứng minh.
- Kind pending-device, họ người nhận cũ H4, trục nguyên nhân
  fail chuyển két: ngoài phạm vi, chờ quyết riêng.
- Không tick gate, không nâng AC, không khóa crypto; dữ liệu
  giả trong mọi ví dụ.
