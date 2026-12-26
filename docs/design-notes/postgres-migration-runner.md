# Design note: PostgreSQL migration runner (discovery, plan, verify)

> Cập nhật kiểm chứng: [fixture chạy PostgreSQL 17 thật](../verification/pg17-disposable-apply.md). Các giới hạn/chú thích ban đầu bên dưới mô tả thời điểm viết slice; executor đã có từ 25/12/2026, xem mục [Executor](#executor); không ký gate.

- **Issue/Epic:** DuetVault backend persistence, chạy migration có kiểm soát
- **Tác giả:** Dev (phần migration runner)
- **Người duyệt:** Tech Lead (đã duyệt thu hẹp phạm vi phần này);
  Reviewer / Security Bug Hunter / Tester duyệt tiếp trong vòng vai
- **Trạng thái:** Nháp
- **Liên quan:** các design note slice 0001–0019,
  `backend/db/bootstrap/0000_roles.sql`,
  `backend/db/migrations/0001_*.sql` … `0019_grants.sql`,
  `backend/db/migration_runner.py`,
  `backend/db/test_migration_runner.py`

> **Giới hạn bằng chứng.** Phần này là logic thuần Python stdlib kèm
> test bằng thư mục tạm. Nó **không kết nối DB, không mở socket,
> không có driver, không nhận credential**, chưa chạy trên
> PostgreSQL thật, và **không phải bằng chứng G0/G1**, không tick
> gate nào. Mọi khẳng định "executor phải làm X" dưới đây là hợp
> đồng cho phần executor ở G1, chưa được chứng minh trên DB thật.
> Checker tĩnh (`backend/db/check_static.py`) vẫn chỉ đọc text SQL,
> không parse bằng parser PostgreSQL và không áp dụng gì lên DB.

## Phạm vi

Phần runner gốc tạo `backend/db/migration_runner.py`,
`backend/db/test_migration_runner.py` và note này. Phần state/ACL
tiếp theo sửa đúng tám file: `bootstrap/0000_roles.sql`,
`migrations/0019_grants.sql`, `check_static.py`,
`migration_runner.py`, `test_migration_runner.py`,
`backend/db/README.md` và hai design note runner + roles/grants.
Không đụng migration 0001–0018, không migration mới, không
Cargo/workspace hay gate docs, không executor/driver/credential.

Runner ở phần này chỉ có hai lệnh: `plan` (mặc định) và `verify`
đối chiếu applied-state JSON do operator xuất. **Không có lệnh
`apply`**, kể cả apply giả. Không có force, skip, baseline, repair
hay down ở bất kỳ đâu: mọi không nhất quán đều fail-closed với lỗi
riêng phân biệt được, không sinh plan.

## Discovery: một thư mục, không đệ quy, dãy liên tục từ 0001

`discover_migrations(dir)` chỉ đọc đúng thư mục được chỉ định
(mặc định `migrations/` cạnh file runner), không đệ quy:

- Tên file phải khớp `^([0-9]{4})_([a-z0-9]+(?:_[a-z0-9]+)*)\.sql$`.
  File `.sql` không khớp, file không phải `.sql`, thư mục con và
  mọi entry lạ đều fail; thư mục migrations chỉ chứa migration.
- Symlink — file hay chính thư mục được chỉ định — đều fail. File
  được mở bằng `O_NOFOLLOW | O_NONBLOCK` khi nền tảng hỗ trợ và
  kiểm tra `fstat` là regular file, để một symlink/FIFO tráo vào
  giữa lúc liệt kê và lúc đọc không lọt qua và không treo runner
  ở `open`. Entry FIFO/device/thư mục con đều fail.
- **Residual đã chọn (F5): symlink ở thành phần cha** của đường
  dẫn thư mục (`link/migrations` với `link` là symlink) **không**
  bị chặn. Lý do: đường dẫn do operator tự cấp, phần này chỉ
  plan/verify không thực thi, mọi file tìm thấy qua đó vẫn bị
  kiểm envelope + checksum đầy đủ, và chặn symlink cha sẽ phá
  đường dẫn hợp lệ phổ biến (ví dụ `/tmp` trên macOS là symlink).
  Đổi lại executor G1 bắt buộc resolve + pin thư mục (đường dẫn
  tuyệt đối đã resolve, tốt nhất `openat` theo dir fd) trước khi
  apply, và residual này phải được xét lại ở phần executor.
- Đường dẫn người dùng cấp **không bao giờ bị echo** vào thông
  điệp lỗi (kể cả qua `str(OSError)` chứa filename): lỗi IO chỉ
  mang errno/strerror, để một DSN gõ nhầm vào `--migrations-dir`
  hay `--applied-json` không rơi vào stderr/log.
- Version `0000` fail riêng (`zero_version`): đó là bootstrap,
  không bao giờ là migration (xem mục bootstrap). Version trùng,
  thiếu `0001` đầu dãy và gap giữa dãy là ba lỗi riêng
  (`duplicate_version`, `missing_first_version`, `version_gap`).
- Thứ tự là numeric theo version. Dãy hợp lệ hiện tại là
  0001–0019 liên tục, test discovery thật khẳng định đúng dãy đó.

## Envelope từng file và checksum nguyên byte

`validate_file_bytes(name, bytes)` kiểm tra vỏ file rồi trả
SHA-256 của **raw bytes, không chuẩn hoá gì cả**: đổi một byte,
kể cả trong comment, là đổi checksum; đổi tên file giữ nguyên
checksum nhưng thành drift tên ở bước plan.

- Không rỗng, không quá trần 2 MiB (file lớn nhất hiện tại dưới
  200 KiB nên còn hơn 11 lần headroom; trần cũng là bound bộ nhớ
  lexer — xem residual), UTF-8 strict, không BOM, không CR (LF
  only), không NUL và **không C0 control nào khác ngoài tab**
  (kể cả trong string/comment), kết thúc bằng `\n`. Form feed là
  whitespace với PostgreSQL và vertical tab cũng vậy từ PG17, nên
  `\fEND;`/`\vCOMMIT;` là transaction control thật với server mà
  anchor chỉ bỏ qua space/tab sẽ không thấy; cấm cả dải C0 đóng
  lớp bypass này thay vì đuổi từng cách viết whitespace.
- Đúng một dòng `BEGIN;` và đúng một dòng `COMMIT;` **ở code cấp
  cao nhất**; `COMMIT;` là dòng không rỗng cuối cùng, `BEGIN;`
  đứng trước nó. Dòng `BEGIN;`/`COMMIT;` nằm trong thân
  dollar-quoted hay trong block comment (kể cả comment lồng nhau)
  **không được đếm** — envelope chỉ tính code thật.
- Cấm từ `ROLLBACK` ở bất cứ đâu trong file, cấm psql
  meta-command ở đầu dòng và **mọi backslash ở code cấp cao nhất**
  ngoài string/comment/dollar-body (`SELECT 1; \! id` giữa dòng
  cũng bị cấm; `'\x...'` trong string của file thật vẫn qua), và
  cấm mọi transaction-control khác ở cấp file, **mọi cách viết**:
  `END;`/`ABORT;`/`BEGIN WORK;`/`COMMIT WORK;`/
  `COMMIT AND CHAIN;`/`BEGIN READ ONLY;`, dạng nằm giữa dòng sau
  dấu `;`, dạng có block-comment đứng trước (`/*x*/ COMMIT;`),
  dạng tách dấu `;` xuống dòng sau (`END\n;`, `ABORT\n;`, keyword
  đứng riêng một dòng), và `START TRANSACTION` ở **mọi vị trí**
  trong code cấp cao nhất (kể cả giữa dòng, tách dòng
  `START\nTRANSACTION`, sau block comment). **Two-phase commit
  cũng bị cấm mọi cách viết** ở code cấp cao nhất lẫn trong thân
  dollar-quoted: `PREPARE TRANSACTION`, `COMMIT PREPARED`,
  `ROLLBACK PREPARED` (kể cả tách dòng/comment chen giữa; riêng
  `ROLLBACK PREPARED` chạm luật cấm từ `ROLLBACK` trước).
  `PREPARE <tên> AS ...` (prepared statement thường) không phải
  2PC nên vẫn được phép. Dollar-quote không đóng ở EOF bị reject
  (`unterminated_dollar_quote`), cũng như block comment/string
  không đóng.
- Cấm statement phá trạng thái session của executor từ trong
  file, ở code cấp cao nhất lẫn thân dollar-quoted (comment/
  string đã mask nên nhắc trong comment vẫn qua — 0019 nhắc
  `SET ROLE` trong comment): `SET ROLE` (kể cả `SESSION`/`LOCAL`),
  `SET SESSION AUTHORIZATION`, `RESET ALL`/`RESET ROLE`/
  `RESET SESSION AUTHORIZATION`, `DISCARD ALL` (thả cả advisory
  lock) và mọi `COPY` (fail-closed, kể cả cột tên `copy`;
  `COPY ... FROM STDIN`/`TO PROGRAM` là dạng nguy hiểm chính).
  Riêng `pg_advisory_unlock`/`pg_advisory_unlock_all` bị quét
  trên **text thô** kể cả comment/string/quoted identifier
  (`"pg_advisory_unlock_all"()`), vì quoted identifier và dynamic
  SQL sẽ giấu được lời gọi khỏi bản mask, và khóa lock là hằng số
  đã công bố nên file tự thả lock của runner được nếu không cấm.
- Identifier chứa `$` (`a$$`, `a$fn$`) là **một identifier** với
  PostgreSQL, không phải dollar-quote mở: lexer chỉ mở
  dollar-quote khi ký tự ngay trước không phải ký tự identifier
  (`[A-Za-z0-9_$]` + chữ Unicode/dấu tổ hợp), cả ở cấp file lẫn
  khi mask thân dollar-quoted. Mở sai pha ở đó sẽ cặp với
  delimiter thật phía sau và mask các statement ở giữa — kể cả
  `END;`/`COMMIT;` — thành thân text. Tag dollar-quote theo luật
  identifier Unicode (`$é$...$é$` là string thật), không chỉ
  ASCII.
- Ngoại lệ có chủ đích trong thân dollar-quoted (`$$ … $$`):
  `BEGIN`/`END;` là cấu trúc block plpgsql, được phép (mọi slice
  0001–0018 đều có dạng này) và không đếm vào envelope; ngược lại
  `COMMIT`/`ABORT`, two-phase commit và statement phá session
  (`SET ROLE`/`RESET ALL`/`COPY`/…) trong thân vẫn bị cấm mọi
  cách viết, vì DO block commit được transaction thật và đổi
  được role của session. `END` đứng riêng một dòng ở code cấp
  cao nhất là kết thúc `CASE` trong `CHECK` constraint của file
  thật nên được phép — dạng tách `END\n;` vẫn bị bắt vì sau
  `END` chỉ có `;`.
- Cách làm: một lexer một lượt phân loại từng ký tự (code / thân
  dollar-quote / comment-string đã mask), nên `$$` trong
  comment/string không mở dollar-quote, keyword trong
  comment/string không bị tính là transaction control, và comment
  không giấu được keyword đứng sau nó. Đây vẫn là heuristic vỏ
  file, **không phải SQL parser**: một số dạng hợp lệ bị reject
  fail-closed (cột tên `commit`/`abort`/`copy` đứng ở vị trí bị
  quét, `END;` kết thúc `CASE` ở đầu dòng, từ `ROLLBACK` hay tên
  `pg_advisory_unlock_all` trong comment, meta-command trong
  comment, C0 control trong string), `SAVEPOINT`/`RELEASE`/
  `SET TRANSACTION` chưa bị cấm ở envelope, và **dynamic SQL**
  dựng từ string (`EXECUTE 'SET ROLE ...'`, trừ
  `pg_advisory_unlock*` đã quét text thô) không bị bắt đáng tin
  cậy. Checker tĩnh vẫn là nơi thẩm quyền về nội dung file;
  runner chỉ giữ vỏ transaction. Nội dung migration là code đã
  review, không phải input không tin cậy.

Mỗi vi phạm là một loại lỗi riêng (`bom_not_allowed`,
`carriage_return_not_allowed`, `control_character_not_allowed`,
`begin_count`, `commit_count`, `commit_not_last`,
`rollback_forbidden`, `end_statement_forbidden`,
`two_phase_commit_forbidden`, `forbidden_session_statement`,
`psql_meta_command_forbidden`, …) để operator biết chính xác
file sai ở đâu mà không cần mở SQL.

## Plan: applied phải là prefix exact, drift là dừng

`plan_migrations(files, applied)` đòi applied state là đúng prefix
`1..k` của dãy file, theo thứ tự, khớp **cả tên lẫn SHA-256** từng
version. Phần còn lại là pending; applied hết thì pending rỗng.
Từng dạng drift là lỗi riêng và không có plan nào được sinh ra:

| Drift | Lỗi |
| --- | --- |
| Checksum file đã apply bị đổi | `checksum_drift` |
| File đã apply bị xoá khỏi repo | `missing_applied_file` |
| Tên đã apply không khớp file cùng version (đổi tên/file lạ) | `applied_name_mismatch` |
| Applied không phải prefix (gap, không bắt đầu 1, sai thứ tự) | `applied_not_prefix` |
| Applied trùng version | `duplicate_applied_migration` |
| Schema `app` có mà bảng trạng thái không có | `baseline_forbidden` |
| Hàng applied có mà bảng trạng thái/schema `app` không có | `inconsistent_state` |
| Bảng trạng thái có + schema `app` có + applied rỗng | `inconsistent_state` |
| Schema `migration` có mà bảng trạng thái không có (hoặc ngược lại) | `inconsistent_state` |
| Inventory state lệch exact (owner/ACL/cột/constraint/default/object thừa/side-effect) | `inconsistent_state` (assert của executor, trước plan) |

Các dòng cuối mã hoá cấm baseline vào plan logic: executor đọc ba
sự kiện catalog riêng (`migration_schema_exists`,
`state_table_exists`, `app_schema_exists`) **dưới advisory lock**,
chạy `STATE_INVENTORY_ASSERT_SQL` trước khi đọc/tin bất kỳ hàng
state nào (mục dưới), rồi mới truyền hàng + ba sự kiện vào
`plan_migrations`. DB đã có `app` mà không có bảng trạng thái là DB
được dựng bằng đường khác; ghi hàng applied cho nó mà không chạy
migration (baseline/backfill) bị cấm tuyệt đối — đường đúng là DB
trống mới, không phải sửa hàng trạng thái. Bảng state và schema
`app` cùng có mà applied rỗng cũng là `inconsistent_state` (`app`
chỉ tồn tại sau khi 0001 commit kèm hàng state của nó; ledger
rỗng cạnh `app` là state bị trồng/bị cắt, không phải resume, cấm
repair/backfill): `applied_count` của `assert_no_baseline` phải là
số hàng thật đọc sau khi `STATE_INVENTORY_ASSERT_SQL` qua, cấm
placeholder `0` trước khi đọc hàng của bảng state đang tồn tại —
cổng pre-read chỉ được chạy khi bảng state vắng. Offline, hai sự kiện
bảng state/schema `app` có thể nằm trong JSON export (sự kiện
schema `migration` không mở rộng vào JSON); vắng mặt thì kiểm tra
baseline không chạy và plan JSON ghi rõ điều đó trong `warnings`.
Mọi sự kiện phải là `bool` thật hoặc vắng mặt: `0`/`1`,
`"false"`/`"true"` hay bất kỳ type nào khác bị reject fail-closed
(`invalid_applied_state`) ở cả `plan_migrations` lẫn
`assert_no_baseline`, không được lọt qua khe `is False`/`is True`
để bỏ qua kiểm tra baseline.

Plan **không phải bảo đảm**: nó tính từ file và một snapshot JSON
tại một thời điểm. Executor phải re-discover, re-validate và
re-plan dưới advisory lock trên DB sống trước khi apply bất cứ thứ
gì, và re-read/re-validate/checksum-compare từng file ngay trước
khi gửi để đóng khe TOCTOU giữa plan và apply.

## Bootstrap 0000 nằm ngoài runner

`bootstrap/0000_roles.sql` chạy một lần bởi admin cluster/DB trên
DB đích còn trống, trước 0001. Runner không bao giờ chạy nó, không
có credential admin, và 0000 không vào plan/state: discovery chỉ
nhìn `migrations/`, version 0000 trong đó bị reject, bảng trạng
thái chỉ ghi version ≥ 1. Role là object cấp cluster; runner không
được có quyền tạo role.

## Bảng trạng thái: inventory exact, executor-only

Hằng số `STATE_SCHEMA_DDL` là DDL đóng băng exact, không
`AUTHORIZATION`, không `ALTER OWNER`, không comment:

- `CREATE SCHEMA migration;` rồi `REVOKE ALL ON SCHEMA migration
  FROM PUBLIC;`
- `CREATE TABLE migration.applied_migrations` với đúng bốn cột
  theo thứ tự `version` integer, `name` text, `sha256` text,
  `applied_at` timestamptz, tất cả `NOT NULL`, default duy nhất
  `applied_at DEFAULT clock_timestamp()`, đúng bốn constraint
  `pk_applied_migrations` (PK `version`),
  `ck_applied_migrations_version` (`version >= 1`),
  `ck_applied_migrations_name` và `ck_applied_migrations_sha256`
  neo bằng `\A`/`\Z` của PostgreSQL (không dùng `^`/`$`: `$`
  khớp được trước newline cuối, sẽ lọt tên/checksum mang `\n`;
  phía Python cũng dùng `fullmatch` cho cùng lý do).
- `REVOKE ALL ON TABLE migration.applied_migrations FROM
  PUBLIC;` và **không grant** cho ai: không app, worker,
  migrator hay PUBLIC. Migrator chạm bảng chỉ qua
  `SET ROLE duetvault_owner` — vốn đã là owner-equivalent, nên
  grant trực tiếp chỉ nới thêm đường không cần thiết. Schema và
  bảng thuộc owner theo cấu tạo vì DDL chạy dưới `SET ROLE`
  đó với `search_path=''`.

Preflight 0019 nay kỳ vọng inventory đó một cách exact thay vì
reject nó: schema `migration` thuộc owner (owner sở hữu đúng
`app` + `migration`, ba role còn lại không sở hữu schema nào),
đúng một bảng `applied_migrations` (permanent, replica identity
mặc định, không RLS/force/partition/subclass), đúng một index
`pk_applied_migrations` (owner, valid/ready/live, primary +
unique, non-partial, `indrelid` là bảng state, là `conindid`
của PK), không relkind nào khác ngoài `r`/`i`, chỉ row type +
array type của bảng state (cộng TOAST của nó ở ngoại lệ owner),
đúng bốn cột/kiểu/nullability/collation
(`pg_catalog.default:d:true` cho text), không cột
dropped/generated/identity, `attacl` null mọi cột, đúng một
default `clock_timestamp()` theo deparse exact, đúng bốn
constraint validated/local/`coninhcount = 0` theo
`pg_get_constraintdef` exact gồm `\A`/`\Z`, không
trigger/rule/policy/inheritance/FK hai chiều/extended
statistics/publication chạm bảng/schema state (kể cả
`puballtables`), ACL schema/bảng/index/type không entry nào
ngoài grantee = grantor = owner (ACL null hợp lệ; `typacl`
null của row/array type là `PUBLIC USAGE` ngầm, bị chặn bởi
việc không có `USAGE` trên schema `migration`), không
`pg_default_acl` nào cho bốn role trước 0019, và đúng 19 hàng
`1:0001_foundation.sql` … `19:0019_grants.sql` theo
version:name — checksum không khẳng định lại trong 0019, đó là
việc plan của executor. Inventory/hash của schema `app`
(46 bảng/69 function/136 index/92 trigger/846 cột/618
constraint/452 RI trigger, năm hash định nghĩa) giữ nguyên,
không gộp state vào hash `app`. Carve-out drift ngoài `app`
nới exact thành `n.oid NOT IN (app_schema_oid,
migration_schema_oid)` ở năm scan, chỉ an toàn vì inventory +
ACL exact của cả hai schema đã chạy trước: object thừa trong
`migration` fail inventory, grant lạ trong `migration` fail
ACL, schema lạ khác vẫn nằm trong scan. Sau preflight, phần
grant không cấp gì trên `migration`, chỉ thêm hai
`ALTER DEFAULT PRIVILEGES FOR ROLE duetvault_owner IN SCHEMA
migration REVOKE ALL ON TABLES/SEQUENCES FROM PUBLIC`; hàm và
kiểu của cả hai schema do hai câu cấp toàn cục lo (0019: 22
statement, 7 default-privileges, 17 raise preflight);
không restate revoke schema/bảng state, không đổi
ma trận grant app/worker, không thu hồi `CREATE` trên database
của owner.

Quyền `CREATE` trên database đã chốt ở bootstrap 0000: admin
assert chưa có schema `app` lẫn `migration`, không grantee lạ trên
`datacl` của DB hiện tại (chỉ `PUBLIC`/`datdba`; grant
CONNECT/CREATE/TEMP cho role lạ fail-closed, không thu hồi hộ) và
schema `public` thuộc `pg_database_owner` không grantee lạ trong
`nspacl` (chỉ `pg_database_owner`/`PUBLIC`; USAGE/CREATE lạ cũng
fail, không thu hồi hộ), thu hồi ALL khỏi
PUBLIC, cấp `CONNECT` cho ba role login, rồi cấp `CREATE` cho
riêng `duetvault_owner` — không `CONNECT`/`TEMP`/grant option,
app/worker/migrator không `CREATE`/`TEMP`, tên DB lấy từ
`current_database()` qua `format %I` (ba `EXECUTE format` là
dynamic SQL duy nhất), không hardcode. Lý do: `CREATE SCHEMA
app` của 0001 và `CREATE SCHEMA migration` của executor đều
chạy dưới `SET ROLE duetvault_owner` với `INHERIT FALSE` nên
quyền phải thuộc owner, không thuộc session migrator; owner
`NOLOGIN` không kết nối trực tiếp được. `CREATE` trên database
không đủ để tạo extension (cần superuser/database-owner, owner
không bao giờ là `datdba`). Preflight 0019 khẳng định lại ACL
database exact: `datdba` là admin không thuộc bốn role, ba role
login mỗi đúng một `CONNECT` không grant option, owner đúng
một `CREATE` không grant option, distinct grantee = tổng entry
của bốn role = 4, không PUBLIC/unknown/`TEMP`/`CONNECT` cho
owner.

Thứ tự executor G1 tương lai (chưa code executor/apply/driver
ở phần này), thứ tự an toàn bắt buộc: kết nối
`duetvault_migrator` → session setup + `SET ROLE
duetvault_owner` + `search_path=''` + advisory lock → đọc ba sự
kiện catalog riêng `migration_schema_exists` /
`state_table_exists` / `app_schema_exists` (hợp đồng JSON offline
**không** mở rộng thêm sự kiện schema `migration`) → **assert
inventory trước khi tin hàng**: mỗi lần bảng state tồn tại —
lần đầu, resume applied rỗng/một phần/đủ 19, và sau reconnect/
kết cục COMMIT không biết — executor chạy hằng đóng băng
`STATE_INVENTORY_ASSERT_SQL` dưới lock **trước**
`STATE_READ_STATEMENT` và trước plan. Hằng đó là đúng IF
inventory state của 0019 (schema/bảng/index/row+array type,
owner, ACL chỉ owner, bốn cột/constraint/default exact, không
trigger/rule/policy/inheritance/FK/statistics/object thừa trong
schema `migration`) cộng assert kề của 0019 chạm state (owner
schema, publication theo bảng/schema/`puballtables`, TOAST
owner/ACL) và cấm side-effect của bootstrap (event
trigger/subscription); nó **không đọc hàng state** (count/tên/
checksum là việc của plan, 0019 assert lại 19 hàng version:name),
không INSERT/GRANT/REVOKE/DDL/credential, chỉ raise
`inconsistent_state`. Nhờ vậy bảng state giả đủ 19 hàng nhưng
owner lạ, hay trigger trồng/sửa hàng khi executor insert, fail
trước plan chứ không phải bỏ qua cả chuỗi rồi mới lộ ở 0019.
Lệch assert là dừng `inconsistent_state`, cấm repair/baseline/
backfill/drop-tạo-lại/sửa hàng hay object cho qua. Chỉ tạo state
khi `migration_schema_exists = False` **và**
`state_table_exists = False` **và** `app_schema_exists = False`
**và** applied rỗng, trong transaction riêng nguyên tử, rồi
chạy lại assert → re-read state → plan → apply 0001 với hàng
state cùng transaction, rồi từng file tiếp theo như mục bước
apply. Resume DB trống đã có state (state có, `app` chưa,
applied rỗng) đi tiếp không tạo lại, sau assert. `app` có mà
state vắng là `baseline_forbidden`; schema `migration` có mà
bảng vắng (hoặc ngược lại) là `inconsistent_state`, cấm tạo nốt
nửa còn thiếu. Cấm repair, baseline, backfill, force, skip, tạo
state sau 0019, đặt state trong `public`/`app`, và admin tạo sẵn
`app`/`migration` ở bootstrap.
Chạy tay 0001–0019 (ví dụ psql) không còn hợp lệ: thiếu state
thì 0019 fail preflight, đó là chủ đích. Checker cấm
`INSERT INTO migration` trong cả 0000 lẫn 0019; chỉ executor
insert hàng state bằng tham số.

## Session setup và advisory lock (hợp đồng executor)

`SESSION_SETUP_STATEMENTS` là dãy statement executor tương lai chạy
theo thứ tự trên **một** kết nối chuyên dụng (không qua pooler chế
độ transaction: advisory lock và `SET ROLE` là trạng thái session),
dừng ở lỗi đầu tiên (tương đương `ON_ERROR_STOP`). Trước mỗi file,
executor **chạy lại `SET ROLE` + các pin + các verify** (không lấy
lại lock đã giữ) vì một file có thể đổi trạng thái session, nên
`SET ROLE duetvault_owner` áp cho mọi file chứ không chỉ file đầu:

1. Verify `session_user = 'duetvault_migrator'` — sai session là
   dừng, không sửa hộ.
2. `SET ROLE duetvault_owner` cho mọi file; verify lại
   `session_user`/`current_user` exact.
3. Pin `search_path = ''` và `TimeZone = 'UTC'` cho session.
4. Verify `search_path`/`TimeZone` đã pin, và verify-only
   `client_encoding = 'UTF8'` cùng
   `session_replication_role = 'origin'`. Hai setting sau **chỉ
   verify, cấm SET**: session đến với encoding khác, hoặc
   replication role `replica` (tắt trigger âm thầm), là session sai;
   SET lại cho đúng sẽ che đúng drift mà kiểm tra sinh ra để bắt.
5. `pg_try_advisory_lock(2276133293282926388)` — fail là dừng ngay,
   **cấm chờ** (`pg_advisory_lock` bản chờ không xuất hiện). Runner
   thứ hai phải dừng cho operator nhìn, không xếp hàng rồi apply
   trên trạng thái đã plan từ trước lúc chờ.

Khóa được pin thành hằng số `ADVISORY_LOCK_KEY =
2276133293282926388`, suy từ 8 byte đầu của
SHA-256(`duetvault:migration-runner:v1`) đọc big-endian signed
64-bit; test tính lại phép suy và so với hằng số để một refactor
không đổi khóa âm thầm. Unlock tường minh bằng
`ADVISORY_UNLOCK_STATEMENT` (kiểm tra trả true) hoặc đóng session;
cả hai đều thả khóa.

Thứ tự vận hành đích: admin chạy bootstrap 0000 trên DB trống
(pg_hba/TLS/secret đã khóa trước, xem residual) → executor kết
nối bằng migrator → session setup + lấy lock → đọc ba sự kiện
catalog riêng, kiểm tra cấm baseline → bảng state có thì chạy
`STATE_INVENTORY_ASSERT_SQL` trước khi đọc hàng (resume gồm cả),
DB trống thật (cả ba sự kiện False, applied rỗng) thì tạo schema
trạng thái trong transaction riêng nguyên tử rồi assert lại,
schema có một phần là `inconsistent_state` dừng không repair →
re-read applied state dưới lock → plan → apply từng pending
theo bước dưới → verify → unlock/đóng session, rotate
credential migrator và đặt `NOLOGIN` giữa các đợt như runbook
roles/grants. Credential migrator chỉ nằm ở migration job
offline, không env runtime/pooler.

## Bước apply trừu tượng và tính nguyên tử

`build_apply_steps(migration)` trả bốn bước dữ liệu, không thực thi
gì: `begin` → `insert_state` → `send_migration_verbatim` →
`verify_state`.

- Runner tự mở transaction (`BEGIN;`), rồi INSERT hàng trạng thái
  bằng tham số `$1..$3` (version, name, sha256) **trong** transaction
  đó. Hàng chưa thấy được cho tới commit và biến mất khi rollback.
  `applied_at` lấy `clock_timestamp()` lúc insert, tức mốc bắt đầu
  apply trong transaction, không phải mốc commit.
- File được gửi **nguyên văn một simple-query message duy nhất**:
  không tách statement, không tham số hoá, không chuẩn hoá newline;
  bytes đã re-read/re-validate/checksum-compare dưới lock ngay
  trước khi gửi, decode UTF-8 strict, `client_encoding` đã verify
  UTF8 nên text gửi đi khớp bytes gốc. `BEGIN;` trong file khi đó
  là no-op mà PostgreSQL trả warning "there is already a transaction
  in progress"; `COMMIT;` trong file commit transaction của runner
  — hàng trạng thái và DDL của migration cùng commit, hoặc không
  cái nào. Executor phải quyết định chính sách warning/notice ở
  phần G1 (ít nhất ghi lại; warning lạ ngoài warning BEGIN no-op
  kỳ vọng nên là fail) vì driver khác nhau lộ notice khác nhau.
- Sau commit, `verify_state` đọc lại hàng theo version và đòi khớp
  exact version/name/sha256 trước khi sang file kế.
- Bất kỳ lỗi nào trước/trong file: executor `ROLLBACK` transaction
  runner (nếu còn mở), **dừng toàn bộ run**, không sang file sau,
  không tự retry. Các file đã commit trước đó giữ nguyên; lần chạy
  sau re-plan từ trạng thái thật.
- Mất kết nối lúc `COMMIT;` của file đang bay: kết cục **không
  biết**, cấm đoán. Executor kết nối lại, chạy session setup (try-
  lock fail nghĩa là session cũ có thể vẫn đang commit — dừng, chờ
  operator), đọc lại bảng trạng thái dưới lock và re-plan. Vì hàng
  trạng thái và DDL commit nguyên tử, có hàng khớp checksum là đã
  apply, không có hàng là chưa apply.

DDL không chạy được trong transaction bị cấm trong migration:
`CREATE/DROP INDEX CONCURRENTLY`, `REINDEX CONCURRENTLY`, `VACUUM`,
`CREATE DATABASE/TABLESPACE` và họ hàng — chúng hoặc fail trong
transaction block, hoặc phá tính nguyên tử hàng-trạng-thái-cùng-DDL.
Migration cần dạng đó phải là thiết kế riêng có review, không phải
nới runner.

Preflight grandfather G1 cũng là dữ liệu hợp đồng executor trong
runner, không phải lệnh CLI và không thực thi ở đây: hằng
`GRANDFATHER_PREFLIGHT_COUNT_SQL` (một SELECT read-only trả hai
count enroll/backup-restore grandfather-unsupported, không định
danh, predicate exact gồm trục cross-axis `NULL` canonical ở
`backend/db/README.md` + header `device_registry_bundle.rs`) cùng
evaluator thuần `evaluate_grandfather_preflight_counts` fail-closed
(count sai type/âm là `grandfather_preflight_invalid_count`, count
> 0 là `grandfather_preflight_nonempty` kèm hai số, cấm
backfill/repair/baseline); executor chỉ chạy khi applied prefix gồm
0032, trên pinned session dưới advisory lock sau
`STATE_INVENTORY_ASSERT_SQL` + plan, trước traffic
enroll/backup-promote thật đầu tiên và trước tuyên bố đóng
residual, lỗi/thiếu-thừa hàng/`NULL` count/> 0 đều dừng (> 0 là
quyết định Smith + slice provenance riêng), advisory lock không
loại trừ app writer nên chạy lại lúc mở G1 trước mọi device
traffic, guard 0032 nhằm ngăn quần thể lớn thêm (khẳng định
chưa chứng minh), và residual còn mở tới khi chứng minh trên
PostgreSQL 17 thật/quần thể thật + Dot cross-review — không tick
gate, không nâng AC.

## Executor

`backend/db/migration_executor.py` hiện thực hợp đồng ở trên. Các câu "tương
lai/chưa code" trong note này là lịch sử. Phần dưới chỉ ghi những gì hợp đồng
để ngỏ và đã phải chọn.

- **Đường kết nối:** `docker exec` vào container postgres, `psql` qua socket,
  user `duetvault_migrator`. Login này không có mật khẩu nên không có bí mật
  nào để giữ, và không có đường mạng. Executor không nhận host, DSN hay mật
  khẩu; biến `PG*` và mật khẩu Compose không được truyền cho tiến trình con.
  Người chạy phải có quyền Docker, vốn đã cao hơn quyền migrator.
- **`psql` thay driver:** `\bind` gửi tham số của câu INSERT/verify, `\gexec`
  gửi nguyên file thành một simple-query. Không thêm phụ thuộc.
- **ROLLBACK:** `ON_ERROR_STOP=1`; lỗi SQL làm `psql` thoát mã 3, đóng kết nối,
  và server bỏ transaction. Không gửi `ROLLBACK;` riêng. Mọi kiểu kết thúc khác
  là kết cục không biết: kết nối lại đúng một lần, lấy lock, assert, đọc sổ, báo
  kết quả rồi **dừng** (mã 7). Hợp đồng nói re-plan nhưng không nói có chạy tiếp
  không; chọn không.
- **Warning:** file phải sinh đúng một warning `25001` của `BEGIN;` lồng. Thiếu,
  thừa hay khác đều dừng run. File đã commit lúc đó, nên thông báo nói rõ như
  vậy. Notice chỉ ghi lại. Trước khi lấy lock, executor kiểm major 17,
  `client_min_messages = notice` và `lc_messages` tiếng Anh, vì `psql` in mức
  warning theo ngôn ngữ của server.
- **Timeout:** đặt trong session, không theo role (0019 khẳng định `setconfig`):
  `lock_timeout` 10 giây, `idle_in_transaction_session_timeout` 60 giây.
  `statement_timeout` để nguyên của server; giá trị vẫn chờ quyết định G1/G6.
- **Thư mục (F5):** resolve thành phần cha, mở bằng `O_NOFOLLOW`, `fchdir` vào
  descriptor đó; mọi lần liệt kê và đọc sau đều tương đối với nó.
- **Sau apply:** nhả lock rồi mở kết nối mới chỉ đọc để kiểm lại toàn bộ sổ.
- **Preflight grandfather:** chạy trong mọi lượt plan/apply khi sổ đã gồm 0032.
  Đếm khác 0 thì từ chối (mã 6), migration đã commit giữ nguyên. Việc này không
  thay lượt đếm lúc mở G1.
- **Thông báo lỗi:** chỉ in thông điệp của `P0001`, nhóm `42` và `00000`; mã
  khác có thể trích giá trị hàng nên chỉ in SQLSTATE. Không in `DETAIL`.

**Chưa làm được:** hợp đồng đòi đặt migrator `NOLOGIN` và xoay credential giữa
các đợt. Executor không có quyền admin nên không tự làm; Compose hiện để `LOGIN`
không mật khẩu. Sao lưu trước apply cũng là việc của người vận hành.

Kiểm chứng: `test_migration_executor.py` (session giả, từng đường từ chối) và
`tools/db/executor_checks.py` trên PostgreSQL 17 thật, chạy trong
`tools/db/test_pg17.py`. Không phải bằng chứng G1, không tick gate.

## CLI plan/verify và applied-state JSON

```text
migration_runner.py [plan|verify] [--migrations-dir DIR]
                    [--applied-json PATH]
```

- `plan` là mặc định; không có `--applied-json` thì applied được
  giả định rỗng và output ghi rõ giả định đó chưa được kiểm chứng.
  `verify` bắt buộc `--applied-json`.
- `--password`, `--dsn`, `--database-url`, arg lạ, lệnh `apply`/
  `down`/`--force` đều là usage error, **option lặp**
  (`--migrations-dir`/`--applied-json` cho hai lần) cũng là usage
  error thay vì lặng lẽ lấy giá trị cuối, và **giá trị rỗng**
  (`--applied-json=`/`--migrations-dir=`) là usage error chứ
  không rơi thành "không cấp option" hay thư mục hiện tại. Lỗi
  **không echo lại** giá trị arg bị từ chối, đường dẫn người dùng
  cấp (kể cả trong lỗi IO/symlink) **hay nội dung file
  applied-state JSON** (key lạ/trùng, tên/sha256/version sai đều
  chỉ báo loại lỗi, không kèm giá trị), để một DSN/password gõ
  nhầm hay nội dung file export không rơi vào stderr/log. Runner
  không đọc biến môi trường credential nào.
- File applied-state JSON chỉ nhận regular file, trần **1 MiB**
  (`MAX_APPLIED_JSON_BYTES`; export chỉ vài hàng, quá trần bị
  reject trước khi parse thành `invalid_applied_state`): symlink
  fail, FIFO/device fail bằng `O_NONBLOCK` + `fstat` chứ không
  treo ở `open`, còn `--applied-json` trỏ vào **thư mục** là lỗi
  IO (exit `4`, như file export không tồn tại) chứ không phải
  export sai dạng. Lone surrogate trong JSON (escape `\\ud800`
  hay ký tự thật) bị reject thành `invalid_applied_state`, không
  để lọt thành `UnicodeEncodeError` ở đầu ra.
- JSON export do operator xuất từ bảng trạng thái, ví dụ bằng
  `STATE_READ_STATEMENT`
  (`SELECT version, name, sha256, applied_at FROM
  migration.applied_migrations ORDER BY version;`) rồi đóng gói:
  hoặc list trần các hàng `{"version", "name", "sha256",
  "applied_at"?}`, hoặc object `{"applied_migrations": [...],
  "state_table_exists": bool, "app_schema_exists": bool}`. Key lạ,
  key trùng, sai type (kể cả `version: true`) đều bị reject, không
  ép kiểu. `applied_at` chỉ mang theo, không kiểm tra ngữ nghĩa,
  nhưng `"applied_at": null` tường minh bị reject (cột bảng trạng
  thái là `NOT NULL` nên null không phải giá trị export mang
  được; không biết thì bỏ key, giống sự kiện catalog null).
- `render_plan_json` deterministic (sort key, cùng input cho cùng
  bytes, test khẳng định chạy hai lần giống hệt), không chứa nội
  dung SQL, không chứa đường dẫn tuyệt đối, và ghi rõ
  `"guarantee": "none"` cùng cảnh báo plan không bảo đảm, apply
  phải re-validate dưới lock.
- Exit code phân biệt: `0` ok, `2` usage, `3` drift (kể cả
  baseline), `4` IO (thiếu thư mục/file export, `--applied-json`
  trỏ vào thư mục), `5` invalid (file migration sai envelope,
  JSON export sai dạng/quá trần 1 MiB/`applied_at` null).

## Residual

- **Executor/driver là việc G1**: chưa code executor/apply/driver
  ở phần này. Chọn driver hỗ trợ đồng thời insert tham số hoá và
  gửi một simple-query nguyên văn trên cùng session, chính sách
  warning/notice (kể cả warning `BEGIN` no-op kỳ vọng), timeout
  (`statement_timeout`/`lock_timeout`/`idle_in_transaction_session_timeout`
  chưa chốt giá trị), và kiểm thử trên PostgreSQL 17 thật dùng
  một lần: chuỗi bootstrap → tạo state → 0001…0019 phải qua,
  gồm resume sau khi tạo state/applied một phần/đủ 19 (assert
  inventory chạy lại trước khi đọc hàng mỗi lần); chạy tay thiếu
  state, state trong `public`/`app`, tạo state sau
  0019/backfill/baseline/repair, schema `migration` không bảng,
  bảng state giả đủ 19 hàng nhưng owner lạ, trigger trồng hàng
  trên state, object/ACL thừa trong `migration`, hàng state
  thiếu/thừa/đổi tên, grant lạ CONNECT/CREATE/TEMP trên database
  hay USAGE/CREATE trên schema `public` có từ trước bootstrap
  (0000 phải fail, không thu hồi hộ), grant
  `SELECT`/`USAGE` trên `migration` cho app/worker, `CREATE`
  trên database cho app/worker/migrator/PUBLIC/unknown hoặc
  grant option, owner có `CONNECT`/`TEMP`, và object/ACL/
  publication/FK/trigger/rule/statistics/inheritance thừa trên
  state phải fail. Phần này chưa có PostgreSQL thật, không bằng
  chứng G1, không tick gate.
- **Parser verify deparse/ACL null là việc G1**: spelling exact
  của `pg_get_constraintdef` (kể cả dạng `E'\\A…\\Z'` của hai
  CHECK regex), `pg_get_expr` cho `clock_timestamp()`, và ACL
  nào materialize thành entry owner hay ở lại null sau
  `CREATE SCHEMA`/`CREATE TABLE`/`REVOKE … FROM PUBLIC` phải
  được xác minh trên PostgreSQL 17 thật; cấm nới assert thành
  pattern match để cho qua khác biệt chưa hiểu.
- **pg_hba/TLS/secret**: credential migrator là owner-equivalent;
  khóa host/TLS trong pg_hba, cấp credential từ secret manager,
  rotate + `NOLOGIN` giữa đợt, không để credential trong env
  runtime/pooler — vẫn là residual vận hành của slice roles/grants,
  runner không nhận credential nên không tự giải quyết được.
- **Advisory lock bị chiếm (DoS)**: mọi session có `CONNECT` đều gọi
  được `pg_try_advisory_lock` trong `pg_catalog`, nên app/worker
  (hoặc credential lộ) giữ đúng khóa này là chặn được migration —
  fail-closed nhưng là DoS. Thu hồi `EXECUTE` trên họ hàm advisory
  lock khỏi `PUBLIC`/app/worker là quyết định catalog-baseline
  thuộc phần riêng (cùng họ residual `pg_sleep`/`lo_create`/
  `LISTEN`–`NOTIFY` đã ghi ở README), kèm quy trình operator nhận
  diện session giữ khóa qua `pg_locks`/`pg_stat_activity` và chỉ
  admin mới terminate backend.
- **Owner sửa được bảng trạng thái**: người giữ credential migrator
  `SET ROLE` thành owner nên UPDATE/DELETE/INSERT hàng trạng thái
  và checksum được; bảng trạng thái không chống giả mạo trước
  chính credential đó. Checksum đối chiếu file bắt được drift vô
  ý và sửa file sau apply, nhưng không phải bằng chứng chống giả
  mạo. Audit ngoài DB, backup/PITR và quy trình khôi phục (kể cả
  tính nhất quán giữa trạng thái khôi phục và file trong repo)
  chưa chốt.
- **Backup/PITR/timeout chưa chốt**: backup trước apply, điểm khôi
  phục, và các timeout theo role/session vẫn chờ quyết định vận
  hành G1/G6; plan/verify không thay thế chúng.
- **Heuristic envelope**: lexer một lượt mask comment/string/thân
  dollar-quote nên các dạng bypass đã biết (tách `;` xuống dòng,
  block-comment prefix, `START TRANSACTION` giữa dòng, dollar-quote
  không đóng, `BEGIN;` chỉ trong thân/comment, C0 control
  `\f`/`\v` trước keyword, identifier chứa `$` mở dollar-quote
  sai pha, two-phase commit, `SET ROLE`/`RESET ALL`/`COPY`/
  `pg_advisory_unlock*` trong file và trong thân, meta-command
  giữa dòng) đều bị chặn và có test hồi quy; nhưng đây không phải
  SQL parser — dạng hợp lệ lạ có thể bị reject fail-closed (xem
  mục envelope), `SAVEPOINT`/`RELEASE`/`SET TRANSACTION` chưa bị
  cấm, **dynamic SQL** dựng từ string (`EXECUTE 'SET ROLE ...'`,
  `EXECUTE 'COPY ...'`) không bị bắt đáng tin cậy (riêng
  `pg_advisory_unlock*` quét text thô nên dạng string cũng bị
  bắt), và `applied_at` chỉ mang theo không kiểm ngữ nghĩa.
  Checker tĩnh là thẩm quyền nội dung. File migration là code đã
  review — runner không biến một file độc thành an toàn, nó chỉ
  giữ dãy, vỏ transaction và checksum.
- **Bộ nhớ lexer**: trần file hạ từ 16 MiB xuống 2 MiB và lexer
  bỏ list-of-characters/split-dòng-toàn-file (mask theo đoạn
  context, đếm dòng tăng dần). Đo trên máy dev của phần này
  (peak RSS toàn process, harness giữ sẵn input trong bộ nhớ):
  trước sửa, thân dollar 12 MiB làm peak 243–371 MiB tùy độ dài
  dòng (Security đo 537 MiB với cấu trúc của họ); sau sửa file
  12 MiB bị reject ở trần trước khi decode (peak 53.9 MiB, phần
  lớn là input harness tự giữ) và file sát trần 2 MiB validate
  với peak 47.7 MiB. Khuếch đại còn lại là vài bản mask của text;
  nâng trần phải kèm đo lại.
- **Symlink thành phần cha** của `--migrations-dir`/`--applied-json`
  không bị chặn (quyết định F5 ở mục discovery): executor G1 phải
  resolve + pin thư mục/file trước apply. Khe TOCTOU đổi cả thư
  mục giữa discovery và lúc gửi file cũng thuộc phần executor
  (re-discover/re-validate dưới lock + `openat` theo dir fd).
  Đường dẫn chứa byte không phải UTF-8 (surrogateescape từ argv)
  không bị echo vào lỗi nhưng cũng chưa có chính sách riêng.
- Migration tương lai sau 0019 (0020+) chạm bảng mới vẫn phải cập
  nhật ma trận grant + checker cùng review như slice 0019 đã ghi;
  runner không tự cấp quyền cho object mới. Slice 0020, 0021,
  0022 và 0023 (chuyển két, append-after-grants thứ tư) đã theo
  mẫu đó: mỗi slice tự mang preflight exact số hàng state gồm
  hàng của chính nó (23 hàng tại 0023) + ACL object của mình,
  runner chỉ đổi comment 22→23 và test discovery 0001–0023.
  Giá/quyết định O11/O12 vẫn của Smith, phần này không chốt thay.

## Kiểm chứng của phần này

`backend/db/test_migration_runner.py` (unittest, thư mục tạm):
discovery thật 0001–0023 liên tục; gap/trùng/0000/tên sai (kể cả
tên mang newline cuối)/symlink file-thư mục/entry lạ/FIFO không
treo, symlink thành phần cha là residual đã ghi; từng vi phạm
envelope (CR/BOM/NUL/thiếu newline/thiếu-thừa `BEGIN;`/`COMMIT;`,
`COMMIT;` không cuối, `ROLLBACK`, `END;` cấp file, meta-command),
từng dạng bypass transaction-control (`END`/`ABORT` tách `;`,
block-comment prefix, `START TRANSACTION` giữa dòng/tách dòng,
dollar-quote không đóng, `BEGIN;`/`COMMIT;` chỉ trong thân
dollar-quote hay block comment không được đếm, `COMMIT`/`ABORT`
trong thân), từng PoC Security của vòng sửa envelope (C0 control
`\f`/`\v` trước `END;`/`COMMIT;`, identifier `a$$`/`a$fn$` giấu
`END;` và dạng trong thân giấu `COMMIT;`, two-phase commit cấp
file và trong thân, `pg_advisory_unlock*`/`SET ROLE`/`RESET ALL`/
`COPY` cấp file và trong thân, meta-command giữa dòng, trần
2 MiB) và các dạng hợp lệ vẫn pass (`END;` plpgsql, `END` kết
thúc `CASE`, keyword/`SET ROLE` trong comment, identifier `a$$`
không kèm `END;`, `PREPARE` statement thường, backslash trong
string); tên/sha256 mang newline cuối bị reject ở
dataclass/JSON/discovery; checksum đổi theo byte/comment, đổi
tên thành drift tên; prefix đúng ra pending, apply hết pending
rỗng, từng drift riêng, baseline bị cấm, sự kiện catalog sai
type (`0`/`1`, `"false"`/`"true"`) fail-closed; hằng số
khóa/session/DDL đúng hợp đồng (CHECK neo `\A`/`\Z`); hình dạng
bốn bước apply; CLI plan mặc định, từ chối password/DSN/arg lạ/
option lặp/option rỗng không echo secret, đường dẫn cấp vào và
nội dung applied-JSON không echo vào stderr, lone surrogate
thành lỗi invalid, `applied_at` null bị reject (vắng key vẫn
qua), trần applied-JSON 1 MiB, `--applied-json` trỏ thư mục là
exit IO, exit code phân biệt, JSON ổn định hai lần và
không chứa SQL; import chỉ stdlib, không socket/driver; DDL
state đóng băng equality exact, không `GRANT`/`public.`/`app.`.
Checker tĩnh: bootstrap 0000 có 67 kiểm tra/73 fixture, slice
0019 có 241 kiểm tra/216 fixture, hằng
`STATE_INVENTORY_ASSERT_SQL` có 51 kiểm tra/17 fixture (hash đóng
băng, đối chiếu từng fragment với preflight 0019, fixture nới
assert trigger/rule/policy/FK/statistics/inheritance/
publication/owner/ACL/cột/constraint/default/object thừa/xor
schema-bảng và thêm GRANT/đọc hàng đều reject), gồm fixture cho
từng assert state/ACL database (kể cả grantee lạ
CONNECT/CREATE/TEMP trên DB và USAGE/CREATE trên `public` bị thu
hẹp assert)/default-privileges `migration` và
`INSERT INTO migration` bị reject ở cả hai file; comment/reformat
thuần vẫn được chấp nhận. Tổng checker: 4451 kiểm tra/2039
fixture; test runner: 67 test.
