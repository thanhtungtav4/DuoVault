# Design note: PostgreSQL migration runner (discovery, plan, verify)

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
> Checker tĩnh (`backend/db/check_static.py`) vẫn chỉ đọc text SQL;
> phần này không sửa checker, không sửa bất kỳ file `.sql` nào.

## Phạm vi đúng bốn file

Tạo `backend/db/migration_runner.py`,
`backend/db/test_migration_runner.py` và note này; sửa
`backend/db/README.md` (mục runner + residual). Không đụng
`migrations/*.sql`, `bootstrap/0000_roles.sql`, `check_static.py`,
Cargo/workspace hay gate docs.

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

Hai dòng cuối mã hoá cấm baseline vào plan logic: executor đọc hai
sự kiện catalog (bảng trạng thái có tồn tại không, schema `app` có
tồn tại không) **dưới advisory lock** rồi truyền vào
`plan_migrations`. DB đã có `app` mà không có bảng trạng thái là DB
được dựng bằng đường khác; ghi hàng applied cho nó mà không chạy
migration (baseline/backfill) bị cấm tuyệt đối — đường đúng là DB
trống mới, không phải sửa hàng trạng thái. Offline, hai sự kiện này
có thể nằm trong JSON export; vắng mặt thì kiểm tra baseline không
chạy và plan JSON ghi rõ điều đó trong `warnings`. Hai sự kiện
phải là `bool` thật hoặc vắng mặt: `0`/`1`, `"false"`/`"true"`
hay bất kỳ type nào khác bị reject fail-closed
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

## Bảng trạng thái và blocker 0019 (residual bắt buộc)

Hằng số `STATE_SCHEMA_DDL` mô tả schema trạng thái đích:

- Schema `migration`, bảng `migration.applied_migrations`, owner
  `duetvault_owner`.
- Cột `version` integer PK với `CHECK (version >= 1)`, `name` text
  với CHECK đúng mẫu tên migration neo bằng `\A`/`\z` của
  PostgreSQL (không dùng `^`/`$`: `$` khớp được trước newline
  cuối, sẽ lọt tên/checksum mang `\n`; phía Python cũng dùng
  `fullmatch` cho cùng lý do), `sha256` text với
  `CHECK (sha256 ~ '\A[0-9a-f]{64}\z')`, `applied_at timestamptz
  NOT NULL DEFAULT clock_timestamp()`.
- `REVOKE ALL … FROM PUBLIC` trên cả schema lẫn bảng, và **không
  grant** cho app, worker hay migrator. Migrator chạm bảng chỉ qua
  `SET ROLE duetvault_owner` — vốn đã là owner-equivalent, nên
  grant trực tiếp chỉ nới thêm đường không cần thiết.

**Bảng này chưa thể tồn tại trước 0019.** Preflight của
`0019_grants.sql` khẳng định inventory exact của 0001–0018: đúng 46
bảng trong schema `app` thuộc owner, owner không sở hữu gì ngoài
`app` trừ TOAST của chính các bảng đó, không grant drift ngoài
`app`. Một schema `migration` + bảng trạng thái tạo trước 0001 —
đúng vị trí nó phải ở để ghi hàng cho 0001 — sẽ phá các assert
owner/inventory đó và làm 0019 fail. Đó là fail đúng thiết kế,
không phải lỗi để lách.

Hệ quả bắt buộc: **trước lần apply thật đầu tiên phải có một phần
riêng, có review, sửa preflight 0019 + checker tĩnh + fixtures**
để kỳ vọng schema/bảng trạng thái một cách exact (schema, một
bảng, PK index, constraint, owner, ACL thu hồi PUBLIC, không grant
nào) thay vì nới lỏng thành "bỏ qua object lạ". Cấm mọi đường lách:
đặt bảng trạng thái trong `public` hay `app`, tạo bảng sau 0019 rồi
backfill hàng 0001–0019 (đó là baseline), hay tắt/nới assert 0019.
Cho tới khi phần đó xong, `STATE_SCHEMA_DDL` là dữ liệu thiết kế,
không được thực thi, và executor không được chạy chuỗi 0001–0019.

Một điểm phụ phát hiện khi viết phần này, cũng thuộc phần sửa đó:
bootstrap/0019 hiện không cấp `CREATE` trên database cho
`duetvault_owner`, trong khi cả `CREATE SCHEMA app` của 0001 lẫn
`CREATE SCHEMA migration` đều cần quyền đó khi chạy dưới
`SET ROLE duetvault_owner`. Phần riêng phải quyết định và ghi rõ
ai cấp, cấp exact thế nào, và assert lại ở preflight; phần này
không tự cấp thêm quyền nào.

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

Thứ tự vận hành đích sau khi blocker 0019 được sửa: admin chạy
bootstrap 0000 trên DB trống (pg_hba/TLS/secret đã khóa trước, xem
residual) → executor kết nối bằng migrator → session setup + lấy
lock → đọc sự kiện catalog, kiểm tra cấm baseline → DB trống thật
thì tạo schema trạng thái trong transaction riêng (schema có một
phần, ví dụ schema không bảng, là `inconsistent_state` dừng, không
repair) → đọc applied state dưới lock → plan → apply từng pending
theo bước dưới → verify → unlock/đóng session, rotate credential
migrator và đặt `NOLOGIN` giữa các đợt như runbook roles/grants.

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

- **Blocker 0019** như trên: phần riêng sửa preflight 0019 +
  checker + fixtures (và quyết định quyền `CREATE` trên database
  cho owner) là điều kiện tiên quyết của lần apply thật đầu tiên.
  Cấm lách qua `public`/`app`/backfill.
- **Executor/driver là việc G1**: chọn driver hỗ trợ đồng thời
  insert tham số hoá và gửi một simple-query nguyên văn trên cùng
  session, chính sách warning/notice, timeout
  (`statement_timeout`/`lock_timeout`/`idle_in_transaction_session_timeout`
  chưa chốt giá trị), và kiểm thử trên PostgreSQL 17 thật dùng một
  lần. Phần này chưa có PostgreSQL thật, không bằng chứng G1,
  không tick gate.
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
  được; bảng trạng thái không chống được chính credential đó.
  Checksum đối chiếu file bắt được drift vô ý và sửa file sau apply,
  nhưng không phải bằng chứng chống giả mạo. Audit ngoài DB,
  backup/PITR và quy trình khôi phục (kể cả tính nhất quán giữa
  trạng thái khôi phục và file trong repo) chưa chốt.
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
  runner không tự cấp quyền cho object mới.

## Kiểm chứng của phần này

`backend/db/test_migration_runner.py` (unittest, thư mục tạm):
discovery thật 0001–0019 liên tục; gap/trùng/0000/tên sai (kể cả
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
khóa/session/DDL đúng hợp đồng (CHECK neo `\A`/`\z`); hình dạng
bốn bước apply; CLI plan mặc định, từ chối password/DSN/arg lạ/
option lặp/option rỗng không echo secret, đường dẫn cấp vào và
nội dung applied-JSON không echo vào stderr, lone surrogate
thành lỗi invalid, `applied_at` null bị reject (vắng key vẫn
qua), trần applied-JSON 1 MiB, `--applied-json` trỏ thư mục là
exit IO, exit code phân biệt, JSON ổn định hai lần và
không chứa SQL; import chỉ stdlib, không socket/driver. Phần sửa
finding envelope không đụng `.sql`/`check_static.py` nên không
chạy lại checker tĩnh cho vòng sửa đó.
