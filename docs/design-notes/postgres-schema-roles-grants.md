# Design note: PostgreSQL roles và grants (bootstrap 0000 + slice 0019)

- **Issue/Epic:** DuetVault backend persistence, phân quyền DB
- **Tác giả:** Dev (phần roles/grants)
- **Người duyệt:** Tech Lead (đã duyệt thu hẹp phạm vi slice này);
  Reviewer / Security Bug Hunter / Tester duyệt tiếp trong vòng vai
- **Trạng thái:** Nháp
- **Liên quan:** ADR-0004 (PostgreSQL, chưa Redis), các design note
  slice 0001–0018, `backend/db/bootstrap/0000_roles.sql`,
  `backend/db/migrations/0019_grants.sql`

> **Giới hạn bằng chứng.** Đây là nháp thiết kế kèm hai file SQL nháp.
> Chưa có DB thật, chưa chạy container, SQL chưa được PostgreSQL parse
> hay áp dụng, và tài liệu này **không phải bằng chứng G0/G1**, không
> tick gate nào. Mọi khẳng định "DB bảo đảm X" dưới đây nghĩa là
> "SQL nháp được viết để bảo đảm X khi được áp dụng đúng thứ tự trên
> PostgreSQL 17", chưa được chứng minh trên DB thật. Checker tĩnh
> (`backend/db/check_static.py`) chỉ đọc text, không kết nối DB,
> không parse SQL bằng parser PostgreSQL.

## Vấn đề

Slice 0001–0018 tạo schema `app` với 46 bảng, 69 function (68 guard/
validator trigger + `guard_fail()`), 136 index (76 index
tường minh `CREATE INDEX` cộng 60 index constraint-backed:
43 PRIMARY KEY + 17 UNIQUE) và 92 trigger, nhưng
không có role/grant nào: nếu áp dụng bằng một role quản trị rồi cho
ứng dụng kết nối bằng chính role đó, mọi guard đều vô nghĩa — role
sở hữu bảng tắt được trigger, sửa/xóa được mọi hàng, và một credential
ứng dụng bị lộ là toàn quyền. Slice này chốt mô hình phân quyền tối
thiểu trước khi G1 có DB thật: ai sở hữu object, ai được chạy
migration, ứng dụng và worker được chạm đúng những gì, và điều gì cố
ý chưa làm (RLS, broker/proxy/relay/readonly role).

Phạm vi đúng 5 file: tạo note này, `bootstrap/0000_roles.sql`,
`migrations/0019_grants.sql`; sửa `backend/db/check_static.py` và
`backend/db/README.md`. Không đụng 0001–0018, compose/infra, domain
hay gate nào.

## Bốn role, không hơn

| Role | LOGIN | Vai trò |
| --- | --- | --- |
| `duetvault_owner` | không | Sở hữu schema `app` và mọi object trong đó. Không ai kết nối trực tiếp bằng role này. |
| `duetvault_migrator` | có | Chỉ để chạy migration: thành viên duy nhất của owner với `INHERIT FALSE, SET TRUE, ADMIN FALSE` — phải `SET ROLE duetvault_owner` tường minh mới có quyền owner, không thừa hưởng ngầm, không cấp tiếp được membership. Credential này là **owner-equivalent**: người giữ nó `SET ROLE` lúc nào cũng được, tắt trigger/sửa/xóa/drop object của owner được; `INHERIT FALSE` chỉ chống thừa hưởng ngầm, không phải biên bảo mật trước người giữ credential. |
| `duetvault_app` | có | Credential duy nhất của tầng ứng dụng (API). Không là thành viên của role nào. |
| `duetvault_worker` | có | Chỉ giao outbox/notification nền. Không là thành viên của role nào. |

Cả bốn đều `NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
NOBYPASSRLS NOINHERIT`. Không có role broker/proxy/relay/readonly ở
slice này (lý do ở mục hoãn bên dưới), không `PASSWORD`/credential
nào trong SQL.

`NOINHERIT` + `INHERIT FALSE` ở membership là hai lớp cùng một ý:
kể cả khi ai đó sau này cấp thêm membership cho migrator, quyền
không tự chảy vào session — nhưng preflight 0019 còn chặn cứng mọi
membership khác ngoài đúng một dòng migrator-trong-owner, nên drift
đó làm migration fail thay vì âm thầm mở rộng quyền.

## Bootstrap 0000: không phải migration

`bootstrap/0000_roles.sql` chạy một lần, bởi admin cluster/DB, kết
nối đúng DB đích khi DB còn trống, **trước** 0001. Nó không nằm
trong chuỗi migration vì role là object cấp cluster, không thuộc
một DB, và vì migration runner (chưa thiết kế) không được có quyền
tạo role.

- Tạo đúng 4 role trên. Role đã tồn tại (ví dụ cluster dùng chung
  cho DB khác) thì `CREATE ROLE` fail có chủ đích và cả transaction
  rollback: admin phải tự hòa giải drift bằng tay, không sửa file
  để "bỏ qua nếu đã có" — bỏ qua là cách một role bị nới quyền từ
  trước lọt vào thiết kế này mà không ai thấy.
- Cấp membership duy nhất migrator → owner (`SET` only).
- Đúng một DO block: trước hết assert fail-closed — DB hiện tại
  không phải `template0`/`template1`/`postgres` hay template DB
  nào, `server_encoding = UTF8`, chưa có schema `app`, không event
  trigger, không subscription trong DB này (bootstrap không assert
  `pg_rewrite`: schema `app` bị assert vắng mặt nên chưa bảng `app`
  nào mang rule được — rule tạo trong chuỗi 0001–0018 bị preflight
  0019 bắt, và checker từ chối `CREATE RULE` trong cả hai file), và
  không grant nào cho
  `PUBLIC`/4 role trên schema/relation/column/function/type ngoài
  `pg_catalog`/`information_schema`/`pg_toast` (kể cả grant ngầm:
  `proacl IS NULL` là `PUBLIC EXECUTE`, `typacl IS NULL` là
  `PUBLIC USAGE`, nên function `SECURITY DEFINER` executable bởi
  `PUBLIC` ngoài `app` bị chặn), không foreign data
  wrapper/server grant hay ownership, không user mapping cho
  `PUBLIC`/4 role, không large object thuộc/grant cho 4 role/
  `PUBLIC`, không publication/tablespace/language ownership hay
  grant chạm 4 role (riêng `PUBLIC USAGE` stock trên language là
  catalog baseline được để yên, ghi ở residual), không grant cho
  4 role trên DB khác, không entry `pg_parameter_acl` cho
  `PUBLIC`/4 role, và không dòng GUC all-roles (`setrole = 0`)
  toàn cục/trên DB này — dòng đó có thể lén đặt `search_path` hay
  `session_replication_role` cho mọi session. Extension của nhà
  cung cấp ngoài `app` được xét **theo grant, không theo tồn
  tại**: nó được tồn tại chỉ khi không object nào của nó grant
  cho `PUBLIC`/4 role như trên; extension cài với mặc định
  `PUBLIC EXECUTE`/`USAGE` sẽ làm bootstrap/0019 fail cho tới khi
  admin thu hồi các grant đó, đó là chủ đích. Schema tạm của
  session khác (`pg_temp_*`) được loại trừ, `TEMP` bị thu hồi ở
  dưới. Sau assert mới dùng `format(... %I ...,
  current_database())`: `REVOKE ALL ON DATABASE <db hiện tại>
  FROM PUBLIC` rồi `GRANT CONNECT` cho migrator/app/worker. Tên
  DB không hardcode nên file không thể âm thầm cấp quyền lên DB
  khác; `PUBLIC` mất cả `CONNECT/TEMP/CREATE`, ba role login chỉ
  có `CONNECT`, không `TEMP`, không `CREATE`. Hai `EXECUTE
  format` đó là dynamic SQL duy nhất trong cả hai file, checker
  đóng băng marker + hash của cả block.
- `REVOKE ALL ON SCHEMA public` khỏi `PUBLIC` và cả bốn role, owner
  gồm trong đó: thiết kế này không dùng schema `public` (kể cả
  extension đặt ở đó sẽ không truy cập được qua schema này — nếu
  sau này cần extension, đó là quyết định riêng có review, không
  phải nới mặc định).
- `ALTER ROLE ... SET search_path = ''` cho cả bốn role, owner gồm
  trong đó: mọi tham chiếu object phải schema-qualified, object
  trùng tên ở schema khác không shadow được `app`, và session đã
  `SET ROLE duetvault_owner` cũng thừa hưởng path rỗng đó.

Residual vận hành, ngoài phạm vi file SQL, với thứ tự bắt buộc:
`pg_hba.conf`/TLS/giới hạn host phải khóa xong **trước** khi
bootstrap tạo các role LOGIN và trước khi cấp bất kỳ credential
nào — role LOGIN chưa có mật khẩu vẫn có thể lọt qua `pg_hba`
`trust`/chứng chỉ rộng — rồi admin mới cấp mật khẩu/chứng
chỉ/token từ secret manager (không bao giờ ghi vào repo/SQL), mỗi
role login một mật khẩu riêng, khác nhau và khác admin, riêng
theo môi trường. Credential migrator là owner-equivalent nên chỉ
nằm trong migration job offline, không bao giờ trong env của
ứng dụng/worker, không qua connection pooler (pooler giữ session
owner-equivalent và trạng thái `SET ROLE` dùng chung), không
dịch vụ thường trực nào giữ nó; giữa các đợt migration admin
rotate credential và đặt migrator `NOLOGIN`, chỉ mở `LOGIN` lại
trong cửa sổ migration (preflight 0019 khẳng định migrator đang
`LOGIN` lúc chạy). Việc thu hồi `CONNECT` của `PUBLIC` trên các
DB khác cùng cluster (`template1`, DB quản trị…) là cấu hình
server: bootstrap/0019 chỉ khẳng định không grant cho 4 role trên
DB khác, `PUBLIC` trên DB khác vẫn là residual vận hành.
Bootstrap chỉ khóa đúng DB nó đang kết nối. Ownership của chính database vẫn là admin
tạo DB (thường là superuser của nhà cung cấp): slice này không sửa
điều đó, và một DB cũ đã chạy migration bằng superuser không được
"vá" bằng slice này — đường đúng là DB trống mới + bootstrap +
chuỗi migration, vì object đã tạo bởi superuser sẽ làm preflight
0019 fail (owner sai) thay vì được nhận nuôi âm thầm.

Thứ tự áp dụng dự kiến ở G1 (chưa có runner, đây là runbook cho
kiểm thử dùng-một-lần): khóa `pg_hba.conf`/TLS → admin chạy
bootstrap trên DB trống → cấp credential riêng từng role từ
secret manager → **một session duy nhất** kết nối
`duetvault_migrator`, `SET ROLE duetvault_owner`, pin
`search_path = ''` trong session → chạy 0001…0019 theo thứ tự
trong đúng session đó, file gửi nguyên văn byte (UTF8, LF — hash
`prosrc` ở 0019 phụ thuộc điều này), với `ON_ERROR_STOP` hoặc cơ
chế fail-fast tương đương của runner: không tách file thành từng
statement rồi bỏ qua lỗi, không chạy tiếp sau file đã fail, không
resume giữa file khi đứt kết nối mà không đánh giá lại trạng thái
(mỗi file là một transaction, lỗi giữa file rollback cả file;
sửa nguyên nhân rồi chạy lại nguyên file từ đầu trong session
mới có `SET ROLE` lại) → sau 0019 đặt migrator `NOLOGIN` + rotate
credential → ứng dụng chỉ kết nối `duetvault_app`, worker chỉ
`duetvault_worker`. Migration chạy bằng migrator mà quên `SET
ROLE` sẽ tạo object thuộc migrator và 0019 fail-closed; chạy bằng
superuser cũng fail ở assert `session_user`/`current_user`.

## Slice 0019: preflight fail-closed, rồi ma trận grant

0019 mở đầu bằng một DO block assert, không dynamic SQL, fail bằng
một thông điệp generic duy nhất (`duetvault grants preflight
failed`, không lộ giá trị hàng) khi bất kỳ điều nào sau đây sai:

- `session_user = duetvault_migrator`,
  `current_user = duetvault_owner` (runner đã `SET ROLE`), DB hiện
  tại không phải `template0`/`template1`/`postgres`,
  `server_encoding = UTF8`, và
  `current_setting('session_replication_role') = 'origin'` trong
  chính session chạy migration.
- Thuộc tính exact của 4 role (kể cả `rolconnlimit = -1`,
  `rolvaliduntil IS NULL`, chỉ owner `NOLOGIN`) và đúng một
  membership trong toàn bộ các dòng chạm 4 role:
  migrator-trong-owner, `admin_option`/`inherit_option` false,
  `set_option` true, grantor không phải một trong 4 role. App và
  worker không là thành viên của bất kỳ role nào; không ai là
  thành viên của app/worker/migrator.
- `search_path = ''` đã pin cho cả bốn role, owner gồm trong đó
  (đúng một dòng toàn cục exact cho mỗi role, đếm = 4), và dòng
  pin đó bằng exact `setconfig = ARRAY['search_path=']`, không
  phải containment (`@>`): containment cho phép một GUC thứ hai
  đi kèm trong cùng dòng, ví dụ `session_replication_role` (tắt
  trigger). Không dòng override theo-DB nào cho 4 role trên DB
  này, không dòng all-roles (`setrole = 0`, toàn cục hoặc theo
  DB này) trong `pg_db_role_setting` — dòng toàn cục exact của
  owner là dòng duy nhất được phép ngoài ba role login — giá
  trị hiệu lực của session `current_setting('search_path') =
  ''` (bắt cả `search_path` lén qua connection options), và
  `pg_parameter_acl` không có entry grant nào cho 4 role hay
  `PUBLIC` — không role nào trong thiết kế `SET` được tham số
  chỉ-superuser như `session_replication_role` trong session
  (đường tắt trigger qua GUC bị đóng cả ở dòng pin lẫn ở
  parameter ACL; `ALTER SYSTEM` vẫn là cấu hình server của
  admin, residual vận hành).
- ACL database: ngoài `datdba` (admin sở hữu DB, không bao giờ
  là một trong 4 role) không grantee nào khác được có entry —
  `PUBLIC`, owner và mọi grantee lạ đều bị reject; mỗi role
  login đúng một entry `CONNECT` không grant-option (đếm
  distinct grantee = 3 và tổng entry = 3, nên không role nào
  thiếu `CONNECT` và không entry trùng từ grantor thứ hai),
  không `TEMP`/`CREATE`. Schema `public` là schema stock
  thuộc `pg_database_owner`, ACL không null và đúng entry
  `pg_database_owner` với đủ cả `USAGE` lẫn `CREATE` (đếm
  distinct privilege = 2 và tổng entry = 2), cả hai đều
  không grantable (`NOT is_grantable`); còn lại reject hết.
- Schema `app` thuộc owner, là schema duy nhất owner sở hữu, ba
  role còn lại không sở hữu schema nào.
- Đúng 46 bảng của 0001–0018 (mảng tên exact, checker đối chiếu
  ngược inventory đóng băng), tất cả thuộc owner, không bảng nào
  bật/ép row security, không policy nào tồn tại, mọi bảng
  permanent (`relpersistence = 'p'`), replica identity mặc định
  (`relreplident = 'd'`), không partition/subclass.
- Đúng 69 function, thuộc owner, không tham số, `prokind = 'f'`,
  `prolang` là plpgsql (ngôn ngữ duy nhất 0001–0018 dùng),
  `provolatile = 'v'` (không slice nào khai volatility), không
  strict, `proparallel = 'u'`, `prosupport = '0'::oid` (không
  support function/planner hook) và không `proleakproof` (không
  function nào bị đẩy vào security-barrier view/row-security qual
  trước hàng nó được thấy) cho đủ 69 function, không
  `SECURITY DEFINER`, mỗi function có `proconfig` bằng exact
  `ARRAY['search_path=']` (`IS DISTINCT FROM` bị reject, kể cả
  null) — không containment, nên không GUC thứ hai nào như
  `session_replication_role` đi kèm được. Mảng tên
  bảng/function/index/trigger đều
  `array_agg(... ORDER BY ... COLLATE "C")` so exact, không phụ
  thuộc collation của DB.
- Không object thừa trong schema `app`: không sequence/view/
  materialized view/foreign/partitioned table (`relkind` chỉ
  `r`/`i`); đúng 136 index thuộc owner theo hai mảng tên exact
  tách riêng — 76 index tường minh (không constraint đỡ, qua
  `pg_constraint.conindid`) và 60 index constraint-backed, kèm
  đếm `contype` 43 `p` + 17 `u` — tất cả valid/ready/live,
  `indrelid` của mọi index trong `app` (index trong `app`
  trồng trên bảng trùng tên ngoài `app` không thay được index
  đóng băng) và `conindid` của mỗi PK/UNIQUE là index trong
  `app` trên đúng bảng của constraint đó; đúng
  92 trigger không internal theo mảng exact
  `tên:bảng:app.function` với `pronamespace` của function
  trigger khẳng định bằng schema `app` — inventory
  owner/không-`SECURITY DEFINER`/`proconfig` ở trên áp cho
  đúng function trigger chạy, function trùng tên ngoài `app`
  (`SECURITY DEFINER` hay không, `PUBLIC` đã thu hồi qua
  preflight grant ngoài-`app` hay không) không qua được chỉ
  bằng `proname` — không trigger nào bị disable
  (`tgenabled = 'O'`); chiều ngược cũng bị reject: index trên
  bảng `app` mà chính index nằm ngoài `app`
  (`pg_index.indrelid` trong `app`, `relnamespace` của index
  ngoài `app`) và trigger không internal thừa trên bảng `app`
  chạy function ngoài `app` (`tgrelid` trong `app`,
  `pronamespace` ngoài `app`) — mảng tên lọc theo namespace
  của chính object nên object thừa neo bảng `app` từ schema
  khác không xuất hiện trong mảng, hai assert `EXISTS` neo
  bảng là thứ duy nhất bắt chúng (internal RI trigger thuộc
  inventory riêng ở bullet FK, function `pg_catalog` của
  chúng ngoài `app` theo cấu tạo nên được loại bằng
  `NOT tgisinternal`); không type nào ngoài row type của bảng +
  array type của chúng, không collation/operator/opclass/
  opfamily/conversion/text-search object/extension trong schema;
  không rewrite rule nào trên bảng `app` (`pg_rewrite.ev_class`
  trong `app` bị reject — rule `DO INSTEAD` lái ghi vòng qua guard,
  `DO ALSO` thêm một ghi guard không thấy); không extended
  statistics trong schema `app` hay trên bảng `app` từ schema khác
  (`pg_statistic_ext.stxnamespace`/`stxrelid`); không dòng
  inheritance nào với bảng `app` làm parent hay child
  (`pg_inherits.inhparent`/`inhrelid` — bảng con ngoài `app` đọc/
  ghi xuyên hàng của parent, parent ngoài `app` lén cột/hàng vào
  bảng `app`); và không publication nào chạm được bảng `app` — cả ba đường:
  `pg_publication_rel` nêu bảng, `pg_publication_namespace` nêu
  schema `app`, và mọi publication `puballtables`.
- Owner không sở hữu object nào ngoài schema `app`, ba role còn
  lại không sở hữu bảng/index/function/type nào — object tạo
  nhầm bằng migrator, hay một broker schema chuẩn bị sớm, đều
  fail tại đây. Ngoại lệ TOAST duy nhất và chính xác: toast
  table là `reltoastrelid` của bảng `app` cùng index của nó
  trong `pg_toast`, và row type/array type của toast table đó
  (`typrelid`/`typelem` trỏ đúng toast table của bảng `app`) —
  các object đó thuộc owner theo cấu tạo nên không fail oan;
  mọi object `pg_toast` khác thuộc 4 role vẫn fail, không có
  loại trừ `pg_toast` hàng loạt.
- Hash định nghĩa, checker suy ra từ inventory đóng băng + text
  file 0001–0018 (không chép từ 0019) và SQL so exact: function
  `tên:schema.return-type:sha256(prosrc)`
  (`pg_catalog.trigger`/`pg_catalog.void`, join `pg_namespace` nên
  type trùng tên ở schema khác không qua) với `prosrc` nguyên văn
  như đã
  gửi (UTF8/LF), trigger
  `tên:bảng:app.function:tgtype:tgdeferrable:tginitdeferred`
  (join `pg_namespace`, `pronamespace` khẳng định bằng schema
  `app` trong chính query hash như ở mảng trên) kèm
  `tgqual IS NULL`, `tgargs` rỗng, không transition table, cột
  `bảng.cột:format_type:attnotnull:attnum:` +
  `schema.collation:provider:deterministic`
  (`pg_catalog.default:d:true` cho cột text, join
  `pg_collation`/`pg_namespace` nên collation trùng tên khác
  schema/provider/determinism không qua chỉ bằng `collname`;
  kiểu cột là `format_type` dưới `search_path` rỗng đã pin,
  nên type ngoài `pg_catalog` được schema-qualify và type
  trùng tên ở schema khác không qua chỉ bằng `typname`) cho
  đủ 846
  cột kèm không cột dropped/generated/identity và không default,
  constraint `bảng:tên:contype` cho đủ 618 constraint (401 `c`,
  113 `f`, 43 `p`, 17 `u`, 44 `t` constraint-trigger; mỗi
  constraint neo `conrelid` trên bảng trong `app`, FK thêm
  biên `confrelid` ở bullet dưới, PK/UNIQUE thêm `conindid`
  ở bullet trên) kèm mọi FK
  `RESTRICT`/`NO ACTION`/match simple, validated, inheritable,
  local và đúng 5 FK deferrable-initially-deferred, index
  `tên:app.bảng:indisunique:indisprimary:partial` (join
  `pg_namespace`, `indrelid` khẳng định trong `app` trong
  chính query hash) cho đủ 136 index,
  không clustered/exclusion, mọi index immediate. Object trùng
  tên tạo lại khác định nghĩa ở các trục trên fail tại đây. Đây
  **không** phải tương đương định nghĩa đầy đủ: biểu thức check/FK
  và cột đích FK, cột khóa/predicate/opclass/thứ tự index, storage
  của cột không được khẳng định lại — chúng dựa vào chuỗi
  migration đã review + hash tĩnh của nó, và drift bởi role có
  quyền cao sau preflight nằm ngoài phạm vi. Claim đúng mức là:
  inventory tên/owner/thuộc tính được khẳng định + hash định
  nghĩa ở các trục trên.
- Không FK nào xuyên biên schema `app` theo cả hai chiều: bảng
  ngoài `app` tham chiếu bảng `app` (`pg_constraint.confrelid`
  trong `app`, `conrelid` ngoài) bị reject — nó trồng internal RI
  trigger lên bảng `app` chặn purge `DELETE`/`UPDATE` guard trông
  đợi — và bảng `app` tham chiếu bảng ngoài `app` cũng bị reject
  (113 FK đóng băng không phụ thuộc đích ngoài inventory). Internal
  trigger của 113 FK được inventory exact chứ không bỏ qua vì
  `tgisinternal`: mọi internal trigger trên bảng `app` thuộc một
  trong 113 FK (`tgconstraint` có đặt, hai đầu trong `app`), chạy
  một trong bốn function RI của `pg_catalog` mà action đóng băng
  sinh ra — `RI_FKey_check_ins`/`RI_FKey_check_upd` trên bảng tham
  chiếu đi, `RI_FKey_restrict_del` (`ON DELETE RESTRICT`)/
  `RI_FKey_noaction_upd` (`ON UPDATE NO ACTION`) trên bảng được
  tham chiếu — đang enabled (`tgenabled = 'O'`), không `WHEN`/
  argument/transition table; mỗi FK có đúng bốn function RI phân
  biệt đó trong các internal trigger của nó (đếm trên mọi bảng,
  nên RI trigger của FK `app` trồng ở bảng ngoài cũng fail), và
  tổng trên bảng `app` đúng 452 (113 × 4). Internal trigger lạ,
  RI trigger thiếu/trùng đều fail.
- Không drift grant có sẵn: ACL schema/bảng/function/type trong
  `app` không có entry cho ai ngoài owner (`typacl` gồm trong đó;
  `typacl` null của row/array type là `PUBLIC USAGE` ngầm, được
  gác bởi `USAGE` trên schema và để nguyên, type tương lai mất nó
  theo default privileges), không column ACL, không dòng
  default-privileges nào cho 4 role ở bất kỳ schema nào. Các grant
  của 0019 là grant đầu tiên từng được cấp; chạy lại 0019 sẽ fail
  ở đây, đúng như mọi migration khác trong chuỗi không idempotent.
- Không drift ngoài schema `app`, dù có từ trước bootstrap hay
  xuất hiện giữa chuỗi: cùng assert như bootstrap — không event
  trigger/subscription, không grant `PUBLIC`/4 role trên
  schema/relation/column/function/type ngoài
  `pg_catalog`/`information_schema`/`pg_toast`/`app` (grant ngầm
  `proacl`/`typacl` null gồm trong đó, nên `SECURITY DEFINER`
  executable bởi `PUBLIC`/4 role ngoài `app` bị chặn), không
  foreign wrapper/server, user mapping, large object,
  publication/tablespace/language ownership hay grant chạm 4
  role/`PUBLIC`, không grant cho 4 role trên DB khác. Extension
  nhà cung cấp ngoài `app` xét theo grant, không theo tồn tại,
  như ở bootstrap.

Sau preflight, thứ tự cố định: thu hồi `PUBLIC` trước
(`REVOKE ALL` trên schema, mọi bảng, mọi sequence, mọi function
trong `app` — gồm cả `EXECUTE` mặc định của function), rồi mới cấp:

- `USAGE` trên schema `app` cho app và worker (không `CREATE`).
- App: `SELECT, INSERT` trên cả 46 bảng, nêu tên từng bảng.
  **Cấm `GRANT ON ALL TABLES` cho app/worker**: bảng tương lai
  không tự được cấp, phải có migration review cấp tường minh và
  cập nhật ma trận checker trong cùng review.
- App: `UPDATE` chỉ 30 bảng mutable. 16 bảng bị loại là append-only
  hoặc thuộc worker: `lease_lineage`,
  `owner_approval_consumptions`,
  `account_operation_ledger_entries`,
  `space_operation_ledger_entries`, `tombstones`,
  `account_audit_log_entries`, `space_audit_log_entries`,
  `account_quota_ledger_markers`,
  `notification_delivery_undeleted_refs`,
  `account_vault_backup_pruned_marks`,
  `account_access_ticket_revocation_marks`,
  `account_access_ticket_mark_served`,
  `account_access_ticket_mark_charges`,
  `account_access_ticket_refs`, `outbox_events`,
  `notification_deliveries`. Guard của các bảng này vốn đã chặn
  UPDATE, nhưng grant là lớp độc lập: kể cả khi guard có lỗi,
  credential app vẫn không UPDATE được lịch sử.
- App: `DELETE` đúng 7 bảng có đường purge đã được guard gác:
  `account_device_directive_entries`,
  `account_audit_log_entries`, `space_audit_log_entries`,
  `account_quota_ledger_entries`,
  `account_quota_ledger_markers`,
  `account_vault_backup_snapshots`,
  `account_access_ticket_entries`. Không `DELETE` ở bất kỳ đâu
  khác, kể cả bảng append-only còn lại.
- Worker: `SELECT, UPDATE` trên `outbox_events` và
  `notification_deliveries` (claim/hoàn tất hàng giao), `SELECT`
  trên `notification_delivery_undeleted_refs` (guard table quyết
  định còn giao được không). Không `INSERT` (không tự enqueue),
  không `DELETE`, và không chạm được 43 bảng `app` còn lại —
  nhưng trong ba bảng đó `SELECT` là toàn bảng: credential worker
  lộ đọc được `outbox_events.payload` cùng metadata
  recipient/aggregate/event và metadata
  recipient/device/space/context của notification, và phá được
  nhịp giao (claim/hoàn tất sai trong giới hạn guard). Payload
  outbox vì vậy không bao giờ được chứa secret dạng rõ; đó là
  nghĩa vụ tầng gọi, ghi ở residual.
- Function: `REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA app FROM
  PUBLIC` (nêu lại tường minh sau `REVOKE ALL`), rồi chỉ
  `GRANT EXECUTE ON FUNCTION app.guard_fail()` cho app/worker.
  `guard_fail()` là function duy nhất được gọi trực tiếp từ thân
  guard/validator (342 điểm `PERFORM app.guard_fail()` trong
  0001–0018); guard/validator chạy qua trigger không cần `EXECUTE`
  cho role gọi. Cấp `EXECUTE` rộng hơn là mở đường gọi trực tiếp
  các hàm nội bộ không có lý do.
- Không grant sequence nào (không có sequence; định danh là uuid
  do tầng gọi sinh). Không `TRUNCATE`, `REFERENCES`, `TRIGGER`,
  `MAINTAIN`, `CREATE` hay `GRANT OPTION` ở bất kỳ đâu.
- Default privileges: `ALTER DEFAULT PRIVILEGES FOR ROLE
  duetvault_owner IN SCHEMA app REVOKE ALL ON
  TABLES/SEQUENCES/FUNCTIONS/TYPES FROM PUBLIC` cộng
  `ALTER DEFAULT PRIVILEGES FOR ROLE duetvault_owner REVOKE ALL
  ON SCHEMAS FROM PUBLIC`. Type là trục dễ quên nhất: enum/domain/
  composite type mới mặc định có `PUBLIC USAGE`, nên không thu hồi
  thì app/worker (đã có `USAGE` schema `app`) dùng được type tương
  lai trước mọi grant tường minh. Chỉ thu hồi, **không** auto-grant
  cho app/worker: object tương lai do owner tạo bắt đầu ở trạng
  thái không ai dùng được cho tới khi migration cấp tên.

Residual tập trung credential: `duetvault_app` là một credential
duy nhất chạm metadata của mọi tài khoản (SELECT/INSERT 46 bảng).
Đó là bản chất tầng ứng dụng hiện tại — một tiến trình phục vụ mọi
tài khoản — và là lý do RLS theo GUC không cứu được gì (mục dưới).
Giảm thiểu nằm ở vận hành (secret manager, rotation, mạng nội bộ,
không để credential rời khỏi tiến trình API) và ở việc app không
có UPDATE/DELETE ngoài ma trận, không DDL, không membership. Tách
credential theo tenant là thay đổi kiến trúc riêng, không phải
grant.

## RLS: hoãn có chủ đích, checker từ chối

Slice này không bật row-level security và checker từ chối
`ENABLE ROW LEVEL SECURITY`/`CREATE POLICY` trong cả hai file.
Lý do không phải "chưa kịp", mà vì policy khả thi duy nhất lúc này
là kịch:

- **GUC không đáng tin.** Policy kiểu
  `USING (account_id = current_setting('app.account_id')::uuid)`
  tin vào biến session do chính kết nối đặt. Credential app là một
  cho mọi tài khoản và bundle một giao dịch thường chạm nhiều tài
  khoản cùng lúc (fan-out thành viên, đóng tài khoản, dấu vé), nên
  không tồn tại một "tài khoản hiện tại" duy nhất để pin; và kẻ có
  credential app đặt GUC thành bất kỳ tài khoản nào. Policy như vậy
  chỉ chặn được bug vô tình của chính tầng gọi, trong khi guard/
  validator + FK composite đã gác tính nhất quán đó ở mức hàng.
- **Validator là invoker.** Guard/validator đọc chéo nhiều bảng
  (head, fence, sổ) dưới quyền role gọi; policy lọc hàng theo
  GUC sẽ làm validator mù một phần tập nó phải kiểm, hoặc buộc
  nới policy thành `USING (true)` cho các bảng đó — tức tự vô
  hiệu hóa. Deny-all mặc định cộng policy từng bảng cũng vậy: mỗi
  bảng validator chạm tới đều cần ngoại lệ, và tập ngoại lệ đó
  chính là toàn bộ schema.
- **Điều kiện mở lại:** có danh tính DB đáng tin theo phiên không
  do tầng gọi tự khai (ví dụ role theo tenant, hoặc claim đã ký
  được DB xác minh bằng khóa ngoài tầm credential app), bundle đa
  tài khoản được mô hình hóa tường minh (tập tài khoản của giao
  dịch, không phải một GUC đơn), và kiểm thử chứng minh validator
  vẫn thấy đủ tập hàng dưới policy. Khi đó RLS là slice riêng với
  ma trận policy đóng băng như ma trận grant ở đây. Cho tới lúc
  đó, biên bảo vệ là: credential app không DDL/không membership/
  không UPDATE-DELETE ngoài ma trận, guard/validator bất biến
  hàng, và tầng gọi chịu trách nhiệm thẩm quyền theo tài khoản
  như các design note 0001–0018 đã ghi.

## Broker/proxy/relay/readonly: hoãn

- **Broker:** khi có thật, broker nhận schema riêng (ngoài `app`)
  và role riêng chỉ chạm schema đó trong slice của nó; preflight
  0019 hiện chặn owner sở hữu schema thứ hai và mọi role lạ, nên
  broker không thể "chuẩn bị trước" lặng lẽ. Vật liệu broker không
  đi qua bảng `app` bằng credential app.
- **Proxy/relay:** đi qua API nội bộ của tầng ứng dụng, không kết
  nối DB trực tiếp; không có role DB cho chúng ở thiết kế này.
  Vé truy cập 0018 đã mô hình hóa ủy quyền ở mức hàng; cấp thêm
  credential DB cho proxy là mở bề mặt đọc metadata không cần
  thiết.
- **Readonly/analytics:** hoãn vì `SELECT` trên schema này là đọc
  toàn bộ metadata (quan hệ tài khoản–space–thiết bị, nhịp hoạt
  động, dấu vé) dù payload đã mã hóa phía client; một role readonly
  "chỉ để xem" vẫn là credential đọc metadata tập trung thứ hai.
  Khi cần báo cáo, đường đúng là export đã khử định danh hoặc view
  tổng hợp có review riêng, không phải grant `SELECT` toàn schema.

## Checker

`check_static.py` có validator riêng cho bootstrap (57 kiểm tra,
51 fixture đột biến) và 0019 (189 kiểm tra, 158 fixture đột biến),
dùng cùng lexing hiện tại (comment strip lex-aware, dollar-quote trích
verbatim tới tag đóng thật rồi mới strip interior, normalize
lex-aware): whitelist statement đóng theo thứ tự, parse ma trận
grant/revoke thành tuple (privilege, object, grantee) và so exact,
đóng băng hash từng statement + toàn file, đối chiếu ngược
inventory 46/69/76+60 (43 PK + 17 UNIQUE)/92 và 30/16/7
với inventory đóng băng 0001–0018, và mutation fixture bắt buộc gồm: worker `SELECT`
accounts, app `UPDATE` outbox/tombstones, app `DELETE` accounts,
worker `INSERT`/`DELETE` hàng giao, `EXECUTE` guard/validator khác
`guard_fail`, `ALL PRIVILEGES`, grant `PUBLIC`, grant/admin option,
role/grant broker/proxy/relay/readonly, owner `LOGIN`,
app/worker superuser/bypassrls/createrole/createdb/replication, password
literal, bỏ revoke `EXECUTE`/bảng, default auto-grant, RLS/`USING
(true)`, `search_path = 'public'`, membership inherit/admin true
hay app là thành viên owner, `CONNECT`/`TEMP` cho `PUBLIC`, bỏ/làm
yếu assert preflight, `OWNER TO`/`DISABLE TRIGGER`/`DROP`/`CASCADE`/
`SECURITY DEFINER`/tạo object/dynamic `EXECUTE`, và comment trong
comment chứa `$$` giấu `DROP`. Riêng vòng sửa review có fixture
cho từng assert mới: thu hẹp mảng index tường minh/constraint-
backed và nới đếm PK/UNIQUE, làm yếu liên kết TOAST
(`reltoastrelid`/`typelem`), bỏ `COLLATE "C"`/đảo thứ tự mảng
tên, cho grantee lạ vào ACL database/schema `public` (kể cả ACL
`public` null), bỏ `setrole = 0`/làm yếu assert
`current_setting('search_path')`, đảo `puballtables`/
`pg_publication_namespace`, thu hẹp mảng trigger exact
(tên:bảng:`app.function`), cho trigger disable (`tgenabled`), đổi
`prolang`/`provolatile`, và grant/tạo role `duetvault_relay`.
Vòng sửa tiếp theo thêm fixture cho từng assert exact mới: làm
yếu `setconfig`/`proconfig` từ equality xuống containment
(`=`/`IS DISTINCT FROM` → `@>`), bỏ assert `pg_parameter_acl`
hoặc cho `PUBLIC` vào danh sách grantee của nó, làm yếu đếm
`CONNECT` (bỏ `DISTINCT` hoặc bỏ đếm tổng), và cho ACL schema
`public` grantable/thiếu-trùng `USAGE`/`CREATE` (bỏ
`is_grantable`, bỏ `DISTINCT` hoặc bỏ đếm tổng privilege).
Vòng sửa Security tiếp theo thêm fixture cho từng assert mới:
bootstrap/0019 trên DB template, schema `app` có sẵn, bỏ/đảo assert
event trigger/subscription, cho `proacl`/`typacl` null (grant ngầm
`PUBLIC`) ngoài `app`, cho user mapping `PUBLIC`, đảo assert large
object/foreign server, cho `PUBLIC` vào `pg_parameter_acl` ở
bootstrap, làm yếu assert GUC all-roles, bỏ pin `search_path` của
owner/bỏ thu hồi `public` khỏi owner, làm yếu từng hash định nghĩa
(prosrc/trigger/cột/constraint/index), đảo `tgqual`, làm yếu
`tgargs`, nới đếm constraint `c`/`f`, cho drift `typacl` trong
`app`, bỏ default `TYPES`/`SCHEMAS` hay auto-grant `TYPES` cho app,
nới đếm pin `search_path` 4→3, làm yếu assert
`session_replication_role = 'origin'`. Vòng sửa Security recheck
tiếp theo thêm fixture cho từng assert mới: làm yếu assert
`pg_rewrite` (kèm `CREATE RULE ... DO INSTEAD`/`DO ALSO` bị reject
ở cả hai file), `pg_statistic_ext` theo namespace lẫn `stxrelid`
(kèm `CREATE STATISTICS`), `pg_inherits` parent lẫn child, FK
ngoài `app` có `confrelid` vào `app` lẫn FK `app` trỏ ra ngoài,
inventory RI trigger (tổng 452, tên function RI, `tgconstraint`,
đếm `DISTINCT tgfoid` mỗi FK), `prosupport`/`proleakproof`, và bỏ
schema/provider/deterministic khỏi hash collation hay schema khỏi
hash return type. Vòng sửa Security final thêm fixture namespace
identity: bỏ/đổi `pronamespace = app` ở mảng trigger lẫn hash
trigger, bỏ schema khỏi chuỗi `app.function` ở cả hai, đổi
namespace RI `pg_catalog` thành `app`, đảo assert `indrelid`
trong `app`, bỏ schema bảng khỏi hash index/bỏ assert
`indrelid` trong query hash index, làm yếu liên kết `conindid`
hay đổi namespace index `conindid`. Vòng này cũng sửa một dấu ngoặc đóng thừa có từ
trước ở cuối block function của 0019 (draft chưa parser-verified
nên hash cũ đóng băng cả lỗi đó; paren balance lex-aware của mọi
statement nay bằng 0, hash statement/file re-freeze theo). Vòng
sửa Security reverse-namespace thêm fixture cho hai assert neo
bảng chiều ngược: đảo `pronamespace <> app`/làm yếu neo
`tgrelid`/đảo filter `NOT tgisinternal` của trigger thừa ngoài
`app`, và đảo `relnamespace` của index/neo `indrelid`/join
`indexrelid` của index thừa ngoài `app`. Riêng
lexing dùng chung:
`split_statements` chỉ strip whitespace PostgreSQL
(space/tab/LF/CR/FF) ở mép statement, fixture NBSP/NEL/LS/EM-space
ở mép statement bị reject ở cả hai validator — trước đây
`str.strip()` của Python nuốt các ký tự đó dù PostgreSQL không coi
chúng là separator. Comment/reformat thuần được chấp nhận, nhưng
tương đương đó hẹp có chủ đích, không phải tương đương PostgreSQL
đầy đủ: `normalize()` không gấp đổi tên dollar-quote tag
(`$$` → `$body$`), chuỗi escape `E''`, chuỗi escape unicode
`U&''`, nối string literal qua dòng, hay BOM ở đầu file — mỗi thứ
đó bị reject fail-closed (lệch marker/hash) kể cả khi PostgreSQL
coi là cùng statement, và fixture ở cả hai validator (BOM/tag) và
0019 (`E''`/`U&''`/nối literal) đóng đinh các reject đó; runner
vốn gửi file nguyên văn byte UTF8/LF không BOM.
Không inventory/hash nào của 0001–0018 bị nới hay đổi (file cũ chỉ
dùng whitespace ASCII, toàn bộ checker chạy lại để chứng minh);
chỉ hash statement/file của bootstrap + 0019 được re-freeze theo
nội dung mới của chính hai file đó.

## Kiểm thử G1 còn nợ (DB thật, dữ liệu giả)

Âm tính (phải fail): kết nối app/worker vào DB khác/`template1`;
`CREATE TEMP TABLE`; tạo bảng trong `public`/`app`; app `UPDATE`
16 bảng cấm, `DELETE` ngoài 7 bảng, `TRUNCATE`/`REFERENCES`/
`TRIGGER`/`MAINTAIN` mọi bảng; worker `INSERT`/`DELETE` và
`SELECT` bảng account; gọi trực tiếp mọi function trừ
`guard_fail()`; `SET ROLE duetvault_owner` (và mọi `SET ROLE`
khác) từ app/worker phải fail, migrator `SET ROLE` sang
app/worker phải fail; migrator chạy migration không `SET ROLE`;
`SET session_replication_role = 'replica'` từ app/worker/
migrator (kể cả sau `SET ROLE duetvault_owner`) và qua
connection options phải fail;
publication `puballtables`/nêu schema `app`/nêu bảng `app`;
rule `DO INSTEAD` và `DO ALSO` trên bảng `app` tạo trước 0019,
extended statistics trong `app`/trên bảng `app` từ schema khác,
bảng con ngoài `app` kế thừa bảng `app` và bảng `app` kế thừa
bảng ngoài, FK bảng ngoài tham chiếu bảng `app` (và FK `app` trỏ
ra ngoài), RI trigger bị disable/thiếu/trùng hay internal trigger
lạ trên bảng `app`, function có `prosupport` khác 0 hay
`proleakproof`, collation trùng tên khác schema/provider/
determinism trên cột text, return type trùng tên ở schema khác,
trigger trỏ function trùng tên ngoài `app` (`SECURITY DEFINER`,
`PUBLIC` đã thu hồi), trigger không internal thừa trên bảng
`app` chạy function ngoài `app` (kể cả `SECURITY DEFINER`,
`PUBLIC` đã thu hồi) và index trên bảng `app` nằm ngoài `app`
tạo trước 0019, index trong `app` trồng trên bảng trùng
tên ngoài `app`, index `conindid` của PK/UNIQUE dời ra ngoài
`app`;
grantee lạ trên ACL database/schema `public`, `CONNECT` thiếu
một role login hoặc trùng entry từ grantor thứ hai, ACL
`public` thiếu `USAGE`/`CREATE` hoặc grantable; override
`search_path` all-roles (`setrole = 0`) hoặc qua connection
options; GUC thứ hai trong `setconfig`/`proconfig` (kể cả
`session_replication_role`) hoặc entry `pg_parameter_acl`
grant cho một trong 4 role/`PUBLIC` làm 0019 fail; trigger bị
disable; object lạ trong `pg_toast` thuộc
owner mà không phải toast của bảng `app`;
chạy lại bootstrap/0019; bootstrap khi role đã tồn tại bị nới
quyền, bootstrap/0019 trên `template0`/`template1`/`postgres`;
0019 khi có thêm bảng/function/policy/`SECURITY DEFINER`/
grant drift/default-privileges lạ; bảng mới do owner tạo mà
app/worker chạm được trước grant tường minh; drift ngoài `app`
từng loại làm bootstrap và 0019 fail: event trigger, subscription,
function `SECURITY DEFINER` (và function thường) executable bởi
`PUBLIC`/app/worker ngoài `app` kể cả `proacl` null, type ngoài
`app` với `typacl` null, bảng/view/sequence/schema ngoài `app`
grant cho `PUBLIC`/4 role, foreign server/wrapper grant hay user
mapping `PUBLIC`/4 role, large object grant cho `PUBLIC`/4 role,
publication/tablespace/language chạm 4 role, grant cho 4 role trên
DB khác, dòng GUC all-roles; drift định nghĩa trùng tên làm 0019
fail: sửa thân một guard (prosrc), đổi timing/event/deferrable
của trigger, thêm `WHEN`/trigger argument, đổi kiểu/nullability/
thứ tự/collation cột, thêm default/generated/identity, đổi tên/
loại constraint, nới FK action/deferrable, chuyển index sang bảng
khác/đổi unique/partial; enum type mới do owner tạo trong `app`
mà app/worker có `USAGE` (`has_type_privilege`) trước grant tường
minh, schema mới do owner tạo mà `PUBLIC`/app/worker có
`USAGE`/`CREATE`; migrator kết nối được giữa đợt khi đã đặt
`NOLOGIN`.

Dương tính (phải qua): chuỗi bootstrap → 0001…0019 trên DB trống;
bundle ghi đại diện bằng app qua guard/validator (kể cả đường
`PERFORM app.guard_fail()` khi guard từ chối); worker claim/hoàn
tất outbox + notification và đọc undeleted-refs; purge `DELETE`
đúng 7 bảng qua guard; migrator `SET ROLE duetvault_owner`
phải qua (đúng membership duy nhất) và chạy migration tiếp
theo giả lập; bảng `app` có TOAST thật không làm preflight
fail oan; `search_path` rỗng không phá tham chiếu
schema-qualified và function `proconfig`; extension nhà cung cấp
ngoài `app` đã thu hồi hết grant `PUBLIC`/4 role trên object của
nó không làm bootstrap/0019 fail oan (xét theo grant, không theo
tồn tại); enum/schema mới do owner tạo bắt đầu không grant cho ai
và grant tường minh sau đó dùng được.

## Residual / chưa chốt

- Chưa parse/áp dụng trên PostgreSQL 17 thật; cú pháp catalog trong
  preflight (`pg_auth_members` có `inherit_option`/`set_option` từ
  PG16, `aclexplode`, `pg_db_role_setting` gồm `setrole = 0`,
  `pg_parameter_acl`, `pg_publication_namespace`,
  `pg_database_owner`, `pg_event_trigger`, `pg_subscription`
  (`subdbid`, cột `subconninfo` không đọc), view
  `pg_user_mappings` (`umuser` oid, 0 là `PUBLIC`),
  `pg_largeobject_metadata`, `pg_foreign_data_wrapper`/
  `pg_foreign_server`, `pg_tablespace`, `pg_language`,
  `pg_rewrite` (`ev_class`), `pg_statistic_ext`
  (`stxnamespace`/`stxrelid`), `pg_inherits`
  (`inhparent`/`inhrelid`), `prosupport`/`proleakproof`,
  `tgconstraint` và tên/bốn-trigger-mỗi-FK (tổng 452) của RI
  trigger cho action `RESTRICT`/`NO ACTION`, `collprovider`/
  `collisdeterministic`/`collnamespace` của collation mặc định
  (`pg_catalog.default:d:true`),
  `sha256`/`convert_to`/`format_type`/`string_agg`, constraint
  trigger ghi trong `pg_constraint` với `contype = 't'` và
  `conname` bằng tên trigger, `attgenerated`/`attidentity` rỗng,
  `ALTER DEFAULT PRIVILEGES ... ON TYPES/SCHEMAS`) chờ G1 xác
  minh, kể cả hành vi `SET ROLE` với role setting của owner, TOAST
  ownership/row type/array type, ACL mặc định materialize
  của `datdba`/`pg_database_owner`, `prosrc` nguyên văn LF/UTF8
  qua runner, collation mặc định của cột text, và việc không entry
  `pg_parameter_acl` nào mặc định grant cho `PUBLIC`/4 role
  trên bản phân phối/nhà cung cấp đích.
- Định nghĩa không được khẳng định đầy đủ (xem bullet hash định
  nghĩa): biểu thức check/FK + cột đích FK, cột khóa/predicate/
  opclass/thứ tự index (kể cả function/operator ngoài `app` mà
  biểu thức check/predicate/opclass đó tham chiếu — khác với
  function trigger, trigger/index thừa neo bảng `app` từ
  ngoài `app`, `indrelid`/`conindid`, return type và
  collation đã khẳng định namespace exact ở trên),
  storage/compression/statistics của cột,
  `procost`/`prorows` của function chỉ dựa vào chuỗi migration đã
  review + hash tĩnh; preflight là điểm-thời-gian, role có quyền
  cao (admin/superuser/migrator owner-equivalent) sửa object sau
  preflight nằm ngoài phạm vi và phải bị chặn bằng vận hành
  (credential migrator offline/`NOLOGIN` giữa đợt, audit), không
  phải bằng grant.
- Catalog baseline được để yên có chủ đích: `pg_catalog`/
  `information_schema` giữ `PUBLIC USAGE`/đọc catalog stock và
  `PUBLIC USAGE` trên language, nên app/worker đọc được metadata
  catalog (tên object/role, một phần `pg_stat_activity`), gọi được
  function stock của `pg_catalog` gồm `pg_sleep`, advisory lock
  (`pg_advisory_lock` giữ khóa chặn tiến trình khác nếu trùng
  khóa), `lo_create` tạo large object mới thuộc chính role đó
  (large object có sẵn thì đã assert ACL/owner; tạo mới là đường
  tiêu thụ storage), `LISTEN`/`NOTIFY` mọi kênh, và `SET` các GUC
  mức user (`work_mem`…) — thu hồi các quyền stock này sẽ phá
  catalog/ứng dụng khác nên là quyết định vận hành riêng, không
  thuộc slice này. Object nhà cung cấp cài ngay trong
  `pg_catalog`/`information_schema` cũng nằm trong baseline tin
  cậy đó, assert ngoài-`app` không xét hai schema hệ thống.
- Chưa pin giới hạn tài nguyên theo role: `rolconnlimit = -1`
  được khẳng định exact (không trần kết nối theo role; trần nằm ở
  pool/`max_connections` vận hành, credential lộ mở được nhiều
  kết nối), và không pin `statement_timeout`/`lock_timeout`/
  `idle_in_transaction_session_timeout` theo role — dòng
  `setconfig` exact chỉ chứa `search_path=` nên thêm timeout bằng
  `ALTER ROLE` sẽ làm preflight slice sau fail cho tới khi pin
  được cập nhật có review; timeout hiện là việc của server/pooler/
  tầng gọi. Query dài/`pg_sleep`/khóa hàng trong phạm vi grant là
  residual DoS đã biết.
- `pg_hba.conf`/TLS/secret manager/rotation/`NOLOGIN` giữa đợt,
  `ALTER SYSTEM` (kể cả đặt `session_replication_role` ở mức
  server), thu hồi `PUBLIC` trên DB khác cùng cluster, ownership
  database bởi admin/superuser nhà cung cấp: vận hành, ngoài SQL
  này. Thứ tự khóa `pg_hba` trước, cấp credential sau là bắt buộc
  như đã ghi; credential migrator không vào env runtime/pooler.
- Migration runner + bảng lịch sử migration chưa thiết kế; runbook
  một-session/`ON_ERROR_STOP`/không tách-bỏ-lỗi ở trên là thủ công
  cho kiểm thử dùng-một-lần cho tới khi runner được thiết kế theo
  đúng các điều kiện đó.
- Credential app tập trung metadata mọi tài khoản (residual kiến
  trúc, xem trên); RLS/broker/proxy/relay/readonly hoãn với điều
  kiện mở lại đã nêu.
- Object tương lai (bảng/function/sequence/type/schema mới) bắt
  buộc grant tường minh + cập nhật ma trận checker trong cùng
  review; quên grant thì app fail-closed, đó là chủ đích. Payload
  outbox không chứa secret dạng rõ là nghĩa vụ tầng gọi vì worker
  đọc toàn bảng đó.
