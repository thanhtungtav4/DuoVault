# PostgreSQL 17: thử áp dụng schema trên một cluster trắng

**Phạm vi:** bootstrap 0000 và 33 migration trong một container không có mạng ngoài. Đây là bằng chứng PostgreSQL thực thi được DDL, đối chiếu lịch sử và một số quyền sau commit. Không phải executor production, đánh giá mật mã, kiểm thử mọi nghiệp vụ hay ký gate G0/G1. Không áp dụng lên DB có dữ liệu. Mỗi lần chạy dùng một cluster mới, không sửa hay backfill lịch sử cũ.

## Chạy lại

Tại thư mục gốc, với Python 3.12 và Docker đang chạy:

```sh
python3.12 -Bu tools/db/test_pg17.py
python3.12 -Bm unittest discover -s backend/db -p test_migration_runner.py
python3.12 -Bu backend/db/check_static.py
```

Harness tự tạo đúng một container bằng `docker run --detach --rm --network none --tmpfs /var/lib/postgresql/data:rw,size=384m -e POSTGRES_DB=duetvault_fixture -e POSTGRES_HOST_AUTH_METHOD=trust postgres:17`. Không nhận DSN, không mount dữ liệu host, không publish port. Trust chỉ dùng trong container dùng một lần. Harness dừng chính container nó tạo, kể cả khi SQL lỗi. Không ghi dữ liệu khách hay tạo tài khoản ứng dụng.

**Đường chạy:** admin chạy riêng `bootstrap/0000_roles.sql`. Sau đó một kết nối `duetvault_migrator` qua socket cục bộ lấy advisory lock, chuyển sang `duetvault_owner`, kiểm tra catalog và state trước khi đọc ledger. Với mỗi file, insert tham số hoá bằng `psql \bind`; dữ liệu UTF‑8 đã đối chiếu checksum được gửi nguyên file bằng một simple query qua `\gexec`. BEGIN lồng của file sinh cảnh báo **đã có transaction** như hợp đồng thiết kế. COMMIT của file commit cả DDL lẫn hàng state. Lỗi SQL dừng phiên, không sửa state. Kết nối mới sau lần áp dụng đầu chạy lại inventory, đọc đủ 33 tên và checksum và không chạy lại SQL.

## Thêm 0033 (25/12/2026)

- **Kết quả:** `tools/db/test_pg17.py` exit 0 với 33 migration, chạy lại 0
  pending, cả qua executor. Catalog cuối: 63 bảng, 88 hàm, 174 index, 119
  trigger. 7 plant của 0033 đều bị preflight từ chối.
- **Ca hàng thật** (`tools/db/login_checks.py`): 62 ca vi phạm ràng buộc,
  quyền exact của app, worker bị từ chối, tối đa 5 phiên khi 20 lượt đăng
  nhập chạy cùng lúc.
- **Môi trường:** PostgreSQL 17.12 từ conda-forge trên macOS arm64, chỉ
  socket cục bộ, lệnh `docker` thay bằng shim. Chưa chạy trên image
  `postgres:17` của CI. Không tick gate, không nâng AC.

## Chuỗi 0001–0032 áp sạch trên PG17 (25/12/2026)

- **Kết quả:** `tools/db/test_pg17.py` chạy trọn, exit 0. Bootstrap 0000
  và 32 migration commit; kết nối mới đọc đúng 32 tên/checksum, 0
  pending. Catalog cuối: 59 bảng, 87 hàm, 162 index, 118 trigger.
- **Plant:** 258 ca (29/27/19/33/34/38/38/40 cho 0025–0032), ca nào cũng
  dựng được, bị từ chối bằng chính ngoại lệ preflight của file đó và
  không để lại gì trong ledger. Mỗi file đều áp sạch ngay sau các plant của
  nó, nên lời từ chối không phải do preflight hỏng sẵn.
- **Lỗi thật mà lượt chạy lộ ra, đã sửa cùng đợt:**
  - 0019: thu hồi quyền mặc định trên hàm/kiểu bằng `IN SCHEMA` không có
    tác dụng. Chuyển thành cấp toàn cục.
  - 0026, 0031, 0032: `CASE … THEN` không ngoặc trong điều kiện `IF` làm
    PL/pgSQL báo lỗi cú pháp.
  - 0029–0032: `text || tgenabled` mơ hồ toán tử, thêm `::text`.
  - 0026–0032: pin preflight lệch catalog thật (trigger khoá ngoại nội bộ,
    `IN` trên cột bigint, collation cột text, `pg_default_acl`, ACL của
    kiểu hàng/mảng). Pin được suy lại từ SQL nguồn rồi mới đối chiếu
    với catalog, không chép digest từ DB.
  - Fixture: sáu plant overload khai hàm trigger có tham số, vài plant
    `ALTER TABLE` khi còn trigger hoãn, trùng `device_id`/`account_id` với
    hàng seed.
- **Hai lỗi nghiệp vụ mà 0030 và 0031/0032 viết ra để sửa** đều tái hiện
  được trên bản cũ và hết trên bản mới.
- **Môi trường:** PostgreSQL 17 từ gói npm `@embedded-postgres/darwin-arm64`
  17.12.0-beta.19, chạy trực tiếp trên macOS arm64, chỉ socket cục bộ, dữ
  liệu giả. Docker trên máy đo bị treo nên lệnh `docker` của harness được
  thay bằng shim trỏ tới cluster tạm này.
- **CI:** job “PostgreSQL 17 fresh apply and resume” của PR #21 chạy cùng
  fixture trên image `postgres:17` (Linux) tại `a13ce7e` và đạt (run
  51736359744). Sau khi gộp, CI push `main` tại `7001806` cũng đạt cả bốn
  job (run 51739140838), bước áp migration chạy thật, không bị bỏ qua.
- **Runbook 0028:** 12 kiểu lệch ACL kiểu và quyền mặc định, thử riêng trên
  cluster tạm ở mốc 0027: kiểu nào cũng bị 0028 từ chối, và lệnh sửa ghi
  trong runbook đưa DB về trạng thái 0028 chấp nhận.
- **Không chứng minh:** executor production, quyền trên nhà cung cấp đích,
  nâng cấp DB có dữ liệu, hay gate G0/G1. Không tick gate, không nâng AC.

Các mục dưới là lịch sử tại thời điểm ghi; chỗ nào nói “chưa chạy/chưa
proven” cho 0025–0032 thì đọc theo kết quả trên.

## Bằng chứng lịch sử PR #19 trước khi sửa preflight (nền 8cdd08e)

- Nền: `8cdd08e37469822d96a8a69f066480a47fe81663`. Chạy
  `/usr/local/bin/python3 -Bu tools/db/test_pg17.py` trên Mac với
  Python **3.13.7**, Docker client/engine **29.10.1** và
  PostgreSQL **17.12** (Debian, Linux aarch64), image
  `postgres@sha256:97fb53376be3e4fb1a8a61421daa69dcc3bf2fa39bda3259f5245f9a455af1a9`.
  Chỉ dữ liệu giả trong container tạm không mạng, port hay volume host.
- Ban đầu bootstrap + 24 version commit đúng tên/checksum. Ca tạo
  trigger giả dừng vì `DELETE trigger's WHEN condition cannot reference NEW values`.
  Fixture dùng `WHEN (false)` cho hai trigger nhiều sự kiện: catalog
  vẫn có `tgqual`, không đổi loại/sự kiện hoặc hạ yêu cầu preflight.
  Ca tạo index giả tiếp theo bị từ chối vì `timestamptz::date`
  phụ thuộc timezone phiên. Dùng UTC cố định trước khi chuyển sang
  date: vẫn là predicate có phép chuyển kiểu và PG cho dựng index.
- Sau sửa fixture, cả 28 ca 0025 tạo được, các lượt đều abort rồi
  rollback về đúng ledger 24. Tuy nhiên **lượt sạch, không plant**, cũng
  fail ở preflight 0025. Không coi đây là bằng chứng rằng từng ca plant
  dừng vì kiểm tra riêng nhắm tới nó. Chưa áp được 0025–0028, chưa có
  bằng chứng 28/28, 0 pending hay ACL/catalog cuối trên PG17 thật.
- Đọc catalog ở một cluster sạch thứ hai, ngay sau 0024: chỉ digest
  constraints trong khối 0025 lệch; indexes, user/internal FK triggers
  và columns đều khớp. PG17 trả 19 trường cho 47 CHECK (có
  `conkey`), còn checker dựng 18; 8 FK có `conindid` trỏ đến index
  được tham chiếu, checker kỳ vọng `-`. Sau khi so các trường tương
  ứng còn ba biểu thức CHECK notification deparse khác kỳ vọng.
  Không sửa migration SQL, checker, quyền, điều kiện hoặc gate.
- **Bằng chứng DML độc lập, chỉ ở schema đến 0024:** đăng nhập
  `duetvault_app`, tạo một tài khoản giả kèm đầu ledger và mục thứ
  nhất trong một transaction rồi commit. Tạo bộ thứ hai rồi rollback.
  Kết nối mới đọc đúng `1|1|1` dòng ở ba bảng. Đây không phải bằng
  chứng cho thay đổi từ 0025 trở đi hoặc cho ứng dụng production.

## Trạng thái fixture sau slice 0028 (Dot PR #19: dừng ở preflight 0025)

Schema `0023–0028` là nháp chưa áp PG17 thật (`0025–0027` là
slice ALTER, `0028` audit-only), mốc code `8cdd08e`
(23/12/2026, trước commit đồng bộ docs này), chờ Dot
cross-review. Tin mới từ Dot PR #19: lượt PostgreSQL 17
thật dừng sạch ở preflight `0025` — 55/64 constraint records
lệch derivation (47 CHECK `conkey`, 8 FK `conindid`, 3 CHECK
expression khác), nên `0025–0028` chưa áp/chưa proven trên
PG17 thật; bằng chứng thật vẫn `0000–0022`. Derivation
preflight `0025–0027` đã sửa phía checker (CHECK `conkey`
theo thứ tự attnum, FK `conindid` là index PK/UQ tham chiếu
parse từ chuỗi đóng băng, `::numeric` chèn theo rule kiểu
cạnh `EXTRACT(EPOCH …)`, digest literal cập nhật theo
derivation), chờ Dot chạy lại PG17 thật + cross-review;
chưa proven. Fixture
`tools/db/test_pg17.py` từng tụt ở
`LAST_MIGRATION = 22` trong khi chuỗi đã tới 0025; slice 0025
bump fixture lên 25, slice 0026 lên 26, slice 0027 lên 27 và
slice 0028 lên 28 (khớp chuỗi cuối) kèm assert ledger exact
theo `LAST_MIGRATION` trong code fixture, catalog exact như
assert hiện tại của fixture (59 bảng, 87 hàm, 162 index, 118
trigger: 0023/0024 thêm năm bảng/bảy hàm/mười bốn index/mười
trigger, 0025 ALTER không đổi ròng, 0026 thêm một bảng/một
hàm/ba index/hai trigger, 0027 ALTER, 0028 audit-only) và
assert ACL/catalog 0023–0028 (26 cột payload 0025, mười cột
slot pending 0026 nullable không default, constraint
validated tên canonical không còn `_0025`/`_0026`, dedupe
exact, bảng begin-refs exact cột/index, `PUBLIC` không
EXECUTE function thay thế và mới), không nới assertion nào.
Các đếm catalog trên là assert khai trong fixture chưa
proven trên PG17 thật (lượt Dot PR #19 dừng ở preflight
`0025`), không phải catalog đã đo trên PG17. Theo thiết kế
fixture: chạy chuỗi tới 0024 trước, plant 29 dạng drift định
nghĩa trên bốn bảng đích của 0025 kèm hàng state 25, đòi file
0025 fail preflight, rollback từng plant, áp 0025 sạch; rồi
plant 27 dạng drift trên hai bảng đích của 0026, function
pin, bảng begin-refs có sẵn và hai plant default-privileges
(owner schema `app` grant SELECT bảng→worker, UPDATE
bảng→app — auto-grant sẽ áp lên refs lúc CREATE nếu preflight
không pin exact hàng `pg_default_acl` slice 0019 cho bốn
role) kèm hàng state 26, đòi file 0026 fail preflight,
rollback từng plant, áp 0026 sạch; rồi 19 plant preflight
0027 trên một bảng đích, function pin, cột canceller có sẵn
và hai plant default-privileges như 0026 kèm hàng state 27,
đòi file 0027 fail preflight, rollback từng plant, áp 0027
sạch, cộng sau lượt áp sạch đó hai plant hàng thật trục
canceller bị `kind_values` reject đúng tên constraint cùng
hai hàng đối chứng được nhận, trong một transaction
rollback; rồi 33 plant ACL/inventory 0028 trên object
0020–0024 (worker/app/PUBLIC/migrator/`pg_read_all_data`
thừa, app grantable, worker EXECUTE/USAGE type, column ACL,
default-privileges plant, revoke grant app hợp lệ, revoke
owner-entry, sequence trồng, rename bảng đích, view +
function security-definer grant worker, bảng/index/trigger
thừa, rewrite rule, policy, inheritance child, swap hai bảng
cùng ACL profile, drop-recreate rỗng cùng tên + grant,
publication `FOR TABLES IN SCHEMA app`, view + function
security-definer trong schema `migration`, disable guard
trigger, add-then-drop column, schema non-system mới,
composite type standalone, FK retarget sang bảng giả cùng
tên `migration.accounts`, FK ngoài từ bảng giả cùng tên
`migration.account_locks`) kèm hàng state 28, đòi file 0028
audit reject từng plant; 32 plant rollback trong transaction,
riêng publication `FOR TABLES IN SCHEMA app` cần superuser
(migrator/owner NOSUPERUSER, CREATE trên database không đủ)
nên admin disposable của container trồng committed qua
one-shot psql `postgres` theo pin `ADMIN_PLANTS`, migration
vẫn chạy session migrator, rồi rollback session migrator
trước, `DROP PUBLICATION planted_pub` (không `IF EXISTS`)
trong `finally` và verify 0 hàng `planted_pub` cùng 0 hàng
namespace của schema `app` rồi mới kiểm reject + ledger 27;
áp 0028 sạch
và chạy lại không pending. Toàn bộ plant/áp sạch ở đoạn này
là mô tả thiết kế fixture trong code; lượt chạy thật của Dot
(PR #19) dừng sạch ở preflight `0025` trước các bước đó, nên
chưa proven. Residual gap 0020–0024: năm slice đó không pin
`pg_default_acl` và chỉ revoke PUBLIC, nên plant
default-privileges trước lúc chúng áp dụng có thể đã tự cấp
worker/app thừa lên object của chúng; fixture chạy chuỗi
sạch và pin 0026 không chứng minh/dọn hồi tố ACL các object
đó. Slice 0028 audit-only đối chiếu exact ACL 12 bảng/17
function/24 type row+array của 0020–0024, schema `app`,
`pg_default_acl`, attacl/TOAST, fail-closed không
auto-revoke (repair theo runbook ops trong design note) —
nhưng 0028 là nháp chưa áp PostgreSQL 17 thật, pin
`typacl` array type chưa được xác nhận trên PG17 thật, nên
chưa tuyên bố đóng gap ACL trước khi có lượt PG17 thật áp
sạch tới 0028; vẫn cần lượt chạy thật đó (và ops repair nếu
audit phát hiện lệch). Lượt chạy PG17 thật của Dot (PR #19)
dừng sạch ở preflight `0025` — 55/64 constraint records lệch
derivation (47 CHECK `conkey`, 8 FK `conindid`, 3 CHECK
expression khác) — nên `0025–0028` chưa áp/chưa proven,
fixture mới (`LAST_MIGRATION = 28`) **chưa chứng minh**, gồm
xác nhận hash định nghĩa preflight suy từ text nguồn
0004/0014 và 0002 khớp deparse/catalog PG17 thật;
derivation `0025–0027` đã sửa phía checker như trên, chờ
Dot chạy lại PG17 thật + cross-review; bằng chứng dưới
đây vẫn là lượt 0000–0022 lịch sử.

## Trạng thái fixture sau slice 0029–0032 (chưa chạy PG17 thật)

Slice 0029 (sửa validator nhận phiên relay: hai disjunct
pairing đọc `NEW.transfer_id` trong main OR-chain làm
snapshot đầu sổ lỗi tại commit, không bundle admission
nào commit được) và slice 0030 (sửa validator khóa tài
khoản cùng anti-pattern: hai IF per-snapshot AND-guard
đọc `NEW.last_operation_*` ngoài hàng đầu sổ làm snapshot
operation/lịch sử và DELETE lịch sử lỗi tại commit, không
chuyển khóa nào commit được, genesis đơn độc commit
được) đều là function-replace repair append-after-grants,
và slice 0031 (thu hồi máy chính bằng khóa khôi phục:
ma trận 0002 và validator 0026 chỉ nhận mật khẩu két/
sinh trắc học ở nhánh revoke nên thao tác domain thừa
nhận không commit được; ALTER thay ma trận bằng bản
`_0031` NOT VALID → drop bản cũ → validate → rename với
đúng một hunk nhánh revoke, cộng function-replace
validator 0026 với hunk gương) và slice 0032 (trục thao
tác cuối của sổ thiết bị: mười hai cột axes nullable, ma
trận thay bằng giao thức `_0032` cạnh ids/whole-seconds,
guard 0026 và validator 0031 cộng hunk; sửa defect begin
đầu tiên trên đầu genesis) cũng không đổi ròng catalog
bảng/hàm/index/trigger: fixture `tools/db/test_pg17.py`
đã bump `LAST_MIGRATION` 28→29→30→31→32, catalog assert giữ
nguyên 59 bảng, 87 hàm, 162 index, 118 trigger, không
nới assertion nào. Theo thiết kế fixture: sau 0028, plant
34 dạng drift trên object 0029 pin kèm hàng state 29, đòi
file 0029 fail preflight, rollback từng plant, áp 0029
sạch; rồi một bundle genesis exact (tài khoản, sổ thao
tác tài khoản genesis và đầu khóa genesis) commit thật
và đứng suốt phần còn lại của fixture (trạng thái duy
nhất body 0020 nhận, để lượt áp sạch 0030 chứng minh
preflight 0030 nhận hàng đầu genesis chứ không chỉ bảng
rỗng; sổ thao tác genesis là phần qua
`validate_account_ledger` tại COMMIT, và mọi đếm hàng
plant sau đó mang baseline một tài khoản/một đầu khóa/
một đầu sổ/một mục sổ), một bundle chuyển khóa hợp lệ
ép snapshot operation immediate dưới body 0020 đòi lỗi
(defect thật, rollback), plant 38 dạng drift trên
object 0030 pin —
gồm hàng operation, hàng lịch sử, hàng đầu qua genesis,
đầu genesis lệch mốc tạo tài khoản một giây trồng qua
guard tắt-rồi-bật lại (validator-valid, chỉ pin mốc tài
khoản của preflight reject được) trồng cạnh đầu genesis
seed và mốc tạo tài khoản seed null hoá qua drop NOT
NULL + guard tài khoản tắt-rồi-bật lại (chỉ so sánh
null-safe `IS DISTINCT FROM` reject được) — kèm hàng
state 30, đòi
file 0030 fail preflight, rollback từng plant, áp 0030
sạch; rồi trước khi 0031 áp, bundle enroll hai thiết bị
cạnh bundle genesis seed và thao tác thu hồi máy chính
bằng khóa khôi phục bởi máy phụ active phải fail đúng
CHECK ma trận 0002 theo tên (defect thật, rollback),
plant 38 dạng drift trên object 0031 pin — gồm ma trận
nới/chưa validate, constraint `_0031` sót và hàng đầu
revoke `recovery_key` trồng qua ma trận đã drop — kèm
hàng state 31, đòi file 0031 fail preflight, rollback
từng plant, áp 0031 sạch; rồi một bundle enroll
grandfather (axes chưa tồn tại, reauth null) commit thật
và đứng suốt phần còn lại của fixture (mọi đếm hàng plant
sau đó mang baseline hai tài khoản/một đầu sổ thiết bị/hai
mục thiết bị/hai đầu sổ thao tác/ba mục sổ cạnh đầu khóa
seed), begin đầu tiên trên đầu genesis phải fail đúng
CHECK ma trận 0031 theo tên (defect thật, rollback),
plant 40 dạng drift trên object 0032 pin — gồm constraint
`_0032` sót, hàng đầu kind null qua genesis và hàng đầu
promote backup reauth `vault_password` trồng qua ma trận
đã drop, cùng enroll tin cậy do máy phụ duyệt ghi qua ma
trận/guard cũ — kèm hàng state 32, đòi file 0032 fail
preflight, rollback từng plant, áp 0032 sạch (đầu
grandfather seed qua ma trận mới với mười hai axes null)
và chạy lại không pending.
Sau lượt áp sạch, plant
hàng relay của 0029 (genesis đầu sổ, bundle admission hợp
lệ, bundle thiếu meter bị reject) và plant hàng khóa của
0030 (genesis, bundle khóa hợp lệ và bundle initiate kèm
lịch sử phán tại trạng thái commit, bundle thiếu hàng
operation/lịch sử, bundle initiate-cancel-reinitiate
thiếu riêng hàng lịch sử initiate đầu (chỉ đòi lịch sử
per-snapshot reject được) và snapshot DELETE lịch sử bị
reject) và plant hàng thiết bị của 0031 (thu hồi máy
chính bằng khóa khôi phục bởi máy phụ active và thu hồi
máy phụ bằng mật khẩu két phán tại trạng thái commit;
thu hồi máy phụ bằng khóa khôi phục bị CHECK ma trận
theo tên và, ma trận drop trong transaction plant, bị
validator đã thay đơn độc reject; actor đã thu hồi bị
guard đầu sổ reject; actor là chính đích, actor vắng
mặt và `was_primary` false cạnh đích máy chính bị CHECK
ma trận theo tên reject) và plant hàng axes của 0032
(begin đầu tiên trên genesis, enroll đủ axes tin cậy và
khôi phục, promote backup đủ axes, begin trên đầu
grandfather, begin và cancel sau enroll ở giây muộn hơn
phán tại trạng thái commit; axes một phần, biometric
backup, writing snapshot và stale restore bị CHECK ma
trận theo tên reject, axes một phần và stale restore tắt
guard trong plant để isolate ma trận khỏi guard reject
đến trước; actor tin cậy sai máy chính bị guard đầu sổ
reject; catalog đầu sổ 39 cột/14 constraint) ép
validator immediate trong transaction rollback.
Toàn bộ đoạn này là mô tả thiết kế fixture trong code:
**0029, 0030, 0031 và 0032 chưa áp, chưa proven trên
PostgreSQL 17 thật** trong môi trường viết slice này (không Docker/
PostgreSQL 17), và bằng chứng thật ở các mục dưới vẫn là
lượt lịch sử tới 0022 cùng lượt PR #19 dừng ở preflight
0025 sau khi 0000–0024 commit. Chỉ lượt fixture chạy
xanh trên PG17 thật — gồm plant lỗi body cũ trước 0030,
đầu genesis seed qua preflight 0030, bundle khóa/
initiate qua validator đã thay, plant lỗi ma trận cũ
trước 0031 và bundle thu hồi máy chính bằng khóa khôi
phục qua ma trận/validator đã thay, seed grandfather và
plant lỗi begin đầu tiên trước 0032 cùng bundle axes đủ
qua ma trận/guard/validator 0032 — mới đóng hai defect
validator 0024 và 0020 cùng defect ma trận/validator
revoke `recovery_key` và defect trục thao tác cuối/begin
đầu tiên; tài liệu này không tuyên bố đã
đóng, không tick gate, không nâng AC.

## Bằng chứng 0000–0022

- Nền trước khi sửa: **538fdd4eaab629412a03e6dab88cf60f04a73614**.
- Docker client/engine **29.10.1**, Python **3.13.7**, psql/server PostgreSQL
  **17.12** (Debian 17.12-1.pgdg13+1, Linux aarch64), image
  `postgres@sha256:97fb53376be3e4fb1a8a61421daa69dcc3bf2fa39bda3259f5245f9a455af1a9`.
  Job CI `PostgreSQL 17 fresh apply and resume` chạy lại harness trên
  Linux x86_64 và in version/digest của chính lượt đó.
- Lỗi trên nền: harness cũ còn đợi 19 version nên dừng
  `unexpected pending migrations`. Khi chỉ mở kỳ vọng trong bộ nhớ
  để thử chuỗi SQL chưa sửa, 0000 và 0001–0019 qua; 0020 dừng
  `syntax error at end of input` tại biểu thức CASE trong điều kiện
  của `validate_account_lock()`.
- Sửa hai ký tự ngoặc quanh CASE để PG17 đọc cả biểu thức; các nhánh
  CASE và công thức generation giữ nguyên. Chỉ cập nhật ba fingerprint
  tĩnh của đoạn nguồn thay đổi, không nới kiểm tra. SQL 0001–0019,
  0021 và 0022 không đổi; không thay GRANT/REVOKE.
- Lệnh đã chạy tại gốc repo: `/usr/local/bin/python3 -Bu tools/db/test_pg17.py`,
  `/usr/local/bin/python3 -B backend/db/test_migration_runner.py` và
  `/usr/local/bin/python3 -Bu backend/db/check_static.py`. Lượt đầu
  `applied now=22; exact ledger=22; pending=0`; kết nối lại
  `applied now=0; exact ledger=22; pending=0`.
- Catalog của cả hai lượt có **53 bảng**, **79 hàm**, **145 index** và
  **106 trigger không phải trigger nội bộ**. App có SELECT/INSERT trên
  53 bảng; app/worker vẫn không có USAGE trên schema migration. Fixture
  đối chiếu owner và quyền của bảy bảng/mười hàm mới: app chỉ có quyền
  bảng như đã khai trong ba slice, worker/PUBLIC không có quyền trên
  các object mới, không có grantee ngoài dự kiến hay cấp quyền tiếp.

## Bằng chứng lịch sử 0000–0019 (PR #15)

- Base trước khi sửa: `2774d740efb51528ad0da20ef99bb6bfb5b38abd`.
- Máy thử: Docker client/engine 29.10.1, Python 3.12.13, psql/server PostgreSQL **17.12**, Debian 17.12-1.pgdg13+1, Linux aarch64. Image digest: `sha256:97fb53376be3e4fb1a8a61421daa69dcc3bf2fa39bda3259f5245f9a455af1a9`. CI ghi lại thông tin của lượt Linux riêng (tag 17 có thể cập nhật patch).
- Trước sửa: 0000 dừng với `ACL arrays must be one-dimensional`. Những lỗi tiếp theo trên PG17 nằm ở kiểm kê state/regex, biểu thức CASE của PL/pgSQL và kiểm tra catalog của 0019.
- Sau sửa: `applied now=19; exact ledger=19; pending=0`; lần thứ hai `applied now=0; exact ledger=19; pending=0`. Cả hai lần kiểm được 46 bảng, 69 hàm, app có SELECT/INSERT trên 46 bảng, app và worker không có USAGE trên schema lịch sử. Lần chẩn đoán chạy tiếp sau khi 0019 fail chỉ thấy 0019 còn pending, không có hàng state commit một mình.
- Không thêm/bớt ma trận GRANT. Các sửa là ngoặc cho CASE, cách PG17 biểu diễn search_path/ACL/deparse CHECK, neo regex cuối chuỗi, kiểu dữ liệu catalog và cờ theo loại constraint. Vẫn kiểm riêng 401 CHECK, 113 FK (5 deferred) và 44 constraint trigger deferred. Các hash thân hàm thay đổi do ngoặc được tính từ SQL nguồn độc lập rồi đối chiếu với DB thật.

**Giới hạn:** không kiểm PITR, restore, connection pool, vận hành credential, lưu lượng ứng dụng, nâng cấp từ DB khác hoặc failover; không coi việc DDL thành công là bằng chứng cho các mục đó.
