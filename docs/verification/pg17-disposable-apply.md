# PostgreSQL 17: thử áp dụng schema trên một cluster trắng

**Phạm vi:** bootstrap 0000 và 22 migration trong một container không có mạng ngoài. Đây là bằng chứng PostgreSQL thực thi được DDL, đối chiếu lịch sử và một số quyền sau commit. Không phải executor production, đánh giá mật mã, kiểm thử mọi nghiệp vụ hay ký gate G0/G1. Không áp dụng lên DB có dữ liệu. Mỗi lần chạy dùng một cluster mới, không sửa hay backfill lịch sử cũ.

## Chạy lại

Tại thư mục gốc, với Python 3.12 và Docker đang chạy:

```sh
python3.12 -Bu tools/db/test_pg17.py
python3.12 -Bm unittest discover -s backend/db -p test_migration_runner.py
python3.12 -Bu backend/db/check_static.py
```

Harness tự tạo đúng một container bằng `docker run --detach --rm --network none --tmpfs /var/lib/postgresql/data:rw,size=384m -e POSTGRES_DB=duetvault_fixture -e POSTGRES_HOST_AUTH_METHOD=trust postgres:17`. Không nhận DSN, không mount dữ liệu host, không publish port. Trust chỉ dùng trong container dùng một lần. Harness dừng chính container nó tạo, kể cả khi SQL lỗi. Không ghi dữ liệu khách hay tạo tài khoản ứng dụng.

**Đường chạy:** admin chạy riêng `bootstrap/0000_roles.sql`. Sau đó một kết nối `duetvault_migrator` qua socket cục bộ lấy advisory lock, chuyển sang `duetvault_owner`, kiểm tra catalog và state trước khi đọc ledger. Với mỗi file, insert tham số hoá bằng `psql \bind`; dữ liệu UTF‑8 đã đối chiếu checksum được gửi nguyên file bằng một simple query qua `\gexec`. BEGIN lồng của file sinh cảnh báo **đã có transaction** như hợp đồng thiết kế. COMMIT của file commit cả DDL lẫn hàng state. Lỗi SQL dừng phiên, không sửa state. Kết nối mới sau lần áp dụng đầu chạy lại inventory, đọc đủ 22 tên và checksum và không chạy lại SQL.

## Trạng thái fixture sau slice 0025 (chưa chạy lại)

Fixture `tools/db/test_pg17.py` từng tụt ở `LAST_MIGRATION =
22` trong khi chuỗi đã tới 0025; slice 0025 bump fixture lên
25 (khớp chuỗi cuối) kèm assert ledger exact 25, catalog
exact mới (58 bảng, 86 hàm, 159 index, 116 trigger: 0023/0024
thêm năm bảng/bảy hàm/mười bốn index/mười trigger, 0025 ALTER
không đổi ròng) và assert ACL/catalog 0023–0025 (26 cột
payload nullable không default, mười lăm constraint validated
tên canonical không còn `_0025`, dedupe exact, `PUBLIC` không
EXECUTE bốn function thay thế), không nới assertion nào.
Fixture chạy chuỗi tới 0024 trước, plant từng dạng drift
định nghĩa trên bốn bảng đích của 0025 trong transaction
kèm hàng state 25 (28 plant: CHECK mở rộng/chưa validate/
cast cột sang text với hằng nguyên có quote/cast cột sang
date, FK đổi action, UNIQUE đổi cột khoá, index đổi
ordering/predicate/cast trong predicate/opclass-collation/
expression, trigger hẹp timing/thêm `WHEN`/`UPDATE OF`/
constraint trigger initially immediate, thân `guard_fail`
và hai function thông báo pin thêm
(`validate_notification_delivery`,
`guard_notification_delivery_undeleted_refs`) thay, ACL
bảng/cột/schema/function mở rộng gồm hai function đó, rule
`pg_rewrite`, collation cột đổi, domain `app.text` đứng thay
kiểu cột, cột dropped), đòi file 0025 fail preflight,
rollback từng plant và kiểm
ledger còn đúng 24 hàng, rồi mới áp 0025 sạch và chạy lại
không pending. Lượt chạy PG17 thật của fixture mới **chưa
chứng minh** (máy Dev không có Docker), gồm xác nhận hash
định nghĩa preflight suy từ text nguồn 0004/0014 khớp
deparse/catalog PG17 thật; bằng chứng dưới đây vẫn là lượt
0000–0022 lịch sử.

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
