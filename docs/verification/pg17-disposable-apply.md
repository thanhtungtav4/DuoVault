# PostgreSQL 17: thử áp dụng schema trên một cluster trắng

**Phạm vi:** bootstrap 0000 và 19 migration trong một container không có mạng ngoài. Đây là bằng chứng PostgreSQL thực thi được DDL, đối chiếu lịch sử và một số quyền sau commit. Không phải executor production, đánh giá mật mã, kiểm thử mọi nghiệp vụ hay ký gate G0/G1. Không áp dụng lên DB có dữ liệu. Mỗi lần chạy dùng một cluster mới, không sửa hay backfill lịch sử cũ.

## Chạy lại

Tại thư mục gốc, với Python 3.12 và Docker đang chạy:

```sh
python3.12 -Bu tools/db/test_pg17.py
python3.12 -Bm unittest discover -s backend/db -p test_migration_runner.py
python3.12 -Bu backend/db/check_static.py
```

Harness tự tạo đúng một container bằng `docker run --detach --rm --network none --tmpfs /var/lib/postgresql/data:rw,size=384m -e POSTGRES_DB=duetvault_fixture -e POSTGRES_HOST_AUTH_METHOD=trust postgres:17`. Không nhận DSN, không mount dữ liệu host, không publish port. Trust chỉ dùng trong container dùng một lần. Harness dừng chính container nó tạo, kể cả khi SQL lỗi. Không ghi dữ liệu khách hay tạo tài khoản ứng dụng.

**Đường chạy:** admin chạy riêng `bootstrap/0000_roles.sql`. Sau đó một kết nối `duetvault_migrator` qua socket cục bộ lấy advisory lock, chuyển sang `duetvault_owner`, kiểm tra catalog và state trước khi đọc ledger. Với mỗi file, insert tham số hoá bằng `psql \bind`; dữ liệu UTF‑8 đã đối chiếu checksum được gửi nguyên file bằng một simple query qua `\gexec`. BEGIN lồng của file sinh cảnh báo **đã có transaction** như hợp đồng thiết kế. COMMIT của file commit cả DDL lẫn hàng state. Lỗi SQL dừng phiên, không sửa state. Kết nối mới sau lần áp dụng đầu chạy lại inventory, đọc đủ 19 checksum và không chạy lại SQL.

## Bằng chứng quan sát

- Base trước khi sửa: `2774d740efb51528ad0da20ef99bb6bfb5b38abd`.
- Máy thử: Docker client/engine 29.10.1, Python 3.12.13, psql/server PostgreSQL **17.12**, Debian 17.12-1.pgdg13+1, Linux aarch64. Image digest: `sha256:97fb53376be3e4fb1a8a61421daa69dcc3bf2fa39bda3259f5245f9a455af1a9`. CI ghi lại thông tin của lượt Linux riêng (tag 17 có thể cập nhật patch).
- Trước sửa: 0000 dừng với `ACL arrays must be one-dimensional`. Những lỗi tiếp theo trên PG17 nằm ở kiểm kê state/regex, biểu thức CASE của PL/pgSQL và kiểm tra catalog của 0019.
- Sau sửa: `applied now=19; exact ledger=19; pending=0`; lần thứ hai `applied now=0; exact ledger=19; pending=0`. Cả hai lần kiểm được 46 bảng, 69 hàm, app có SELECT/INSERT trên 46 bảng, app và worker không có USAGE trên schema lịch sử. Lần chẩn đoán chạy tiếp sau khi 0019 fail chỉ thấy 0019 còn pending, không có hàng state commit một mình.
- Không thêm/bớt ma trận GRANT. Các sửa là ngoặc cho CASE, cách PG17 biểu diễn search_path/ACL/deparse CHECK, neo regex cuối chuỗi, kiểu dữ liệu catalog và cờ theo loại constraint. Vẫn kiểm riêng 401 CHECK, 113 FK (5 deferred) và 44 constraint trigger deferred. Các hash thân hàm thay đổi do ngoặc được tính từ SQL nguồn độc lập rồi đối chiếu với DB thật.

**Giới hạn:** không kiểm PITR, restore, connection pool, vận hành credential, lưu lượng ứng dụng, nâng cấp từ DB khác hoặc failover; không coi việc DDL thành công là bằng chứng cho các mục đó.
