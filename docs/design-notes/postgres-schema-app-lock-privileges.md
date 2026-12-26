# Design note: Role app thiếu quyền khóa hàng (0034)

Ngày 25/12/2026; schema nháp, dữ liệu giả, không phải bằng chứng
G0/G1, không tick gate, không nâng AC hay khóa crypto.

## Phạm vi

Role app có quyền đọc/append nhưng không có UPDATE một số bảng
append-only. 0034 thay năm guard invoker tại chỗ để loại các
khóa hàng thừa ở bảng đó. Giữ khóa trên bảng mutable và giữ
nguyên thân hàm ngoài các mệnh đề khóa được bỏ. Các child
guard vẫn khóa head; thao tác trên head giữ khóa tới hết giao
dịch. Bảng append-only không nhận UPDATE/DELETE từ app/worker,
và thêm quyền là không được phép. Không SECURITY DEFINER.
Preflight pin phiên executor, chain, hàm cũ và trigger tương
ứng; CREATE OR REPLACE giữ chủ sở hữu, ACL và search_path.

Notification có bảng cha mutable. 0034 thay guard thứ sáu để
chỉ nhận refs khi parent được sinh trong cùng giao dịch cấp
cao nhất, dùng xmin và pg_current_xact_id()::xid, không NULL.
Giữ các điều kiện cũ về state/generation/source/outcome/clock.
Không sửa deferred validator, không thêm khóa hay quyền. Parent
và ít nhất một ref hợp lệ phải được ghi trong cùng transaction;
**không bọc parent genesis trong SAVEPOINT** (xmin là subxid,
fail closed kể cả sau release); child trong SAVEPOINT khi parent
tạo ngoài thì được. Không thêm ref ở một giao dịch về sau. Đây là
hợp đồng writer của adapter G1, không phải chứng minh adapter đã
nối thật. Ca CHECK NULL
0032 bị validator hiện có chặn tại trạng thái commit; không
sửa constraint hoặc hai slice khác trong đợt này.

## Kiểm chứng

- Fixture PG17 với dữ liệu giả, SET ROLE app/worker, chứng minh
  lỗi quyền trước và ghi thành công qua sáu guard đã sửa sau,
  validator chạy thật, gồm notification COMMIT và savepoint. Probe role worker xác nhận không mở
  quyền ở các bảng đó. Thực thi và cleanup trong DB disposable.
- Checker tĩnh derivation từ grant + event trigger + thân hàm
  mới nhất; kiểm row-locks theo role, tôn trọng OF alias;
  mọi lỗi bị từ chối. Inventory bootstrap/migrations phải khớp
  chính xác các suite, thừa hoặc thiếu file đều đỏ. Không phải
  parser PostgreSQL tổng quát.
- Inventory và ACL không đổi; cập nhật fingerprint catalog và
  mức migration, không dùng readiness làm chứng minh ACL.

## Migration bất biến

Theo quyết định Ember ngày 25/12/2026, `0019` và `0025–0032`
đã sửa tại chỗ vì chưa có CSDL cần giữ dữ liệu. CSDL tạo trước
`2afd837` phải tạo lại, không repair. Từ nay migration vào
`main` bất biến, ngoại lệ không thành tiền lệ. Xem
[quy định schema](../../backend/db/README.md).
