# G4/O10 — diễn tập PITR PostgreSQL 17 cục bộ

Phạm vi theo [spec §12.1](../../spec/spec-ung-dung-ket-anh-video.md) và
[G3/G4](../process/gates.md): O10 đặt RPO ≤15 phút, RTO ≤4 giờ. Đây là bằng
chứng **hẹp trên dữ liệu giả, một container local**, không phải triển khai
backup, không thay kết luận G3/G4, không tick AC. Sao lưu vật lý hiện có
([local evidence](../../infra/staging/LOCAL-EVIDENCE.md)) chưa có WAL liên
tục được lưu mã hóa/đa vùng. Lát này không sửa công cụ staging hay chọn nơi
lưu trữ, không kết nối production.

## Tái hiện

Trên máy đã có Docker local Unix và image PostgreSQL 17 trong cache:

```sh
python3 -u tools/db/test_pg17_pitr.py
```

Không kéo image, không nhận DSN hoặc đường dẫn dữ liệu, không mount host,
không mở cổng/mạng, không dùng secret. Container tự đặt nonce label, giới
hạn tài nguyên, chạy postgres bằng user postgres; nguồn, base, các WAL và
bản phục hồi nằm trên tmpfs riêng của fixture. Chỉ dừng container đó.
Runner từ chối `DOCKER_HOST`/`DOCKER_CONTEXT` override hoặc endpoint không
phải Unix local; pin image ID trước chạy. Không dùng runner với cluster
thật. `archive_timeout=5s` và thư mục archive local là thiết lập **chỉ cho
fixture**; không phải giao thức lưu WAL bền, cũng không phải cấu hình được
phê duyệt cho staging hoặc production.

## Oracle và tiêu chí từ chối

1. Dùng migration executor thật áp bootstrap/migration; plan phải đủ
   74 bản, 0 pending tại mốc này. Lấy nguyên migration ledger, kiểm
   fingerprint SQL và pin thật bằng app role, bao gồm catalog/ACL.
2. App role ghi một dòng rate-limit giả trước khi lấy `pg_basebackup`
   (stream WAL trong base, SHA-256 manifest), bắt buộc `pg_verifybackup`
   đạt. Ghi thêm hai dòng tại A và B sau base, tạo named restore point
   riêng ngay sau từng commit. Đợi chính archiver đưa đúng segment vào
   thư mục; không dùng `pg_switch_wal()` để làm đẹp thời gian. Hai segment
   phải khác nhau. Không tính mtime/last_archived_wal là bằng chứng đủ.
3. Dừng riêng nguồn bằng `pg_ctl -m immediate`, xác nhận không listener.
   Từ base, phục hồi B: đúng 3 dòng; phục hồi A: đúng 2 dòng, thiếu B;
   chỉ base: đúng 1 dòng. Đối chiếu đầy đủ tag, axis, hit timestamps và
   last_hit_at với nguồn, không chỉ số lượng. Mỗi lần phải đã promote,
   executor plan 0 pending, nguyên ledger (cả thời điểm ghi), exact hash
   schema/ACL và giao dịch ghi giả bằng app role rồi rollback thành công.
4. Từ base, trỏ restore target B vào kho WAL rỗng: PostgreSQL phải từ
   chối start với chính lỗi `recovery ended before configured recovery
   target was reached`; không có listener. Không tính lỗi tùy ý là pass.

## Kết quả cục bộ

Ngày 31/12/2026, PostgreSQL 17 thật từ image cache arm64, mã nền
`e2faad45925052cd8bf9c8930a4e81b7c97212a0`. Run hoàn chỉnh exit 0 (ba
bản phục hồi đạt, một control âm bị từ chối). Source và ba restore cùng
`applied=74 pending=0`, fingerprint
`c5fe32cca3e43a0a544a61f146b7c14fe98c9ac9b686b4c405a1f7d1395377a7`.

| Mẫu đo | Thời gian |
|---|---:|
| Commit A được xác nhận → thấy segment A archive | 4,812 s |
| Commit B được xác nhận → thấy segment B archive | 4,854 s |
| Tuổi commit đã phục hồi mới nhất tại điểm bắt đầu mô phỏng mất nguồn | 4,854 s |
| Bắt đầu mô phỏng mất nguồn → bản B writable, ledger/catalog đúng, app ghi/rollback được | 3,484 s |

Đây là các mẫu elapsed monotonic một lần, không phải P50/P95 hay SLO.
Ba đối chứng chạy trên fixture thật đều đỏ đúng assertion: chọn A cho bản B,
chọn B cho bản A, hoặc cấp WAL đầy đủ cho control thiếu WAL. Mã runner
không đổi sau các lượt biến thể.
Không có lỗi dữ liệu hàng giả, không có DB được xuất bản. Checker fresh
apply có các plant lịch sử riêng; runner này không thay thế suite đó hay
kiểm chứng toàn bộ đường HTTP/provider.

**Nợ trước production:** kho lưu WAL/base mã hóa đa vùng, inventory và
khóa/credential độc lập, retention và đo khoảng trống WAL thực dưới tải,
kịch bản mất máy/vùng, phục hồi toàn stack và reconcile trạng thái có phụ
thuộc ngoài DB, xác minh RPO/RTO thực tế, độc lập rà bảo mật. Không dùng
fixture tmpfs hoặc `archive_command` này để triển khai production; không
thay chính sách giữ/xóa dữ liệu, không tự mở khóa sau phục hồi.
