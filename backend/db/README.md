# backend/db — PostgreSQL schema (nháp)

Trạng thái: **nháp, chưa áp dụng, chưa parser-verified.** Thư mục
này chứa slice nền đầu tiên của schema PostgreSQL 17 cho DuetVault.
Chưa có DB thật nào chạy các file này, và chúng không phải bằng
chứng cho bất kỳ gate nào (không tick G0/G1).

## Nội dung

- `migrations/0001_foundation.sql` — SQL thuần PostgreSQL 17,
  `BEGIN … COMMIT`, schema `app`, 13 bảng nền: accounts, spaces,
  leases, lease_lineage, owner_approval_consumptions, space_invites,
  space_invite_slots, hai đầu sổ thao tác + hai bảng mục sổ
  append-only, outbox_events, tombstones. Không role/grant, không
  migration runner, không dependency.
- `check_static.py` — kiểm tra tĩnh bằng Python stdlib, chỉ đọc
  file SQL như text (không kết nối DB, không parse SQL).
- Thiết kế và giao thức CAS/giao dịch/thứ tự khóa:
  `docs/design-notes/postgres-schema-foundation.md`.

## Chạy kiểm tra tĩnh

```sh
python3 backend/db/check_static.py
```

Mã thoát 0 khi mọi kiểm tra đạt. Checker khẳng định, trong số
khác: header nháp/chưa áp dụng/chưa parser-verified; mọi
statement/segment phân loại được bất kể indent/xuống dòng/
quoted identifier và inventory chính xác bảng/cột (kiểu +
nullability)/constraint/index/function/trigger (kể cả
deferred) trên SQL đã strip comment/string; **hash chuẩn hoá
đóng băng** từng table/constraint/function/index/trigger và
toàn file (reformat qua, sửa ngữ nghĩa fail); marker guard
S-B1..S-B6 và mọi trần số với số lần xuất hiện chính xác
(genesis, `generation` +1 và trần 1000000000, ma trận chuyển
đóng, invite consumed trước hạn/expired tại-sau hạn, lease
làm mới `expires_at <= valid_until` phê duyệt, chuyển chủ
bắt cả epoch lẫn policy_version tăng, mốc sự kiện trong cửa
sổ đồng hồ DB [−300 giây, +60 giây] chống backdate, cấm
DELETE, kiểm tra chéo chủ/fence/tuple, bundle slot + sổ
deferred, chuyển trạng thái outbox/claim 300 giây/`attempts`
+1, sàn digest 32, invite terminal null digest); predicate
unique một-active và partial recipient outbox; retention
tombstone 4320 giờ; cấm EXECUTE động/early RETURN/`OR TRUE`
và vắng ALTER/DISABLE/RULE/GRANT/DROP/TRUNCATE/CASCADE/
`ON CONFLICT`/`gen_random_uuid`/cột password/token trong
code. Mutation fixtures tự kiểm checker từ chối biến thể yếu
đi (trần ×10, đổi loại PK/UNIQUE/FK giữ tên, FK đổi đích,
GRANT động, bảng/cột quoted-indent lạ, nới enum/regex…) và
chấp nhận từ cấm chỉ trong comment cùng reformat thuần túy.

## Chưa làm (cố ý)

- Áp dụng/parse trên PostgreSQL 17 thật, kiểm thử tích hợp
  CAS/đua unique/trigger/deadlock, EXPLAIN index — chờ môi trường
  DB dùng-một-lần ở G1.
- Role/grant/RLS (guard không chống role có quyền cao/tắt
  trigger), redact log/`DETAIL`, rate-limit cấp
  lease/invite/approval/append/claim, migration runner + bảng
  lịch sử migration, backup/PITR, connection pooling.
- Registry allowlist kind/khóa payload outbox, cách dựng digest
  có khóa/tách miền, và chốt lại các trần nháp (generation,
  approval 24 giờ, claim 300 giây) trước dữ liệu thật.
- Ánh xạ các aggregate còn lại (danh tính, thành viên, thiết bị,
  mục/upload, quota, audit, thông báo, cloud/backup/transfer, vé
  truy cập) — xem bảng ánh xạ trong design note.
- Thuật toán digest và vật liệu mật mã — chờ G2. Digest trong
  schema là `bytea` mờ, tên cột không gợi thuật toán.

Không áp dụng file migration này vào bất kỳ môi trường nào có dữ
liệu thật. Khi G1 có DB thật, việc áp dụng đầu tiên phải diễn ra
trên môi trường dùng-một-lần kèm kiểm thử tích hợp, và kết quả
mới là bằng chứng — không phải checker tĩnh.
