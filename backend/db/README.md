# backend/db — PostgreSQL schema (nháp)

Trạng thái: **nháp, chưa áp dụng, chưa parser-verified.** Thư mục
này chứa hai slice đầu của schema PostgreSQL 17 cho DuetVault.
Chưa có DB thật nào chạy các file này, và chúng không phải bằng
chứng cho bất kỳ gate nào (không tick G0/G1).

## Nội dung

- `migrations/0001_foundation.sql` — SQL thuần PostgreSQL 17,
  `BEGIN … COMMIT`, schema `app`, 13 bảng nền: accounts, spaces,
  leases, lease_lineage, owner_approval_consumptions, space_invites,
  space_invite_slots, hai đầu sổ thao tác + hai bảng mục sổ
  append-only, outbox_events, tombstones. Không role/grant, không
  migration runner, không dependency.
- `migrations/0002_device_registry.sql` — slice thiết bị tin cậy,
  áp dụng chỉ sau 0001: hai bảng `account_device_registries`
  (đầu sổ một hàng mỗi tài khoản, con trỏ máy chính, thao tác
  cuối trải phẳng theo fingerprint domain, không `updated_at`)
  và `account_devices` (mục thiết bị active/revoked, UNIQUE
  `device_id` toàn cục), cộng đúng hai `ALTER TABLE ADD
  CONSTRAINT` FK composite (`account_id`, `device_id`) →
  `account_devices` trên `leases` và
  `owner_approval_consumptions`. Không cột
  secret/plaintext/token/email/name/filename/push token/public
  key/attestation/assertion/wipe/digest, không cột
  vai/tên/model/nền tảng thiết bị (checker quét từ cấm gồm
  `public`; `key` không cấm được vì `PRIMARY`/`FOREIGN KEY`,
  cột `public_key` bị inventory cột + hash chặn).
- `check_static.py` — kiểm tra tĩnh đa file bằng Python stdlib,
  chỉ đọc các file SQL như text (không kết nối DB, không parse
  SQL). Slice 0001 giữ nguyên inventory/hash đóng băng; slice
  0002 có inventory/hash/marker/fixture riêng.
- Thiết kế và giao thức CAS/giao dịch/thứ tự khóa:
  `docs/design-notes/postgres-schema-foundation.md` (slice 0001)
  và `docs/design-notes/postgres-schema-device-registry.md`
  (slice 0002, guard D-B1..D-B6, giao thức ghi đầu sổ trước mục
  sau ở lớp khóa 4, hiệu ứng thu hồi xuyên space thuộc tầng gọi).

## Chạy kiểm tra tĩnh

```sh
python3 backend/db/check_static.py
```

Mã thoát 0 khi mọi kiểm tra của cả hai file đạt. Checker khẳng
định, trong số khác: header nháp/chưa áp dụng/chưa
parser-verified; mọi statement/segment phân loại được bất kể
indent/xuống dòng/quoted identifier và inventory chính xác
bảng/cột (kiểu + nullability)/constraint/index/function/trigger
(kể cả deferred) trên SQL đã strip comment/string; **hash chuẩn
hoá đóng băng** từng table/constraint/function/index/trigger/
alter và toàn file (reformat qua, sửa ngữ nghĩa fail); marker
guard S-B1..S-B6 của 0001 và D-B1..D-B6 của 0002 cùng mọi trần
số với số lần xuất hiện chính xác (genesis, `generation` +1 và
trần 1000000000, ma trận chuyển đóng, mốc sự kiện trong cửa sổ
đồng hồ DB [−300 giây, +60 giây] chống backdate, cấm DELETE;
riêng 0002: bundle genesis + con trỏ máy chính deferred, trần
10 thiết bị active tức thời lúc enroll + deferred tại commit,
bundle thao tác trước hoàn chỉnh (kể cả mục sổ thao tác của
thao tác trước, và validator bắt mục sổ của thao tác cuối tại
commit nên bỏ mục sổ không qua mặt được kiểm tái dùng), mốc
genesis bằng mốc tạo tài
khoản, id thao tác không tái dùng qua sổ thao tác, đăng ký tối
đa 3 lần trong cửa sổ
24 giờ nửa mở trừ mốc genesis dưới khóa đầu sổ, con trỏ chỉ đổi
khi promote, ma trận nullability thao tác cuối đóng theo kind,
không `updated_at`); whitelist đúng hai ALTER FK composite của
0002 và không ALTER nào trong 0001 (ALTER khác bị từ chối ở cả
hai file); cấm EXECUTE động/early RETURN/`OR TRUE` và vắng
DISABLE/RULE/GRANT/DROP/TRUNCATE/CASCADE/`ON CONFLICT`/
`gen_random_uuid`/cột password/token (0002 cấm thêm
email/name/digest/wipe/attestation/assertion/vai/model/nền
tảng/push/public) trong code. Mutation fixtures tự kiểm checker từ
chối biến thể yếu đi (trần ×10, đổi loại PK/UNIQUE/FK giữ tên,
FK đổi đích, GRANT động, bảng/cột quoted-indent lạ, nới
enum/regex…; riêng 0002: bỏ một FK composite, trần active
10→100, nới cửa sổ đăng ký 24 giờ, cho `revoked → active`, đổi
con trỏ không promote, bỏ guard DELETE mục, thêm cột
token/email/name, nới ma trận nullability, gỡ `IS NOT NULL`
của reauth ở nhánh revoke/promote, ALTER ngoài whitelist,
chặn nguồn `revoked` ở direct-promote, nới bundle thao tác
trước/mốc genesis/id thao tác/trần active tức thời, nới bắt
buộc mục sổ thao tác của thao tác cuối/thao tác trước,
identifier quoted lẫn hoa/thường) và chấp nhận từ cấm
chỉ trong comment cùng reformat thuần túy.

## Chưa làm (cố ý)

- Áp dụng/parse trên PostgreSQL 17 thật, kiểm thử tích hợp
  CAS/đua unique/trigger/deadlock, EXPLAIN index — chờ môi trường
  DB dùng-một-lần ở G1.
- Role/grant/RLS (guard không chống role có quyền cao/tắt
  trigger), redact log/`DETAIL`, rate-limit cấp
  lease/invite/approval/append/claim và ngoài hai trần thiết bị
  CTO-DEVICE-01, migration runner + bảng lịch sử migration,
  backup/PITR, connection pooling.
- Registry allowlist kind/khóa payload outbox, cách dựng digest
  có khóa/tách miền, và chốt lại các trần nháp (generation,
  approval 24 giờ, claim 300 giây) trước dữ liệu thật.
- Con trỏ máy chính của 0002 thực thi bằng validator deferred,
  không phải FK khai báo (vòng đầu sổ ↔ mục + whitelist hai
  ALTER); FK composite leases/approval không chứng minh mục
  thiết bị còn `active` lúc cấp — tầng gọi kiểm dưới khóa.
  DB slice này cũng không chứng minh account ⇒ registry (không
  trigger trên `accounts`): genesis cùng giao dịch tạo tài
  khoản là nghĩa vụ tầng gọi; late-genesis bị thu hẹp còn cửa
  sổ đồng hồ quanh mốc tạo tài khoản (guard bằng mốc
  genesis/tài khoản), backfill thuộc slice riêng + role/grant. Backfill sổ thiết bị cho tài
  khoản/lease có trước 0002 chưa thiết kế; áp dụng 0002 lên dữ
  liệu lease/approval trỏ thiết bị chưa đăng ký sẽ fail tại
  ALTER (fail-closed).
- Ánh xạ các aggregate còn lại (danh tính, thành viên, chỉ thị
  thiết bị, mục/upload, quota, audit, thông báo,
  cloud/backup/transfer, vé truy cập) — xem bảng ánh xạ trong
  các design note.
- Thuật toán digest và vật liệu mật mã — chờ G2. Digest trong
  schema là `bytea` mờ, tên cột không gợi thuật toán; slice
  0002 không có cột digest nào.

Không áp dụng các file migration này vào bất kỳ môi trường nào
có dữ liệu thật. Khi G1 có DB thật, việc áp dụng đầu tiên phải
diễn ra trên môi trường dùng-một-lần kèm kiểm thử tích hợp, và
kết quả mới là bằng chứng — không phải checker tĩnh.
