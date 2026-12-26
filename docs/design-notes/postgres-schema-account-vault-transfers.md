# Design note: PostgreSQL schema chuyển két (slice 0023)

- **Issue/Epic:** DuetVault backend persistence, slice chuyển
  két (`vault_transfer`, residual §16#17)
- **Tác giả:** Dev (phần schema account vault transfers)
- **Người duyệt:** Tech Lead (đã chốt slice 0023 theo verdict
  NARROW GO; quyết CTO: 0019 không sửa để thêm bảng/grant (ngoại lệ 25/12/2026 tại backend/db/README.md), slice sau 0019 tự mang
  ACL/grant bảng mình + bump inventory state theo mẫu
  append-after-grants); Reviewer / Security Bug Hunter /
  Tester duyệt tiếp trong vòng vai
- **Trạng thái:** Nháp
- **Liên quan:** design note slice 0001
  (`postgres-schema-foundation.md`, giao thức CAS/giao
  dịch/thứ tự khóa và quy ước schema dùng lại; bảng
  `accounts`, `account_operation_ledger_entries` và
  `app.guard_fail` là tiền điều kiện), slice 0002 (sổ thiết
  bị `account_device_registries`/`account_devices`, FK
  composite thiết bị cùng tài khoản, con trỏ máy chính),
  slice 0016 (mẫu validator đòi mục sổ thao tác chung tại
  commit), slice 0019 (`postgres-schema-roles-grants.md`, ma
  trận grant và default privileges mà slice này nối tiếp),
  slice 0020/0021/0022 (mẫu append-after-grants thứ
  nhất/hai/ba; các pha khóa/recovery/OTP đứng trước pha này
  trong lớp 5, xem VT-B5), design note runner
  (`postgres-migration-runner.md`, executor/state), domain
  `vault_transfer` (`VaultTransferRecord`, mười một pha đóng,
  mười bốn kind fingerprint đóng, hằng `VAULT_TRANSFER_*`/
  `RELAY_*` của `cto_policy`: TTL ghép cặp 900 giây, phiên
  relay realtime 86400 giây neo `created_at`, retention lưu
  tạm 604800 giây, TTL `ReceivedVerified` 604800 giây, cửa sổ
  hủy promote 86400 giây, trần khai báo relay 5368709120 byte,
  trần gói khai báo + floor(5%) + 16777216 byte), quyết định
  CTO mục 8/16#17

> **Giới hạn bằng chứng.** Đây là nháp thiết kế kèm một file
> SQL nháp
> (`backend/db/migrations/0023_account_vault_transfers.sql`).
> Chưa áp dụng vào bất kỳ cơ sở dữ liệu nào, SQL chưa được
> PostgreSQL parse hay áp dụng trong phần này, và tài liệu
> này **không phải bằng chứng G0/G1**, không tick gate nào,
> không nâng AC, không khóa crypto, không đóng residual
> #17. Mọi khẳng định "DB bảo đảm X" dưới đây nghĩa là
> "schema nháp được viết để bảo đảm X khi được áp dụng đúng
> sau slice 0022", chưa được chứng minh trên PostgreSQL 17
> thật. Dữ liệu trong mọi ví dụ là giả.

## Vấn đề

Domain `vault_transfer` đã chốt aggregate chuyển két một máy
chính: kênh bất biến cục bộ/relay realtime/lưu tạm, mười một
pha đóng (`paired`, `transferring`, `stored_on_relay`,
`receiving`, `received_verified`, `promote_pending`,
`completed`, `cancelled`, `expired`, `invalidated`,
`failed`), cleanup relay đóng ba trạng thái, tiến trình hai
trục gửi/nhận đơn điệu, trần gói relay theo khai báo dung
lượng két ciphertext, digest manifest mờ 32 byte khác 0 mọi
kênh, cửa sổ hủy promote với effectuation là điểm không quay
lại, fingerprint thao tác cuối mười bốn kind cho thử lại
exact, sàn `generation` theo pha/kênh/tiến trình/cleanup và
`rehydrate` fail-closed. Nhưng bản ghi chưa có nơi lưu: chưa
hàng nào giữ ba mươi chín trục record + thao tác cuối đã khử
trục suy ra, chưa namespace nào khử trùng lặp vĩnh viễn định
danh thao tác chuyển két chống A-B-A trong transaction và
chéo sổ thao tác chung, chưa ràng buộc một chuyển active mỗi
tài khoản ở tầng DB, và chưa guard nào bắt mười ba chuyển
CAS của domain hay bất biến `rehydrate`. Slice này ánh xạ
đúng aggregate đó, không hơn: mọi trục record lưu đúng một
lần trải phẳng, trục fingerprint suy ra được từ hàng không
lưu lại, không cột `updated_at`, không cột khóa/mã ghép
cặp/tên tệp/IP/token relay/đường dẫn/email/session/payload
(checker quét từ cấm + mảnh identifier trên code đã strip
comment/string và unquote identifier, allowlist duy nhất
identifier đúng `manifest_digest` cùng các họ tên cố định
thiết bị/khai báo/phiên relay/`session_user` của preflight
sau khi strip các chuỗi đó; `manifest_digest` là trục digest
duy nhất, mờ, chỉ app đọc, cấm ra API/log, chỉ ràng nhất
quán cùng một manifest — không chứng minh khai báo đúng dung
lượng két thật, thuật toán manifest + xác minh tính thật của
khai báo chờ G2, residual #17 không đóng).

## Quyết định

### Hình dạng append-after-grants (preflight + ACL tự mang)

Slice chạy sau 0001–0022 trong session executor đã pin
(migrator `SET ROLE` owner, `search_path=''`, advisory lock,
`session_replication_role='origin'`). Preflight fail-closed
gương mẫu 0022: session/role/membership/`search_path` exact,
đúng **23 hàng state** `1:0001_foundation.sql` …
`23:0023_account_vault_transfers.sql` gồm hàng của chính nó
(executor chèn cùng transaction trước khi gửi file), schema
`app`/`migration` + bảng state thuộc owner, tiền điều kiện
owner-owned `accounts`, `account_device_registries`,
`account_devices`, `account_operation_ledger_entries` +
`guard_fail` không `SECURITY DEFINER`, và không object trùng
tên có sẵn (hai bảng, năm index, ba function — object trồng
fail tại preflight, không được nhận nuôi bởi các `CREATE`
sau). Không khẳng định lại inventory/ma trận grant 0019,
không `ALTER` nào, không chạm bảng 0019–0022. ACL tự mang
cuối file (VT-B7): `REVOKE ALL … FROM PUBLIC` hai bảng + ba
function, app `SELECT/INSERT/UPDATE` trên
`account_vault_transfers`, `SELECT/INSERT` trên
`account_vault_transfer_operations`, worker không gì (kể cả
đọc `manifest_digest`), không `DELETE`/`TRUNCATE`/
`REFERENCES`/`TRIGGER`/`MAINTAIN`/`CREATE`/grant option.
Chạy tay chuỗi không còn hợp lệ: thiếu state executor thì
file fail preflight có chủ đích.

### Bảng chuyển: 39 cột trải phẳng, trục suy ra không lưu

`app.account_vault_transfers` một hàng mỗi lần chuyển, không
`DELETE` (guard chặn + không grant): PK
`(account_id, transfer_id)`, `UNIQUE (transfer_id)`, FK
`accounts`, FK composite `(account_id, source_device_id)`,
`(account_id, destination_device_id)` và
`(account_id, last_operation_actor_device_id)` →
`account_devices (account_id, device_id)` (actor null qua
được theo `MATCH SIMPLE`, actor khác tài khoản không qua),
nil UUID chặn mọi trục định danh, nguồn khác đích. Cột theo
thứ tự record: tài khoản/chuyển/nguồn/đích/kênh/ảnh chụp,
`total_bytes` + `declared_vault_ciphertext_bytes` là
`numeric` nguyên exact phủ toàn dải u64 (không `bigint`
tràn ở 2^63, không float), `manifest_digest bytea`, consent
relay/di động, phương thức khởi tạo đóng hai
(`vault_password`/`biometric_current_set`), năm TTL đã áp,
pha/cleanup đóng, `sent_bytes`/`received_bytes` `numeric`
nguyên exact phủ toàn dải u64 như trên, các mốc
created/pairing/relay/stored/retention/received/
received-deadline/promote-initiated/effective/effectuated,
`generation`, `last_event_at`, rồi trục thao tác cuối đã khử
suy ra: `last_operation_id`, `last_operation_kind` đóng 14
(`create`, `begin_transfer`, `report_progress`,
`mark_stored`, `begin_receipt`, `confirm_receipt`,
`initiate_promotion`, `effectuate_promotion`,
`complete_promotion`, `cancel`, `fail`,
`invalidate_destination_revoked`, `observe_time`,
`confirm_relay_cleanup`), actor nullable (null là hệ thống
ở các kind cho phép), `last_operation_method` chỉ
`initiate_promotion`, `last_operation_reason` chỉ `cancel`
và đúng `user_cancelled`, `last_operation_cause` chỉ `fail`
và đóng ba (`integrity_mismatch`,
`destination_storage_insufficient`, `channel_unavailable`).
Trục fingerprint suy ra không lưu: `recorded_at` =
`last_event_at`, pha/cleanup/tiến trình kết quả là trục
hàng, `base_generation` = `generation - 1`, fingerprint
`create` là trục bất biến của hàng + actor nguồn,
`report_progress` là tiến trình hàng, `confirm_relay_cleanup`
là kênh hàng — tầng gọi dựng lại fingerprint exact từ hàng
khi thử lại, DB không giữ bản sao thứ hai để lệch.

Byte/trần (VT-B4): khai báo và tổng dương mọi kênh, tiến
trình trong `[0, total]`, mọi trục byte nguyên `numeric`
không vượt `18446744073709551615`; kênh relay thêm khai báo
≤ 5368709120 và tổng ≤ khai báo +
`floor(khai báo * 5 / 100)` + 16777216 (số học `numeric`
exact, làm tròn xuống +5% như domain chờ CTO ratify), kênh
`local` không trần khai báo/gói (AC-34). Digest manifest
đúng 32 byte khác 0 mọi kênh. Consent relay bắt buộc ở kênh
relay, kênh local không phán.

Một chuyển active mỗi tài khoản bằng partial unique index
`uq_account_vault_transfers_one_active (account_id) WHERE
phase IN (sáu pha active) OR relay_cleanup = 'pending'`:
pha kết thúc còn cleanup `pending` vẫn giữ slot, cleanup
`confirmed`/`not_required` ở pha kết thúc mới nhả. Bốn index
deadline partial `(deadline, account_id, transfer_id)` cho
quét hết hạn theo hạn governing: pairing (paired + đang
truyền local/lưu tạm), relay (đang truyền realtime),
retention (stored/receiving), received
(received/promote-pending chưa effectuated).

### CHECK gương rehydrate, null-safe (VT-B4)

Mọi CHECK ma trận bọc `((…) IS TRUE)`: null ở bất kỳ trục
nào làm biểu thức không đúng chứ không phải "không sai".
TTL trần CTO: pairing 1..900, relay 1..86400 và ≥ pairing,
retention 1..604800, received 1..604800, cửa sổ hủy
1..86400 và < received TTL; mọi mốc nguyên giây. Phương
trình deadline exact theo epoch: pairing = created +
pairing TTL mọi kênh; relay deadline có đúng kênh realtime
và = created + relay TTL, kênh khác null; cặp
stored/retention chỉ kênh lưu tạm, đi cặp, stored trong
`[created, last_event]`, trước pairing deadline, retention
= stored + retention TTL, và stored bắt buộc đúng nơi pha
(stored/receiving, lưu tạm đã nhận/promote/completed) hoặc
tiến trình nhận dương chứng minh đã lưu, cấm ở
paired/transferring. Cặp received đi cùng nhau, received
trước hạn governing của kênh (pairing local, relay
realtime, retention lưu tạm), deadline = received +
received TTL. Trường promote: initiated/effective đi cặp,
effectuated chỉ khi đã initiated, initiated ≥ received,
effective = initiated + cửa sổ hủy ≤ received deadline,
effectuated trong `[effective, received deadline]` và
≤ last event. Ma trận trường theo pha gương domain, gồm
`cancelled`/`expired` không bao giờ mang effectuated (điểm
không quay lại) còn `invalidated` được mang. Tiến trình
theo pha, đồng hồ governing theo pha (pha active trước hạn
governing; received/promote-pending mà thao tác cuối xác
nhận cleanup + `confirmed` được qua received deadline vì
xóa vật lý muộn vẫn ghi nhận; `expired` tại/sau hạn
governing, hết hạn từ promote-pending chỉ **sau** received
deadline, nhánh realtime đã gửi/`generation ≥ 3` theo hạn
relay, còn lại hạn pairing). Cleanup theo kênh/pha: local
không bao giờ; realtime `not_required` tới thao tác kết
thúc, completed bắt buộc pending/confirmed, terminal theo
đã gửi; lưu tạm `not_required` trước nhận, từ
received trở đi pending/confirmed, terminal theo đã
nhận/đã gửi/đã lưu; `confirmed` mà thao tác cuối không phải
xác nhận cleanup chỉ khả thi ở lưu tạm đã xác minh nhận đủ
với kind sau đó đóng sáu. Kind thao tác cuối khả thi gương
arm fingerprint của `rehydrate` (pha kết quả, actor, mốc ghi
exact từng kind). Sàn `generation` exact
`minimum_generation` của domain: đường ngắn nhất tới
received theo kênh (4 trực tiếp, 7 lưu tạm), pha/tiến trình/
promote/terminal từng nhánh, cộng 1 khi cleanup
`confirmed`; trần `generation` 1..1000000000. CHECK không
phán `last_event_at ≤ now` của rehydrate (phụ thuộc `now`
trình): cửa sổ đồng hồ DB ở guard ghi phủ điểm ghi, hàng
đọc lại sau đó do tầng gọi đối chiếu hàng rào kỳ vọng +
`now` như domain.

### Genesis (VT-B1)

`INSERT` chỉ hình genesis exact: generation 1, `paired`,
cleanup `not_required`, tiến trình 0/0, mọi trục
stored/received/promote null, `created_at = last_event_at`
trong cửa sổ đồng hồ DB [−300, +60] giây, kind `create`,
actor là nguồn, method/reason/cause null. `accounts` đọc
`FOR SHARE` chỉ đòi hiện diện, không so `created_at` (tài
khoản có trước slice vẫn khởi tạo chuyển đầu tiên được).
Đầu sổ thiết bị đọc `FOR SHARE` **trước** các mục thiết bị:
con trỏ = nguồn, nguồn + đích đều `active` (đọc theo
`device_id` tăng dần). Định danh thao tác chưa có trong cả
refs lẫn sổ chung. Vắng hàng là unknown fail-closed, không
backfill/default/trigger tự tạo; vắng chuyển active khác
chỉ chứng minh được khi tầng gọi khóa đầu sổ thao tác trong
bundle (partial unique index là chốt cuối ở DB, ảnh chụp
`other_active_transfer` là nghĩa vụ tầng gọi), không suy từ
đọc trần. Guard không chứng minh grant/ghép cặp thật: tầng
gọi mint khẳng định sau xác minh thật, tiêu hao grant cùng
transaction.

### CAS mười ba chuyển (VT-B2)

`UPDATE` đúng một bước `generation + 1`, mọi trục bất biến
exact (tài khoản/chuyển/cặp máy/kênh/ảnh chụp/tổng/khai
báo/digest/consent/phương thức/năm TTL/created/pairing/
relay deadline), `last_event_at` không lùi và trong cửa sổ
đồng hồ, định danh thao tác tươi chưa có ở refs lẫn sổ
chung và khác định danh cuối, kind không bao giờ `create`
lại, và đúng một chuyển đóng pin `OLD -> NEW` exact — trục
không nêu giữ nguyên từng nhóm (cleanup/tiến trình/stored/
received/promote). `now` là `last_event_at` mới:

- `begin_transfer`: paired → transferring, actor nguồn,
  `now < pairing_deadline` mọi kênh.
- `report_progress`: giữ pha; transferring actor nguồn
  `sent` tăng nghiêm ngặt trước hạn governing (relay
  realtime, còn lại pairing), receiving actor đích
  `received` tăng nghiêm ngặt trước retention. Bằng cũ là
  `NoChange` không ghi, không tới `UPDATE`.
- `mark_stored`: chỉ lưu tạm, transferring → stored, actor
  nguồn, đã gửi đủ tổng, `now < pairing_deadline`,
  `stored_at = now`, retention = now + TTL đã áp.
- `begin_receipt`: stored → receiving, actor đích,
  `received := 0`, `now < retention_deadline`.
- `confirm_receipt`: actor đích; local/realtime từ
  transferring gửi đủ trước hạn governing, hoặc lưu tạm từ
  receiving nhận đủ trước retention → received_verified,
  `received := total`, mốc nhận = now, deadline = now + TTL
  đã áp; lưu tạm cleanup vào `pending` ngay tại confirm,
  kênh trực tiếp giữ cleanup.
- `initiate_promotion`: received → promote_pending, actor
  đích, method đóng hai, initiated = now, effective = now +
  cửa sổ hủy, `now ≤ received_deadline − cửa sổ` (effective
  không quá deadline, đúng mốc biên được).
- `effectuate_promotion`: promote_pending giữ pha,
  effectuated null → now, actor null/đích,
  `effective ≤ now ≤ received_deadline` (hai mốc biên được).
- `complete_promotion`: promote_pending đã effectuated →
  completed, actor null/đích, cleanup realtime vào
  `pending`, lưu tạm giữ pending/confirmed, local giữ; đầu
  sổ thiết bị đọc `FOR SHARE` đòi con trỏ = đích và đích
  `active` (promote của sổ thiết bị đã ghi trước trong cùng
  bundle).
- `cancel`: sáu pha active chưa effectuated → cancelled,
  actor nguồn/đích mọi pha, actor thứ ba chỉ khi đích đã
  nhận đủ (`received_verified_at` có), reason exact.
- `fail`: bốn pha trước received → failed, actor
  null/nguồn/đích, cause đóng ba.
- `invalidate_destination_revoked`: pha chưa kết thúc →
  invalidated, actor null/nguồn/đích, mục đích đọc
  `FOR SHARE` phải `revoked` (thu hồi đã ghi trước trong
  cùng bundle); sau effectuation vẫn đi được.
- `observe_time`: active → expired đúng điều kiện governing
  (paired/transferring tại/sau hạn governing,
  stored/receiving tại/sau retention, received tại/sau
  received deadline, promote-pending chưa effectuated chỉ
  **sau** received deadline, đã effectuated không hết hạn);
  trước hạn là `NoChange` không ghi.
- `confirm_relay_cleanup`: pha giữ nguyên ở pha kết thúc
  hoặc received/promote-pending, cleanup pending →
  confirmed, trục khác giữ, không cổng deadline (vẫn cửa sổ
  đồng hồ + không lùi); lặp khi đã confirmed là `NoChange`
  không ghi.

Cleanup-khi-kết-thúc chung cho cancel/fail/invalidate/
observe: chỉ vào `pending` từ `not_required` ở kênh relay
đã gửi byte hoặc đã lưu tạm; `pending`/`confirmed` giữ
nguyên, không phát lại, không reset. Thử lại exact là
no-write tầng gọi (đọc refs/sổ trước), replay ghi lại fail
ở generation/định danh tươi/chuyển. `DELETE` chặn.

### Refs append-only + validator deferred (VT-B3, VT-B6)

`app.account_vault_transfer_operations` append-only PK
`(account_id, operation_id)`, `transfer_id`, kind đóng 14,
`resulting_generation`, `recorded_at`, FK composite
`(account_id, transfer_id)` → hàng chuyển; không
update/delete/purge. Guard refs: insert chỉ exact với hàng
chuyển đọc `FOR SHARE` (định danh/kind/generation/mốc ghi
khớp thao tác cuối của hàng), ghi hàng trước ref ngay sau
từng ghi. Chống A-B-A trong transaction bằng PK refs +
định danh tươi ở guard hàng; sổ chung vẫn nghĩa vụ tầng gọi
ghi cùng bundle, validator đòi cả hai.

Validator deferred trên cả hai bảng, xét **từng snapshot**
xếp hàng: snapshot hàng chuyển đòi ref exact (tài khoản/
định danh/chuyển/kind/generation/mốc) và mục sổ chung
`(account_id, last_operation_id)` tại commit; snapshot ref
đòi mục sổ chung của định danh ref và ref không đi trước
hàng hiện tại về generation/mốc ghi, nên bỏ ref/mục sổ của
snapshot trung gian rồi mutate tiếp cùng transaction không
commit được, và ref cũ dưới định danh replay không thỏa
snapshot mới nhờ generation exact. Snapshot
`effectuate_promotion` trên cả hai bảng đòi hàng hiện tại
`completed` hoặc `invalidated`: token hoàn tất mint tại
effectuate phải tiêu hao trong bundle promote cùng
transaction, commit effectuation một mình bị chặn (chống
kẹt token không người tiêu thụ), đích thu hồi sau
effectuate vẫn invalidate được. Cấm tầng gọi ép constraint
trigger immediate (`SET CONSTRAINTS`) rồi mutate hai bảng
cùng transaction: bundle được phán khi trigger chạy, mutate
sau đó chỉ phán lại ở lần ghi kế tiếp vào một trong hai
bảng. Validator không quét lại lịch sử chuyển: guard lúc
ghi + CHECK + validator cùng gương trạng thái commit.

### Thứ tự khóa (VT-B5)

Đầu sổ các lớp trước khóa trước aggregate nguồn lớp 5.
Trong lớp 5, pha `vault_transfer` đứng **sau** khóa tài
khoản/recovery/OTP/closure/email/cloud/vault_backup theo
thứ tự đã lập của chúng và **trước** space: hàng chuyển
theo `(account_id, transfer_id)` tăng dần, mỗi ghi kèm ngay
ref của nó, các pha không xen kẽ theo tài khoản; audit/
outbox/directive/notification + mục sổ thao tác ghi sau lớp
5, mục sổ cuối cùng, không khóa đầu sổ lần đầu ở bước đó.
Bundle promote thứ tự exact: khóa đầu sổ thiết bị →
effectuate → ref effectuate ngay sau → promote con trỏ sổ
thiết bị → complete → ref complete ngay sau → audit/outbox
→ hai mục sổ chung (ref effectuate không chờ sau complete:
guard refs đòi exact hàng chuyển hiện tại, lúc đó hàng đã
là thao tác complete nên ref effectuate không còn khớp).
Guard đọc `FOR SHARE` các hàng bundle đã khóa/ghi trước
(genesis: accounts
→ đầu sổ thiết bị → mục thiết bị; complete: đầu sổ + mục
đích sau promote; invalidate: mục đích sau thu hồi; refs:
hàng chuyển vừa ghi) nên không đảo thứ tự với bundle khóa
đúng giao thức; bundle khóa space/email/cloud trước hàng
chuyển sẽ đảo với bundle chuyển khóa hàng trước và deadlock
— giao thức cấm. Nhiều chuyển cùng transaction lặp bước
CAS theo thứ tự hiệu ứng, ref ngay sau từng ghi. Không
upsert; xung đột unique là lỗi PostgreSQL riêng, tầng gọi
rollback, map mã generic, phân loại lại ở transaction tươi
đối chiếu refs/sổ đã lưu.

### Checker tĩnh

`check_static.py` mang inventory cột/constraint/index/
function/trigger exact, hash chuẩn hoá đóng băng từng
object + toàn file + DO preflight/từng câu grant-revoke theo
vị trí, ma trận grant/revoke parse exact (worker không
grant), marker semantic từng kind/pha/kênh/biên deadline,
bound marker trần TTL/gói/khai báo/u64/digest/cửa sổ đồng
hồ, pin text thứ tự bundle promote (cả hai chỗ nêu trong
migration: ref effectuate/complete ngay sau từng ghi, không
dồn hai ref sau complete), từ cấm + quét mảnh identifier
với allowlist `manifest_digest` duy nhất cho trục digest,
và fixture đột biến semantic: preflight 23 hàng/object
trồng, grant
worker/`DELETE` hàng/`UPDATE` refs, cột secret/`updated_at`,
`ALTER`, mười ba kind đột biến pha/actor/biên deadline ±1,
cleanup từng kênh, trần gói exact/+1, khai báo vượt 5 GiB,
digest 0/31 byte, sàn generation pha/kênh, active predicate
bỏ cleanup, A-B-A trong transaction + chéo sổ chung,
validator bỏ ref/sổ snapshot trung gian và effectuate trần,
đảo hai ref bundle promote về sau complete,
exact-retry/`NoChange` ghi `UPDATE`, comment/reformat và
dollar-quote chung. Fixture semantic phải đỏ ở marker/check
nghĩa, không chỉ hash.

## Residual

- Grant/khẳng định ghép cặp, lưu tạm, toàn vẹn nhận, dọn
  relay, ảnh chụp tài khoản/hạn chế/độ tin cậy, đóng băng
  chéo aggregate (đóng tài khoản, đổi email, khóa phòng
  thủ), hiệu ứng audit/thông báo/wipe/invalidate-xóa relay
  và người nhận: nghĩa vụ tầng gọi cùng transaction, DB chỉ
  bắt hình dạng/chuyển/namespace. Mint khẳng định sai là
  ghép cặp/lưu tạm/nhận/dọn giả — domain + DB chỉ kiểm gắn
  kết, pha, actor, deadline.
- Relay admission (trần phiên/byte, slot lưu tạm, meter,
  sổ admission) là slice 0024
  (`postgres-schema-account-relay-admission.md`), chưa nối
  ở đây; hàng chuyển không chứng minh relay đã nhận/xóa
  ciphertext thật.
- `manifest_digest` chỉ ràng nhất quán, khai báo dung lượng
  tự khai chưa xác minh tính thật, thuật toán manifest chờ
  G2; residual #17 không đóng, không tick gate, không nâng
  AC, không khóa crypto.
- Chưa chạy trên PostgreSQL 17 thật: SQL chưa parser-verify,
  chưa áp dụng, chưa kiểm chứng đồng thời/deadlock/partial
  index dưới tải; bằng chứng hiện tại là checker tĩnh +
  fixture đột biến + test runner.
- Purge/xóa hợp pháp hàng chuyển + refs, retention hàng
  terminal, ack wipe G2, người nhận thông báo promote/hủy:
  slice/review sau, không bypass ad hoc.
