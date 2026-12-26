# Design note: PostgreSQL schema nhận phiên relay (slice 0024)

- **Issue/Epic:** DuetVault backend persistence, slice nhận
  phiên relay (`relay admission`, residual §16#17)
- **Tác giả:** Dev (phần schema account relay admission)
- **Người duyệt:** Tech Lead (đã chốt slice 0024 theo verdict
  NARROW GO; quyết CTO: 0019 không sửa để thêm bảng/grant (ngoại lệ 25/12/2026 tại backend/db/README.md), slice sau 0019 tự mang
  ACL/grant bảng mình + bump inventory state theo mẫu
  append-after-grants); Reviewer / Security Bug Hunter /
  Tester duyệt tiếp trong vòng vai
- **Trạng thái:** Nháp
- **Liên quan:** design note slice 0001
  (`postgres-schema-foundation.md`, giao thức CAS/giao
  dịch/thứ tự khóa và quy ước schema dùng lại; bảng `accounts`
  và `app.guard_fail` là tiền điều kiện), slice 0023
  (`postgres-schema-account-vault-transfers.md`, hàng chuyển
  `account_vault_transfers` là tiền điều kiện: kênh/khai
  báo/digest/pha/deadline suy ra từ hàng đó, pha
  `vault_transfer` đứng trước pha này trong lớp 5), slice 0019
  (`postgres-schema-roles-grants.md`, ma trận grant và default
  privileges mà slice này nối tiếp), slice 0020/0021/0022 (mẫu
  append-after-grants thứ nhất/hai/ba), design note runner
  (`postgres-migration-runner.md`, executor/state), domain
  `relay::admission` (`RelayAdmissionLedger`, `Admission`,
  `SessionByteMeter`, hàng rào kỳ vọng
  `ExpectedRelaySessionBinding`/
  `ExpectedRelayAdmissionLedgerBinding`), hằng `RELAY_*` của
  `cto_policy`: realtime tối đa 3 phiên/86400 giây/tài khoản,
  lưu tạm tối đa 3 phiên/2592000 giây/tài khoản và 1 phiên lưu
  tạm active/tài khoản, trần gói khai báo + floor(5%) +
  16777216 byte, ngân sách realtime trần gói + floor(10%),
  trần khai báo relay 5368709120 byte (đã bắt ở CHECK hàng
  chuyển 0023), quyết định CTO mục 8/16#17/17

> **Giới hạn bằng chứng.** Đây là nháp thiết kế kèm các file
> SQL nháp
> (`backend/db/migrations/0024_account_relay_admission.sql`
> và bản sửa validator
> `backend/db/migrations/0029_account_relay_admission_validator.sql`).
> Chưa áp dụng vào bất kỳ cơ sở dữ liệu nào, SQL chưa được
> PostgreSQL parse hay áp dụng trong phần này, và tài liệu
> này **không phải bằng chứng G0/G1**, không tick gate nào,
> không nâng AC, không khóa crypto, không đóng residual
> #17. Mọi khẳng định "DB bảo đảm X" dưới đây nghĩa là
> "schema nháp được viết để bảo đảm X khi được áp dụng đúng
> sau slice 0023", chưa được chứng minh trên PostgreSQL 17
> thật. Dữ liệu trong mọi ví dụ là giả.

## Vấn đề

Domain `relay::admission` đã chốt sổ nhận phiên relay một tài
khoản: trần phiên cửa sổ trượt nửa mở tách kênh (realtime
3/86400 giây, lưu tạm 3/2592000 giây, phiên đã nhận tính bất
kể kết cục), slot lưu tạm active đúng một phiên, ngân sách
byte trên dây theo trần gói (lưu tạm đúng trần gói, realtime
thêm floor(10%) cho retry phần đã xác minh), giấy nhận phát
đúng một lần, thử lại exact không payload/không mint lại
meter, đồng hồ rollback fail-closed và `rehydrate` đối chiếu
hàng rào kỳ vọng suy từ hàng chuyển thẩm quyền. Nhưng sổ chưa
có nơi lưu: chưa hàng đầu sổ nào giữ `last_observed` + slot
holder, chưa bản ghi append-only nào chứng minh phiên đã
nhận để đếm cửa sổ qua restart/nhiều instance, chưa meter
nào giữ `used_bytes` để khôi phục không reset ngân sách.
Slice này ánh xạ đúng sổ đó, không hơn: ba bảng đầu
sổ/record/meter, trục suy ra được từ hàng chuyển 0023
(kênh/khai báo/`manifest_digest`) **không lưu lại** — guard
join hàng chuyển mỗi lần cần, nên không có bản sao thứ hai để
lệch hay sửa nhất quán giả thử lại exact như hàng rào kỳ vọng
domain đã chặn ở tầng gọi; ngân sách cũng không lưu, tính
trong guard meter từ kênh + khai báo hàng chuyển. Không cột
`channel`/`declared`/`manifest_digest`/`budget`/`updated_at`,
không cột khóa/mã ghép cặp/tên tệp/IP/token relay/đường
dẫn/email/session/payload (checker quét từ cấm + mảnh
identifier trên code đã strip comment/string và unquote
identifier, allowlist duy nhất họ tên cố định khai báo
`declared_vault_ciphertext_bytes` đọc đúng một lần ở guard
meter + `session_user` của preflight sau khi strip các chuỗi
đó; slice này không có trục digest nào để allowlist).

## Quyết định

### Hình dạng append-after-grants (preflight + ACL tự mang)

Slice chạy sau 0001–0023 trong session executor đã pin
(migrator `SET ROLE` owner, `search_path=''`, advisory lock,
`session_replication_role='origin'`). Preflight fail-closed
gương mẫu 0023: session/role/membership/`search_path` exact,
đúng **24 hàng state** `1:0001_foundation.sql` …
`24:0024_account_relay_admission.sql` gồm hàng của chính nó
(executor chèn cùng transaction trước khi gửi file), schema
`app`/`migration` + bảng state thuộc owner, tiền điều kiện
owner-owned `accounts`, `account_vault_transfers` +
`guard_fail` không `SECURITY DEFINER`, và không object trùng
tên có sẵn (ba bảng, ba index — một index cửa sổ tường minh
cộng hai unique index của ràng buộc `UNIQUE (transfer_id)`
record/meter — bốn function; object trồng fail tại
preflight, không được nhận nuôi bởi các `CREATE` sau). Không
khẳng định lại inventory/ma trận grant 0019, không `ALTER`
nào, không chạm object 0001–0023. ACL tự mang cuối file
(RA-B7): `REVOKE ALL … FROM PUBLIC` ba bảng + bốn function,
app `SELECT/INSERT/UPDATE` trên đầu sổ + meter,
`SELECT/INSERT` trên record append-only, worker không gì,
không role relay riêng, không `DELETE`/`TRUNCATE`/
`REFERENCES`/`TRIGGER`/`MAINTAIN`/`CREATE`/grant option.
Chạy tay chuỗi không còn hợp lệ: thiếu state executor thì
file fail preflight có chủ đích.

### Ba bảng: đầu sổ, record append-only, meter

Thứ tự tạo là record → đầu sổ → meter vì holder của đầu sổ
là FK composite trỏ vào record và `ALTER` bị cấm; thứ tự
logic vẫn là đầu sổ/record/meter như domain.

`app.account_relay_admissions` một hàng mỗi phiên đã nhận,
append-only không update/delete/purge ở slice này: PK
`(account_id, transfer_id)`, `UNIQUE (transfer_id)` (thử lại
exact ghi lại record va chạm thay vì đếm phiên hai lần), FK
composite `(account_id, transfer_id)` →
`account_vault_transfers (account_id, transfer_id)` (định
danh chuyển của tài khoản khác không thỏa), `admitted_at`
nguyên giây, nil UUID chặn. Index cửa sổ
`ix_account_relay_admissions_account_admitted (account_id,
admitted_at)` phục vụ đếm cửa sổ trượt + mốc nhận mới nhất
của validator.

`app.account_relay_admission_ledgers` đầu sổ một hàng mỗi
tài khoản đã dùng relay, không `DELETE`: PK `account_id` +
FK `accounts`, `last_observed_at` nullable,
`active_store_forward_transfer_id` nullable là FK composite
`(account_id, active_store_forward_transfer_id)` → record
cùng tài khoản (holder chỉ nêu được phiên đã nhận của chính
tài khoản; null qua được theo `MATCH SIMPLE`), `generation`
1..1000000000. Ma trận trạng thái null-safe gương hình đầu
sổ tới được: generation 1 thì `last_observed_at` null +
holder null (genesis), generation > 1 thì `last_observed_at`
có mặt; mọi mốc nguyên giây, nil UUID chặn cả holder.

`app.account_relay_admission_meters` một meter mỗi phiên đã
nhận, không `DELETE`: PK `(account_id, transfer_id)`,
`UNIQUE (transfer_id)`, FK composite → record cùng tài
khoản, `used_bytes` là `numeric` nguyên exact phủ toàn dải
u64 (không `bigint` tràn ở 2^63, không float), `generation`
1..1000000000. Ngân sách không là cột: cột ngân sách sửa
được là cấp thêm byte, nên guard tính lại từ hàng chuyển
mỗi lần hạch toán như `rehydrate` domain tính lại từ kênh +
khai báo.

### Genesis đầu sổ (RA-B1)

`INSERT` đầu sổ chỉ hình genesis exact: generation 1,
holder null, `last_observed_at` null. `accounts` đọc
`FOR SHARE` chỉ đòi hiện diện, không so mốc tạo (tài khoản
có trước slice vẫn khởi tạo đầu sổ ở lần nhận relay đầu
tiên). Vắng đầu sổ là unknown fail-closed, không
backfill/default/trigger tự tạo; record guard đòi đầu sổ có
mặt nên admission không đầu sổ không ghi được. Genesis nằm
trong bundle admit đầu tiên, trước record (xem thứ tự khóa).

### Record admission (RA-B2)

`INSERT` record là điểm phán nhận phiên ở DB. Guard khóa
theo thứ tự bundle: hàng chuyển đọc `FOR SHARE` **trước**,
đầu sổ khóa `FOR UPDATE` **sau** (guard tự khóa, tầng gọi
không phải nhớ khóa đầu sổ trước khi ghi record; khóa đầu sổ
tuần tự hóa đếm cửa sổ + kiểm slot của một tài khoản, hàng
chuyển share-lock pin kênh/pha/deadline không trôi giữa đọc
và commit). Điều kiện exact gương `admit` domain ở trục DB
thấy được:

- Đầu sổ có mặt (vắng là fail-closed), kênh khác `local`
  (kênh cục bộ không qua relay), pha ∈ {`paired`,
  `transferring`} (nhận phiên chỉ trước khi lưu/nhận/kết
  thúc; cổng pha này là lựa chọn Tech Lead của slice, xem
  residual chờ wiring đối chiếu domain).
- `created_at ≤ admitted_at < pairing_deadline` của hàng
  chuyển (nhận sau hạn ghép cặp là phiên chết từ đầu).
- `admitted_at` trong cửa sổ đồng hồ DB [−300, +60] giây
  quanh `clock_timestamp()` (không future-date/backdate
  lách cửa sổ trượt hay hàng rào rollback; transaction chờ
  quá cửa sổ fail + retry mốc tươi).
- `admitted_at ≥ last_observed_at` đầu sổ khi đã có mốc
  (rollback fail-closed; bằng mốc cũ được, nhiều phiên cùng
  giây).
- `admitted_at ≥ max(admitted_at)` của **mọi record hiện có
  của tài khoản, cả hai kênh**, đọc dưới khóa đầu sổ nên thấy
  cả record cùng transaction vừa ghi trước head CAS: mốc
  nhận đơn điệu không giảm theo thứ tự record như
  `rehydrate` domain đòi và hàng rào rollback của `admit`
  domain giữ. Hàng rào này không thừa so với
  `last_observed_at`: mốc đó chỉ tiến ở head CAS sau record,
  nên thiếu nó một transaction ghi nhiều record
  `admitted_at` giảm dần trước CAS sẽ lách trần phiên, vì
  đếm cửa sổ dưới đây chỉ nhìn record tại/trước mốc nhận
  mới — record ghi trước ở mốc muộn hơn không nằm trong cửa
  sổ của record ghi sau ở mốc sớm hơn. Bằng mốc mới nhất
  được (nhiều phiên cùng giây, kể cả chéo kênh).
- Đếm phiên cùng kênh trong cửa sổ nửa mở
  `(admitted_at − window, admitted_at]` **< 3**: window
  86400 giây realtime, 2592000 giây lưu tạm; kênh của từng
  record suy qua join hàng chuyển nên hai kênh đếm tách
  riêng (realtime không ăn trần lưu tạm và ngược lại, chờ
  CTO ratify như domain), không lọc pha/kết cục nên phiên
  hủy/thất bại vẫn tính (chống vòng lặp hủy-tạo lại), record
  tại đúng biên dưới không tính, tại `admitted_at` tính.
- Kênh lưu tạm đòi holder đầu sổ null (slot active đúng một
  phiên; trần cửa sổ chưa chạm vẫn bị slot bận chặn).

`UPDATE`/`DELETE` record chặn cứng. Thử lại exact là
no-write tầng gọi (đọc record trước, trả
`AlreadyAdmitted` không payload như domain); ghi lại record
va chạm PK/`UNIQUE` là lỗi PostgreSQL riêng, tầng gọi
rollback + map mã generic + phân loại lại ở transaction tươi
đối chiếu record đã lưu — không mint giấy nhận/meter thứ
hai, không reset ngân sách, không chiếm lại slot. Khai báo
vượt trần 5 GiB/digest 0 đã bị CHECK hàng chuyển 0023 chặn
từ genesis hàng chuyển, guard này không phán lại.

### Đầu sổ CAS ba chuyển (RA-B3)

`UPDATE` đầu sổ đúng một bước `generation + 1`, tài khoản
bất biến, và đúng một trong ba chuyển đóng:

- **Admit realtime:** holder giữ exact (đang giữ slot lưu
  tạm hay đang trống đều được), `last_observed_at` tiến
  không lùi tới đúng `admitted_at` của một record realtime
  vừa ghi (join hàng chuyển kênh `realtime_relay`), trong
  cửa sổ đồng hồ DB [−300, +60] giây.
- **Admit lưu tạm:** holder null → đúng `transfer_id` của
  record lưu tạm vừa ghi (record tồn tại, kênh
  `store_and_forward` qua join), `last_observed_at` tiến
  tới đúng `admitted_at` của record đó, trong cùng cửa sổ
  đồng hồ.
- **Release:** holder X → null, `last_observed_at` giữ
  exact, hàng chuyển X đọc `FOR SHARE` đã ở pha ∈
  {`completed`, `cancelled`, `expired`, `invalidated`,
  `failed`}. Chỉ holder giải phóng được: giải phóng hộ
  phiên khác, giải phóng slot trống, release khi chưa
  terminal đều không là nhánh nào của guard.

Khác ba chuyển trên đều chặn; `DELETE` đầu sổ chặn. Replay
ghi admission/release fail ở generation, slot hoặc chuyển;
validator phương trình generation (RA-B6) là chốt cuối
chống CAS thừa/thiếu mà guard từng ghi không thấy.

### Meter byte (RA-B4)

Genesis meter: `used_bytes = 0`, generation 1, chỉ khi
record cùng tài khoản + chuyển tồn tại (đọc **không khóa**
trong bundle admit: record append-only bất biến, app không
có `UPDATE` trên record mà PostgreSQL đòi quyền `UPDATE`
cho `FOR SHARE` nên khóa ở đây làm mọi admission chết
permission denied dưới role app; hiện diện record được pin
bằng tra PK + FK của meter. Mọi khóa hàng của guard chỉ
nằm trên bảng app được `UPDATE` — accounts 0019, hàng
chuyển 0023, đầu sổ 0024 — và checker đối chiếu từng lock
clause với quyền `UPDATE` của role gọi). `UPDATE` CAS đúng một bước generation,
tài khoản/chuyển bất biến, `used_bytes` tăng **nghiêm ngặt**
(bằng cũ là no-write tầng gọi, replay chunk ghi lại fail ở
đây thay vì chi hai lần trong im lặng) và không quá ngân
sách tính exact `numeric` trong guard từ hàng chuyển đọc
`FOR SHARE OF t` qua join record:

- `cap = declared + floor(declared * 5 / 100) + 16777216`
  (trần gói một nguồn công thức như domain
  `relay_package_cap_bytes`; làm tròn xuống +5% chờ CTO
  ratify).
- Realtime: `budget = cap + floor(cap * 10 / 100)` (retry
  phần đã xác minh; làm tròn xuống +10% chờ ratify).
- Lưu tạm: `budget = cap` (không +10%).

Đúng bằng ngân sách được, ngân sách + 1 bị chặn toàn bộ
chunk (trạng thái không đổi vì guard fail rollback giao
dịch hạch toán). Không cổng pha: byte đã trên dây hạch toán
bất kể pha hàng chuyển đã tới đâu, dừng phiên khi chạm ngân
sách là tầng gọi. `DELETE` meter chặn (xóa meter là reset
ngân sách). Khôi phục sau reconnect/restart đọc meter đã
bền hóa giữ nguyên `used`, không mint admission mới, như
`SessionByteMeter::rehydrate`.

### Validator deferred (RA-B6)

Một function validator, ba constraint trigger deferred trên
cả ba bảng (đầu sổ insert/update, record insert, meter
insert/update). Từng snapshot xếp hàng được phán theo
**trạng thái commit** của tài khoản, không theo snapshot
đơn lẻ:

- `generation` đầu sổ hiện tại = `1 + số record + số record
  lưu tạm mà hàng chuyển ở pha completed/terminal` (genesis
  1, mỗi admission +1, mỗi release +1, không gì khác được
  tăng generation). Bỏ head-CAS sau record hay CAS thừa
  không record vỡ phương trình tại commit một khi snapshot
  của một trong ba bảng đã xếp hàng, kể cả khi mutate tiếp
  cùng transaction sau snapshot trung gian. Release thì
  khác: kết thúc phiên giữ slot chỉ ghi bảng hàng chuyển
  0023, không xếp snapshot 0024 nào, nên validator **không**
  bắt release tại commit đó — quên release thì transaction
  terminal vẫn commit, slot kẹt ở holder cũ, phương trình
  chỉ phán ở lần ghi 0024 kế tiếp (lần ghi đó không commit
  được tới khi release đã tăng generation) và holder kẹt
  chặn admission lưu tạm kế ở record guard trong lúc chờ.
  Release cùng transaction terminal là nghĩa vụ tầng gọi,
  không phải điều validator ép tại commit terminal.
- `last_observed_at ≥ max(admitted_at)` khi có record, và
  null đúng khi chưa record nào.
- Holder là record lưu tạm **mới nhất** pha chưa
  terminal/completed: holder có mặt ⇔ đúng một record lưu
  tạm đang mở và holder là record đó, không record lưu tạm
  nào nhận sau holder; holder null ⇔ không record lưu tạm
  đang mở nào còn lại.
- Số meter = số record; snapshot record đòi meter của chính
  nó, snapshot meter đòi record của chính nó (bỏ meter
  không commit được sau record, meter mồ côi không commit
  được dù FK đã chặn phần lớn).

Cấm tầng gọi ép constraint trigger immediate
(`SET CONSTRAINTS`) rồi mutate ba bảng cùng transaction như
0023: bundle được phán khi trigger chạy, mutate sau đó chỉ
phán lại ở lần ghi kế tiếp vào một trong ba bảng. Validator
không quét lại lịch sử admission: guard lúc ghi + CHECK +
validator cùng gương trạng thái commit. Tài khoản chưa đầu
sổ vô hình với validator: genesis là nghĩa vụ tầng gọi,
vắng là unknown.

#### Defect validator 0024 và bản sửa slice 0029

Body validator slice 0024 có defect chặn commit: hai
disjunct pairing (snapshot record đòi meter của chính nó,
snapshot meter đòi record của chính nó) nằm **trong main
IF OR-chain** và cả hai đọc `NEW.transfer_id`. Một function
đứng sau ba constraint trigger, mà hàng đầu sổ
`account_relay_admission_ledgers` không có cột
`transfer_id`, nên khi snapshot đầu sổ xếp hàng chạy tại
commit, chain chạm disjunct đọc trường hàng đó không mang
và commit **lỗi** thay vì phán bundle. Mọi bundle
admission đều xếp snapshot đầu sổ (genesis hoặc head CAS,
release CAS cũng vậy) nên không bundle nào commit được
dưới body 0024 — genesis đơn độc (generation 1, hai trục
null, chưa record/meter) đã lỗi tại commit. Gốc rễ là vị
trí của hai disjunct, không phải nội dung kiểm pairing:
đếm meter = đếm record trong main chain và holder check
đều đúng, chỉ phép đọc `NEW.transfer_id` trên hàng đầu sổ
là không có nghĩa.

Slice 0024 bất biến nên bản sửa là slice append 0029
(function-replace repair, append-after-grants thứ mười),
thay đúng một body function và không gì khác: hai
disjunct dời ra khỏi main OR-chain thành nhánh lồng sau
main IF và trước holder check — `IF TG_TABLE_NAME =
'account_relay_admissions'` đòi meter của record,
`ELSIF TG_TABLE_NAME = 'account_relay_admission_meters'`
đòi record của meter, mỗi nhánh chỉ vào khi hàng xếp
hàng mang `transfer_id`; snapshot đầu sổ không vào nhánh
nào, vẫn bị main chain (đếm meter = đếm record gồm trong
đó) và holder check phán. Mọi dòng còn lại là body 0024
nguyên văn, `guard_fail` trong body 2→4, nên không trạng
thái commit nào domain reject thành admissible và không
trạng thái nào domain admit thành rejected; chỉ lỗi
trường thừa trên snapshot đầu sổ biến mất. Preflight
0029 fail-closed theo mẫu 0027: session/role/membership/
search_path/parameter ACL exact, đúng 29 hàng state gồm
hàng của chính nó, schema `app`/`migration` owner đúng +
ACL schema `app`/`migration` và state table exact, hàng
`pg_default_acl` exact như 0026/0027, `guard_fail`, ba
guard function và validator bị thay theo full profile
`pg_proc` + `proacl`/return type exact + `md5(prosrc)`
body cũ (checker suy digest guard/validator độc lập từ
text 0024 đóng băng), không overload cùng tên, ba bảng
theo relacl/type ACL/cột exact và hash định nghĩa
constraint/index/trigger/internal RI/column (checker suy
từ text + inventory 0024 như 0025–0027), không policy/
rule/inheritance/publication trên ba bảng, sáu user
trigger theo profile exact gồm identity constraint và
không transition table, inventory tên schema `app` exact
59/87/162/118 như 0028, không object thừa ở
`migration`/`public`, không event trigger, ba bảng được
assert rỗng (không chỉ ghi prose); một
`CREATE OR REPLACE FUNCTION`, revoke PUBLIC lại, không
grant/bảng/trigger mới, worker không gì. Không backfill,
không sửa dữ liệu: ba bảng 0024 tất yếu rỗng dưới chuỗi
đã duyệt vì không bundle ghi đầu sổ/record/meter nào
commit qua được snapshot đầu sổ, nên không trạng thái
admission đã commit nào tồn tại để body mới phán lại;
hàng trồng qua đường ngoài chuỗi đã duyệt là drift và
làm slice fail-closed ở assert rỗng, không phải nghĩa vụ
backfill của slice này. Checker tĩnh parse semantic bản
sửa (`TG_TABLE_NAME` và `NEW.transfer_id` đúng hai lần,
chỉ trong nhánh lồng, main OR-chain không mang cả hai;
toàn body còn lại — query trạng thái commit, main chain,
holder check — so exact nên nới disjunct nào cũng đỏ
semantic; mọi pin exact-array parse nguyên mảng theo thứ
tự nên thêm/bỏ/trùng hàng không còn lỗ subset) và
fixture PG17 mang 34 plant preflight 0029 (guard
function/trigger, relacl/column ACL/constraint/cột/RLS/
policy/rule/trigger thừa/inheritance/FK, hàng trồng sẵn,
ACL `migration`/state, object thừa, sequence) cộng
plant hàng regression sau lượt áp sạch: genesis đầu sổ
generation 1 hai trục null ép
`trg_account_relay_admission_ledgers_valid` immediate
đòi thành công, một bundle admission realtime hợp lệ
(account, device, transfer paired, genesis, record,
meter, head CAS) ép cả ba constraint trigger immediate
phán tại trạng thái commit đòi thành công, và cùng
bundle thiếu meter bị snapshot record reject, tất cả
trong transaction rollback.
0029 là nháp chưa áp dụng, chưa chứng minh trên
PostgreSQL 17 thật: fixture đó chạy xanh mới là bằng
chứng đóng defect, tài liệu này không tuyên bố đã đóng.

### Thứ tự khóa (RA-B5)

Đầu sổ các lớp trước khóa trước aggregate nguồn lớp 5.
Trong lớp 5, pha relay admission đứng **sau** khóa tài
khoản/recovery/OTP/closure/email/cloud/vault_backup/
vault_transfer theo thứ tự đã lập của chúng và **trước**
space: admission đọc hàng chuyển pha `vault_transfer` vừa
khóa/ghi, space transition đứng sau không được khóa trước
bundle admission khóa đầu sổ trước. Bundle admit thứ tự
exact: hàng chuyển → genesis/khóa đầu sổ `FOR UPDATE` →
record → meter → head CAS → audit/outbox (mục sổ thao tác
chung, nếu bundle ghi, vẫn sau lớp 5 và cuối cùng như giao
thức chung). Bundle release thứ tự exact: CAS hàng chuyển
tới pha terminal/completed → ref thao tác của nó → head
release, **cùng transaction** với chuyển terminal của phiên
giữ slot (không tại confirm nhận đủ, không chờ cleanup
relay; đây là nghĩa vụ tầng gọi — validator chỉ ngồi trên
ba bảng 0024 nên không ép được release tại commit của
transaction chỉ kết thúc hàng chuyển, quên release là slot
kẹt chặn admission lưu tạm kế và lần ghi 0024 kế tiếp bị
phương trình generation phán tới khi release được ghi).
Transaction meter-only hạch toán byte khóa chỉ
hàng meter + share-lock hàng chuyển, không khóa đầu sổ:
hạch toán không dời trạng thái admission. Không upsert;
xung đột unique là lỗi PostgreSQL riêng, tầng gọi rollback,
map mã generic, phân loại lại ở transaction tươi.

### Checker tĩnh

`check_static.py` mang inventory cột/constraint/index/
function/trigger exact, hash chuẩn hoá đóng băng từng object
+ toàn file + DO preflight/từng câu grant-revoke theo vị
trí, ma trận grant/revoke parse exact (worker không grant,
không role relay), marker semantic từng chuyển/biên, bound
marker cửa sổ 86400/2592000, allowance 16777216, trần
generation/u64, cửa sổ đồng hồ, pin text thứ tự bundle
admit/release (cả hai chỗ nêu trong migration: record trước
meter trước head CAS, release sau CAS terminal + ref), pin
vị trí khóa hàng chuyển trước khóa đầu sổ trong guard
record, đối chiếu lock clause với quyền `UPDATE` của role
gọi (inventory khóa exact + mọi bảng bị khóa đều thuộc tập
app được `UPDATE` gồm accounts 0019/hàng chuyển 0023/đầu
sổ + meter 0024; record append-only không khóa; parser mở
rộng mọi tên trong danh sách `OF a, b, ...` và khóa trần
không `OF` tính mọi source trong statement, nên khóa lén
record qua `OF t, a` hay `FOR SHARE` trần trên join
record/chuyển đều đỏ lock-privilege chứ không chỉ hash),
từ cấm + quét mảnh identifier không allowlist
digest, và fixture đột biến semantic: preflight 24
hàng/object trồng, grant worker/`DELETE` đầu sổ + meter/
`UPDATE` + `DELETE` record, cột channel/digest/declared/
budget/`updated_at` lén, `ALTER`, trần phiên biên ±1 hai
kênh + đếm chéo kênh/khác tài khoản + cửa sổ nửa mở biên
dưới + `admitted_at` giảm dần trong một transaction lách
trần (hàng rào đơn điệu đọc record sớm nhất/khác tài khoản),
slot bận/giải phóng hộ/release chưa terminal, ngân sách
exact/+1 + floor +5%/+10% (đổi phần trăm, đổi floor thành
ceil, đảo nhánh ngân sách realtime sang lưu tạm), clock
rollback/ngoài cửa sổ, kênh local/pha terminal/sau pairing
deadline, bỏ head-CAS/meter + đếm validator khác tài
khoản, holder không mới nhất, exact-retry ghi lại, đảo thứ
tự bundle text, khóa share record ở genesis meter/qua alias
record/danh sách `OF t, a`/`FOR SHARE` trần trên join khi
hạch toán (app không có `UPDATE` trên record),
comment/reformat và dollar-quote chung.
Fixture semantic phải đỏ ở marker/bound/matrix/inventory
nghĩa thật, không chỉ hash hay check generic.

## Residual

- **Purge/retention:** record/meter/đầu sổ không purge ở
  slice này; domain `observe_time` purge record ngoài mọi
  cửa sổ (trừ holder) chưa có đường DB — purge hợp pháp,
  retention record terminal và bound sổ là slice/review
  sau, không bypass ad hoc. Sổ tăng không bound tới khi
  slice đó chốt.
- **`last_observed` lần từ chối không bền:** domain ghi
  nhận mốc đồng hồ ở mọi lần xin kể cả bị từ chối (chống
  lách rollback); DB chỉ tiến `last_observed_at` ở
  admission thành công (head CAS admit), lần từ chối là
  no-write nên mốc quan sát của nó không bền — rollback
  qua lần từ chối rồi admission mốc cũ hơn lần từ chối
  nhưng không cũ hơn admission cuối vẫn qua được ở DB
  (hàng rào đơn điệu theo record hiện có không phủ mốc từ
  chối, vì lần từ chối không để lại record), tầng gọi/
  domain giữ hàng rào đó tới khi có slice observe riêng.
- **Chunk replay tính đôi:** meter bắt `used` tăng nghiêm
  ngặt + trần ngân sách, không nhận diện chunk replay;
  hạch toán lại cùng chunk với `used` mới cao hơn vẫn chi
  hai lần trong ngân sách — khử trùng lặp chunk/retry là
  tầng gọi + giao thức relay, DB chỉ chặn vượt ngân sách
  và replay bằng cũ.
- **Release cùng transaction terminal là nghĩa vụ tầng
  gọi:** validator chỉ ngồi trên ba bảng 0024, transaction
  kết thúc phiên giữ slot mà không ghi bảng 0024 nào thì
  không snapshot nào xếp hàng, nên validator không bắt
  release tại commit đó và quên release vẫn commit được
  với slot kẹt ở holder cũ (không tự nhả). Phương trình
  generation + holder chỉ phán ở lần ghi 0024 kế tiếp —
  lần ghi đó không commit được tới khi release được ghi —
  và holder kẹt chặn admission lưu tạm kế ở record guard
  trong lúc chờ; tầng gọi phải tự xếp bundle release đúng
  thứ tự cùng transaction terminal.
- **Khai báo/manifest chờ G2:** kênh/khai báo/digest suy từ
  hàng chuyển nên slice này không thêm trục tự khai nào,
  nhưng khai báo dung lượng tự khai vẫn chưa xác minh tính
  thật, `manifest_digest` chỉ ràng nhất quán, thuật toán
  manifest chờ G2; residual #17 không đóng, không tick
  gate, không nâng AC, không khóa crypto.
- **Ratify làm tròn/tách kênh:** floor +5%/+10% và đếm
  tách kênh là lựa chọn Tech Lead/domain chờ CTO ratify
  (mục 17 ghi nhận); đổi ratify là sửa guard + marker/
  fixture trong review, không sửa lặng.
- **Cổng pha chờ wiring:** record guard đòi pha
  `paired`/`transferring` + trước pairing deadline; domain
  `admit` thuần không thấy pha/deadline hàng chuyển (hàng
  rào kỳ vọng tầng gọi suy từ aggregate). Wiring tầng gọi
  phải đối chiếu hai cổng này khi nối admission thật —
  admission hợp lệ domain ở pha khác (nếu wiring cho phép)
  sẽ bị DB chặn fail-closed tới khi Tech Lead chốt lại.
- **Role relay/endpoint/đóng băng chéo:** không role relay
  riêng (app là role duy nhất được grant, worker không gì),
  không endpoint/route/data plane, không đóng băng chéo
  aggregate (đóng tài khoản, khóa phòng thủ, đổi email) —
  nghĩa vụ tầng gọi cùng transaction, slice/review sau khi
  nối relay thật.
- **Chưa PostgreSQL 17 thật/đồng thời:** SQL 0024 và bản
  sửa validator 0029 đều chưa parser-verify, chưa áp
  dụng, chưa kiểm chứng đồng thời/deadlock/khóa đầu sổ
  dưới tải; bằng chứng hiện tại là checker tĩnh + fixture
  đột biến + test runner, và defect pairing ở mục trên
  chỉ đóng khi fixture PG17 (34 plant preflight 0029 +
  plant hàng genesis/bundle hợp lệ/thiếu meter) chạy
  thật xanh.
