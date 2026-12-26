# Design note: PostgreSQL schema phòng thủ OTP (slice 0022)

- **Issue/Epic:** DuetVault backend persistence, slice phòng thủ
  OTP (`otp_passkey_defence` phần OTP, residual §16#27)
- **Tác giả:** Dev (phần schema account OTP defence)
- **Người duyệt:** Tech Lead (đã chốt slice 0022 OTP-only theo
  verdict NARROW; quyết CTO: 0019 không sửa để thêm bảng/grant (ngoại lệ 25/12/2026 tại backend/db/README.md), slice sau 0019 tự
  mang ACL/grant bảng mình + bump inventory state theo mẫu
  append-after-grants); Reviewer / Security Bug Hunter /
  Tester duyệt tiếp trong vòng vai
- **Trạng thái:** Nháp
- **Liên quan:** design note slice 0001
  (`postgres-schema-foundation.md`, giao thức CAS/giao
  dịch/thứ tự khóa và quy ước schema dùng lại; bảng
  `accounts` và `app.guard_fail` là tiền điều kiện), slice
  0018 (mẫu genesis lười + trục `last_mutation_*` DB-only +
  validator deferred từng snapshot), slice 0019
  (`postgres-schema-roles-grants.md`, ma trận grant và
  default privileges mà slice này nối tiếp), slice 0020
  (`postgres-schema-account-lock.md`, mẫu append-after-grants
  đầu tiên; đầu khóa đứng trước đầu này trong lớp 5, xem
  OD-B5), slice 0021
  (`postgres-schema-account-recovery-key-attempts.md`, mẫu
  append-after-grants thứ hai; đầu recovery đứng trước đầu
  này trong lớp 5), design note runner
  (`postgres-migration-runner.md`, executor/state), domain
  `otp_passkey_defence` (`AccountOtpDefenceRecord`, năm mục
  đích đóng, hai kết cục đóng, hằng `OTP_*` của `cto_policy`:
  TTL challenge 600 giây, sai tối đa 5/challenge, cooldown
  60 giây cùng mục đích, trần 5 challenge/giờ/tài khoản,
  admission TTL 30 giây, cửa sổ witness đốt 86400 giây),
  quyết định CTO mục 4/16#27

> **Giới hạn bằng chứng.** Đây là nháp thiết kế kèm một file
> SQL nháp
> (`backend/db/migrations/0022_account_otp_defence.sql`).
> Chưa áp dụng vào bất kỳ cơ sở dữ liệu nào, SQL chưa được
> PostgreSQL parse hay áp dụng trong phần này, và tài liệu
> này **không phải bằng chứng G0/G1**, không tick gate nào,
> không nâng AC, không khóa crypto. Mọi khẳng định "DB bảo
> đảm X" dưới đây nghĩa là "schema nháp được viết để bảo
> đảm X khi được áp dụng đúng sau slice 0021", chưa được
> chứng minh trên PostgreSQL 17 thật. Dữ liệu trong mọi ví
> dụ là giả.

## Vấn đề

Domain `otp_passkey_defence` đã chốt aggregate phòng thủ OTP
cấp tài khoản: tối đa một challenge hoạt động cho mỗi mục
đích đóng trong năm mục đích (`sign_in`, `account_creation`,
`old_email_for_change`, `new_email_for_change`,
`defensive_old_email`), challenge gắn bất biến danh tính
email mờ, sống 600 giây nửa mở, tối đa 5 lần sai (lần thứ 5
đốt challenge), cooldown gửi lại 60 giây cùng mục đích bất
kể danh tính, trần dùng chung 5 challenge/giờ/tài khoản mọi
mục đích/danh tính, challenge mới hủy challenge cũ cùng mục
đích, tối đa một admission kiểm mã đang bay/challenge với
TTL 30 giây nửa mở hết hạn tính một sai fail-closed, mã đúng
tiêu thụ challenge đúng một lần, nhân chứng đốt tối đa một
cặp audit + thông báo mỗi tài khoản trong cửa sổ nửa mở
86400 giây (trong cửa sổ chỉ đếm nén bão hòa, payload witness
kế tiếp báo số nén rồi reset, thành công không reset), genesis
lười duy nhất mỗi tài khoản. Nhưng bản ghi chưa có nơi lưu:
chưa hàng đầu sổ nào giữ năm slot challenge/lịch sử phát
hành/trục terminal/lần thử cuối/witness/CAS, chưa namespace
nào khử trùng lặp vĩnh viễn challenge ID và attempt ID (kể cả
chéo hai không gian, A-B-A), và chưa guard nào bắt chuyển gộp
quan sát-thời-gian + nhánh chính của domain hay bất biến
`rehydrate`. Slice này ánh xạ đúng aggregate đó, không hơn:
mọi trục record lưu đúng một lần trải phẳng, cộng hai trục
DB-only `last_mutation_*` gọi tên chuyển gộp đã tạo hàng
(trục này không thuộc domain record/API), không cột
`created_at`/`updated_at`, không cột mã OTP/thẻ HMAC/pepper/
địa chỉ email/passkey/IP/thiết bị/session/token/payload
(checker quét từ cấm + mảnh identifier trên code đã strip
comment/string và unquote identifier, allowlist duy nhất
identifier đúng `email_identity_id` cùng tên mục đích cố
định mang chữ email và `session_user` của preflight sau khi
strip các chuỗi đó; mã OTP và thẻ của mã không bao giờ chạm
bảng này — domain chỉ nhận kết cục đóng đúng/sai từ tầng
gọi). Phần passkey của module domain **không** vào slice
này: không bảng passkey, không trục passkey, nhánh phòng thủ
OTP+passkey trong `sensitive_action` vẫn đóng.

Slice này là slice **append-after-grants thứ ba** theo mẫu
0020/0021 chốt: 0019 không sửa để thêm bảng/grant (ngoại lệ 25/12/2026 tại backend/db/README.md), không sửa để thêm bảng mới;
slice tự mang (1) preflight fail-closed khẳng định
session/role exact, đúng 22 hàng state gồm hàng của chính
nó (inventory bump 21→22 ở 0022), tiền điều kiện `accounts`
+ `guard_fail` thuộc owner và không object trùng tên có
sẵn, không khẳng định lại inventory 46 bảng của 0019 hay ma
trận grant của nó; (2) khối ACL cuối file thu hồi PUBLIC
trên object của mình và cấp đúng privilege guard đã gác cho
app, worker không gì; (3) checker cập nhật cùng review
(inventory/hash/marker OD-B1..B7/fixture + ma trận
grant/revoke parse exact), runner discovery/test bump theo
chuỗi mới, runner chỉ sửa comment 21→22, hằng
`STATE_INVENTORY_ASSERT_SQL` không chạm. Drift
inventory/grant của 0001–0021 sau khi các slice đó đã chạy
không được khẳng định lại ở đây — nó dựa chuỗi migration đã
review, state assert của executor và vận hành, ghi rõ ở
Residual.

Ứng viên bị loại ở vòng này: endpoint/sinh mã/gửi email/kiểm
mã/mint khẳng định/audit/outbox/thông báo nhân chứng là tầng
gọi/G1 (pepper/HMAC/entropy là G2); bảng passkey/credential
registry là phần riêng chưa chốt; backfill đầu sổ cho tài
khoản cũ bị loại fail-closed (xem genesis lười); aggregate
tiền-tài-khoản cho `account_creation` không bịa ở đây — đầu
sổ này chỉ tồn tại cho hàng `accounts` đã có, luồng
pre-account là residual G1; họ sổ thao tác tài khoản chung
không bịa taxonomy ở đây — namespace ref của chính aggregate
là nguồn khử trùng lặp, sổ thao tác chung là nghĩa vụ tầng
gọi như các slice trước.

## Đề xuất

### Phạm vi slice

Hai bảng mới trong schema `app`, **không ALTER nào** (không
chạm bảng slice 0001–0021), một file SQL thuần PostgreSQL
17, `BEGIN … COMMIT`, chạy chỉ sau bootstrap 0000 +
0001–0021 trong session executor đã pin (migrator
`SET ROLE duetvault_owner`, `search_path=''`, advisory
lock, `session_replication_role='origin'`):

| Đối tượng | Vai trò trong slice |
| --- | --- |
| `account_otp_defences` | Một hàng mỗi tài khoản, trải phẳng `AccountOtpDefenceRecord` đúng thứ tự record: `account_id` PK FK tới `accounts`; năm slot mục đích cố định theo thứ tự domain (`sign_in`, `account_creation`, `old_email_for_change`, `new_email_for_change`, `defensive_old_email`), mỗi slot bảy trục `<mục đích>_challenge_id`/`<mục đích>_email_identity_id` (UUID mờ, không FK)/`<mục đích>_issued_at`/`<mục đích>_expires_at`/`<mục đích>_failed_attempts`/`<mục đích>_in_flight_attempt_id`/`<mục đích>_in_flight_begun_at`, all-or-none; năm slot phát hành compact `issue_1..5` mỗi slot `purpose` đóng 5/`email_identity_id`/`issued_at`, sắp xếp theo (`issued_at`, thứ tự mục đích, `email_identity_id`); `last_terminal_challenge_id`, ba trục lần thử cuối `last_attempt_id`/`last_attempt_challenge_id`/`last_attempt_outcome` đóng 2 (`verified`/`failed`), `last_burn_witness_at`, `suppressed_burns` 0..4294967295, `last_event_at`, `generation` 1..1000000000, mọi mốc giây nguyên, không `created_at`/`updated_at`; cộng hai trục DB-only `last_mutation_kind` đóng 5 (`challenge_issued`/`verification_begun`/`outcome_verified`/`outcome_failed`/`time_observed`) + `last_mutation_id` (null đúng genesis và `time_observed`). |
| `account_otp_defence_refs` | Append-only, một hàng mỗi challenge đã phát hành và mỗi admission đã cấp, một namespace UUID thô chung cho cả hai kind: PK (`account_id`, `identifier`), FK đầu sổ, `identifier_kind` đóng `challenge`/`attempt`, `purpose` đóng 5, `email_identity_id` mờ, `challenge_id` chỉ cho attempt (challenge ref null, attempt không tự gọi tên mình), `recorded_at` giây nguyên, `resulting_generation` 2..1000000000. Không update/delete/purge. |

Genesis lười theo mẫu 0018/0021: INSERT trực tiếp hàng rỗng
khi tài khoản lần đầu trình OTP — `generation = 1`,
`suppressed_burns = 0`, mọi slot/issue/terminal/lần thử
cuối/witness/mutation null, `last_event_at` trong cửa sổ
đồng hồ DB [đồng hồ − 300 giây, đồng hồ + 60 giây], hàng
`accounts` đọc `FOR SHARE` chỉ đòi hiện diện, **không so
`accounts.created_at`**, không bundle tạo tài khoản, không
mục sổ thao tác. Không mặc định nào trong DB, không trigger
tự tạo hàng, không backfill: tầng gọi truyền tường minh mọi
trục. **Vắng hàng ≠ trạng thái phòng thủ 0**: tài khoản chưa
có hàng đầu là unknown fail-closed, tầng gọi phải hạn chế
đường OTP tới khi bundle genesis lười tạo hàng; guard
genesis (cửa sổ đồng hồ + hình rỗng exact) làm backfill lén
bằng mốc cũ không thể. Mục đích `account_creation` không có
aggregate tiền-tài-khoản ở slice này: đầu sổ chỉ gắn hàng
`accounts` đã tồn tại, luồng xác nhận email trước khi tài
khoản tồn tại là residual G1 không suy từ bảng này.

### Dựng lại trục domain từ cột

| Trục domain | Nguồn |
| --- | --- |
| Năm challenge đang hoạt động | slot mục đích không null, đúng thứ tự mục đích domain |
| Lịch sử phát hành | slot `issue_1..5` không null theo thứ tự đã sắp canonical (`issued_at`, thứ tự mục đích, `email_identity_id`); thứ tự vec domain khi hòa mốc phát hành không mang ngữ nghĩa cooldown/trần/prune nên tầng gọi sắp canonical khi ghi, đọc lại nguyên thứ tự cột |
| Terminal/lần thử cuối/witness/nén/sự kiện cuối/generation | cột cùng tên trên `account_otp_defences` |
| Chuyển gộp đã tạo hàng | `last_mutation_kind`/`last_mutation_id` DB-only; null đúng genesis, `time_observed` không định danh |
| Khử trùng lặp challenge/attempt + phân loại retry cũ | hàng `account_otp_defence_refs` theo (`account_id`, `identifier`) thô, một namespace hai kind |
| Hạn admission đang bay | `min(in_flight_begun_at + 30, expires_at)` suy exact không lưu cột thứ hai |

Không trục nào lưu hai lần: hạn admission, `retry_after`,
cooldown còn lại và trần giờ suy exact từ trục đã lưu; hàng
ref là dấu vết namespace, không phải trục record thứ hai.

### Trục đóng và ma trận CHECK

Enum đóng khớp domain, không literal `Unknown` nào: mục
đích 5, kết cục 2, kind mutation 5, kind ref 2. Mọi CHECK ma
trận null-safe dạng `((...) IS TRUE)` — conjunction phải
đúng, không chỉ "không sai" — gương `rehydrate`:

- Nil UUID bị chặn mọi trục định danh kể cả
  `email_identity_id`; mọi mốc giây nguyên; hiệu epoch
  exact, không cộng interval nên không lệch timezone/DST.
- Slot mục đích all-or-none: challenge hoạt động sống đúng
  `expires_at − issued_at = 600`, `issued_at ≤
  last_event_at < expires_at`, `failed_attempts` 0..4 (chạm
  5 là đã đốt, slot không còn), trục đang bay all-or-none
  với `issued_at ≤ in_flight_begun_at < expires_at` và
  `in_flight_begun_at ≤ last_event_at`; hạn admission
  `min(begun + 30, expires)` suy ra, không cột.
- Issue compact (slot null chỉ theo sau bởi slot null),
  all-or-none, sắp xếp chặt theo (`issued_at`, thứ tự mục
  đích, `email_identity_id`), `issued_at ≤ last_event_at`,
  cùng mục đích cách nhau ≥ 60 giây, và mọi challenge hoạt
  động có hàng issue exact (mục đích/danh tính/mốc phát
  hành) nên cooldown/trần giờ không bị bỏ âm thầm; năm slot
  tự nó chặn mọi cửa sổ 3600 giây ở trần 5 theo cấu trúc.
- Lần thử cuối all-or-none; `suppressed_burns > 0` đòi
  witness, witness không sau `last_event_at`, và
  witness/nén đòi terminal + lần thử cuối của một lần đốt
  thật để lại.
- Distinctness UUID thô: challenge hoạt động đôi một khác,
  attempt đang bay đôi một khác và khác mọi challenge hoạt
  động (kể cả của chính nó), terminal, lần thử cuối và
  challenge lần thử cuối; challenge hoạt động khác terminal
  và lần thử cuối; lần thử cuối khác challenge của nó và
  terminal. Ngoại lệ duy nhất: `last_attempt_challenge_id`
  bằng một challenge hoạt động chỉ khi kết cục `failed` và
  slot đó đã sai > 0, hoặc bằng terminal (đã tiêu thụ/đốt).
- Ma trận mutation hai chiều theo kind: null = đúng hình
  genesis rỗng `generation = 1`; `challenge_issued` gọi tên
  challenge hoạt động tươi phát hành tại mốc sự kiện, sai 0,
  không đang bay; `verification_begun` gọi tên attempt đang
  bay bắt đầu tại mốc sự kiện; `outcome_verified` gọi tên
  lần thử cuối `verified` đã tiêu thụ challenge vào
  terminal; `outcome_failed` gọi tên lần thử cuối `failed`
  với challenge còn hoạt động hoặc đã đốt vào terminal;
  `time_observed` không định danh. Mọi hình không-genesis
  `generation > 1` — `generation = 1` khi và chỉ khi
  genesis.
- Sàn generation `rehydrate` exact: `1 + 6 × burns + Σ slot
  hoạt động (1 + failed_attempts + đang bay ? 1 : 0) +
  closing`, trong đó `burns = suppressed_burns + 1` khi có
  witness, ngược lại 0 (lần đốt đầu luôn là witness; nén bão
  hòa `u32::MAX` vẫn là cận dưới), và `closing = 1` khi (có
  đốt hoặc một challenge hiện tại đã sai) và mọi challenge
  hiện tại đều đã sai + không đang bay (kể cả không còn
  challenge nào) — lần đốt/sai cuối khi đó chốt ở một lần
  gọi ngoài các lần phát hành/mở admission đã đếm. Hệ quả:
  witness đơn độc sàn 8, nén `s` kèm witness sàn `6s + 8`,
  sai 4 đang bay sàn 7. Tràn số học không xảy ra ở `bigint`
  (sàn tối đa khoảng 2,6×10^10) và sàn vượt trần generation
  thì hàng bị từ chối fail-closed.
- Trần: generation 1..1000000000, suppressed
  0..4294967295 (trần `u32` domain), ref
  `resulting_generation` 2..1000000000.

### Unique trọng tài

PK đầu sổ trọng tài một hàng/tài khoản. PK (`account_id`,
`identifier`) trên refs là namespace khử trùng lặp vĩnh
viễn **một không gian UUID thô cho cả challenge và
attempt**: thử lại exact tầng gọi nhận diện từ đầu sổ không
ghi; A-B-A va PK kể cả chéo kind (challenge_id cũ trình làm
attempt_id hay ngược lại), tầng gọi đọc hàng ref đã lưu để
phân loại already-applied (exact) hay conflict (khác
kind/mục đích/danh tính/challenge/generation/mốc) trong
transaction mới, không ghi đè. Không index nào ngoài PK:
tra cứu validator/guard đều theo khóa PK, không quét
deadline nào cần index riêng (quan sát hết hạn là mutation
tầng gọi khi trình OTP, không scheduler quét bảng này).

### Quy ước dùng lại

UUID tầng gọi sinh (server CSPRNG, không nhận từ client —
nghĩa vụ tầng gọi), nil UUID bị chặn; `bigint` cho
generation/suppressed/failed theo trần trên (domain `u64`
cực đại không biểu diễn được ở đây — tầng gọi cách ly bản
ghi cực đại, không ghi đè cùng generation); `timestamptz`
giây nguyên mọi mốc; text + CHECK cho tập đóng; FK
`ON DELETE RESTRICT ON UPDATE NO ACTION`; lỗi guard một mã
generic `app.guard_fail`, vi phạm unique/FK/CHECK là lỗi
PostgreSQL phân biệt tầng gọi map generic + redact.

## Guard trong DB (OD-B1..OD-B7)

### OD-B1 — Genesis lười fail-closed

Chỉ INSERT đúng hình genesis rỗng mô tả ở Phạm vi, cửa sổ
đồng hồ DB là một trong hai điểm duy nhất của slice
(genesis + update đầu sổ). Genesis không đòi hàng ref. Vắng
hàng là unknown, không suy trạng thái 0 ở bất kỳ đâu trong
slice.

### OD-B2 — CAS một chuyển gộp đóng, cấm DELETE đầu sổ

Update: generation +1 đúng một bước, tài khoản bất biến,
`last_event_at` không lùi + cửa sổ đồng hồ; ngoại lệ duy
nhất `time_observed` giữ nguyên `last_event_at` được miễn
cận dưới cửa sổ (đồng hồ tầng gọi lùi quan sát tại mốc sự
kiện cuối đã biết, có thể xa sau đồng hồ DB, mutation
fail-closed vẫn phải ghi), cận trên vẫn áp. Guard dựng trạng
thái kỳ vọng từ hàng cũ và mang qua đúng một lần gọi domain
tại `t = NEW.last_event_at`, rồi đòi hàng mới khớp kỳ vọng
exact trên mọi trục — không trục nào đi ngoài chuyển gộp
duy nhất đó. Mọi từ chối thuần/thử lại exact không mutate
không chạm update; replay một write đã áp fail ở generation
hoặc chuyển.

**Quan sát thời gian trước, thứ tự mục đích domain:** từng
slot theo thứ tự năm mục đích — admission stale (`t ≥
expires_at` hoặc `t − in_flight_begun_at ≥ 30`, hạn
admission là min của hai mốc) tính đúng một sai fail-closed,
ghi đè trục lần thử cuối thành `(attempt, challenge,
failed)`, chạm sai thứ 5 đốt challenge vào terminal; challenge
hết hạn (`t ≥ expires_at`) bị gỡ vào terminal. Trục lần thử
cuối/terminal ghi đè theo thứ tự mục đích khi nhiều slot
cùng quan sát. Quan sát lặp không đếm đôi vì trục đang bay
đã mất.

**Nhánh theo `last_mutation_kind` sau quan sát:**

1. **`time_observed`** — chỉ quan sát: hình của lần gọi bị
   từ chối, thử lại exact, đồng hồ lùi quan sát tại mốc sự
   kiện cuối, hoặc từ chối tràn thời gian, mỗi lần chỉ mang
   mutation fail-closed của quan sát trong chính lần gọi đó.
   Bắt buộc mutate (quan sát phải đổi trạng thái) và không
   định danh; không mutate thì không ghi.
2. **`challenge_issued`** — phát hành sau quan sát: định
   danh mới phải trống trên mọi trục slot cả trước quan sát
   (challenge hoạt động mọi mục đích, terminal, attempt đang
   bay, lần thử cuối và challenge của nó) lẫn sau quan sát,
   nên quan sát ghi đè/sinh slot trong cùng lần gọi không mở
   đường tái dùng A-B-A, và thử lại exact challenge đang
   hoạt động là no-write chứ không phải nhánh này. Cooldown
   60 giây cùng mục đích bất kể danh tính; trần dùng chung 5
   issue trong cửa sổ nửa mở 3600 giây xét trên lịch sử
   trước khi prune. Challenge cũ cùng mục đích còn hoạt động
   sau quan sát bị supersede vào terminal; slot mới tươi sai
   0 không đang bay, hết hạn `t + 600`; lịch sử issue prune
   giữ gap < 3600, đẩy issue mới, sắp compact theo
   (`issued_at`, thứ tự mục đích, `email_identity_id`).
3. **`verification_begun`** — admission sau quan sát trên
   đúng slot hàng mới gọi tên, slot đó không đang bay sau
   quan sát (thử lại exact admission còn hạn và admission
   thứ hai cạnh admission sống đều no-write), attempt ID
   trống trên mọi trục slot cả trước lẫn sau quan sát, chéo
   namespace challenge/attempt như nhau; trục đang bay thành
   `(attempt, t)`, issue/terminal/lần thử cuối giữ nguyên
   sau quan sát.
4. **`outcome_verified`** — mã đúng dưới admission còn sống
   tiêu thụ challenge đúng một lần vào terminal, lần thử
   cuối `(attempt, challenge, verified)`. Admission đã stale
   tại `t` đã bị quan sát tính sai nên không trục đang bay
   sống nào gọi tên nó ở nhánh này — khai đúng muộn không
   cứu được, lần gọi đó ghi `time_observed` hoặc no-write.
5. **`outcome_failed`** — mã sai dưới admission còn sống đếm
   một sai, xóa trục đang bay, lần thử cuối `(attempt,
   challenge, failed)`, chạm sai thứ 5 đốt challenge vào
   terminal và lần đốt nhập cùng các lần đốt quan sát xét
   witness.

**Witness/nén toàn bộ lần đốt của lần gọi, thứ tự mục
đích:** lần đốt đầu tiên đủ cửa sổ nửa mở 86400 giây kể từ
witness trước (hoặc chưa từng witness) đặt witness tại `t`
và reset `suppressed_burns` về 0; mọi lần đốt còn lại trong
cửa sổ chỉ tăng bộ đếm nén bão hòa tại 4294967295. Thành
công không reset cửa sổ hay bộ đếm. Thứ tự mục đích áp cho
cả đốt quan sát lẫn đốt của chính `outcome_failed`, khớp
`register_burns` domain sắp xếp trước khi xét.

Định danh cũ hơn các trục slot hiện tại do namespace ref +
validator đóng (OD-B3/OD-B6): hàng ref cũ dưới định danh
trình lại có `resulting_generation` nhỏ hơn generation
snapshot mới nên không thỏa đòi exact, insert mới va PK kể
cả chéo kind.

### OD-B3 — Namespace ref append-only

Insert hàng ref chỉ exact với snapshot đầu sổ nó ghi, đọc
đầu `FOR SHARE`: ref challenge chỉ khi đầu `last_mutation =
(challenge_issued, identifier)` và khớp slot mục đích của
ref (challenge, danh tính, mốc phát hành = `recorded_at =
last_event_at`, `resulting_generation` = generation đầu);
ref attempt chỉ khi đầu `last_mutation =
(verification_begun, identifier)` và khớp slot mục đích
(attempt đang bay, danh tính, challenge, mốc bắt đầu =
`recorded_at = last_event_at`, generation). Update/delete
cấm tuyệt đối, không purge: namespace vĩnh viễn. Thứ tự ghi
trong bundle: đầu sổ trước, hàng ref ngay sau từng mutation
— guard ref đọc đầu đã cập nhật của chính transaction.

### OD-B4 — CHECK gương rehydrate

Ma trận/trần/sàn ở mục Trục đóng và ma trận CHECK: CHECK
giữ mọi hàng đã commit trong hình `rehydrate` chấp nhận,
guard OD-B2 giữ chuyển giữa các hình exact, validator
OD-B6 giữ dấu vết ref. Ba lớp cùng gương trạng thái đã
commit; lịch sử chuyển không quét lại ở validator.

### OD-B5 — Giao thức ghi và thứ tự khóa

Đầu sổ ledger các lớp trước khóa+ghi theo thứ tự lớp trước
aggregate nguồn lớp 5. Trong lớp 5, thứ tự là theo pha,
không xen kẽ theo tài khoản: trước hết mọi đầu khóa tài
khoản theo `account_id` tăng dần, mỗi đầu kèm ngay
operation/history của nó; rồi mọi đầu recovery theo
`account_id` tăng dần, mỗi đầu kèm ngay hàng ref của nó;
chỉ khi hai pha đó xong mới tới mọi đầu OTP defence theo
`account_id` tăng dần, mỗi đầu kèm ngay hàng ref của nó;
rồi hàng đổi email, cloud, space và phần còn lại lớp 5 theo
thứ tự đã lập; audit/outbox/mục sổ thao tác chỉ sau lớp 5.
Bundle nhiều tài khoản không khóa theo cặp từng tài khoản
rồi mới sang tài khoản kế — ba pha đầu sổ tách hẳn để mọi
bundle cùng một thứ tự toàn cục. Pha đầu OTP đứng ngay sau
pha đầu recovery vì khóa tài khoản quyết hạn chế phần còn
lại của bundle đọc, lần trình khóa khôi phục được xét theo
hạn chế đó, và challenge/admission OTP được xét theo cả
hai, trong khi chuyển đổi email/cloud/space phía sau có thể
tiêu thụ khẳng định OTP đã xác minh cùng bundle ghi — khóa
email/space trước rồi đầu OTP sau sẽ đảo với bundle trình
OTP khóa đầu trước hàng tiêu thụ sau và deadlock. Đây là mở
rộng thứ tự RK-B5 của 0021; không bundle cũ nào chạm bảng
mới nên không đảo với đường ghi đã lập. Guard chỉ dựa thứ
tự này cho hàng của mình: đầu guard chỉ đọc hiện diện
`accounts` lúc genesis, guard ref chỉ đọc đầu của mình
`FOR SHARE`, không guard nào đọc trạng thái khóa/recovery/
tài khoản/vật liệu mã.

### OD-B6 — Validator deferred tại commit

Constraint trigger deferred trên cả hai bảng. Mỗi snapshot
đầu sổ xếp hàng có mutation: đòi hàng ref exact của snapshot
phát hành (định danh/kind/mục đích/danh tính/generation kết
quả = generation snapshot/mốc phát hành) khi snapshot là
`challenge_issued`, hàng ref attempt exact tương tự khi
snapshot là `verification_begun`, và với mọi snapshot đòi
hàng ref khớp từng challenge hoạt động, từng attempt đang
bay và lần thử cuối snapshot mang. Snapshot genesis bỏ qua.
Xét từng snapshot xếp hàng, không chỉ đầu hiện tại, giữ
phát hành/admission trung gian bị bỏ hàng ref không commit
lén sau mutation sau trong cùng transaction; bỏ ref trung
gian rồi mutate tiếp cùng transaction không commit được.
Mỗi hàng ref xếp hàng: đòi ref không đi trước đầu hiện tại
về `resulting_generation`/`recorded_at`. Cấm ép trigger
immediate (`SET CONSTRAINTS`) rồi mutate tiếp trong cùng
transaction — bundle xét lúc trigger chạy, mutate sau chỉ
xét lại ở lần ghi kế vào một trong hai bảng.

### OD-B7 — Quy ước slice, preflight và ACL append-after-grants

Preflight DO một block fail-closed một thông điệp generic:
session migrator/owner exact, không DB template/`postgres`,
UTF8, `session_replication_role` origin, `search_path`
rỗng ở session và pin exact bốn role (không hàng
per-database/all-roles, không `pg_parameter_acl` cho bốn
role/PUBLIC), thuộc tính role + membership duy nhất như
0019, schema `app`/`migration` thuộc owner, state thuộc
owner và đúng 22 hàng version:name gồm
`22:0022_account_otp_defence.sql` (checksum là việc plan của
executor), tiền điều kiện `accounts`/`guard_fail` (không
SECURITY DEFINER) thuộc owner, không bảng/function OTP
defence có sẵn; không khẳng định inventory 46 bảng hay ma
trận grant 0019. ACL cuối file: REVOKE ALL khỏi PUBLIC trên
hai bảng + ba function (restate default privileges 0019
tường minh), GRANT app SELECT/INSERT/UPDATE đầu sổ,
SELECT/INSERT refs; worker không gì (trạng thái phòng thủ
OTP là metadata bảo mật tài khoản worker không đọc);
function guard/validator chạy trigger không cần EXECUTE
grant; không DELETE/TRUNCATE/REFERENCES/TRIGGER/MAINTAIN/
CREATE/GRANT OPTION. Checker: inventory
cột/constraint/function/trigger exact (không index), hash
đóng băng mọi object gồm DO preflight và từng câu
grant/revoke theo vị trí, marker OD-B1..B7 + bound
600/30/60/3600/86400/1000000000/4294967295/cửa sổ đồng hồ
đếm exact, marker ngữ nghĩa đếm exact cho các nhóm preflight
21/23, grant worker/refs, cột secret/`updated_at`, ALTER,
trần issue 5, cooldown 60, TTL 600/30/86400, trần đốt 5,
từng hạng sàn generation, witness đa đốt/thứ tự mục đích,
prune/sắp xếp issue, supersede, A-B-A chéo kind, bỏ ref
snapshot và exact-retry không ghi — checker tự khẳng định
các fixture nhóm đó đỏ vì marker ngữ nghĩa chứ không chỉ vì
hash — ma trận grant/revoke parse exact, từ cấm + mảnh
identifier allowlist `email_identity_id`, fixture đột biến
từng nhánh/guard/validator/preflight/ACL, comment/reformat
chấp nhận, dollar-quote dùng chung.

## Nghĩa vụ tầng gọi

- Genesis lười ghi đầu sổ cùng transaction với lần trình
  OTP đầu tiên; tài khoản không đầu sổ = unknown/hạn chế,
  không suy trạng thái 0, không backfill lén, không suy
  aggregate tiền-tài-khoản cho `account_creation`.
- Dựng aggregate bằng `rehydrate` từ đầu sổ trong
  transaction, đối chiếu `account_id` kỳ vọng, CAS
  generation khi ghi; cả ba đường issue/begin/record trả
  hiệu ứng mọi nhánh kể cả `Rejected`/thử lại exact — tầng
  gọi luôn ghi CAS + thực thi hiệu ứng đúng một lần theo thứ
  tự audit → thông báo trong cùng transaction, kể cả khi
  kết cục là lỗi/thử lại có mutation quan sát; rollback mất
  mutation fail-closed (admission/challenge hết hạn, đốt
  challenge, bộ đếm nén) là mở đường đoán thêm và mất nhân
  chứng, nên bất kỳ hiệu ứng nào fail rollback toàn bundle.
  No-write exact-retry/rejected không mutate thì không
  UPDATE, không hàng ref, không phát lại hiệu ứng của chính
  nó.
- Mỗi mutation đã áp ghi đầu trước, hàng ref ngay sau
  (phát hành/admission), cùng transaction với hiệu ứng;
  outcome/time_observed không ghi ref mới — ref challenge/
  attempt đã ghi lúc phát hành/admission.
- Audit/thông báo là nghĩa vụ tầng gọi, slice không lưu
  hiệu ứng: chỉ đốt challenge ở lần sai thứ 5 đủ cửa sổ
  witness mới phát một cặp audit + thông báo nhân chứng,
  payload mục đích + `suppressed_burns_since_last_witness`
  + cờ hết TTL admission, `attempt_id` của đúng lần thử gây
  đốt làm trục nguồn khử trùng lặp; mã đúng sau ≥ 1 lần sai
  trên chính challenge đó chỉ audit `VerifiedAfterFailures`,
  không thông báo. Không audit/thông báo cho phát hành, sai
  1–4, hết hạn/thay thế challenge, cooldown/trần phát hành,
  mã đúng khi chưa sai lần nào, và passkey. Người nhận
  thông báo nhân chứng là ảnh chụp tại sự kiện trong cùng
  transaction: push mọi thiết bị tin cậy `Active` của đúng
  tài khoản (trần 10) cộng đúng một danh tính email hiện
  tại; không thiết bị `Active` nào thì chỉ email; cấm gửi
  tới email đích chưa chứng minh, email cựu chủ, liên hệ giữ
  lại đóng tài khoản, thành viên/cựu thành viên space, ops
  và tài khoản khác.
- Một admission = đúng một lần kiểm mã trên đúng
  challenge/mục đích/danh tính của admission, ghi kết cục
  ngay trong transaction ghi bản ghi; không kiểm nhiều ứng
  viên dưới một admission, không dùng admission trả lại
  (retry exact) để kiểm mã khác, không rõ kết cục thì để
  admission hết TTL tính sai. Challenge/attempt ID server
  sinh CSPRNG, không nhận từ client; exact-retry không ghi,
  A-B-A phân loại từ hàng ref đã lưu, va chạm UUID khác trục
  (kể cả chéo kind) là conflict tầng gọi phân loại.
- Ra ngoài chỉ mã generic `otp.not_available` redact mọi
  phân biệt tồn tại/hết hạn/đã đốt/sai mục đích cùng
  constraint/SQLSTATE/detail/định danh khỏi response và log;
  `retry_after` chỉ hiển thị cho phiên đã xác thực của
  chính tài khoản.
- Sinh mã CSPRNG, lưu thẻ HMAC pepper ngoài CSDL, gửi email,
  kiểm mã hằng thời gian, mint khẳng định, trần độc lập
  theo email đích/thiết bị/IP, nối audit/outbox/thông báo:
  tầng gọi/G1/G2, slice này không bịa taxonomy và không nối
  schema audit/thông báo (0004/0014 chưa có kind OTP phía
  persistence — slice riêng sau này).

## Bảo mật và riêng tư

Đầu sổ + refs là metadata bảo mật tài khoản: mục đích
challenge, danh tính email mờ, mốc phát hành/hết hạn, số
lần sai, attempt đang bay/cuối, witness/nén. Không mã
OTP/thẻ HMAC/pepper/địa chỉ email/passkey/IP/thiết bị/
session/token/nội dung/PII. Credential app đọc được cả hai
bảng (residual kiến trúc credential tập trung như 0019);
worker không đọc được gì của slice. Số lần sai/cooldown/
trần là oracle trạng thái OTP — không ra API ngoài mã
generic, `retry_after` chỉ phiên đã xác thực của chính tài
khoản. Hàng ref giữ vĩnh viễn theo namespace khử trùng lặp,
chỉ trục đóng + mốc/generation, không nội dung. RLS vẫn
hoãn theo quyết 0019, điều kiện mở lại không đổi.

## Phương án khác

- **Sửa 0019/0020/0021 thêm bảng/grant:** bị loại — các
  slice đã chốt bất biến, append-after-grants là mẫu cho
  mọi slice sau.
- **Chỉ đầu sổ, không bảng ref:** trục terminal/lần thử
  cuối trên đầu đủ exact-retry gần nhất nhưng A-B-A (kể cả
  chéo challenge/attempt) không khử được vĩnh viễn —
  residual domain giao đúng việc này cho DB.
- **Hai namespace ref tách challenge/attempt:** bị loại —
  UUID thô tái dùng chéo hai không gian sẽ cho hai entry
  audit khác kind chung một UUID, domain cấm tường minh.
- **Bảng con challenge/issue thay trải phẳng:** bị loại —
  một hàng đầu sổ trải phẳng năm slot cố định + năm issue
  compact giữ CAS một hàng, CHECK/guard gương rehydrate
  không join, và không index phụ; số slot đóng theo domain.
- **Không trục `last_mutation_*`, suy chuyển từ hình đầu:**
  hình đầu sau `time_observed` đốt challenge và sau
  `outcome_failed` đốt có thể trùng nhau, validator không
  đòi được ref exact từng snapshot; trục DB-only theo mẫu
  0018 gọi tên chuyển gộp không nhân trục record.
- **Backfill đầu rỗng cho tài khoản cũ trong migration:**
  bị loại fail-closed — suy trạng thái 0 cho tài khoản chưa
  từng có bản ghi phá quyết genesis lười; genesis tại lần
  trình đầu tiên là đường đã chốt.
- **Grant worker đọc đầu sổ:** bị loại — quan sát hết hạn
  là mutation tầng app lúc trình OTP, worker không cần
  metadata phòng thủ.

## Ánh xạ còn lại → phần sau

Endpoint + sinh/gửi/kiểm mã thật + mint khẳng định +
audit/outbox/thông báo nối dây + ảnh chụp người nhận +
hiển thị `retry_after`: G1 tầng gọi. Pepper/HMAC/entropy,
WebAuthn/credential registry và nhánh phòng thủ OTP+passkey
đóng: G2/ma trận G1. Áp PostgreSQL 17 thật + kiểm chứng
catalog preflight/ACL: lượt G1 disposable như các slice
trước, không tuyên bố ở đây.

## Kế hoạch chia việc

Dev slice này: SQL + checker + runner/test bump + README +
design note + cập nhật CTO §16#27 (và mục 4 nếu cần) +
doc-comment lib.rs. Reviewer/Security/Tester duyệt vòng vai
trước merge; Dot không chồng phần này.

## Kiểm thử

- `python3 backend/db/check_static.py`: suite 0022
  214 kiểm tra/95 fixture đột biến —
  inventory/hash/marker OD-B1..B7/ma trận grant + fixture
  đột biến (preflight 21/23, grant worker, DELETE/UPDATE
  refs, cột secret/`updated_at`, ALTER, trần issue 5→6,
  cooldown 60→59, TTL 600/30/86400 lệch, trần đốt 5, từng
  hạng sàn generation, witness đa đốt/thứ tự, prune/sắp
  xếp, supersede, A-B-A chéo kind, bỏ ref snapshot,
  exact-retry UPDATE, comment/reformat chấp nhận,
  dollar-quote dùng chung; marker/fixture semantic từng
  slot mục đích — `burn_present[i]` ghi + xét witness, gán
  terminal, conflict-before, exact-compare bảy trục, hạng
  sàn generation từng purpose, purpose validator
  challenge/attempt, observe-burn — để đột biến slot 2–5
  đỏ semantic không chỉ hash).
- `python3 -m unittest backend.db.test_migration_runner`:
  discovery thật 0001–0022 liên tục.
- `cargo test --workspace`, `cargo fmt --check`, clippy:
  doc-comment lib.rs không đổi logic.
- Secret scan diff.
- Chưa áp PostgreSQL thật trong phần này; không tuyên bố
  parser-verified.

## Residual

- Chưa parse/áp PostgreSQL 17 thật: cú pháp catalog
  preflight (`pg_auth_members` inherit/set option,
  `aclexplode`, `pg_db_role_setting`, `pg_parameter_acl`),
  constraint trigger deferred hai bảng, ACL materialize sau
  REVOKE/GRANT chờ lượt G1 disposable xác minh, cấm nới
  assert để cho qua.
- Preflight 0022 không khẳng định lại inventory 46 bảng hay
  ma trận grant 0019/0020/0021: drift bởi role đặc quyền
  sau các slice đó nằm ngoài slice, chặn bằng vận hành
  (credential migrator offline/`NOLOGIN` giữa đợt, state
  assert executor, audit). Slice append-after-grants sau
  này theo cùng mẫu, bump số hàng state của chính nó.
- Tài khoản vắng đầu sổ: unknown fail-closed tới genesis
  lười tại lần trình đầu tiên; tầng gọi phải hạn chế,
  không suy trạng thái 0. Luồng `account_creation` tiền-
  tài-khoản chưa có aggregate/persistence, residual G1.
- Generation trần 1000000000 ở DB so `u64` domain: bản ghi
  cực đại cách ly phía tầng gọi, không ghi đè cùng
  generation.
- Endpoint/CAS thật, sinh mã CSPRNG + gửi email, trần độc
  lập email đích/thiết bị/IP, outbox audit/thông báo (0004/
  0014 chưa kind OTP phía persistence, slice riêng), ảnh
  chụp người nhận nhân chứng, RLS hoãn: residual G1.
  Pepper/HMAC, WebAuthn/thư viện/credential registry, nhánh
  phòng thủ OTP+passkey trong `sensitive_action` vẫn đóng:
  G2/ma trận G1. Không tick gate/nâng AC/khóa crypto.
