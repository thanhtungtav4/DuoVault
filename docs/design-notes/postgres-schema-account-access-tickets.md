# Design note: PostgreSQL schema vé truy cập tài khoản (slice 0018)

- **Issue/Epic:** DuetVault backend persistence, slice vé truy
  cập một lần qua proxy/broker (`access_ticket`, CTO-BS2-01)
- **Tác giả:** Dev (phần schema account access tickets)
- **Người duyệt:** Tech Lead (đã duyệt brief slice 0018 thu hẹp
  đúng sáu bảng 16/42/13/4/8/3 cột, marker AT-B1..AT-B6);
  Reviewer / Security Bug Hunter / Tester duyệt tiếp trong
  vòng vai
- **Trạng thái:** Nháp
- **Liên quan:** design note slice 0001
  (`postgres-schema-foundation.md`, giao thức CAS/giao dịch/thứ
  tự khóa và quy ước schema dùng lại; `accounts`, `spaces`,
  `leases` và `app.guard_fail` của slice đó là tiền điều kiện),
  slice 0002 (`account_devices` cho FK composite thiết bị),
  slice 0017 (hàng vòng đời đứng trước hàng vé trong lớp 5),
  domain `access_ticket` (`AccountAccessTicketsRecord`, sáu
  mutation, fingerprint tiêu thụ/phá hủy/hoàn tất, dấu thu hồi
  năm phạm vi, `rehydrate`), `cto_policy` (trần `TICKET_*`:
  TTL 90 giây, khoảng 64 MiB, outstanding 4/20, cấp 60/phút,
  đặt chỗ hậu-thu-hồi 256 MiB mỗi khóa và 20 khoảng mỗi dấu)

> **Giới hạn bằng chứng.** Đây là nháp thiết kế kèm một file
> SQL nháp
> (`backend/db/migrations/0018_account_access_tickets.sql`).
> Chưa có DB thật, chưa chạy container, SQL chưa được
> PostgreSQL parse hay áp dụng, chưa EXPLAIN index, và tài
> liệu này **không phải bằng chứng G0/G1**, không tick gate
> nào, không tuyên bố AC nào đạt. Mọi khẳng định "DB bảo đảm
> X" dưới đây nghĩa là "schema nháp được viết để bảo đảm X khi
> được áp dụng đúng sau slice 0001 và 0002", chưa được chứng
> minh trên PostgreSQL 17 thật. Chỉ dữ liệu giả; không khóa
> crypto G2 nào trong slice này, không giá/hạn mức gói
> O11/O12.

## Vấn đề

Domain `access_ticket` đã chốt aggregate vé cấp tài khoản:
cấp vé đọc/ghi/ghi đè/xóa một khoảng byte ciphertext với TTL
≤ 90 giây, trần outstanding và tần suất cấp, tiêu thụ đúng
một lần kèm proof-of-possession (PoP), kiểm online/CAS cho
thao tác phá hủy, dấu thu hồi thành viên/thiết bị ân hạn vé
đọc cũ dưới trần byte đặt chỗ hậu-thu-hồi (H1), dấu khóa
tài khoản/khóa space cắt ngay, dấu mở khóa tài khoản
supersede theo sequence, quan sát thời gian và purge mục
terminal. Nhưng bản ghi chưa có nơi lưu: chưa hàng nào giữ
binding/fence/fingerprint, chưa guard nào bắt sáu chuyển CAS
cùng trần động dưới ghi đồng thời, chưa validator nào gương
`rehydrate` tại commit, và chống tái dùng định danh vé/thao
tác sau purge (A-B-A) chưa có ràng buộc DB. Domain thuần
không thực thi được các điều đó; slice này ánh xạ đúng
aggregate đó, không hơn: mỗi trục lưu đúng một lần, trục suy
ra được không nhân đôi cột, không `updated_at`, không cột
secret/plaintext/token/email/name/filename/assertion/
signature/kid/audience dạng text/nonce/salt/credential/
session/cookie/seed/mnemonic/auth/bearer/jwt/endpoint/url/
phone/location/private/blob/key-material độc lập (checker
quét từ cấm trên code đã strip comment/string và unquote
identifier, gồm mọi identifier mang các mảnh đó;
`digest`/`manifest`/`policy`/`challenge`/`audience`/
`ciphertext`/`body` chỉ trục domain hợp lệ được khẳng định
tập token exact, `path` chỉ trong `search_path`, `name` vắng
hẳn). Digest là `bytea` mờ 32 byte khác 0, phiên bản suy ra
1 không là cột; không định dạng/ký vé, không thuật toán PoP
nào được chọn ở đây.

**Quyết định không đòi sổ thao tác tài khoản:** thao tác vé
sống trong không gian định danh riêng
(`TicketOperationId`), domain không giữ sổ thao tác riêng và
chỉ đòi CSDL ràng buộc duy nhất vĩnh viễn
`(account_id, operation UUID)` cùng `ticket_id`. Slice này
thực thi đúng đòi hỏi đó bằng bảng
`account_access_ticket_refs` thay vì đòi mục
`account_operation_ledger_entries` cho mỗi mutation vé:
validator không đọc sổ thao tác, genesis không đòi mục sổ.
Residual của quyết định ghi ở mục Residual.

## Đề xuất

### Phạm vi slice

Sáu bảng mới trong schema `app`, **không ALTER nào** (không
chạm bảng của slice 0001–0017), mười index (tám unique, hai
index phụ), sáu guard + một validator, mười hai trigger, một
file SQL thuần PostgreSQL 17, `BEGIN … COMMIT`, không
role/grant/runner/dependency, áp dụng chỉ sau slice 0001 và
0002 (cần `app.accounts`, `app.spaces`, `app.leases`,
`app.account_devices` và `app.guard_fail`):

| Đối tượng | Vai trò trong slice |
| --- | --- |
| `account_access_tickets` | Một hàng mỗi tài khoản, 16 cột trải phẳng đầu sổ `AccountAccessTicketsRecord`: PK/FK `account_id`, bảy trục chính sách bất biến `policy_*` (TTL 1..90, khoảng 1..67108864, outstanding 1..4/1..20 với thiết bị-space ≤ tài khoản, cấp 1..60/phút, H1 khóa 1..268435456/dấu 1..1342177280 với quan hệ H1 ≤ outstanding × khoảng từng phạm vi), `generation` 1..1000000000, `created_at`, `last_event_at`, `next_sequence` 1..1000000001 với `generation ≥ next_sequence`, và bốn trục DB-only `last_mutation_kind`/`last_mutation_operation_id`/`last_mutation_ticket_id`/`last_mutation_sequence` (không thuộc domain record/API) theo ma trận hai chiều sáu kind. Không `updated_at`. |
| `account_access_ticket_entries` | Một hàng mỗi vé còn giữ, 42 cột: PK (`account_id`, `sequence`), FK đầu sổ, FK composite (`account_id`, `device_id`) → `account_devices`, FK `space_id` → `spaces`; `lease_id`/`item_id` UUID mờ không FK. Binding trải phẳng (vé/thiết bị/lease/space/item, loại đối tượng, phiên bản đối tượng, digest ciphertext, kích thước ciphertext `numeric`, thao tác, mục đích, khoảng `numeric`, digest audience) + fence năm trục + `issued_at`/`expires_at` + trạng thái ba trục (kind/nguyên nhân hủy/mốc trạng thái) + `issue_operation_id` + nhóm tiêu thụ bảy trục + nhóm phá hủy năm trục + nhóm hoàn tất ba trục. |
| `account_access_ticket_revocation_marks` | Một hàng insert-only mỗi dấu, 13 cột: PK (`account_id`, `sequence`), unique thao tác, FK đầu sổ/space/thiết bị composite, phạm vi năm giá trị + trục space/thiết bị/nguyên nhân khóa theo ma trận hai chiều, fence năm trục, `recorded_at` (mốc commit nguồn bằng mốc ghi dấu nên không nhân đôi cột). |
| `account_access_ticket_mark_served` | Một hàng insert-only mỗi trục đã phục vụ của dấu, 4 cột: PK (`account_id`, `mark_sequence`, `ticket_id`), FK dấu, `served_bytes` `numeric` 0..67108864; vé không FK vì mục vé purge được còn dấu giữ vĩnh viễn. |
| `account_access_ticket_mark_charges` | Một hàng insert-only mỗi khoản đặt chỗ H1 của dấu ân hạn, 8 cột: PK như served, FK dấu/thiết bị composite/space, trục khóa (thiết bị, space, membership_version, epoch), `charge_bytes` `numeric` 0..67108864, khoản 0 vẫn ghi hàng. |
| `account_access_ticket_refs` | Hàng tham chiếu vĩnh viễn chống A-B-A, 3 cột: FK đầu sổ, đúng một trong `ticket_id`/`operation_id` có giá trị, hai unique partial từng trục; hàng vé ghi lúc cấp, hàng thao tác ghi ở mọi mutation có sequence, insert-only không purge. |
| Index | Unique vé, issue-operation, partial consume-operation, partial finish-operation, partial (thiết bị, challenge) trên entries; unique thao tác dấu; hai unique partial refs; hai index phụ entries: outstanding partial (`account_id`, `device_id`, `space_id`, `expires_at` khi issued/in_flight) và (`account_id`, `issued_at`) cho cửa sổ tần suất. Chưa EXPLAIN (Residual). |

Genesis là INSERT trực tiếp hàng `generation = 1`,
`next_sequence = 1`, `created_at = last_event_at` trong cửa
sổ đồng hồ DB [−300 giây, +60 giây], bốn trục mutation cuối
null, chính sách trong mọi trần/quan hệ ratify; hàng
`accounts` đọc `FOR SHARE` chỉ đòi tồn tại — **không** đòi
`accounts.created_at`, không nối bundle tạo tài khoản, không
đòi mục sổ thao tác. Đây là genesis lười của domain: tài
khoản có trước slice này nhận aggregate ở lần cần vé/đánh dấu
đầu tiên, thiếu aggregate là fail-closed tới lúc đó, không tự
dựng rỗng che lịch sử thu hồi. Không mặc định nào trong DB:
tầng gọi truyền tường minh mọi trục như domain, schema không
có `DEFAULT`.

**Ghi rõ hình dạng (1):** đếm 42 cột entries chỉ khớp khi
`method` suy từ `operation_kind` (read→get, write/overwrite→
put, delete→delete) không là cột, mốc hoàn tất là
`state_at` không nhân đôi, và nhóm phá hủy năm trục là
`destructive_kind` + `destructive_membership_role`
(owner/member) + `destructive_device_context`
(primary/secondary) + cửa sổ quan sát/hiệu lực — fence phá
hủy bằng fence binding, trạng thái tài khoản/thành viên/
thiết bị/phiên đều active theo `destructive_matches`, nên
chỉ vai trò và ngữ cảnh thiết bị (payload của
`MembershipState::Active`/`DeviceState::Active`) là trục tự
do còn lại của fingerprint. Thiếu hai trục đó fingerprint
thử lại exact không dựng lại được từ hàng.

**Ghi rõ hình dạng (2):** refs đúng một trục mỗi hàng thay vì
một hàng gộp vé+thao tác: vé lặp qua cấp/tiêu thụ/hoàn tất
nên unique vé chỉ đặt được trên hàng cấp riêng, còn thao tác
unique trên mọi mutation có sequence; hai unique partial
thực thi cả hai tính duy nhất vĩnh viễn trong ba cột, không
cần trục kind.

**Ghi rõ hình dạng (3):** `fence_state_version` lưu exact từ
ảnh chụp tầng gọi nhưng không bảng nào trong schema sở hữu
trục trạng thái space đó (`spaces` chỉ có epoch/policy/
membership/manifest), nên guard cấp/dấu chỉ đối chiếu bốn
trục fence còn lại với hàng `spaces` `FOR SHARE`; trục state
chỉ tham gia luật mở lại sau dấu khóa space. Xem Residual.

### Dựng lại trục domain từ cột

| Trục domain | Cột |
| --- | --- |
| `account_id`/`policy` bảy trường/`generation`/`created_at`/`last_event_at`/`next_sequence` | cùng tên, chính sách tiền tố `policy_` |
| `entries[].sequence`/`binding` | `sequence` + trục binding; `binding.method` suy từ `operation_kind`, `binding.range` từ cặp `range_start`/`range_len` (null chỉ delete), `binding.fence` năm trục `fence_*` |
| `entries[].issued_at`/`expires_at`/`issue_operation_id` | cùng tên |
| `entries[].state` sáu biến thể | `state_kind` + `abort_cause` + `state_at` (consumed/finished/observed/revoked theo kind; null chỉ issued) |
| `entries[].consume` | bảy trục `consume_*`/`consumed_at`; presentation và PoP fingerprint dựng lại từ binding + `consume_body_digest`/`consume_challenge_digest`/cửa sổ, vì mọi trục còn lại của chúng bằng binding exact theo `pop_matches` |
| `entries[].consume.destructive` | năm trục `destructive_*`; fence bằng fence binding, bốn trạng thái active, vai trò/ngữ cảnh từ hai trục đóng |
| `entries[].finish` | `finish_sequence`/`finish_operation_id`/`finish_end_kind`, mốc hoàn tất là `state_at` |
| `marks[].sequence`/`operation_id`/`scope`/`fence`/`recorded_at` | cùng tên, phạm vi từ `scope_kind` + trục space/thiết bị/nguyên nhân; `committed_at` suy bằng `recorded_at` |
| `marks[].served`/`charges` | hàng served/charge theo (`account_id`, `mark_sequence`), served sắp theo `ticket_id` khi dựng lại |
| Chống A-B-A ngoài record | hàng refs vé/thao tác vĩnh viễn |

### Trục đóng

- Mutation đầu sổ: `issue`/`consume`/`finish`/
  `mark_revocation`/`observe_time`/`purge_terminal` (genesis
  null), ma trận hai chiều: ba kind vé mang đủ
  operation+ticket+sequence bằng `next_sequence - 1`, dấu
  mang operation+sequence không ticket, observe/purge không
  trục nào; `generation ≥ 2` khi có kind.
- Thao tác `read`/`write`/`overwrite`/`delete`, mục đích
  `interactive`/`prefetch` (prefetch chỉ read), loại đối
  tượng `original`/`optimized`/`preview`; delete ⟺ khoảng
  null, còn lại `range_len` 1..67108864 và
  `range_start + range_len ≤ object_ciphertext_size`, kích
  thước đối tượng dương, `expires_at` sau `issued_at`
  1..90 giây ở CHECK và đúng `issued_at + policy_ttl_secs`
  ở guard/validator.
- Trạng thái `issued`/`in_flight`/`completed`/`aborted`/
  `expired`/`revoked`, nguyên nhân hủy `client`/`proxy`/
  `deadline`/`revoked_immediate`, kết thúc hoàn tất
  `completed`/`aborted_client`/`aborted_proxy`; ma trận hai
  chiều từng trạng thái với nhóm tiêu thụ/hoàn tất
  all-or-none, completed/client/proxy trước hạn, deadline
  tại/sau hạn (finish record có thể vắng khi quan sát),
  revoked-immediate không finish record, expired/revoked
  không consume/finish.
- Tiêu thụ ⟺ nhóm bảy trục đủ, sequence sau cấp, mốc tiêu
  thụ trong [issued, expires), cửa sổ PoP
  observed..valid dài 1..90 giây ở CHECK và ≤ TTL chính sách
  ở guard/validator, observed trong [issued, consumed],
  consumed < valid; phá hủy ⟺ tiêu thụ overwrite/delete với
  nhóm năm trục đủ và cửa sổ tương tự, `online_check`/
  `manifest_cas`, vai trò owner/member, ngữ cảnh
  primary/secondary.
- Phạm vi dấu `member`/`device`/`account`/`account_unlock`/
  `space_locked`, nguyên nhân khóa `suspected_exposure`/
  `account_lock`/`security_lock` chỉ ở space_locked, ma trận
  trục space/thiết bị/nguyên nhân hai chiều.
- Biên số: generation/sequence/version 1..1000000000 (next
  sequence tới 1000000001), epoch 1..4294967295, byte
  `numeric` nguyên trunc + chặn Infinity trong
  0..2^64−1 cho kích thước/khoảng và 0..67108864 cho
  served/charge, digest `bytea` đúng 32 byte khác 0, UUID
  không nil kể cả nullable, mọi mốc `timestamptz` giây nguyên
  hữu hạn, không `updated_at`/`DEFAULT`/`ALTER`.

### Unique và index

PK đầu sổ theo tài khoản; PK entries/dấu theo (tài khoản,
sequence); PK served/charge theo (tài khoản, sequence dấu,
vé). Unique entries theo vé và issue-operation, partial theo
consume-operation, finish-operation và (thiết bị, challenge
digest) khi đã tiêu thụ; unique thao tác dấu; hai unique
partial refs. Hai index phụ entries cho trần outstanding và
cửa sổ tần suất như bảng phạm vi. Mọi FK `ON DELETE RESTRICT
ON UPDATE NO ACTION`, không FK deferrable: bundle ghi đầu sổ
trước hàng con theo giao thức nên không cần hoãn.

### Quy ước dùng lại từ slice 0001

CAS generation +1 mỗi mutation thật, lỗi guard generic duy
nhất `app.guard_fail` không DETAIL/định danh, cửa sổ đồng hồ
DB [−300 giây, +60 giây] tại genesis, mọi UPDATE đầu sổ và
mọi ghi hàng con (so mốc sự kiện đầu sổ), text + CHECK cho
tập đóng, không enum/role/grant/runner. Vi phạm
unique/FK/CHECK là lỗi PostgreSQL riêng, tầng gọi map mã
generic `access_ticket.not_available` và redact tên
constraint/SQLSTATE/DETAIL/định danh khỏi API/log.

## Guard trong DB (AT-B1..AT-B6)

### AT-B1 — Genesis lười

INSERT chỉ hình genesis ở trên: hàng `accounts` `FOR SHARE`
chỉ đòi tồn tại, không so `accounts.created_at`, không đòi
bundle tạo tài khoản hay mục sổ thao tác. Validator genesis
đòi thêm không hàng con/refs nào. Backfill tài khoản cũ
không phải việc của guard này: aggregate sinh ở lần dùng đầu
tiên trong cửa sổ đồng hồ, lịch sử thu hồi trước genesis
không tồn tại trong aggregate (Residual).

### AT-B2 — CAS sáu kind, cấm DELETE đầu sổ

UPDATE đúng +1 generation tới trần 1000000000, tài
khoản/`created_at`/bảy trục chính sách bất biến,
`last_event_at` không lùi trong cửa sổ đồng hồ. Kind có
sequence ghi operation mới (khác operation ghi trước và chưa
có hàng refs), sequence bằng `next_sequence` cũ rồi
`next_sequence` +1; observe/purge giữ `next_sequence` exact,
không operation/ticket/sequence. Trước khi ghi đè trục
mutation cuối, guard share-lock mọi hàng con theo thứ tự
bundle (entries sequence tăng dần, dấu sequence tăng dần,
served, charge, refs) rồi kiểm **dấu vết bundle trước hoàn
chỉnh** theo kind cũ (genesis: không hàng con; issue: entry +
hai hàng refs; consume/finish: trục fingerprint trên entry +
hàng refs; dấu: hàng dấu + hàng refs; observe: còn entry
expired/deadline-không-finish tại mốc cũ và không entry đến
hạn còn sống; purge: không entry đã terminal và đủ điều kiện
purge tại mốc purge) và **pre-state đích** của kind mới dưới
cùng khóa (vé+thao tác chưa có refs khi cấp; entry issued
chưa hết hạn khi tiêu thụ; entry in-flight khi hoàn tất; thao
tác mới khi đánh dấu — dấu luôn là mutation thật kể cả không
vé nào khớp; entry đến hạn khi observe; entry terminal đủ
điều kiện khi purge). Nhờ đó bước phantom, kết cục
NoChange và thử lại exact AlreadyApplied không bao giờ tới
UPDATE, hai bước đầu sổ liên tiếp không ghi con ở giữa không
phình generation che mutation trung gian. DELETE đầu sổ bị
cấm.

### AT-B3 — Hàng con chỉ khớp bundle đầu sổ

- **Entry INSERT** chỉ ở kind issue, đúng
  ticket/operation/sequence/mốc cấp bằng trục đầu sổ, trạng
  thái issued, `expires_at = issued_at + TTL`, khoảng ≤ trần
  chính sách; hàng `spaces` `FOR SHARE` đối chiếu
  epoch/policy/membership/manifest exact với fence, hàng
  `leases` `FOR SHARE` đối chiếu
  account/device/space/epoch/policy exact, trạng thái
  `active`, chưa hết hạn tại mốc cấp, hàng `account_devices`
  `FOR SHARE` trạng thái `active`. Dấu cũ chặn cấp theo luật
  mở lại đóng: thiết bị chặn vĩnh viễn theo `device_id`;
  thành viên mở khi membership_version hoặc epoch lớn hơn
  fence sau thu hồi; khóa space mở khi epoch hoặc
  state_version của đúng space lớn hơn fence sau khóa; khóa
  tài khoản chặn tới dấu `account_unlock` có sequence nằm
  giữa; tiến manifest/policy một mình không mở. Trần động
  tại cấp: outstanding issued/in_flight chưa hết hạn ở cả
  hai phạm vi (thiết bị+space và tài khoản) dưới trần chính
  sách, và số vé cấp trong cửa sổ nửa mở (now−60, now] dưới
  trần tần suất — vé bị từ chối không ghi hàng nên không
  tính, thử lại exact không ghi lại.
- **Entry UPDATE** chỉ bốn chuyển đúng kind đầu sổ, mọi trục
  binding bất biến: consume issued→in_flight trước hạn, trục
  tiêu thụ/phá hủy khớp operation/sequence/mốc đầu sổ, cửa
  sổ PoP/phá hủy ≤ TTL chính sách, dấu ân hạn khớp vé cấp
  trước dấu và chưa có charge thì chỉ read được tiêu thụ và
  toàn khoảng phải vừa cả hai trần H1 của dấu (vượt trần từ
  chối, vé giữ issued; charge ghi sau trong bundle); finish
  in_flight→completed/aborted client/proxy trước deadline
  đúng kết thúc trình, tại/sau deadline aborted deadline bất
  kể kết thúc trình; mark: dấu cắt ngay issued→revoked,
  in_flight→aborted revoked_immediate, dấu ân hạn
  in_flight→aborted revoked_immediate chỉ khi không charge
  và khoản kỳ vọng (khoảng − served) thật sự vượt trần H1 tại
  prefix của dấu; observe issued→expired,
  in_flight→aborted deadline khi đến hạn. Chuyển khác, sửa
  binding, ghi con ngoài kind đều bị chặn.
- **Entry DELETE** chỉ ở kind purge, entry terminal,
  `now ≥ expires_at` và `now ≥ issued_at + 60` giây, trong
  cửa sổ đồng hồ. Dấu/served/charge/refs không bao giờ purge.
- **Mark INSERT** chỉ ở kind mark_revocation đúng
  sequence/operation/`recorded_at` bằng trục đầu sổ; phạm vi
  member/space_locked đối chiếu fence bốn trục với hàng
  `spaces` `FOR SHARE`, phạm vi còn lại không so bộ đếm
  space. UPDATE/DELETE dấu bị cấm.
- **Served INSERT** chỉ trong bundle dấu, trước entry
  update của bundle, trên entry còn in_flight cấp trước dấu,
  khớp phạm vi, served ≤ khoảng; dấu account_unlock không
  khớp vé nào nên không served. Bất biến sau ghi.
- **Charge INSERT** chỉ hai đường: bundle dấu ân hạn cho vé
  tiêu thụ trước dấu còn in_flight, bytes = khoảng − served
  (thiếu served là 0, delete là 0); hoặc bundle consume của
  vé read tiêu thụ sau dấu ân hạn, bytes = toàn khoảng. Trục
  khóa exact binding, tổng dấu + khoản ≤ trần H1 tài khoản
  và tổng khóa + khoản ≤ trần H1 khóa, khoản 0 vẫn ghi.
  Bất biến sau ghi.
- **Refs INSERT** chỉ hàng vé ở issue đúng vé đầu sổ, hàng
  thao tác ở mutation có sequence đúng operation đầu sổ.
  Bất biến sau ghi.

Mọi ghi con trong cửa sổ đồng hồ so mốc sự kiện đầu sổ.
Guard con không phân biệt bundle gốc với giao dịch con riêng
trong cửa sổ sau khi đầu sổ commit mà vẫn khớp hình mutation
cuối đã ghi: validator chỉ giữ tập kết quả nhất quán nội bộ,
tầng gọi không trình ghi con ngoài bundle gốc (residual như
0015/0016).

### AT-B4 — Giao thức ghi và thứ tự khóa

Đầu sổ lớp trước khóa trước aggregate nguồn lớp 5; trong lớp
5 hàng vé **cuối cùng**: đầu sổ đóng tài khoản → nghĩa vụ →
kết nối → đổi email → kết nối cloud → đầu sổ sao lưu két →
snapshot → dấu prune → space → vòng đời → lưu trữ cloud →
membership → cấu hình → lời mời → upload → xóa tệp → đầu sổ
vé → entries sequence tăng dần → dấu sequence tăng dần →
served → charge → refs; audit/outbox/mục sổ thao tác ghi sau
lớp 5. Fanout nhiều tài khoản (khóa space tới chủ + thành
viên, thu hồi thiết bị/tài khoản) khóa đầu sổ vé theo
`account_id` tăng dần, xong bundle một tài khoản mới sang
tài khoản kế. Hàng `spaces`/`leases`/`account_devices` mà
issue hoặc dấu member/space_locked đọc được tầng gọi
share-lock trước đầu sổ vé; guard đọc lại `FOR SHARE` nâng
khóa đã giữ. Thứ tự ghi bundle: issue đầu sổ → entry → hai
hàng refs; consume đầu sổ → entry update → charge theo
sequence dấu tăng dần → refs; finish đầu sổ → entry update →
refs; dấu đầu sổ → hàng dấu → served → charge → entry update
sequence tăng dần → refs; observe đầu sổ → entry update
sequence tăng dần; purge đầu sổ → entry delete sequence tăng
dần. Nhiều mutation một giao dịch lặp bước CAS theo thứ tự
hiệu ứng, ghi con ngay sau bước đầu sổ của nó. Không upsert;
xung đột unique là lỗi PostgreSQL riêng, rollback, map mã
generic redact chi tiết, phân loại lại ở giao dịch mới.

### AT-B5 — Validator deferred tại commit

Constraint trigger deferred trên cả sáu bảng (đầu sổ
INSERT/UPDATE, entries INSERT/UPDATE/DELETE, dấu/served/
charge/refs INSERT), chạy tại commit sau toàn bundle, chỉ
đọc sáu bảng của slice, không đòi mục sổ thao tác. Mỗi
snapshot xếp hàng gương `rehydrate` trên tập còn giữ: sàn
generation genesis + mỗi issue/consume/finish/dấu còn giữ;
sequence duy nhất toàn cục dưới `next_sequence`, mốc sự kiện
có sequence không giảm theo sequence; issued/expires exact
TTL trong đời đầu sổ, khoảng ≤ trần chính sách, cửa sổ
PoP/phá hủy exact TTL, mốc trạng thái ≤ `last_event_at`;
outstanding lịch sử tại từng điểm cấp ở cả hai phạm vi theo
sequence chuyển terminal (hoàn tất/dấu cắt sau điểm cấp vẫn
giữ slot tại điểm cấp) và cửa sổ tần suất 60 giây tại từng
mốc cấp; không vé cấp sau dấu mà dấu còn chặn (kể cả cấp giữa
khóa tài khoản và dấu unlock supersede); dấu cắt ngay khớp
vé cấp trước dấu exact (không vé còn sống, không
consume/finish sequence sau dấu, mốc terminal không sau giờ
ghi dấu); revoked/aborted revoked-immediate được biện minh
bằng dấu khớp tại mốc trạng thái không mang charge cho vé;
served exact dấu/entry còn giữ, account_unlock không served,
served của vé đã purge ≤ trần khoảng chính sách; charge chỉ
trên dấu ân hạn, exact trục khóa entry còn giữ, từng khoản/
tổng khóa/tổng dấu trong trần H1; charge ân hạn exact từng
cặp entry/dấu (tiêu thụ sau dấu chỉ read + toàn khoảng, tiêu
thụ trước dấu in-flight tại dấu khoảng − served, hoàn tất
trước dấu không charge, chưa tiêu thụ không charge) gồm
biện minh prefix khi abort không charge; refs phủ mọi vé/
thao tác còn giữ; bundle cuối exact từng kind (genesis không
hàng con/refs, issue entry issued đúng trục, consume entry
in_flight đúng trục, finish entry terminal đúng trục, dấu
đúng trục, observe còn dấu vết chuyển và không entry đến hạn
còn sống, purge không entry đủ điều kiện còn lại). Hai giới
hạn dựng lại của domain giữ nguyên: charge của vé đã purge
không rõ thứ tự nên vẫn tính vào cận trên prefix — abort bất
khả có thể lọt khi cận trên vượt trần dù prefix thật trong
trần; abort deadline quan sát cùng giây với dấu ân hạn không
sequence nên chấp nhận cả có charge exact lẫn không charge.
Cấm ép constraint trigger immediate rồi sửa hàng con cùng
giao dịch: mỗi snapshot xét khi trigger chạy, sửa sau chỉ
xét lại ở lần ghi đầu sổ/con kế. Validator một mình không
phải toàn bộ `rehydrate`: lịch sử chuyển do guard lúc ghi
bảo đảm, validator + guard + ma trận CHECK cùng gương trạng
thái commit.

### AT-B6 — Quy ước slice và checker

UUID ứng dụng sinh tường minh, cửa sổ đồng hồ tại genesis,
UPDATE đầu sổ và mọi ghi con, lỗi guard generic, không
`DEFAULT`, không cột secret/nội dung. Checker tĩnh khẳng
định inventory bảng/cột/constraint/index/function/trigger,
hash chuẩn hoá đóng băng từng đối tượng và toàn file, marker
AT-B1..AT-B6 đúng một lần, marker ngữ nghĩa và trần số với số
lần xuất hiện exact, tập token exact cho
digest/manifest/policy/challenge/audience/ciphertext/body,
`path` chỉ `search_path`, `name` vắng, tên
pk_/uq_/ck_/fk_/ix_/trg_ trong giới hạn 63 byte, cấm
ALTER/EXECUTE động/early RETURN ngoài delete entry/
SECURITY DEFINER/cascade/quoted lẫn hoa/thường/nested block
comment/dollar-quote/case-flip literal sau comment
apostrophe, và mutation fixture mọi ma trận/trần/chuyển/
DELETE/cột cấm. Slice 0018 có 251 kiểm tra và 113 fixture
đột biến; fixture là đại diện, phần văn bản còn lại dựa hash
đóng băng.

## Nghĩa vụ tầng gọi

- **Thẩm quyền và ảnh chụp cấp vé:** suy binding, ảnh chụp
  vòng đời, phiên/lease, `added_by_actor` từ CSDL/server theo
  actor/space trong cùng giao dịch cấp, kèm
  `authorize_lease_request` trên lease hiện hành và CAS
  generation aggregate này + vòng đời; quyền vòng đời
  (read view, write add, delete delete-item, overwrite cả
  hai), khóa bảo mật, trạng thái tài khoản/thành viên/thiết
  bị/phiên active và fence state_version là ảnh chụp tầng
  gọi — DB chỉ đối chiếu fence bốn trục với `spaces`, lease
  active/chưa hết hạn/exact trục, thiết bị active. Thu hồi
  commit trước điểm tuyến tính hóa thì cấp bị từ chối.
- **Mint khẳng định PoP/phá hủy:** chỉ mint
  `VerifiedProofOfPossessionAssertion`/
  `VerifiedDestructiveExecutionAssertion` sau xác minh thật
  (cơ chế ký/challenge ADR G1/G2, challenge CSPRNG mới mỗi
  lần trình); DB lưu fingerprint đã tiêu thụ, không lưu
  assertion/chữ ký/khóa và không tự xác minh. Mint khi chưa
  xác minh là phá vỡ hợp đồng, rủi ro tồn dư như mọi khẳng
  định hiện hữu. Khẳng định đã trình bị cháy kể cả khi bị từ
  chối; định danh thao tác bị từ chối không tiêu hao.
- **Phá hủy:** thực thi kiểm online hoặc CAS manifest trong
  cùng giao dịch DB với tiêu thụ vé; khẳng định không chứng
  minh CAS đã commit, CAS thất bại thì vé đã cháy, không
  hoàn, không xóa/ghi đè. Hàng rào upload/item/manifest khi
  commit là residual liên aggregate.
- **Đánh dấu thu hồi cùng giao dịch** với thu hồi thành
  viên/thiết bị, khóa space/tài khoản, fanout mọi tài khoản
  bị ảnh hưởng theo `account_id` tăng dần, `committed_at`
  bằng `now` ghi dấu; mở lại cấp vé đòi fanout bump trục
  tương ứng trước khi cấp (thành viên vào lại bump
  membership/epoch, mở khóa space bump state/epoch đúng
  space, mở khóa tài khoản ghi dấu account_unlock cùng giao
  dịch mở khóa). Proxy abort stream theo hiệu ứng
  `AbortTransfer`, deadline không vượt hạn vé, kho trạng
  thái vé/replay/đếm byte nhất quán mạnh hoặc vé gắn audience
  một instance/vùng (ADR G1, đo S10), lỗi kho fail-closed mọi
  thao tác vé kể cả đọc. URL provider bị cấm tới khi chứng
  minh được vô hiệu tại fetch khi space locked/frozen; chưa
  chứng minh được thì bắt buộc qua proxy.
- **Prefetch** chỉ đối tượng đang xem + đoạn kế tiếp, tầng
  gọi chốt đối tượng; domain/DB chỉ chặn prefetch ngoài read
  và tính vào mọi trần.
- **Served thật:** số byte đã phục vụ của vé in_flight tại
  dấu do proxy/broker đếm và truyền tường minh; DB kiểm
  served ≤ khoảng và charge exact theo served đã ghi, không
  chứng minh số đếm thật. Thiếu served là 0 đã phục vụ theo
  domain.
- **Hiệu ứng đúng một lần:** `TicketIssued`,
  `TransferAuthorized`, `AbortTransfer`, `TicketExpired`,
  `TicketRevoked`, `PostRevocationBytesReserved` chỉ phát ở
  mutation Applied đầu tiên; thử lại exact AlreadyApplied và
  NoChange không ghi, không hiệu ứng byte/đặt chỗ/tần suất.
  Audit/outbox ghi sau lớp 5 trong cùng bundle.
- **Lỗi generic duy nhất** `access_ticket.not_available` ra
  ngoài; redact constraint/SQLSTATE/DETAIL/định danh, không
  đưa binding/fingerprint/Debug nội bộ ra API/log thành
  oracle tồn tại vé/tài khoản/thiết bị/space.
- **Chính sách hiện hành:** truyền policy tường minh lúc
  genesis trong trần ratify; DB không có default và không
  biết giá trị CTO hiện hành ngoài trần. Đổi chính sách sau
  genesis không có đường trong slice này.
- **Lịch purge/observe:** job nền gọi observe/purge theo
  nhịp chốt sau; DB chỉ bắt điều kiện từng mutation, không
  tự chuyển trạng thái theo thời gian.
- Không ép validator immediate rồi sửa con cùng giao dịch;
  không ghi con ngoài bundle gốc; rate-limit ngoài trần
  domain thuộc tầng gọi.

## Bảo mật và riêng tư

Hàng vé giữ binding định danh (tài khoản/thiết bị/lease/
space/item), digest mờ ciphertext/audience/body/challenge,
kích thước và khoảng byte, fence và fingerprint tiêu thụ/phá
hủy — đủ để đối chiếu thử lại exact và dựng lại, không chứa
secret, plaintext, token vé, chữ ký, khóa thiết bị, địa chỉ,
tên tệp hay nội dung. `ticket_id` không phải bearer token;
quyền dùng vé vẫn đòi PoP tầng gọi xác minh. Digest 32 byte
khác 0 phiên bản suy ra 1; cách dựng digest có khóa/tách miền
chờ G2, tên cột không gợi thuật toán. Dấu/served/charge/refs
giữ vĩnh viễn là lịch sử thu hồi và đặt chỗ: chứa định danh
thiết bị/space/vé và số byte, cần chính sách retention/xóa
hợp pháp riêng trước dữ liệu thật (Residual). Guard không
chống role có quyền cao/tắt trigger; role/grant/RLS thuộc
slice sau.

## Phương án khác

- **Đòi mục sổ thao tác tài khoản mỗi mutation vé:** bị loại.
  Domain chốt không gian định danh riêng và chỉ đòi duy nhất
  vĩnh viễn ở CSDL; đòi sổ sẽ nhân đôi hàng refs, ép mọi
  bundle vé khóa/ghi đầu sổ thao tác lớp trước và vẫn không
  so được fingerprint vé. Refs thực thi đúng tính duy nhất
  cần thiết; đánh đổi là không có sổ audit thao tác vé dùng
  chung — audit thuộc bundle tầng gọi.
- **Một bảng entries kèm JSON fingerprint:** bị loại, ma trận
  đóng và trần động cần cột trải phẳng để CHECK/guard/
  validator bắt exact như các slice trước.
- **Bảng con riêng cho consume/finish:** bị loại, fingerprint
  thuộc đúng một entry và purge cùng entry; trải phẳng giữ
  chuyển trạng thái nguyên tử một hàng.
- **FK lease/item:** lease không FK vì binding lease kiểm
  `FOR SHARE` lúc cấp exact hơn FK tồn tại, và hàng lease
  lịch sử không sở hữu vòng đời vé; item chưa có bảng sở hữu
  trong schema. Cả hai là UUID mờ, residual ghi rõ.
- **Xóa charge/served cùng entry khi purge:** bị loại, domain
  giữ đặt chỗ H1 và dấu vĩnh viễn; xóa sẽ hoàn trần và mất
  biện minh abort.
- **Cột method/state_at nhân đôi:** bị loại, suy ra exact từ
  operation/trạng thái như ghi rõ hình dạng (1).

## Ánh xạ còn lại → phần sau

| Aggregate/phần còn lại | Slice sau |
| --- | --- |
| Danh tính tạo tài khoản/đặt chỗ danh tính | Slice danh tính riêng |
| Trục trạng thái space sở hữu `state_version` | Slice sở hữu trục trạng thái space, khi đó guard cấp/dấu đối chiếu thêm trục thứ năm |
| Định dạng/ký vé, thuật toán PoP/khóa thiết bị | ADR G1/G2, không thuộc schema |
| Role/grant/RLS, migration runner, retention/xóa hợp pháp dấu/refs | Slice vận hành G1/G6 |

## Kế hoạch chia việc

Một phần duy nhất theo vòng vai: Dev viết đúng bốn file
(migration, design note này, phần checker 0018, README),
Reviewer/Security Bug Hunter/Tester duyệt tiếp, Tech Lead
chốt merge. Không commit/push trong phần Dev này.

## Kiểm thử

- `python3 backend/db/check_static.py` xanh toàn bộ mười tám
  slice: slice 0018 có 251 kiểm tra và 113 fixture đột biến
  (genesis/CAS/ma trận mutation, trần chính sách và quan hệ,
  ma trận binding/trạng thái/tiêu thụ/phạm vi/refs, chuyển
  guard cấp/tiêu thụ/hoàn tất/dấu/observe/purge, trần
  outstanding/tần suất/H1, validator sàn/trần/bundle,
  DELETE/ALTER/SECURITY DEFINER/EXECUTE động/cascade/quoted/
  nested comment/dollar-quote/case-flip, cột cấm từng mảnh,
  chấp nhận comment/reformat thuần túy).
- `cargo test` domain `access_ticket` xanh, đối chiếu ma
  trận đóng và `rehydrate` làm chuẩn.
- `git diff --check` sạch, quét secret trên diff sạch.
- Chưa parse/áp dụng PostgreSQL 17 thật, chưa kiểm thử tích
  hợp CAS/đua unique/trigger/deadlock, chưa EXPLAIN — chờ môi
  trường DB dùng-một-lần ở G1 dữ liệu giả. Checker tĩnh không
  phải bằng chứng áp dụng.

## Residual

- **PoP/destructive mint và cơ chế crypto:** định dạng vé,
  thuật toán ký/challenge, khóa thiết bị (Ed25519/PASETO/
  P-256 ứng viên) chờ ADR G1/G2; DB không chứng minh khẳng
  định đã được xác minh thật, chỉ lưu fingerprint đã tiêu
  thụ. Audience digest mờ không chứng minh instance/vùng
  thật; tính nhất quán kho proxy/broker và abort stream thật
  thuộc tầng gọi/đo S10.
- **`fence_state_version` không bảng sở hữu:** guard cấp và
  dấu member/space_locked chỉ đối chiếu bốn trục fence với
  `spaces`; trục state do tầng gọi truyền từ ảnh chụp vòng
  đời, DB không chứng minh nó là state_version hiện hành của
  space. Luật mở lại sau khóa space đọc trục này nên ảnh chụp
  sai có thể mở/chặn sai; slice sở hữu trục trạng thái space
  phải bổ sung đối chiếu `FOR SHARE` trục thứ năm.
- **Thẩm quyền không kiểm ở DB:** ảnh chụp vòng đời, quyền
  hành động, khóa bảo mật, `added_by_actor`, vai trò/ngữ cảnh
  thiết bị trong fingerprint phá hủy, trạng thái tài khoản/
  thành viên và `authorize_lease_request` thuộc tầng gọi;
  DB kiểm lease/thiết bị active và fence bốn trục. Item/lease
  không FK: item tồn tại/thuộc space/phiên bản ciphertext
  thật không được DB chứng minh.
- **Fanout và thứ tự khóa:** khóa space/thu hồi thành viên
  fanout nhiều tài khoản theo `account_id` tăng dần sau hàng
  nguồn lớp 5; bundle nào chạm hàng vé ngoài thứ tự AT-B4
  (kể cả giao dịch con riêng trong cửa sổ đồng hồ khớp hình
  mutation cuối) có thể deadlock hoặc mở rộng tập con sau
  commit mà validator chỉ giữ nhất quán nội bộ. Chi phí
  validator quét lịch sử còn giữ và tranh chấp khóa đầu sổ
  vé chưa đo.
- **Proxy abort và served:** nguyên nhân abort client/proxy
  và số byte served do proxy báo; DB bắt hình chuyển và
  charge exact theo số đã ghi, không chứng minh stream đã
  dừng hay byte đã phục vụ thật. Abort hiệu ứng đúng một lần
  thuộc tầng gọi.
- **Purge/retention vĩnh viễn:** entry terminal purge được
  sau hạn + cửa sổ tần suất, nhưng dấu/served/charge/refs
  tích lũy vô hạn, không purge, không chính sách xóa hợp
  pháp/retention, không index worker job observe/purge.
  Refs thừa so với tập còn giữ được validator chấp nhận như
  lịch sử đã purge nên không phân biệt được hàng refs giả
  nếu guard bị bypass bằng role cao.
- **Backfill:** tài khoản/space/lease/thiết bị có trước slice
  này nhận aggregate lười ở lần dùng đầu; lịch sử thu hồi/
  vé trước genesis không dựng lại được và không được tự dựng
  rỗng che. Áp dụng lên dữ liệu entry/dấu có sẵn ngoài bundle
  guard sẽ fail-closed; backfill riêng chưa thiết kế.
- **Đóng tài khoản:** slice này không tự đánh dấu thu hồi khi
  đóng tài khoản và không chặn cấp vé theo pha đóng; bundle
  đóng tài khoản tầng gọi phải fanout dấu account (và dấu
  thiết bị/thành viên theo kế hoạch đóng) cùng giao dịch
  nguồn, số phận aggregate vé sau đóng/xóa tài khoản chờ
  quyết định retention.
- **Không sổ thao tác vé:** quyết định refs thay sổ thao tác
  tài khoản nghĩa là không có fingerprint/kết cục thao tác vé
  trong sổ dùng chung để đối chiếu audit; audit/outbox bundle
  tầng gọi là nguồn truy vết, DB chỉ bảo đảm duy nhất định
  danh và dấu vết bundle trước/cuối.
- **Hai giới hạn dựng lại** của domain giữ nguyên ở AT-B5
  (prefix charge đã purge, deadline cùng giây dấu ân hạn);
  validator yếu hơn lịch sử thật ở đúng hai điểm đó, không
  tuyên bố thứ tự đã chứng minh.
- **Trần generation 1000000000 và sequence** là trần nháp
  như slice trước; aggregate chạm trần fail-closed, chưa có
  đường di trú. Chính sách bất biến sau genesis, đổi trần
  CTO cho aggregate cũ chưa thiết kế.
- **EXPLAIN/chưa đo:** hai index phụ và mọi quét
  guard/validator chưa EXPLAIN trên PostgreSQL 17 thật, chưa
  parse/áp dụng, chưa kiểm thử đua unique/CAS/deadlock; chờ
  G1 dữ liệu giả. Role/grant/RLS, redact log, rate-limit
  ngoài trần domain, migration runner + lịch sử migration,
  backup/PITR, connection pooling thuộc slice sau.
