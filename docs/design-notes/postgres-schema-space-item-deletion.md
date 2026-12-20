# Design note: PostgreSQL schema xóa tệp trong space (slice 0010)

- **Issue/Epic:** DuetVault backend persistence, slice xóa tệp
  trong space (`item_deletion`)
- **Tác giả:** Dev (phần schema space item deletion)
- **Người duyệt:** Tech Lead (đã duyệt thu hẹp slice này đúng
  cụm xóa một tệp trong space, brief slice 0010); Reviewer /
  Security Bug Hunter / Tester duyệt tiếp trong vòng vai
- **Trạng thái:** Nháp
- **Liên quan:** design note slice 0001
  (`postgres-schema-foundation.md`, giao thức CAS/giao dịch/thứ
  tự khóa và quy ước schema dùng lại; bảng `spaces`,
  `accounts`, `space_operation_ledger_entries` và
  `app.guard_fail` của slice đó là tiền điều kiện), design
  note slice 0006 (bảng `account_quota_ledger_entries` là tiền
  điều kiện thứ hai: mục quota item của slice đó là hàng chỉ
  mục độc lập mà validator đối chiếu tương ứng trạng thái; đầu
  sổ quota ở lớp khóa 4d), design note slice 0009 (bảng
  `space_item_uploads` là tiền điều kiện thứ ba: hàng upload
  `committed` là binding genesis và validator; upload xếp thứ
  năm, xóa tệp xếp thứ sáu trong lớp khóa 5), domain
  `item_deletion` (`ItemDeletionRecord`,
  `ExpectedItemBinding`, bốn trạng thái, hai nguyên nhân, hai
  chế độ xóa, tiến độ/lỗi provider, thao tác cuối), domain
  `lifecycle` (chế độ xóa của space chốt tại yêu cầu, hold
  khôi phục 86400 giây), domain `quota_ledger` (khẳng định
  giải phóng `item_deleted` mà hiệu ứng hoàn tất mint),
  `cto_policy` (trần cửa sổ bằng chứng nhạy cảm 300 giây,
  bằng chứng provider 900 giây)

> **Giới hạn bằng chứng.** Đây là nháp thiết kế kèm một file
> SQL nháp
> (`backend/db/migrations/0010_space_item_deletion.sql`). Chưa
> có DB thật, chưa chạy container, SQL chưa được PostgreSQL
> parse hay áp dụng, và tài liệu này **không phải bằng chứng
> G0/G1**, không tick gate nào. Mọi khẳng định "DB bảo đảm X"
> dưới đây nghĩa là "schema nháp được viết để bảo đảm X khi
> được áp dụng đúng sau slice 0001, 0006 và 0009", chưa được
> chứng minh trên PostgreSQL 17 thật.

## Vấn đề

Domain `item_deletion` đã chốt aggregate xóa từng tệp: yêu
cầu xóa thường hoặc rút tệp khi rời, chế độ xóa của space
chốt tại yêu cầu (giữ khôi phục 24 giờ hoặc xóa ngay), khôi
phục chỉ chủ trong hold, chờ provider xác nhận xóa với tiến
độ không lùi và lỗi tạm thời/vĩnh viễn, hoàn tất mới giải
phóng quota đúng `quota_bytes` đúng một lần, và thao tác cuối
cho idempotency thử lại. Hàng upload `committed` slice 0009
và mục quota item slice 0006 đã giữ binding lịch sử của tệp
(space, tệp, người thêm, quota), nhưng chính bản ghi xóa chưa
có nơi lưu: chưa hàng nào giữ trạng thái/CAS của việc xóa,
chưa guard nào bắt máy trạng thái bảy chuyển đóng hay tương
ứng trạng thái giữa hàng xóa và mục quota dưới ghi đồng
thời. Domain thuần không thực thi được các điều đó; slice
này ánh xạ đúng aggregate đó, không hơn: không tổng provider
lưu sẵn (bằng chứng provider phải mang tổng bằng đúng
`quota_bytes` nên tổng suy ra được), không cột
`updated_at`/fence/evidence, không hash/khóa/tên đối tượng
provider, không cột
secret/plaintext/token/email/name/filename/push/public/
attestation/assertion/digest/password/PII/path/grant/wipe
(`provider` được phép xuất hiện trong tên trục
`provider_deleted_bytes`/`provider_failure`, đúng bản ghi
domain).

## Đề xuất

### Phạm vi slice

Một bảng mới trong schema `app`, **không ALTER nào** (không
chạm bảng của slice 0001–0009, kể cả không thêm FK từ mục
quota slice 0006 hay hàng upload slice 0009 trỏ về hàng xóa:
tương ứng hai phía do validator deferred của slice này giữ,
xem DEL-B5), một file SQL thuần PostgreSQL 17,
`BEGIN … COMMIT`, không role/grant/runner/dependency, áp
dụng chỉ sau slice 0001, 0006 và 0009 (cần `app.accounts`,
`app.spaces`, `app.space_operation_ledger_entries`,
`app.account_quota_ledger_entries`,
`app.space_item_uploads` và `app.guard_fail`; slice
0002–0005, 0007, 0008 không phải tiền điều kiện của SQL này,
chỉ là các lớp khóa kề trước trong giao thức ghi):

| Đối tượng | Vai trò trong slice |
| --- | --- |
| `space_item_deletions` | Một hàng mỗi tệp trong một space, trải phẳng `ItemDeletionRecord`: PK `(space_id, item_id)`, `space_id` FK tới `spaces`, `added_by_account_id`/`requested_by_account_id`/`last_operation_actor_account_id` FK tới `accounts`, `quota_bytes` `numeric` dương miền `u64`, `state` đóng 4 giá trị, `generation` 0..1000000000 với sàn chính xác theo hình dạng, `last_event_at` giây nguyên (không `updated_at`), trục yêu cầu `requested_by_account_id`/`deletion_cause`/`delete_mode`/`requested_at`/`recovery_deadline_at`, trục provider `provider_deleted_bytes`/`provider_failure`, `deleted_at`, và thao tác cuối trải phẳng. Hai index phụ partial: `(recovery_deadline_at)` khi `recovery_hold`, `(last_event_at)` khi `delete_pending_provider`. Không unique nào ngoài PK. |

Genesis là INSERT trực tiếp hàng `present` trong cùng bundle
commit upload: `generation = 0`, mọi trục phụ null,
`last_event_at` bằng mốc commit của hàng upload `committed`
khớp exact. Không mặc định nào trong DB: tầng gọi truyền
tường minh mọi trục như domain, schema không có `DEFAULT`.

`delete_mode` null ở `present` và trong hold: yêu cầu giữ
24 giờ vào hold với `delete_mode IS NULL`, hết hold mới đặt
`delete_mode = 'recovery_24h'` khi chuyển sang chờ provider,
còn yêu cầu xóa ngay đặt `delete_mode = 'immediate'` ngay tại
chuyển `present → delete_pending_provider`; từ chờ provider
trở đi (kể cả `deleted`) trục mang giá trị đó và giữ nguyên
qua ghi provider/hoàn tất. Đổi chế độ xóa của space sau yêu
cầu không ảnh hưởng yêu cầu cũ theo cả hai chiều, đúng
domain. Tổng
provider **không** lưu: bằng chứng provider chỉ hợp lệ khi
tổng bằng đúng `quota_bytes` và phần đã xóa không vượt tổng,
nên trục `provider_deleted_bytes` trong `0..quota_bytes` là
toàn bộ tiến độ cần lưu; lưu thêm tổng sẽ nhân đôi nguồn sự
thật và mời cột tham chiếu provider vào schema.

### Trục đóng

- `state` ∈ {`present`, `recovery_hold`,
  `delete_pending_provider`, `deleted`} đúng
  `ItemDeletionState`; `deletion_cause` ∈ {`ordinary`,
  `withdraw_on_leave`} đúng `ItemDeletionCause`;
  `delete_mode` null (ở `present`/hold) hoặc ∈ {`immediate`,
  `recovery_24h`} đúng `DeleteMode` (ở chờ provider/`deleted`);
  `provider_failure` ∈ {`temporary_failure`,
  `definitive_failure`} đúng hai kết quả lỗi của
  `ItemProviderOutcome` (tiến độ/hoàn tất/không khẳng định
  được không là trục lưu); `last_operation_kind` ∈
  {`request_deletion`, `restore`} đúng `ItemOperationKind`;
  `last_operation_cause` cùng tập đóng với
  `deletion_cause`.
- `quota_bytes` thuộc 1..18446744073709551615 nguyên
  (`trunc` + chặn `Infinity` loại phân số/`NaN`/vô cực như
  slice 0006); `provider_deleted_bytes` null hoặc thuộc
  `0..quota_bytes` nguyên cùng cách chặn — phần đã xóa vượt
  quota là bản ghi giả mạo, chặn fail-closed ở CHECK.
- Ma trận trạng thái hai chiều bằng `num_nonnulls` phản chiếu
  `rehydrate`: `present` không trục yêu cầu/provider/xóa;
  `recovery_hold` có bốn trục yêu cầu non-null
  (`requested_by_account_id`/`deletion_cause`/`requested_at`/
  `recovery_deadline_at`, `num_nonnulls` đúng 4) với
  `delete_mode IS NULL`, deadline đúng
  `requested_at + 86400` giây trên epoch `numeric` chống
  tràn, `requested_at ≤ last_event_at < deadline`, không
  tiến độ/lỗi/`deleted_at`; `delete_pending_provider` có
  trục yêu cầu gồm `delete_mode`, không `deleted_at`,
  deadline có mặt đúng khi
  chế độ `recovery_24h` (đúng `requested_at + 86400`,
  `last_event_at ≥ deadline`) và vắng khi `immediate`
  (`requested_at ≤ last_event_at`); `deleted` có trục yêu
  cầu + `deleted_at`, tiến độ/lỗi/deadline đã xóa,
  `requested_at ≤ deleted_at ≤ last_event_at` và chế độ
  `recovery_24h` thì `deleted_at ≥ requested_at + 86400`.
- Lỗi provider chỉ ở `delete_pending_provider` **kèm tiến độ
  đã ghi**: mọi đường ghi lỗi đều ghi tiến độ trong cùng lần
  chuyển, nên lỗi không tiến độ là bản ghi giả mạo. Nguyên
  nhân `withdraw_on_leave` luôn do chính người thêm yêu cầu.
- Sàn `generation` chính xác theo hình dạng như `rehydrate`:
  `present` sau khôi phục ≥ 2, `present` còn lại ≥ 0; hold
  ≥ 1 cộng một khi `last_event_at > requested_at`; chờ
  `immediate` ≥ 1 cộng một khi đã ghi tiến độ hoặc
  `last_event_at > requested_at` (hai điều kiện chồng nhau
  vẫn chỉ cộng một, một lần ghi provider làm cả hai); chờ
  `recovery_24h` ≥ 2 cộng một khi đã ghi tiến độ (mốc sự
  kiện muộn hơn deadline không cộng, quan sát hết hold có
  thể muộn bao lâu cũng chỉ là lần ghi vào trạng thái);
  `deleted` `immediate` ≥ 2 / `recovery_24h` ≥ 3 cộng một
  khi `last_event_at > deleted_at`. Trần
  `generation` 1000000000 là trần nháp của slice.
- Ma trận thao tác cuối hai chiều: `present` không thao tác
  cuối (chưa từng yêu cầu, hoặc chỉ quan sát) hoặc khôi phục
  không nguyên nhân; mọi trạng thái còn lại mang đúng yêu
  cầu xóa đã dẫn tới đó, nguyên nhân và chủ thể khớp exact
  trục yêu cầu, vì quan sát/ghi provider không ghi đè thao
  tác cuối. Mọi UUID non-nil kể cả trục nullable, mọi mốc
  giây nguyên.

### Unique trọng tài và index

- PK `(space_id, item_id)` — một hàng xóa mỗi tệp trong một
  space, không tái dùng cặp định danh; cùng `item_id` ở hai
  space là hai hàng khác nhau. Không unique nào ngoài PK:
  định danh thao tác khử trùng vĩnh viễn theo khóa
  `(space_id, operation UUID)` thuộc sổ thao tác space của
  tầng gọi, không phải unique trên hàng này (thao tác cuối
  chỉ nhớ một thao tác, A-B-A thuộc tầng gọi).
- Index phụ partial `(recovery_deadline_at) WHERE state =
  'recovery_hold'` cho quét hết hold, và partial
  `(last_event_at) WHERE state = 'delete_pending_provider'`
  cho quét thử lại provider. Mọi truy cập còn lại theo PK.
  Chưa EXPLAIN (không DB thật): chi phí ghi/validator chưa
  đo.

Unique/FK/CHECK vi phạm là lỗi PostgreSQL riêng (SQLSTATE/
tên constraint/`DETAIL` riêng), **không** phải lỗi guard
generic qua `app.guard_fail`. Tầng gọi rollback, map các lỗi
constraint đó sang mã generic phía ngoài, redact tên
constraint/SQLSTATE/`DETAIL`/định danh khỏi API/log, rồi
phân loại lại trong giao dịch mới (thử lại exact, xung đột,
hay lỗi thật) bằng sổ khử trùng vĩnh viễn của nó. Không
upsert ở đâu cả.

### Quy ước dùng lại từ slice 0001/0003–0009

UUID do ứng dụng cấp tường minh, cấm UUID nil mọi trục định
danh; mốc `timestamptz` giây nguyên; tập đóng là `text` +
CHECK; FK đều `ON DELETE RESTRICT ON UPDATE NO ACTION`,
không FK deferred nào trong slice này; guard raise một thông
điệp generic qua `app.guard_fail`, không `DETAIL`, không giá
trị hàng; cấm cột
secret/plaintext/token/email/name/filename/push/public/
attestation/assertion/digest/password/PII/path/grant/wipe
(checker quét từ cấm trên code đã strip comment/string, gồm
cả dạng `public_*` và `*_token`; `provider` không cấm vì
trục bản ghi mang nó); không role/grant/RLS, không runner,
không `DEFAULT` nào — mọi giá trị do tầng gọi cấp. Cửa sổ
đồng hồ DB [−300 giây, +60 giây] tại đúng hai điểm: mốc sự
kiện genesis và mốc sự kiện của mỗi UPDATE, chống
backdate/future-date một genesis hay chuyển trạng thái.
Giao dịch chờ quá cửa sổ phải fail và thử lại mốc tươi, kết
cục không-ghi (thử lại exact, `NoChange` cùng mốc) không bị
ảnh hưởng.

## Guard trong DB (DEL-B1..DEL-B6)

### DEL-B1 — Genesis

INSERT chỉ genesis: `state = 'present'`,
`generation = 0`, mọi trục yêu cầu/provider/xóa và thao tác
cuối null, `last_event_at` trong cửa sổ đồng hồ, và hàng
upload `committed` slice 0009 khớp exact `space_id`,
`item_id`, `actor_account_id = added_by_account_id`,
`quota_bytes`, `committed_at = last_event_at`, đọc dưới
`FOR SHARE` (chuyển trạng thái upload đồng thời tuần tự
hóa): genesis muộn cho tệp commit ngoài cửa sổ không
backdate/fresh-date được; backfill là slice riêng thay guard
tường minh, ngoài phạm vi slice này. Guard genesis một mình
không chứng minh phần còn lại của bundle commit — chuyển
quota thành đã dùng, mục sổ thao tác và hiệu ứng công bố
thuộc giao dịch tầng gọi, hai kiểm đầu bị validator deferred
bắt lại tại commit (DEL-B5).

### DEL-B2 — CAS bảy chuyển đóng, cấm DELETE

UPDATE đúng +1 `generation`, đúng một trong bảy chuyển đóng,
với `space_id`/`item_id`/`added_by_account_id`/`quota_bytes`
bất biến từng trục và `last_event_at` không lùi, trong cửa
sổ đồng hồ:

1. `present → recovery_hold` (yêu cầu chế độ giữ 24 giờ):
   `delete_mode IS NULL` tường minh,
   `requested_at = last_event_at`, không tiến độ/lỗi, định
   danh thao tác mới khác thao tác cuối cũ.
2. `present → delete_pending_provider` (yêu cầu chế độ
   `immediate`): `delete_mode = 'immediate'`, cùng điều kiện
   còn lại, không qua hold, không khôi phục được.
3. `recovery_hold → present` (khôi phục): trước deadline
   (`last_event_at < recovery_deadline_at` cũ), mang tường
   minh `last_operation_kind = 'restore'` (ma trận `present`
   một mình còn cho phép không thao tác cuối nào, dạng đó
   không được qua như một lần khôi phục) với định danh thao
   tác mới; đòi chủ hiện tại ở DEL-B3 bằng
   `IS DISTINCT FROM` để chủ thể null không lọt qua so sánh
   ba trị.
4. `recovery_hold → delete_pending_provider` (hết hold):
   tại/sau deadline, đặt `delete_mode = 'recovery_24h'`, giữ
   nguyên các trục yêu cầu còn lại, deadline và thao tác
   cuối từng trục, chưa ghi tiến độ/lỗi.
5. `delete_pending_provider → delete_pending_provider` (ghi
   provider): giữ nguyên trục yêu cầu gồm `delete_mode`,
   deadline và thao tác cuối; tiến độ ghi lần đầu (kể cả 0)
   hoặc số đã xóa không lùi, và hoặc ghi lần đầu, hoặc số đã
   xóa tăng, hoặc lỗi
   đổi — lặp cùng số đã xóa cùng lỗi là kết cục `NoChange`
   thuộc chuyển quan sát, không phải ghi provider; lỗi tạm
   thời không hạ cấp lỗi vĩnh viễn
   (`definitive_failure → temporary_failure` cấm); cùng số
   đã xóa không xóa lỗi đã ghi (tiến độ lặp không gỡ lỗi).
   Các cặp lỗi còn lại đúng đường domain: ghi lần đầu/tăng
   tiến độ xóa lỗi hoặc đặt lỗi tạm thời/vĩnh viễn, cùng số
   đã xóa đặt lỗi mới hoặc nâng tạm thời lên vĩnh viễn.
6. `delete_pending_provider → deleted` (hoàn tất):
   `deleted_at = last_event_at`, xóa tiến độ, lỗi và
   deadline, giữ nguyên trục yêu cầu và thao tác cuối.
7. Quan sát tự vòng mọi trạng thái: mọi trục giữ exact,
   `last_event_at` **lớn hơn hẳn** mốc cũ (cùng mốc là
   `NoChange` không ghi, không tới UPDATE); trong hold ma
   trận trạng thái giữ mốc mới trước deadline.

`deleted` là terminal ngoài quan sát tự vòng, `present`
không nhảy thẳng `deleted`, DELETE cấm mọi trạng thái. Thử
lại exact là kết cục không-ghi của tầng gọi/domain, không
bao giờ tới UPDATE này; ghi phát lại fail ngay ở
`generation`.

### DEL-B3 — Chủ hiện tại chỉ tại khôi phục

Riêng chuyển khôi phục `recovery_hold → present` đọc hàng
`spaces` dưới `FOR SHARE` và bắt chủ thể thao tác cuối bằng
đúng chủ space hiện tại: thành viên không khôi phục được kể
cả tệp mình thêm, và chuyển chủ đồng thời tuần tự hóa. Không
chuyển nào khác đòi chủ hiện tại, epoch hay
`policy_version`: yêu cầu xóa, hết hold, ghi provider, hoàn
tất và quan sát vẫn hợp lệ qua chuyển chủ hay tiến hàng
rào, đúng đường domain dựng lại theo binding lịch sử cho các
thao tác đó; ủy quyền của chúng thuộc tầng gọi (xem Nghĩa vụ
tầng gọi).

### DEL-B4 — Giao thức ghi và thứ tự khóa

Đầu sổ lớp 1/2/4/4b/4c/4d mà bundle chạm tới khóa và ghi
theo thứ tự lớp trước aggregate nguồn lớp 5; trong lớp 5:
hàng space thứ nhất, membership thứ hai, cấu hình thứ ba,
lời mời thứ tư, upload thứ năm, xóa tệp thứ sáu; mục
audit/outbox/sổ thao tác ghi sau lớp 5, không khóa đầu sổ
lần đầu ở bước đó. Một giao dịch mỗi bundle; nhiều chuyển
trong một giao dịch lặp bước CAS theo thứ tự hiệu ứng.
Guard chỉ tự lấy `FOR SHARE` hàng upload ở DEL-B1 và hàng
`spaces` ở DEL-B3, không khóa hộ tầng gọi bất kỳ hàng nào
khác; giao thức trên là nghĩa vụ tầng gọi để tránh deadlock
và để snapshot đọc dưới khóa là bản sống tại điểm ghi.

### DEL-B5 — Validator deferred tại commit

Validator chạy tại commit, sau toàn bộ bundle, nên mục sổ
thao tác, bước chuyển trạng thái quota và commit upload ghi
quanh hàng xóa theo thứ tự bundle đều được. Ba kiểm:

- (a) Mỗi snapshot xếp hàng: mục sổ thao tác space tồn tại
  cho `last_operation_id` non-null của chính snapshot đó,
  nên thao tác trung gian bị bỏ khỏi sổ không commit nấp sau
  thao tác sau được. Fingerprint/family/kind/outcome/
  `resulting_generation`/`recorded_at` của mục sổ không so:
  slice 0001 không đóng các trục text đó cho họ này, chỉ
  pattern của chúng, nên không bịa taxonomy chuỗi; khử trùng
  vĩnh viễn vẫn thuộc giao thức sổ của tầng gọi (residual).
- (b) Mỗi snapshot xếp hàng: hàng upload `committed` slice
  0009 khớp exact `space_id`, `item_id`,
  `actor_account_id = added_by_account_id`, `quota_bytes`
  và `committed_at ≤ last_event_at` của snapshot. Không FK
  nào từ hàng upload về hàng xóa được thêm bằng ALTER; đẳng
  thức hai phía giữ bằng kiểm này tại mọi lần ghi hàng xóa.
- (c) Tương ứng trạng thái quota chỉ xét hàng cuối: đọc lại
  hàng xóa theo PK, chỉ áp khi `generation` đọc lại bằng
  `generation` snapshot, nên snapshot trung gian của bundle
  nhiều chuyển không bị xét với trạng thái quota cuối. Mục
  quota bind vào đúng hàng upload `committed` duy nhất của
  (b) — cùng `space_id`/`item_id`,
  `actor_account_id = added_by_account_id`, `quota_bytes`
  exact, `committed_at ≤ last_event_at` — theo đủ mọi trục
  binding: `entry_kind = 'item'`, `entry_id = item_id`, cùng
  `space_id`, `bytes = quota_bytes` exact, và
  `upload_id`/`reserve_operation_id`/`actor_account_id`/
  `owner_at_reserve_account_id` của mục quota bằng đúng bốn
  trục cùng tên của hàng upload đó (tên cột khớp exact giữa
  slice 0006 và 0009). Đòi **đúng một** mục mang binding đầy
  đủ đó trên mọi sổ quota, và đúng một mục trong số đó ở
  trạng thái hàng cuối đòi — thay kiểm tồn tại kiểu EXISTS:
  `present`/`recovery_hold`/`delete_pending_provider` ⇒ mục
  quota `state = 'used'` (quota tính đủ cả trong hold và lúc
  chờ provider, không giải phóng ở yêu cầu/hết hold/tiến
  độ/lỗi/khôi phục); `deleted` ⇒ `state = 'released'` với
  `release_cause = 'item_deleted'` và chỉ nguyên nhân đó.
  Mục trùng ở sổ khác, dù mang binding đầy đủ hay chỉ đúng
  trạng thái đòi, không đứng thay mục thật hay nấp cạnh mục
  thật được. Mục quota tra **không theo `account_id`** — trục
  sổ không pin: transfer slice 0006 chuyển mục sang sổ chủ
  mới chỉ đổi `account_id`, giữ nguyên mọi trục binding trên,
  trong lúc hàng xóa giữ binding lịch sử.
  `converted_at`/`released_at` không so bằng mốc xóa
  (residual).

Validator một mình không phải toàn bộ `rehydrate` của
domain: lịch sử chuyển do guard giữ lúc ghi, không quét lại
tại commit; validator + guard + ma trận CHECK cùng phản
chiếu trạng thái đã commit. Trigger chỉ nằm trên bảng xóa,
nên tệp đã commit không có hàng xóa nào là vô hình ở đây:
không hàng genesis nào bắt buộc, nhưng một bundle commit đã
ghi hàng mà thiếu mục sổ thao tác hay tương ứng quota thì
không commit qua validator được.

### DEL-B6 — Quy ước slice và checker

Lỗi guard generic một mã qua `app.guard_fail`, không
`DETAIL`, không phân biệt upload thiếu, generation lệch hay
chuyển cấm; unique/FK/CHECK là lỗi PostgreSQL riêng, tầng
gọi map generic + redact như trên. Cửa sổ đồng hồ đúng hai
điểm genesis/UPDATE. Không role/grant/RLS/runner.
`check_static.py` mở rộng theo mẫu slice 0009: inventory
chính xác bảng/cột (kiểu + nullability)/constraint/index/
function/trigger gồm deferred, hash chuẩn hoá đóng băng
từng object + toàn file, marker DEL-B1..DEL-B6 và mọi trần
số (`generation` 0..1000000000, byte 2^64−1, cửa sổ hold
86400, cửa sổ đồng hồ −300/+60) với số lần xuất hiện chính
xác; cấm ALTER, EXECUTE động, early RETURN, `OR TRUE`,
`ON CONFLICT`, `gen_random_uuid`; quét từ cấm trên code đã
strip comment/string và unquote identifier, gồm dạng
`public_*`/`*_token`, và vắng `updated_at`/fence/
`provider_total`. Chuẩn hoá hash chỉ gập khoảng trắng
PostgreSQL (space/tab/newline/CR/FF) và chữ thường ASCII:
khoảng trắng Unicode (non-breaking space, vertical tab, em
space — kể cả khi đứng cạnh dấu câu/`::` hay ở cuối file,
nơi bước siết dấu câu/cắt đầu-cuối của chuẩn hoá cũng chỉ
gập khoảng trắng PostgreSQL) và ký tự giống chữ (Kelvin
sign thay `k`) là ký tự định danh ở PostgreSQL nên bị từ
chối, không được coi là reformat. Mutation fixtures chứng
minh checker từ chối biến thể yếu đi và chấp nhận từ cấm chỉ
trong comment cùng reformat thuần túy.

## Nghĩa vụ tầng gọi

DB slice này không tự cấp quyền xóa/khôi phục và không lưu
hay chứng minh bất kỳ bằng chứng nào. Tầng gọi/domain mint
và kiểm mọi khẳng định trong cùng giao dịch/CAS với lần ghi
hàng xóa:

- **Ủy quyền vòng đời và bằng chứng, không lưu trữ:** mọi
  yêu cầu xóa/khôi phục qua ủy quyền vòng đời space với ảnh
  chụp hiện tại (xóa thường theo quyền xóa tệp với
  `added_by` suy từ aggregate; rút tệp khi rời đòi
  `added_by` là chính thành viên hiện tại, không phụ thuộc
  quyền xóa tệp mình thêm; khôi phục chỉ chủ, DEL-B3 bắt
  phần chủ hiện tại ở DB, phần còn lại thuộc tầng gọi), kèm
  bằng chứng nhạy cảm gắn chặt chủ thể/thiết bị/space/tệp/
  thao tác/loại trong cửa sổ không dài hơn trần đóng 300
  giây; bằng chứng provider gắn space + tệp, tổng bằng đúng
  `quota_bytes`, cửa sổ không dài hơn trần đóng 900 giây.
  DB không lưu/chứng minh bằng chứng hay ảnh chụp; ghi sai
  thẩm quyền mà hình dạng đúng vẫn qua DB — residual của mọi
  slice schema, đóng bằng mint khẳng định ở tầng gọi. Hàng
  rào kỳ vọng khi dựng lại (`ExpectedItemBinding`) suy từ
  hàng upload `committed` và mục quota item độc lập, không
  lấy từ chính hàng xóa hay từ request.
- **Hiệu ứng đúng một lần cùng bundle, đúng thứ tự đóng:**
  mỗi chuyển ghi hàng xóa cùng giao dịch/CAS với hiệu ứng
  của nó đúng một lần và đúng thứ tự domain — audit, thông
  báo, vô hiệu truy cập tệp, xóa cache khi kết nối lại, bắt
  đầu xóa provider, giải phóng quota. Audit phát ở yêu cầu
  xóa, khôi phục, hết hold (bắt đầu xóa provider), tiến độ
  mới ghi hoặc tăng (kể cả lần ghi đầu số đã xóa 0), lỗi mới/
  đổi mức hoặc lỗi kèm tiến độ mới ghi/tăng, và hoàn tất;
  `recovery_deadline` của sự kiện audit chỉ có mặt ở yêu cầu
  xóa chế độ giữ 24 giờ. Thông báo chỉ ở các đường domain
  chốt (chủ xóa tệp của thành viên hiện tại, thành viên rút
  tệp khi rời, chủ khôi phục tệp của thành viên hiện tại,
  lỗi vĩnh viễn mới vào), không mang `item_id`/tên/ảnh;
  outbox chốt tài khoản người nhận cụ thể ngay tại thời
  điểm sự kiện trong cùng giao dịch (vai trò chủ là chủ hiện
  tại lúc đó, vai trò thành viên là `added_by` đang là thành
  viên hiện tại lúc đó) và dispatch đúng tài khoản đã chốt,
  không suy lại vai trò lúc gửi. Hiệu ứng xóa cache ghi vào
  sổ chỉ thị thiết bị của từng tài khoản đích trong cùng
  giao dịch, nguyên nhân bọc nguyên kind audit của thao tác.
  Giải phóng quota chỉ ở chuyển vào `deleted`, đúng
  `quota_bytes` đúng một lần qua khẳng định `item_deleted`
  vào sổ quota của chủ hiện tại; quota của tệp đã giải phóng
  theo đường xóa space phải được đánh dấu đã giải phóng ở sổ
  để đường xóa tệp không giải phóng đôi. Validator DEL-B5
  chỉ bắt mục sổ tồn tại, binding upload và tương ứng trạng
  thái quota, không chứng minh audit/outbox/chỉ thị/provider
  đã ghi.
- **Idempotency:** thử lại exact cùng định danh + loại + chủ
  thể + nguyên nhân ngay sau thao tác cuối nhận
  `AlreadyApplied` không hiệu ứng và không ghi, nhưng vẫn
  phải qua ủy quyền hiện tại + bằng chứng tươi ở domain, sổ
  khử trùng của tầng gọi trả kết cục đã ghi; quan sát/tiến
  độ/lỗi lặp cùng mốc là `NoChange` không ghi, quan sát mốc
  mới hơn ghi chuyển tự vòng DEL-B2. Aggregate chỉ nhớ thao
  tác cuối nên tầng gọi khử trùng định danh thao tác vĩnh
  viễn trên sổ thao tác space khóa `(space_id, operation
  UUID)` (A-B-A), tra trước khi gọi domain, ghi sau kết cục
  đã ghi trong cùng giao dịch, không tái dùng định danh thao
  tác bao giờ.
- **Đóng băng:** khi space đã `Deleted`, yêu cầu xóa/khôi
  phục bị chặn ở ủy quyền vòng đời và tầng gọi không gọi cả
  hai đường hệ thống quan sát thời gian/xác nhận provider
  nữa — đóng băng aggregate tệp là nghĩa vụ dừng cả hai
  đường đó của tầng gọi, DB không tự thực thi. Khi chuyển
  cloud đang đóng băng ghi (`write_freeze`), tầng gọi đóng
  băng yêu cầu xóa/khôi phục mới và tệp đang chờ xóa/xác
  nhận provider phải đóng trước khi bắt đầu chuyển; dọn bản
  đích dở/bản nguồn của lần chuyển không đi qua aggregate
  xóa tệp và không giải phóng quota theo `item_id`. Không
  bắt đầu chép chuyển chủ khi còn tệp chưa
  `present`/`deleted`.
- **Không ép validator chạy sớm:** tầng gọi không bao giờ
  `SET CONSTRAINTS` (kể cả `ALL`) `IMMEDIATE` cho trigger
  validator xóa rồi sửa mục quota/mục sổ/hàng upload trong
  cùng giao dịch; tương ứng DEL-B5 chỉ được xét khi trigger
  chạy (xem Residual).
- **Thứ tự khóa DEL-B4** và một giao dịch mỗi bundle;
  rate-limit endpoint xóa/khôi phục và nộp bằng chứng
  provider để dãy bằng chứng đổi liên tục không thành spam
  audit/thông báo. Yêu cầu xóa/khôi phục offline không hàng
  đợi nộp sau: nộp khi đã online và xét lại toàn bộ tại đó.

## Bảo mật và riêng tư

Hàng xóa chỉ mang định danh mờ, trục quota/yêu cầu/provider,
mốc và trạng thái: không tên tệp, không nội dung, không
hash/khóa/tên đối tượng provider, không email/token/secret.
Lỗi guard một mã generic không `DETAIL`; unique/FK/CHECK là
lỗi PostgreSQL riêng tầng gọi phải map mã generic và redact
tên constraint/SQLSTATE/`DETAIL`/định danh khỏi API/log, nếu
không va chạm PK sẽ lộ sự tồn tại của tệp trong space. Guard
không chống role có quyền cao/tắt trigger — role/grant/RLS
thuộc slice sau với DB thật. PK và hai index partial là
trọng tài toàn vẹn/quét, không phải kiểm quyền: tầng gọi vẫn
phải xét thẩm quyền trước mọi lần ghi, DB không biết ai đang
gọi, và tệp mất hiển thị ngay từ yêu cầu xóa kể cả trong
hold là quy tắc đọc của tầng gọi, không phải RLS ở slice
này.

## Phương án khác

- **FK từ mục quota/hàng upload về hàng xóa bằng ALTER:**
  bị loại. Slice này không ALTER bảng cũ; FK đó cũng chỉ
  chứng minh hàng xóa tồn tại, không chứng minh binding khớp
  từng trục hay tương ứng trạng thái, hai điều validator
  deferred đã giữ tại mọi lần ghi hàng xóa.
- **Lưu tổng provider/bằng chứng:** bị loại. Tổng bằng đúng
  `quota_bytes` theo bất biến domain nên suy ra được; lưu
  thêm trục bằng chứng sẽ nhân đôi nguồn sự thật và mời cột
  hash/provider vào schema.
- **Unique định danh thao tác trên hàng xóa:** bị loại.
  Hàng chỉ nhớ thao tác cuối; khử trùng vĩnh viễn A-B-A
  thuộc sổ thao tác space, unique ở đây chỉ chặn một cặp
  trùng ngẫu nhiên và tạo lỗi lộ tồn tại không cần thiết.
- **Validator tức thời thay vì deferred:** bị loại. Bundle
  ghi mục sổ/chuyển trạng thái quota/commit upload quanh
  hàng xóa theo thứ tự khóa; kiểm tức thời sẽ chặn thứ tự
  ghi hợp lệ và ép khóa đầu sổ muộn, phá giao thức DEL-B4.
- **Đòi chủ/epoch/`policy_version` sống ở mọi chuyển:** bị
  loại. Chỉ khôi phục là quyền của chủ hiện tại; các chuyển
  còn lại là hướng dọn dẹp/hệ thống vẫn hợp lệ sau chuyển
  chủ hay tiến hàng rào, đòi hàng rào sống sẽ kẹt tệp đang
  chờ xóa qua chuyển chủ.
- **`delete_mode` tường minh trong hold:** bị loại. Hold giữ
  `delete_mode` null đúng brief (ma trận hold đếm đúng bốn
  trục yêu cầu non-null, `present → recovery_hold` bắt
  `NEW.delete_mode IS NULL` tường minh); chuyển hết hold mới
  đặt `delete_mode = 'recovery_24h'`, các trục yêu cầu còn
  lại, deadline và thao tác cuối giữ nguyên từng giá trị.
- **Cột `updated_at`:** bị loại. `last_event_at` là mốc sự
  kiện/quan sát đã ghi của domain; cột thứ hai chỉ tạo trục
  lệch nhau phải giữ đẳng thức.

## Ánh xạ còn lại → phần sau

| Aggregate/phần | Trạng thái |
| --- | --- |
| Danh tính, vòng đời space, thông báo, cloud/backup/transfer, vé truy cập | Slice sau; `item_id` ở đây là UUID mờ chờ bảng tệp/manifest |
| Purge hàng `deleted`, retention mục sổ/quota, backfill tệp có trước slice này | Chưa thiết kế; DELETE cấm, backfill cần slice riêng thay guard |
| Role/grant/RLS, runner, parse/apply trên PostgreSQL 17 thật | G1 với DB dùng-một-lần |
| Vé proxy/B-S2, đối tượng dùng chung nhiều tệp/manifest, trần `generation` | Chưa chốt, không quyết ở slice này |

## Kế hoạch chia việc

Slice này là một phần lớn duy nhất qua vòng vai: Dev triển
khai đúng bốn file (migration, design note này, mở rộng
`check_static.py`, cập nhật `backend/db/README.md`), không
commit/push; Reviewer, Security Bug Hunter và Tester duyệt
tiếp; Tech Lead chốt commit sau các vòng duyệt. Hash/
inventory slice 0001–0009 không đổi một byte.

## Kiểm thử

- `python3 backend/db/check_static.py` thoát 0, gồm fixture
  slice 0010: genesis sai `generation`/không `present`/có
  thao tác cuối/lệch binding upload (chủ thể/quota/mốc
  commit), CAS +2, `present → deleted` nhảy cóc, deadline
  lệch 86400, hold mang `delete_mode` tường minh, hết hold
  đặt `immediate`, khôi phục tại/sau deadline, khôi phục
  không mang thao tác `restore`, kiểm chủ khôi phục lọt chủ
  thể null, hết hold trước deadline, quan sát hold tại
  deadline, tiến độ provider
  lùi, lỗi không tiến độ, hạ cấp lỗi vĩnh viễn xuống tạm
  thời, cùng số đã xóa xóa lỗi, quan sát cùng mốc,
  `deleted → present`, rút tệp lệch chủ thể, tái dùng định
  danh thao tác, sửa `added_by`/`quota_bytes` sau genesis,
  quota 0/phân số/vô cực, số đã xóa vượt quota, bỏ predicate
  hai index partial, bỏ kiểm mục sổ/binding upload/tương ứng
  quota của validator, bỏ từng trục binding mục quota
  (`entry_kind`/`entry_id`/`space_id`/`bytes`/`upload_id`/
  `reserve_operation_id`/`actor_account_id`/
  `owner_at_reserve_account_id` so với hàng upload
  `committed`), nới đếm exact đúng-một mục binding đầy đủ
  hay đúng-một mục đúng trạng thái đòi thành cho phép mục
  trùng ở sổ khác, pin trục sổ `account_id` của mục quota,
  validator xét snapshot trung gian,
  validator tức thời, DELETE, backdate nới cửa sổ, cột
  email/token/filename/`public_*`/`*_token`, ALTER thêm FK
  quota→xóa, identifier quoted lẫn hoa/thường, khoảng trắng
  non-breaking/vertical-tab/em space (kể cả cạnh dấu
  câu/`::`/cuối file) và ký tự Kelvin giống `k` đều bị từ
  chối; từ cấm chỉ trong comment và reformat thuần túy được
  chấp nhận.
- Kiểm thử domain `item_deletion` xanh để chứng minh slice
  không chạm domain.
- Parse/apply/CAS đua/deadlock/EXPLAIN chờ PostgreSQL 17
  thật ở G1; checker tĩnh không phải bằng chứng áp dụng.

## Residual

- Ủy quyền vòng đời, bằng chứng nhạy cảm/provider và trạng
  thái tài khoản/thiết bị/pha space đều do domain/tầng gọi
  mint+kiểm cùng giao dịch; DB không lưu/chứng minh bằng
  chứng, nên tầng gọi ghi sai thẩm quyền mà hình dạng đúng
  vẫn qua DB. Trần cửa sổ bằng chứng 300/900 giây là trần
  đóng tại điểm tiêu thụ của domain, không là cột.
- Hiệu ứng audit/thông báo/vô hiệu truy cập/chỉ thị xóa
  cache/bắt đầu xóa provider/giải phóng quota đúng một lần
  đúng thứ tự cùng bundle thuộc tầng gọi; validator chỉ bắt
  mục sổ tồn tại, binding upload và tương ứng trạng thái
  quota, không chứng minh các hiệu ứng còn lại. Độ trễ thu
  hồi gồm vé đã cấp (B-S2) chưa chốt: vô hiệu truy cập/xóa
  cache là yêu cầu thực thi, không bảo đảm tức thì.
- Khử trùng A-B-A trên sổ thao tác space thuộc tầng gọi;
  fingerprint mục sổ không so ở validator, nên mục sổ sai
  fingerprint vẫn qua nếu định danh đúng. Đẳng thức
  `converted_at`/`released_at` với mốc xóa không kiểm.
- Không hàng genesis nào bắt buộc (tệp đã commit không có
  hàng xóa là vô hình với validator), nhưng bundle commit đã
  ghi hàng mà thiếu mục sổ hay tương ứng quota thì không
  commit được.
- Backfill tệp có trước slice này, purge hàng `deleted` và
  retention mục quota/mục sổ chưa chốt: purge mục quota hay
  mục sổ trong lúc hàng xóa còn được ghi sẽ làm validator từ
  chối lần ghi sau, nên lịch purge phải giữ hai mục ít nhất
  tới khi hàng xóa terminal và hết nhu cầu ghi. Retention
  nhật ký 90 ngày và xóa nhật ký cùng space thuộc tầng lưu
  trữ, không phát xóa nhật ký khi một tệp hoàn tất.
- Đối tượng dùng chung nhiều tệp/manifest chưa có mô hình
  chia sẻ: tổng provider phải bằng đúng `quota_bytes` của
  từng tệp; catalog/manifest tệp và schema vòng đời/chế độ
  xóa của space thuộc slice sau, chế độ ở đây chỉ là giá trị
  đã chốt tại yêu cầu. Bằng chứng provider cho đối tượng
  dùng chung chưa chốt.
- Tương ứng DEL-B5 (mục sổ, binding upload, trạng thái
  quota) chỉ được xét khi validator deferred chạy, tức tại
  commit của giao dịch ghi hàng xóa. Tầng gọi ép trigger
  chạy sớm bằng `SET CONSTRAINTS ... IMMEDIATE` rồi sửa mục
  quota/mục sổ/hàng upload trong cùng giao dịch, hoặc sửa
  mục quota trong một giao dịch riêng sau đó (ví dụ giải
  phóng quota khi tệp còn chờ provider), sẽ không bị xét lại
  cho tới lần ghi hàng xóa tiếp theo — hàng không còn ghi
  nữa thì không bao giờ. Đây là residual giao thức tầng gọi
  của mọi validator deferred trong các slice: cấm
  `SET CONSTRAINTS` trên trigger này và giữ hiệu ứng đúng
  một lần cùng bundle; đóng hẳn cần trigger trên bảng
  quota/sổ/upload thuộc slice sau, ngoài phạm vi không-ALTER
  của slice này, và role/grant ở G1 không thu hồi được
  `SET CONSTRAINTS`.
- Trần `generation` 1000000000 là trần nháp chưa ratify;
  quan sát lặp vô hạn sẽ chạm trần và fail-closed, nhịp quan
  sát/rate-limit thuộc tầng gọi.
- Chi phí validator deferred (đọc mục sổ, hàng upload, mục
  quota và hàng cuối tại commit) và tranh chấp khóa lớp 5 vị
  trí thứ sáu chưa đo; quét hết hold/thử lại provider qua
  hai partial index chưa EXPLAIN.
- Parse/apply/CAS đua unique/trigger/deadlock chờ PostgreSQL
  17 thật ở G1.
