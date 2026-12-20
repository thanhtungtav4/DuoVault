# Design note: PostgreSQL schema kết nối cloud tài khoản (slice 0011)

- **Issue/Epic:** DuetVault backend persistence, slice kết nối
  cloud tài khoản (`cloud_connection`)
- **Tác giả:** Dev (phần schema account cloud connection)
- **Người duyệt:** Tech Lead (đã duyệt thu hẹp slice này đúng
  cụm kết nối cloud của một tài khoản, brief slice 0011);
  Reviewer / Security Bug Hunter / Tester duyệt tiếp trong
  vòng vai
- **Trạng thái:** Nháp
- **Liên quan:** design note slice 0001
  (`postgres-schema-foundation.md`, giao thức CAS/giao dịch/thứ
  tự khóa và quy ước schema dùng lại; bảng `accounts`,
  `account_operation_ledger_entries` và `app.guard_fail` của
  slice đó là tiền điều kiện), design note slice 0010 (xóa tệp
  xếp thứ sáu trong lớp khóa 5; slice này đặt hàng kết nối
  cloud lên đầu lớp 5, trước hàng space, xem CC-B4), domain
  `cloud_connection` (`AccountCloudConnectionRecord`, bốn
  trạng thái, hai nguyên nhân mất ủy quyền, bốn loại thao tác
  cuối, `recorded_floor`, `disconnect_method_allowed`), domain
  `operation_ledger` (họ `CloudConnection`:
  create/health/disconnect/reconnect, sức khỏe `NoChange` có
  ghi bản ghi cũng ghi sổ, ngoại lệ tiêu hao thứ tư cho thử
  lại ngắt exact), domain `sensitive_action` (grant
  `DisconnectCloud`, phương thức mật khẩu két/sinh trắc tập
  hiện tại), `cto_policy` (trần cửa sổ khẳng định/bằng chứng
  900 giây)

> **Giới hạn bằng chứng.** Đây là nháp thiết kế kèm một file
> SQL nháp
> (`backend/db/migrations/0011_account_cloud_connection.sql`).
> Chưa có DB thật, chưa chạy container, SQL chưa được
> PostgreSQL parse hay áp dụng, và tài liệu này **không phải
> bằng chứng G0/G1**, không tick gate nào. Mọi khẳng định "DB
> bảo đảm X" dưới đây nghĩa là "schema nháp được viết để bảo
> đảm X khi được áp dụng đúng sau slice 0001", chưa được
> chứng minh trên PostgreSQL 17 thật.

## Vấn đề

Domain `cloud_connection` đã chốt aggregate kết nối cloud của
chủ space: cặp đích bất biến (`CloudConnectionId`,
`StorageConnectionId`) không bao giờ ghép lại với đối tác
khác, provider đóng `GoogleDrive`/`OneDrive`, tài khoản
provider và tập phạm vi OAuth chỉ dưới dạng định danh mờ phía
server, trạng thái đóng `Connected`/`Degraded` (vẫn phục
vụ)/`AuthorizationLost` (hai nguyên nhân
`RevokedAtProvider`/`RefreshTokenInvalid`)/
`DisconnectedByOwner`, sức khỏe broker là đường hệ thống nội
bộ với `NoChange` có ghi bản ghi, ngắt chỉ qua grant §4.4,
kết nối lại chỉ từ khẳng định broker gắn exact mọi trục bất
biến, và thao tác cuối cho idempotency thử lại. Nhưng bản ghi
kết nối chưa có nơi lưu: chưa hàng nào giữ trạng thái/CAS của
kết nối, chưa unique nào giữ cặp đích 1-1 và một kết nối hiệu
lực mỗi (tài khoản, provider, tham chiếu tài khoản provider),
chưa guard nào bắt máy trạng thái sáu chuyển đóng hay sàn
`generation` của `rehydrate` dưới ghi đồng thời. Domain thuần
không thực thi được các điều đó; slice này ánh xạ đúng
aggregate đó, không hơn: không nhân đôi trục gắn kết vào
fingerprint thao tác cuối (trục gắn kết lưu một lần trên
hàng, trạng thái kết quả kiểm exact với trạng thái hàng),
không cột `updated_at`, không cột
secret/plaintext/token/email/name/filename/push/public/
attestation/assertion/digest/password/PII/path/grant/wipe
(`provider`/`oauth` được phép xuất hiện trong tên trục bản
ghi `provider`, `provider_account_ref_id`,
`oauth_scope_binding_id`; từ `token` chỉ xuất hiện trong
literal nguyên nhân/kết luận đóng `refresh_token_invalid`,
không là cột hay định danh nào).

Ứng viên slice khác bị loại ở vòng này: vòng đời space
(`lifecycle`) quá lớn cho một slice (pha, khóa gộp
cloud/quota/chính sách, bằng chứng khôi phục và hiệu ứng
xuyên aggregate cùng lúc) và là aggregate mà hiệu ứng
khóa/mở khóa của kết nối này sẽ chạm tới, nên ánh xạ kết nối
trước để cặp đích có hàng thật cho vòng đời tham chiếu sau;
`email_change` là ứng viên kế tiếp sau slice này (chờ đổi
email chặn tạo/kết nối lại ở tầng gọi, xem Nghĩa vụ tầng gọi,
nhưng bản ghi đổi email không thuộc slice kết nối). Cloud/
backup/transfer còn lại (sao lưu két, chuyển cloud, đóng tài
khoản) cũng để slice sau, xem bảng ánh xạ.

## Đề xuất

### Phạm vi slice

Một bảng mới trong schema `app`, **không ALTER nào** (không
chạm bảng của slice 0001–0010, kể cả không thêm cột cặp đích
vào `spaces`: space gắn cặp đích nào là việc của slice vòng
đời/chuyển cloud sau, xem Residual), một file SQL thuần
PostgreSQL 17, `BEGIN … COMMIT`, không role/grant/runner/
dependency, áp dụng chỉ sau slice 0001 (cần `app.accounts`,
`app.account_operation_ledger_entries` và `app.guard_fail`;
slice 0002–0010 không phải tiền điều kiện của SQL này, chỉ là
các lớp khóa kề trong giao thức ghi):

| Đối tượng | Vai trò trong slice |
| --- | --- |
| `account_cloud_connections` | Một hàng mỗi kết nối, trải phẳng `AccountCloudConnectionRecord`: PK `cloud_connection_id`, `owner_account_id` FK tới `accounts`, `storage_connection_id` UNIQUE riêng (cặp đích 1-1 vĩnh viễn), `provider` đóng, `provider_account_ref_id`/`oauth_scope_binding_id` UUID mờ không FK, `state_kind` đóng 4 giá trị + `state_since`/`authorization_lost_cause`, `created_at`/`last_event_at` giây nguyên (không `updated_at`), `generation` 1..1000000000, và thao tác cuối trải phẳng: định danh, kind đóng 4 giá trị, outcome `applied`/`no_change`, `recorded_at` bằng `last_event_at`, thiết bị UUID mờ không FK, method, kết luận sức khỏe, `base`/`resulting generation` và trạng thái kết quả. Partial unique `(owner_account_id, provider, provider_account_ref_id) WHERE state_kind <> 'disconnected_by_owner'`; index `(owner_account_id, cloud_connection_id)`. |

Genesis là INSERT trực tiếp hàng `connected` trong bundle tạo
kết nối: `generation = 1`, không `state_since`/nguyên nhân,
ba mốc tạo/sự kiện/ghi thao tác bằng nhau trong cửa sổ đồng
hồ DB. Không mặc định nào trong DB: tầng gọi truyền tường
minh mọi trục như domain, schema không có `DEFAULT`.

Trục gắn kết fingerprint **không nhân đôi cột**: fingerprint
domain mang chủ, cặp định danh, provider, tham chiếu và phạm
vi, nhưng các trục đó đã là cột bất biến của chính hàng này
(guard CAS bắt bất biến từng trục), nên lưu lại trong thao
tác cuối chỉ tạo nguồn sự thật thứ hai phải giữ đẳng thức.
Phần fingerprint còn lại được trải phẳng đủ: kind, outcome,
thiết bị/phương thức/kết luận, `base`/`resulting generation`
và trạng thái kết quả, với trạng thái kết quả kiểm exact
từng trục với trạng thái hàng bằng `IS NOT DISTINCT FROM`
(không lọt qua so sánh ba trị khi `since`/nguyên nhân null).

### Trục đóng

- `provider` ∈ {`google_drive`, `one_drive`} đúng
  `CloudProvider` đã chốt (`Unknown` không có literal, bị từ
  chối fail-closed; iCloud/cloud ứng dụng chờ Smith/G1);
  `state_kind` và trạng thái kết quả ∈ {`connected`,
  `degraded`, `authorization_lost`,
  `disconnected_by_owner`}; nguyên nhân ∈
  {`revoked_at_provider`, `refresh_token_invalid`} đúng
  `AuthorizationLostCause`; `last_operation_kind` ∈ {`create`,
  `health`, `disconnect`, `reconnect`};
  `last_operation_outcome` ∈ {`applied`, `no_change`};
  `last_operation_method` null hoặc ∈ {`vault_password`,
  `biometric_current_set`} đúng `disconnect_method_allowed`
  (khóa khôi phục/`Unknown` không có literal);
  `last_operation_health_conclusion` null hoặc ∈ {`healthy`,
  `refresh_failing`, `authorization_revoked`,
  `refresh_token_invalid`} (`Unknown` không có literal).
- Ma trận trạng thái hai chiều bằng `num_nonnulls` phản chiếu
  `rehydrate`: `connected` không `state_since`/nguyên nhân;
  `degraded`/`disconnected_by_owner` có `state_since` không
  nguyên nhân; `authorization_lost` có cả hai. `state_since`
  trong [`created_at`, `last_event_at`],
  `created_at ≤ last_event_at`, `recorded_at = last_event_at`,
  mọi mốc giây nguyên, mọi UUID non-nil kể cả trục nullable.
- Ma trận thao tác cuối hai chiều theo kind bằng
  `num_nonnulls`: thiết bị có mặt đúng ở
  create/disconnect/reconnect và vắng ở health; method chỉ ở
  disconnect; kết luận sức khỏe chỉ ở health. Thiết bị là
  UUID mờ không FK (thiết bị chính tin cậy là thẩm quyền tầng
  gọi suy từ sổ thiết bị, không phải FK ở slice này; FK cũng
  không chứng minh thiết bị còn active/chính lúc ghi).
- Chuỗi đẳng thức generation: `generation` 1..1000000000,
  `base` 0..999999999, `resulting = base + 1 = generation`.
  Thao tác cuối đã ghi chính là lần ghi tạo `generation` hiện
  tại nên sàn dưới đây xét đúng thao tác đó, không lách được
  bằng cách nâng `generation` hàng lên trên fingerprint.
- Ma trận khả thi + sàn `generation` chính xác theo
  `recorded_floor` của domain, hai chiều (mọi tổ hợp
  kind × outcome × trạng thái × kết luận/method ngoài bảng là
  không đạt được), với `state_since = recorded_at` khi vào
  trạng thái mới (applied) và `state_since ≤ recorded_at` ở
  `NoChange`:

  | Thao tác cuối | Trạng thái | Sàn |
  | --- | --- | --- |
  | create/applied (base 0, resulting 1, recorded = created) | connected | 1 |
  | health healthy/no_change | connected | 2 |
  | health healthy/applied (khôi phục từ degraded) | connected | 3 |
  | health refresh_failing/applied | degraded, since = recorded | 2 |
  | health refresh_failing/no_change | degraded, since ≤ recorded | 3 |
  | health mất ủy quyền/applied, kết luận khớp nguyên nhân | authorization_lost, since = recorded | 2 |
  | health mất ủy quyền/no_change, kết luận khớp nguyên nhân | authorization_lost, since ≤ recorded | 3 |
  | disconnect/applied, method thuộc tập đóng | disconnected_by_owner, since = recorded | 2 |
  | reconnect/applied | connected | 3 |

  Trần `generation` 1000000000 là trần nháp của slice.

### Unique trọng tài và index

- PK `cloud_connection_id` và UNIQUE `storage_connection_id`
  riêng: cặp đích 1-1 vĩnh viễn, không ghép lại với đối tác
  khác, không tái dùng định danh sau ngắt. Định danh thao tác
  khử trùng vĩnh viễn theo khóa `(account_id, operation
  UUID)` thuộc sổ thao tác tài khoản của tầng gọi, không phải
  unique trên hàng này (hàng chỉ nhớ thao tác cuối, A-B-A
  thuộc tầng gọi).
- Partial unique `(owner_account_id, provider,
  provider_account_ref_id) WHERE state_kind <>
  'disconnected_by_owner'`: một kết nối **hiệu lực** mỗi (tài
  khoản, provider, tham chiếu tài khoản provider), trong đó
  hiệu lực được slice này diễn giải là mọi trạng thái trừ
  `disconnected_by_owner` — `degraded` vẫn phục vụ nên hiển
  nhiên giữ suất, và `authorization_lost` cũng giữ suất: tài
  khoản provider đó không được tạo hàng thứ hai trong lúc
  hàng cũ mất ủy quyền, chủ phải kết nối lại chính hàng cũ
  (khẳng định gắn exact trục bất biến) hoặc ngắt nó để giải
  phóng suất rồi mới tạo hàng mới. Đây là diễn giải của
  slice cho câu domain "một kết nối hiệu lực mỗi (tài khoản,
  provider, `ProviderAccountRefId`)" (doc module
  `cloud_connection` và `lib.rs` không định nghĩa "hiệu lực"
  theo trạng thái); nếu Tech Lead/domain nghĩa khác — ví dụ
  chỉ trạng thái phục vụ được mới giữ suất — predicate phải
  đổi trước khi áp dụng, xem Residual. Predicate yếu đi (bỏ
  hẳn, hay nới cho `authorization_lost` thoát) là fixture
  mutation bị checker từ chối.
- Index `(owner_account_id, cloud_connection_id)` cho quét
  kết nối của một tài khoản theo thứ tự định danh, cũng là
  thứ tự khóa khi bundle chạm nhiều kết nối (CC-B4). Chưa
  EXPLAIN (không DB thật): chi phí ghi/validator chưa đo.

Unique/FK/CHECK vi phạm là lỗi PostgreSQL riêng (SQLSTATE/
tên constraint/`DETAIL` riêng), **không** phải lỗi guard
generic qua `app.guard_fail`. Tầng gọi rollback, map các lỗi
constraint đó sang mã generic phía ngoài, redact tên
constraint/SQLSTATE/`DETAIL`/định danh khỏi API/log, rồi
phân loại lại trong giao dịch mới (thử lại exact, xung đột,
hay lỗi thật) bằng sổ khử trùng vĩnh viễn của nó. Không
`ON CONFLICT`/upsert ở đâu cả: va unique là tín hiệu phân
loại lại, không phải đường ghi tắt.

### Quy ước dùng lại từ slice 0001/0003–0010

UUID do ứng dụng cấp tường minh, cấm UUID nil mọi trục định
danh; mốc `timestamptz` giây nguyên; tập đóng là `text` +
CHECK; FK duy nhất `ON DELETE RESTRICT ON UPDATE NO ACTION`,
không FK deferred nào trong slice này; guard raise một thông
điệp generic qua `app.guard_fail`, không `DETAIL`, không giá
trị hàng; cấm cột
secret/plaintext/token/email/name/filename/push/public/
attestation/assertion/digest/password/PII/path/grant/wipe
(checker quét từ cấm trên code đã strip comment/string, gồm
cả dạng `public_*` và `*_token`; `provider`/`oauth` không
cấm vì trục bản ghi mang chúng, `token` chỉ trong literal
nguyên nhân/kết luận đã strip string); không role/grant/RLS,
không runner, không `DEFAULT` nào — mọi giá trị do tầng gọi
cấp. Cửa sổ đồng hồ DB [−300 giây, +60 giây] tại đúng hai
điểm: mốc sự kiện genesis và mốc sự kiện của mỗi UPDATE,
chống backdate/future-date một genesis hay chuyển trạng
thái. Giao dịch chờ quá cửa sổ phải fail và thử lại mốc
tươi, kết cục không-ghi (thử lại exact) không bị ảnh hưởng.

## Guard trong DB (CC-B1..CC-B6)

### CC-B1 — Genesis

INSERT chỉ genesis: `generation = 1`, `state_kind =
'connected'`, `state_since`/nguyên nhân null,
`created_at = last_event_at = recorded_at` với mốc sự kiện
trong cửa sổ đồng hồ, thao tác cuối `create`/`applied` base
0 resulting 1, thiết bị non-null, method/kết luận null,
trạng thái kết quả `connected` không since/nguyên nhân.
Genesis muộn không backdate/fresh-date được; backfill là
slice riêng thay guard tường minh, ngoài phạm vi slice này.
Guard genesis một mình không chứng minh khẳng định broker,
thẩm quyền chủ/thiết bị chính hay phần còn lại của bundle —
chúng thuộc giao dịch tầng gọi, và mục sổ thao tác bị
validator deferred bắt lại tại commit (CC-B5).

### CC-B2 — CAS sáu chuyển đóng, cấm DELETE

UPDATE đúng +1 `generation` với `base` bằng `generation` cũ,
định danh thao tác mới khác thao tác cuối cũ, trục gắn kết
(`cloud_connection_id`, `owner_account_id`,
`storage_connection_id`, `provider`,
`provider_account_ref_id`, `oauth_scope_binding_id`) và
`created_at` bất biến từng trục, `last_event_at` không lùi
và trong cửa sổ đồng hồ, đúng một trong sáu chuyển đóng:

1. Health `connected → degraded`: kết luận
   `refresh_failing`, `applied`, `state_since` bằng mốc sự
   kiện mới, nguyên nhân null.
2. Health `degraded → connected`: kết luận `healthy`,
   `applied`, since/nguyên nhân null.
3. Health `connected|degraded → authorization_lost`:
   `applied`, `state_since` bằng mốc mới, kết luận khớp
   nguyên nhân exact (`authorization_revoked` ↔
   `revoked_at_provider`, `refresh_token_invalid` ↔
   `refresh_token_invalid`).
4. Health `NoChange` tự vòng: kết luận khớp trạng thái hiện
   tại (`connected`+`healthy`, `degraded`+
   `refresh_failing`, `authorization_lost`+kết luận khớp
   nguyên nhân đã ghi), outcome `no_change`, giữ exact
   `state_since`/nguyên nhân, mốc sự kiện bằng mốc cũ được
   (không lùi là đủ) — đây là lần ghi bản ghi thật của
   domain, tăng `generation`, không hiệu ứng/thông báo lại.
5. Disconnect `connected|degraded|authorization_lost →
   disconnected_by_owner`: `applied`, `state_since` bằng mốc
   mới, nguyên nhân null, thiết bị + method non-null (method
   thuộc tập đóng ở CHECK).
6. Reconnect `degraded|authorization_lost|
   disconnected_by_owner → connected`: `applied`,
   since/nguyên nhân null, thiết bị non-null.

Health trên `disconnected_by_owner` (mọi kết luận),
`healthy`/`refresh_failing` trên `authorization_lost`, đổi
nguyên nhân mất ủy quyền, `create` là UPDATE, disconnect từ
`disconnected_by_owner` và reconnect từ `connected` không
khớp nhánh nào. DELETE cấm mọi trạng thái. Thử lại exact là
kết cục không-ghi của tầng gọi/domain, không bao giờ tới
UPDATE này; ghi phát lại fail ngay ở `generation`.

### CC-B3 — Không đòi hàng rào sống

Guard không đọc hàng nào khác: không trạng thái tài khoản
(`Active`/`Inactive`), không độ tin cậy/thiết bị chính, không
hàng space/chủ space, không `FOR SHARE` nào. Thẩm quyền là
tầng gọi/domain mint+kiểm cùng giao dịch (ảnh chụp hiện tại,
khẳng định broker, grant ngắt, bằng chứng sức khỏe nội bộ —
xem Nghĩa vụ tầng gọi). Đòi hàng rào sống ở DB sẽ cần tiền
điều kiện slice thiết bị/vòng đời và vẫn không chứng minh
được khẳng định broker; sức khỏe nội bộ còn chấp nhận chủ
`Active|Inactive` trong lúc tạo/ngắt/kết nối lại đòi `Active`
+ thiết bị chính, một cổng DB duy nhất sẽ sai một trong hai
đường. Ghi sai thẩm quyền mà hình dạng đúng vẫn qua DB —
residual của mọi slice schema.

### CC-B4 — Giao thức ghi và thứ tự khóa

Đầu sổ lớp 1/2/4/4b/4c/4d mà bundle chạm tới khóa và ghi
theo thứ tự lớp trước aggregate nguồn lớp 5; trong lớp 5:
hàng kết nối cloud **đứng đầu** (nhiều kết nối theo
`cloud_connection_id` tăng dần), rồi hàng space, membership,
cấu hình, lời mời, upload, xóa tệp; mục audit/outbox/sổ thao
tác ghi sau lớp 5, không khóa đầu sổ lần đầu ở bước đó. Một
giao dịch mỗi bundle; nhiều chuyển trong một giao dịch lặp
bước CAS theo thứ tự hiệu ứng. Guard không khóa hộ tầng gọi
bất kỳ hàng nào khác và không đọc hàng rào sống (CC-B3);
giao thức trên là nghĩa vụ tầng gọi để tránh deadlock và để
snapshot đọc dưới khóa là bản sống tại điểm ghi.

Lý do kết nối đứng đầu lớp 5, trước cả hàng space (thứ tự
các slice 0007–0010 đã chốt cho bundle không chạm kết nối):
hiệu ứng khóa/mở khóa của một chuyển kết nối liệt kê các
space còn gắn cặp đích của kết nối **sau khi** trạng thái kết
nối đã quyết, nên bundle ngắt/mất ủy quyền/kết nối lại tự
nhiên khóa hàng kết nối trước rồi mới tới từng hàng space.
Một bundle phía space (tạo space trên đích này, chuyển chủ,
chuyển cloud) nếu khóa hàng space trước rồi mới đọc/khóa
hàng kết nối để suy sẵn sàng đích sẽ đảo thứ tự với bundle
ngắt ở trên và hai giao dịch deadlock nhau; chốt kết nối
trước space cho mọi bundle chạm cả hai là thứ tự toàn cục
duy nhất tránh được đảo đó. Nhiều kết nối trong một bundle
(một tài khoản ngắt/kết nối lại nhiều provider, đóng tài
khoản chạm mọi kết nối) khóa theo `cloud_connection_id` tăng
dần vì cùng lý do A-B-A. Bundle không chạm kết nối giữ
nguyên thứ tự space → membership → cấu hình → lời mời →
upload → xóa tệp của các slice trước.

### CC-B5 — Validator deferred tại commit

Validator chạy tại commit, sau toàn bộ bundle, nên mục sổ
thao tác ghi quanh hàng kết nối theo thứ tự bundle đều được.
Mỗi snapshot xếp hàng, **kể cả genesis**: mục
`account_operation_ledger_entries` tồn tại với
`account_id = owner_account_id` và `operation_id =
last_operation_id` của chính snapshot đó, nên thao tác trung
gian bị bỏ khỏi sổ không commit nấp sau thao tác sau được,
và genesis không mục sổ cũng không commit được.
Fingerprint/family/kind/outcome/`resulting_generation`/
`recorded_at` của mục sổ không so: slice 0001 không đóng các
trục text đó cho họ `CloudConnection`, chỉ pattern của
chúng, nên không bịa taxonomy chuỗi; khử trùng vĩnh viễn vẫn
thuộc giao thức sổ của tầng gọi (residual).

Validator một mình không phải toàn bộ `rehydrate` của
domain: lịch sử chuyển do guard giữ lúc ghi, không quét lại
tại commit; validator + guard + ma trận CHECK cùng phản
chiếu trạng thái đã commit. Trigger chỉ nằm trên bảng kết
nối, nên tài khoản không có hàng kết nối nào là vô hình ở
đây: không hàng genesis nào bắt buộc, nhưng một bundle đã
ghi hàng mà thiếu mục sổ thao tác thì không commit qua
validator được.

### CC-B6 — Quy ước slice và checker

Lỗi guard generic một mã qua `app.guard_fail`, không
`DETAIL`, không phân biệt generation lệch, chuyển cấm hay
mục sổ thiếu; unique/FK/CHECK là lỗi PostgreSQL riêng, tầng
gọi map generic + redact như trên. Cửa sổ đồng hồ đúng hai
điểm genesis/UPDATE. Không role/grant/RLS/runner.
`check_static.py` mở rộng theo mẫu slice 0010: inventory
chính xác bảng/cột (kiểu + nullability)/constraint/index/
function/trigger gồm deferred, hash chuẩn hoá đóng băng
từng object + toàn file, marker CC-B1..CC-B6 và mọi trần số
(`generation` 1..1000000000, `base` 0..999999999, cửa sổ
đồng hồ −300/+60) với số lần xuất hiện chính xác; cấm ALTER,
EXECUTE động, early RETURN, `OR TRUE`, `ON CONFLICT`,
`gen_random_uuid`; quét từ cấm trên code đã strip
comment/string và unquote identifier, gồm dạng `public_*`/
`*_token`, và vắng `updated_at`. Chuẩn hoá hash chỉ gập
khoảng trắng PostgreSQL (space/tab/newline/CR/FF) và chữ
thường ASCII: khoảng trắng Unicode (non-breaking space,
vertical tab, em space — kể cả khi đứng cạnh dấu câu/`::`
hay ở cuối file) và ký tự giống chữ (Kelvin sign thay `k`)
là ký tự định danh ở PostgreSQL nên bị từ chối, không được
coi là reformat. Mutation fixtures chứng minh checker từ
chối biến thể yếu đi và chấp nhận từ cấm chỉ trong comment
cùng reformat thuần túy.

## Nghĩa vụ tầng gọi

DB slice này không tự cấp quyền kết nối/ngắt/kết nối lại,
không lưu hay chứng minh khẳng định/bằng chứng nào, và không
giữ vật liệu broker nào. Tầng gọi/domain mint và kiểm mọi
thẩm quyền trong cùng giao dịch/CAS với lần ghi hàng kết nối:

- **Khẳng định broker, không lưu trữ:** tạo/kết nối lại chỉ
  từ khẳng định broker đã xác minh thật (OAuth xong, vật
  liệu refresh đã dàn dựng phía broker cho đúng tài khoản
  provider + tập phạm vi mà hai định danh mờ đại diện), gắn
  exact chủ/thiết bị chính/cặp đích/provider/tham chiếu/phạm
  vi/thao tác/`expected_generation` trong cửa sổ không dài
  hơn trần đóng 900 giây. Chỉ mint sau xác minh thật ở
  broker, không từ cờ/bool máy khách; broker vẫn tự kiểm ủy
  quyền từng thao tác ở G1. Phạm vi kết nối lại rộng hơn/
  tương đương chờ G1 — hiện tại lệch tham chiếu/phạm vi bị
  từ chối toàn bộ, không mở khóa một phần.
- **Grant ngắt:** disconnect chỉ qua grant §4.4
  `DisconnectCloud` exact kết nối này (đích suy từ grant,
  không tham số đích tự do), đúng tài khoản, thiết bị chính
  trong ảnh chụp, phương thức mật khẩu két/sinh trắc tập
  hiện tại, nghĩa vụ rỗng, cờ thử lại đổi email `false`,
  UUID grant trùng thao tác, cửa sổ chứa `now` không vượt
  trần nhỏ hơn trong hai trần chính sách.
- **Bằng chứng sức khỏe nội bộ:** chỉ job/flow broker phía
  server nộp khi phân loại đổi, **cấm endpoint người dùng**,
  cửa sổ bằng chứng không dài hơn trần đóng 900 giây, gắn
  exact mọi trục bất biến + `expected_generation`; kết luận
  `Unknown` fail-closed không ghi. Domain không đếm lỗi,
  không tự đặt ngưỡng suy giảm — phân loại thuộc broker/
  S1-S2. Chủ `Active|Inactive` đều chấp nhận ở đường sức
  khỏe, `Unknown` fail-closed.
- **Chủ `Active` + thiết bị chính** cho tạo/ngắt/kết nối
  lại: ảnh chụp suy độc lập từ hàng tài khoản/sổ thiết bị/
  hạn chế cùng giao dịch, độ tin cậy thiết bị chỉ qua
  `AccountDeviceRegistry::trust_state`, phiên chỉ-OTP không
  bao giờ thành thiết bị chính. Tạo/kết nối lại chỉ thiết bị
  chính (thiết bị phụ chờ Smith).
- **Chờ đổi email:** tạo/kết nối lại chặn fail-closed khi
  tài khoản đang chờ đổi email mất email cũ (chờ Smith chốt
  ngược lại); ngắt theo §4.4 hiện hành vẫn được.
- **Vật liệu broker dàn dựng và hủy idempotent:** vật liệu
  của một lần tạo/kết nối lại chỉ được dàn dựng (staged)
  phía broker trước khi trình khẳng định — không kích hoạt/
  thay thế vật liệu đang hiệu lực trước khi domain chấp nhận
  + giao dịch commit, và khẳng định bị từ chối (transplant
  tài khoản provider/phạm vi, sai pha, hết cửa sổ, chờ đổi
  email…) thì broker hủy vật liệu đã dàn dựng đó, không để
  vật liệu tài khoản khác âm thầm thay vật liệu đang phục vụ
  trong lúc trạng thái domain giữ nguyên. Ngược lại
  `DestroyStoredRefreshToken` phải idempotent phía broker:
  ngắt từ `AuthorizationLost` phát lại nghĩa vụ hủy đã phát
  khi mất ủy quyền, hủy lần hai trên vật liệu đã hủy là
  thành công không hiệu ứng phụ. Không để hủy vật liệu kết
  nối âm thầm nuốt vật liệu giữ riêng cho xóa provider đang
  chờ của space `DeletePendingProvider`; vật liệu dùng chung
  chỉ hủy khi mọi nghĩa vụ trên kết nối đó đã hết.
- **Hiệu ứng đúng một lần cùng bundle, đúng thứ tự đóng:**
  vào degraded audit + thông báo khuyên kết nối lại (một lần
  mỗi đợt suy giảm); khôi phục qua sức khỏe chỉ audit, không
  thông báo; vào mất ủy quyền audit + khóa space + hủy vật
  liệu broker + thông báo mất kết nối; ngắt bởi chủ audit +
  khóa space + hủy vật liệu + thông báo sự kiện bảo mật; kết
  nối lại audit + xét mở khóa + thông báo khôi phục. Khóa/mở
  khóa chỉ liệt kê trong giao dịch những space còn gắn cặp
  đích của kết nối này và ở pha vòng đời khóa được — không
  liệt kê `Deleted`/`DeletePendingProvider` (quyền đã chặn
  sẵn, vòng đời từ chối đặt/gỡ khóa ở đó) — một space trong
  danh sách lỗi hủy toàn bộ; audit/thông báo từng space do
  vòng đời phát, không trùng audit/thông báo chủ. Mở khóa
  khi kết nối lại từ `degraded` không gỡ mù theo hiệu ứng:
  khóa vòng đời là bool gộp cloud/quota/chính sách, chỉ mint
  bằng chứng `Restored`/gỡ khi không còn lý do quota/chính
  sách nào khác giữ khóa. Phi-hiệu-ứng tường minh: không xóa
  đối tượng cloud, không đụng sao lưu két FR-13, không hủy
  lời mời/thiết bị/passkey/gói. Người nhận thông báo chốt
  lúc sự kiện, khử trùng thông báo chủ theo (kết nối, thao
  tác, loại). Validator CC-B5 chỉ bắt mục sổ tồn tại, không
  chứng minh audit/outbox/khóa space/nghĩa vụ broker đã ghi.
- **Idempotency:** thử lại exact cùng định danh + mọi trục
  fingerprint ngay sau thao tác cuối nhận `AlreadyApplied`
  (hoặc `NoChange` nếu lần đầu là `NoChange`) không hiệu
  ứng và không ghi, nhưng vẫn qua ảnh chụp hiện tại +
  grant/khẳng định/bằng chứng tươi đúng mọi trục ở domain;
  khác trục là xung đột. Aggregate chỉ nhớ thao tác cuối nên
  tầng gọi khử trùng định danh thao tác vĩnh viễn trên sổ
  thao tác tài khoản khóa `(account_id, operation UUID)`
  (A-B-A), tra trước khi gọi domain, ghi sau kết cục đã ghi
  trong cùng giao dịch — sức khỏe `NoChange` có ghi bản ghi
  cũng ghi sổ — không tái dùng UUID giữa các không gian định
  danh thao tác cùng tài khoản. **Ngoại lệ tiêu hao thứ tư:**
  thử lại ngắt exact còn là thao tác cuối trình grant tươi
  cùng UUID nhận `AlreadyApplied` không tiêu hao lại định
  danh nhạy cảm, không hiệu ứng, sổ trả `ExactRetry` không
  ghi lại. Bằng chứng đã trình bị cháy kể cả khi bị từ chối;
  bị từ chối không tiêu hao định danh thao tác.
- **Sẵn sàng đích:** upload/tạo space/chuyển chủ/chuyển
  cloud suy sẵn sàng từ trạng thái phục vụ của aggregate
  (`Usable`/`UsableDegraded` + cặp đích khớp chủ), không
  boolean tự khai; `degraded` vẫn phục vụ, mất ủy quyền/đã
  ngắt khóa cloud. Ngắt kết nối đang được lần chuyển cloud
  tham chiếu phải qua cùng giao dịch với quan sát mất ủy
  quyền của lần chuyển, không ngắt mù.
- **Định danh:** sinh CSPRNG phía server, không nhận từ
  request, không tái dùng sau ngắt; hàng rào kỳ vọng khi
  dựng lại (`ExpectedCloudConnectionBinding`) suy từ hàng
  kết nối + sổ broker độc lập, không chép từ bản ghi/
  request.
- **Không ép validator chạy sớm:** tầng gọi không bao giờ
  `SET CONSTRAINTS` (kể cả `ALL`) `IMMEDIATE` cho trigger
  validator kết nối rồi sửa mục sổ trong cùng giao dịch;
  kiểm CC-B5 chỉ được xét khi trigger chạy (xem Residual).
- **Thứ tự khóa CC-B4** và một giao dịch mỗi bundle;
  rate-limit endpoint tạo/ngắt/kết nối lại/nộp bằng chứng,
  sức khỏe chỉ nộp khi phân loại đổi để dãy bằng chứng không
  thành spam audit/thông báo.

## Bảo mật và riêng tư

Hàng kết nối chỉ mang định danh mờ, trục provider/trạng
thái/thao tác cuối và mốc: không vật liệu OAuth/refresh,
không email/tên tài khoản provider, không đường dẫn
provider. Lỗi guard một mã generic không `DETAIL`; unique/
FK/CHECK là lỗi PostgreSQL riêng tầng gọi phải map mã
generic và redact tên constraint/SQLSTATE/`DETAIL`/định danh
khỏi API/log, nếu không va partial unique sẽ lộ sự tồn tại
của một kết nối hiệu lực cho tài khoản provider đó, và mã
lỗi ra ngoài của domain chỉ là `cloud.connection_not_available`
duy nhất. Guard không chống role có quyền cao/tắt trigger —
role/grant/RLS thuộc slice sau với DB thật. PK/unique/index
là trọng tài toàn vẹn/quét, không phải kiểm quyền: tầng gọi
vẫn phải xét thẩm quyền trước mọi lần ghi, DB không biết ai
đang gọi.

## Phương án khác

- **Nhân đôi trục gắn kết vào fingerprint thao tác cuối:**
  bị loại. Trục gắn kết đã là cột bất biến của hàng và guard
  CAS bắt bất biến từng trục; nhân đôi chỉ tạo đẳng thức
  phải giữ thêm mà không chứng minh gì mới. Trạng thái kết
  quả thì giữ, vì nó là trục fingerprint không suy ra được
  từ kind/outcome một mình ở mọi hình dạng, và kiểm exact
  với trạng thái hàng là nửa còn lại của `rehydrate`.
- **Predicate hiệu lực chỉ gồm trạng thái phục vụ**
  (`connected`/`degraded`): bị loại ở slice này. Hàng mất ủy
  quyền thoát suất sẽ cho tạo hàng thứ hai cùng tài khoản
  provider trong lúc hàng cũ còn giữ tham chiếu space và
  nghĩa vụ hủy vật liệu chưa xong, hai hàng cùng một tài
  khoản provider cùng lúc là đúng điều câu "một kết nối hiệu
  lực" của domain cấm; chủ muốn thay hàng phải ngắt hàng cũ
  trước. Diễn giải này vẫn là điểm Tech Lead xác nhận, xem
  Residual.
- **FK thiết bị thao tác cuối tới sổ thiết bị:** bị loại.
  Slice này chỉ tiền điều kiện 0001; FK không chứng minh
  thiết bị chính/active lúc ghi, và health không mang thiết
  bị nào. Thẩm quyền thiết bị là ảnh chụp tầng gọi.
- **Đòi hàng rào sống (tài khoản/thiết bị/space) ở guard:**
  bị loại, xem CC-B3.
- **Validator tức thời thay vì deferred:** bị loại. Bundle
  ghi mục sổ quanh hàng kết nối theo thứ tự khóa CC-B4; kiểm
  tức thời sẽ chặn thứ tự ghi hợp lệ và ép khóa đầu sổ muộn.
- **Unique định danh thao tác trên hàng kết nối:** bị loại.
  Hàng chỉ nhớ thao tác cuối; khử trùng vĩnh viễn A-B-A
  thuộc sổ thao tác tài khoản, unique ở đây chỉ chặn một cặp
  trùng ngẫu nhiên và tạo lỗi lộ tồn tại không cần thiết.
- **Cột `updated_at`:** bị loại. `last_event_at` là mốc sự
  kiện đã ghi của domain; cột thứ hai chỉ tạo trục lệch nhau
  phải giữ đẳng thức.
- **Vòng đời space hay `email_change` làm slice 0011:** bị
  loại, xem Vấn đề — vòng đời quá lớn và cần hàng kết nối
  này trước, `email_change` là ứng viên kế tiếp.

## Ánh xạ còn lại → phần sau

| Aggregate/phần | Trạng thái |
| --- | --- |
| Danh tính/đổi email, vòng đời space, thông báo, sao lưu két/chuyển cloud/đóng tài khoản, vé truy cập | Slice sau; `spaces` chưa có cột cặp đích, khóa/mở khóa theo cặp đích là liệt kê của tầng gọi tới khi vòng đời/chuyển cloud ánh xạ |
| iCloud (O13/S3), cloud ứng dụng (O11/O12) + đồng ý trả phí, phạm vi kết nối lại rộng hơn/tương đương, thiết bị phụ tạo/kết nối lại, tập người nhận/nội dung thông báo | Chờ Smith/G1, đóng fail-closed ở domain và schema (không literal provider/method/kết luận nào ngoài tập đã chốt) |
| Purge hàng `disconnected_by_owner`, retention mục sổ, backfill kết nối có trước slice này | Chưa thiết kế; DELETE cấm, backfill cần slice riêng thay guard |
| Role/grant/RLS, runner, parse/apply trên PostgreSQL 17 thật | G1 với DB dùng-một-lần |

## Kế hoạch chia việc

Slice này là một phần lớn duy nhất qua vòng vai: Dev triển
khai đúng bốn file (migration, design note này, mở rộng
`check_static.py`, cập nhật `backend/db/README.md`), không
commit/push; Reviewer, Security Bug Hunter và Tester duyệt
tiếp; Tech Lead chốt commit sau các vòng duyệt. Hash/
inventory slice 0001–0010 không đổi một byte.

## Kiểm thử

- `python3 backend/db/check_static.py` thoát 0, gồm fixture
  slice 0011: genesis sai `generation`/không `connected`/có
  `state_since`/thiếu thiết bị/`base` khác 0, CAS +2,
  `healthy` trên `authorization_lost`, đổi nguyên nhân mất
  ủy quyền, health trên `disconnected_by_owner`, `NoChange`
  đổi `state_since`, disconnect từ `disconnected_by_owner`,
  disconnect thiếu method (nới ma trận thao tác), method
  ngoài tập đóng/method trên kind khác, reconnect từ
  `connected`, mốc sự kiện lùi một giây/cấm mốc cùng giây,
  sửa trục gắn kết/`created_at` sau genesis,
  trạng thái kết quả lệch hàng, sàn `generation` yếu đi từng
  cặp hình dạng, bỏ predicate partial unique hiệu lực hay
  nới cho `authorization_lost` thoát suất, bỏ
  unique `storage_connection_id`, bỏ kiểm mục sổ của
  validator/miễn genesis khỏi validator, validator tức
  thời, DELETE, nới cửa sổ đồng hồ ở cả genesis lẫn update
  theo cả chiều backdate (−300 giây) lẫn future (+60 giây),
  cột token/email/`public_*`/`*_token`, ALTER, identifier
  quoted lẫn hoa/thường, khoảng trắng
  non-breaking/vertical-tab/em space (kể cả cạnh dấu
  câu/`::`/cuối file) và ký tự Kelvin giống `k` đều bị từ
  chối; từ cấm chỉ trong comment và reformat thuần túy được
  chấp nhận.
- Kiểm thử domain `cloud_connection` xanh để chứng minh
  slice không chạm domain.
- Parse/apply/CAS đua/deadlock/EXPLAIN chờ PostgreSQL 17
  thật ở G1; checker tĩnh không phải bằng chứng áp dụng.

## Residual

- Thẩm quyền (khẳng định broker, grant ngắt, bằng chứng sức
  khỏe, chủ `Active` + thiết bị chính, chờ đổi email) do
  domain/tầng gọi mint+kiểm cùng giao dịch; DB không lưu/
  chứng minh bằng chứng, nên tầng gọi ghi sai thẩm quyền mà
  hình dạng đúng vẫn qua DB — mint khẳng định sai là kết nối
  giả, aggregate chỉ kiểm gắn kết/cửa sổ/pha. Trần cửa sổ
  900 giây là trần đóng tại điểm tiêu thụ của domain, không
  là cột.
- Predicate hiệu lực `state_kind <> 'disconnected_by_owner'`
  là diễn giải của slice cho "một kết nối hiệu lực mỗi (tài
  khoản, provider, tham chiếu)" trong doc module
  `cloud_connection`/`lib.rs`, hai nơi đó không định nghĩa
  "hiệu lực" theo trạng thái. Đã đối chiếu doc khi viết
  slice và không thấy nghĩa khác tường minh; nếu Tech Lead
  chốt nghĩa khác (ví dụ `authorization_lost` cũng giải
  phóng suất), predicate + fixture + note này phải sửa trước
  khi áp dụng — đây là điểm dừng báo Tech Lead, không tự
  quyết ngược brief.
- Hiệu ứng audit/thông báo/khóa-mở khóa space/hủy vật liệu
  broker đúng một lần đúng thứ tự cùng bundle thuộc tầng
  gọi; validator chỉ bắt mục sổ tồn tại, không chứng minh
  các hiệu ứng còn lại. `spaces` chưa có cột cặp đích nên
  liệt kê space theo cặp đích là truy vấn tầng gọi trên dữ
  liệu chưa ánh xạ ở schema này; đóng hẳn chờ slice vòng
  đời/chuyển cloud.
- Khử trùng A-B-A trên sổ thao tác tài khoản thuộc tầng gọi,
  gồm ngoại lệ tiêu hao thứ tư; fingerprint mục sổ không so
  ở validator, nên mục sổ sai fingerprint/family/kind/
  outcome vẫn qua nếu định danh + tài khoản đúng.
- Không hàng genesis nào bắt buộc (tài khoản không kết nối
  là vô hình với validator), nhưng bundle đã ghi hàng mà
  thiếu mục sổ thì không commit được.
- Backfill kết nối có trước slice này, purge hàng
  `disconnected_by_owner` và retention mục sổ chưa chốt:
  purge mục sổ trong lúc hàng kết nối còn được ghi sẽ làm
  validator từ chối lần ghi sau, nên lịch purge phải giữ mục
  ít nhất tới khi hàng terminal theo chính sách purge sau
  này. Đóng tài khoản không chuyển trạng thái ở aggregate
  này; hủy vật liệu khi đóng thuộc aggregate đóng tài khoản,
  đúng một lần khi nghĩa vụ chờ cuối terminal.
- Kiểm CC-B5 chỉ được xét khi validator deferred chạy, tức
  tại commit của giao dịch ghi hàng kết nối. Tầng gọi ép
  trigger chạy sớm bằng `SET CONSTRAINTS ... IMMEDIATE` rồi
  sửa mục sổ trong cùng giao dịch sẽ không bị xét lại cho
  tới lần ghi hàng kết nối tiếp theo — hàng không còn ghi nữa
  thì không bao giờ. Đây là residual giao thức tầng gọi của
  mọi validator deferred trong các slice: cấm
  `SET CONSTRAINTS` trên trigger này và giữ hiệu ứng đúng
  một lần cùng bundle; đóng hẳn cần trigger trên bảng sổ
  thuộc slice sau, ngoài phạm vi không-ALTER của slice này,
  và role/grant ở G1 không thu hồi được `SET CONSTRAINTS`.
- iCloud/cloud ứng dụng, phạm vi kết nối lại, thiết bị phụ,
  tập người nhận thông báo chờ Smith/G1; ngưỡng/phân loại
  suy giảm thuộc broker/S1-S2, domain và schema không đếm
  lỗi, không tự khóa theo thời gian.
- Trần `generation` 1000000000 là trần nháp chưa ratify;
  `NoChange` lặp vô hạn sẽ chạm trần và fail-closed, nhịp
  nộp bằng chứng/rate-limit thuộc tầng gọi.
- Chi phí validator deferred (đọc mục sổ tại commit) và
  tranh chấp khóa lớp 5 vị trí đầu chưa đo; quét theo chủ/
  suất hiệu lực qua hai index chưa EXPLAIN.
- Parse/apply/CAS đua unique/trigger/deadlock chờ PostgreSQL
  17 thật ở G1.
