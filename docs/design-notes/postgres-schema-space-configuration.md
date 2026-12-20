# Design note: PostgreSQL schema cấu hình space (slice 0008)

- **Issue/Epic:** DuetVault backend persistence, slice cấu hình
  space (`space_config`)
- **Tác giả:** Dev (phần schema space configuration)
- **Người duyệt:** Tech Lead (đã duyệt thu hẹp slice này đúng cụm
  cấu hình space, brief slice 0008); Reviewer / Security Bug
  Hunter / Tester duyệt tiếp trong vòng vai
- **Trạng thái:** Nháp
- **Liên quan:** design note slice 0001
  (`postgres-schema-foundation.md`, giao thức CAS/giao dịch/thứ
  tự khóa và quy ước schema dùng lại; bảng `spaces`, `accounts`,
  `space_operation_ledger_entries` và `app.guard_fail` của slice
  đó là tiền điều kiện), design note slice 0007 (bảng
  `space_memberships` là tiền điều kiện thứ hai, guard đọc
  `current_joined_at` cho cổng thời hạn; vị trí cấu hình trong
  lớp khóa 5 chốt tại slice này), design note slice 0003 (sổ chỉ
  thị thiết bị lớp 4 nhận hiệu ứng xóa cache), domain
  `space_config` (`SpaceConfigurationRecord`, `SpaceConfig`,
  `SpaceExpiry`, `UnknownDevicePolicy`, hai bằng chứng đổi cấu
  hình), domain `lease` (`AccessMode` + `CoOnlineRequirement`),
  domain `permission` (`MemberPermissions`), domain `lifecycle`
  (`ExpiryBehavior`, `RecordedOutcome`, `policy_version` và chế
  độ xóa), `cto_policy` (trần cửa sổ bằng chứng 300 giây)

> **Giới hạn bằng chứng.** Đây là nháp thiết kế kèm một file SQL
> nháp (`backend/db/migrations/0008_space_configuration.sql`).
> Chưa có DB thật, chưa chạy container, SQL chưa được
> PostgreSQL parse hay áp dụng, và tài liệu này **không phải
> bằng chứng G0/G1**, không tick gate nào. Mọi khẳng định "DB
> bảo đảm X" dưới đây nghĩa là "schema nháp được viết để bảo
> đảm X khi được áp dụng đúng sau slice 0001 và 0007", chưa
> được chứng minh trên PostgreSQL 17 thật.

## Vấn đề

Domain `space_config` đã chốt aggregate cấu hình hiện tại của
một space: quyền thành viên bốn trục, chế độ truy cập đóng,
thời hạn tùy chọn, watermark, cache phía thành viên và chính
sách thiết bị lạ, cùng thao tác đổi cấu hình cuối cho
idempotency thử lại. Nhưng chưa nơi nào lưu trữ nó: hàng
`spaces` slice 0001 chỉ giữ chủ và hàng rào (epoch,
`policy_version`, …), tư cách thành viên slice 0007 chỉ giữ ai
đang là thành viên và tham gia lúc nào. Domain thuần không thực
thi được CAS, cổng thời hạn fail-closed hay tính nguyên tử với
bundle tăng `policy_version`/audit/outbox/sổ khử trùng dưới ghi
đồng thời; slice này ánh xạ đúng aggregate đó, không hơn:
không vòng đời/chế độ xóa (vòng đời là nguồn sự thật duy nhất
của `delete_mode`), không `policy_version` hiện tại (hàng
`spaces`/vòng đời sở hữu duy nhất), không bằng chứng ủy quyền
hay xác thực lại, không tập trường đã đổi lưu sẵn, không cột
secret/plaintext/token/email/name/filename/push/public/
attestation/assertion/digest/password/PII/path/grant/wipe
(`policy` được phép xuất hiện trong tên trục kết cục
`resulting_policy_version`, đúng bản ghi domain).

## Đề xuất

### Phạm vi slice

Một bảng mới trong schema `app`, **không ALTER nào** (không
chạm bảng của slice 0001–0007), một file SQL thuần PostgreSQL
17, `BEGIN … COMMIT`, không role/grant/runner/dependency, áp
dụng chỉ sau slice 0001 và 0007 (cần `app.accounts`,
`app.spaces`, `app.space_operation_ledger_entries`,
`app.space_memberships` và `app.guard_fail`; slice 0002–0006
không phải tiền điều kiện của SQL này, chỉ là các lớp khóa kề
trước trong giao thức ghi):

| Đối tượng | Vai trò trong slice |
| --- | --- |
| `space_configurations` | Một hàng mỗi space, trải phẳng `SpaceConfigurationRecord`: `space_id` PK + FK tới `spaces`, `owner_account_id` FK composite `(space_id, owner_account_id)` → `spaces (space_id, owner_account_id)` **deferrable initially deferred**, `generation` 1..1000000000, `created_at`/`last_event_at` giây nguyên (không `updated_at`; `last_event_at` đồng thời là mốc ghi thao tác cuối, không cột `recorded_at` riêng), bốn trục quyền `member_can_view`/`member_can_add`/`member_can_delete_own_items`/`member_can_delete_space`, `access_mode` đóng 5 giá trị, triple thời hạn all-or-none, `watermark_enabled`/`cache_enabled`, `unknown_device_policy` đóng 2 giá trị, và thao tác cuối trải phẳng all-or-none (dưới). Unique duy nhất là PK, không index phụ. |

Genesis là INSERT trực tiếp cấu hình tường minh của chủ khi
tạo space: `generation = 1`, không thao tác cuối,
`created_at = last_event_at = spaces.created_at`, chủ khớp
hàng `spaces`, trong cùng bundle tạo space. Không mặc định
nào trong DB: tầng tạo preselect mặc định của spec rồi truyền
tường minh mọi trục như domain, schema không có `DEFAULT`.

Cấu hình đề xuất của thao tác cuối **không** lưu: cả `applied`
lẫn `no_change` đều kết thúc ở đúng trục đang lưu và chưa thao
tác nào sau nó, nên fingerprint đề xuất suy ra từ chính các
trục hiện tại (đúng bất biến `rehydrate` của domain); tập
trường đã đổi cho audit cũng suy ra lúc ghi ở tầng gọi, không
là cột. Thiết bị của thao tác cuối là UUID mờ **không FK**:
sổ thiết bị slice 0002 không phải tiền điều kiện, và FK cũng
không chứng minh được thiết bị là máy chính/còn active tại
thời điểm thao tác — điều đó thuộc ảnh chụp + bằng chứng phía
domain/tầng gọi.

FK composite chủ deferrable vì bundle chuyển chủ phải đổi chủ
trên hàng `spaces` và hàng này trong cùng giao dịch: FK tức
thời sẽ chặn thứ tự ghi `spaces` trước (hàng cấu hình còn trỏ
cặp chủ cũ không còn tồn tại). Deferred cho phép cả hai thứ tự
ở tầng FK, nhưng guard vẫn bắt giao thức `spaces` trước (xem
SC-B2/SC-B4) để chủ sống đọc dưới `FOR SHARE` là chủ mới.

### Trục đóng

- `access_mode` ∈ {`free`, `co_online_both_apps_online`,
  `co_online_both_in_space`, `co_online_owner_approved_session`,
  `time_limited`} — trải phẳng `AccessMode::Free`,
  `CoOnline(BothAppsOnline|BothInSpace|OwnerApprovedSession)`
  và `TimeLimited` của domain `lease`. (Cột `access_mode` của
  `leases` slice 0001 giữ ba giá trị thô của vé; ánh xạ ba yêu
  cầu co-online về vé thuộc wiring lease, không thuộc slice
  này.)
- Triple thời hạn `expiry_duration_secs`/`expiry_start`/
  `expiry_behavior` all-or-none bằng `num_nonnulls` ∈ {0, 3};
  `expiry_start` ∈ {`from_join`, `from_creation`},
  `expiry_behavior` ∈ {`cease_access`, `delete_space`} đúng
  `ExpiryStart`/`ExpiryBehavior`. `time_limited` bắt buộc có
  triple; ngược lại thời hạn vẫn hợp lệ ở `free`/`co_online_*`
  như domain. `expiry_duration_secs` ∈ 1..315360000: trần trên
  là **trần nháp chưa ratify** (10 năm, mượn trần retention
  nháp của slice 0006), domain chỉ bắt dương trên `i64`; chốt
  lại trước dữ liệu thật, vượt trần bị CHECK từ chối
  fail-closed.
- `unknown_device_policy` ∈ {`block`, `warn_and_allow`} đúng
  `UnknownDevicePolicy`.
- Thao tác cuối all-or-none 0/5 trục: `last_operation_id`,
  `last_operation_actor_account_id` FK tới `accounts`,
  `last_operation_device_id` mờ không FK,
  `last_operation_outcome` ∈ {`applied`, `no_change`} đúng
  `RecordedOutcome`, và
  `last_operation_resulting_policy_version` ∈ 1..1000000000
  với `applied` ≥ 2 (tăng checked từ `policy_version` ≥ 1).
  Đây là kết cục đã ghi cho thử lại, không phải
  `policy_version` hiện tại.
- Sàn `generation` theo hình dạng: không thao tác cuối thì
  `last_event_at = created_at` (genesis, hoặc hàng chỉ mới qua
  chuyển chủ thuần — `generation` có thể > 1), có thao tác cuối
  thì `generation` ≥ 2. Mọi UUID non-nil, mốc giây nguyên,
  `created_at <= last_event_at`.

### Unique trọng tài và index

- PK `space_id` — một hàng cấu hình mỗi space, unique duy nhất
  của slice. Không unique trên id thao tác: khử trùng vĩnh viễn
  theo khóa `(space_id, operation UUID)` thuộc sổ thao tác
  space của tầng gọi, hai space trùng UUID thao tác vẫn hợp lệ
  ở hai sổ khác nhau. Không index phụ: mọi truy cập theo PK
  space; quét theo chủ đã có index trên `spaces` slice 0001.
  Chưa EXPLAIN (không DB thật): chi phí ghi/validator chưa đo.

Unique/FK/CHECK vi phạm là lỗi PostgreSQL riêng (SQLSTATE/tên
constraint/`DETAIL` riêng), **không** phải lỗi guard generic
qua `app.guard_fail`. Tầng gọi rollback, map các lỗi constraint
đó sang mã generic phía ngoài, redact tên
constraint/SQLSTATE/`DETAIL`/định danh khỏi API/log, rồi phân
loại lại trong giao dịch mới (thử lại exact, xung đột, hay lỗi
thật) bằng sổ khử trùng vĩnh viễn của nó. Không upsert ở đâu
cả.

### Quy ước dùng lại từ slice 0001/0003–0007

UUID do ứng dụng cấp tường minh, cấm UUID nil mọi trục định
danh; mốc `timestamptz` giây nguyên; tập đóng là `text` +
CHECK; FK đều `ON DELETE RESTRICT ON UPDATE NO ACTION` (FK
composite chủ thêm deferrable như trên); guard raise một thông
điệp generic qua `app.guard_fail`, không `DETAIL`, không giá
trị hàng; cấm cột
secret/plaintext/token/email/name/filename/push/public/
attestation/assertion/digest/password/PII/path/grant/wipe
(checker quét từ cấm trên code đã strip comment/string;
`policy` không cấm vì trục kết cục mang nó); không
role/grant/RLS, không runner, không `DEFAULT` nào — mọi giá
trị do tầng gọi cấp. Cửa sổ đồng hồ DB [−300 giây, +60 giây]
tại đúng hai điểm: mốc genesis và mỗi mốc đổi cấu hình ghi
mới, chống backdate/future-date một lần đổi; chuyển chủ thuần
không ghi mốc mới nên không bị cửa sổ này. Giao dịch chờ quá
cửa sổ phải fail và thử lại mốc tươi, kết cục không-ghi (thử
lại exact) không bị ảnh hưởng.

## Guard trong DB (SC-B1..SC-B6)

### SC-B1 — Genesis

INSERT chỉ genesis: `generation = 1`, mọi trục thao tác cuối
null, `created_at = last_event_at` trong cửa sổ đồng hồ, và
bằng đúng `spaces.created_at` với chủ khớp `spaces.owner`
đọc dưới `FOR SHARE` (chuyển chủ đồng thời tuần tự hóa):
genesis muộn cho space tạo ngoài cửa sổ không
backdate/fresh-date được; backfill là slice riêng thay guard
tường minh. Trục cấu hình genesis là lựa chọn tường minh của
chủ, chỉ bị CHECK đóng ràng buộc — DB không tự cấp quyền tạo
(quota sở hữu, sẵn sàng cloud, bundle genesis nguyên tử thuộc
tầng gọi).

Residual tường minh trong chính cửa sổ 300 giây đó, không
siết thêm ở slice này: guard **không** phân biệt được bundle
tạo thật với genesis chèn sau khi đã chuyển chủ (chủ khớp chủ
sống mới, trục chọn tại lúc chèn, `created_at` vẫn là mốc tạo
space) — điều kiện tiên quyết kiểu `policy_version = 1`/
`epoch = 1` không có trong domain `create` (domain không nhận
hai hàng rào đó) và sẽ chặn luôn genesis phục hồi sau bất kỳ
lần tiến hàng rào nào, nên không bịa thêm; và **không** chặn
genesis born-expired, tức hạn `from_creation` mà deadline
(`created_at` + duration, duration ≥ 1 giây đúng domain) đã
qua so đồng hồ DB tại lúc chèn vì `created_at` được phép lùi
tới 300 giây — domain so deadline với mốc tạo (`now` lúc tạo,
duration dương nên deadline luôn sau mốc tạo), không so với
đồng hồ lúc ghi, siết theo đồng hồ ghi sẽ làm duration ngắn
hợp lệ của domain đua với đồng hồ DB. Cả hai thuộc bundle tạo
nguyên tử của tầng gọi và đường hết hạn vòng đời: tầng gọi
không bao giờ chèn genesis ngoài bundle tạo, và vòng đời xét
deadline `from_creation` ≤ `now` là đã tới hạn bất kể mốc
chèn hàng cấu hình, không cấp lời mời/lease qua deadline đó.

### SC-B2 — CAS hai chuyển đóng, cấm DELETE

UPDATE là CAS đúng +1 `generation`; `space_id` và `created_at`
bất biến mọi chuyển; DELETE bị cấm mọi trạng thái — hàng cấu
hình sống cùng space. Đúng một trong hai chuyển:

- **Đổi cấu hình** (chủ không đổi): chủ trục bằng chủ sống
  trên hàng `spaces` đọc `FOR SHARE` cùng `policy_version`
  sống trong cùng lần đọc khóa đó; `last_event_at` không lùi
  và trong cửa sổ đồng hồ; luôn ghi thao tác cuối đủ 5 trục với
  id mới so thao tác đã ghi trước (phát lại thao tác cuối fail
  tại đây — thử lại exact là kết cục không-ghi của tầng gọi,
  không bao giờ tới UPDATE này); actor là chủ hiện tại;
  `applied` **iff** trục cấu hình khác (bốn quyền, access mode,
  triple thời hạn, watermark, cache, chính sách thiết bị lạ —
  so null-safe từng trục), `no_change` **iff** trục bằng hệt;
  `resulting_policy_version` không lùi so kết cục đã ghi trước,
  tăng thật (`>`) khi `applied`, và **ghim vào
  `policy_version` sống** vừa đọc: `no_change` bằng đúng bản
  sống, `applied` thuộc {bản sống, bản sống + 1} — bằng bản
  sống khi bundle đã tăng `policy_version` trên hàng `spaces`
  trước hàng này (đúng thứ tự lớp 5), bằng bản sống + 1 khi
  bundle tăng sau hàng này nhưng vẫn trong giao dịch; snapshot
  stale dưới bản sống và nhảy qua một lần tăng đều fail tại
  guard, và hai `applied` trong một giao dịch bắt buộc có lần
  tăng ở giữa (kết cục thứ hai phải lớn hơn kết cục thứ nhất
  mà vẫn nằm trong {sống, sống + 1}). Tiến thêm ngoài cấu hình
  sau hàng này vẫn hợp lệ: validator SC-B5 chỉ chặn kết cục
  vượt bản sống cuối, bản sống chỉ tăng nên lần tiến thêm đó
  không làm vỡ validator. DB vẫn không phân biệt được lần tăng
  đã áp trước hàng này với bản sống đã cao sẵn từ hiệu ứng
  trước (residual mục Nghĩa vụ tầng gọi).
- **Chuyển chủ thuần** (chủ đổi): chỉ trục chủ di chuyển, và
  di chuyển tới đúng chủ đã ghi trên hàng `spaces` (bundle áp
  dụng chuyển chủ ở đó trước, cùng giao dịch); trục cấu hình,
  toàn bộ thao tác cuối và `last_event_at` giữ exact từng trục.
  Chuyển chủ không phải đổi cấu hình: không ghi thao tác, không
  tiến mốc sự kiện, không bị cửa sổ đồng hồ, và thao tác cuối
  vẫn có thể thuộc chủ cũ. `policy_version` vòng đời tự tăng
  theo đường chuyển chủ của vòng đời, ngoài slice này.

Mọi UPDATE khác — đổi chủ kèm trục/thao tác/mốc, ghi không
chuyển nào, sửa `space_id`/`created_at`, nhảy `generation` —
đều fail tại guard.

### SC-B3 — Cổng thời hạn fail-closed

Mirroring `check_expiry_transition` của domain, với mốc sự
kiện mới đứng vai `now` của domain (bị cửa sổ đồng hồ ràng
buộc) và `current_joined_at` đọc từ hàng `space_memberships`
slice 0007 **dưới `FOR SHARE`, sau khóa `FOR SHARE` hàng
`spaces` của SC-B2, đúng thứ tự spaces → membership** của giao
thức lớp 5 (giao thức khóa hàng đó trước hàng này; khóa chia
sẻ giữ tới cuối giao dịch nên join/departure đồng thời không
di chuyển mốc tham gia dưới cổng; space không có hàng
membership thì đổi cấu hình fail tại đây). Deadline
tính bằng epoch số học `numeric` (mốc gốc + duration), không
cộng interval trên `timestamptz`, nên không tràn miền mốc;
`from_join` khi chưa ai tham gia thì chưa có deadline tính
được — không đồng nghĩa không giới hạn, tầng gọi không cấp
lease `time_limited` ở trạng thái đó. Trên chuyển đổi cấu
hình:

- Đề xuất `time_limited` mà deadline tính được ≤ mốc sự kiện
  mới bị từ chối kể cả khi triple thời hạn không đổi (đổi trục
  khác hay ghi `no_change`): space giới hạn thời gian đã tới
  hạn không đổi cấu hình qua đường này nữa. Đổi trục khác giữ
  nguyên thời hạn ở chế độ không phải `time_limited` vẫn xét
  bình thường.
- Triple thời hạn thay đổi mà deadline hiện tại tính được đã
  ≤ mốc sự kiện mới bị từ chối: không kéo dài/rút ngắn/bỏ
  hạn/đổi mốc đếm/đổi hành vi sau khi tới hạn, không hồi sinh
  qua đổi cấu hình; gia hạn đi đường vòng đời.
- Đã có thành viên (`current_joined_at` không null): đổi mốc
  đếm bị chặn cả hai chiều, và thời hạn thêm mới — kể cả bỏ
  hạn rồi thêm lại hai bước — chỉ được `from_join`,
  `from_creation` bị chặn fail-closed chờ Smith, đúng điểm chờ
  của domain.
- Triple thay đổi mà deadline đề xuất tính được ≤ mốc sự kiện
  mới bị từ chối: hết hạn ngay tại chỗ, nhất là hành vi
  `delete_space`, không đi vòng qua cổng xóa/hết hạn vòng đời.

### SC-B4 — Giao thức ghi và thứ tự khóa

Một giao dịch cho mỗi bundle thao tác: aggregate nguồn (vòng
đời + membership + cấu hình + lời mời) + audit/outbox + sổ
khử trùng; một phía lỗi hủy toàn bộ. Phải phân biệt **đầu sổ**
với **mục sổ**: đầu sổ của các lớp 1 (thao tác account), 2
(thao tác space), 4 (thiết bị/chỉ thị — gồm đầu sổ chỉ thị
thiết bị của thành viên mà hiệu ứng tắt cache ghi mục xóa
cache vào), 4b (nhật ký account), 4c (nhật ký space) và 4d
(quota) — những sổ bundle chạm tới — khóa/ghi theo thứ tự lớp
đó **trước** lớp 5; còn mục audit, mục outbox và mục sổ thao
tác (khử trùng) chỉ ghi **sau** lớp 5, không khóa đầu sổ lần
đầu ở bước ghi mục đó. Trong lớp 5 (aggregate nguồn): **hàng
`spaces` trước** (khóa + áp dụng chuyển vòng đời, tăng
`policy_version` +1 khi `applied`, và/hoặc đổi chủ), **hàng
`space_memberships` thứ hai**, **hàng `space_configurations`
thứ ba** (CAS +1 một trong hai chuyển SC-B2), **hàng
`space_invites` thứ tư** (hủy ô lời mời đang chờ khi đổi thật
mà chưa có thành viên), rồi mới tới các mục audit/outbox/sổ
thao tác ở trên. Guard dựa vào thứ tự này: SC-B2 đọc chủ sống
và `policy_version` sống dưới `FOR SHARE` hàng `spaces` trước,
bắt actor đổi cấu hình là chủ đó, ghim kết cục vào bản sống đó
(`no_change` bằng, `applied` bằng hoặc +1, nên tăng trước hay
sau hàng này đều hợp lệ) và chuyển chủ thuần đi sau chủ đã đổi
trên `spaces`; SC-B3 đọc `current_joined_at` từ hàng membership
dưới `FOR SHARE` thứ hai, hàng đã khóa trước; validator
SC-B5 kiểm lại trạng thái tại commit nên tăng `policy_version`
(kể cả tiến thêm sau hàng này) và mục sổ thao tác được ghi
quanh hàng này theo thứ tự bundle.
Nhiều chuyển trong một giao dịch lặp bước CAS theo thứ tự hiệu
ứng (chẳng hạn chuyển chủ thuần rồi đổi cấu hình của chủ mới
là hai bước +1). Thử lại exact không ghi gì cả: tầng gọi nhận
diện bằng fingerprint/sổ khử trùng và kiểm thẩm quyền hiện tại
+ bằng chứng tươi phía domain, DB không có đường ghi thử lại.
Genesis nằm trong bundle tạo space cùng giao dịch (space, vòng
đời, ô lời mời, membership, cấu hình).

### SC-B5 — Validator deferred tại commit

Constraint trigger deferred trên `space_configurations`
(INSERT/UPDATE; DELETE đã bị guard cấm) đọc lại trạng thái sắp
commit và bắt: chủ khớp hàng `spaces`; `resulting_policy_version`
không vượt `policy_version` sống của `spaces` (kết cục ghi
trước không thể ở tương lai của hàng rào; bằng hoặc thấp hơn
đều hợp lệ vì hàng rào còn tiến ngoài cấu hình, kể cả tiến
thêm sau hàng cấu hình trong cùng giao dịch — bản sống chỉ
tăng nên không vỡ validator); và sàn `generation` theo hình
dạng (không thao tác thì mốc sự kiện bằng mốc tạo, có thao tác
thì `generation` ≥ 2). Bên cạnh hình dạng cuối đó, **mỗi
snapshot xếp hàng tự bắt mục sổ của chính nó**: constraint
trigger xếp một lần gọi cho mỗi phiên bản hàng INSERT/UPDATE,
và mỗi lần gọi bắt **mục sổ thao tác space tồn tại** cho đúng
`NEW.last_operation_id` của snapshot đó
(`space_operation_ledger_entries` đúng `(space_id,
operation_id)`), snapshot thao tác null (genesis, hoặc chuyển
chủ trước mọi lần đổi) thì bỏ qua. Đổi cấu hình hai bước trong
một giao dịch mà mục sổ của thao tác trung gian bị bỏ rơi
không commit được nấp sau thao tác cuối, và snapshot chuyển
chủ thuần bắt lại mục sổ của thao tác nó mang exact. Kiểm chủ/
kết cục giữ ở hàng cuối: snapshot trung gian hợp lệ thuộc chủ
trước lần chuyển chủ sau đó trong giao dịch, kết cục trung
gian bị chuỗi đơn điệu của guard chặn qua kết cục cuối.
Fingerprint/family/kind/outcome/`resulting_generation`/
`recorded_at` của mục sổ cố ý không so ở đây: slice 0001
không đóng các trục text đó cho họ này, chỉ pattern của chúng,
nên không bịa taxonomy chuỗi; `generation` của snapshot
chuyển chủ cũng không phải generation thao tác mang theo đã
ghi, và đẳng thức `recorded_at` mục sổ với mốc sự kiện cấu
hình chưa được chốt ở tầng SQL — khử trùng vĩnh viễn A-B-A và
so exact các trục kết quả là giao thức sổ của tầng gọi. Actor
cố ý **không** so với chủ hiện tại: sau chuyển chủ thuần thao
tác cuối thuộc chủ cũ là hợp lệ, thử lại nó sau đó lệch kết
cục đã ghi và bị domain từ chối fail-closed.
Validator một mình không phải toàn bộ `rehydrate` domain: lịch
sử chuyển trạng thái do guard bảo đảm lúc ghi và không quét
lại ở đây; validator + guard + CHECK cùng nhau mới phản chiếu
trạng thái commit. Trigger chỉ nằm trên bảng cấu hình nên space
không có hàng cấu hình, và chuyển chủ chỉ ghi hàng `spaces` mà
không ghi cấu hình, đều vô hình ở đây: space ⇒ cấu hình và
bundle chuyển chủ đầy đủ là nghĩa vụ giao dịch tầng gọi
(residual).

### SC-B6 — Quy ước slice và checker

Lỗi guard generic một mã qua `app.guard_fail`, không `DETAIL`,
không phân biệt space không tồn tại, tuple sai hay chuyển bị
cấm ở tầng DB; mã công khai duy nhất
`space.configuration_not_available` do domain/tầng gọi quyết,
DB không suy mã công khai từ lỗi. Vi phạm unique/FK/CHECK là
lỗi PostgreSQL riêng, không phải lỗi guard generic đó: tầng
gọi map chúng sang mã generic phía ngoài và redact tên
constraint/SQLSTATE/`DETAIL`/định danh khỏi API/log. Không
`DEFAULT`, không role/grant/RLS, không runner, không cột cấm
như mục quy ước, không `updated_at`/`delete_mode`/
`changed_fields`/evidence/`policy_version` hiện tại. Guard
không chống role có quyền cao/tắt trigger — role/grant/RLS
thuộc slice sau kèm DB thật. Checker tĩnh
(`backend/db/check_static.py`) giữ inventory/hash/marker
SC-B1..SC-B6 và mutation fixture riêng của slice này, hash
0001–0007 không đổi.

## Nghĩa vụ tầng gọi

DB chỉ là hàng rào ghi/commit; mọi thẩm quyền vẫn do domain +
tầng gọi quyết trong cùng giao dịch/CAS, suy từ DB/server,
không bao giờ từ request:

- **Bundle `policy_version` +1 và hiệu ứng đúng một lần:** đổi
  thật phát `AdvanceSpacePolicyVersion { from, to = from + 1 }`
  — tầng gọi tăng `policy_version` của vòng đời/hàng `spaces`
  từ đúng `from` lên `to` trong **cùng giao dịch**/CAS
  `generation` của hàng này, lệch `from` là rollback toàn bộ,
  không tăng mù; audit `ConfigurationChanged` kèm tập trường
  đã đổi suy ra lúc ghi, thông báo thành viên trước lần xem kế
  tiếp (outbox enqueue cùng giao dịch, chốt người nhận tại
  thời điểm sự kiện), xóa cache thành viên khi tắt cache qua
  sổ chỉ thị thiết bị lớp 4 (đích từng thiết bị chốt tại thời
  điểm sự kiện), hủy lời mời đang chờ khi chưa có thành viên,
  đồng bộ bản sao cấu hình ở aggregate khác (ảnh chụp lease) —
  mọi hiệu ứng thực thi đúng một lần cùng lần ghi, lệch một
  nơi là hai nguồn sự thật. `no_change` ghi thao tác + tăng
  `generation` nhưng không hiệu ứng nào, không audit, không
  tăng `policy_version`. DB ghim kết cục vào hàng rào sống lúc
  ghi (`no_change` bằng bản sống, `applied` bằng bản sống khi
  tăng trước hàng này hoặc bản sống + 1 khi tăng sau, vẫn
  trong giao dịch; tiến thêm sau đó không vỡ validator) và
  chặn kết cục vượt hàng rào sống tại commit cùng `applied`
  không tăng thật so kết cục trước; DB không chứng minh bundle
  đã tăng đúng +1 từ đúng `from` — lần tăng áp trước hàng cấu
  hình không phân biệt được với hàng rào đã cao sẵn từ hiệu
  ứng trước — hay hiệu ứng đã chạy: đó là giao thức tầng gọi.
- **Bằng chứng và thẩm quyền:** ủy quyền vòng đời
  `RevokeOrConfigure` và cổng xác thực lại §4.4
  `ChangeSpaceConfiguration` (máy chính + mật khẩu két/sinh
  trắc), cả hai bằng chứng gắn space/chủ thể/thiết bị/id thao
  tác/fingerprint cấu hình đề xuất, cửa sổ ≤ 300 giây chứa
  `now` và không quan sát trước mốc sự kiện cuối, tiêu hao
  `SensitiveOperationId` nguyên tử; pha vòng đời, trạng thái
  tài khoản/tư cách/thiết bị (active, máy chính), epoch và
  thành viên kỳ vọng/mốc tham gia đối chiếu chéo ảnh chụp ↔
  bằng chứng — DB không lưu và không kiểm bằng chứng, pha hay
  trạng thái nào trong số này. Mint sai ở tầng gọi vẫn là đổi
  cấu hình giả; Security kiểm call-site khi nối thật.
- **Khử trùng vĩnh viễn A-B-A:** `(space_id, operation UUID)`
  trên sổ thao tác space, tra trước thao tác, ghi mục sổ sau
  kết cục cùng giao dịch (genesis cấu hình là mục sequence 1
  của bundle tạo space theo domain; DB không kiểm mục genesis
  vì không lưu id thao tác tạo). DB chỉ nhận diện id thao tác
  cuối khác id trước và validator bắt mục sổ của **từng
  snapshot** thao tác (kể cả trung gian, null bỏ qua) tồn tại
  tại commit, không so fingerprint/family/kind/outcome/
  `resulting_generation`/`recorded_at`; thử lại exact còn là
  thao tác cuối trình
  bằng chứng tươi nhận kết cục đã ghi không ghi, `policy_version`
  ảnh chụp phải bằng đúng kết cục đã ghi.
- **Genesis, chuyển chủ và backfill:** space ⇒ hàng cấu hình
  genesis cùng bundle tạo space, không bao giờ chèn genesis
  ngoài bundle đó — trong cửa sổ 300 giây DB không phân biệt
  được genesis sau chuyển chủ hay genesis born-expired
  (`from_creation` deadline đã qua so đồng hồ ghi) với bundle
  tạo thật (SC-B1), vòng đời xét deadline đó là đã tới hạn;
  bundle chuyển chủ phải ghi chuyển chủ thuần trên hàng này
  cùng giao dịch với đổi chủ vòng đời/`spaces` (kèm rời hệ
  thống membership nguyên nhân chuyển chủ); backfill cấu hình
  cho space có trước 0008 chưa thiết kế, genesis muộn bị thu
  hẹp còn cửa sổ đồng hồ quanh mốc tạo space.
- **Hạn suy ra:** deadline/​chế độ deadline lời mời lấy từ
  domain (`expiry_deadline`/`invite_deadline_mode`), không tự
  cộng duration ở tầng gọi; không cấp lease `time_limited` khi
  deadline chưa tính được.
- **Vận hành:** rate-limit endpoint đổi cấu hình như mọi
  endpoint nhạy cảm; không cache aggregate qua request,
  `rehydrate` đối chiếu hàng rào kỳ vọng độc lập trong giao
  dịch; `Debug`/lỗi đã che, cấm đưa ra API/log — gồm map lỗi
  unique/FK/CHECK (lỗi PostgreSQL riêng) sang mã generic và
  redact tên constraint/SQLSTATE/`DETAIL`/định danh; quyền xem
  cấu hình thuộc tầng gọi.

## Bảo mật và riêng tư

Bảng chỉ chứa trục cấu hình đóng, định danh mờ, kết cục và mốc:
không khóa, không nội dung/tên tệp, không email/PII, không
bằng chứng. Quyền thành viên/chế độ truy cập/thời hạn vẫn là
metadata nhạy cảm (lộ chính sách chia sẻ của chủ) nên quyền
xem, redact log/`DETAIL` và role/grant/RLS thuộc slice sau.
Lỗi guard generic một mã: gắn kết sai, space không tồn tại và
chuyển bị cấm không phân biệt được ở tầng DB, khớp mã công
khai duy nhất của domain; vi phạm unique/FK/CHECK là lỗi
PostgreSQL riêng nên tầng gọi phải map sang mã generic đó và
redact tên constraint/SQLSTATE/`DETAIL`/định danh, không để
chúng thành oracle phân biệt. Khóa `FOR SHARE` hàng space
(chủ + `policy_version` sống) rồi hàng membership đúng thứ tự
đó + FK composite chủ deferred + validator deferred theo từng
snapshot chống ghi cấu hình lệch chủ/hàng rào, mốc tham gia bị
di chuyển và mục sổ trung gian bị bỏ rơi dưới chuyển chủ/join
đồng thời; cổng thời
hạn trong DB chống hồi sinh space đã tới hạn và đổi mốc đếm
sau tham gia kể cả khi tầng gọi mint bằng chứng sai. Guard
không chống role quyền cao, và DB không chứng minh được bằng
chứng đã mint đúng.

## Phương án khác

- **Lưu `policy_version` hiện tại/`delete_mode` trên hàng cấu
  hình:** đọc một hàng nhưng nhân đôi thẩm quyền vòng đời/hàng
  `spaces` và tự mâu thuẫn khi lệch, trái domain. Đã chọn chỉ
  giữ kết cục thao tác cuối và đối chiếu hàng `spaces`.
- **Cột `proposed`/`changed_fields`/`recorded_at` riêng:**
  trùng trục hiện tại/`last_event_at` theo bất biến domain,
  thêm trục phải giữ exact và bề mặt riêng tư. Đã chọn suy ra.
- **FK thiết bị cho thao tác cuối:** chặt hơn nhưng kéo sổ
  thiết bị 0002 thành tiền điều kiện và không chứng minh máy
  chính/active. Đã chọn UUID mờ như các slice trước.
- **FK chủ tức thời thay vì deferred:** đơn giản hơn nhưng
  chặn thứ tự ghi `spaces` trước trong bundle chuyển chủ mà
  giao thức khóa lớp 5 bắt buộc. Đã chọn deferrable initially
  deferred + guard bắt thứ tự.
- **Unique id thao tác toàn cục:** chặn dùng lại mạnh hơn nhưng
  vượt domain (khử trùng theo khóa space ở sổ riêng). Đã chọn
  đúng PK, validator bắt mục sổ của từng snapshot thao tác.
- **Trần duration theo domain `i64`:** không trần thì deadline
  epoch vẫn tính được bằng `numeric`, nhưng cấu hình hạn hàng
  tỉ năm là vô nghĩa sản phẩm và nới bề mặt lạm dụng. Đã chọn
  trần nháp 315360000 chờ ratify.

## Ánh xạ còn lại → phần sau

Vòng đời space đầy đủ (pha, chế độ xóa, gia hạn sau tới hạn),
lease/wiring access mode ba yêu cầu co-online, lời mời hủy khi
đổi cấu hình wiring, thông báo thành viên trước lần xem (tập
trường thông báo chờ Smith), audit wiring `ConfigurationChanged`,
khóa/QR và watermark thật (FR-10), mục/upload, cloud/backup/
transfer, danh tính/xác thực, role/grant/RLS, migration runner
+ lịch sử, backfill cấu hình cho space có trước 0008. Bảng ánh
xạ đầy đủ ở các design note trước.

## Kế hoạch chia việc

Slice này đúng 4 file: migration 0008, design note này, mở
rộng `check_static.py`, cập nhật `backend/db/README.md`. Vòng
Dev không commit/push; Reviewer/Security/Tester duyệt tiếp,
Tech Lead chốt commit. Áp dụng thật chờ môi trường DB
dùng-một-lần ở G1 kèm kiểm thử tích hợp CAS/đua/trigger/
deadlock/EXPLAIN.

## Kiểm thử

- `python3 backend/db/check_static.py`: inventory/hash/marker
  SC-B1..SC-B6/fixture riêng 0008, hash 0001–0007 không đổi
  (gồm mutation: genesis generation 2/có thao tác cuối/lệch mốc
  tạo space/lệch chủ, CAS +2, `applied` không đổi trục hoặc
  `no_change` đổi trục, `resulting_policy_version` lùi/không
  tăng khi `applied`/vượt hàng rào sống, chuyển chủ kèm trục/
  thao tác cuối/mốc sự kiện, sửa thời hạn sau hạn, đổi mốc đếm
  sau tham gia, thêm hạn `from_creation` sau tham gia,
  deadline đề xuất đã tới, `time_limited` thiếu triple, triple
  nửa vời, id thao tác tái dùng, actor không phải chủ, DELETE,
  sửa `space_id`, backdate nới cửa sổ, trần duration/sàn
  `applied` yếu đi, bỏ kiểm mục sổ validator, mục sổ trung
  gian nấp sau hàng cuối, đảo kiểm snapshot sang null, bỏ khóa
  `FOR SHARE` membership, bỏ khóa `FOR SHARE` đọc
  `policy_version` sống, `no_change` lệch bản sống, `applied`
  nhảy qua một lần tăng hoặc stale dưới bản sống, FK chủ thành
  tức
  thời, validator immediate, cột email/token/name, ALTER,
  identifier quoted lẫn hoa/thường; chấp nhận từ cấm chỉ trong
  comment cùng reformat thuần túy). Số liệu chạy thật ghi ở báo
  cáo Dev, không ghi cứng vào tài liệu này để tránh stale.
- `cargo test` domain `space_config` để xác nhận slice không
  chạm domain.
- Chưa có kiểm thử PostgreSQL thật: parse/apply, CAS/đua,
  trigger, deadlock thứ tự khóa, EXPLAIN đều chờ G1. Checker
  tĩnh không phải bằng chứng áp dụng được.

## Residual

- Bundle tăng `policy_version` +1 từ đúng `from` và hiệu ứng
  đúng một lần (audit/thông báo/xóa cache/hủy lời mời/đồng bộ
  bản sao lease) là giao thức tầng gọi: DB ghim kết cục vào
  hàng rào sống lúc ghi (`no_change` bằng, `applied` bằng khi
  tăng trước hoặc +1 khi tăng sau hàng cấu hình, tiến thêm sau
  đó không vỡ validator), chặn kết cục vượt hàng rào sống tại
  commit, `applied` không tăng thật so kết cục trước và bundle
  quên mục sổ của bất kỳ snapshot thao tác nào; nhưng lần tăng
  áp trước hàng cấu hình không phân biệt được với hàng rào đã
  cao sẵn từ hiệu ứng trước, không chứng minh bundle đã tăng
  đúng từ `from`.
- Bằng chứng ủy quyền/xác thực lại, trạng thái tài khoản/thiết
  bị (máy chính, active), pha vòng đời và epoch không kiểm ở
  DB này; mint sai ở tầng gọi là đổi cấu hình giả, bù bằng
  domain tự kiểm chủ/thiết bị/trạng thái trên ảnh chụp của nó
  và Security kiểm call-site khi nối thật.
- Space ⇒ cấu hình và bundle chuyển chủ đầy đủ là nghĩa vụ
  tầng gọi: trigger chỉ trên bảng cấu hình nên space thiếu
  hàng cấu hình, hay đổi chủ chỉ trên hàng `spaces`, không bị
  slice này chặn; backfill space có trước 0008 chưa thiết kế,
  genesis muộn bị thu hẹp còn cửa sổ đồng hồ quanh mốc tạo
  space, và trong cửa sổ đó genesis sau chuyển chủ (chủ khớp
  chủ sống mới) cùng genesis born-expired (`from_creation`
  deadline đã qua so đồng hồ ghi, duration vẫn ≥ 1 giây sau
  mốc tạo đúng domain) không bị DB phân biệt/chặn — bundle tạo
  nguyên tử và đường hết hạn vòng đời sở hữu, xem SC-B1.
  Tương tự mục sổ genesis của bundle tạo space không kiểm ở DB.
- Khử trùng thao tác vĩnh viễn A-B-A ngoài DB này: DB chỉ chặn
  id thao tác cuối trùng id trước và bắt mục sổ của từng
  snapshot thao tác tồn tại (null bỏ qua; không so fingerprint/
  family/kind/outcome/`resulting_generation`/`recorded_at` vì
  taxonomy chuỗi của sổ 0001 chưa đóng cho họ này và generation
  snapshot chuyển chủ không phải generation thao tác đã ghi);
  id cũ hơn dùng lại với mục sổ cũ còn đó vẫn cần sổ tầng gọi
  phân loại.
- Trần duration 315360000 và trần `generation`/
  `resulting_policy_version` 1000000000 là nháp chưa ratify
  trong khi domain cho `i64`/`u64` rộng hơn: ghi chạm trần DB
  bị CHECK từ chối fail-closed, chốt lại trước dữ liệu thật
  như các slice trước. Backdate trong cửa sổ 300 giây còn khả
  thi như mọi slice; cổng thời hạn dùng mốc sự kiện làm `now`
  nên lệch tối đa cửa sổ đó so đồng hồ DB.
- Chi phí validator (đọc lại hàng + tra mục sổ theo PK cho mỗi
  snapshot xếp hàng), tranh
  chấp khóa lớp 5 `spaces → memberships → configurations →
  invites` và FK composite deferred chưa đo; parse/apply,
  đua CAS, deadlock toàn bundle và EXPLAIN chờ DB thật ở G1.
  Role/grant/RLS thuộc slice sau kèm DB thật; guard không
  chống role quyền cao/tắt trigger.
- Điểm chờ Smith của domain giữ nguyên, đóng fail-closed:
  thông báo thành viên cho mọi thay đổi thật hay tập hẹp hơn,
  đổi mốc đếm sau tham gia, gia hạn sau tới hạn qua vòng đời,
  giới hạn/TTL cache FR-09a, bí danh watermark. Slice này
  không quyết định thay các điểm đó.
