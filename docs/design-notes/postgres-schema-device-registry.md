# Design note: PostgreSQL schema thiết bị tin cậy (slice 0002)

- **Issue/Epic:** DuetVault backend persistence, slice thiết bị
  tin cậy (`device_registry`)
- **Tác giả:** Dev (phần schema device registry)
- **Người duyệt:** Tech Lead (đã duyệt slice duy nhất này);
  Reviewer / Security Bug Hunter / Tester duyệt tiếp trong vòng vai
- **Trạng thái:** Nháp
- **Liên quan:** design note slice 0001
  (`postgres-schema-foundation.md`, giao thức CAS/giao dịch/thứ
  tự khóa và quy ước schema dùng lại nguyên vẹn), domain
  `device_registry` (`AccountDeviceRegistryRecord`,
  `DeviceOperationFingerprint`), `cto_policy` CTO-DEVICE-01
  (`MAX_TRUSTED_DEVICES = 10`,
  `DEVICE_ENROLLMENT_MAX_PER_WINDOW = 3`,
  `DEVICE_ENROLLMENT_WINDOW_SECS = 86400`)

> **Giới hạn bằng chứng.** Đây là nháp thiết kế kèm một file SQL
> nháp (`backend/db/migrations/0002_device_registry.sql`). Chưa
> có DB thật, chưa chạy container, SQL chưa được PostgreSQL
> parse hay áp dụng, và tài liệu này **không phải bằng chứng
> G0/G1**, không tick gate nào. Mọi khẳng định "DB bảo đảm X"
> dưới đây nghĩa là "schema nháp được viết để bảo đảm X khi
> được áp dụng đúng sau slice 0001", chưa được chứng minh trên
> PostgreSQL 17 thật.

## Vấn đề

Slice 0001 cố ý để `leases.device_id` và
`owner_approval_consumptions.device_id` chưa có khóa ngoại vì
chưa có bảng thiết bị: một lease có thể trỏ tới định danh thiết
bị không thuộc tài khoản nào, hoặc thuộc tài khoản khác. Domain
`device_registry` đã chốt aggregate sổ thiết bị tin cậy — con
trỏ máy chính duy nhất, mục thiết bị `Active`/`Revoked`, ba thao
tác đóng enroll/revoke/promote, fingerprint thao tác cuối cho
thử lại exact, trần 10 thiết bị active và tần suất đăng ký
3 lần/24 giờ — nhưng tự nó không thực thi được tính nguyên tử
hay các trần đó dưới ghi đồng thời. Slice này ánh xạ đúng
aggregate đó, không hơn: không chỉ thị thiết bị
(`device_directive`), không cấp khóa thiết bị, không vật liệu
xác thực khẳng định (G2), không hồ sơ thiết bị.

## Đề xuất

### Phạm vi slice

Hai bảng mới trong schema `app`, đúng hai `ALTER TABLE ADD
CONSTRAINT` khóa ngoại composite lên bảng của slice 0001, một
file SQL thuần PostgreSQL 17, `BEGIN … COMMIT`, không
role/grant/runner/dependency, áp dụng chỉ sau slice 0001 (cần
`app.accounts`, `app.leases`,
`app.owner_approval_consumptions` và `app.guard_fail`):

| Đối tượng | Vai trò trong slice |
| --- | --- |
| `account_device_registries` | Đầu sổ, một hàng mỗi tài khoản: `account_id` PK + FK tới `accounts`, `primary_device_id` NOT NULL, `generation` 1..1000000000, `created_at`, `last_event_at >= created_at`, **không** `updated_at` (mốc sự kiện cuối chính là trục đó), và thao tác cuối đã ghi trải phẳng thành cột. |
| `account_devices` | Một hàng cho mỗi thiết bị từng đăng ký, kể cả đã thu hồi: PK (`account_id`, `device_id`), UNIQUE `device_id` toàn cục, FK `account_id` tới đầu sổ, `status` ∈ {`active`, `revoked`}, `enrolled_at`, `revoked_at` có mặt đúng khi `revoked` và `>= enrolled_at`. Không cột vai/tên/model/nền tảng: vai suy từ con trỏ + trạng thái. |
| `fk_leases_account_device`, `fk_owner_approval_consumptions_account_device` | Đúng hai ALTER của slice: FK composite (`account_id`, `device_id`) → `account_devices` (`account_id`, `device_id`), `ON DELETE RESTRICT ON UPDATE NO ACTION`, kèm index dẫn đầu (`account_id`, `device_id`) trên cả hai bảng. ALTER khác vẫn cấm, checker giữ whitelist đúng hai câu này. |

Vai suy thuần như domain: `active` + đúng con trỏ là máy chính,
`active` khác là thiết bị phụ tin cậy, `revoked` là terminal —
không hồi sinh, định danh đã thu hồi (và mọi định danh từng có
trong sổ, nhờ UNIQUE `device_id` toàn cục) không tái dùng cho
tài khoản nào khác. Thu hồi máy chính **giữ nguyên con trỏ** trỏ
vào mục đã thu hồi; chỉ promote mới dời con trỏ, không thiết bị
phụ nào tự được nâng lên.

### Thao tác cuối trải phẳng và ma trận nullability đóng

Đầu sổ mang thao tác cuối đã ghi đúng các trục của
`DeviceLastOperation` + `DeviceOperationFingerprint`, không
thêm trục nào: `last_operation_id`, `last_operation_kind` ∈
{`enroll`, `revoke`, `promote`}, `last_operation_recorded_at`,
`last_operation_resulting_primary_device_id`, và các trục
fingerprint `last_operation_target_device_id` (ứng viên khi
enroll, đích khi revoke, máy đích khi promote),
`last_operation_from_device_id`,
`last_operation_actor_device_id` (thiết bị phê duyệt/trình
grant), `last_operation_enrollment_method` ∈
{`trusted_device_approval`, `recovery_key`},
`last_operation_reauth_method` ∈ {`vault_password`,
`biometric_current_set`, `recovery_key`},
`last_operation_transfer_path` ∈ {`direct_transfer`,
`backup_restore`}, `last_operation_was_primary` (boolean),
`last_operation_vault_snapshot_id`. Một CHECK ma trận đóng
(`ck_account_device_registries_last_operation_matrix`) khóa
nullability theo từng kind, không trục nào lọt ngoài nhánh:

- **Genesis** (chưa thao tác): `generation = 1`,
  `last_event_at = created_at`, mọi trục thao tác cuối đều null.
- **Mọi thao tác đã ghi:** `generation >= 2`, id/kind/mốc ghi/
  con trỏ kết quả/đích đều NOT NULL,
  `last_operation_recorded_at = last_event_at` và con trỏ kết
  quả bằng con trỏ hiện tại — ngay trong CHECK, guard D-B4 kiểm
  lại lúc ghi.
- **Enroll:** `enrollment_method` NOT NULL; actor có mặt đúng
  khi `trusted_device_approval` và actor ≠ đích, vắng mặt đúng
  khi `recovery_key`; đích ≠ con trỏ kết quả (ứng viên thành
  thiết bị phụ, không tự thành máy chính); from/reauth/đường
  chuyển/`was_primary`/ảnh chụp đều null.
- **Revoke:** actor NOT NULL và ≠ đích; reauth NOT NULL và chỉ
  `vault_password`/`biometric_current_set` ở slice 0002 (slice
  0031 dưới đây nới đúng một nhánh: thêm `recovery_key` chỉ khi
  `was_primary` đúng và đích bằng con trỏ kết quả); `was_primary` NOT
  NULL và bằng đúng (đích = con trỏ kết quả);
  from/enrollment/đường chuyển/ảnh chụp đều null.
- **Promote:** from NOT NULL và ≠ đích, đích = con trỏ kết quả,
  đường chuyển + `vault_snapshot_id` NOT NULL;
  reauth NOT NULL ở cả hai đường: `direct_transfer` thì actor
  = from và reauth mật khẩu két/sinh trắc học;
  `backup_restore` thì actor null và reauth `recovery_key`;
  enrollment/`was_primary` đều null. `IS NOT NULL` tường minh
  là bắt buộc chứ không thừa: `reauth IN (...)` hay
  `reauth = 'recovery_key'` trên giá trị NULL cho NULL, mà
  CHECK chỉ fail khi biểu thức là FALSE — thiếu `IS NOT NULL`
  thì revoke/promote với reauth NULL lọt qua ma trận.

Kết cục đã ghi của domain (`Enrolled`/`Revoked`/`Promoted`)
không có cột riêng: nó suy 1-1 từ `kind`, thêm cột chỉ tạo trục
lệch nhau. `vault_snapshot_id` chưa có FK vì chưa có bảng ảnh
chụp két trong các slice đã duyệt; nó chỉ bị CHECK khác nil
uuid, tính tồn tại thuộc slice backup/transfer sau.

### Bổ sung draft D1/D2/D5 (chưa SQL)

Chưa sửa SQL/checker slice 0002 trong đợt domain này; khi nối persistence phải bổ sung draft fields sau và cập nhật ma trận nullability/guard/validator tương ứng:

- Fingerprint promote thêm `last_operation_snapshot_sequence`, `last_operation_begin_operation_id`, `last_operation_complete_operation_id`, `last_operation_manifest_digest` (32 byte khác 0), `last_operation_restore_completed_at`. Direct transfer mọi trục này null; backup restore mọi trục non-null, sequence dương, begin khác complete và cả hai khác operation promote, actor null, reauth là `vault_password` hoặc `recovery_key` đúng loại khóa khôi phục.
- Promote backup chỉ khi nguồn là máy chính cũ đã `revoked`, `revoked_at <= restore_completed_at <= recorded_at` và `recorded_at - restore_completed_at < 2592000` giây; exact-retry dùng fingerprint đã ghi, không kiểm lại hạn/trạng thái.
- Fingerprint promote thêm ba trục freshness `last_operation_latest_complete_sequence` (sequence dương), `last_operation_writing_present` (boolean), `last_operation_newer_complete_all_unusable` (boolean): direct transfer cả ba null; backup restore cả ba non-null, `writing_present = false`, `latest >= snapshot_sequence > 0` và sequence bằng latest hoặc `newer_complete_all_unusable = true` (fallback qua marker), cùng hạn promote ở trên khi dựng lại. Khẳng định/biên nhận promote mang cùng ba trục mint từ aggregate sao lưu trong cùng giao dịch promote, lệch trục là mismatch/xung đột exact-retry; bằng chứng tươi không lưu, chỉ fingerprint ba trục được lưu.
- Revoke reauth thêm `recovery_key` chỉ khi `was_primary` đúng và đích bằng con trỏ máy chính của bản ghi; khóa khôi phục không thu hồi máy phụ. (Phần revoke này đã có SQL nháp ở slice 0031 dưới đây; các trục promote của mục bổ sung vẫn chưa SQL.) Khẳng định/biên nhận promote là bằng chứng tươi không lưu, chỉ fingerprint exact ở trên được lưu.

### Vòng tròn đầu sổ ↔ mục và con trỏ máy chính

Mục thuộc đầu sổ (`account_devices.account_id` FK tới đầu sổ)
và đầu sổ trỏ một mục (`primary_device_id`) là tham chiếu vòng.
Cả hai chiều không thể khai báo inline trong một file mà không
thêm ALTER thứ ba, trong khi slice này chỉ cho đúng hai ALTER
FK composite lên leases/approval. Lựa chọn của slice: chiều
mục → đầu sổ là FK khai báo thật (mục mồ côi không tồn tại
được, kể cả tức thời), chiều con trỏ được thực thi bằng
validator bundle deferred D-B1 tại commit — tương đương FK
composite (`account_id`, `primary_device_id`) →
`account_devices` về trạng thái đã commit, và là cách duy nhất
tương thích thứ tự ghi đầu-trước-mục của bundle genesis (đầu
sổ ghi trước khi mục genesis tồn tại). Đánh đổi ghi rõ: vi
phạm con trỏ chỉ lộ tại commit thay vì tại câu lệnh, và
validator là trigger chứ không phải ràng buộc khai báo nên
EXPLAIN/kế hoạch xóa dây chuyền của FK thật không áp dụng —
RESTRICT vẫn giữ vì DELETE bị cấm toàn slice (D-B5). Nếu vòng
review muốn FK khai báo thật cho con trỏ, đó là quyết định nới
whitelist ALTER lên ba câu, không tự ý trong slice này.

### Quy ước dùng lại từ slice 0001

Không đổi quy ước nào: uuid do tầng gọi sinh bằng CSPRNG và
truyền tường minh, không default, mọi cột uuid CHECK khác nil
uuid; `generation` `bigint` 1..1000000000, CAS đúng một bước;
mốc `timestamptz` giờ server, tầng gọi cắt về giây nguyên trước
khi ghi; enum `text` + CHECK tập đóng; mọi FK
`ON DELETE RESTRICT ON UPDATE NO ACTION`, cấm CASCADE; tên
snake_case, constraint/index/trigger tiền tố
`pk_`/`uq_`/`ck_`/`fk_`/`ix_`/`trg_`; lỗi guard một thông điệp
generic qua `app.guard_fail`, không giá trị hàng, không
`DETAIL`; mọi function ghim `search_path = ''`, không
`SECURITY DEFINER`; không role/grant/runner.

**Cấm cột nhạy cảm:** slice không có cột
secret/plaintext/token/email/name/filename/push token/public
key/attestation/assertion/wipe/digest, và cũng không cột
vai/tên/model/nền tảng thiết bị. Chỉ định danh, trạng thái,
phương thức/đường chuyển dạng mã đóng, `was_primary` và mốc
thời gian. Checker quét cấm trong code (comment và chuỗi
literal đã strip) đúng các từ của `FORBIDDEN_WORDS_0002` —
gồm `public`; riêng `key` không nằm trong danh sách cấm vì
`PRIMARY KEY`/`FOREIGN KEY` là cú pháp của chính slice, nên
cột kiểu `public_key` bị chặn bởi inventory cột chính xác +
hash đóng băng chứ không bởi quét từ. Thêm một cột như vậy
là fail tới khi được duyệt tường minh.

## Guard trong DB (D-B1..D-B6)

CAS ở tầng gọi không đủ nếu một đường ghi lỗi/độc hại bỏ qua nó,
nên schema nháp tự thực thi các bất biến sau bằng trigger (chưa
parser-verified, xem giới hạn bằng chứng). Thứ tự ghi trong một
giao dịch thao tác là **đầu sổ trước, mục sau** (giao thức dưới)
và guard dựa vào thứ tự đó: guard đầu sổ kiểm trạng thái mục
trước thao tác, guard mục khớp lần ghi mục với thao tác cuối
vừa ghi trên đầu sổ.

- **D-B1 bundle genesis + nhất quán thao tác cuối, deferred:**
  constraint trigger hoãn tới commit
  (`validate_account_device_registry`, trên cả hai bảng) bắt:
  đầu sổ ⇒ ít nhất một mục; tồn tại mục genesis
  `enrolled_at = created_at`; con trỏ máy chính là một mục của
  đúng tài khoản (chiều FK composite deferred ở trên); mọi mục
  `created_at <= enrolled_at <= last_event_at` và
  `revoked_at <= last_event_at`; số mục không vượt
  `generation` và `generation - số mục >= số mục revoked +
  min_promotes` (1 khi thao tác cuối là promote hoặc thiết bị
  tại con trỏ đăng ký sau mốc tạo, ngược lại 0) đúng số học
  rehydrate của domain. Chưa có thao tác cuối ⇒ genesis chính
  xác: `generation = 1`, đúng một mục, mục đó là máy chính
  `active`, `enrolled_at = created_at = last_event_at`, reauth
  vắng mặt. Có thao tác cuối ⇒ mục sổ thao tác tài khoản của
  thao tác cuối phải tồn tại tại commit (mục sổ ghi cuối giao
  dịch thao tác; thiếu lớp này một thao tác đã ghi có thể
  commit không mục sổ rồi định danh của nó được tái dùng
  A-B-A, qua mặt kiểm tái dùng ở D-B4) và nhất quán trạng
  thái cuối:
  enroll đích `active` đăng ký đúng mốc ghi, khác con trỏ,
  actor (nếu phê duyệt thiết bị tin cậy) `active`, reauth vắng
  mặt; revoke đích `revoked` đúng mốc ghi, actor `active` khác
  đích, `was_primary` khớp con trỏ, reauth
  `vault_password`/`biometric_current_set`; promote đích là
  con trỏ `active`, nguồn tồn tại khác đích, chuyển trực tiếp
  actor = nguồn + reauth mật khẩu két/sinh trắc học, khôi phục
  sao lưu nguồn `revoked`, không actor, reauth `recovery_key`
  (validator kiểm reauth theo kind, NULL-safe, như lớp phòng
  thủ sau CHECK ma trận). Diễn đạt đúng về rehydrate:
  validator một mình **không** phải toàn bộ
  `AccountDeviceRegistry::rehydrate` — span tần suất đăng ký
  (mọi bộ 4 mốc non-genesis liên tiếp cách nhau ít nhất
  24 giờ) do guard enroll D-B3 bảo đảm tại lúc INSERT mục và
  validator không quét lại span lịch sử; hợp D-B3 + validator
  D-B1/D-B2 + CHECK ma trận mới tương đương phần rehydrate
  trên trạng thái đã commit.
- **D-B2 trần active hai lớp:** guard INSERT mục enroll đếm
  mục `active` dưới khóa đầu sổ và từ chối ngay khi đã đạt 10
  (CTO-DEVICE-01, máy chính tính trong trần), validator
  deferred bắt lại `1 <= số mục active <= 10` tại commit (sàn
  1 vì thu hồi luôn đòi actor `active` khác đích nên không
  thao tác hợp lệ nào thu hồi được thiết bị active cuối
  cùng). Lớp tức thời là bắt buộc, không chỉ deferred: nếu
  chỉ deferred, một giao dịch có thể enroll thiết bị active
  thứ 11, cấp hiệu ứng cho nó (lease/khóa thiết bị), thu hồi
  một thiết bị khác rồi commit ở đúng 10 — trạng thái cuối
  hợp lệ nhưng lần enroll vượt trần và hiệu ứng của nó đã
  đứng. Thứ tự bundle hợp lệ không bị chặn oan: enroll hợp
  lệ luôn bắt đầu dưới trần, thu hồi-trước-enroll trong cùng
  giao dịch đếm sau thu hồi.
- **D-B3 tần suất đăng ký:** guard INSERT mục (trừ mục genesis)
  khóa đầu sổ `FOR UPDATE` rồi đếm các `enrolled_at` hiện có
  trong cửa sổ trượt nửa mở `(enrolled_at - 24 giờ,
  enrolled_at]` giờ server, trừ đúng một mốc genesis
  `created_at` nếu mốc đó nằm trong cửa sổ và có mục tại mốc
  đó; đếm trước khi chèn đã đạt 3 thì từ chối. Đúng domain:
  thiết bị đã thu hồi vẫn tính, cả hai đường bằng chứng tính
  chung, đăng ký tại đúng `created_at + 24 giờ` không còn tính
  mốc genesis (nửa mở), đăng ký cùng giây với genesis vẫn bị
  tính sau khi trừ một mốc genesis. Khóa đầu sổ tuần tự hóa
  các đăng ký đồng thời của một tài khoản trước khi đếm, nên
  hai giao dịch không cùng lọt qua trần. Cảnh báo ở lần thứ 2
  (`DEVICE_ENROLLMENT_WARN_AT`) là hiệu ứng tầng gọi, không
  phải ràng buộc DB.
- **D-B4 CAS đầu sổ và dời con trỏ:** INSERT đầu sổ chỉ genesis
  (`generation = 1`, chưa thao tác, `last_event_at =
  created_at`, mốc tạo trong cửa sổ đồng hồ D-B6, và
  `created_at` bằng đúng `accounts.created_at` — một mốc
  genesis duy nhất của bundle domain — nên late-genesis cho
  tài khoản tạo ngoài cửa sổ đồng hồ không backdate hay
  fresh-date được; backfill sau này phải thay guard trong
  slice riêng). UPDATE bắt
  buộc: `account_id`/`created_at` bất biến,
  `generation = cũ + 1` đúng một bước, kind NOT NULL, id thao
  tác khác id thao tác cuối trước và chưa từng có trong sổ
  thao tác tài khoản (thử lại exact không ghi lại đầu sổ;
  tái dùng A-B-A bị chặn ngay tại ghi đầu sổ, không chỉ tại
  PK của sổ thao tác — phụ thuộc giao thức mục sổ thao tác
  của thao tác hiện tại ghi cuối giao dịch, sau ghi đầu sổ),
  `last_event_at` đơn điệu không lùi và bằng mốc
  ghi thao tác, con trỏ kết quả bằng con trỏ hiện tại. Con trỏ
  chỉ đổi khi promote, và khi đó from phải là con trỏ cũ, đích
  là con trỏ mới; enroll/revoke giữ nguyên con trỏ (kể cả thu
  hồi máy chính). Guard còn kiểm trạng thái mục **trước** thao
  tác dưới khóa `FOR SHARE`: đích enroll chưa từng tồn tại
  (định danh đã thu hồi không đăng ký lại được), đích
  revoke/promote đang `active`, actor enroll/revoke đang
  `active` (actor promote là chính nguồn, có thể đã `revoked`
  ở đường trực tiếp),
  nguồn promote tồn tại và nguồn khôi phục sao lưu đã
  `revoked` (nguồn chuyển trực tiếp `active` hay `revoked` đều
  được, AC-35). Nhờ đó một lần ghi đầu sổ giả lập lại thao tác
  cũ trên trạng thái cuối không đổi cũng bị chặn, không chỉ
  bundle thiếu mục. Guard còn bắt **bundle thao tác trước
  hoàn chỉnh** trước khi ghi thao tác kế: thao tác đã ghi trên
  đầu sổ phải phản ánh đủ vào mục và mục sổ thao tác tài
  khoản của nó phải đã tồn tại (genesis: đúng một mục máy
  chính `active` tại mốc tạo; enroll: đích `active` đăng ký
  đúng mốc ghi, actor phê duyệt `active`; revoke: đích
  `revoked` đúng mốc ghi, actor `active`; promote: đích là
  con trỏ `active`, nguồn tồn tại, nguồn khôi phục sao lưu
  `revoked`). Validator deferred chỉ thấy thao tác cuối, nên
  thiếu lớp này một giao dịch nhiều thao tác có thể ghi
  enroll/revoke lên đầu sổ, bỏ qua ghi mục, ghi tiếp một thao
  tác bundle hoàn chỉnh rồi commit với thao tác trước thành
  phantom (thiết bị đã ghi thu hồi vẫn `active`, thiết bị đã
  ghi enroll không có trong sổ) trong khi sổ thao tác/hiệu
  ứng của nó đã đứng. Cùng với validator D-B1 bắt mục sổ của
  thao tác cuối tại commit, mọi thao tác đã ghi đều không
  commit được nếu thiếu mục sổ thao tác, nên kiểm tái dùng
  A-B-A ở trên không bị qua mặt bằng cách bỏ mục sổ; DB vẫn
  không kiểm family/fingerprint của mục sổ đó (registry thuộc
  residual slice 0001).
- **D-B5 chuyển trạng thái mục:** mục INSERT chỉ `active` với
  `revoked_at` null, và phải khớp bundle: mục genesis là thiết
  bị tại con trỏ, đăng ký đúng mốc tạo, là mục duy nhất; mục
  enroll khớp đúng đích + mốc ghi của thao tác cuối trên đầu
  sổ vừa ghi. UPDATE duy nhất là `active → revoked` một lần,
  `account_id`/`device_id`/`enrolled_at` bất biến, mốc thu hồi
  khớp đúng đích + mốc ghi của thao tác revoke trên đầu sổ.
  `revoked` không thoát, không hồi sinh. DELETE bị cấm trên cả
  hai bảng của slice; đường xóa hợp pháp/purge sau này phải
  thay guard trong slice riêng đã duyệt.
- **D-B6 quy ước slice:** uuid không default/khác nil, FK
  RESTRICT cấm CASCADE, mốc sự kiện do tầng gọi cấp (tạo đầu
  sổ, ghi thao tác, đăng ký, thu hồi — 4 điểm kiểm) nằm trong
  cửa sổ **[đồng hồ DB − 300 giây, đồng hồ DB + 60 giây]** chống
  future-date/backdate qua mặt cửa sổ đăng ký và trục mốc ghi;
  residual là chính cửa sổ 300 giây đó, giao dịch chờ khóa lâu
  hơn cửa sổ phải retry mốc tươi, thử lại exact tra sổ thao tác
  trước nên không bị ảnh hưởng. Lỗi guard generic không
  `DETAIL`, function `search_path = ''`, không
  `SECURITY DEFINER`.

FK composite lên leases/approval chỉ chứng minh định danh
thiết bị thuộc đúng tài khoản, **không** chứng minh mục còn
`active` lúc cấp lease/phê duyệt: guard lease của slice 0001
không đọc bảng thiết bị và slice này không thêm trigger lên
bảng 0001. Tầng gọi cấp lease/phê duyệt phải kiểm độ tin cậy
(`active`) trong cùng giao dịch dưới khóa đầu sổ/mục (giao thức
dưới); một slice sau có thể thêm guard đó vào DB nếu review
muốn, residual ghi ở cuối.

## Giao thức ghi và thứ tự khóa

Một thao tác nghiệp vụ = đúng một giao dịch DB, theo giao thức
CAS/thử-lại-exact của slice 0001 (tra sổ thao tác tài khoản
theo (`account_id`, `operation_id`) trước, trùng fingerprint
mọi trục thì trả kết cục đã ghi không tăng `generation`, khác
fingerprint thì xung đột). Thứ tự khóa cố định của slice 0001
giữ nguyên: **(1)** đầu sổ thao tác account → **(2)** đầu sổ
thao tác space → **(3)** đầu sổ quota account (giữ chỗ) →
**(4)** các aggregate nguồn còn lại. Sổ thiết bị nằm ở lớp (4);
trong lớp (4), thứ tự của slice này là **đầu sổ thiết bị trước,
mục thiết bị sau**, rồi mới tới các aggregate hiệu ứng xuyên
space (spaces theo `space_id` tăng dần, leases theo `lease_id`
tăng dần, invites/slots), mục sổ thao tác/outbox/audit ghi cuối
trong cùng giao dịch như slice 0001 đã chốt. Không giao dịch
nào khóa ngược thứ tự này; ghi mục mà chưa khóa/ghi đầu sổ là
vi phạm giao thức và guard D-B3/D-B5 sẽ chặn hoặc deadlock
rollback an toàn.

- **Genesis (cùng giao dịch tạo tài khoản + két, FR-01):**
  INSERT `accounts`, bundle sổ thao tác account genesis, INSERT
  đầu sổ thiết bị (`generation = 1`, con trỏ là thiết bị đầu
  tiên, `created_at = last_event_at = now`, mọi trục thao tác
  cuối null), INSERT mục genesis (`active`,
  `enrolled_at = now`, `revoked_at` null). Validator D-B1
  chứng minh bundle tại commit theo chiều đầu sổ ⇒ mục:
  thiếu mục (hay con trỏ không phải mục của tài khoản) thì
  không commit được. Chiều ngược lại slice này **không**
  chứng minh: trigger chỉ nằm trên hai bảng sổ, không có
  trigger trên `accounts` (ngoài phạm vi slice, không tự mở),
  nên tài khoản thiếu đầu sổ vẫn commit được ở tầng DB —
  account ⇒ registry là residual của tầng gọi, giao thức
  genesis cùng giao dịch ở trên là nghĩa vụ tầng gọi chứ
  không phải bất biến DB tự thực thi. Hệ quả phải ghi rõ:
  late-genesis (sinh đầu sổ muộn cho tài khoản đã tồn tại) bị
  thu hẹp bởi guard D-B4 bắt đầu sổ `created_at` bằng đúng
  `accounts.created_at` trong cửa sổ đồng hồ D-B6: tài khoản
  tạo ngoài cửa sổ không sinh đầu sổ muộn được nữa, chỉ còn
  cửa sổ ±300/+60 giây quanh mốc tạo tài khoản nếu tầng gọi
  đã commit tài khoản thiếu đầu sổ. Backfill tài khoản/lease
  có trước slice này thuộc slice riêng thay guard genesis +
  role/grant (ai được INSERT đầu sổ, khi nào), chưa thiết kế
  ở đây. Sổ rỗng không bootstrap bằng OTP/passkey là quy tắc
  tầng gọi/domain.
- **Enroll:** khóa đầu sổ (`SELECT … FOR UPDATE`, lớp 4), domain
  quyết định (ứng viên chưa từng có, phê duyệt/khóa khôi phục,
  trần 10, tần suất), CAS đầu sổ
  `UPDATE … SET generation = $expected + 1, last_event_at = $now,
  last_operation_* = … WHERE account_id = $id AND generation =
  $expected` với con trỏ không đổi, rồi INSERT mục ứng viên
  `active` với `enrolled_at = $now` (guard D-B3 khóa lại đầu sổ
  trong cùng giao dịch và đếm cửa sổ), rồi hiệu ứng cùng giao
  dịch (audit, cấp khóa thiết bị cho máy phụ, thông báo, cảnh
  báo tần suất khi đếm sau đăng ký bằng ngưỡng cảnh báo) qua
  outbox/sổ của các slice tương ứng. Rowcount CAS khác 1 →
  rollback toàn bộ, đọc lại ở giao dịch mới, phân loại lại.
- **Revoke:** khóa đầu sổ, domain quyết định (grant §4.4, đích
  `active` khác actor), CAS đầu sổ như trên với con trỏ **không
  đổi** kể cả khi đích là máy chính, rồi UPDATE mục đích
  `active → revoked` với `revoked_at = $now`, rồi hiệu ứng
  xuyên space ở tầng gọi (dưới) trong cùng giao dịch.
- **Promote:** khóa đầu sổ, domain quyết định (đích phụ
  `active` đã nhận két, đường chuyển + bằng chứng), CAS đầu sổ
  với con trỏ dời từ from (con trỏ cũ) sang đích; không ghi mục
  nào. Hiệu ứng cùng giao dịch: audit, yêu cầu xóa két trên
  máy cũ nếu còn `active` (chỉ thị thiết bị, slice riêng),
  thông báo. Promote không xoay epoch, không hủy phiên/lease
  của máy cũ.
- **Cấp lease/phê duyệt chủ:** ngoài thứ tự khóa slice 0001
  (đầu sổ → space `FOR SHARE` trong guard lease), tầng gọi khóa
  đầu sổ thiết bị `FOR SHARE` ở lớp (4) trước khi INSERT
  lease/approval và kiểm mục (`account_id`, `device_id`) đang
  `active` trong cùng giao dịch, để thu hồi đồng thời tuần tự
  hóa với cấp mới thay vì chỉ dựa FK composite. Thứ tự chính
  xác giữa khóa space và khóa đầu sổ thiết bị trong lớp (4)
  phải đo deadlock ở G1; cho tới lúc đó một thứ tự duy nhất
  phải được giữ ở mọi đường cấp.

### Hiệu ứng thu hồi xuyên space là tầng gọi

Slice này chỉ ghi sổ thiết bị. Toàn bộ hiệu ứng thu hồi của
domain — vô hiệu phiên của thiết bị, vô hiệu lease/cache của
thiết bị, xoay epoch mọi space tài khoản là thành viên, vô
hiệu chuyển két đang chờ tới thiết bị, yêu cầu xóa két ở lần
kết nối kế tiếp khi thu hồi máy chính, thông báo, audit — do
tầng gọi thực thi **cùng giao dịch** với CAS đầu sổ + chuyển
trạng thái mục, theo thứ tự khóa trên, qua outbox cho hiệu ứng
ra ngoài sau commit. DB slice này không tự xoay epoch, không tự
thu hồi lease, không tự ghi chỉ thị xóa két; một giao dịch chỉ
ghi sổ mà bỏ hiệu ứng là lỗi tầng gọi mà schema không chứng
minh được, và độ trễ vé truy cập đã cấp thuộc B-S2 chưa chốt
như slice 0001 đã ghi.

## Bảo mật và riêng tư

- Server không thấy nội dung két qua slice này: chỉ định danh
  thiết bị/tài khoản/ảnh chụp, trạng thái, mã phương thức/đường
  chuyển đóng, `was_primary` và mốc thời gian. Không cột hồ sơ
  thiết bị hay vật liệu xác thực (cấm ở trên); khẳng định phê
  duyệt/khóa khôi phục/biên nhận nhận két được server xác minh
  ở G2 và không lưu tại đây, fingerprint chỉ giữ trục phương
  thức/actor/đường/ảnh chụp cần cho thử lại exact.
- Định danh tự nó không cấp quyền: biết `device_id` không thay
  kiểm tra độ tin cậy + thẩm quyền phía server trong cùng giao
  dịch; FK composite không chứng minh `active` (trên). Lỗi
  guard generic, không `DETAIL`; log vẫn phải redact tên
  constraint/định danh — residual vận hành như slice 0001.
- Chưa role/grant/RLS: guard trigger không chống role có quyền
  cao/tắt trigger; tách role ứng dụng/worker/migration, thu hồi
  UPDATE/DELETE/TRUNCATE và quyền tắt trigger thuộc slice
  role/grant trước dữ liệu thật.
- Rate-limit ngoài trần đăng ký 3/24 giờ và trần 10 active
  (thử enroll bị từ chối, dò định danh, churn promote/revoke)
  thuộc tầng gọi/gateway, residual bắt buộc trước dữ liệu thật.
  Validator deferred đếm mục mỗi commit là chi phí cần đo ở G1,
  dù số mục mỗi tài khoản bị trần tần suất giữ nhỏ theo thời
  gian sống tài khoản.

## Phương án khác

- **Cột vai trên mục (`primary`/`secondary`):** bị loại; vai suy
  từ con trỏ + trạng thái đúng domain, cột vai tạo hai nguồn sự
  thật lệch nhau được (hai máy chính, máy chính đã thu hồi còn
  mang vai).
- **Bảng thao tác cuối riêng / lịch sử thao tác thiết bị:** bị
  loại trong slice này; domain chỉ giữ thao tác cuối cho thử
  lại exact và khử trùng lặp vĩnh viễn thuộc sổ thao tác tài
  khoản, lịch sử đầy đủ thuộc audit log slice riêng.
- **FK khai báo cho con trỏ bằng ALTER thứ ba:** khả thi kỹ
  thuật nhưng phá whitelist đúng hai ALTER của slice; validator
  deferred cho cùng trạng thái đã commit (đánh đổi ở trên).
- **Trần active/tần suất chỉ ở tầng gọi:** bị loại; hai trần
  CTO-DEVICE-01 là bất biến an toàn (chống nhân bản thiết bị
  tin cậy) nên DB tự thực thi dưới khóa đầu sổ/deferred như
  guard slice 0001.

## Ánh xạ còn lại → phần sau

| Cụm sau | Domain liên quan | Ghi chú phụ thuộc |
| --- | --- | --- |
| Chỉ thị thiết bị | `device_directive` | Yêu cầu xóa két bền vững + ack; hiệu ứng promote/revoke ghi vào đó cùng giao dịch. |
| Vật liệu xác thực thiết bị | G2 | Khóa thiết bị, khẳng định phê duyệt/khóa khôi phục, cấp khóa máy phụ; không cột nào trong slice này. |
| Ảnh chụp két | `vault_backup`, `vault_transfer` | `last_operation_vault_snapshot_id` sẽ có FK khi bảng ảnh chụp tồn tại. |
| Guard active lúc cấp lease | `lease`, `sensitive_action` | FK composite đã có; kiểm `active` trong DB là slice riêng nếu review đòi. |
| Danh tính tài khoản | `account_creation`, `email_change`, `account_closure` | Genesis sổ thiết bị đi cùng bundle tạo tài khoản ở tầng gọi (DB không chứng minh account ⇒ registry); late-genesis/backfill tài khoản có trước slice này là việc tầng gọi + role/grant, slice không tự sinh dữ liệu. |

## Kế hoạch chia việc

1. Slice này: design note + SQL nháp + checker tĩnh đa file +
   README. Không commit/push trong vòng Dev; Lead commit sau
   vòng vai.
2. G1 khi có PostgreSQL 17 thật (môi trường dùng-một-lần): áp
   dụng 0001 rồi 0002, kiểm thử CAS/unique/trigger/deadlock
   (đặc biệt thứ tự khóa lớp 4 với space/lease), EXPLAIN index
   FK composite, quyết định mức cô lập và role/grant.
3. Các cụm ở bảng trên, mỗi cụm một slice theo cùng giao thức.

## Kiểm thử

- `backend/db/check_static.py` (stdlib) nay kiểm cả hai file:
  slice 0001 giữ nguyên inventory/hash đóng băng (kèm khẳng
  định không ALTER nào trong 0001), slice 0002 có inventory
  chính xác bảng/cột (kiểu + nullability, gồm `boolean`)/
  constraint/index/function/trigger/alter, **hash chuẩn hoá
  đóng băng** từng object và toàn file, marker D-B1..D-B6 và
  mọi trần số (generation 1000000000, active 10, đăng ký
  3/24 giờ nửa mở trừ mốc genesis, cửa sổ đồng hồ −300/+60
  giây ×4 điểm) với số lần xuất hiện chính xác, whitelist đúng
  hai ALTER FK composite (mọi ALTER khác bị từ chối ở cả hai
  file), vắng cột/từ cấm theo `FORBIDDEN_WORDS_0002`
  secret/plaintext/token/email/name/filename/push/public/
  attestation/assertion/wipe/digest/role/model/platform trong
  code (`key` không cấm được vì `PRIMARY`/`FOREIGN KEY`; cột
  `public_key` bị inventory cột + hash chặn), cấm EXECUTE
  động/early RETURN/`OR TRUE`, vắng `updated_at`. Mutation
  fixtures slice 0002 (28 ca) tự kiểm checker từ chối: bỏ FK
  composite leases, FK composite đổi đích, trần active
  10→100, nới cửa sổ đăng ký 24→48 giờ, nới trần đăng ký,
  cho `revoked → active`, đổi con trỏ không promote, bỏ guard
  DELETE mục, thêm cột token, thêm cột email, thêm cột name,
  nới ma trận nullability, gỡ `IS NOT NULL` của reauth ở
  nhánh revoke, gỡ `IS NOT NULL` của reauth ở nhánh promote,
  ALTER ngoài whitelist thêm constraint, ALTER ngoài
  whitelist thêm cột, chặn nguồn `revoked` ở direct-promote
  (AC-35), validator deferred thành immediate, nới cửa sổ
  backdating, nới bundle-thao-tác-trước-hoàn-chỉnh, nới bằng
  mốc genesis/tài khoản, cho tái dùng id thao tác qua sổ
  thao tác, nới trần active tức thời, nới bắt buộc mục sổ
  thao tác của thao tác cuối tại commit, nới hoàn chỉnh mục
  sổ của thao tác trước, identifier quoted lẫn hoa/thường
  (`"Status"`, khác identifier trong PostgreSQL) — và chấp
  nhận từ cấm chỉ trong comment cùng reformat thuần túy.
- Chưa chạy: áp dụng trên PostgreSQL 17, kiểm thử tích hợp
  CAS/đua unique/trần đồng thời/trigger/thứ tự khóa, EXPLAIN
  index. Tất cả chờ môi trường DB thật ở G1; không suy diễn kết
  quả từ checker tĩnh.

## Residual

- SQL chưa parser-verified, chưa áp dụng; cú pháp PostgreSQL 17
  (đặc biệt `count(*) FILTER`, khóa `FOR SHARE` trong guard,
  validator deferred) cần chứng minh trên DB thật dùng-một-lần
  trước khi tin cậy. Không phải bằng chứng G1, không tick gate.
- Con trỏ máy chính thực thi bằng validator deferred, không
  phải FK khai báo (vòng tham chiếu + whitelist hai ALTER);
  đổi sang FK thật là quyết định review nới whitelist.
- DB slice này không chứng minh account ⇒ registry: tài
  khoản thiếu đầu sổ commit được vì không có trigger trên
  `accounts` trong phạm vi slice. Genesis cùng giao dịch tạo
  tài khoản là nghĩa vụ tầng gọi; late-genesis bị thu hẹp còn
  cửa sổ đồng hồ quanh mốc tạo tài khoản nhờ guard bằng mốc
  genesis/tài khoản (D-B4), backfill cho tài khoản đã tồn tại
  thuộc slice riêng thay guard đó + role/grant, chưa thiết
  kế.
- FK composite leases/approval không chứng minh mục `active`
  lúc cấp; tầng gọi kiểm dưới khóa, guard DB cho việc đó chưa
  có. Áp dụng 0002 lên DB đã có lease/approval trỏ thiết bị
  chưa đăng ký sẽ fail tại ALTER (đúng fail-closed); backfill
  sổ thiết bị cho tài khoản/lease có trước slice này chưa
  thiết kế và slice không tự sinh dữ liệu.
- Chưa role/grant/RLS/runner/bảng lịch sử migration; guard
  không chống role quyền cao/tắt trigger. Chưa redact log,
  chưa rate-limit ngoài hai trần CTO-DEVICE-01.
- Chênh lệch domain còn chờ Smith giữ nguyên, schema không tự
  chốt: xác thực lại khi thêm thiết bị (§5.3), thu hồi máy
  chính qua khôi phục tài khoản, khôi phục sao lưu bằng mật
  khẩu két — các đường đó chưa có biến thể bằng chứng/fingerprint
  nên ma trận nullability đóng hiện tại không có chỗ cho chúng;
  khi Smith chốt, đó là migration sửa CHECK + guard có duyệt.
- `generation` domain `u64` vs DB `bigint` signed, phiên bản
  uuid, CHECK giây nguyên cho `timestamptz`, đường xóa hợp
  pháp/purge đối đầu guard cấm DELETE: residual chung với
  slice 0001, chưa thiết kế.
- Chi phí validator deferred và tranh chấp khóa đầu sổ/`FOR
  SHARE` mục chưa đo; kiểm thử deadlock/đua trần ở G1.

## Slice 0026 pending device (append-after-grants, ALTER thứ hai)

Slice 0026 đóng độ trễ persistence của slot pending đăng ký
thiết bị so với domain mà không sửa 0002/0019: đầu sổ
`account_device_registries` thêm mười cột slot nullable không
default, không backfill (pending/candidate uuid khác nil,
candidate khác con trỏ máy chính khi pending/cancelled và chỉ
bằng máy chính khi consumed — promote thiết bị vừa enroll
chuyển con trỏ lên candidate trong khi slot consumed giữ
exact, nên CHECK `pending_ids` điều kiện hoá theo trạng thái
thay vì cấm vô điều kiện — digest fingerprint/nền tảng
`bytea` đúng 32 byte khác 0, `digest_version = 1`, trạng thái
`pending`/`consumed`/`cancelled`, mốc tạo, hết hạn đúng hiệu
epoch 900 giây, mốc terminal trong `[created, expires)`,
`cancelled_by` chỉ ở `cancelled`, ma trận null/present hai
chiều, giây nguyên). Đầu sổ đăng ký trước slice giữ slot rỗng
cạnh các thiết bị đã có; đó là trạng thái legacy khả thi
trong guard/validator, không bịa begin lịch sử. Bốn constraint
mới đi giao thức `_0026` NOT VALID → VALIDATE → RENAME
canonical, không drop hay nới constraint 0002 nào.

Bảng mới `account_pending_device_begin_refs(account_id,
pending_id, begun_at, resulting_generation)` append-only vĩnh
viễn: PK khử trùng lặp pending id theo tài khoản, FK đầu sổ,
unique generation theo tài khoản, index `(account_id,
begun_at)` cho trần begin. Bảng không mang candidate, digest,
IP, email hay token. Guard/validator ba function 0002 được
`CREATE OR REPLACE` suy từ bản đóng băng cộng trục pending:
đầu sổ đúng một transition recorded-op/begin/cancel mỗi lần
ghi, generation +1, trục thao tác cuối bất biến ở begin/cancel,
con trỏ chỉ đổi ở promote; begin chỉ từ slot rỗng/terminal/
pending đã hết hạn, candidate chưa từng có trong
`account_devices` và khác máy chính, trần 5/giờ và 10/ngày
cửa sổ nửa mở đếm trên refs ở guard đầu sổ, guard refs và
validator deferred; refs insert ngay sau head-begin khớp
slot/mốc/generation; cancel chỉ pending→cancelled trong cửa
sổ bởi candidate hoặc máy chính `Active`; enroll chỉ qua slot
pending khớp target trong `[created, expires)` và tiêu hao
cùng transaction ghi đầu sổ, khớp lại ở entry insert;
revoke/promote giữ slot exact. Validator deferred gương phần
khả thi của rehydrate trên đầu sổ/entry/refs (slot, refs mới
nhất là slot hiện tại, trần mọi cửa sổ, sàn generation gồm
refs và cancel hiện tại, legacy slot rỗng). Preflight mẫu
0025: 26 hàng state gồm 0026, pin catalog tiền trạng hai bảng
đích theo định nghĩa và `md5(prosrc)` của `guard_fail` cùng ba
function thay thế, không object pending có sẵn, và pin exact
hàng `pg_default_acl` slice 0019 để lại cho bốn role
(owner/migrator/app/worker: chỉ bộ owner revoke-PUBLIC trên
bảng/sequence/function/type ở schema `app`/`migration` và
schema toàn cục, không hàng nào cho migrator/app/worker) —
một `ALTER DEFAULT PRIVILEGES` plant cấp worker hay cấp thừa
app trong schema `app` sẽ tự áp lên refs/function mới lúc
CREATE, nên drift ở đó fail-closed ở preflight. ACL: grant
0019 trên đầu sổ/entry giữ nguyên; refs revoke mọi quyền của
PUBLIC, worker và app trước, rồi cấp lại app đúng
SELECT/INSERT, worker không grant; function `REVOKE PUBLIC`.

Residual của slice: chưa áp dụng/parser-verified trên
PostgreSQL 17 thật (fixture đã bump `LAST_MIGRATION` 26, tổng
59 bảng/87 hàm/162 index/118 trigger, giữ 28 plant 0025 và
thêm 26 plant 0026 gồm hai plant default-privileges
(owner schema `app` grant SELECT bảng→worker, UPDATE
bảng→app) đòi preflight reject, lượt chạy thật còn chờ
Docker); residual gap 0020–0024: năm slice
append-after-grants đó tạo bảng/function mới mà không pin
`pg_default_acl` và chỉ revoke PUBLIC, nên default-privileges
plant trước lúc chúng áp dụng có thể đã tự cấp worker/app
thừa lên object của chúng và sống sót sau đó — pin ở 0026
chỉ chặn plant còn hiện diện lúc 0026 chạy và bảo vệ object
0026, không hồi tố dọn hay chứng minh ACL object 0020–0024;
cần slice/ops audit riêng đối chiếu và revoke thừa trên các
object đó trước dữ liệu thật; kind audit
và thông báo pending cùng vòng đời H4 former recipient để
slice 0027; assertion/digest computation, người nhận và
fan-out, endpoint và rate-limit IP/session là tầng gọi; lịch
sử begin trước 0026 không tồn tại nên đầu sổ legacy khôi phục
accounting bằng provenance domain thay vì chờ begin đầu tiên
(exact chỉ khi adapter suy đúng `t`/`E_L` — residual provenance
dưới đây): `LegacyPendingProvenance(first_begin_at, E_L)`
(trường riêng tư, `Debug` che, dựng qua
`from_persistence_bundle`) trình qua
`rehydrate_with_legacy_provenance`, `rehydrate` thường không
đổi bất biến nào và bản ghi không mang provenance. Domain chỉ
kiểm provenance nhất quán với bản ghi trình cùng: `E_L >= 1`;
chưa từng begin thì slot trống, lịch sử
rỗng, hơn một thiết bị, `E_L` bằng số thiết bị trừ genesis; đã
begin tại `t` thì slot còn, `E_L` bằng exact số mục đăng ký
trước `t` trừ genesis, `created_at < t <= slot.created_at`, mốc
lịch sử không trước `t` (và `t` nằm trong lịch sử khi còn trong
cửa sổ ngày của slot); genesis/`generation = 1` vẫn chối kể cả
có provenance. Fingerprint thao tác cuối của đăng ký legacy là
`LegacyEnroll { candidate, method, approver }` (đầu sổ cũ không
mang trục pending/digest/reauth), chỉ hợp lệ dưới provenance với
ứng viên đăng ký trước `t` hoặc chưa từng begin, approver máy
phụ vẫn chối như stance thường, fingerprint đăng ký thường dưới
provenance đòi ứng viên đăng ký không trước `t`; suy giảm
exact-retry: thử lại đăng ký legacy bằng bằng chứng thường là
`OperationConflict` chứ không `AlreadyApplied` (khử trùng lặp
định danh vĩnh viễn ở tầng gọi vẫn chặn), không bịa trục pending
để nâng cấp fingerprint. Accounting chỉnh đúng năm điểm: sàn
slot trừ `E_L`; sàn begin dùng số đăng ký thường
`(device_count - 1) - E_L`; sàn begin đăng ký gần chỉ đếm đăng
ký không trước `t`; trần begin cũ ngoài cửa sổ neo tại `t` thay
mốc tạo sổ; cơ chế lẻ thay slot hết hạn chỉ tính khoảng từ
`max(created_at, t)` và hạn chót đăng ký thường — parity
surplus, sàn chuyển máy chính, actor hủy nguyên, trừ hệ quả
chưa-từng-begin: chưa begin nào xảy ra nên không vòng
begin/hủy nào hấp thụ surplus chẵn, surplus chỉ còn do chuyển
máy chính vượt sàn và hình dạng chuyển máy chính bất khả thi
(đúng hai thiết bị, thao tác cuối `LegacyEnroll`) đòi surplus
bằng 0; cổng hơn một thiết bị slot trống chỉ mở cho
provenance chưa-từng-begin hợp lệ. Begin đầu tiên trên aggregate legacy chưa từng begin đòi
`now` strictly sau `last_event_at`
(`LegacyFirstBeginTooEarly`, `public_code` generic không đổi,
không mã công khai mới) rồi chốt `t = now`; đăng ký khi slot
trống vẫn `PendingNotFound`. Điều kiện adapter bundle G1 (chưa
triển khai ở slice này): đọc đầu sổ + mục thiết bị + begin refs
trong một transaction, hàng rào kỳ vọng/CAS theo `generation`
của chính bundle đó, không ghép đầu sổ một giao dịch với
entry/refs giao dịch khác; mười trục slot `NULL` đúng khi
refs = 0, lệch hai chiều là reject fail-closed không tự suy
hay sửa; refs có thì `t` là `begun_at` của ref
`resulting_generation` nhỏ nhất, `t >= created_at` (ngược lại
reject `InvalidBundle`, kể cả ref ngoài cửa sổ lịch sử
86_400s) và `E_L = max(0, số mục đăng ký trước `t` trừ
genesis)` (saturating chỉ ca `t == created_at`), `E_L = 0`
dùng `rehydrate`
thường không provenance, refs = 0 với hơn một thiết bị là
provenance chưa-từng-begin `E_L` bằng số thiết bị trừ genesis;
lịch sử trình domain là exact các `begun_at` của refs trong
`(slot.created_at - 86_400, slot.created_at]` đã sắp xếp, không
cắt/phồng/bịa mốc; ghi begin là cập nhật slot đầu sổ + insert
ref cùng một transaction dưới CAS `generation`, không ghi một
phía; map fingerprint thao tác cuối từ bundle: `kind=enroll`
với ứng viên enrolled trước `t` hoặc chưa từng begin
(refs = 0) dựng `LegacyEnroll`, ứng viên không trước `t`
(enrolled từ `t` trở đi) dựng `Enroll` exact hoặc fail-closed
theo residual dưới đây, không hạ cấp xuống `LegacyEnroll`.
Residual provenance: provenance là khẳng định của tầng gọi,
domain chỉ kiểm `t`/`E_L` nhất quán với bản ghi trình cùng,
không chứng minh được `t`/`E_L` đúng sự thật lịch sử hay đầu
sổ thật sự legacy; khai `t` muộn hơn kèm `E_L` tăng tương ứng
(nhất quán nội bộ nhưng sai sự thật) không bị chối và hạ được
sàn accounting, kèm bản ghi cắt ngắn lịch sử begin thì trần
begin/khử trùng lặp dựa trên lịch sử cũng reset được. Vì vậy
adapter PHẢI suy exact `t`/`E_L` từ begin refs trong một
transaction + CAS `generation` như điều kiện bundle trên,
không suy từ request của máy khách, slot `NULL` hay số refs
đơn thuần, và không bao giờ dùng provenance làm bằng chứng
legacy.
Residual persistence lag fingerprint thường gồm cả hai trục
pending và reauth: đầu sổ hiện chỉ mang
candidate/method/approver của thao tác cuối, không mang
`pending_id`/digest binding, và ma trận schema ép
`last_operation_reauth_method` null ở `kind=enroll` trong khi
domain đòi `reauth_method` là `Some`
(`vault_password`/`biometric_current_set`) cho approver máy
chính — nên adapter không bao giờ dựng được exact fingerprint
`Enroll` thường đường máy chính từ schema hiện tại, kể cả khi
slot `consumed` còn nguyên khớp `pending_id`/binding; chỉ
đường recovery-key (approver/reauth đều `None`) dựng được, và
chỉ tới khi slot `consumed` bị begin kế tiếp thay thế thì
trục pending của nó cũng mất. Adapter fail-closed đường máy
chính ngay cả khi slot `consumed` còn nguyên, không tự điền
reauth mặc định (bất kỳ giá trị nào) hay bịa trục pending, và
không hạ cấp đăng ký sau `t` xuống `LegacyEnroll` (domain
chối ứng viên đăng ký không trước `t`). Đóng residual này cần
slice bổ sung cả hai trục lên đầu sổ — `pending_id`/digest
binding của thao tác cuối và reauth của enroll (nới ma trận
nullability `kind=enroll` tương ứng) — hoặc adapter
fail-closed ở các ca đó trước dữ liệu thật. Không tick gate,
không nâng AC, không khóa crypto.

## Slice 0031 recovery revoke (append-after-grants thứ mười hai)

Slice 0031 nhắm đóng đúng độ trễ persistence của nhánh revoke bằng
khóa khôi phục mà domain đã thừa nhận — thu hồi máy chính bằng
`recovery_key` bởi một thiết bị phụ `active` khác — mà ma trận
0002 và validator 0026 còn chặn vì nhánh revoke chỉ nhận
`vault_password`/`biometric_current_set`; slice còn nháp, chưa
proven trên PostgreSQL 17 thật, nên chưa được mô tả là đã đóng
độ trễ đó cho tới khi fixture PG17 chạy xanh (residual cuối mục).
Slice là ALTER cộng function-replace, không sửa
0002/0026/0019: constraint ma trận được thay bằng giao thức thêm
bản `_0031` `NOT VALID` (toàn văn
ma trận 0002, đúng một hunk ở nhánh revoke: reauth
`vault_password`/`biometric_current_set` HOẶC `recovery_key`
kèm `was_primary IS TRUE` và đích bằng con trỏ kết quả) → drop
bản cũ → `VALIDATE` → rename về tên canonical; validator
`validate_account_device_registry` được `CREATE OR REPLACE`
bằng body 0026 nguyên văn trừ đúng hunk gương (phủ định cùng
disjunction, `head_was_primary IS TRUE` và đích bằng con trỏ
đầu sổ), rồi `REVOKE ALL ... FROM PUBLIC`. Mọi trục khác giữ
nguyên: actor vẫn NOT NULL, khác đích, và guard đầu sổ vẫn đòi
actor `active` lúc ghi nên actor đã thu hồi, actor là chính
đích, actor vắng mặt và `was_primary = false` cạnh đích máy
chính đều bị chặn; khóa khôi phục vẫn không thu hồi được máy
phụ ở cả ma trận lẫn validator. Không bảng/cột/index/trigger/
guard/grant mới, không hàng nào ghi hay backfill, con trỏ máy
chính giữ nguyên trỏ vào mục đã thu hồi như mọi revoke.

Preflight fail-closed mẫu 0029/0030: 31 hàng state gồm chính
0031, khóa advisory của chính session, ACL exact, hàng
`pg_default_acl` của 0019, `guard_fail` cùng hai guard và
validator 0026 theo hồ sơ `pg_proc` đầy đủ, proacl, kiểu trả
và digest body suy từ text đóng băng 0026, không overload cùng
tên; ba bảng đầu sổ/mục/sổ thao tác theo relacl, ACL kiểu, cột
và hash định nghĩa, bảy trigger người dùng theo hồ sơ exact;
ma trận cũ đã validate, hash định nghĩa khớp bản đóng băng
0002, không constraint `_0031` sót; inventory schema `app`
exact như 0028 đã pin ở 0029/0030, không object thừa ở
`migration`/`public`, không event trigger; và không hàng đầu
sổ committed nào mang revoke `recovery_key` (trạng thái đó
không thể tồn tại dưới ma trận cũ, thấy nó là drift).

Residual của slice: nháp, chưa áp dụng/parser-verified trên
PostgreSQL 17 thật. Checker tĩnh giữ slice bằng 210 check và
83 mutation fixture suy từ text đóng băng 0002/0026 cộng hunk;
fixture PG17 đã mở rộng tới 0031 (trước khi áp, bundle thu hồi
máy chính bằng khóa khôi phục phải fail đúng CHECK ma trận
theo tên; 38 plant drift đòi preflight reject; sau khi áp,
thu hồi máy chính bằng khóa khôi phục bởi máy phụ active và
thu hồi máy phụ bằng mật khẩu két được chấp nhận ở trạng thái
commit, thu hồi máy phụ bằng khóa khôi phục bị chặn ở cả ma
trận theo tên lẫn validator đơn độc, actor đã thu hồi bị
guard chặn, actor là chính đích/vắng mặt và `was_primary`
false bị ma trận chặn theo tên) nhưng lượt chạy thật còn chờ
Docker/PostgreSQL. Không tick gate, không nâng AC, không khóa
crypto.

## Slice 0032 trục thao tác cuối (append-after-grants thứ mười ba)

Slice 0032 nhắm đóng độ trễ persistence của trục thao tác
cuối: đầu sổ trước đó chỉ lưu mười hai trục cũ nên enroll
thường và promote `backup_restore` thường không dựng lại
exact được từ hàng đầu — adapter bundle phải từ chối
(`UnsupportedLastOperationAxes`) thay vì suy fingerprint từ
slot pending đã consumed — ma trận cũ còn chặn lần begin
đầu tiên trên đầu genesis (kind null mà generation đã qua
1, pending slot có mặt) và begin/cancel sau thao tác đã
ghi ở giây muộn hơn (`recorded_at = last_event_at` trong
khi domain `last_event_at = max(recorded_at,
pending_event_at)`), và enroll tin cậy legacy/grandfather
do máy phụ duyệt lọt ma trận/validator cũ trong khi
domain đòi approver bằng máy chính kết quả. Slice còn
nháp, chưa proven trên PostgreSQL 17 thật (PG17 thật mới proven tới 0024;
0025–0032 chưa proven), nên chưa được mô tả là đã đóng các
độ trễ đó cho tới khi fixture PG17 chạy xanh.

Slice là ALTER cộng function-replace, không sửa file slice
nào trước: mười hai cột nullable không default/không
backfill trên `account_device_registries` — bốn trục enroll
(`last_operation_pending_id`, fingerprint/platform digest,
digest version) và tám trục promote (snapshot sequence,
begin/complete operation id, manifest digest, restore
completed at, latest complete sequence, writing present,
newer complete all unusable). Ma trận được thay bằng giao
thức `_0032` NOT VALID → drop bản cũ → validate → rename
canonical, cạnh hai constraint mới ids không nil và
whole-seconds cho restore; guard đầu sổ thay bằng body 0026
cộng hunk (genesis mười hai cột null; begin/cancel exact
OLD; enroll ghi axes exact từ slot OLD, actor tin cậy bằng
máy chính OLD; promote backup đòi `revoked_at(from)` không
sau restore completed; ghi recorded vẫn `recorded_at =
last_event_at` exact; bundle trước phải có begin ref khớp
pending id, actor tin cậy bằng máy chính kết quả và
`last_event_at` exact bằng max(recorded, pending event)
nên grandfather hợp lệ được nhận còn grandfather actor
máy phụ bị chặn), validator thay bằng body 0031 cộng hunk
(legacy-provable — refs rỗng hoặc candidate enrolled trước
begin đầu — thì axes null hết và đủ axes bị reject;
grandfather null axes cho qua; actor tin cậy là máy chính
active ở cả legacy/grandfather/đủ axes, reauth
vault/biometric chỉ cạnh đủ axes, khôi phục actor/reauth
null; `last_event_at` exact bằng max(recorded, pending
event) ở mọi nhánh recorded với slot
consumed/pending/cancelled/trống; đủ axes kiểm ref tồn
tại, recorded−begun trong [0, 900), quan hệ slot như
domain; promote backup null axes cạnh recovery là
grandfather, đủ axes reauth vault/recovery, from đã thu
hồi, revoked ≤ completed ≤ recorded, elapsed dưới
2.592.000 giây, freshness exact; direct và kind null axes
null), rồi REVOKE PUBLIC lại cả hai. Ma trận mới nhận
begin đầu tiên trên genesis, `created_at <= recorded_at
<= last_event_at` để begin/cancel giây muộn hơn đứng được,
enroll grandfather/legacy axes null, enroll thường đủ bốn
axes (digest 32 byte khác 0, version 1, actor tin cậy bằng
máy chính kết quả ở cả grandfather lẫn đủ axes), revoke
axes null, promote direct axes null, promote backup
grandfather chỉ reauth `recovery_key`, promote backup
thường đủ tám axes trong bound; axes một phần bị reject
mọi nhánh. Không bảng/index/trigger/grant mới.

Preflight clone mẫu 0031: 32 hàng state gồm chính 0032, pin
`guard_fail`, body guard đầu sổ và guard mục 0026, body
validator 0031, ba bảng tiền trạng exact (đầu sổ 27 cột/12
constraint), hash ma trận cũ suy từ text 0031, không
constraint `_0032` sót, inventory/ACL/default ACL như 0031,
cấm hàng committed kind null generation > 1, promote
backup reauth `vault_password` và enroll tin cậy actor
khác máy chính kết quả (assert này làm ma trận pin actor
grandfather validate an toàn trên hàng cũ).

Adapter bundle đọc mười hai trục: đủ axes dựng Enroll/
Promote exact từ đầu sổ, không suy slot, và begin thay slot
consumed load/begin được khi axes nằm trên đầu; grandfather
enroll thường và backup vẫn `UnsupportedLastOperationAxes`
(không hạ cấp, không bịa axes), legacy axes null là
`LegacyEnroll`, axes một phần/thừa/sai bound/freshness sai
là `InvalidBundle`.

Residual của slice: nháp, chưa áp dụng/parser-verified trên
PostgreSQL 17 thật. Checker tĩnh giữ slice bằng 235 check
và 91 mutation fixture (semantic ma trận = 0031 + hunk,
guard = 0026 + hunk, validator = 0031 + hunk); fixture
PG17 đã mở rộng tới 0032 (seed grandfather enroll commit
trước khi áp để lượt áp sạch chứng minh ma trận mới nhận
đầu cũ axes null; plant lỗi begin đầu tiên trên ma trận cũ
theo tên; 40 plant drift đòi preflight reject gồm enroll
tin cậy do máy phụ duyệt; sau khi áp, begin đầu tiên,
enroll đủ axes tin cậy và khôi phục, promote backup đủ
axes, begin trên đầu grandfather, begin và cancel sau
enroll ở giây muộn hơn được chấp nhận ở trạng thái
commit, axes một phần, biometric backup, writing snapshot
và stale restore bị ma trận chặn theo tên (axes một phần
và stale restore tắt guard trong plant để isolate ma
trận), actor tin cậy sai máy chính bị guard chặn) nhưng
lượt chạy thật còn chờ Docker/PostgreSQL.

Quyết định hướng đóng residual grandfather (adapter
bundle; residual còn mở tới G1, commit khóa quyết định
này chỉ khóa quyết định + fail-closed hiện tại, không
tick gate, không nâng AC): không backfill/heal ở adapter
mọi biến thể — không nguồn provenance exact (sổ thao tác
chỉ digest mờ, slot `consumed` không phải provenance,
vault-backup không giữ trục freshness lịch sử), sealed
wrapper hoặc vòng tròn hoặc cửa heal;
không có grandfather classifier nào dùng để duyệt;
preflight SQL/evaluator thuần ở (b) chưa có executor nối dây
nên không phải đường duyệt/heal. Doctest `compile_fail` ở
header bundle chỉ là tripwire hẹp cho đúng tên
`backfill_last_operation_axes`, không chứng minh vắng mặt
API backfill; BLOCK trigger grandfather canonical ở
header bundle và preflight (b) exact canonical ở header
bundle + `backend/db/README.md`, design-note này chỉ trỏ
tới đó. Exact-retry đúng `operation_id` last-op
grandfather không `AlreadyApplied`/ack. (a) Quần thể
grandfather hiện rỗng theo cấu trúc (seed `cfg(test)`,
store in-memory, chưa user thật). (b) Preflight G1 đếm
hai nhánh grandfather-unsupported, tổng > 0 fail-closed,
không backfill tại chỗ (định nghĩa exact: xem canonical
ở trên); áp 0032 trước enroll/backup-promote thật đầu
tiên thì guard/matrix 0032 nhằm ngăn grandfather sinh
thêm (khẳng định chưa chứng minh tới khi có bằng chứng
PostgreSQL thật). Residual chỉ đóng khi
G1 đã implement preflight đó và chứng minh được trên
PostgreSQL thật/quần thể thật, hoặc chứng minh quần thể
rỗng lúc áp 0032 trước enroll/backup-promote thật đầu
tiên; tới lúc đó residual còn mở. (c) Rollout
giai đoạn tạo quần thể > 0 là quyết định của Smith +
slice migration riêng thiết kế nguồn provenance, adapter
không dựng trước. (d) Ma trận/validator DB 0032 nhận đầu
grandfather trong khi adapter chặn
`UnsupportedLastOperationAxes` là lệch chủ ý hai tầng,
không phải bug. Tài khoản grandfather nếu tồn tại kẹt cả
revoke (không thu hồi được máy nghi compromise) nên
preflight rỗng ở G1 là bắt buộc.
Không tick gate, không nâng AC, không khóa crypto.
