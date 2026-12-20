# Design note: PostgreSQL schema vòng đời space (slice 0017)

- **Issue/Epic:** DuetVault backend persistence, slice vòng đời
  space (`lifecycle`, FR-14/FR-15)
- **Tác giả:** Dev (phần schema space lifecycle)
- **Người duyệt:** Tech Lead (đã duyệt brief slice 0017 thu hẹp
  đúng một bảng 67 cột, marker LC-B1..LC-B6); Reviewer /
  Security Bug Hunter / Tester duyệt tiếp trong vòng vai
- **Trạng thái:** Nháp
- **Liên quan:** design note slice 0001
  (`postgres-schema-foundation.md`, giao thức CAS/giao dịch/thứ
  tự khóa và quy ước schema dùng lại; `accounts`, `spaces`,
  `space_operation_ledger_entries` và `app.guard_fail` của
  slice đó là tiền điều kiện), slice 0013 (sau hàng vòng đời là
  lưu trữ cloud/membership/cấu hình/lời mời/upload/xóa tệp),
  slice 0015 (hàng đóng tài khoản + nghĩa vụ/kết nối đứng đầu
  lớp 5), slice 0016 (đầu sổ sao lưu két + snapshot/dấu đứng
  trước hàng space), domain `lifecycle`
  (`SpaceLifecycleRecord`, mười tám kind thao tác, fingerprint
  `OperationParameters`, `rehydrate`), `cto_policy` (cửa sổ
  grant nhạy cảm 300 giây, cửa sổ bằng chứng hệ thống/provider
  900 giây phía tầng gọi)

> **Giới hạn bằng chứng.** Đây là nháp thiết kế kèm một file
> SQL nháp
> (`backend/db/migrations/0017_space_lifecycle.sql`). Chưa có
> DB thật, chưa chạy container, SQL chưa được PostgreSQL parse
> hay áp dụng, chưa EXPLAIN index, và tài liệu này **không
> phải bằng chứng G0/G1**, không tick gate nào, không tuyên bố
> AC nào đạt. Mọi khẳng định "DB bảo đảm X" dưới đây nghĩa là
> "schema nháp được viết để bảo đảm X khi được áp dụng đúng sau
> slice 0001", chưa được chứng minh trên PostgreSQL 17 thật.
> Chỉ dữ liệu giả; không khóa crypto G2 nào trong slice này.

## Vấn đề

Domain `lifecycle` đã chốt aggregate vòng đời space: bảy pha
(mở, giữ khôi phục 24 giờ, chờ xóa provider, đã xóa, chờ
chuyển chủ tự nguyện, đang chép chuyển chủ, chờ chuyển chủ
do đóng tài khoản), điều kiện nền độc lập pha (khóa bảo mật,
khóa cloud/quota/chính sách, vượt hạn mức 7 ngày, hết hạn chờ
gia hạn), nghĩa vụ xóa nguồn sau commit sống qua mọi pha kể
cả đã xóa, ba nghĩa vụ giữ token trải phẳng theo mục đích
(chép chuyển chủ, xóa nguồn, xóa provider), và fingerprint
thao tác cuối mười tám kind cho thử lại exact. Nhưng bản ghi
chưa có nơi lưu: chưa hàng nào giữ pha/điều kiện/nghĩa vụ,
chưa guard nào bắt mười tám chuyển CAS + các chuyển hệ thống
không định danh + đồng bộ hàng rào policy dưới ghi đồng thời,
chưa validator nào bắt mục sổ thao tác của thao tác cuối tại
commit. Domain thuần không thực thi được các điều đó; slice
này ánh xạ đúng aggregate đó, không hơn: mỗi trục lưu đúng
một lần, trục suy ra được không nhân đôi cột, không
`updated_at`/`created_at`/`effective_status`/`state_version`/
`membership_version`/`manifest_version`, không cột
secret/plaintext/token/email/name/filename/digest/assertion/
evidence/grant/OTP/push/manifest/session/credential/auth/
bearer/jwt/seed/mnemonic/salt/nonce/endpoint/url/phone/
location/private/blob/key-material độc lập (checker quét từ
cấm trên code đã strip comment/string và unquote identifier,
gồm mọi identifier mang các mảnh đó; `provider`/`policy` chỉ
trục domain hợp lệ được khẳng định tập token exact, `path`
chỉ trong `search_path`, `name` vắng hẳn). Nghĩa vụ giữ token
chỉ ghi mục đích/trục gắn kết, chủ cũ và mốc giữ — không
token, không vật liệu, không địa chỉ liên lạc nào vào schema.

Ứng viên slice khác bị loại ở vòng này: vé truy cập để slice
sau, xem bảng ánh xạ.

## Đề xuất

### Phạm vi slice

Một bảng mới trong schema `app`, **không ALTER nào** (không
chạm bảng của slice 0001–0016), không bảng con, không index
phụ, một file SQL thuần PostgreSQL 17, `BEGIN … COMMIT`,
không role/grant/runner/dependency, áp dụng chỉ sau slice
0001 (cần `app.accounts`, `app.spaces`,
`app.space_operation_ledger_entries` và `app.guard_fail`):

| Đối tượng | Vai trò trong slice |
| --- | --- |
| `space_lifecycles` | Một hàng mỗi space, 67 cột trải phẳng `SpaceLifecycleRecord` + fingerprint thao tác cuối: PK/FK `space_id`, FK composite deferrable (`space_id`, `owner_account_id`) → `spaces`, FK tài khoản cho thành viên/người nhận chuyển chủ/chủ cũ chờ xóa nguồn/ba chủ cũ nghĩa vụ giữ/actor thao tác cuối/thành viên fingerprint, `delete_mode` đóng `immediate`/`recovery_24h`, `phase_kind` đóng bảy pha + trục xóa (nguyên nhân bốn giá trị, người yêu cầu ba giá trị, mốc/deadline giữ khôi phục, cờ thành viên lúc yêu cầu, cặp tiến độ provider `numeric`, cờ definitive, mốc đã xóa) + trục chuyển chủ (định danh mờ, người nhận, mốc yêu cầu, nguồn gốc hai giá trị, mốc bắt đầu chép, deadline đóng tài khoản, tổng phải chép `numeric`, không `transfer_from_owner` vì chủ cũ là chủ hàng) + điều kiện nền (hai khóa, bộ ba vượt hạn mức, cờ hết hạn) + `epoch` 1..4294967295/`policy_version` 1..1000000000/`generation` 0..1000000000/mốc sự kiện cuối + nghĩa vụ chờ xóa nguồn bộ ba/mốc xác nhận gần nhất/loại lỗi provider đóng + ba nghĩa vụ giữ trải phẳng (chép: transfer/chủ cũ/mốc giữ; nguồn: transfer/chủ cũ/mốc giữ; provider: chủ cũ/mốc giữ) + thao tác cuối (định danh mờ/kind mười tám giá trị/actor/kết cục `applied`/`no_change`/policy kết quả) + mười tám trục fingerprint `last_param_*`. Không `updated_at`, không cột bằng chứng. |
| Index | Không index phụ: PK `space_id` là unique duy nhất; index worker quét deadline/job nền để slice job nền quyết khi có DB thật. |

Genesis là INSERT trực tiếp hàng `generation = 0` trong bundle
tạo space: pha mở, chưa thành viên, `epoch = policy_version
= 1`, `delete_mode` tường minh, mọi trục xóa/chuyển/điều
kiện/nghĩa vụ/thao tác cuối rỗng, mốc sự kiện cuối bằng
`spaces.created_at` đọc `FOR SHARE` trong cửa sổ đồng hồ DB
[−300 giây, +60 giây], không đòi mục sổ thao tác. Không mặc
định nào trong DB: tầng gọi truyền tường minh mọi trục như
domain, schema không có `DEFAULT`.

**Ghi rõ hình dạng (1):** đếm cột đối chiếu domain cho đúng
67 chỉ khi fingerprint giữ trục trạng thái cloud
`last_param_cloud_policy_state` (`locked`/`restored`) của
biến thể `OperationParameters::CloudPolicy` — thiếu nó bảng
chỉ 66 cột và fingerprint khóa cloud phải suy từ trục khóa,
mời lệch đúng lúc pha đã tiến qua hệ thống tới `deleted`
(khóa bị xóa mà thao tác cuối vẫn là đặt khóa). Trục này lưu
tường minh; trạng thái `unknown` của domain không có literal
vì không bao giờ ghi được.

**Ghi rõ hình dạng (2):** ba nghĩa vụ giữ token trải phẳng
trên cùng hàng, mỗi mục đích một nhóm trục all-or-none,
không bảng con: domain giữ tối đa một nghĩa vụ mỗi mục đích
(`rehydrate` từ chối trùng mục đích), nên bảng con chỉ thêm
khóa/validator mà không thêm sức biểu diễn. Định danh
transfer/operation là UUID mờ không FK, không unique toàn
cục: không bảng nào trong schema sở hữu chúng, tính duy nhất
toàn lịch sử thuộc sổ tầng gọi (Residual).

### Dựng lại trục domain từ cột

| Trục domain | Cột |
| --- | --- |
| `space_id`/`owner`/`member`/`delete_mode` | `space_id`/`owner_account_id`/`member_account_id`/`delete_mode` |
| `phase` bảy biến thể | `phase_kind` + trục xóa/chuyển theo ma trận pha; `Transfer.from_owner` suy là `owner_account_id`, nguồn gốc chờ tự nguyện/pending đóng suy từ pha |
| `security_lock`/`cloud_quota_policy_lock`/`over_limit`/`expired_awaiting_extension` | hai cột khóa + bộ ba `over_limit_*` + cột cờ hết hạn |
| `epoch`/`policy_version`/`generation`/`last_event_at` | cùng tên |
| `pending_source_deletion`/`last_source_deletion_confirmed` | bộ ba `pending_source_*` + `last_source_deletion_confirmed_transfer_id` |
| `retained_tokens` tối đa ba mục đích | ba nhóm `retained_copy_*`/`retained_source_*`/`retained_provider_*` |
| `provider_failure` | `provider_failure_kind` (`temporary_failure`/`definitive_failure`; tiến triển/hoàn tất không lưu vì suy từ pha/cặp tiến độ) |
| `last_operation` + `parameters` | năm trục `last_operation_*` + mười tám trục `last_param_*` theo biến thể fingerprint; mốc ghi thao tác không lưu vì domain không mang nó và hệ thống tiến mốc sự kiện mà không ghi đè thao tác cuối |

### Trục đóng

Mọi tập đóng là `text` + CHECK, không literal `unknown` của
enum domain nào: chế độ xóa 2, pha 7, nguyên nhân 4, người
yêu cầu 3, nguồn gốc chuyển 2, lỗi provider 2, kết cục ghi
2, kind thao tác 18, chế độ xóa fingerprint 2, hành vi hết
hạn 2, trạng thái cloud fingerprint 2. Mọi CHECK bọc
`((...) IS TRUE)` null-safe. UUID non-nil kể cả nullable;
mốc `timestamptz` giây nguyên hữu hạn (chặn cả hai vô cực);
byte `numeric` nguyên 0..2^64−1 chặn `Infinity`/phân số;
số space sở hữu `bigint` 0..4294967295.

Ma trận pha hai chiều gương `rehydrate`: mở rỗng trục
xóa/chuyển; giữ khôi phục nguyên nhân yêu cầu/hết hạn với
người yêu cầu exact, chế độ giữ 24 giờ, deadline = yêu cầu +
86400, cờ thành viên exact thành viên hiện tại; chờ provider
mọi nguyên nhân với người yêu cầu exact, cặp tiến độ
all-or-none phần đã xóa ≤ tổng, cờ definitive/loại lỗi nhất
quán; đã xóa chỉ nguyên nhân + mốc xóa, khóa/vượt hạn
mức/hết hạn/lỗi provider/nghĩa vụ chép-provider rỗng, nghĩa
vụ nguồn được còn; chờ chuyển người nhận = thành viên ≠ chủ,
nguồn/bắt đầu chép/deadline/tổng/chờ nguồn/giữ rỗng; đang
chép nguồn/bắt đầu/tổng đủ, tự nguyện deadline rỗng thành
viên = người nhận giữ rỗng, đóng tài khoản deadline = yêu
cầu + 604800 thành viên rỗng|người nhận giữ chép exact;
pending đóng deadline = yêu cầu + 604800, nguồn/bắt đầu/tổng
rỗng, thành viên rỗng|người nhận, giữ chép exact. Vượt hạn
mức bộ ba all-or-none, resolve = since + 604800, noted chỉ
khi mốc cuối ≥ resolve, chỉ mở/giữ/chờ provider. Thành viên
≠ chủ. Chờ nguồn bộ ba, chủ cũ ≠ chủ, thành viên rỗng,
transfer ≠ mốc xác nhận, chỉ mở/giữ/chờ provider/đã xóa.
Giữ all-or-none từng mục đích; nguồn exact chờ nguồn;
provider chỉ chờ provider nguyên nhân đóng-chọn-xóa/timeout
chủ cũ = chủ; mốc giữ chép/nguồn ≤ mốc cuối + 604800,
provider ≤ + 2592000, không sàn. `generation = 0` chỉ hình
genesis; hàng không thao tác cuối chỉ genesis đã tiến qua
quan sát hệ thống/đồng bộ hàng rào; có thao tác cuối thì
`generation ≥ 1` và policy kết quả ≤ policy hiện tại. Ma
trận actor/fingerprint/kết cục từng kind + khả thi thao tác
cuối dịch toàn bộ `rehydrate`, gồm pha tiến qua hệ thống
không ghi đè thao tác cuối (bắt đầu chép/bắt đầu đóng còn
khả thi ở chờ provider/đã xóa nguyên nhân timeout, đặt khóa
còn khả thi ở đã xóa, hết hạn ngừng quyền no-change còn khả
thi ở đã xóa, gỡ vượt hạn mức theo pha/nguyên nhân, thành
viên rời theo pha pending/chép đóng, …).

### Unique và index

PK `space_id` một hàng mỗi space là unique duy nhất. Không
unique toàn cục cho transfer/operation UUID (domain cho tái
dùng qua space/không gian định danh khác; duy nhất toàn lịch
sử trong một space thuộc sổ tầng gọi). Không index phụ.

### Quy ước dùng lại từ slice 0001

UUID ứng dụng sinh truyền tường minh, không `DEFAULT`, FK
`ON DELETE RESTRICT ON UPDATE NO ACTION`, guard lỗi generic
duy nhất `app.guard_fail` không DETAIL/giá trị, cửa sổ đồng
hồ DB [−300 giây, +60 giây] tại điểm ghi, cấm DELETE, cấm
`ON CONFLICT`/upsert, `search_path = ''` mọi hàm.

## Guard trong DB (LC-B1..LC-B6)

### LC-B1 — Genesis

INSERT chỉ hình genesis ở trên: đọc `spaces` `FOR SHARE`,
chủ/epoch/policy exact hàng space, mốc sự kiện =
`spaces.created_at` trong cửa sổ đồng hồ, không đòi sổ.
Genesis muộn không backdate/fresh-date được; backfill thuộc
slice riêng thay guard tường minh.

### LC-B2 — CAS mười tám kind, cấm DELETE

UPDATE thao tác: `generation` +1 đúng một bước tới trần
1000000000, space bất biến, mốc sự kiện không lùi trong cửa
sổ đồng hồ, định danh thao tác mới khác cũ (thử lại exact
không ghi), policy kết quả = policy mới, `spaces` đã mang
chủ/epoch/policy mới đọc `FOR SHARE`, trục kind không nêu
`IS NOT DISTINCT FROM` cũ. Policy +1: yêu cầu xóa,
đóng-chọn-xóa, khôi phục, bắt đầu chép, commit, bắt đầu đóng
chuyển, hết hạn applied, gia hạn, gỡ vượt hạn mức applied,
đặt/gỡ khóa applied, thành viên vào/rời, đổi chế độ applied,
hủy chỉ đang chép. Policy giữ: yêu cầu chuyển, hủy lúc chờ,
mọi no-change ghi. Epoch +1 chỉ khôi phục/commit/thành viên
rời. Hình dạng từng kind:

- **Yêu cầu xóa**: mở/chờ/đang chép tự nguyện → giữ|chờ
  provider nguyên nhân `requested`, người yêu cầu exact vai
  actor (chủ/thành viên), xóa trục chuyển; giữ thì yêu cầu =
  mốc sự kiện, deadline +86400, cờ thành viên exact; chờ
  provider tiến độ rỗng. Điều kiện/nghĩa vụ exact.
- **Đóng-chọn-xóa**: mở/chờ/đang chép tự nguyện/giữ/chờ
  provider → chờ provider nguyên nhân
  `account_closure_delete`, người yêu cầu chủ, actor chủ; đã
  chờ provider giữ tiến độ/definitive/lỗi exact, chưa thì
  rỗng; nghĩa vụ provider cũ vắng, mới chủ cũ = chủ mốc giữ =
  mốc sự kiện + 2592000.
- **Khôi phục**: giữ trước deadline → mở, actor chủ, xóa
  thành viên iff người yêu cầu cũ ≠ chủ.
- **Yêu cầu chuyển**: mở có thành viên, chờ nguồn rỗng,
  transfer ≠ mốc xác nhận → chờ, người nhận = thành viên,
  yêu cầu = mốc sự kiện, actor chủ.
- **Hủy chuyển**: chờ/đang chép tự nguyện → mở xóa trục
  chuyển, thành viên giữ, actor chủ.
- **Bắt đầu chép**: chờ → chép tự nguyện hoặc pending đóng →
  chép đóng trước deadline; transfer exact, bắt đầu = mốc sự
  kiện, tổng = readiness required, available ≥ required,
  actor = người nhận = thành viên hiện tại, khóa cũ false,
  tự nguyện không hết hạn.
- **Commit**: đang chép, actor người nhận = thành viên,
  fingerprint transfer exact, tổng = tổng yêu cầu cũ, trước
  deadline đóng, khóa bảo mật false, tự nguyện không hết hạn,
  chờ nguồn cũ rỗng; chủ = người nhận, thành viên rỗng, mở,
  khóa cloud/hết hạn false; vượt hạn mức sinh iff
  owned-before ≥ max hoặc used-after > limit (since = mốc sự
  kiện, resolve +604800, noted false); chờ nguồn =
  transfer/chủ cũ/failure false; giữ chép đóng → nguồn cùng
  chủ cũ/mốc giữ, tự nguyện rỗng.
- **Bắt đầu đóng chuyển**: mở/thành viên/chờ nguồn rỗng/
  transfer ≠ xác nhận → pending đóng, người nhận = thành
  viên, yêu cầu = mốc sự kiện, deadline +604800, giữ chép
  exact, actor chủ.
- **Hết hạn**: ngừng quyền applied mở/chờ/chép tự nguyện cờ
  false → true, deadline fingerprint ≤ mốc sự kiện; ngừng
  no-change cờ đã true mọi pha giữ cờ; xóa applied cùng
  nguồn → giữ|chờ provider nguyên nhân `space_expiry` người
  yêu cầu hệ thống; xóa no-change chỉ giữ nguyên nhân
  `space_expiry`.
- **Gia hạn**: cờ hết hạn true, mở/chờ/chép tự nguyện, actor
  chủ, deadline mới > mốc sự kiện → cờ false.
- **Gỡ vượt hạn mức**: không đã xóa/chờ provider, actor chủ,
  fingerprint owned ≤ max, used ≤ limit; applied → bộ ba
  rỗng, no-change đã rỗng.
- **Đặt/gỡ khóa bảo mật/cloud**: không đã xóa/chờ provider;
  applied lật bool, no-change đã đích; cloud fingerprint
  `locked`/`restored`, đặt actor rỗng, gỡ actor rỗng|chủ, bảo
  mật đặt actor rỗng gỡ actor chủ.
- **Thành viên vào**: actor rỗng, mở/thành viên rỗng/chờ
  nguồn rỗng/hết hạn/khóa/vượt hạn mức rỗng → thành viên =
  fingerprint ≠ chủ.
- **Thành viên rời**: actor rỗng, fingerprint = thành viên
  cũ, không đã xóa → thành viên rỗng; chờ/chép tự nguyện →
  mở xóa chuyển; giữ cờ thành viên false; còn lại giữ
  pha/chuyển exact.
- **Đổi chế độ xóa**: actor chủ, mở/chờ; applied đổi chế độ,
  no-change cùng chế độ.

### LC-B3 — Chuyển hệ thống không định danh thao tác

`generation` +1, thao tác cuối exact toàn bộ trục
fingerprint, epoch exact, chủ/chế độ exact, mốc sự kiện
không lùi trong cửa sổ đồng hồ, `spaces` đã mang
chủ/epoch/policy mới. Quan sát chỉ mốc sự kiện lớn hơn hẳn,
mọi trục trạng thái exact, policy giữ, và một cơ chế ghi
no-change tại mốc đó: observe time chưa due chưa ghi, báo
provider lặp trên tiến độ đã ghi/đã xóa, báo nguồn lặp trên
failure đã noted/mốc xác nhận. Observe time applied: giữ due
→ chờ provider giữ nguyên nhân/người yêu cầu tiến độ rỗng;
pending/chép đóng due → chờ provider nguyên nhân
`transfer_timeout` người yêu cầu hệ thống xóa chuyển, giữ
chép → provider mốc giữ = max(cũ, yêu cầu + 2592000); vượt
hạn due → noted true; cả hai due áp cả hai; policy +1 iff
pha due. Provider tiến độ/lỗi: chờ provider, cặp đủ,
total/deleted không lùi, deleted ≤ total, definitive/lỗi
đúng kết cục (definitive chỉ gỡ khi deleted tăng thật; tăng
total đơn thuần giữ definitive, báo tiến triển cùng tiến độ
không gỡ lỗi nào), cấm applied giả không đổi, policy giữ.
Provider hoàn tất: chờ → đã xóa nguyên nhân exact, mốc xóa =
mốc sự kiện, xóa người yêu cầu/tiến độ/chuyển/giữ
khôi phục/khóa/vượt hạn mức/hết hạn/lỗi provider/giữ
provider, giữ chờ nguồn/giữ nguồn/thành viên/chủ/chế độ,
policy +1. Nguồn failure false → true; nguồn hoàn tất chờ →
rỗng, mốc xác nhận = transfer cũ, xóa giữ nguồn; policy giữ.

### LC-B4 — Đồng bộ hàng rào + giao thức ghi/thứ tự khóa

Đúng một dạng DB-only: `generation` +1, policy +1,
epoch/chủ/mốc sự kiện/mọi trạng thái/thao tác cuối exact,
`spaces` đã policy mới và `spaces.updated_at` trong cửa sổ
đồng hồ ≥ mốc sự kiện cuối; không thao tác cuối/sổ/audit cho
bước này. Ngoài dạng này policy chỉ đổi ở LC-B2/B3. Bundle
cấu hình tăng policy ngoài aggregate ghi hàng space, đồng bộ
hàng rào vòng đời, rồi hàng cấu hình — không để policy hàng
vòng đời tụt sau hàng rào sống.

Thứ tự khóa lớp 5 cập nhật: đầu sổ đóng tài khoản → nghĩa vụ
→ kết nối → đổi email → kết nối cloud → đầu sổ sao lưu két →
snapshot → dấu prune → space → **vòng đời** → lưu trữ cloud
space → membership → cấu hình → lời mời → upload → xóa tệp;
audit/outbox/sổ thao tác sau lớp 5; đầu sổ lớp 1/2/4/4b/4c/4d
khóa trước lớp 5 như các slice trước. Nhiều space khóa hàng
space rồi hàng vòng đời theo `space_id` tăng dần. Guard chỉ
đọc `spaces` `FOR SHARE` tại genesis và mọi UPDATE; không đọc
bảng nào khác.

### LC-B5 — Validator deferred tại commit

Thao tác cuối non-null thì tại commit tồn tại
`space_operation_ledger_entries(space_id, last_operation_id)`
cho từng snapshot hàng xếp hàng; genesis/không thao tác cuối
không đòi; không so family/kind/fingerprint/kết cục/policy
kết quả/generation kết quả; không so snapshot `spaces` cuối
giao dịch. Cấm `SET CONSTRAINTS ... IMMEDIATE` rồi sửa
sổ/`spaces` cùng giao dịch (Residual).

### LC-B6 — Quy ước slice và checker

`check_static.py` có inventory/hash/marker/fixture riêng cho
0017: inventory bảng/cột/constraint/index/function/trigger
exact (67 cột, 21 constraint, không index), hash chuẩn hoá
đóng băng từng đối tượng + toàn file, marker LC-B1..LC-B6
đúng một lần trong header, marker ngữ nghĩa + biên số exact
(86400 ×3, 604800 ×7, 2592000 ×3, trần epoch/policy/
generation/owned/u64, cửa sổ đồng hồ 4 điểm, nil UUID ×17,
giây nguyên ×14, CHECK null-safe ×10, guard shape null-safe
×24), assertion guard chỉ đọc `spaces` hai điểm `FOR SHARE`
validator chỉ sổ thao tác space, cấm ALTER/index
phụ/DEFAULT/EXECUTE động/SECURITY DEFINER/CASCADE/early
RETURN/`OR TRUE`, quét từ cấm + mảnh identifier
secret/plaintext/token/email/name/filename/push/public/
attestation/assertion/digest/password/PII/path/wipe/
evidence/grant/otp/manifest/address/content/payload/
credential/session/cookie/seed/mnemonic/auth/bearer/jwt/
salt/nonce/endpoint/url/phone/location/private/label/
material/blob/key_material/master_key/wrapped_key/
private_key/api_key/verification trên code đã strip literal
(`provider`/`policy` tập token exact trục domain, `path` chỉ
`search_path`, `name` vắng), fixture đột biến gồm genesis
sai, CAS nhảy/tái dùng id/mốc lùi, policy/epoch delta, nới
pha/actor/deadline/exact từng họ kind, hệ thống ghi đè thao
tác cuối, quan sát cùng mốc, provider lùi/definitive
gỡ sai/hoàn tất giữ khóa, nguồn hoàn tất không xóa giữ, giữ
sai, đồng bộ hàng rào đổi trạng thái/policy > 1, validator
bỏ sổ/đòi genesis/immediate, DELETE, cột cấm từng mảnh,
DEFAULT/ALTER/CASCADE/SECURITY DEFINER/EXECUTE động, bọc
nested block comment bảng/trigger/constraint, dollar-quote
và apostrophe case-flip, và chấp nhận từ cấm trong comment
ngoài dollar-quote + reformat thuần túy. Số kiểm tra/fixture
thật ghi ở mục Kiểm thử và README sau khi chạy.

## Nghĩa vụ tầng gọi

- **Thẩm quyền + bằng chứng**: ảnh chụp thẩm quyền độc lập
  (chủ/thành viên kỳ vọng, epoch/policy kỳ vọng, trạng thái
  tài khoản/thành viên/thiết bị, máy chính), grant nhạy cảm
  §4.4 cửa sổ 300 giây exact kind/actor/thiết bị/space/
  operation, bằng chứng readiness/copy/capacity/ownership/
  expiry/within-limit/cloud/provider/source cửa sổ 900 giây
  gắn đúng đối tượng — toàn bộ phía tầng gọi; DB chỉ ghi trục
  fingerprint domain, không lưu cửa sổ bằng chứng. Mint bằng
  chứng sai là chuyển giả: domain và DB chỉ kiểm gắn
  kết/pha/biên.
- **Chính sách hiện hành + bundle**: hạn space/gia hạn, giới
  hạn sở hữu/dung lượng, trạng thái cloud thật, chép thật tới
  đích, quota/đóng tài khoản/cloud/membership/cấu hình bundle
  nguyên tử đúng thứ tự khóa LC-B4, `spaces` chủ/epoch/policy
  ghi trước hàng vòng đời — tầng gọi; DB bắt hình dạng và
  delta, không chứng minh bundle ngoài hàng này đầy đủ.
- **Hiệu ứng đúng một lần đúng thứ tự**: audit space 0005,
  thông báo chủ/thành viên/chủ cũ, thu hồi lease/hủy mời/xóa
  cache, bắt đầu/hủy chép/dọn đích, hạch toán quota, xóa
  nguồn, giữ/hủy nghĩa vụ token, giải phóng quota/xóa audit
  ở đã xóa — tầng gọi thực thi cùng giao dịch/CAS
  `generation`, mint định danh nguồn audit cho chuyển hệ
  thống applied theo doc domain.
- **Khử trùng vĩnh viễn A-B-A**: sổ thao tác space tra trước
  thao tác, ghi sau kết cục trong cùng giao dịch; không tái
  dùng operation/transfer UUID trong lịch sử space; validator
  chỉ đòi mục sổ tồn tại, không so
  family/kind/fingerprint/kết cục.
- **Lỗi ngoài + rate limit**: một mã generic duy nhất
  `space.lifecycle_not_available` cho mọi lý do, redact
  SQLSTATE/constraint/DETAIL/định danh khỏi API/log, không lộ
  space/chủ/thành viên/pha có tồn tại; endpoint vòng đời và
  đồng bộ hàng rào rate-limit phía tầng gọi.
- **Job nền**: observe time tới deadline/giữ khôi phục/đóng
  chuyển/vượt hạn mức, báo provider/nguồn qua đường hệ thống
  nội bộ, cấm endpoint người dùng cho xác nhận provider/
  nguồn.

## Bảo mật và riêng tư

Schema không chứa secret, plaintext, token, credential,
session/cookie, seed/mnemonic, vật liệu khóa, địa chỉ liên
lạc, tên, tên tệp, đường dẫn, manifest, digest, bằng chứng
hay nội dung space: định danh transfer/operation mờ, byte
chỉ kích thước, nghĩa vụ giữ chỉ mục đích/chủ cũ/mốc giữ,
mọi trục còn lại tập đóng hoặc mốc/đếm. Lỗi guard generic
không detail; vi phạm unique/FK/CHECK là lỗi PostgreSQL
riêng tầng gọi phải map mã generic + redact. Guard không
chống role quyền cao/tắt trigger — role/grant/RLS là slice
sau. Hàng đã xóa giữ nguyên nhân/mốc/thành viên/nghĩa vụ
nguồn theo domain; purge hàng vòng đời là quyết định
retention sau (Residual).

## Phương án khác

- **Bảng con nghĩa vụ giữ/chờ nguồn**: loại — domain tối đa
  một nghĩa vụ mỗi mục đích và một chờ nguồn, trải phẳng giữ
  mọi bất biến trong CHECK/guard một hàng, bảng con chỉ thêm
  khóa/validator và vượt brief một bảng.
- **Cột `transfer_from_owner`**: loại — suy exact từ chủ hàng
  trong mọi pha chuyển, nhân đôi mời lệch.
- **Suy trạng thái cloud fingerprint từ trục khóa**: loại —
  mất một cột khỏi ngân sách 67 và fingerprint không còn
  exact sau khi hệ thống xóa khóa ở đã xóa.
- **Cột `effective_status`/`updated_at`**: loại — trạng thái
  hiệu lực suy từ pha + điều kiện nền, mốc sự kiện cuối đã là
  mốc ghi duy nhất domain mang; nhân đôi mời lệch.
- **Validator so fingerprint/kind mục sổ**: loại — slice 0001
  không đóng taxonomy text họ này, bịa chuỗi là sai; khử
  trùng vĩnh viễn thuộc giao thức sổ tầng gọi.
- **Index worker deadline**: loại ở slice này — chưa có job
  nền/DB thật để EXPLAIN, index đoán trước chỉ thêm chi phí
  ghi; slice job nền quyết.

## Ánh xạ còn lại → phần sau

| Aggregate còn lại | Ghi chú |
| --- | --- |
| Vé truy cập / lease nâng cao | Sau vòng đời space |
| Registry danh tính email | Đặt chỗ/giải phóng danh tính, liên hệ giữ lại của tác vụ xóa |
| Role/grant/RLS + runner | Khi G1 có DB thật dùng-một-lần |
| Job nền deadline/provider | Index worker + lịch observe/confirm khi có DB thật |

## Kế hoạch chia việc

Slice này là một phần schema duy nhất qua vòng vai Tech Lead
→ Dev → Reviewer → Security Bug Hunter → Tester → refactor,
commit sau khi vòng vai xong; không áp DB thật, không tick
gate. Phần tiếp theo theo thứ tự phụ thuộc aggregate (vé
truy cập hoặc job nền) do Tech Lead chốt brief riêng.

## Kiểm thử

- `python3 backend/db/check_static.py`: slice 0017 có
  214 kiểm tra tĩnh và 131
  fixture đột biến (số thật lúc viết note; README ghi cùng
  số). Checker chỉ đọc SQL như text — không parse, không áp
  dụng PostgreSQL.
- `cargo test -p duovault-domain lifecycle`: test domain
  vòng đời chạy độc lập để xác nhận hành vi domain slice ánh
  xạ không đổi (slice không sửa domain).
- `git diff --check` + quét secret/PII trên diff trước khi
  báo cáo.
- Chưa kiểm: parse/áp dụng PostgreSQL 17 thật, tích hợp
  CAS/đua unique/trigger/deadlock, EXPLAIN index — chờ môi
  trường DB dùng-một-lần ở G1 dữ liệu giả.

## Residual

- Nháp chưa áp dụng, chưa parser-verified, không phải bằng
  chứng G0/G1, không tick gate, chỉ dữ liệu giả; mọi bảo đảm
  DB ở trên chưa chứng minh trên PostgreSQL 17 thật.
- Thẩm quyền, ảnh chụp chủ/thành viên/thiết bị chính, grant
  xác thực lại 300 giây, bằng chứng 900 giây
  (readiness/copy/capacity/ownership/expiry/within-limit/
  cloud/provider/source), chép thật/quota/đóng tài khoản/
  cloud/membership/cấu hình bundle và hiệu ứng đúng một lần
  đúng thứ tự là bất biến tầng gọi; DB bắt hình dạng/delta/
  exact trục, nên chuyển đúng hình dạng nhưng sai thẩm quyền
  hoặc bằng chứng giả vẫn commit được nếu tầng gọi trình —
  domain là cổng thẩm quyền, DB là gương hình dạng/lịch sử.
- Khử trùng vĩnh viễn A-B-A thuộc sổ tầng gọi: guard chỉ cấm
  tái dùng định danh thao tác ngay sau thao tác cuối và
  transfer trùng mốc xác nhận gần nhất; validator chỉ đòi
  mục sổ thao tác tồn tại, không so
  family/kind/fingerprint/kết cục/policy kết quả.
- Provider hoàn tất không mang bằng chứng tổng: guard chấp
  nhận hoàn tất từ mọi tiến độ đã ghi (kể cả chưa tiến độ)
  đúng domain; tổng thật đã xóa ở provider là bằng chứng
  tầng gọi, mint sai là đã xóa giả.
- Đồng bộ hàng rào giả/phình generation: dạng DB-only không
  đòi sổ/audit nên tầng gọi trình đồng bộ không có bundle
  cấu hình thật vẫn tăng policy/generation được trong cửa sổ
  đồng hồ; rate-limit + bundle nguyên tử thuộc tầng gọi,
  không trình đồng bộ ngoài bundle thật.
- Cấm `SET CONSTRAINTS ... IMMEDIATE` rồi sửa sổ/`spaces`
  cùng giao dịch: validator/FK composite xét khi trigger
  chạy, sửa sau đó chỉ xét lại ở lần ghi vòng đời kế tiếp.
- Backfill hàng genesis cho space có trước 0017, purge hàng
  đã xóa/retention, index worker deadline/provider, chi phí
  validator/khóa lớp 5 vị trí sau space chưa đo; trần
  `generation` 1000000000 là nháp dùng chung các slice.
- Điểm chờ Smith fail-closed giữ nguyên domain: chủ cũ không
  thành viên sau commit, khóa bảo mật trong đóng chuyển là
  ngõ cụt tới timeout, epoch khi hết hạn/gia hạn, hạn gia hạn
  sau commit, nhiều chờ nguồn đồng thời, audit xóa nguồn sau
  đã xóa lưu ở đâu — slice này không quyết thay, chỉ gương
  hành vi domain hiện tại.
