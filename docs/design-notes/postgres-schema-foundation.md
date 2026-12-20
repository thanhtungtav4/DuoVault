# Design note: PostgreSQL schema foundation (slice 0001)

- **Issue/Epic:** DuetVault backend persistence, foundation slice
- **Tác giả:** Dev (phần schema foundation)
- **Người duyệt:** Tech Lead (đã duyệt thu hẹp phạm vi slice này);
  Reviewer / Security Bug Hunter / Tester duyệt tiếp trong vòng vai
- **Trạng thái:** Nháp
- **Liên quan:** ADR-0004 (PostgreSQL, chưa Redis),
  `docs/process/cto-decisions-2026-12-20.md` (CTO-LEDGER-01,
  CTO-BS2-01), domain `lease`, `invite`, `operation_ledger`,
  `space_operation_ledger`, `cto_policy`

> **Giới hạn bằng chứng.** Đây là nháp thiết kế kèm một file SQL nháp
> (`backend/db/migrations/0001_foundation.sql`). Chưa có DB thật,
> chưa chạy container, SQL chưa được PostgreSQL parse hay áp dụng,
> và tài liệu này **không phải bằng chứng G0/G1**, không tick gate
> nào. Mọi khẳng định "DB bảo đảm X" dưới đây nghĩa là "schema nháp
> được viết để bảo đảm X khi được áp dụng đúng", chưa được chứng
> minh trên PostgreSQL 17 thật.

## Vấn đề

Domain thuần (`backend/domain`) đã chốt nhiều bất biến nhưng tự nó
không thực thi được tính nguyên tử: hai bản dựng lại từ cùng một
bản ghi đều có thể "thành công" trong bộ nhớ. Các module domain
đều ghi rõ tầng lưu trữ phải cung cấp CAS theo `generation`, ràng
buộc duy nhất trong DB, một giao dịch cho một thao tác, sổ khử
trùng lặp (operation ledger) và outbox hiệu ứng cùng giao dịch.
Slice này đặt nền cho các cơ chế đó mà không cố ánh xạ toàn bộ
aggregate cùng lúc: chỉ neo danh tính (accounts, spaces), lease +
lineage + tiêu hao phê duyệt chủ, invite + ô invite, hai sổ thao
tác (account/space), outbox và tombstone.

## Đề xuất

### Phạm vi slice

13 bảng trong schema `app`, một file SQL thuần PostgreSQL 17,
`BEGIN … COMMIT`, không role/grant/runner/dependency:

| Bảng | Vai trò trong slice |
| --- | --- |
| `accounts` | Neo danh tính: `account_id`, `generation`, `created_at`. Chưa có hồ sơ/xác thực/vòng đời. |
| `spaces` | Neo + hàng rào: chủ, `generation`, `epoch` 1..4294967295 (trần u32 của domain `Epoch`), `policy_version`/`membership_version`/`manifest_version >= 1`. Chưa có trạng thái/chế độ/hạn/cấu hình. |
| `leases` | Một hàng cho mỗi lease đã cấp; trạng thái, chế độ, các mốc issued/expires/renew_after/absolute_deadline/space_deadline, hàng rào epoch/policy_version lúc cấp. |
| `lease_lineage` | Mọi `lease_id` từng dùng trong một phiên theo thứ tự, để làm mới cấm tái dùng ID tiền nhiệm. |
| `owner_approval_consumptions` | Phê duyệt của chủ tiêu hao đúng một phiên (`approval_id` PK, `session_id` UNIQUE), gắn space/người xem/thiết bị/người phê duyệt/lease đầu tiên/cửa sổ hiệu lực. |
| `space_invites` | Một hàng cho mỗi lời mời; chỉ lưu `code_digest` mờ; bộ ba tiêu hao (người tiêu hao, lần thử, kết cục) nhất quán với trạng thái. |
| `space_invite_slots` | Ô lời mời hiện tại duy nhất mỗi space; `current_invite_id` null khi ô trống, FK composite giữ lời mời đúng space + chủ của ô. |
| `account_operation_ledgers`, `space_operation_ledgers` | Đầu sổ: `generation = entry_count + 1`, `next_sequence = entry_count + 1`, `max_tracked_entries` lưu kèm (sổ account 1..200000, sổ space 2..200000), `entry_count <= max_tracked_entries`; sàn genesis account 1 mục/`generation` 2, space 2 mục/`generation` 3. |
| `account_operation_ledger_entries`, `space_operation_ledger_entries` | Mục sổ append-only: PK (phạm vi, `operation_id`), UNIQUE (phạm vi, `sequence`), `fingerprint` đúng 32 byte và khác toàn 0. `resulting_generation`: sổ account nullable, có mặt thì `>= 1`; sổ space NOT NULL `>= 0` (`Reserve` upload ghi 0 hợp lệ). |
| `outbox_events` | Hiệu ứng ghi cùng giao dịch, giao sau commit, at-least-once, khử trùng lặp bằng `dedupe_key` UNIQUE. |
| `tombstones` | Bằng chứng đã xóa theo digest + `key_version >= 1` (trong PK), giữ ít nhất 4320 giờ; không cột `generation` (ghi một lần, không mutate). |

### Quy ước schema

- **Định danh:** `uuid` do tầng gọi sinh bằng CSPRNG và truyền
  tường minh; không `DEFAULT gen_random_uuid()`, không default nào
  cả; mọi cột uuid có CHECK khác nil uuid. Phiên bản uuid (v4/v7…)
  chưa chốt — residual trước G1.
- **Generation:** `bigint >= 1` trên aggregate/đầu sổ (accounts,
  spaces, leases, space_invites, space_invite_slots, hai đầu sổ).
  Genesis aggregate là `generation = 1`, nhưng đầu sổ **không**
  genesis ở 1: sổ account genesis 1 mục nên `generation = 2`, sổ
  space genesis 2 mục nên `generation = 3` (xem giao thức dưới).
  Tombstone không có `generation`. Domain dùng `u64` còn `bigint`
  là signed 64-bit: tầng gọi phải chuyển đổi checked và
  fail-closed trước tràn — residual đã ghi. Không cột
  `state_version` riêng: `generation` chính là phiên bản trạng
  thái cho CAS; hai bộ đếm song song chỉ tạo thêm trục lệch nhau.
  Nếu slice aggregate sau chứng minh domain cần `state_version`
  tách khỏi `generation`, đó là migration riêng kèm quy tắc đồng
  bộ — residual tường minh.
- **Thời gian:** mọi mốc là `timestamptz`, giờ server là nguồn sự
  thật; domain `UnixSeconds` chuyển đổi ở biên tầng lưu trữ, không
  bao giờ nhận giờ máy khách. `timestamptz` lưu tới micro-giây còn
  domain là giây nguyên: tầng gọi **phải cắt về giây nguyên**
  trước khi ghi mọi mốc domain, nếu không rehydrate sẽ lệch trục.
  Slice này chưa thêm CHECK `date_trunc('second', …) = …` cho
  từng cột (nhiều cột, và mốc vận hành như `created_at` có thể
  muốn độ mịn hơn) — quyết định CHECK giây ở G1 là residual.
  Runner phải ghim `TimeZone = UTC` cho session migration/ghi.
- **Enum:** `text` + CHECK liệt kê tập đóng (trạng thái lease/invite,
  access_mode, join_outcome, scope_kind, và `end_reason_code` của
  lease ánh xạ theo trạng thái — xem cụm lease); không dùng
  PostgreSQL ENUM type, thêm giá trị là migration sửa CHECK,
  domain là nguồn sự thật. `family`/`kind`/`outcome` của sổ và các
  mã lý do/lỗi còn lại chỉ CHECK độ dài + mẫu
  `^[a-z][a-z0-9_]{0,63}$` trong slice này — không liệt kê ma
  trận giá trị ở DB, ma trận đóng vẫn ở domain.
- **Digest mờ:** `bytea`, tên cột không gợi thuật toán
  (`fingerprint`, `code_digest`, `subject_digest`). Chỉ nơi domain
  đã cố định mới khóa độ dài: `fingerprint` đúng 32 byte (domain
  `[u8; 32]`). Nơi khác là khoảng 32..64 byte (sàn 32: digest
  ngắn hơn bị coi là đoán được); thuật toán, mã hóa,
  có khóa (keying) hay không chờ G2. So sánh hằng-thời-gian là việc
  của tầng gọi; DB chỉ dùng equality cho unique index/tra cứu —
  điểm này cần Security review ở G2.
- **Khóa ngoại:** mọi FK `ON DELETE RESTRICT ON UPDATE NO ACTION`,
  cấm CASCADE tuyệt đối. Xóa là workflow tường minh kèm tombstone,
  không bao giờ xóa dây chuyền; hàng cha không xóa được khi còn
  hàng con tham chiếu. `tombstones.scope_id` cố ý không có FK: hàng
  phạm vi có thể đã bị xóa trong khi tombstone phải còn.
- **Cấm cột nhạy cảm:** không cột password/token/secret/plaintext/
  email/name/filename trong slice. Outbox chỉ lưu `claim_digest`
  (digest mờ của giá trị claim entropy cao worker tự sinh, xoay
  mỗi lần claim) — không lưu giá trị claim gốc, lộ DB không cho
  khả năng nhận việc. Ngoại lệ còn lại là `payload jsonb`
  (object, tối đa 4096 byte theo biểu diễn text UTF-8): đây là
  jsonb do tầng gọi kiểm soát nên schema **chưa chứng minh được**
  payload không chứa nội dung nhạy cảm; payload chỉ được chứa
  khóa trong allowlist theo `event_kind` do tầng gọi giữ, và
  registry/validator allowlist là residual bắt buộc trước dữ
  liệu thật (xem Bảo mật).
- **Đặt tên:** snake_case; constraint/index theo tiền tố
  `pk_`/`uq_`/`ck_`/`fk_`/`ix_`, trigger `trg_`; mọi bảng có PK
  tường minh.
- **Giả định môi trường:** migration giả định DB trống, schema
  `app` chưa tồn tại; `CREATE SCHEMA app` fail-closed nếu schema
  đã có (không `IF NOT EXISTS` để khỏi che trôi lệch). Mọi object
  đều qualify `app.`; runner vẫn phải ghim
  `search_path = app, pg_catalog` tường minh thay vì dựa mặc định
  của role, và kiểm tra DB đích trống trước khi chạy.
- **Index cho FK:** mọi cột FK có index dẫn đầu bằng cột đó (kể cả
  index lịch sử theo space/account/device) để kiểm tra RESTRICT
  và quét theo cha không seq-scan; tính đủ của index phải
  EXPLAIN ở G1. Riêng recipient outbox là index **partial**:
  `ix_outbox_events_recipient_account (recipient_account_id,
  created_at, event_id) WHERE recipient_account_id IS NOT NULL`
  (kèm `ix_outbox_events_recipient_pending` partial pending +
  recipient non-null) — hàng recipient null không tham chiếu
  account nào nên không cần vào index FK, kiểm tra RESTRICT chỉ
  chạm hàng non-null.
- **Neo vĩnh viễn:** DELETE bị cấm trên **mọi** bảng của slice
  (kể cả leases/invites/slots/outbox/tombstones) bằng guard
  trigger từng bảng; `lease_lineage`,
  `owner_approval_consumptions`, mục sổ và `tombstones` chỉ
  INSERT. Đường xóa hợp pháp/purge sau này phải thay guard trong
  slice riêng đã duyệt, không bypass tùy tiện — đối chiếu nghĩa
  vụ xóa dữ liệu là residual.

### Giao thức CAS và giao dịch

Một thao tác nghiệp vụ = đúng một giao dịch DB. Hiệu ứng ra ngoài
chỉ đi qua outbox sau commit; không gọi dịch vụ ngoài trong giao
dịch.

1. **Genesis:** INSERT aggregate với `generation = 1` tường minh.
   Ngoại lệ đầu sổ: bundle genesis ghi đầu sổ **trực tiếp ở giá
   trị genesis** cùng giao dịch với các mục genesis — sổ account
   `generation = 2, entry_count = 1, next_sequence = 2`; sổ space
   `generation = 3, entry_count = 2, next_sequence = 3` — kèm
   `max_tracked_entries` đã chốt của sổ đó. Không bao giờ tồn tại
   đầu sổ rỗng (`entry_count = 0`) đã commit. Trùng PK
   nghĩa là bản ghi đã tồn tại: rollback, đọc lại ở giao dịch mới,
   phân loại exact-retry hay xung đột qua sổ thao tác. Cấm
   `ON CONFLICT DO UPDATE` cho aggregate (và slice này không dùng
   `ON CONFLICT` ở bất cứ đâu) vì upsert nuốt mất phân biệt
   genesis/exact-retry/xung đột.
2. **Mutation:** khóa hàng theo thứ tự khóa dưới đây
   (`SELECT … FOR UPDATE`), đọc `generation` hiện tại, để domain
   quyết định, rồi ghi bằng CAS:
   `UPDATE … SET generation = $expected + 1, … WHERE id = $id AND generation = $expected`.
   Rowcount khác 1 → rollback toàn bộ giao dịch, đọc lại ở giao
   dịch mới và phân loại lại; không thử lại mù trong cùng giao dịch
   và không ghi một phần.
3. **Exact-retry không tăng generation:** trước khi mutate, tra sổ
   theo (phạm vi, `operation_id`). Trùng `operation_id` và trùng
   `fingerprint` mọi trục → trả kết cục đã ghi, không tăng
   generation, không thêm mục sổ, không thêm outbox. Trùng
   `operation_id` nhưng khác fingerprint → xung đột, từ chối,
   không mutate. Kiểm tra này đi trước cả kiểm tra cạn generation
   theo đúng thứ tự domain đã đóng.
4. **Cùng giao dịch:** CAS aggregate + CAS đầu sổ + INSERT mục sổ
   + INSERT outbox + INSERT tombstone (nếu có) commit hoặc rollback
   cùng nhau. Đầu sổ tăng `generation`, `entry_count`,
   `next_sequence` trong cùng CAS đó. CHECK
  `generation = entry_count + 1`, `next_sequence = entry_count + 1`
  và `entry_count <= max_tracked_entries` giữ số học đầu sổ;
  guard + deferred validator (S-B4) chứng minh thêm số mục thật,
  sequence liên tục và trần không sửa lén tại commit — vẫn là
  khẳng định về bản nháp, chưa chạy trên DB thật.
   Làn khẩn cấp 5% là chính sách tầng gọi trên
   `max_tracked_entries` đã lưu, DB chỉ chặn trần cứng.
5. **Thứ tự khóa cố định theo domain** (`space_operation_ledger`,
   Tech Lead đã chốt) để tránh deadlock, áp dụng cho mọi thao tác
   chạm nhiều sổ/bảng: **(1)** đầu sổ thao tác account theo thứ tự
   byte UUID `account_id` tăng dần → **(2)** đầu sổ thao tác space
   → **(3)** đầu sổ quota account theo thứ tự byte UUID tăng dần
   (bảng quota thuộc slice sau, thứ tự đã giữ chỗ từ nay) →
   **(4)** các aggregate nguồn còn lại (accounts/spaces/leases/
   invites/slots/…) theo thứ tự cố định của giao dịch đó; mục sổ,
   outbox, tombstone INSERT sau cùng trong cùng giao dịch. Không
   giao dịch nào khóa ngược thứ tự này (commit chuyển chủ chạm
   hai sổ quota + sổ account người nhận + sổ space là ca kiểm
   chứng chính). Hàng con mới INSERT thì khóa hàng cha trước
   trong lớp (4); unique partial index là trọng tài cuối cho đua
   cấp lease/invite (vi phạm unique → rollback, phân loại lại ở
   giao dịch mới).
6. **Mức cô lập:** nền là READ COMMITTED + khóa hàng + CAS + unique
   constraint. Chưa khẳng định cần SERIALIZABLE; quyết định và
   kiểm thử tranh chấp thuộc G1 khi có DB thật. Deadlock/lỗi tuần
   tự hóa → rollback và thử lại toàn bộ thao tác với cùng
   `operation_id` (an toàn nhờ exact-retry), có giới hạn số lần ở
   tầng gọi.

### Guard trạng thái trong DB (Security BLOCK S-B1..S-B6)

CAS ở tầng gọi không đủ nếu một đường ghi lỗi/độc hại bỏ qua nó,
nên schema nháp tự thực thi các bất biến sau bằng trigger (chưa
parser-verified, xem giới hạn bằng chứng):

- **S-B1 guard từng bảng** (`BEFORE INSERT OR UPDATE OR DELETE`
  trên leases/invites/slot/outbox/tombstones/spaces/accounts và
  các bảng còn lại): genesis đúng `generation = 1` + trạng thái
  đầu (lease/invite `active`, slot trống, outbox chưa claim/
  `attempts = 0`, fence space đều 1, `updated_at = created_at`);
  identity/issuance bất biến; mọi UPDATE `generation = cũ + 1`
  đúng một bước; fence space đơn điệu không lùi; ma trận chuyển
  trạng thái đóng — lease chỉ `active → superseded/revoked/
  ended/expired` một lần (`expired` chỉ tại/sau `expires_at`),
  invite chỉ `active → consumed(pending)/cancelled/superseded/
  expired` rồi một lần ghi outcome cuối từ `pending`, terminal
  không thoát; `updated_at` không lùi; DELETE cấm toàn slice
  (purge là slice sau). Trần `generation`/fence
  `1000000000` (và `lineage_position <= 1000000`) chống tràn
  `bigint` và cạn bộ đếm — đây là trần nháp hợp lý, đổi trần là
  migration có duyệt. Mốc sự kiện do tầng gọi cấp
  (created/updated/issued/consumed/recorded/deleted) phải nằm
  trong cửa sổ **[đồng hồ DB − 300 giây, đồng hồ DB + 60 giây]**
  (20 điểm kiểm trong guard): không future-date và cũng không
  **backdate** quá 300 giây để qua mặt cửa sổ claim/approval/
  invite — các kiểm tra hết hạn so với `updated_at` do tầng gọi
  cấp chỉ có nghĩa khi mốc đó gần đồng hồ DB. Residual còn lại
  là chính cửa sổ 300 giây đó (backdate trong cửa sổ vẫn lọt;
  tầng gọi phải lấy giờ từ DB, không từ máy khách). Giao dịch
  chờ khóa lâu hơn cửa sổ sẽ fail và phải retry với mốc tươi;
  exact-retry tra sổ trước, không INSERT lại, nên không bị ảnh
  hưởng. `updated_at >= created_at` là CHECK trên mọi bảng có
  cả hai cột, và `updated_at` đơn điệu không lùi theo guard.
  Đồng hồ DB là nguồn sự thật thời gian. Invite: `consumed` chỉ
  khi `updated_at < expires_at` (tiêu hao nghiêm ngặt trước
  hạn), `expired` chỉ khi `updated_at >= expires_at` (tại/sau
  hạn); ghi outcome cuối từ `pending` được phép sau hạn.
- **S-B2 kiểm tra chéo lúc INSERT:** invite `active` phải có
  `owner_account_id` = chủ hiện tại của space; approval phải có
  approver = chủ hiện tại, khớp tuple (space/account/device)
  của lease đầu tiên, `observed <= consumed <= issued <
  valid_until`, lease đầu hết hạn không quá `valid_until`, và
  trần nháp `valid_until <= observed_at + 24 giờ`; lease làm
  mới cùng phiên bị chặn `expires_at <= valid_until` của hàng
  tiêu hao đã tồn tại (guard lease lúc INSERT), và guard tiêu
  hao chặn mọi lease đã có trong phiên vượt `valid_until` để
  thứ tự ghi không mở lỗ; snapshot
  fence của lease phải bằng fence space tại thời điểm INSERT.
  Cả ba khóa hàng space `FOR SHARE` để tuần tự hóa với giao
  dịch đổi chủ/fence (thứ tự khóa: đầu sổ → space → lease/
  invite). Một phiên một tuple: deferred validator bắt mọi
  lease của phiên cùng (space, account, device,
  `absolute_deadline`), lineage phủ đúng mỗi lease một lần ở vị
  trí liên tục theo thứ tự cấp, chỉ vị trí cuối được `active`;
  unique partial một-active là trọng tài cho đua INSERT đầu
  tiên. Thứ tự ghi trong giao dịch: lease cũ về `superseded`
  trước khi INSERT lease mới, rồi lineage, rồi approval; invite
  cũ về terminal trước khi INSERT invite mới, rồi cập nhật slot. Bảng neo phiên riêng vẫn là phương án nếu kiểm thử
  tranh chấp G1 cho thấy trigger chưa đủ.
- **S-B3 slot là bundle deferred:** constraint trigger hoãn tới
  commit bắt slot tồn tại, chủ slot = chủ space hiện tại, và
  `current_invite_id` đúng là invite `active` duy nhất hoặc cả
  hai trống. Chuyển chủ chỉ commit được như một bundle: invite
  active cũ về terminal (digest null), slot làm trống + đổi
  chủ, space đổi chủ và tiến fence, cùng một giao dịch.
  Guard `guard_spaces` bắt buộc thêm: chủ đổi thì **cả
  `epoch` lẫn `policy_version` đều tăng nghiêm ngặt** (không
  chỉ đơn điệu không lùi), để mọi lease/invite cấp dưới chủ cũ
  bị fence loại; bundle chuyển chủ ở tầng gọi phải tăng cả hai
  trong cùng UPDATE/CAS đó.
- **S-B4 sổ thao tác:** genesis chính xác (account 2/1/2, space
  3/2/3 theo generation/entry_count/next_sequence); giao thức
  append là **mục trước, đầu sổ sau** — INSERT mục khóa đầu sổ
  `FOR UPDATE` và phải lấy đúng `sequence = next_sequence`
  (mục genesis là ngoại lệ duy nhất dưới `next_sequence`), rồi
  UPDATE đầu sổ đúng +1/+1/+1 với `max_tracked_entries` bất
  biến và mục cho `entry_count` mới đã tồn tại; deferred
  validator chứng minh `count = max(sequence) = entry_count
  <= max_tracked_entries` tại commit, kể cả bundle genesis
  account/space (thiếu đầu sổ/mục/slot là không commit được).
- **S-B5 outbox:** trường hiệu ứng bất biến; update duy nhất là
  claim, reclaim claim đã hết hạn, thả khi thất bại, delivered,
  dead-letter. Claim chỉ khi chưa claim hoặc claim cũ hết hạn,
  digest claim phải xoay khi reclaim, thời lượng claim trần
  300 giây tính từ `updated_at`; mỗi attempt đóng bằng thất
  bại/reclaim/dead tăng `attempts` đúng 1 (claim đầu và giao
  thành công không tăng); terminal bất biến. `dedupe_key` bắt
  buộc dạng `aggregate_kind:event_kind:<hậu tố >= 32 ký tự>`
  suy ra từ danh tính thao tác/hiệu ứng bằng digest có khóa
  (không id gốc, không nội dung payload) để một kind không
  chiếm khóa của kind khác; registry allowlist
  aggregate/event kind + khóa payload là residual bắt buộc
  trước dữ liệu thật.
- **S-B6 tombstone/digest:** tombstone chỉ INSERT (cấm
  UPDATE/DELETE), `subject_digest`/`code_digest`/
  `claim_digest` sàn 32 byte; digest phải có khóa và tách miền
  theo mục đích/phạm vi ở tầng gọi (hash không khóa của định
  danh đoán được là đảo ngược được bằng từ điển — schema không
  chứng minh được cách dựng, chờ G2); invite terminal bắt buộc
  `code_digest IS NULL`.
- **Lỗi guard:** một thông điệp generic duy nhất, không giá trị
  hàng, không `DETAIL`; mọi function ghim `search_path = ''`,
  không `SECURITY DEFINER`. Log vẫn phải redact tên constraint/
  định danh (residual dưới).

### Bất biến riêng từng cụm

- **Lease:** tối đa một lease `active` cho mỗi phiên
  (`uq_leases_one_active_per_session`, unique partial).
  `end_reason_code` ánh xạ enum đóng của domain theo trạng thái:
  `active`/`superseded`/`expired` bắt buộc **không** lý do;
  `revoked` bắt buộc một trong `explicit`, `account_unavailable`,
  `membership_unavailable`, `device_unavailable`,
  `authorization_withdrawn` (`RevocationReason`); `ended` bắt
  buộc một trong `session_ended`, `presence_unavailable`,
  `space_deadline_unavailable`, `owner_approval_expired`,
  `session_deadline_reached` (`EndReason`). TTL cứng ở DB:
  `expires_at <= issued_at + 300 giây` (CTO-BS2-01) và
  `renew_after = GREATEST(issued_at, expires_at - 150 giây)`,
  `renew_after < expires_at` — đúng công thức domain với
  `renew_before` CTO; đổi chính sách TTL/renew là migration sửa
  CHECK. `absolute_deadline >= expires_at`, chế độ `time_limited`
  bắt buộc có `space_deadline` và lease không sống quá hạn đó.
  Hàng rào lúc cấp: `epoch` 1..4294967295, `policy_version >= 1`
  (lệch loại: `PolicyVersion` của domain tự nó cho phép 0, nhưng
  genesis vòng đời là 1 và snapshot thành viên đòi `>= 1`, nên DB
  chặt hơn loại — tầng gọi không được persist fence 0). Ba index
  partial trên lease active theo space/account/device phục vụ quét
  thu hồi. Thu hồi thẩm quyền (mất thành viên/thiết bị/quyền, khóa
  space…) tăng epoch/`policy_version` và thu hồi lease active trong
  cùng giao dịch thay đổi đó. **Chưa ánh xạ:** bằng chứng hiện diện
  (co-presence, phía kia, điều kiện co-online) chưa có cột — lease
  trong slice này chưa đủ để rehydrate trọn vẹn `LeaseRecord`.
- **Phê duyệt chủ:** một phê duyệt tiêu hao đúng một phiên; làm mới
  cùng phiên dùng lại hàng tiêu hao tới `valid_until` và lease
  làm mới bị DB chặn `expires_at <= valid_until` (S-B2); người
  phê duyệt khác người xem (CHECK), cửa sổ
  `observed_at <= consumed_at < valid_until`. Guard INSERT bắt
  approver là chủ hiện tại và khớp tuple lease đầu (S-B2).
- **Invite:** tối đa một invite `active` mỗi space
  (`uq_space_invites_one_active_per_space`) và digest active duy
  nhất (`uq_space_invites_active_code_digest`). Invite active bắt
  buộc có `code_digest`; hàng terminal bắt buộc null digest để
  giảm bề mặt đoán offline (S-B6). `expires_at > created_at` và trần
  cứng `expires_at <= created_at + 72 giờ` ở DB (domain
  `INVITE_TTL_SECS`; hạn space có thể rút ngắn thêm ở tầng gọi).
  Ô invite gắn chủ hiện tại bằng FK composite
  `(space_id, owner_account_id) → spaces` (deferred): chuyển chủ
  phải hủy/thay invite active, đưa ô về trống và cập nhật chủ của
  ô + space trong cùng giao dịch; hàng invite lịch sử giữ
  `owner_account_id` của người phát hành tại thời điểm phát,
  không viết lại lịch sử. Tiêu hao chỉ trước `expires_at`,
  `expired` chỉ tại/sau `expires_at` (guard, S-B1). Trạng thái
  `consumed` khi và chỉ khi đủ bộ ba
  `consumed_by_account_id` + `join_attempt_id` + `join_outcome`,
  người tiêu hao khác chủ; trạng thái khác cấm cả ba.
- **Sổ thao tác:** append-only bằng trigger
  `BEFORE UPDATE OR DELETE` (`reject_ledger_mutation`) trên cả hai
  bảng mục sổ; không TTL, không purge trong slice này. Trigger là
  phòng thủ chiều sâu, không thay quyền DB: role ứng dụng phải bị
  thu hồi UPDATE/DELETE/TRUNCATE ở slice role/grant sau.
  Trần cứng 200000 theo CTO-LEDGER-01 và trần đã chốt từng sổ lưu
  ở `max_tracked_entries` (đổi trần là thao tác có kiểm soát,
  không sửa lén cùng CAS ghi mục); làn khẩn cấp 5% và checkpoint
  là chính sách tầng gọi, chưa thực thi ở DB. `fingerprint` toàn
  0 bị CHECK chặn ở cả hai sổ. `resulting_generation` bất đối
  xứng theo domain: sổ account nullable/`>= 1`, sổ space NOT
  NULL/`>= 0` vì `Reserve` upload là 0 hợp lệ.
  **Chưa ánh xạ:** các trục target/actor/sensitive-action của mục
  sổ chưa có cột; fingerprint 32 byte là neo exact-retry trong
  slice này, rehydrate đầy đủ cần slice sau.
- **Outbox at-least-once, claim nguyên tử:** worker sinh giá trị
  claim entropy cao bằng CSPRNG, chỉ lưu `claim_digest` mờ +
  `claim_expires_at` (cặp luôn cùng null/cùng có) bằng **một**
  UPDATE nguyên tử chọn hàng qua
  `WHERE event_id = (SELECT event_id … WHERE pending AND
  available_at <= now AND (claim hết hạn hoặc chưa claim)
  ORDER BY available_at, created_at, event_id
  FOR UPDATE SKIP LOCKED LIMIT 1)` — không SELECT-rồi-UPDATE hai
  bước. Chỉ holder của giá trị khớp `claim_digest` mới đánh dấu
  delivered/dead/thất bại, bằng UPDATE kèm điều kiện digest đó và
  claim chưa hết hạn; rowcount khác 1 là mất claim, bỏ qua.
  `attempts` đếm attempt đã đóng thất bại: thả khi thất bại,
  reclaim claim hết hạn và dead-letter mỗi cái tăng đúng 1
  (guard S-B5 thực thi), claim đầu/giao thành công không tăng;
  thất bại ghi `last_error_code`, xóa claim, đẩy `available_at`
  theo backoff. Thời lượng claim trần 300 giây ở DB; trần
  attempts chính sách worker/backoff **chưa chốt** là residual
  trước production (DB chặn sanity `attempts` 0..1000).
  Crash sau khi thực thi hiệu ứng nhưng trước khi đánh dấu →
  giao lại; phía nhận bắt buộc khử trùng lặp theo `dedupe_key`.
  `delivered_at`/`dead_lettered_at` không đồng thời, hàng
  terminal không còn claim. Payload: allowlist khóa theo
  `event_kind` là residual — schema chưa thực thi được allowlist
  trong jsonb, nên không khẳng định payload sạch nội dung nhạy
  cảm; validator ở tầng gọi + registry khóa phải có trước dữ
  liệu thật, và payload phải được đối xử như dữ liệu nhạy cảm
  cho tới lúc đó.
- **Tombstone:** PK (scope_kind, scope_id, subject_kind,
  `key_version`, subject_digest), `key_version >= 1` để xoay khóa
  digest không mồ côi tombstone cũ,
  `retain_until >= deleted_at + interval '4320 hours'` (180 ngày
  tuyệt đối, tránh lệch giờ lịch/DST của `interval '180 days'`)
  theo CTO-LEDGER-01, index theo `retain_until`. Không cột
  `generation`: tombstone ghi một lần, không mutate. Chỉ digest,
  không định danh gốc của chủ thể đã xóa. Job purge sau
  `retain_until` chưa có trong slice này.

## Bảo mật và riêng tư

- Mục tiêu server không thấy plaintext, nhưng nói đúng mức bằng
  chứng: schema không có **cột chuyên dụng** chứa nội dung, khóa,
  mã mời gốc hay thông tin cá nhân; invite/tombstone chỉ lưu
  digest. Riêng `payload` outbox là jsonb do tầng gọi kiểm soát
  (trần 4096 byte) — tầng gọi lỗi vẫn có thể nhét nội dung nhạy
  cảm vào đó và DB hiện không chặn được; allowlist khóa theo
  `event_kind` + validator là residual bắt buộc, chưa có thì
  không khẳng định payload sạch.
- Định danh tự nó không cấp quyền: biết `lease_id`/`session_id`/
  `invite_id` không thay kiểm tra thẩm quyền phía server trong
  cùng giao dịch; lỗi chi tiết không ra API/log (domain đã đóng
  public_code generic).
- Giá trị claim outbox là khả năng nhận việc nội bộ: sinh CSPRNG
  mỗi lần claim, DB chỉ giữ `claim_digest`, hết hạn ngắn, không
  log giá trị gốc, không trả ra ngoài worker; thuật toán/keying
  của digest chờ G2 như các digest khác.
- Chưa có role/grant/RLS trong slice: khi có DB thật phải tách
  role ứng dụng, role worker outbox, role migration (chủ sở hữu
  function/trigger), thu hồi UPDATE/DELETE/TRUNCATE trên mục sổ
  và quyền tắt trigger khỏi role ứng dụng — guard trigger không
  chống được role có quyền cao/`session_replication_role`/superuser;
  cân nhắc RLS như phòng thủ chiều sâu, không thay guard. Đây là
  residual bắt buộc trước khi dữ liệu thật chạm schema.
- Log/`DETAIL`: lỗi guard đã generic và không `DETAIL`, nhưng
  tên constraint, SQLSTATE, định danh trong log DB/API và
  `payload` outbox vẫn có thể lộ metadata; pipeline log phải
  redact và API chỉ trả mã generic — residual vận hành.
- Rate-limit: guard không giới hạn tần suất cấp lease/invite/
  approval, append sổ, claim churn hay tạo account/space; trần
  theo tài khoản/IP/thiết bị và chống lạm dụng thuộc tầng gọi/
  gateway, là residual bắt buộc trước dữ liệu thật. Deferred
  validator đếm mục sổ/quét phiên mỗi commit cũng là chi phí
  cần đo ở G1 (sổ tới 200000 mục) để không thành vector DoS.

## Phương án khác

- **PostgreSQL ENUM type:** gọn hơn nhưng thêm giá trị cần
  `ALTER TYPE` và khó rollback trong giao dịch; text + CHECK linh
  hoạt hơn và domain vẫn là nguồn sự thật.
- **Một bảng sổ chung cho account/space:** ít bảng hơn nhưng PK/FK
  phạm vi yếu đi và khóa đầu sổ dễ tranh chấp chéo; hai sổ riêng
  khớp hai aggregate domain riêng.
- **EAV/blob JSON cho aggregate con:** bị cấm trong slice này; cột
  tường minh + CHECK giữ bất biến ở DB thay vì đẩy hết lên tầng gọi.
- **Redis cho lease/queue:** ADR-0004 đã quyết chưa dùng; lease và
  outbox trên PostgreSQL để cùng giao dịch với dữ liệu nghiệp vụ.

## Ánh xạ aggregate còn lại → phần sau

Slice này cố ý không ánh xạ các aggregate sau; mỗi cụm là một slice
riêng với design note/migration riêng, theo thứ tự phụ thuộc gợi ý:

| Cụm sau | Domain liên quan | Ghi chú phụ thuộc |
| --- | --- | --- |
| Danh tính tài khoản | `account_creation`, `email_change`, `account_closure`, `sensitive_action` | Đặt chỗ danh tính email, xác thực/passkey chờ G2; accounts hiện chỉ là neo. |
| Space đầy đủ + thành viên | `space`, `status`, `lifecycle`, `space_config`, `space_creation`, `membership`, `permission` | Trạng thái, chế độ truy cập, hạn, quyền thành viên; bundle tạo space ghi genesis nhiều bảng cùng giao dịch. |
| Thiết bị | `device_registry`, `device_directive` | `leases.device_id` hiện chưa có FK vì chưa có bảng thiết bị. |
| Hiện diện lease | `lease` (phần bằng chứng) | Cột co-presence/phía kia/điều kiện co-online để rehydrate trọn vẹn. |
| Mục/manifest/upload | `item_deletion`, `upload` | `spaces.manifest_version` đã có hàng rào, bảng mục chưa có. |
| Quota | `quota`, `quota_ledger` | Trần gói/giá thuộc O11/O12 của Smith, không quyết ở đây. |
| Nhật ký kiểm toán | `account_audit_log`, `space_audit_log` | Retention/purge/tombstone riêng của sổ audit khác operation ledger. |
| Thông báo | `notification_delivery` | Hàng đợi giao thông báo riêng, dùng outbox làm nguồn hiệu ứng. |
| Cloud/migration/backup/transfer | `cloud_connection`, `space_cloud_migration`, `vault_backup`, `vault_transfer` | Token nhà cung cấp không vào schema này; broker/schema riêng theo ADR-0004. |
| Vé truy cập | `access_ticket` | Định dạng vé/PoP chờ G1/G2; thu hồi lease không tự cắt vé đã cấp. |
| Trục mục sổ còn thiếu | `operation_ledger`, `space_operation_ledger` | Target/actor/sensitive-action để rehydrate đầy đủ. |

## Kế hoạch chia việc

1. Slice này: design note + SQL nháp + checker tĩnh + README.
   Không commit/push trong vòng Dev; Lead commit sau vòng vai.
2. G1 khi có PostgreSQL 17 thật (môi trường dùng-một-lần): parse +
   áp dụng migration, kiểm thử CAS/unique/trigger/deadlock, quyết
   định mức cô lập, role/grant, runner + bảng lịch sử migration.
3. Các cụm aggregate ở bảng trên, mỗi cụm một slice theo cùng giao
   thức CAS/giao dịch/thứ tự khóa.
4. G2: thuật toán digest (invite/tombstone/fingerprint), so sánh
   hằng-thời-gian, định dạng vé/PoP, vật liệu xác thực.

## Kiểm thử

- `backend/db/check_static.py` (stdlib): kiểm tra tĩnh trên text
  SQL sau khi strip comment (và strip string cho quét cấm) —
  mọi statement phải phân loại được (BEGIN/COMMIT/SCHEMA/TABLE/
  INDEX/FUNCTION/TRIGGER) và mọi segment thân bảng là cột hoặc
  constraint có tên, **bất kể indent/xuống dòng/case/quoted
  identifier**; inventory **chính xác** bảng/cột (kiểu +
  nullability)/constraint/index/function/trigger (timing, sự
  kiện, bảng, deferred, function); **hash chuẩn hoá đóng băng**
  (SHA-256 cắt ngắn, chỉ chống trôi lệch) của từng table block,
  thân constraint, function + thân function, index, trigger và
  toàn file chuẩn hoá — reformat thuần túy qua, mọi sửa ngữ
  nghĩa (nới trần, thêm `OR TRUE`, đổi loại PK/UNIQUE/FK giữ
  tên, đổi đích FK, nới enum/regex) đều fail tới khi hash được
  cập nhật có duyệt; marker guard S-B1..S-B6 và mọi trần số
  (generation/fence/TTL/sàn digest/cửa sổ đồng hồ −300/+60
  giây) với **số lần xuất hiện chính xác**; cấm EXECUTE động
  (chỉ `EXECUTE FUNCTION` của trigger), cấm early RETURN ngoài
  guard validator đã đóng băng, cấm tautology `OR TRUE`; vắng
  ALTER/DISABLE/RULE/GRANT/REVOKE/DROP/TRUNCATE/CASCADE/
  `ON CONFLICT`/`gen_random_uuid`/password/token/`SECURITY
  DEFINER` trong code (quét trên code đã unquote + gộp khoảng
  trắng nên biến thể xuống dòng/quoted không lọt), cân
  ngoặc/dollar-quote, giới hạn 63 byte. Mutation fixtures tự
  kiểm (40 ca): checker phải từ chối biến thể yếu đi — trần
  ×10, `OR TRUE` trong CHECK/guard, PK/UNIQUE/FK đổi loại giữ
  tên, FK đổi đích, early RETURN, cột indent lạ/xuống
  dòng/quoted, GRANT động qua EXECUTE, thêm bảng quoted/xuống
  dòng, nới enum/regex, bỏ fence chuyển chủ, nới cửa sổ
  backdating, bỏ predicate partial recipient — và chấp nhận
  từ cấm chỉ trong comment cùng reformat thuần túy. Đây là
  kiểm tra text, không phải parse SQL.
- Chưa chạy: áp dụng trên PostgreSQL 17, kiểm thử tích hợp
  CAS/đua unique/trigger/thứ tự khóa, EXPLAIN index. Tất cả chờ
  môi trường DB thật ở G1; không suy diễn kết quả từ checker tĩnh.

## Residual

- SQL chưa parser-verified, chưa áp dụng; cú pháp PostgreSQL 17
  cần chứng minh trên DB thật dùng-một-lần trước khi tin cậy.
- Chưa role/grant/RLS/runner/bảng lịch sử migration/backup-PITR/
  connection pooling; guard trigger chưa đủ chống role có quyền
  cao/tắt trigger. Chưa redact log/`DETAIL` ở pipeline vận hành,
  chưa rate-limit cấp lease/invite/approval/append/claim.
- Trần nháp cần chốt lại trước G1/G2: generation/fence
  1000000000, approval `valid_until` 24 giờ, claim 300 giây,
  cửa sổ đồng hồ mốc sự kiện [−300 giây, +60 giây] (residual
  backdate trong 300 giây; giao dịch chờ lâu hơn cửa sổ phải
  retry mốc tươi), sàn digest 32 — đổi là migration. Chuyển
  chủ bắt cả `epoch` lẫn `policy_version` tăng nghiêm ngặt ở
  DB; tầng gọi chuyển chủ phải tăng cả hai, nếu domain sau này
  chỉ muốn một trục thì đó là migration có duyệt, không nới
  guard lặng lẽ.
- Chi phí deferred validator (đếm mục sổ, tự-join phiên) và
  tranh chấp khóa `FOR SHARE`/`FOR UPDATE` chưa đo; EXPLAIN +
  kiểm thử deadlock/đua ở G1, cân nhắc bộ đếm/neo phiên nếu đắt.
- `generation`/epoch/policy_version: domain `u64` vs DB `bigint`
  signed; chuyển đổi checked và hành vi khi cạn chưa kiểm chứng.
- Phiên bản uuid, thuật toán/keying digest, so sánh hằng-thời-gian
  khi tra cứu digest: chờ G1/G2.
- Lease thiếu trục hiện diện; mục sổ thiếu trục
  target/actor/sensitive; accounts/spaces chỉ là neo/hàng rào —
  chưa rehydrate được aggregate đầy đủ từ schema này.
- Payload outbox chưa có registry/validator allowlist khóa theo
  `event_kind`; trần attempts/backoff/thời lượng claim/dead-letter
  của worker chưa chốt (giao thức claim nguyên tử đã ghi ở trên).
- CHECK giây nguyên cho `timestamptz`, `state_version` tách khỏi
  `generation` (nếu domain sau này đòi), đường xóa hợp pháp/purge
  đối đầu guard cấm DELETE: chưa thiết kế.
- Làn khẩn cấp/checkpoint của sổ, job purge tombstone sau
  `retain_until`, phân vùng/retention khi dữ liệu lớn: chưa thiết kế.
- Giá/gói O11/O12 không thuộc slice này và không được suy diễn từ
  trần kỹ thuật trong schema.
