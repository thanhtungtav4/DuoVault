# Biên nhận commit server nối manifest (Việc J/J2/J3)

**Trạng thái: ĐỀ XUẤT, chưa chốt.** Phạm vi Space, mô hình kiểm thử trên cây
crypto ứng viên; không quyết định định dạng/thuật toán production, không bật
route, không migration, không nâng AC/G2. Nguồn chính sách thắng vẫn là
[CTO mục 10/H6, 14/B4/B5](../process/cto-decisions-2026-12-20.md) và
[ADR-0010](../adr/0010-ve-truy-cap-b-s2.md). Đây là phần làm rõ đề xuất
DVRC/DVFP của Ember, không phải đặc tả byte tương thích với bản đó.

**Tóm tắt để quyết định**
- Máy cần bằng chứng server đã commit, không chỉ chữ ký đề nghị của thiết bị.
- Tách số thứ tự sổ, số thứ tự manifest và phiên bản DB; đối chiếu chính xác quyền và trạng thái.
- Tách hash nội dung khỏi hash siêu dữ liệu và hash biên nhận nguyên byte, để bất nhất phát hành không bị nhầm là rẽ nhánh nội dung.
- Biên nhận chỉ ký sau khi commit bền; thiếu biên nhận thì không nâng quyền, nhưng phòng thủ vẫn được thực hiện.
- Máy mới chưa có neo độc lập chỉ xem; bằng chứng fork hợp lệ mới cho phép Frozen, không tự chọn nhánh.
- Đã có mô hình test, còn công việc DB, ký/lưu biên nhận, phân phối khóa/neo và review Ember; chưa khóa định dạng, chưa đóng G2.

## 1. Ba trục độc lập, một commit có thẩm quyền

| Trục | Nơi tồn tại/ai cấp | Bất biến đề xuất |
| --- | --- | --- |
| commit_sequence (H6) | Đầu sổ trạng thái Space trong DB; thêm mới trong thiết kế | Thứ tự tuyến tính hóa mọi commit thuộc chuỗi. Dưới khóa đầu sổ, cấp next đúng một với số học checked và trần schema; rollback không tiêu số; hàng gắn trước/sau và hash hàng trước. Không suy liên tục từ thời gian hoặc SQL sequence không rollback. |
| manifest_sequence | DVMF Head.sequence, do thiết bị ký **đề nghị**, DB chấp thuận | Bản đầu = 1, mỗi DVMF được chấp thuận = DVMF đã commit trước + 1, previous bằng hash đầu DVMF đó. Không tiến khi chỉ commit trạng thái/invalidation; giữ ordinal sau xoay epoch/chuyển chủ. |
| manifest_version | app.spaces.manifest_version DB, không có trên DVMF wire hiện tại | Phiên bản nội dung/fence CAS. Mỗi commit DVMF mới đặt đúng DB version hiện hành + 1; ghi mapping tường minh từ manifest ordinal sang version sau commit và commit_sequence. Phòng thủ làm vô hiệu nội dung có thể tăng version mà không có DVMF mới. Không suy version từ ordinal hoặc commit_sequence. |
| epoch, policy_version, membership_version | DB và state/membership có thẩm quyền; DVMF head sao chép đúng fence tại commit DVMF | Biên nhận ràng buộc chính xác giá trị sau commit, không chỉ floor, không tin số tự khai trong head. Luật nghiệp vụ quyết định bước tăng, không ép mọi trục +1. |
| state_version, upload_state_version | DB: app.spaces.generation và write/upload fence, lifecycle/actor/phiên liên quan | Gắn vào commit, không coi generation hoặc upload_state_version là sequence H6. Mọi CAS theo ADR-0010 vẫn kiểm đồng thời; write fence không mất hiệu lực do khóa/mở hoặc transfer/cancel. |

Schema 0001_foundation tạo DB version 1 ngay khi tạo Space; nhiều fixture
hiện cập nhật manifest_version/generation cho registry, không mint DVMF
production. Không backfill bản ký giả. Đề xuất phân loại event append-only:

- **Manifest**: so expected full fence, proposal scope/ordinal/prior head
  và quyền signer tại điểm commit; kiểm chữ ký thiết bị, entries hash;
  commit nội dung, tăng version DB đúng 1, gắn map ordinal/head/hash/version.
  Nếu fence sau thay đổi nghiệp vụ khác head đã ký thì từ chối hoặc
  nhận proposal mới đúng fence, không sửa byte head đã ký.
- **StateOnly**: commit chính sách/thành viên/lifecycle mà không đổi nội
  dung (version DB giữ nguyên). Carry forward mapping/hashes DVMF cuối
  như lịch sử, không ký DVMF thay thiết bị. Fence trạng thái có thể tiến;
  head cũ không tự có quyền ghi ở fence mới.
- **InvalidateManifest**: đường phòng thủ/lifecycle xóa/vô hiệu nội dung
  cần bump version DB khi không có DVMF mới (ví dụ xóa khẩn cấp).
  Tăng DB version đúng 1 theo bundle đã được phép, giữ ordinal/hash và
  version **của head lịch sử**, đánh dấu chưa có DVMF đại diện nội dung
  hiện tại. Không chờ device signer/KMS để thực hiện phòng thủ.
  DVMF mới đúng state CAS mới thiết lập mapping hiện hành. Đây là
  phân loại kỹ thuật cho bundle đã có quyền, không thêm quyền xóa.

Ví dụ logic, không phải vector byte: DB genesis commit=1/version=1/chưa
có DVMF; DVMF đầu commit=2/ordinal=1/version=2; state-only commit=3/
ordinal=1/version=2; invalidate commit=4/ordinal=1/version=3/
head_mapped_version=2; DVMF kế commit=5/ordinal=2/version=4.
Máy vắng lâu cần đủ mắt xích commit và DVMF. Genesis/migration cũ,
ceiling/bản ghi hỏng, thiếu mapping, sự kiện ngoài ma trận: fail closed
cho ghi, không clamp/nới số, không reset mốc. Cần duyệt ma trận operation
→ event cho DB thực (upload, metadata, deletion, transfer, epoch/lifecycle,
account effects); nguyên mẫu không hiện thực ma trận này.

Đề xuất scope chuỗi cố định deployment_id, chain_account_id,
container_kind=Space, space_id. chain_account_id là account định danh
chuỗi lúc genesis, **không** phải người nhận hoặc owner thay đổi;
current_owner trong tuple state commit tiến dưới bundle transfer.
Không tái sử dụng space ID hay reset sequence sau transfer. Đây là
quyết định kỹ thuật tạm của Claude, chờ Ember review (mục 5).

## 2. Dữ liệu và thời điểm ký (chưa chốt byte)

| Nhóm | Trường logic | Nguồn / xác minh |
| --- | --- | --- |
| Scope | deployment, chain_account_id, kind, space ID, current_owner | DB registry; đúng scope từ bootstrap tin cậy; owner có thể khác namespace bất biến sau transfer. |
| Trật tự | commit_sequence, event kind, manifest_sequence, head_mapped_version, DB manifest_version | DB row append-only; Manifest so ordinal/mapping; event khác giữ mapping cũ và transition được phép. |
| Nội dung | head_hash, entries_hash, previous_head_hash | DVMF đã kiểm chữ ký; hash theo domain labels DVMF hiện có, không tự đổi crypto. State/invalidation chỉ carry mapping đã nhận. |
| Trạng thái | epoch, policy/membership version, state_version, upload_state_version, hash canonical policy/membership/state snapshot, lifecycle/owner | Snapshot lịch sử tại commit, SQL/domain quyết định; digest phải bao hàm identity/fingerprint khóa, vai/quyền và trạng thái actor cần thiết; account/registry kiểm trong cùng giao dịch, không suy role từ signature. Không chứa plaintext/metadata không cần. |
| Liên kết | previous_commit_hash, previous_receipt_hash | Hai chuỗi: hash **nội dung cam kết** bất biến và hash nguyên receipt đã ký. Mắt xích nội dung tồn tại dù signer dừng; prior_receipt chỉ là link phát hành, không thuộc tuple B5. |
| Provenance | signer_device_id (head device nếu Manifest), operation_id, DB observed_at, server key ID/key-generation, suite/version | DB + thiết bị ký proposal; hash siêu dữ liệu riêng, chữ ký server phủ cả hai nhóm và prior_receipt. State event có actor kind/ID từ sổ, không giả signer DVMF. Timestamp không chứng minh thời gian thực hay quyền ký quá khứ. |
| Chữ ký | chữ ký receipt server khác vai vé/lease, thiết bị, wrapping | Ứng viên Ed25519 verify_strict + SHA-256 domain-separated như Ember; root trust, danh sách khóa, codec và crypto cần review/chốt riêng. |

DVRC Ember nêu thân 333 byte và một sequence; **không thể khóa thân đó**
trước khi giải quyết hai sequence, mapping hai version, state/write
fence và hai link. Không cần đổi DVMF existing wire: receipt ngoài băng
gắn đúng bytes head/entries. Không dùng bytes mô hình test làm vector
production. Casing, độ dài, enum, endianness, domain, canonical
snapshot schema, bounds parser và suite lựa chọn phải review.

**Ba digest khác vai (J2, chưa chốt domain/encoding):**
- Content hash = hash canonical scope, commit_sequence và tuple nội dung
  ở mục 4, gồm previous_commit_hash. Không đưa operation/signer/time/kid,
  metadata hash hoặc previous_receipt_hash vào content hash, trực tiếp
  hay gián tiếp. Snapshot hash policy/membership/state cũng chỉ băm
  projection nội dung có thẩm quyền, không băm provenance phát hành
  lẫn trong các cột DB (operation ID, dấu giờ quan sát, signer/kid);
  deadline/timestamp thực sự là thuộc tính nghiệp vụ thì vẫn thuộc
  nội dung. Hàng DB kiểm và lưu riêng đầy đủ provenance.
- Metadata hash = hash canonical provenance phát hành (signer_device_id,
  operation_id, observed_at, kid/key-generation, suite/version nếu được chọn).
  Signature phủ canonical content, raw metadata/hash metadata và
  previous_receipt_hash. Một số metadata (ví dụ operation/actor) vẫn là
  dữ liệu phải chứng minh trong giao dịch; ngoài tuple fork không có
  nghĩa được tự ý sửa hoặc bỏ kiểm.
- Receipt hash = hash nguyên byte receipt đã ký; định danh duy nhất bản
  phát hành, dùng exact replay và lưu provenance trước compromise.
  Chỉ link chain receipt, không đưa vào content tuple/hash. Hai receipt
  khác byte có thể cam kết cùng nội dung, kể cả receipt tiếp theo
  trỏ hai phiên bản phát hành khác nhau; chỉ nội dung xung đột mới
  được phân loại Fork. Không tự đổi neo receipt sang bản khác.

**Thứ tự bền hóa đề xuất**

1. Một transaction: khóa đầu chuỗi Space, account/device/actor theo
   thứ tự định trước; kiểm fence kỳ vọng, state, actor/quyền signer,
   sequence/prior head, digest nội dung và exact operation. Server
   tự lấy snapshot, không lấy số proposal để quyết định fence.
   Khi đúng, ghi nội dung/registry + state + mapping + commit_sequence
   + **content hash** (bao trùm previous_commit_hash) + row/outbox bất biến
   chứa content và metadata riêng. Fence trước/sau trong row, payload deterministic.
   Không ký receipt trong transaction chưa commit.
2. Commit bền rồi signer đọc row đã commit từ DB thẩm quyền, không
   nhận body tùy ý từ HTTP. KMS không cấp sequence. Content hash không
   phụ thuộc metadata, signature hoặc previous_receipt_hash nên phòng thủ
   có thể ghi khi signer hỏng. Worker phát hành theo thứ tự từ receipt
   cuối đã bền, nối previous_receipt_hash từ nguyên byte receipt đó;
   xác minh previous_commit_hash với row bền. Chốt đúng một byte
   receipt durable/sequence với CAS, persist-before-respond, kể cả
   signer song song. Client tính lại content/metadata/receipt hash và cả hai link.
   Key chọn theo policy generation/cutover độc lập, không theo committed_at.
3. Lỗi trước commit: không receipt thành công. Lỗi sau commit trước
   ký/lưu/trả: **unsettled/pending receipt**, không báo chưa commit
   và không mint từ state mới. Retry đúng operation/request digest/
   actor/scope: tra row cũ; pending thì phát hành đúng facts, durable
   thì trả đúng byte cũ. Cùng operation khác request/fence/actor:
   conflict. Quá retention theo CTO, yêu cầu mới qua fence hiện hành,
   không tái diễn thao tác dựa trên receipt. Không re-sign receipt
   đã durable bằng kid mới.
4. Mất receipt chain/archive hoặc thiếu nguồn chân lý thì không cấp
   context ghi. Phòng thủ vẫn thực hiện theo CTO với hàng đợi bền/cảnh
   báo nếu hạ tầng ký lỗi. Không tự bỏ khúc hoặc mint checkpoint từ
   server hiện tại. Cần test crash trước/sau DB commit, ký/lưu/ack,
   nhiều signer, duplicate, ledger/storage fail-closed. Prototype
   không có DB/outbox/KMS, chỉ mô hình receipt sau commit.

## 3. Capability và các đường nhận

Đề xuất module kiểm tra Space riêng: constructor **VerifiedManifestContext**
private. API tương lai nhận raw receipt/head/body và TrustedReceiptKeys,
VerifiedHistory, DurableCheckpoint opaque từ nguồn đã kiểm; không nhận
tuple u64 fence do nơi gọi tự khai. Key list root trust độc lập, chống
rollback; history là canonical snapshot/history-proof được hash ràng
buộc trong row/receipt với policy/membership/actor có thẩm quyền tại
commit, không lấy membership tự khai từ manifest. Test dùng snapshot
giả xác định trước và key list đã provision; không kiểm codec/list/
history-proof production.

Verifier kiểm scope/structural bounds/key status/signature strict, cả
commit links và map/fence đúng lịch sử, signer có quyền ở **từng commit**,
chữ ký DVMF thật, head/entries/prior hash và chain DVMF đúng một bước.
Không áp membership hôm nay cho link lịch sử. Với bản cuối,
Manifest::open kiểm body/digest/entry và chain từ anchor cũ; giữ floor
thư viện hiện tại, thêm exact check chỉ trong adapter Space. Context
chứa mapped fence, commit/head checkpoint, receipt/hash, trust class
và key-list version/provenance. Nơi gọi CAS mốc local bền nguyên tử
(cả receipt/key-list watermark) trước khi sử dụng; đọc/ghi marker
hỏng hoặc CAS mất thì không nâng trust. Context không thay live fence/
actor check cho cấp vé/lease/commit. Key-list thay đổi hay proof mới
có thể hạ quyền, context cũ không thành vé ghi ngoại tuyến.

| Tình huống | Xử lý |
| --- | --- |
| Máy có neo bền | Đúng scope, receipt hash và DB/head mapping đã lưu. Exact replay cùng receipt/body no-op; thấp hơn/trùng khác không advance. Content link lệch: Forked; content đúng nhưng receipt link/byte cùng sequence lệch: IssuanceMismatch, cảnh báo/audit và giữ nguyên neo, không tự Freeze. Neo server một mình không đủ. |
| Vắng 40+ commit | Đủ receipt cả state event và manifest event, cả hai link và signer lịch sử từng DVMF. Phân trang với trần byte/count/deadline checked; staging chưa tin, chỉ publish checkpoint sau cả batch và manifest cuối đạt. Lỗi giữa chuỗi giữ nguyên checkpoint. Cuối là state/invalidation thì J3 cập nhật mốc trạng thái đã xác minh riêng; chỉ dẫn xuất WriteBase nếu mapping nội dung còn hiện hành và tất cả điều kiện live/CAS bên dưới đạt. |
| Máy mới/mất marker | DVMF + receipt đúng vẫn FirstSeen/chỉ xem/xuất theo H6/B1, không persist thành trusted latest; không hiện plaintext nhánh chưa xác minh khi Frozen. Ghép cặp/thiết bị tin cậy/kênh ngoài băng đối chiếu scope/sequence/hash/fence và receipt hash. Owner confirmation đơn độc chỉ audit. Neo backup cũ chỉ xem/xuất tới cross-check; test peer ký hash receipt bằng khóa peer đã provision độc lập, chưa pairing/reauth thật. |
| Server im lặng/thiếu khúc | Không advance/cấp context mới/quyền phá hủy; báo chưa đồng bộ, không chọn head lớn nhất hoặc dùng timestamp làm freshness. Không vượt điều kiện xem/lease/Locked/Frozen hiện hành. |
| Hai receipt mâu thuẫn | Theo B5 dưới, không tự chọn nhánh hoặc tự mở Frozen. |
| Xoay khóa/khóa lộ | Theo mục 4, không sử dụng receipt kéo dài vé cũ. |
| Két cá nhân/restore | DVMF kind Vault và Anchor/Store/restore hiện có không gọi verifier Space, giữ marker/CAS/FirstSeen cũ. Không đòi receipt server cho két local, không thêm trường vào wire/anchor cá nhân. Neo backup Space vẫn chỉ xem/xuất tới đối chiếu độc lập. |

**Space yên lặng kết thúc ở StateOnly (J3, mô hình test).**
- `VerifiedStateContext` không phải `VerifiedManifestContext` mới: giữ
  anchor và biên nhận lịch sử của DVMF đã kiểm toàn bộ body, đồng thời giữ
  receipt cuối của chuỗi trạng thái. Cả hai constructor chỉ nằm trong
  verifier; FirstSeen trả `Trust`, không trả capability.
- `advance_state` từ checkpoint đã đối chiếu độc lập: kiểm prefix tới
  DVMF cuối bằng verifier J2 (đủ cả hai link, ordinal/prior head, chữ
  ký/quyền signer lịch sử, body cuối), sau đó dùng chung kiểm từng mắt
  xích state tail (chữ ký/snapshot, sequence đúng +1, monotone fence,
  version theo loại event, không head mới, giữ nguyên mapping).
  Thiếu receipt, replay lùi, Fork hay IssuanceMismatch không trả context
  mới, không đổi checkpoint cũ. Batch chỉ có StateOnly vẫn kiểm lại
  body DVMF lịch sử. Không phát sinh DVMF giả. Mô hình đọc lại tail từ
  checkpoint manifest, chưa có marker state bền hoặc phân trang.
- `VerifiedWriteBase` chỉ cấp từ context trên khi head_mapped_version
  bằng DB manifest_version, epoch của head lịch sử bằng epoch hiện
  tại (epoch mới cần hòa giải nội dung/khóa), receipt và toàn bộ
  commitment trùng live authority, thế hệ danh sách receipt key trùng
  nguồn được xác thực hiện hành. Kiểm lại từng receipt trong proof
  (đầu, giữa, cuối) theo key status/history hiện hành, không chỉ hai đầu;
  compromise mới đòi bằng chứng đã quan sát trước cutoff. Actor
  fingerprint (gồm ID và hai khóa) đúng người có quyền ở snapshot hiện hành, có key scope đúng
  Space/epoch và quyết định domain cho phép ghi. InvalidateManifest
  không tự được xóa bởi StateOnly tiếp theo; chỉ DVMF đã commit đúng
  mapping mới hòa giải. Chuyển chủ giữ chain identity, không dùng lại
  base cũ; thành viên bị thu hồi không được dẫn xuất base.
- `cas` mô phỏng một transaction so nguyên LiveWriteAuthority:
  deployment/chain/Space, sequence, receipt hash, sáu fence counter,
  mapping/hash/owner/event, actor ID và fingerprint, key scope,
  thế hệ danh sách receipt key và domain. Proposal phải đúng chữ ký
  actor, scope/epoch, policy, membership, ordinal kế tiếp và prior head, body/entries hash đầy đủ.
  Số kế tiếp dùng checked arithmetic và trần representable; sai không
  sửa row. Thử nghiệm tăng manifest/state/upload version đúng một
  cho commit ghi đại diện; ma trận nghiệp vụ thật vẫn chưa chốt.
  Thành công tiêu thụ pre-commit row và trả mapping/fence mới, chưa
  sinh receipt: đợi phát hành hậu commit mới được nối tiếp; retry base
  cũ không ghi lần hai. Không đồng nghĩa đã có CAS DB/persist-before-ack.

**H1 (thẩm quyền của số phiên bản).** Chữ ký hợp lệ chưa đủ để
chứng minh số epoch, policy hoặc membership đã được server commit. Bản
ứng viên hiện hành chưa nối biên nhận này, nên H1 còn mở; xem
[threat model](../process/threat-model.md). Trong mô hình J/J2/J3, FirstSeen,
peer checkpoint và advance manifest/state từ chối head không trùng
receipt có thẩm quyền; ngay receipt được ký lại với số giả vẫn không
trùng history hoặc vượt trần. Tại derive, chỉ receipt/history và
live fence chính xác, không chấp nhận tham số đếm từ proposal. Tại
CAS, kiểm lại toàn fence trước khi accept và so chính xác head với
epoch/policy/membership live; chữ ký hợp lệ tự nó không cấp quyền.
Các test gồm 40 StateOnly rồi ghi, mixed transfer/invalidation +
Manifest + StateOnly, 27 trường live fence (28 ca, gồm key scope
thiếu/sai), race thu hồi, replay/gap/link lệch, key compromise ở mắt
xích giữa và overflow. Không tự cấp quyền
hòa giải nội dung, không nới policy hoặc cho phép ghi offline.

**Giới hạn J3.** `LiveWriteAuthority` và snapshot lịch sử là input
độc lập giả định đã xác thực (không phải receipt lấy từ client).
Key scope mô phỏng bằng chứng có key, không chứng minh custody,
quyền sở hữu key hay object re-encryption thật. Domain allowance
mô phỏng kết quả domain/lifecycle/account/device kiểm trong
transaction; chưa triển khai ma trận lifecycle, freeze/receipt
issuance reconciliation thật, KMS, history authentication, key
distribution, CAS DB hoặc neo local bền. Không tự Freeze từ một
link lỗi; context của batch lỗi không tồn tại, nhưng thu hồi quyền
của những base đã cấp phụ thuộc live fence/domain khi CAS.
Không khóa DVRC/DVFP wire, không thêm API production, không đổi
két cá nhân, không tuyên bố G2/H1 production hoàn thành.

## 4. Khóa, fork và giới hạn

DVKM (tên đề xuất Ember): root pin độc lập, danh sách public receipt
keys ký bởi root, deployment scope, generation đơn điệu và cutover rõ.
Client lưu generation/hash bền, reject rollback, unknown key/role,
weak/malformed key, interval mâu thuẫn, unknown compromise status.
Xoay thông thường dùng kid mới cho commit thuộc interval mới, vẫn
kiểm receipt lịch sử đã phát hành dưới kid cũ đúng interval. Vé/lease
có cutover riêng ADR-0010, không tái hiệu lực vé. committed_at không
chọn key. Prototype dùng interval commit_sequence theo chuỗi; nhiều
chuỗi cần root-signed cutoff/key-generation per-chain hoặc proof order
tương đương, không áp một sequence global cho các chuỗi khác nhau.
Không tự chọn kho root/KMS.

Key được công bố lộ: chữ ký key đó chỉ được tính vào checkpoint/fork
evidence nếu **nguyên receipt hash** đã lưu bền xác minh trước version
danh sách tuyên bố lộ, kèm provenance/version đã dùng. Receipt mới
thấy có ngày cũ không đủ. Local proof có thể bảo vệ client giữ mốc,
nhưng để server Freeze phải xác minh provenance độc lập (log/
checkpoint/witness tin cậy có thứ tự trước thông báo lộ); client khai
timestamp/version một mình không đủ. Thiếu proof thì không coi B5
đạt, hạn chế cục bộ/cảnh báo/thu thập proof. Không re-sign lịch sử
vô điều kiện sau compromise hoặc silently trust keylist mới;
recovery/root rotation cần Smith.

**DVFP** (đề xuất ≤8 KiB của Ember, chưa chốt codec/bounds): hai receipt
nguyên byte với proof key history cần thiết, optional head. Pure
verification có ba ngả hợp lệ và Invalid:
- **Invalid**: không đủ chứng cứ/chữ ký/key status hoặc cấu trúc sai.
- **NotFork**: khác scope hoặc commit_sequence, hoặc cùng vị trí và
  nguyên byte receipt giống hệt.
- **IssuanceMismatch**: cùng scope + commit_sequence, cùng tuple nội
  dung, khác byte receipt. Cảnh báo/audit bất nhất phát hành, không
  Freeze, không tự chọn bản thay mốc. Cùng nội dung ở bước kế dù
  previous_receipt_hash khác vẫn là IssuanceMismatch, không lây thành Fork.
- **Fork**: hai receipt hợp lệ cùng deployment/chain_account_id/kind/
  space, **cùng commit_sequence**, khác tuple nội dung. Tuple gồm event
  kind/current_owner, epoch, policy/membership version + ba snapshot hash,
  state/write fence, mapped manifest_sequence/mapped version/DB version,
  head/entries/previous_head/**previous_commit_hash**. **Không gồm
  previous_receipt_hash hay metadata hash**. Nội dung xung đột lan theo
  previous_commit_hash ở các bước sau. Canonical state hash bao hàm
  lifecycle/trạng thái thực; model dùng digest snapshot giả, không chứng
  minh schema state.

Signer_device_id, operation_id, observed_at/committed_at, server_key_id
và delivery/recipient metadata không tự tạo fork. Hai head thiết bị
ký hoặc cùng manifest ordinal ở hai state commit khác nhau không đủ.
Hai thành viên nhận proof dùng cùng chain identity, không gắn recipient.
Khi advance, prior_commit sai báo Forked; prior_commit đúng nhưng
prior_receipt sai báo IssuanceMismatch riêng, giữ checkpoint cũ. Một
link sai đơn độc không thay thế cặp receipt hợp lệ để Freeze theo B5.

Server xác minh cặp và actor nộp (thành viên/cựu thành viên được xác
thực theo đề xuất Ember, không người ngoài); rate-limit/dedupe
trước xử lý tốn tài nguyên, ứng viên 5 báo cáo không đạt/giờ/account
và 20/giờ/space giữ để review, không thay policy hiện tại. Chỉ verdict Fork kèm đủ B5
thì Frozen trong giao dịch kiểm thẩm quyền/audit; không commit/grant
ghi, chỉ đọc metadata/receipt và mốc neo chung đã kiểm, phòng thủ/xóa/
thu hồi khẩn cấp vẫn đi. Không tự unlock/tự chọn branch. Test pure
verifier không chuyển Frozen.

| Chứng minh được trong điều kiện nêu | Không chứng minh được |
| --- | --- |
| Device signature, exact head/entries bind receipt, snapshot/fence lịch sử đúng với nguồn đã xác thực | Snapshot thực sự phản ánh DB nếu authority lừa; quyền đọc/ghi production từ signature đơn thuần |
| Chain contiguous từ mốc độc lập và receipt hash đã biết; reject gap/replay/fence lệch | Server giấu nhánh/bản mới/không ký; global latest offline/FirstSeen; đồng hồ thời gian thực |
| Cặp receipt cùng scope + commit_sequence xung đột **nội dung** chứng minh server ký hai cam kết bất nhất; issuance khác không lây sang content chain | Mọi fork luôn được thấy; lệch metadata hoặc hai chữ ký thiết bị thành B5; chọn nhánh đúng/tự mở Frozen |
| Key list và interval có thể reject key sai, proof cũ đã lưu theo policy compromise | Client mới không biết chữ ký có trước compromise; root bị chiếm; provenance nếu chỉ có committed_at |
| Mô hình kiểm exact counter/chain/identity và giữ checkpoint cũ trong bộ nhớ khi fail | DB/KMS/outbox/actor race, CAS marker/Keychain, parser/limits, phân phối root key list/history, migration/upgrade, native/mobile/server E2E; không đóng H1 production/G2 |

## 5. Quyết định tạm của Claude, chờ Ember

Ngày 30/12, Claude đồng ý hướng kỹ thuật sau, chưa khóa định dạng
và chưa cho nối production:
- Sequence H6 riêng, mapping ordinal ↔ DB version, ba event kinds;
  phòng thủ không đợi DVMF, không tự đánh số lại legacy.
- Chain_account_id bất biến qua chuyển chủ, current_owner thuộc
  nội dung cam kết; account chain riêng.
- Content hash và receipt hash tách biệt, metadata hash riêng,
  signer hậu commit persist-before-respond và unsettled khi signer
  lỗi; phân loại IssuanceMismatch tách Fork như J2.
- History proof theo commit digest, checkpoint cục bộ + pairing/peer
  cross-check; schema storage và xác minh proof cần thực hiện sau.
- Key manifest monotone, cutover theo key-generation/chain; provenance
  chứng thực trước compromise, thiếu proof không tự Freeze.
- Suite/canonical encoding/bounds/root provisioning/migration chưa
  khóa, review trước và test parser/fault/race/native/DB riêng.

### Hai câu cần Smith quyết trước production

1. **Ai giữ khóa gốc và đặt dịch vụ ký ở đâu?** Đề xuất giữ khóa
   gốc ngoại tuyến, tách riêng hệ thống giữ khóa ký; chưa chọn nhà cung
   cấp, vị trí hay người giữ.
2. **Ai được mở lại space đã đóng băng, và giữ bằng chứng bao lâu?**
   Đề xuất chỉ mở sau xác thực lại và đối chiếu mốc đáng tin; không tự
   mở theo thời gian, giữ mốc ít nhất 365 ngày theo CTO, thời hạn bằng
   chứng và người phê duyệt cần Smith chốt.

## 6. Phạm vi nguyên mẫu

core/vault-crypto/src/manifest_receipt_probe.rs chỉ include dưới cfg(test),
dùng thư viện Ed25519/SHA-256 hiện có cùng Manifest/SignedHead/Anchor
thật. Key và history giả đã provision, typed receipt/signature (không
parser), peer key riêng, opaque context chỉ tạo trong verifier; fixture
không mint authority thật. Test ba trục H1 qua verifier receipt, sai
mapping/fence và signer thu hồi, gap/repeat/fork/prior, hai link
catch-up 40 DVMF + state-only/invalidation, exact retry, FirstSeen,
cutover/compromise và ngày ký tự khai, lỗi giữa batch giữ nguyên anchor.
J2 thêm IssuanceMismatch không lan thành fork nội dung ở bước kế,
fork nội dung thật vẫn lan, máy giữ neo không chuyển receipt chain,
chuyển chủ vẫn giữ chain identity; metadata vẫn nằm trong chữ ký.
Không phải server thật, không chứng minh DB/KMS/marker durability
hoặc proof root list, không cộng vào kết luận G2.
