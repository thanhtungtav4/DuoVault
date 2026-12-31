# Biên nhận commit server nối manifest (Việc J/J2/J3)

**Trạng thái: ĐỀ XUẤT, chưa chốt.**

**Cập nhật Q (v2):** các mục J/J2/J3 bên dưới là lịch sử đề xuất và
nguyên mẫu đối chứng. Mục v2 cuối tài liệu thay các quy tắc mở của J3
về operation/event, bootstrap, mốc issuance, provenance và capability.
Chưa chốt byte, chưa mở đường production; ma trận v2 là thiết kế cần rà.
 Phạm vi Space, mô hình kiểm thử trên cây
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

## 7. V2 (Q) — đặc tả đề xuất và nguyên mẫu chỉ kiểm thử

Đây là **ĐỀ XUẤT**, chưa khóa wire, không cấp phép route hay quyết định
nghiệp vụ mới. Các mục 1–6 mô tả J/J2/J3; quy tắc dưới đây thay quy tắc
monotone mở ở verifier cũ. Model duy nhất dùng cho đề xuất mới là
`core/vault-crypto/src/manifest_receipt_v2.rs`, chỉ được include qua
module test của Manifest. J3 giữ nguyên để làm đối chứng lịch sử, không
được fallback nếu v2 từ chối. Snapshot/history/key-list trong model là
nguồn tin cậy giả lập; cần adapter và chứng cứ thật ở DB trước production.

### 7.1. Ma trận operation -> event

Nguồn kiểm kê tại base 18ced72: [SpaceOperationKind và outcome/actor](../../backend/domain/src/space_operation_ledger.rs),
[lifecycle và plan](../../backend/domain/src/lifecycle.rs),
[item deletion](../../backend/domain/src/item_deletion.rs),
[upload](../../backend/domain/src/upload.rs),
[config](../../backend/domain/src/space_config.rs),
[cloud migration](../../backend/domain/src/space_cloud_migration.rs),
[membership](../../backend/domain/src/membership.rs).
Tất cả 16 điểm INSERT/UPDATE trực tiếp app.spaces ở adapter fixture đã
được đối chiếu, bao gồm [create](../../backend/postgres/src/space_fixture_create.rs),
[join/depart](../../backend/postgres/src/space_fixture_membership.rs),
[system departure](../../backend/postgres/src/space_fixture_system_departure.rs),
[lifecycle](../../backend/postgres/src/space_fixture_lifecycle.rs),
[delete mode](../../backend/postgres/src/space_fixture_delete_mode.rs),
[transfer request/cancel](../../backend/postgres/src/space_fixture_transfer.rs),
[begin copy](../../backend/postgres/src/space_fixture_transfer_copy.rs),
[publish transfer](../../backend/postgres/src/space_fixture_transfer_publish_rows.rs),
[device fence](../../backend/postgres/src/space_fixture_security.rs),
[item](../../backend/postgres/src/space_fixture_item_deletion.rs),
[upload](../../backend/postgres/src/space_fixture_upload.rs) và
[storage](../../backend/postgres/src/space_fixture_cloud_migration_storage.rs).
[0051 trigger](../../backend/db/migrations/0051_space_upload_object_registry.sql)
giữ upload_state_version khi pure manifest CAS (G+1/M+1 không có thay đổi
owner/epoch/policy/membership); các thay đổi head khác tăng U+1. Không
được dùng số tăng U của model J3 cho đường pure CAS.

Ký hiệu theo thứ tự E=epoch, P=policy, B=membership, M=manifest_version,
G=app.spaces.generation, U=upload_state_version. Mỗi trục nêu ra phải
tăng **đúng một** (checked addition trong giới hạn schema); mọi trục
không nêu giữ nguyên, không giảm. Mỗi event phát biên nhận tăng riêng
commit_sequence đúng 1. S=G,U; P+=P,G,U; M+=M,G (giữ U);
R=E,P,M,G,U; D=E,P,B,M,G,U. Genesis có vector đầu toàn 1.
'—' là không phát biên nhận độc lập: dữ liệu sidecar không nằm trong
canonical authority/content snapshot, hoặc là thành phần của bundle đã
có receipt, hoặc operation ngoài phạm vi đang được phép. **Không** dùng
'—' để bỏ một thay đổi quyền/nội dung: nếu sidecar thay đổi quyền, adapter
phải tạo event được phép trong cùng giao dịch hoặc từ chối quyền mới.
AlreadyApplied chỉ trả lại receipt/ack của exact operation; NoChange
ghi sổ vẫn không mint receipt nếu không đổi snapshot/head.

| Operation v2 (kind nguồn hoặc outcome tách riêng) | Event | Tăng | Actor nguồn | Nguồn/giới hạn |
| --- | --- | --- | --- | --- |
| Create | Genesis | đầu 1 | chủ chính | tạo Space, config/storage genesis cùng bundle |
| UpgradeLegacy | LegacyBootstrap | M,G,U | hệ thống | đề xuất mới, chưa có adapter; invalidation, giữ ordinal/hash cũ |
| UploadCommit | Manifest | M+ | thiết bị chính của người tải có quyền ghi | upload::Commit, 0051 pure CAS; fixture chưa nhận DVMF thật |
| ManifestReconcile | Manifest | M+ | thiết bị chính có quyền ghi | đề xuất DVMF commit mới, không tạo quyền ghi từ invalidation |
| RequestDelete, CloseAccountDeleteSpace | StateOnly | P+ | chủ/thành viên theo domain; đóng tài khoản chỉ chủ | phase/restriction, giữ mapping lịch sử; purge vật lý là đường khác |
| RecoverKeep | Invalidate | R | chủ chính | Recover, giữ member; epoch xoay, cần M+ mới |
| RecoverRemove | Invalidate | D | chủ chính | Recover với member bị loại; membership departure đồng giao dịch |
| RequestTransfer, CancelWaitingTransfer | StateOnly | S | chủ chính | request/chờ cancel không đổi P, app.spaces vẫn G/U tăng |
| CancelCopyingTransfer | StateOnly | P+ | chủ chính | cancel từ Copying thay đổi quyền |
| BeginTransferCopy | StateOnly | P+ | recipient chính | freeze ordinary write; 0054 source |
| CommitTransfer | Invalidate | D | recipient chính trước commit | owner=member cũ, member=None; M+ là yêu cầu bổ sung bắt buộc |
| BeginAccountClosureTransfer | StateOnly | P+ | chủ chính | domain, chưa suy cho production |
| ObserveSpaceExpiry | StateOnly | P+ | hệ thống | Applied, quyền hạn/phase; không mint cho NoChange |
| ExtendSpace | StateOnly | P+ | chủ chính | chỉ khi đã hết hạn chờ gia hạn, tăng effective deadline, clear expired; không tự gia hạn |
| ResolveOverLimit | StateOnly | P+ | chủ chính | chỉ mô tả domain, chưa duyệt adapter |
| SetSecurityLock, SetCloudLock | StateOnly | P+ | hệ thống | Applied, quyền ghi đóng |
| ClearSecurityLock | StateOnly | P+ | chủ chính | domain, security unlock production chưa duyệt |
| ClearCloudLock | StateOnly | P+ | chủ chính hoặc hệ thống | domain phân hai đường, fixture system |
| MemberJoined | StateOnly | P,B,G,U | hệ thống chuẩn hóa join | sổ account ghi join, một head bump; từ none thành member |
| MemberDeparted | Invalidate | D | hệ thống chuẩn hóa leave/revoke | membership rời, epoch xoay; M+ là yêu cầu v2 |
| ChangeDeleteMode | StateOnly | P+ | chủ chính | chỉ thay mode, guard chưa cho sửa tùy ý |
| ObserveTimePhaseChange | StateOnly | P+ | hệ thống | Applied chuyển phase do time; RecoveryHold/Transfer timeout |
| ObserveTimeProgress | — | — | hệ thống | mốc quan sát/thông báo/escalation ngoài head |
| ConfirmProviderDeletionComplete | Invalidate | P,M,G,U | hệ thống | terminal Deleted, không tái cấp base; nếu member rời trước đó là event riêng/bundle |
| ConfirmProviderDeletionProgress, ConfirmSourceDeletion | — | — | hệ thống | progress/failure/cleanup source, không thay head quyền/nội dung |
| ItemRequestDeletion | Invalidate | M+ | chủ/thành viên có quyền theo domain | request bump MV/G, 0051 pure CAS U giữ |
| ItemRestore | Invalidate | M+ | chỉ chủ chính | RecoverItem trong permission.rs, restore bump MV/G, U giữ |
| ItemWithdrawOnLeave | Invalidate | M+ | thành viên chính | chỉ tệp của mình, kiểm domain; item bump trước departure |
| ItemObserveTime, ItemConfirmProviderDeletion | — | — | hệ thống | đã cắt khi RequestDeletion, progress/purge/quota không mint head lần nữa |
| UploadReserve, UploadCancel | — | — | người tải | sidecar reservation, hủy, quota/worker; không phát hành DVMF |
| UploadAbort, UploadObserveTime, UploadConfirmCleanup | — | — | hệ thống | cleanup/expiry không đổi manifest head |
| ConfigGenesis, StorageGenesis | — | — | chủ | gộp trong Create; ledger source sequence 1,2 không phải receipt sequence |
| ConfigChange | StateOnly | P+ | chủ chính | Applied; config domain, no-change ghi sổ không mint receipt |
| CloudBeginManual, CloudAbortOwner | StateOnly | S | chủ chính | fixture storage transition G/U |
| CloudBeginAutomatic, CloudAbortSystem | StateOnly | S | hệ thống | domain-only, phải mint đúng bằng chứng nguồn |
| CloudProgress | — | — | hệ thống | tiến độ không quyền phục vụ; nếu thay quyền phải event riêng |
| CloudVerify | StateOnly | S | hệ thống | domain-only, verified phase gắn canonical state |
| CloudCommit | StateOnly | S | chủ chính hoặc hệ thống | domain-only, đổi con trỏ storage, không đổi opaque ciphertext commitment |
| CloudConfirmCleanup | StateOnly | S | hệ thống | fixture cleanup-pending -> idle |
| CloudAuthorizationLost, CloudCopyExemptionExpiry | StateOnly | S | hệ thống | domain-only, chuyển phase quyền/copy, không nhảy phase |
| CloudObserveOwnershipTransfer | — | — | hệ thống | bound cùng CommitTransfer, không receipt thứ hai |
| SystemDepartureAccountClosed, SystemDepartureBeforeDelete | Invalidate | D | hệ thống | MemberAccountClosed/SpaceDeleted, source system-departure trước terminal |
| SystemDeparturePairedRecover, SystemDeparturePairedTransfer | — | — | hệ thống | SpaceRecoveredAfterDeletion/OwnershipTransferCommitted đi cùng RecoverRemove/CommitTransfer |
| AuditPurge | — | — | hệ thống | purge/append/close sổ audit không đổi head; append gắn operation chính |
| ExternalDeviceFence | StateOnly | P+ | hệ thống | 0054 security fence; kể cả sync khi no-change lifecycle |
| ExternalDeviceRegistryChange | StateOnly | S | hệ thống | đề xuất bridge hẹp: hạ đúng một primary hiện tại và ghi fence không gỡ; không thêm/promote thiết bị; chưa có receipt adapter |
| AccountAuthorityCut | StateOnly | S | hệ thống | đề xuất bridge lock/closure account vào authority snapshot, đóng quyền; 9A hiện dùng account cut journal riêng |
| AccountAuthorityRestore | — | — | hệ thống | không cho lập receipt khôi phục quyền: chờ Smith duyệt luồng unlock, không đổi luật/mốc 24h |
| AccountRevocationDebt | — | — | hệ thống | drain/reconcile/quarantine chỉ sidecar, không tự khôi phục |
| InviteSlot | — | — | chủ/hệ thống | issue/consume/cancel/expire/end pending; confirm join mới có MemberJoined |
| QuotaAccounting | — | — | hệ thống | reserve/hold/release/convert/transfer quota gắn bundle; capacity đổi quyền dùng lock event |
| AccessTicket | — | — | hệ thống | read lease/challenge/ticket/permit/egress/finish, write ticket/prepare/abort/key epoch của vé; không đổi Space authority |
| WorkerProgress | — | — | hệ thống | claim, resolve, backoff, purge object, notification; khi kết quả đổi phase dùng event ở bảng |
| NoChange | — | — | theo nguồn | không mint thêm, kể cả exact retry hoặc tiến clock |

Bảng đề xuất, không phải tuyên bố production đã thực hiện. Phần nguồn
domain chưa có adapter (resolve-over-limit, security unlock, auto migration
v.v.) không thêm route; chỉ khi record có thẩm quyền đúng luật.
B5 Frozen chưa có write adapter trong kiểm kê này; phải bổ sung luật
riêng theo CTO (khóa authority trong giao dịch với freeze, audit và
fence), không tự gán SetSecurityLock để giả là Frozen. Không dùng
operation không biết: kiểu enum đóng và match exhaustive, khi parser được
duyệt mới map mã số theo inventory; unknown kind/outcome/flags từ chối.
M+ của **CommitTransfer, Recover, MemberDeparted, SystemDeparture** và
terminal provider deletion là yêu cầu v2 mới, không giả sử SQL hiện tại
đã bump M; cần thiết kế migration/atomic update riêng. Với U+ khi
upgrade legacy, guard pure MV hiện có cũng phải được xử lý trong adapter
tương lai. Không thay guard/DB trong Q.

Mỗi bundle commit cấp đúng chuỗi receipt ở đầu sổ dưới một giao dịch
DB. Nếu một transaction có nhiều thay đổi thực sự (ví dụ item withdraw
nhiều mục rồi departure), ghi các ordinal liên tục và snapshot từng
bước logic theo cùng commit transaction; không xuất intermediate write
capability trước khi toàn transaction bền. Các nguồn đồng hành (member
departure paired, storage transfer, audit, quota) tham chiếu operation
chính, không mint cùng head hai lần. Chỉ signer/outbox được ký sau commit.
State event xác minh exact operation kind/ID, typed actor account +
device (system riêng), fingerprint và source record authoritative;
user/device primary/role/reauth/phase phải đúng luật domain, không suy từ
chữ ký receipt. Actor/operation ID là metadata ký và so với lịch sử độc
lập; event kind + operation semantic tag nằm trong content commitment.
Định danh bundle receipt duy nhất theo scope trong ledger (map source
UUID; không tái dùng operation của kind khác). Model kiểm trùng ID
trên proof và role trước transition, trường ngoài operation giữ nguyên
trong projection; production phải áp dụng toàn bộ source fingerprint,
outcome, target và actor-device authority trong cùng transaction.

### 7.2. Genesis, upgrade, và write base

Genesis chỉ sequence 1, E/P/B/M/G/U=1, chưa có DVMF position, chỉ khi
tạo Space đã commit đúng chủ ban đầu, config/storage genesis và quota.
Chain identity cố định deployment + chain_account ban đầu + Space ID.
Registry unique theo (deployment, Space ID), không cho đổi chain_account
để mở chain khác. Exact genesis retry không ghi thêm; second genesis
hoặc re-bootstrap, sai scope/owner/counter/actor, có raw head chưa commit
đều từ chối. Không mặc định suốt đời chủ hiện tại bằng chain_account.

Legacy upgrade đề xuất sequence 1 cho Space chưa từng có receipt chain:
khóa Space row và unique registry cùng giao dịch, lấy independently
verified actual DVMF position/anchor **bắt buộc** và đầy đủ snapshot cũ;
giữ ordinal, hash, scope và E/P/B; mọi trường payload giữ nguyên theo §7.7; invalidation M/G/U+1 để old mapping
không viết được. Model chỉ cho bridge có independent anchor/position
đã được tin cậy, không tạo lại ordinal 1 hoặc head giả. Nếu không có
anchor độc lập, hoặc lịch sử không đủ, giữ chỉ xem/xuất theo chính sách
FirstSeen và chờ quy trình khôi phục Smith duyệt; không mint write
authority mới bằng cách đặt lại marker. Bootstrap không chứa DVMF mới.
Manifest thật kế tiếp ký đúng previous head, ordinal +1 và DB M+1,
mới có mapping mới. Không cho write từ Genesis/Legacy hoặc từ historical
head đã bị invalidate.

Local trust marker có state Empty -> Anchored (đối chiếu độc lập), Hold
hoặc ReconciledReadOnly. Không reset checkpoint. Mọi write base kiểm
chuỗi/historical key list, exact mapping cùng epoch/owner, và đối với
member thì manifest đã commit ở membership version hiện hành, snapshot
current, scope và quyền live. LiveWriteAuthority là capability opaque
không Clone/Copy, chỉ mint từ transaction giả lập sau kiểm hàng DB,
actor, fingerprint, key scope và domain permission. CAS move-consumes
base dù thành công hay lỗi, kiểm transaction identity, local marker
identity+status và exact row toàn bộ (kể cả current authority), kiểm
signature/body/ordinal/checked counter; pure manifest CAS giữ U.
Không authorize từ helper fixture bên client. DB race, marker bền, khóa
và account/session/PoP thật là các điều kiện nối production chưa có.
Nếu local Hold xuất hiện sau mint thì CAS cũng từ chối; source row
phải tiếp tục so exact, không dùng base lặp.

### 7.3. IssuanceMismatch — thủ tục đề xuất, chờ quyết định

B5 chỉ freeze do hai receipt server hợp lệ, cùng **expected**
deployment/account/Space/commit_sequence và có khác biệt content.
Hai issuance khác bytes nhưng cùng nội dung không phải fork. Đường
advance chỉ chấp nhận exact prefix; một alternate chain hoàn chỉnh
đã xác minh và cùng content ở mọi mốc nhưng raw hash khác thì local
pin Hold với hai digest cụ thể, không tự chọn/tự reset.
Input thiếu link/sai chữ ký/sai scope không tự cấp chứng cứ hợp lệ.
Không cut quyền vì claimed timestamps hoặc đề xuất thiết bị.
Hold đóng cả base đã mint, giữ bản cũ và toàn bộ bằng chứng để audit.

Bất kỳ client đã neo độc lập phát hiện hai receipt hợp lệ có thể khởi
động **local quarantine/report**, không phải yêu cầu đổi neo trên server.
Owner account hiện thời và thiết bị chính mới được khởi động thủ tục
đổi neo; cần reauth fresh, operation ID duy nhất, proof độc lập bao hàm
old/new raw digest + common committed hash + expected scope/sequence
+ actor và request ID. Phải revalidate đầy đủ hai prefix từ genesis,
từng content hash cùng nhau; không bỏ đoạn lịch sử hoặc nhận một raw
link lẻ. Nhánh chọn phải đến đúng anchored sequence, không tự catch up
các commits sau. Re-issue khác metadata có thể lan raw link tới những
receipt sau; so toàn bộ content chain, không đòi raw prefix sau điểm
mismatch giống nhau. Mismatch lặp/selected digest khác hoặc approval cũ
không tự đổi quyết định. U giữ sổ request ID đã dùng chung cho mọi local
marker cùng registry; một lần resolve thành công tiêu hao ID nguyên tử
trong model RAM. DB durable/CAS và recovery sau crash chưa được chứng minh. Sau hòa giải, giữ read-only và audit cả hai
digests; cần xác minh authority live mới ở luồng riêng nếu được duyệt.

Hai phương án cần Smith chốt:
- **A (đề xuất):** owner primary reauth + thiết bị đã tin cậy độc lập
  hoặc recovery witness độc lập có xác minh đúng hai prefix, và
  operational audit của server. Nếu không còn witness đủ thẩm quyền thì
  giữ read-only và đưa recovery procedure ra review, không tự mở.
- **B:** root/quorum audit độc lập với receipt signer (không phải chính
  signer tự chọn), kèm owner xác nhận và provenance từ journal bền.
  Phải duyệt governance, key custody, evidence availability, quorum,
  lịch sử compromise và quy trình khôi phục khi owner đổi.
Q chỉ mô phỏng điều kiện A ở dạng kiểm thử; kết quả là
ReconciledReadOnly, không có cast/convert sang VerifiedContext/WriteBase,
không chốt chính sách unlock hoặc lấy chữ ký peer test làm authority
thật. Cần Smith chốt ai cung cấp recovery witness và khi nào được viết
lại, sau đó thêm test chống replay/rollback trên DB/Keychain thật.

### 7.4. Khóa lộ: provenance theo raw hash linkage

Luôn verify từng chữ ký thật, key ID lịch sử đúng interval/scope và
key-list version không rollback, sequence liên tục, content link
và raw receipt link exact. Authenticated observation record lưu
(receipt hash, authenticated key-list version đã kiểm, chain/sequence)
ngoài dữ liệu tự khai của receipt. Một receipt đã quan sát hợp lệ trước
thông báo compromise cam kết đúng raw parent (bao gồm chữ ký), parent
lại cam kết raw parent của nó. Vì hash chống va chạm/preimage, bằng
chứng quan sát đó lan **ngược** qua từng link exact, không lan xuôi
từ ancestor sang receipt mới; lấy version sớm nhất hợp lệ đã xác minh.
Không lan qua gap, different scope/content/issuance branch, chữ ký sai,
key interval sai hoặc version quan sát sau/vào thông báo lộ khóa.
Observation version 0 hoặc lớn hơn key-list hiện tại là record hỏng, từ chối ngay.
Một receipt chưa từng thấy có key chưa lộ ở tail không tự chứng minh
thời gian quan sát trước disclosure cho ancestor. Model đòi trusted
observation ghi trước cut, không tin committed_at. Đối chứng test
có observed descendant trước cut, các predecessor dù thiếu record
riêng vẫn hợp lệ; đổi raw/content link, gap, future observation hoặc
late observation bị từ chối. Pair B5 không có chain kèm theo chấp nhận
chỉ bằng chứng quan sát trực tiếp; muốn dùng provenance path cho fork
report phải verify toàn path và truyền capability độc lập, chưa nối.

Đánh đổi: nếu biên nhận bị giấu tới sau thông báo lộ khóa và không có
observed descendant trước cut, từ chối dùng nó làm authority dù có thể
là receipt thật. Giữ chỉ xem/xuất từ checkpoint đã biết và báo thiếu
evidence; không ký bù bằng thời gian tự khai. Smith cần chốt lựa chọn
giữ fail-closed (đề xuất mặc định) hay bổ sung transparency log/witness
độc lập chứng minh historical inclusion trước cut (cần đặc tả và review
riêng). Không nới khi thiếu evidence.

### 7.5. Canonical snapshot schema (ĐỀ XUẤT, chưa khóa byte)

Tách domain commitment / metadata issuance / hash receipt nguyên byte,
và các domain snapshot policy/membership/state độc lập. Canonical
encoding đề xuất fixed width unsigned BE (signed epoch time kiểm
non-negative/overflow trước map), UUID 16 bytes, digest 32 bytes, enum
closed explicit tag, bool/optional đúng 0/1, danh sách u32 checked count,
sorted bytewise theo canonical key, reject duplicate, unknown enum,
reserved bit/field, trailing bytes, non-canonical normalization. Không
dùng JSON tự do hay hash row DB (có audit provenance). Version/suite/
tag của schema cần review trước chốt; không lấy tag enum test làm wire.

| Snapshot domain và thứ tự đề xuất | Trường / trần đề xuất |
| --- | --- |
| Scope prefix | version + domain tag + deployment 16 + chain_account 16 + kind + space 16; scope không reset |
| Policy | policy_version, permissions closed bits, access mode enum, expiry optional {start enum, duration, behavior, effective deadline}, watermark/cache/unknown-device mode, delete mode; chỉ fixed fields, không string hay metadata |
| Membership | membership_version, owner account, optional current member account, role/status closed, mốc joined được phép; tối đa 2 current accounts, sorted role/ID, không chứa actor request |
| State | epoch, policy_version, membership_version, manifest DB version, G/U theo thứ tự; policy/membership digest; lifecycle/phase, security/cloud/expiry/over-limit flags & deadline, delete/recovery/transfer IDs+phase+deadline, storage pointer(s), item/content registry root, account authority/journal floors, device fact count và danh sách sorted by device ID (account, ID, signing/wrap key fingerprint, role/state/primary/authority flags, registry fence); fixed-field subrecords và optional tags |
| Item/content registry root | canonical sorted row digest (item ID, generation/state, opaque object IDs/digest/size, placement/connection refs); count bounded, no plaintext/name, domain separated; stream hash/chunk root; MAX_ENTRIES 100000 và MAX_MANIFEST_LEN 128 MiB hiện trong core là trần DVMF, không tự suy trần DB registry từ chúng |
| Metadata | operation UUID, actor enum system/account+device, authenticated source/target fingerprint, recorded time, server kid/key-list binding và issuance parent; chữ ký phủ toàn commitment + metadata hash + raw link, không đưa chúng vào content hash |

E theo u32 nonzero; P/B/M/G/U hiện 1..1e9; checked next, commit_sequence
u64 nonzero checked, không vượt giới hạn schema tương lai. 10 trusted
devices/account theo source CTO, tối đa 20 device facts cho Space hai
người, 1 primary/account hoặc 0 khi bị thu hồi; reject duplicates/outside
membership. Trần đề xuất snapshot fixed aggregate <=16 KiB (check actual
size trước parse; root không inline item list), receipt envelope <=4 KiB,
bounded chunks history <=256 receipt mỗi batch với authenticated
continuation and aggregate limit do Smith duyệt. Không truncate hoặc reset
history dài; kiểm streamed proof/accumulator hoặc giữ read-only khi
thiếu link. Khoá byte và trần production chờ review schema/size và
implementation; model in-memory không phải bounded parser.

Mô hình Q chỉ encode phần fixed subset (owner/member, fence, optional effective deadline,
delete mode, phase/lock flags, serving pointer, item root, device facts).
Đường production phải băm đủ projected fields, identity/role, mọi quyền
thực và source record trong cùng transaction; mẫu hash hiện tại không
được chuyển nguyên thành format. Không ghi tên email ảnh/plaintext,
log hoặc secrets, không khóa AC/G2.

### 7.6. Bằng chứng lịch sử nguyên mẫu Q (trước rà R)

68 operation/outcome đóng (44 loại event, 24 không phát receipt riêng).
Lượt cuối trên mã test eef74ff: 27 test v2 passed, full vault-crypto 156
passed, 0 failed/ignored; 98 mutant kiểm điều kiện riêng biệt đều có
test thất bại thực sau compile thành công (không tính lỗi compile là
mutant đỏ). Năm compile-fail riêng kiểm capability opaque, non-Clone,
base tiêu thụ move và read-only không chuyển thành write base. Mã chuẩn
được phục hồi đúng SHA trước khi chạy final test, fmt và clippy workspace
-D warnings đạt, link/secret scan đạt. J3 baseline đỏ 6/6 trước sửa
(phạm vi model, không phải lỗi production đã kiểm).
Không phải proof hợp thành G2, không chứng minh DB transaction,
canonical schema/wire hoặc signed historical authority production.

### 7.7. R: nguyên nhân chặn độc lập và bảng chuyển nguồn

Không còn boolean quyền tổng hợp trong snapshot. Live row vẫn có quyết định
ủy quyền **độc lập**, chỉ là điều kiện bổ sung, không được ghi ngược vào
snapshot. Write base và manifest yêu cầu thiết bị chính thuộc account hiện
tại, pha Open/chờ chuyển tự nguyện, không security/cloud lock, chưa hết
hạn, không over-limit, cloud migration Idle, không fence chính thiết bị,
không cut của account/chủ và nếu là thành viên thì permission can_add.
Item mutation kiểm các nguyên nhân chặn riêng (permission delete-own-item
và identity của item vẫn do source operation có thẩm quyền chứng minh).
Trong model U, owner cut chặn ordinary write của cả Space; mọi device op
của account bị cut đều từ chối. System lane không phải chứng cứ thiết bị.
Chỉ member chưa cut trong hai cạnh closure đã thiết lập ở §7.9 được tiếp
chép/commit đổi chủ; cut của chủ cũ không biến mất khi chuyển chủ. Hết hạn được mô hình hóa thận trọng chặn
ghi cả chủ và thành viên; domain hiện cho chủ một số thao tác khi hết hạn
(backend/domain/src/lifecycle.rs:1551-1615), không phải đề nghị đổi luật.

Cut account và fence device là tập tombstone canonical, có thứ tự, không
xóa bởi bất kỳ event nào, kể cả departure/rejoin, recovery, upload,
terminal deletion, chuyển chủ hay legacy upgrade. AccountAuthorityCut
chỉ thêm đúng một account hiện tại, ExternalDeviceFence chỉ thêm đúng một
cặp account/device đã có. RegistryChange chỉ hạ đúng một primary hiện
tại **và** đặt fence cùng cặp; không cho đổi key, thêm/bớt record hoặc
promote. Không có event gỡ tombstone khi chưa duyệt luồng restoration.
Tombstone history cần retention/bounded authenticated journal hoặc
commitment chứng minh không mất marker trong adapter thực; test lưu set
in-memory và không tuyên bố cap wire hoặc cơ chế compaction. Trần 16 KiB
ở §7.5 chỉ là mục tiêu khi có encoding/commitment thật, không cắt lịch sử
để đạt trần.

Mỗi event khởi tạo expected payload bằng bản trước rồi đổi đúng trường
được liệt kê dưới đây. Mọi trường còn lại phải bằng nhau; phép so dùng
destructure **đủ trường** (kể cả DeviceFact), không dùng rest pattern, để
thêm trường mà quên xem xét thì không compile. Fence/intent kiểm riêng.
StateOnly/Invalidate phải có hiệu ứng khác counter/intent; Manifest phải
đổi manifest position đã kiểm chữ ký/ordinal, có thể cùng item root nếu
chỉ metadata. Không mint chỉ vì source NoChange hoặc receipt khác metadata.
LegacyBootstrap giữ **toàn bộ** payload: owner, member, deadline,
delete-mode, phase, lock, expiry, over-limit, cloud-phase, config root,
member-add, closure marker, storage, item root, device inventory/key/role,
account-cuts, device-fences. Chỉ M/G/U, intent và receipt metadata được
thay. Không nhận genesis bắt đầu từ phase/lock/cut/fence không hợp lệ.

Bảng pha model (không phải tag wire): O=Open, W=TransferWaiting,
C=TransferCopying voluntary, A=TransferPendingClosure,
B=TransferCopying closure, R=RecoveryHold, P=DeletePendingProvider,
D=Deleted. Tách C/B vì cancel tự nguyện không thể mở closure.
Cloud: I=Idle, C=Copying, V=Verified, F=FailedCleanupPending,
A=AbortedCleanupPending, S=SourceCleanupPending; mọi pha khác I đóng ghi.
Mode 0=Recovery24h, 1=Immediate là mapping riêng của model.

Bảng source: toàn bộ 44 event-bearing operation; đường dẫn domain dưới
backend/domain/src, fixture dưới backend/postgres/src, tại 18ced72.

| Event-bearing source | Pha Space từ → tới | Trường đổi riêng (ngoài E/P/B/M/G/U, intent) | Đối chiếu source |
| --- | --- | --- | --- |
| Create | root O | initial config / owner / inventory; không cut/lock | space_fixture_create.rs:352 |
| UpgradeLegacy | root giữ nguyên | không | chưa có source upgrade/receipt |
| UploadCommit | O/W → giữ | item root hoặc DVMF position | space_fixture_upload.rs:463 |
| ManifestReconcile | O/W → giữ | item root hoặc DVMF position | chưa có source DVMF commit |
| RequestDelete | O/W/C → R hoặc P theo mode | phase | lifecycle.rs:2563-2632 và 2492-2549 |
| RecoverKeep | R → O | phase | lifecycle.rs:2768-2847 |
| RecoverRemove | R → O | phase, member bỏ, loại đúng inventory member | lifecycle.rs:2776-2847 |
| RequestTransfer | O → W | phase (member phải có) | lifecycle.rs:2434-2460, 3168-3207 |
| CancelWaitingTransfer | W → O | phase | lifecycle.rs:3248-3263 |
| CancelCopyingTransfer | C → O | phase | lifecycle.rs:3248-3263 |
| BeginTransferCopy | W → C, A → B | phase (không security/cloud lock; W không expired) | lifecycle.rs:3312-3350 |
| CommitTransfer | C/B → O | owner=member cũ, bỏ member, inventory chỉ chủ mới, destination đổi, cloud/expired mới dựa trên chứng cứ độc lập; over-limit suy từ quota chủ mới, cut/fence giữ | lifecycle.rs:3514-3593; space_fixture_transfer_publish_rows.rs:124 (M+ đề xuất chưa có SQL) |
| BeginAccountClosureTransfer | O → A | phase, cut chủ | lifecycle.rs:3773-3820; cut projection bổ sung, chưa có receipt |
| CloseAccountDeleteSpace | O/W/C/R/P → P | phase, closure-delete marker, cut chủ | lifecycle.rs:2641-2730; cut projection bổ sung |
| ObserveSpaceExpiry | O/W/C → giữ (set expired) hoặc R/P theo mode | expired=true kể cả đổi phase, Recover không tự clear | lifecycle.rs:3856-3943 (U thận trọng hơn) |
| ExtendSpace | O/W/C → giữ | deadline mới tăng, expired true→false | lifecycle.rs:3954-4016; space_fixture_lifecycle.rs:650 |
| ResolveOverLimit | O/W/C/A/B/R → giữ | over-limit true→false | lifecycle.rs:4024-4065 domain; chưa có adapter được duyệt |
| SetSecurityLock | O/W/C/A/B/R → giữ | security false→true | lifecycle.rs:4084-4128; space_fixture_security.rs:154 |
| ClearSecurityLock | O/W/C/A/B/R → giữ | security true→false, **không** account/device cut | lifecycle.rs:4153-4198 domain; chưa duyệt production |
| SetCloudLock | O/W/C/A/B/R → giữ | cloud false→true | lifecycle.rs:4240-4275 |
| ClearCloudLock | O/W/C/A/B/R → giữ | cloud true→false | lifecycle.rs:4288-4362 |
| MemberJoined | O → O | none→member, thêm đúng inventory, không owner/candidate cut, model can_add/Idle; owner không đổi | lifecycle.rs:4408-4445; space_fixture_membership.rs:176 |
| MemberDeparted | W/C→O, O/A/B/R/P→giữ, D cấm | bỏ member + đúng inventory | lifecycle.rs:4597-4660; space_fixture_membership.rs:419 |
| ChangeDeleteMode | O/W→giữ | mode phải khác | lifecycle.rs:4682-4738; space_fixture_delete_mode.rs:249 |
| ObserveTimePhaseChange | R/A/B→P | phase | lifecycle.rs:2894-2969 |
| ConfirmProviderDeletionComplete | P→D | phase, clear cờ lock/quota/expiry obsolete; giữ root và tombstone | lifecycle.rs:3097-3117, fixture lifecycle head bump :795 |
| ItemRequestDeletion | O/W→giữ | item root phải khác | item_deletion.rs:924-1017; space_fixture_item_deletion.rs:482 |
| ItemWithdrawOnLeave | O/W→giữ | item root phải khác | item_deletion.rs:938-961 (own-item evidence), fixture head như trên |
| ItemRestore | O/W→giữ | item root phải khác | item_deletion.rs:1039-1108, fixture head như trên |
| ConfigChange | O/W→giữ | config root, deadline và permission member-add; ít nhất một khác, evidence tính lại hạn trước/phương án mới | space_config.rs:1983-2115,2482; chưa có full canonical receipt projection |
| CloudBeginManual | O→O | cloud I→C | space_cloud_migration.rs:3005-3136; space_fixture_cloud_migration.rs:304 |
| CloudBeginAutomatic | O→O | cloud I→C | space_cloud_migration.rs:3005-3136 domain; chưa có source adapter |
| CloudVerify | giữ | cloud C→V | space_cloud_migration.rs:3319-3363 domain; chưa có source adapter |
| CloudAbortOwner | giữ | cloud C/V→A | space_cloud_migration.rs:3406-3454; space_fixture_cloud_migration.rs:354 |
| CloudAbortSystem | giữ | cloud C/V→A | space_cloud_migration.rs:3406-3454 domain; chưa có source adapter |
| CloudCommit | O→O | cloud V→S, destination đổi | space_cloud_migration.rs:3673-3760 domain; chưa có source adapter |
| CloudConfirmCleanup | giữ | cloud F/A/S→I | space_cloud_migration.rs:3777-3845; space_fixture_cloud_migration.rs:444; chỉ conclusion terminal |
| CloudAuthorizationLost | giữ | cloud C/V→F | space_cloud_migration.rs:3489-3550 domain; chưa có source adapter |
| CloudCopyExemptionExpiry | giữ | cloud C/V→F | space_cloud_migration.rs:3591-3655 domain; chưa có source adapter |
| SystemDepartureAccountClosed | như MemberDeparted | bỏ member + đúng inventory | space_fixture_system_departure.rs:329; lifecycle.rs:4597-4660 |
| SystemDepartureBeforeDelete | như MemberDeparted | bỏ member + đúng inventory | space_fixture_system_departure.rs:329; pg17_system_departure_fixture.rs:23-57 |
| ExternalDeviceFence | giữ | thêm đúng một fence | space_fixture_security.rs:188-231 có fence cấp Space; exact device projection chưa có |
| ExternalDeviceRegistryChange | giữ | hạ đúng một primary + fence cùng device | device_registry.rs:15-24,399 authority nguồn; chưa có receipt adapter |
| AccountAuthorityCut | giữ | thêm đúng một account cut | account_cut_journal.rs:69-90 journal nguồn; chưa có receipt adapter |

Các operation không phát receipt riêng trong §7.1 đều không có cạnh
transition ở R. Source có thể thay sidecar mà pha không đổi (ví dụ
provider progress, pending source cleanup, audit escalation) nhưng nếu
thay quyền canonical cần event riêng có thẩm quyền; không suy từ G/U một
mình. R còn là projection thận trọng, không tái thực hiện toàn bộ domain:
transfer ID, proof cùng transaction, member delete-own permission, source
retention token, effective expiry/phase deadlines và full config facts
phải được source record xác nhận, không coi một snapshot ký server là bằng
chứng đầy đủ. Close/resolve/security unlock production tiếp tục chưa duyệt.
Không thay database, không thêm route, không khóa format, không nâng G2.

### 7.8. Kiểm tra model R

Bản cũ b94e3e8 được kiểm lại bằng patch review độc lập: 63 trường
hợp chuyển quyền tổng hợp ngoài ý định, 8 thay đổi legacy và 7 trường
hợp pha/operation/inventory được nhận. Các probe assertion kiểm lại trên
chính mã cũ đều đỏ sau compile. Model R dùng các nguyên nhân độc lập và
oracle kiểm từng cặp pha, actor và thay đổi payload, không gọi lại bảng
transition để sinh kỳ vọng. 6.930 trường hợp op/actor/field, 210 trường
hợp root/actor/field, 4.352 cặp phase, 1.024 tổ hợp các lý do chặn cho
mỗi account (2.048 quyết định), ngoài 19 test R và bộ Q lịch sử.
Thêm trường thử nghiệm vào SnapshotV2 nhưng chưa bổ sung destructure
bị compiler từ chối E0027; không tính lỗi compile là behavioral mutant.

Mutation mới: 170 biến thể phân biệt theo điều kiện/nguồn được chạy;
161 test đỏ sau compile, 9 vẫn xanh. Lượt đầu 101/142 đỏ, bổ sung
oracle có đối chứng và điều kiện độc lập rồi chạy 69 trường hợp (41
còn sống + 28 mới), thêm 4 lượt đích. Các mutant còn xanh không được
tính là bằng chứng: bỏ check cũ expired/no-effect (3), bỏ kiểm chiều
over-limit/security/cloud (5), bỏ check chung no-effect (1).
Chúng bị các cổng expected-payload/no-op khác chặn trong ca đã chạy:
ví dụ set flag đã set không làm đổi payload, clear flag đã clear cũng
vậy, và các operation đồng pha phải đổi trường đúng loại. Không tuyên
bố chứng minh tương đương cho mọi lịch sử; giữ các cổng phòng thủ.
Mọi mutant có log riêng, không ghi kết quả giả hoặc hạ điều kiện kiểm.
Không dùng kết quả R để nâng G2 hay đóng H1 production.


### 7.9. U: siết cổng chứng cứ, không đóng đặc tả

Bảng actor cut đề xuất: account tự bị cut hoặc device fenced/không primary
→ từ chối tất cả op thiết bị; system observation được xét riêng theo bảng
operation, không lấy system làm chữ ký hộ. Owner cut trong model đóng
ordinary write của cả hai; không đóng mọi thao tác hệ thống. Bảng ngoại lệ
**chỉ** `BeginTransferCopy` từ `CLOSURE` và `CommitTransfer` từ `CLOSURE_COPY`
của member nhận chưa cut, không phải owner, không cho voluntary transfer
hoặc member bị cut. Domain `lifecycle.rs:3312-3350,3514-3593` phân biệt
closure origin, member recipient và bằng chứng copy/ownership; `3773-3829`
khởi tạo closure trước khi quyền chủ bị thu hẹp. Không đề xuất một ngoại lệ
owner thiết bị đã cut. Tích hợp account closure thật và proof bên server còn
chờ quyết định, không thêm route.

`ConfigEvidence` là historical fact độc lập, có clock, creation/join và hai
expiry term (origin, duration). `space_config.rs:2824-2872` cho tăng/rút bớt
thời lượng hoặc bỏ giới hạn trước hạn, không sửa khi deadline đã tới,
không đổi origin sau khi join; thêm limit sau join chỉ FromJoin. Model
kiểm phép cộng checked, duration dương, joined timestamp hợp lệ, clock
trước cả hai deadline (nếu có), `expired` false, so đúng deadline suy ra từ
term. `None` chưa là deadline tuyệt đối trong FromJoin chưa join; không
phải giấy phép ghi từ deadline chưa biết. `ExtendSpace` là đường riêng;
source reauth, config root đầy đủ, access mode/behavior, thời hạn mở rộng
so với clock và thời gian độc lập vẫn do adapter thực chứng minh. Không
dùng `observed_at` tự khai trong receipt issuance để tính hạn.

`TransferEvidence` ở model là witness independent historical authority
cho source/chủ cũ/recipient/destination, copy verified và storage authorized,
required bytes = verified bytes, used_after đủ chứa copy, thời điểm/cửa sổ
≤ 900 s, deadline chủ mới (explicit unlimited hoặc còn trong tương lai),
quota bytes và ownership count/limit. Thiếu/sai chứng cứ thì từ chối.
Cloud lock false chỉ từ destination được chứng thực; expired false từ
deadline mới hợp lệ; over-limit = used_after > limit **hoặc** owned_before
≥ max_owned. Không lấy cờ quota/storage/deadline đích tự chứng minh.
`lifecycle.rs:2144-2238,3469-3593` kiểm actual copy completeness,
recipient-bound capacity/ownership proof và tính over-limit, `quota.rs:217-232`
phân biệt received transfer. Model gộp cửa sổ của các proof, giả định
nguồn lịch sử authentic và bound với operation; chưa kiểm proof object,
transfer ID, Space ID/window từng proof, token, pending source deletion,
reauth hay CAS database thật. Wire format chưa chốt. Hai loại witness
được bind trong state hash; không nhét witness vào event khác/root.

`ObserveSpaceExpiry` đặt expired=true cả khi đi R/P. `RecoverKeep` và
`RecoverRemove` không clear expired; mở phase không đồng nghĩa cho write;
không chế thêm recovery deadline. Đối chiếu domain `lifecycle.rs:3856-3943`
chỉ nhánh CeaseAccess set `expired_awaiting_extension`, DeleteSpace đi
recovery; `2768-2851` recover chuyển Open và loại member nếu requester
khác owner (test domain `expiry_delete_behavior_and_system_recover_removes_member`).
Characterization 31/12 chạy trên đúng domain: sau DeleteSpace expiry và
recover hệ thống, phase Open, expired flag false và owner `Action::AddItem`
được aggregate authorize. Đây là kết quả ở aggregate, cần phân biệt với
quyền ghi toàn DB: adapter upload/write ticket có
kiểm effective expiry độc lập (`space_fixture_lifecycle.rs:1223-1234`);
chưa kết luận production bypass. Không đổi domain.

`MemberJoined` là model conservative: Open, idle cloud, permission
member_add_allowed, owner/candidate chưa cut, không blocker. Domain
`lifecycle.rs:4408-4445`, `membership.rs:1420-1520` và
`space_fixture_membership.rs:155-181` kiểm phase, account Active, invite,
quota, source cleanup và key provisioning. `member_can_add` thực là quyền
thêm item; nguồn join không trực tiếp yêu cầu quyền đó. Model hạn chế hơn
source với read-only join và cloud migration; Smith cần chốt tách quyền
join/view và quyền ghi trước adapter thật, không được tự chặn khách hợp lệ.
Mốc manifest trước join không mang membership hiện hành: member không
mint write base và không tự publish manifest từ head đó. Owner còn thẩm
quyền publish manifest ký đúng membership mới trước, rồi member mới có
thể mint/commit với live authority mới. Không claim provision/HPKE hoặc
production membership receipt đã triển khai.

**V0 — sửa lỗ hổng mô hình FromJoin** (commit
`efdef52472b3a1b67c4d6cecbe41a8f1a54fc418`, test-only). Bản U `567e804`
chỉ cam kết `policy_deadline`, khiến FromJoin trước join có giá trị `None`
không phân biệt được không hạn; khi MemberJoined hạn có thể vẫn `None`.
Regression trên đúng bản U đỏ; V0 lưu và hash term `(origin, seconds)`,
creation timestamp, lịch sử join/departure và extension tuyệt đối trong
snapshot. Term prior/proposed của chứng cứ ConfigChange phải đúng với
term đã cam kết; không suy `None` deadline thành không giới hạn. Mốc lịch
sử và override không được đổi qua operation khác. Mọi receipt/snapshot
phải có deadline khớp term và mốc bằng checked addition; extension chỉ
được lớn hơn mốc tính từ term. Chứng cứ Join độc lập bind candidate,
creation/join/now: creation <= join <= now, không đi lùi mốc đã biết,
`t_join + seconds` checked và > now. FromCreation hoặc không hạn giữ
nguyên deadline; thiếu dữ kiện/khác candidate, tràn, zero hoặc đã hết hạn
đều từ chối. Đây là witness từ historical authority đã auth, không phải
clock tự khai trong receipt. V0 không có adapter mới xác thực witness đó.

Đối chiếu mã thật: `backend/domain/src/space_config.rs:710-732` chọn mốc
creation hoặc joined_at, từ chối join trước creation; `:2830-2867` kiểm
đổi cấu hình trước hạn và cấm đổi origin sau join. Trong transaction
`backend/postgres/src/space_fixture_membership.rs:139,167-181`, DB session
clock `now` dùng xác nhận, chặn deadline FromCreation đã qua, rồi ghi
`current_joined_at` cùng generation/policy/membership. SQL
`backend/db/migrations/0059_space_expiry_extension_fixture.sql:189-215`
tính từ creation/current_joined_at nếu chưa có departure; extension bền
là absolute override, không viết lại duration.
`space_fixture_membership.rs:420` clear current_joined_at và lưu departure;
`space_fixture_invite.rs:140-172` từ chối new invite khi expiry unknown;
`space_fixture_lifecycle.rs:1204-1234` cũng từ chối content authority.
Đó là hành vi V0 lịch sử; **W thay thế** luật fail-closed theo FR-04.
Model giữ term và mốc join cuối để kiểm monotonic nhưng không tính mốc cũ
khi không có member hiện tại. Departure/RecoverRemove/system departure nhận
witness thời điểm độc lập; transfer dùng witness transfer đã có. Rời trước
hạn => không deadline đang chạy, owner có thể ghi/mời; rejoin nhận t_join
mới. Rời đúng/sau deadline hoặc đã quan sát hết hạn => giữ latch deadline,
không reset cờ; chỉ ExtendSpace hợp lệ mới gỡ latch. Extension tuyệt đối
vẫn thắng term kể cả khi mốc join mới + duration lớn hơn extension; không
cấp một extension tự động. FromCreation và không hạn giữ nguyên.

- SQL 0072 thay projection 0059, trường latch derive trong membership
  trigger khóa Space và dùng max(event, DB clock); caller không tự ghi.
  Nếu đồng hồ DB lùi qua deadline đã latch, projection giữ deadline thật
  nhưng deny authority (`known=false`) tới khi clock bắt kịp, trừ khi
  có override tuyệt đối mới đã được cấp hợp lệ.
  Không sửa migration cũ. Legacy departure không có witness cũ không được
  đoán, vẫn unknown; không claim tự sửa quần thể DB lịch sử. 0053 write,
  0059 read/ticket/lease/observer dùng projection; 0008 config guard bổ sung
  kiểm effective deadline/override (không đổi điều kiện origin). 0056 chỉ
  dùng current_joined_at cho audience, không tính deadline.
- Với TimeLimited đang pause, lease mode hiệu lực Free chỉ cho current
  owner và không có member; không đổi cấu hình, không giảm CHECK lease.
  Shared SQL projection buộc mode + deadline; join thay policy fence làm
  lease cũ không dùng lại. Extension/elapsed không thể tự label Free.
- Transfer vẫn bind deadline nguồn trước commit, nhưng projection sau
  commit reset FromJoin nếu chưa tới hạn, giữ absolute override; quota và
  storage witness U không đổi. Transfer khi deadline đã tới vẫn từ chối.
  Latch giữ qua Recover và observation; DeleteSpace dùng lifecycle hiện có.
- Configuration không xóa latch/override để revive; 0008 có thể còn
  từ chối thay đổi non-expiry khi deadline term đã tới nhưng extension
  còn sống (chọn chặt hơn, không tự nới).

- Đường mở lại checkpoint/advance chạy qua chuỗi config->join->readback,
  không chỉ test function; hash/projection giữ đủ field. Ma trận 3 loại
  term × 2 membership × 68 op, 408 trường hợp (219 admitted) cùng R 8580
  altered-field cases và U 35360. Mutation thực tế: 39 điều kiện độc lập
  đỏ assertion (40 lượt, join-zero sống lần đầu do chỉ kiểm is_err; bổ
  sung assert đúng loại lỗi rồi đỏ khi chạy lại); source phục hồi byte-exact.
  Không khóa format, không tick G2, không kết luận proof refinement hoặc
  sửa backend.

Legacy existing space không có manifest/anchor tin cậy dùng nhánh
`LegacyUnanchored` từ chối bootstrap; **chỉ xem/xuất theo chính sách được
phê duyệt**, không đẩy về fresh genesis hay tự tạo marker. Smith cần chốt
recovery cho Space legacy chưa có DVMF; model không thực hiện đọc/xuất
hoặc chứng minh read entitlement.

IssuanceMismatch: approval ký exact old/new + scope từ receipt digests,
actor, request ID; owner hiện thời primary không cut/fence. Sau full
validation consume ID một lần trong shared registry (không phải từng local
marker). ReconciledReadOnly vẫn không chuyển thành writable. Model RAM
không chứng minh durable ledger, crash, multi-worker transaction hay policy
reauth thật. Không mở G2 hoặc chính sách unlock.
