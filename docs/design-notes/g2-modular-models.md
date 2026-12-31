# Đề xuất kiểm chứng phân mô-đun G2 (P)

130/130 là **verdict khớp kỳ vọng**, gồm 22 witness, 49 all-traces verified và
59 negative controls; không phải 130 proof. Trong 49 all-traces, 30 thuộc
bốn gate so khớp cục bộ, 19 thuộc các hợp đồng lịch sử/nguồn gốc/bí mật.
Không thay thế G2, không quyết định codec/thuật toán hay runtime. Theory
nguyên O chỉ 5/56 verdict. Đối thủ khác nhau theo từng projection; không
khẳng định ít nhất mạnh bằng theory gốc khi chưa có trace simulation.
Không suy chứng minh hợp thành khi chưa có
ánh xạ vết/event và chứng minh giao diện. Tính bí mật không suy ra từ kiểm
quyền, tính xác thực không suy từ tính bí mật.

| Module | Chính sách và đối thủ | Giao diện/điều kiện hợp thành | Lemma gốc liên quan |
| --- | --- | --- | --- |
| Cấp/thu hồi theo epoch | Đối thủ chọn và replay tùy ý mọi trường của yêu cầu cấp/nhận, kể cả payload giả; quyền active, scope, epoch, membership, device phải đúng snapshot hiện tại; revoke tuyến tính, không hồi sinh định danh cũ. Context public, không mô hình bí mật ở cổng quyền. | Nguồn snapshot và chuyển snapshot atomic, ràng buộc identity/role với device PoP là giả định; grant chỉ cấp sau cổng quyền, accept phải thêm xác thực/recipient encryption. | grant_never_issued_to_revoked_endpoint, grant_context_matches_trusted_snapshot, reject_prior_epoch_after_rotation; witness epoch/old grant. grant_authenticity và fresh_epoch_* đòi credential/secrecy riêng. |
| Ghép máy | Network chủ động, replay, sao QR; ideal comparison trên cùng session/transcript và nguồn xác thực độc lập; deadline event và one-shot capability. Attacker lựa chọn mọi proposal để kiểm cổng compare/deadline; không mô hình SAS số hữu hạn. | KEM/Noise và MAC/signed transcript phải cung cấp binding, bí mật, không reuse key giữa scope; UI/user comparison đúng và expiry/consume atomic. | pairing_accept_once, pairing_deadline_event, pairing_accept_requires_comparison_and_matching_sender, pairing_exact_terms, pairing_reachable; late copy/secrecy chỉ nếu có module mật mã riêng. |
| Biên nhận/chống replay | Network replay, thay ứng viên; receipt chỉ đáng tin với authority tại scope/sequence; mốc độc lập, next/prior/content/fence kiểm exact; không tự coi FirstSeen là trusted. | Signature verification + history provenance, DB commit atomic, key-history độc lập và marker CAS. J3 test-only không chứng minh thực thi hay wire. | owner_head_content_authenticated, no_old_epoch_after_revoke, no_former_signer_after_revoke; anchor/link và witnesses. |
| Đóng băng khi rẽ nhánh | Đối thủ gửi proposal hoặc receipt tuple tùy ý, kể cả hai receipt thật mâu thuẫn. Chỉ cặp receipt server đã verify đúng scope/sequence/key và khác commitment mới freeze; freeze tiêu ordinary authority. Bỏ fairness mạng. | Verifier cấp đúng receipt provenance; tuple content không chứa metadata issuance (J2); mọi ordinary commit/destructive kiểm cùng authority và freeze atomic. Không liveness/emergency lane. | no_silent_fork, frozen_requires_conflicting_server_receipts, freeze_stops_server_commits, freeze_stops_destructive_new_client, freeze_stops_anchored_observations, destructive_requires_independent_anchor; witnesses receipt/proposal. |

## Sức nặng của bằng chứng

Đừng đọc 130/130 như mức hoàn thành G2. Các mục nặng nhẹ khác nhau:

- **66/130 là verdict của nhóm cổng so khớp cục bộ** (`epoch`, `pair-gate`, `receipt-gate`,
  `fork-gate`). Lemma an toàn ở đây gần như suy thẳng từ phép so sánh có sẵn
  trong luật. Chúng cho biết thiếu một phép kiểm thì hỏng thuộc tính nào,
  không cho biết thiết kế đã đủ phép kiểm.
- **64/130 là verdict của nhóm lịch sử, nguồn gốc hoặc bí mật**: thu hồi, chống phát lại,
  chữ ký có nguồn, vật liệu mới sau thu hồi, đóng băng. Phần này có giá trị
  hơn nhưng vẫn dựa trên mật mã lý tưởng và giả định giao diện.
- **Chưa có gì** về Noise, PSK, KEM, xác suất trùng mã so, lộ khóa ký về sau,
  chống lùi trạng thái trên đĩa, và phép ghép các mô hình thành một hệ.

Claude đã đọc các mô hình và chạy lại đủ 130 mục trên cùng máy với cùng công
cụ; đó là tái lập, chưa phải thẩm định mật mã độc lập.

## Điều kiện không được bỏ

- Một all-traces lemma tại module chỉ dùng cho vết mà mọi sự kiện liên quan
  của hệ lớn có map vào module (bao gồm hành động đối thủ), giữ event
  arguments/order; interface assumptions phải được chứng minh ở module
  khác hoặc kiểm tại triển khai. Không dùng inverse map của witness
  hay trace thiếu để suy safety. Không ghép bằng số lượng lemma.
- Context gate epoch bỏ aenc/signature bằng cách cho mọi wire request
  hợp lệ hoặc giả đi tới gate, không bí mật hóa hoặc giới hạn nội dung
  input; cần chứng minh signature/HPKE/DEK riêng. Dùng scope/device/version
  public và cho nhiều Space, nhiều device, revoke/join lặp. Identity mới
  là Fr, không map identity cũ thành mới. Fresh epoch/member tượng trưng
  thay đổi không quay lui; floor/atomic snapshot production chưa chứng minh.
  Gate dùng trạng thái chính xác hiện thời; chuyển từ snapshot cũ tới current
  là giả định giao diện, không phải chống rollback đã hoàn thành.
- Các module khác tách kiểm authority/clock/binding khỏi secrecy/source
  derivation; cho attacker giá trị tùy ý tại biên kiểm, không giả định
  trước chính thuộc tính cần chứng minh. Nếu bỏ cryptographic origin,
  chỉ tuyên bố context, không tuyên bố origin. Nếu dùng credential lý
  tưởng, ghi rõ trusted provenance và chứng minh cần có.
- Mỗi theory có witness thật và safety, mutant bỏ từng điều kiện mô hình
  phải ra trace falsified. Giới hạn 120 s/ca, derivation 60 s,
  2 prover tối đa, 3 GiB/prover; strict warnings. Timeout/incomplete
  đứng riêng. Nếu trace phá base design thật, dừng module, lưu trace
  nội bộ và chuyển Claude. Không sửa production để làm mô hình xanh.

Trạng thái: hoàn thành lượt mô hình P, **không phải chứng minh G2 nguyên**.
Bảng evidence cuối ở dưới. Xem [G2 candidate](g2-candidate-verification.md) và
[server receipt](server-commit-receipt.md). Không nâng AC/gate.

## P1 — Ba hợp đồng nhỏ cho epoch

Lần thử gộp Current/Member/network/gate thành một theory vẫn có
state-stutter loops: các kiểm equality ra verdict, witness/lịch sử
hết 120 s. Tách cổng local và hai history obligations; không giảm timeout.

* **local gate**: chọn snapshot active hoặc revoked rồi đưa arbitrary
  request qua năm điều kiện. Mỗi scope/device/epoch/membership là public
  name; với thuộc tính equality ở một invocation, đổi tên các giá trị
  trong snapshot bằng fresh names và cho network biết tất cả, bao gồm
  các giá trị request khác. Các loại trường được xem là domain phân biệt;
  không cần giữ equality chéo loại cho mệnh đề cùng loại. Grant G2 có
  các trường thêm (key/signer/payload), không dùng để suy local equality.
  Bỏ crypto/causal constraints tăng tập request, không loại một vi phạm
  local; consume snapshot chỉ kết thúc invocation quan sát. Mọi
  lần gọi có thể xét độc lập; witness ở đây chỉ chứng minh gate chạy,
  không chứng minh HPKE grant reachable trong hệ lớn.
* **revoke history**: chỉ theo dõi cặp (scope,device) của event đích.
  Với một trace vi phạm, xóa các event của cặp khác và các lần gate
  không phải event vi phạm (gate stutter và không Out trên projection).
  Lưu Start, Revoke, đúng một Gate. Device identity không tái cấp lại:
  ReAdd must create fresh distinct identity. History model không chứng
  minh quy trình re-add/đồng bộ snapshot; đó là điều kiện map, phải kiểm
  riêng ở mô hình membership C và caller. Token Observe chỉ chọn đúng
  một event cần chứng minh, không giới hạn lượt cấp quyền của giao thức.
* **epoch history**: giữ Start, mọi Advance của scope đích (số lần tùy ý)
  và Gate vi phạm. Epoch mới luôn fresh, không tái sử dụng. Mỗi phiên bản
  đã công bố có !Seen vĩnh viễn: cho replay tự do không cần chứng minh
  attacker đã giữ đúng grant. Một vi phạm stale-epoch dùng đúng version
  cũ đã công bố nên luôn có Seen; wire khác tùy ý đã cover bởi gate
  local. Xóa gate stutter không đụng state, Seen, hoặc thứ tự event
  Rotation/Gate; bỏ quyền khác tăng quyền đối thủ. Chỉ một Gate đích
  được quan sát để tìm counterexample, không là bound cho số lần Rotate.
  Không dùng ánh xạ này cho count, replay acceptance nhiều lần, secrecy.

Đây là lập luận projection cho từng *mệnh đề được nêu*, chưa rà độc lập.
Không tuyên bố tương đương hai chiều của toàn hệ. Các bằng chứng
chính xác trong log mới, không đổi kết quả O.

P1 actual on Mac (Tamarin 1.12.0, Maude 3.5.1, 120/60 s, strict):
local gate 11/11 (1 witness, 5 safety, 5 falsified mutants), identity
history 4/4 (2 witness, 1 safety, 1 falsified), epoch history 3/3
(1 witness, 1 safety, 1 falsified). 18/18 distinct expected verdicts,
not original theory proofs. First combined model rejected duplicate
variable sorts; corrected combined model timed out for witnesses and
history, did not infer safety from timeout. Model hashes are printed
by the verifier; run each with a fresh log directory. No proof of
grant authenticity, fresh key/DEK secrecy, or distributed snapshot
authority from P1.

    python3 tools/core/verify_modular_models.py --module epoch --jobs 2 --log-dir ./proof-epoch
    python3 tools/core/verify_modular_models.py --module epoch-revoke --jobs 2 --log-dir ./proof-revoke
    python3 tools/core/verify_modular_models.py --module epoch-advance --jobs 2 --log-dir ./proof-advance

## P2 — Ghép máy: gate, lifecycle, origin và secrecy có điều kiện

- Gate local xét snapshot về sid/source/destination/transcript/comparison và
  vault-only; mọi request công khai tự chọn, kể cả request giả. Với mệnh
  đề equality, mỗi invocation độc lập và alpha-renaming như epoch.
  Source/destination trong gate là context đã provision, không tự chứng
  minh nguồn đó. Scope vault-only là điều kiện proposal/signed terms,
  không khẳng định code gốc có guard riêng.
- Lifecycle giữ mọi Compare, Send, Accept và Expire theo sid, không
  giới hạn số Accept giả bằng schedule. Live bị tiêu bởi Accept hoặc
  Expire; để attacker thử ở mọi trạng thái cho phép. Cặp so mã chính xác
  và chứng minh authenticated origin của SendCapability là giao diện,
  không phải dữ liệu attacker tự cấp. Chứng minh thứ tự Compare < Send <
  Accept, one-shot và deadline event, không có thời gian số.
- Origin dùng ideal signing nguyên built-in, cho oracle ký mọi message
  đối thủ chọn với key cố định, hơn honest signer về nội dung; mọi chữ ký
  accept phải có SignedTerms cùng key và đúng bytes trước đó. Không có
  key compromise trong lemma này, không chứng minh key provision/scope,
  do gate riêng. Muốn ghép, SendCapability phải đến từ cùng exact signed
  pair/transcript đã kiểm; map này chưa chứng minh trong hệ thật.
- Secrecy dùng kênh symmetric ideal độc lập từ QR. Attacker được copy QR
  bất kỳ lúc nào, nghe/replay ciphertext. Witness copy sau nhận và
  witness gửi/nhận; lộ channel hoặc gửi plaintext là hai control.
  Đây là theorem *nếu* channel vẫn bí mật, không chứng minh thuộc tính
  late-QR-copy của KEM/Noise/PSK thực; ràng buộc transcript/SAS/khóa phiên
  phải chứng minh ở module protocol, chưa có. Không quy đổi probabilistic
  SAS thành equality theorem. Không claim pairing production.

Actual: pair-gate 13/13, pair-lifecycle r3 11/11, pair-origin 3/3,
pair-secrecy 5/5: 32/32 expected (19 lemma, 6 witness, 13 mutant).
Lifecycle r2 bị strict warning do tên fact persistent trùng action,
sửa tên r3, không tắt check. Summary/raw từng case là bằng chứng;
không cộng vào theory nguyên.

    python3 tools/core/verify_modular_models.py --module pair-gate --jobs 2 --log-dir ./proof-pair-gate
    python3 tools/core/verify_modular_models.py --module pair-lifecycle --jobs 2 --log-dir ./proof-pair-lifecycle
    python3 tools/core/verify_modular_models.py --module pair-origin --jobs 2 --log-dir ./proof-pair-origin
    python3 tools/core/verify_modular_models.py --module pair-secrecy --jobs 2 --log-dir ./proof-pair-secrecy

## P3 — Receipt context, anti-replay, provenance

Gate local treats exact canonical scope (deployment/account/Space),
manifest position (ordinal + mapped/current DB versions), fence (epoch,
policy, membership, state/upload versions and actor/provenance), content
and two prior hashes as opaque equality domains. This abstracts equality
of a compound tuple only if encoding is injective/canonical and each
field actually included; no proof of serialization, numeric successor,
counter ceiling, key history, or CAS. Candidate can supply any public
value including wrong key; FirstSeen is explicitly untrusted. All nine
guard-removal controls fail. Map one offending invocation as with P1;
do not reduce exact per-field verification in code.

Replay projects current expected sequence to a distinct symbolic
position (fresh successor), permits arbitrarily many Accept transitions,
all past positions available for replays. No one-event bound here; old
positions cannot be reused, if the real successor/counter/anchor cannot
roll back. Witness of two advances and replay mutant. Separate receipt
link/position checks require the local gate together with atomic
advance; not a proof of rollback-resistant disk, or idempotent server
operation replay. Exact retries can acknowledge without authoritative
advance.

Origin uses public chosen-content commit and actual ideal signature
premise under historically authorized key. No restriction against
multiple commits at the same sequence (stronger attacker/server for
origin; uniqueness and equivocation distinct). In the first attempt
globally fresh sequence made the scope mutant survive; corrected r2
permits arbitrary public sequence repeated across scopes, with shared
server key. All five controls (scope, sequence, key, signature and
commit-before-sign) produce actual counterexamples. Signing key
compromise and source of the historic key authorization remain outside
this theorem. Fork authority uses result of origin verification as an
explicit assumption and distinguishes content from issuance metadata;
no transfer of gate proof to production claim.

Actual receipt-gate 19/19, receipt-replay 3/3, receipt-origin r2 7/7:
29/29 (14 lemmas, 3 witness, 15 mutants). No verdict credited from
r1 surviving scope mutant. Original G2 remains incomplete.

    python3 tools/core/verify_modular_models.py --module receipt-gate --jobs 2 --log-dir ./proof-receipt-gate
    python3 tools/core/verify_modular_models.py --module receipt-replay --jobs 2 --log-dir ./proof-receipt-replay
    python3 tools/core/verify_modular_models.py --module receipt-origin --jobs 2 --log-dir ./proof-receipt-origin

## P4 — Fork evidence và authority sau Frozen

Evidence producer is an explicit **ideal verification interface**, not
a network-provided trusted flag. It may produce any verified server
tuple (even equivocation), any device proposal, or any unverified
candidate. Tags are produced separately, not accepted from wire.
P3 gives an ideal-signature/commit origin contract but integration
with the historical key store and actual verified receipt context is
still an obligation. No claim a real arbitrary network tuple validates.
Scope, sequence and key must match authoritative context for each
receipt. Both verified occurrences must precede Frozen; a real
server equivocation witness exists. Metadata-only difference and a
device proposal have separate no-freeze witnesses. Check inequality
only on committed content; independent content hash (no metadata,
including prior issuance link) must be guaranteed by canonical
production codec. No visible conflict may return without the modeled
Frozen event; this is atomic report processing, not network fairness
or guaranteed discovery of a hidden fork. All values are public, no
source cryptography weakened by adding a network forgery assumption.

Lifecycle grants an attacker freeze at any instant (a strict
over-approximation of when a verified conflict exists). Ordinary commit,
observe and destroy each require the same linear Active token. The
target-event observation token only constrains the projection: remove
all other ordinary stutters (they do not change authority / independent
anchor); preserve Freeze and target action, allowing any earlier
independent-anchor event. For the three bypass mutations also delete
the stutter output rather than mint a new Active token. No inference
about emergency lanes, policy state updates, actual backend lock races,
post-restore marker integrity or liveness. Destruction needs independent
anchor in addition to Active, not authorization from anchor alone.

Actual fork-gate 23/23 and fork-lifecycle r2 15/15: 38/38 (21 lemmas,
7 witnesses, 17 mutant verdicts; retained-authority mutant checked
against three distinct targets). The receipt provenance and lifecycle
modules give conditional contracts, not a composed proof of B5 or G2.

    python3 tools/core/verify_modular_models.py --module fork-gate --jobs 2 --log-dir ./proof-fork-gate
    python3 tools/core/verify_modular_models.py --module fork-lifecycle --jobs 2 --log-dir ./proof-fork-lifecycle

## P1 bổ sung — Grant origin và fresh material

Origin: chosen-message owner signer oracle may issue any scope,
epoch, membership, recipient and key (no issuance policy in this
module), so context eligibility is not assumed to establish signature
origin. Actual symbolic aenc and signature envelope in the same
payload. The receiver's authorized issuer key and recipient private
key are trusted provisioning inputs; P1 local/history gate separately
conditions eligibility and current snapshot. Two missing-check controls
(issuer and signature) falsify exact GrantIssued provenance. No proof
that an old authorized signing key is not compromised or that the
caller uses correct current snapshot/issuer.

Fresh material: the former endpoint gets its own private key and all old
space-key/DEK values. Arbitrarily many independent fresh post-revoke
epoch/material generations; only an uncompromised remaining recipient
can decrypt the new space key, which wraps a fresh DEK and content.
Secrecy is conditional on correctly routing the new grant and no later
compromise of the remaining recipient. Reuse or former-recipient leak
mutants show actual loss (key/DEK/content); no derivation about deletion
of old plaintext or real HPKE/X-Wing/AEAD. Need a trace map connecting
authorization and fresh material selection, plus real crypto
implementation and key storage review, before composition.
Actual grant-origin 4/4, grant-secrecy 9/9 (6 lemmas, 2 witnesses,
7 mutant-target verdicts). This supplements P1 rather than changing
the original theory tally.

    python3 tools/core/verify_modular_models.py --module grant-origin --jobs 2 --log-dir ./proof-grant-origin
    python3 tools/core/verify_modular_models.py --module grant-secrecy --jobs 2 --log-dir ./proof-grant-secrecy

## Lượt chạy cuối (30/12/2026)

| Theory | Lemma verified | Witness trong lemma | Mutant-target falsified | Tổng |
| --- | ---: | ---: | ---: | ---: |
| epoch | 6 | 1 | 5 | 11/11 |
| epoch-revoke | 3 | 2 | 1 | 4/4 |
| epoch-advance | 2 | 1 | 1 | 3/3 |
| pair-gate | 7 | 1 | 6 | 13/13 |
| pair-lifecycle | 7 | 2 | 4 | 11/11 |
| pair-origin | 2 | 1 | 1 | 3/3 |
| pair-secrecy | 3 | 2 | 2 | 5/5 |
| receipt-gate | 10 | 1 | 9 | 19/19 |
| receipt-replay | 2 | 1 | 1 | 3/3 |
| receipt-origin | 2 | 1 | 5 | 7/7 |
| fork-gate | 13 | 3 | 10 | 23/23 |
| fork-lifecycle | 8 | 4 | 7 | 15/15 |
| grant-origin | 2 | 1 | 2 | 4/4 |
| grant-secrecy | 4 | 1 | 5 | 9/9 |
| Tổng | 71 | 22 | 59 | 130/130 |

All 130 expected named verdicts completed with strict derivation, 120/60 s,
Tamarin 1.12.0 / Maude 3.5.1, max two provers at 3 GiB each. 71 verified
(22 existential witness, 49 safety), 59 mutant-target falsifications across
55 distinct mutated theory hashes (some mutations tested on multiple
properties). Input hashes pinned, raw summaries checked independently by
case. No timeout or opposite verdict in this final campaign; the earlier
combined epoch attempts and rejected/surviving mutant trials are recorded
separately. No formula, bound, or original theory changed. The 14 modular
theories are separate conditional contracts; no proof of composition or
runtime implementation, no new original G2 count.


## U — bảng ánh xạ term, chưa có phép ghép

| Bên phát | Bên nhận (term đích) | Ánh xạ điều kiện / phần còn thiếu |
| --- | --- | --- |
| `modular-epoch`: `Snapshot(s,e,m,r,status)` / `Allowed(...)` | `epoch-revoke`: `Device(s,r,status)` / `Allowed(s,r)`; `epoch-advance`: `Current(s,e)` / `Rotated(s,e,next)` | s/r và s/e là chiếu cục bộ; mỗi theory còn thiếu m/e hoặc r/m. Không chứng minh cùng snapshot atomic, không nối được trực tiếp. |
| `epoch`: r device token, s/e/m | `grant-origin`: `GrantIssued(owner,s,e,m,r,key)`, r=pk(rsk) | Cần registry device→public key, role và epoch; r khác kiểu, không nối được. |
| `grant-origin`: payload `<grant,s,e,m,r,key>` | `grant-secrecy`: `<grant,s,e,key>` / `Rotated(s,e,newkey,newdek,content)` | Thiếu membership, issuer và signature ở đích; độc lập secret mới, không nối được thành grant hợp lệ. |
| `pair-gate`: `Snapshot(sid,src,dst,t,compared)` / `Allowed` | `pair-lifecycle`: `UserCompared(sid)`, `Sent(sid)`, `Accepted(sid)` | Chỉ sid có hình thức tương ứng; lifecycle không có src/dst/t, gate sinh `compared` độc lập. Không nối được. |
| `pair-origin`: `SignedTerms(key,msg)` / `AcceptedTerms(key,msg)` | `pair-gate` tuple sid/src/dst/t/scope; `pair-secrecy`: `Sent(sid,package)` / `Received` | msg chưa phân kiểu, không có ánh xạ transcript/terms/key/package; channel của secrecy là Fr độc lập QR. Không nối được. |
| `receipt-origin`: `Committed(s,q,body)` / `Issued(s,q,body,key)` | `receipt-gate`: `Snapshot(scope,seq,prior,link,pos,fence,content,key,trust)` | body không cấu trúc và q public; thiếu prior/raw digest/position/fences/anchor. Không nối được. |
| `receipt-gate`: seq và `Allowed(...)` | `receipt-replay`: `Next(s,seq)` / `Accepted(s,wire)` | seq là fresh symbolic tại replay, không checked integer/ordinal hoặc raw link. Không nối được. |
| `receipt-origin` verify scope/sequence/signature | `fork-gate`: `ReceiptVerified(s,q,k,c,m)` / `Evidence(...,receipt)` | fork input được gắn fact qua ideal source; không derive từ signed body hoặc content/issuance split. Không nối được. |
| `fork-gate`: report trên hai commitments đúng tuple | `fork-lifecycle`: `Frozen(s)` / `Active(s)`, `AnchorChecked(s,c)` | `Freeze` rule tiêu Active độc lập, không mang receipt pair/q/key. Không nối được. |

Những chiếu term này không chứng minh bảo toàn từng bước/đối thủ; chúng
chỉ chỉ ra interface adapter cần xây và kiểm độc lập. Giữ nguyên theory
và raw verdict P đã chạy, không thêm proof hoặc mở gate.
