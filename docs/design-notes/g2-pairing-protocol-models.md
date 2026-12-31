# S — Ghép đôi: các mô hình giao thức nhỏ

71/71 là **verdict khớp kỳ vọng** gồm 15 witness, 19 all-traces verified
và 37 negative controls; không phải 71 proof. Trong 19 all-traces,
`sas_selected_source_auth` là điều kiện bằng nhau tại event Accepted
(ideal full-hash comparison); 18 còn lại xét vết qua các event/thông tin
đối thủ, vẫn là hợp đồng theo giả định, không phải proof cho protocol thật.

Phạm vi: test/formal, không sửa Rust production, không khóa wire, không
đóng G2. Các kết quả P (14 mô hình rời) và theory nguyên không được cộng
với kết quả này. S kiểm riêng interface và tính chất có trace, không phải
chứng minh hợp thành toàn bộ chồng giao thức.

## Nguồn và mô hình

Dòng nguồn tại b8f11b8, trong core/vault-crypto/src/pairing.rs (P) và
core/vault-crypto/src/grant.rs (G), trừ khi ghi khác. Mã thực dùng
Noise_NNpsk0_25519_ChaChaPoly_SHA256 và X-Wing (X25519 + ML-KEM-768).
Không tự định nghĩa lại thuật toán chạy thật.

| Theory | Đối chiếu source | Tính chất/giả định và giới hạn |
| --- | --- | --- |
| pairing-hybrid-components | P:113-137, 186-220, 405-424, 559-575; G:343-381 | DH symbolic X25519, phần PQ là ideal encaps/decap bằng aenc; hai secret độc lập, KDF là constructor hash có domain label + offer/encapsulation. QR bị copy (public); đúng public keys được bind bởi scan local. Một secret thành phần của mỗi encapsulation có thể lộ, không cả hai của cùng phiên. Encapsulation của honest source có cùng psk với receiver, không bảo đảm psk của chính adversary bí mật. Không chứng minh X-Wing combiner thực, ML-KEM, HKDF/HPKE exporter hoặc độ dài byte. |
| pairing-hybrid-key-leak | P:113-137 (one-time KEM seed/key), 197-218, 405-424, 567-570; G:343-381 | Disclosure toàn bộ private key một thành phần của one-time offer (mọi honest scan có thể quan sát), không chỉ shared secret của một encapsulation. QR đã public; lựa chọn lộ X25519 hoặc PQ dùng một token cho mỗi offer. Không giả định lộ được cả hai private component, reuse seed qua offer, hay side channel. |
| pairing-qr-factor | P:144-161, 378-384, 567-570 | Phân nhánh đe dọa đối lập: cả hai private component KEM bị công khai trước encapsulation, QR vẫn bí mật qua scan thật. PSK honest vẫn bí mật nhờ QR; bỏ salt QR thì có trace. Không chứng minh entropy QR, khả năng chống chụp/quay màn hình hoặc HKDF implementation. |
| pairing-noise-psk | P:211-235 (respond), 417-441 (first), 447-474 (reply), 559-593 (HKDF, prologue, NNpsk0, handshake hash) | psk secret context-bound cho encapsulation honest từ mô hình hybrid. M1 empty payload có tag, M2 mang nonce xác thực dưới KDF phụ thuộc psk + ee, offer/encap và ephemeral hai bên; transcript ideal hash. DH thật ở mức term algebra, AEAD ideal, fresh ephemeral. Source/receiver event origin, confidentiality, one-shot và late compromise *joint* long-term identity material (hai endpoint; không phải one-time KEM/Noise ephemeral secrets). Long-term identity chỉ ký ở lớp khác, không dùng cho KDF handshake. Source scans nhiều lần, receiver offer linear. Không chứng minh Noise exact state machine/AEAD nonce/Snow implementation, packet parsing, clocks, PSK attacker tự chọn, role-auth từ device-key hay full forward secrecy khi ephemeral state bị lưu lại. |
| pairing-noise-late-psk | P:417-441, 447-474, 559-593 (NNpsk0 ee/PSK), P:532-535 (identity signature riêng) | Projection một phiên honest đã match: hai ephemeral độc lập, public transcript, lộ **cả PSK lẫn identity keys hai bên** sau establishment; exponent ee không lộ. Hai control bỏ ee hoặc để exponent còn lưu khi leak. Không cho kết luận active authentication sau PSK compromise, không chứng minh erasure/forward secrecy của Snow thực. |
| pairing-sas-consent | P:68-92 (code), 131 (commit nonce), 186-239 (receive first/reply), 447-474 (read reply), 321-345 (confirm), 501-540 (send) | Cuộc so sánh **hai màn hình thật** của thiết bị được chọn và thiết bị đích là điều kiện ngoài core. QR công khai, adversary có thể mở *phiên của mình* bằng một thiết bị khác đã xác minh (mạnh hơn chỉ outsider). AuthenticatedFirst/Reply/ChannelFinal là interface giả định từ Noise+signature; fact nội bộ, không tin cờ tự khai trên wire. Code hash chứa offer, first và nonce đã mở; lý tưởng không va chạm. So sánh thực trước send/confirm; nhận tin final có thể chỉ Unconfirmed. Negative trace khi bỏ gate confirm chứng tỏ lời hứa không so SAS không được lấy làm identity authentication. Không chứng minh tám chữ số là collision-free, UI tạo điều kiện đúng, chống ép người dùng, quy trình reauth hay giới hạn lần thử server. |
| pairing-sas-precommit | P:17-21, 68-92, 129-137, 393-395, 425-439, 454-469 | Adversarial responder chọn commitment, nhiều source scan độc lập, fresh first sau commit, opening bất kỳ qua mạng. Chứng minh hai acceptance cùng offer không có hai nonce khác nhau dưới hash lý tưởng; commit→first→open. Đây là graph trace precommit, không chứng minh xác suất modulo 10^8; local equality riêng lẻ không được đếm là proof crypto. |
| pairing-offer-signature | P:126-137, 144-161, 378-404 | Signature algebra thật ở mức symbolic (sign/verify), QR hash của toàn bộ signed offer là independent expected scan. Self-signed offer tự nó không xác thực danh tính đích; phải trùng hash QR. Các trường expiry/time và suite/length là kiểm khác không mô phỏng ở đây. |
| pairing-final-signature | P:266-299, 516-540, 595-598; core/vault-crypto/src/transfer.rs:119-130, Terms session | Chữ ký nguồn trên transcript+body có transfer/destination/source và terms.session. Body/signature giả định công khai (mạnh hơn thực được mã hóa); kẻ tấn công có chosen-message signing oracle nhưng không có sk trước event lộ. Confirm acceptance trong exact session hoặc nguồn đã ký trước đó hoặc key compromise trước acceptance. Session fresh và receive linear. Không chứng minh account list nguồn là thật (server authoritative snapshot), package digest/scope/size, AEAD, time hoặc signed issuer freshness. Cả transcript ngoài lẫn session trong terms phải bind; control bỏ đồng thời hai ràng buộc để có negative trace, không kết luận bỏ riêng một lớp là đủ phá. |

KDF hash constructor mô hình hóa tính bind/secrecy dưới ideal crypto;
không dùng nó như một thuật toán, wire fingerprint hay thay HPKE/Noise.
Đặc biệt long-term signing keys và one-time KEM seed là **khác nhau**;
không được suy từ theorem lộ identity sang lộ one-time seed hoặc RAM
capture của live session.

## Interface giả định và khoảng trống nối (chưa phải composition proof)

1. **Offer signature/QR** cho đúng device key + ephemeral KEM key của
   offer đang được quét theo independently scanned hash (P:382-400).
   Điều kiện tương tự mong muốn tại Scanned(sid,qr,offerHash,xpk,pkPQ)
   của các theory hybrid/QR, nhưng term khác schema (bảng U bên dưới). Nút trust là QR thật trên màn hình, không phải chữ ký offer
   self-signed. Body cryptographic format, expiry/suite và account
   enrollment/PoP vẫn ngoài mô hình.
2. **Hybrid** tạo secret context-bound của một honest encapsulation cho
   cùng offer/hash/encap; do KEM ideal + one component not disclosed,
   attacker quan sát/copy QR chưa biết psk của *honest* phiên đó. Đây
   là giả định tương tự InitiatorContext / DOffer secret psk ở theory Noise;
   không có phép nối exact `encap`/`oh`.
   Phân nhánh QR-factor kiểm chiều độc lập: nếu cả KEM component lộ nhưng
   QR thật còn bí mật, secret PSK vẫn được giữ trong algebra model.
   Không dùng theorem này để cấp bí mật cho adversary chủ động đóng vai
   source vì nó biết encapsulation coins của nó.
3. **Noise** đưa authenticated first/reply, transcript và key session,
   với secret psk và ephemeral DH bên honest. Đây gợi ý một phần interface
   AuthenticatedFirst/Reply/ChannelFinal của SAS, nhưng không tự cho
   identity source nếu QR bị copy. Một người khác có QR và là device
   xác minh có thể tạo channel của mình. SAS coi channel attacker đó
   hợp lệ, không được dùng first/channel của honest source; giả định
   authenticity của final cần thêm chữ ký nguồn và policy server.
   Projection late-PSK chiếu hai role event honest đã match thành một
   establishment cùng hai ephemeral; network messages quan sát được giữ
   trong transcript, disclosure chỉ sau establishment. Chỉ đỡ điều kiện
   ee giữ key bí mật khi PSK và identity material đã lộ; không làm mạnh
   thành active authentication sau disclosure.
4. **SAS precommit** đỡ điều kiện first cố định trước opening; **consent**
   dùng so code đúng hai màn hình với identity định trước. Không có
   verdict về phân phối 10^8 mã hoặc grinding/collision; mô hình không
   biến 8 chữ số thành 256-bit security claim. Ranh giới P:327 và P:501:
   API yêu cầu caller so mã, không có token mật mã chứng minh hai người
   thật đã so. Khi bỏ điều kiện ngoài core, trace nhận source khác hợp
   lệ về channel/account là giới hạn cần test trong tích hợp.
5. **Final signature** liên kết signing identity, session terms và exact
   transcript kể cả khi signature công khai; nếu source key lộ trước
   acceptance thì theorem explicitly không cho identity proof. Cần
   verify account device list independently (P:333-345, 509-521), và
   adapter thực chỉ gọi send/confirm sau human compare. P transfer
   models đòi đúng scope/session và ciphertext; điều kiện ideal
   transport secret của P có hỗ trợ từ Noise cho honest secret-PSK run,
   không phải bằng chứng cho mọi QR-copied run.

Chưa có simulation/refinement hai chiều của symbolic events sang các byte
Snow, HPKE, app/DB/server, time/deadline (15 phút), UI, giới hạn retry,
freshness/compromise registry, side channel, zeroize/erasure, entropy hoặc
computational SAS. Không cộng kết quả này vào 5/56 theory nguyên hay P
130/130. Không đổi mã chạy thật, không đóng G2/H1, cần độc lập review
assumptions và phép nối trước khi dùng làm gate.

## U — ánh xạ term thực tế và giới hạn

SAS trong model là **hash đầy đủ lý tưởng**, không phải phân phối 8 chữ số
(modulo 10^8) của code thật. Noise chỉ là phép chiếu symbolic DH/AEAD/PSK,
không phải Noise state machine hay Snow thực. QR public/copy được trong
hybrid và consent, nhưng QR secret là giả định riêng của QR-factor; không
ghép hai giả định đối lập thành cùng một theorem.

| Bên phát | Bên nhận | Phần chung và điều thiếu |
| --- | --- | --- |
| offer-signature: `Scanned(sid,device,kem,oh)` | hybrid/key-leak/QR: `Scanned(sid,qr,oh,xp,qp)` | sid/oh là tên tương ứng, oh constructor và arity khác; kem không tách thành xp/qp, không có qr. Không nối được. |
| hybrid: `HonestPsk(sid,ep,ct,psk)` / `ReceiverPsk` | noise-psk: `InitiatorContext(sid,oh,encap,psk,commit,lt)` / `DOffer` | ep/ct có thể là phần encap, nhưng Noise tạo encap/psk/oh độc lập, chưa bind hash/commit/identity. Không nối được. |
| qr-factor: `BothKemKeysExposed(sid)` + QR secret | hybrid/key-leak: QR public, chỉ một component disclosed | Không cùng tập đối thủ; không nối được / không cộng hai bí mật. |
| noise-psk: `DestinationReply(sid,oh,encap,ei,er,k,t)` / `SourceComplete` | noise-late-psk: `Established(sid,k)` / `LateDisclosure` | Cần matching roles và erasure, projection event rời; không nối được thành active authentication sau leak. |
| noise-psk: `SourceFirst`, `DestinationReply`, `SourceComplete` | sas-consent: `AuthenticatedFirst(sid,first,selected,oh)`, `Reply(sid,first,oh,nonce)`, `ChannelFinal(sid,first,selected)` | thiếu source identity, first wire, nonce và transcript mapping. Không nối được. |
| sas-precommit: `Committed(s,h(n))`, `FirstChosen(s,f)`, `Opened(s,f,n)` | sas-consent: `HonestScan(sid,selected,oh,commit)` / `SourceShow` / `Compared(sid,selected,actual,code)` | h(n) tương ứng commitment ideal, f chưa bind first message/device, no shared state. Không nối được. |
| sas-consent: `ChannelFinal(sid,first,actual)` | final-signature: `SourceSigned(src,transfer,dest,transcript,material)` / `FinalAccepted` | thiếu transfer/dest/terms/material và exact transcript; independent VerifiedSource không từ SAS. Không nối được. |
| Noise k, final signed material | P pair-secrecy `Fr(channel)` / `Sent(sid,package)` và pair-gate `Snapshot` | k/channel và material/package chưa ánh xạ; P gate comparison generated separately. Không nối được. |

Không dùng các bảng term như proof trace refinement; chưa chứng minh bao
phủ mọi vết đối thủ (kể cả replay/timing/compromise), không claim model
mạnh hơn toàn bộ theory gốc. Giữ raw verdict và công thức đã chạy.

## Kết quả đã chạy, chỉ tính riêng S

Mac, Tamarin 1.12.0 / Maude 3.5.1; 120 giây mỗi case, derivation check
60 giây, quit-on-warning, hai prover song song tối đa, wrapper 2 core và
3 GiB mỗi tiến trình. Final runner ghi hash nguồn gốc/variant, lemma đích,
verdict kỳ vọng, verdict thật và raw log từng case. Audit lại exact
summary (một target, wellformedness successful) cùng SHA byte của từng
theory; không dùng thời gian chạy hay thông báo incomplete như verdict.

| Theory | Lemma verified | Negative controls falsified |
| --- | ---: | ---: |
| hybrid-components | 4 | 5 |
| hybrid-key-leak | 4 | 5 |
| qr-factor | 2 | 2 |
| noise-psk | 8 | 8 |
| noise-late-psk | 2 | 3 |
| sas-consent | 6 | 6 |
| sas-precommit | 3 | 3 |
| offer-signature | 2 | 2 |
| final-signature | 3 | 3 |
| Tổng S | 34 | 37 |

**71/71 kỳ vọng khớp** (15 witness và 19 all-traces verified; 15
exists-trace control falsified "no trace found", 22 all-traces control
falsified "found trace"; 36 SHA mutant distinct do hai lemma SAS cùng
một variant bỏ so màn hình). Không có timeout/reject/opposite trong lượt
cuối. Mỗi lemma có ít nhất một control thực; mỗi hybrid secrecy có cả hai
mutant bỏ một component, QR-factor bỏ salt; late-PSK có bỏ ee và lộ
ephemeral. Witness controls sai binding kiểm phản chứng reachability,
không tính là proof safety bổ sung.

Control SAS bỏ comparison ở confirm cho trace actual source khác
selected source (CopiedQrFirst → của một device khác được xác minh →
Unconfirmed → Accepted), không phải proof an toàn khi không so mã.
Control replay Noise dùng cached accept một lần để mô hình hóa DVP1/DVP2
được chấp nhận lại, không xem retransmit hợp lệ/idempotent như lỗi;
cả hai lemma gốc giữ nguyên. Trong lượt đầu, variant tái sử dụng vô hạn
hết giờ thật ở cả hai lemma replay, không có verdict. Lượt đầu parser
cũ không hỗ trợ exists-trace "falsified - no trace found", nên 8 control
này bị ghi incomplete mặc dù raw summary đã trả no trace; một control
Terms sai cú pháp, cũng không được tính. Sau sửa parser riêng S, dùng
cached-accept finite negative control và sửa cú pháp, lượt 66/66 đạt,
lượt cuối bổ sung late-PSK đạt 71/71. Không tắt derivation checks,
không sửa công thức để biến timeout thành proof. Kết quả "không có trace"
chỉ với variant/công thức chỉ định, không phải trace phá an toàn.

Giữ scope test-only: 9 theory mới, runner riêng, document này; 14
theory P và các verifier trước giữ nguyên byte. Structure P 14/14
đạt, không chạy lại P qua runner này; không cộng vào 5/56 theory
nguyên, 130/130 P hoặc tick G2.
