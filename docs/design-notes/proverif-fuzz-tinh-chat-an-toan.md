# Tính chất an toàn cho mô hình ProVerif/Tamarin và fuzz core — việc 11

- **Trạng thái:** Nháp của Ember, 28/12/2026. Chưa được Smith duyệt, không tick cổng, không nâng AC, không khóa thuật toán G2. Chỉ mô tả tính chất ở mức mô hình/thiết kế.
- **Phạm vi:** ghép cặp hai máy (pairing), cấp khóa space (grant), đổi epoch. Nguồn: `core/vault-crypto/src/pairing.rs`, `grant.rs`, `manifest.rs` (định dạng prototype `0x8001`), CTO mục 14, ADR-0010/0011/0016, ma trận AC. AC liên quan truy vết được: AC-31/32/33/34/35 (ghép cặp/chuyển két), AC-23/66 (thu hồi rồi nội dung mới), AC-52/65 (fork/tráo), AC-67 (định dạng bọc khóa space và gói ghép cặp), AC-19 (dữ liệu bị sửa/cắt cụt).
- **Cách dùng:** mỗi tính chất ghi kẻ tấn công làm được gì, phát biểu thường + dạng lemma, và kiểm âm (mutation): bỏ chữ ký hoặc bỏ ràng buộc epoch thì mô hình **phải tìm ra** tấn công nào. Mô hình không tìm ra tấn công ở bản mutation là mô hình yếu, không phải bằng chứng an toàn.

## Mô hình kẻ tấn công chung

- Kẻ tấn công mạng (Dolev–Yao): đọc, chặn, sửa, phát lại, chèn mọi tin qua server/relay/mạng; server và provider không tin cậy về nội dung (ADR-0007).
- Kẻ tấn công có thể chụp QR ghép cặp, giữ ciphertext cũ, giữ vé/grant cũ, là cựu thành viên còn giữ khóa epoch cũ, hoặc là thành viên hiện tại độc hại trong phạm vi quyền của mình.
- Ngoài mô hình: phá nguyên thủy mật mã (X25519, ML-KEM-768, Ed25519, ChaCha20-Poly1305, HKDF/SHA-256 coi là lý tưởng), máy đã mở khóa bị chiếm, kênh phụ, người dùng xác nhận mã đối chiếu mà không nhìn. Các giới hạn này ghi rõ trong mô hình, không suy ra an toàn ngoài phạm vi.

## A. Ghép cặp hai máy

Thiết kế hiện tại: lời mời cam kết trước một số ngẫu nhiên (commit-then-reveal), tin 1 là X-Wing tới khóa dùng một lần + Noise `e`, tin 2 mở cam kết, mã đối chiếu phụ thuộc lời mời + tin 1 + số đã cam kết; PSK dẫn xuất từ bí mật QR và bí mật X-Wing; tin 3 mang khóa chuyển, điều khoản, chữ ký.

| # | Tính chất | Kẻ tấn công | Phát biểu | Lemma dạng | Kiểm âm bắt buộc |
|---|---|---|---|---|---|
| P1 | Bí mật khóa chuyển | Mạng + chụp QR sau khi phiên xong | Chỉ hai máy trong phiên biết khóa chuyển; chụp QR muộn không mở được phiên đã xong | `query attacker(transfer_key)` = false khi QR lộ sau `EndPairing` | Bỏ PSK khỏi Noise: mô hình phải tìm ra nghe lén thụ động khôi phục khóa |
| P2 | Chống mài mã đối chiếu (grinding) | Đứng giữa, tính toán không giới hạn trong mô hình tượng trưng, chọn đầu vào sau | Xác suất hai màn hình trùng mã mà hai máy khác phiên bị chặn ở một lần đoán mỗi lần quét; kẻ gian không thử ngoại tuyến được | Agreement: `AcceptNew(code, peer)` ⇒ tồn tại `AcceptOld(code, peer)` cùng transcript, trừ xác suất đoán một lần | Bỏ cam kết trước (nonce mở ngay trong lời mời): mô hình phải tìm ra mài ngoại tuyến chọn khóa tạm để mã trùng |
| P3 | Ràng buộc transcript | Đứng giữa tráo tin 1/tin 2 giữa hai phiên song song | Mã đối chiếu và khóa phiên ràng buộc đúng lời mời, tin 1, số cam kết của phiên đó; tráo phiên làm mã lệch hoặc phiên hỏng | Injective agreement trên (invite_hash, msg1, nonce) | Mã chỉ băm lời mời: mô hình phải tìm ra tráo tin 1 giữ nguyên mã |
| P4 | Máy mới không nhận két lạ | Chụp QR, đóng vai máy cũ | Máy mới chỉ nhận sau khi người dùng xác nhận cùng mã trên hai máy; không xác nhận thì không khóa nào được chấp nhận | `AcceptVault(new)` ⇒ `UserConfirmed(code)` ∧ `SentVault(old, code)` | Bỏ bước xác nhận mã: mô hình phải tìm ra đẩy két lạ bằng QR chụp được |
| P5 | Điều khoản không bị hạ cấp | Mạng sửa tin 3 | Điều khoản chuyển (phạm vi, hạn, đích) máy mới nhận đúng điều khoản máy cũ ký; sửa là hỏng xác minh | `AcceptTerms(t)` ⇒ `SignedTerms(old, t)` | Bỏ chữ ký tin 3: mô hình phải tìm ra sửa điều khoản (kéo hạn/nới phạm vi) mà vẫn nhận |
| P6 | Một lần dùng | Phát lại lời mời/tin cũ | Lời mời, khóa dùng một lần, phiên ghép cặp dùng đúng một lần; phát lại không tạo phiên thứ hai nhận được khóa | Injective: mỗi `AcceptVault` ứng một `InviteCreated` duy nhất | Bỏ ràng buộc dùng một lần: mô hình phải tìm ra phát lại nhận khóa lần hai |
| P7 | Hết hạn | Giữ lời mời cũ, dùng muộn | Sau hạn lời mời (≤30 phút phía máy cũ) không phiên nào hoàn tất được | `AcceptVault(t)` ⇒ `t ≤ invite_expiry` trong mô hình thời gian của Tamarin | Bỏ kiểm hết hạn: mô hình phải tìm ra dùng lời mời cũ sau hạn |

## B. Cấp khóa space (grant)

Thiết kế hiện tại: gói cấp khóa HPKE mode Base (không chứng thực người gửi) kèm chữ ký thiết bị cấp; người nhận đưa khóa công khai đã đối chiếu của thiết bị cấp; thông tin HPKE ràng buộc phần đầu gói.

| # | Tính chất | Kẻ tấn công | Phát biểu | Lemma dạng | Kiểm âm bắt buộc |
|---|---|---|---|---|---|
| G1 | Chỉ thiết bị cấp thật cấp được | Server biết khóa công khai người nhận | Khóa space người nhận chấp nhận đúng khóa thiết bị cấp đã đối chiếu đã ký cho đúng space/epoch/thiết bị nhận | `AcceptGrant(dev, space, epoch, k)` ⇒ `IssuedGrant(issuer, dev, space, epoch, k)` | Bỏ chữ ký grant: mô hình phải tìm ra server tự cấp khóa của nó (HPKE Base không chứng thực người gửi) |
| G2 | Ràng buộc epoch | Cựu thành viên/server phát lại grant epoch cũ | Grant epoch cũ không mở được nội dung epoch mới; chấp nhận grant chỉ khi epoch khớp mốc hiện tại người nhận tin | `AcceptGrant(epoch=e)` ∧ `CurrentEpoch(e')`, `e<e'` ⇒ từ chối | Bỏ ràng buộc epoch trong phần ký/thông tin HPKE: mô hình phải tìm ra phát lại grant cũ sau đổi epoch vẫn nhận |
| G3 | Ràng buộc người nhận/space | Tráo gói giữa hai thiết bị/hai space | Gói cấp cho thiết bị A/space X không dùng được ở thiết bị B/space Y | Agreement trên (recipient, space, epoch) | Bỏ trường người nhận/space khỏi phần ký: mô hình phải tìm ra tráo gói vẫn mở |
| G4 | Bí mật khóa space | Mạng + server + cựu thành viên epoch cũ | Khóa space epoch hiện tại bí mật trước mọi bên ngoài thành viên hiện tại của epoch đó | `query attacker(space_key(epoch))` = false khi không thành viên epoch đó bị lộ | Cấp khóa không mã hóa tới người nhận (chỉ ký): mô hình phải tìm ra server đọc khóa |
| G5 | Không cấp cho người đã thu hồi | Thu hồi đua cấp khóa | Sau điểm tuyến tính hóa thu hồi, không grant epoch mới nào cho chủ thể đã thu hồi được chấp nhận | `Revoked(dev)` trước `IssuedGrant(dev, epoch mới)` ⇒ không `AcceptGrant` | Bỏ kiểm membership tại cấp: mô hình phải tìm ra cấp sau thu hồi (nối ca 8.4) |
| G6 | Hạn dùng grant | Giữ gói grant, dùng muộn | Grant quá hạn/không còn mốc membership tương ứng bị từ chối, không hồi sinh quyền | `AcceptGrant(t)` ⇒ grant còn hạn tại `t` | Bỏ hạn: mô hình phải tìm ra dùng grant cũ sau thu hồi/đổi epoch |

## C. Đổi epoch và manifest

Thiết kế hiện tại: phần đầu manifest có chữ ký, chuỗi băm nối phần đầu trước, mốc neo (anchor) kiểm sequence/epoch/policy/membership không lùi; máy mới không mốc là `FirstSeen`, lớp gọi chặn phá hủy tới khi có mốc tin cậy.

| # | Tính chất | Kẻ tấn công | Phát biểu | Lemma dạng | Kiểm âm bắt buộc |
|---|---|---|---|---|---|
| E1 | Nội dung mới không mở bằng khóa cũ | Cựu thành viên giữ khóa epoch cũ + ciphertext mới | Sau đổi epoch, nội dung epoch mới bí mật trước khóa epoch cũ | `query attacker(plaintext(epoch e+1))` = false với khóa epoch `e` lộ | Không đổi DEK khi đổi epoch (chỉ bọc lại): mô hình phải tìm ra khóa cũ mở nội dung mới (AC-23/66) |
| E2 | Không quay lui epoch/manifest | Server trả manifest/grant cũ | Máy có mốc neo từ chối epoch/sequence/membership lùi so với mốc | `AcceptManifest(seq, epoch)` ⇒ `seq ≥ anchor.seq ∧ epoch ≥ anchor.epoch` | Bỏ kiểm mốc neo: mô hình phải tìm ra rollback về manifest trước thu hồi |
| E3 | Không rẽ nhánh lặng lẽ | Server đưa hai nhánh manifest cùng sequence | Hai phần đầu cùng sequence khác băm, cả hai có chữ ký hợp lệ, phải phát hiện fork và đóng băng, không tự chọn nhánh | `AcceptHead(h1) ∧ AcceptHead(h2) ∧ seq bằng ∧ h1≠h2` ⇒ `Frozen` | Bỏ chuỗi băm phần đầu trước: mô hình phải tìm ra fork không bị phát hiện (AC-52) |
| E4 | Chữ ký manifest ràng buộc nội dung | Server sửa mục manifest | Mục nào máy chấp nhận cũng nằm trong băm phần đầu đã ký của thành viên được phép tại epoch đó | `AcceptEntry(x)` ⇒ `SignedHead(member, epoch, hash(entries∋x))` | Bỏ chữ ký phần đầu: mô hình phải tìm ra server chèn/xóa mục (AC-65) |
| E5 | Thành viên bị thu hồi không ký được epoch mới | Cựu thành viên giữ khóa ký | Phần đầu epoch sau thu hồi ký bởi cựu thành viên bị từ chối | `AcceptHead(epoch>revoke_epoch, signer=revoked)` = false | Bỏ kiểm membership của người ký theo epoch: mô hình phải tìm ra cựu thành viên ký manifest mới |
| E6 | Máy mới không mốc bị hạn chế | Server đưa manifest bịa cho máy mới | Máy `FirstSeen` không thực hiện phá hủy/ghi đè tới khi có mốc từ máy tin cậy/kênh ngoài băng | `Destructive(new)` ⇒ `Anchored(new)` | Bỏ trạng thái FirstSeen: mô hình phải tìm ra máy mới phá hủy theo manifest bịa |
| E7 | Đổi epoch không lộ khóa mới cho người bị loại | Cấp khóa đua thu hồi | Khóa epoch mới chỉ tới thành viên còn lại sau điểm thu hồi; thứ tự cấp-trước-thu-hồi thuộc bound đã chốt, không phải an toàn tuyệt đối | Như G5, ghi rõ bound thay vì tuyên bố 0 | Cấp khóa mới trước thu hồi xong: mô hình phải chỉ ra cửa sổ lộ và test bound tương ứng (ca 8.4) |

## D. Fuzz cho từng định dạng trong `core/`

Nguyên tắc chung mọi định dạng: parser không panic, không cấp phát theo độ dài khai báo chưa kiểm, lỗi generic không phân biệt nguyên nhân ra ngoài, byte thừa cuối bị từ chối, phiên bản/suite lạ bị từ chối, giới hạn kích thước kiểm trước khi đọc. Corpus hạt giống từ `core/test-vectors/` (vault-crypto-v1, vault-store-v1, server-digest-v1) và vector độc lập hiện có; fuzz chạy trên bản prototype `0x8001`, kết quả không khóa định dạng G2.

| Crate/định dạng | Fuzz phải kiểm |
|---|---|
| `vault-crypto/codec.rs` (khung magic+version+suite) | Magic/version/suite lạ, cắt cụt từng vị trí, độ dài tràn/tràn số, byte thừa; không panic, từ chối generic (AC-19, AC-58) |
| `vault-crypto/grant.rs` (DVGR/DVPK) | Sửa từng trường phần đầu, chữ ký sai, khóa công khai sai độ dài, epoch/người nhận/space tráo; mở chỉ khi chữ ký + ràng buộc khớp (AC-67) |
| `vault-crypto/pairing.rs` + `transfer.rs` | Tin 1/2/3 cắt cụt/tráo thứ tự/phát lại, cam kết không khớp số mở, điều khoản sửa; phiên hỏng sạch, không nhận một phần (AC-31/32) |
| `vault-crypto/backup.rs` + `sealed.rs` + `slots.rs` | Header sao lưu sửa tham số KDF (trần bộ nhớ/vòng), slot sai mật khẩu không phân biệt được với slot bị sửa, cắt cụt; không cấp phát vượt trần (AC-26/59) |
| `vault-crypto/file.rs` + `padding.rs` | Khúc bị cắt/nối/đảo/tráo giữa tệp, độ dài khai báo lệch, đệm sai; mở thất bại toàn bộ, không trả bản rõ một phần (AC-65, AC-69) |
| `vault-crypto/manifest.rs` (DVMF/DVAN) | Số mục vượt trần, băm mục lệch, chuỗi phần đầu đứt/lùi, chữ ký sai; từ chối, không chấp nhận một phần (AC-52) |
| `vault-crypto/vault.rs` + `keys.rs` | Khóa bọc sửa byte, nhãn/mục đích tráo giữa ngữ cảnh; giải bọc thất bại generic |
| `vault-store` (catalog/keys/ring, DVKR) | Tệp catalog/keys cắt cụt/sửa, phiên bản slot tràn, bản `.copy` lệch bản chính; mở read-only hoặc từ chối, không ghi đè két tốt (AC-56) |
| `vault-dev` (UniFFI bề mặt dev) | Đầu vào qua FFI độ dài cực đoan, UTF-8 sai, gọi sai thứ tự trạng thái; lỗi generic, không panic qua biên FFI. Chỉ bản dev, không tuyên bố bản thật |
| `core/src` (session/limits) + `server-digest` | Token/định danh sai định dạng, giới hạn biên; so sánh hằng thời gian giữ nguyên, lỗi generic |

## Ghi chú phương pháp

- ProVerif hợp tính chất bí mật/agreement (P1–P6, G1–G4, E1–E5); Tamarin hợp thứ tự thời gian/hết hạn/thu hồi đua (P7, G5–G6, E6–E7). Chọn một công cụ chính, ghi lý do; không cần cả hai cho mọi tính chất.
- Mỗi lemma kèm bản mutation tương ứng chạy trong CI của mô hình: mutation phải cho tấn công, bản thật phải chứng minh được. Thiếu mutation thì lemma chưa có giá trị.
- Mô hình tượng trưng không chứng minh: mài mã theo xác suất thật, độ trễ thu hồi/bound byte (đo bằng test việc 7), an toàn nguyên thủy, rò rỉ qua metadata/độ dài. Ghi các giới hạn này cạnh kết quả, không tuyên bố quá.
