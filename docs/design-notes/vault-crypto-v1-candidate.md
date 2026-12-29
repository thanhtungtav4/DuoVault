# Design note: lõi mã hóa két, ứng viên v1

- **Tác giả:** Claude
- **Người duyệt:** Ember và một người bảo mật (security-rules yêu cầu hai người cho `core/`)
- **Trạng thái:** Nháp. Ứng viên để thẩm định ở G2, **không phải** định dạng đã chốt
- **Liên quan:** spec §4.3, §4.3a, FR-02a, FR-13; ADR-0006, ADR-0011; security-rules §1, §2; H6, B-S1, B5

## Vấn đề

Chưa có mã hay đặc tả từng byte nào cho phần khó nhất của sản phẩm, nên G2 chưa có gì để thẩm định. Ghi chú này và crate `core/vault-crypto` đưa ra một ứng viên cụ thể, chạy được, có vector.

Crate không được crate nào khác dùng (`tests/boundary.rs` kiểm trên `Cargo.lock`), không có UniFFI, và mọi dữ liệu mang phiên bản `0x8001`. Bit cao nghĩa là bản thử: v1 thật sẽ không đọc dữ liệu này, nên không ai phải giữ tương thích với nó.

## Cây khóa

```text
mật khẩu két ──Argon2id──┐
khóa khôi phục (256 bit) ─┼─ mỗi đường bọc cùng ─ khóa két ───┐
khóa phần cứng của máy ──┘                                     ├─ bọc ─ khóa tệp (DEK) ─ nội dung
danh tính máy của người nhận ─ HPKE + chữ ký ─ khóa space(epoch) ┘  └─ khóa siêu dữ liệu ─ tên, ngày, EXIF
```

Mỗi khóa két/space mang sẵn phạm vi (loại, ID, epoch), nên API không cho bọc khóa tệp của space này bằng khóa của space khác.

## Định dạng

Số nguyên big-endian, trường cố định, không có trường tùy chọn, byte thừa là lỗi. Mọi cấu trúc bắt đầu bằng `nhận dạng 4 | phiên bản u16 | thuật toán u16`. `phạm vi` = `loại u8 (1 két, 2 space) | ID 16 | epoch u64`, với ID khác toàn 0 và epoch khác 0. Nhãn miền là chuỗi ASCII kết thúc bằng một byte 0.

### Tệp nội dung `DVFC`

| Trường header (143 byte) | Byte |
|---|---|
| Mở đầu; thuật toán 1 = AES-256-GCM, 2 = XChaCha20-Poly1305 | 8 |
| log2 kích thước khúc (16–20); dự trữ = 0 | 2 |
| Ngữ cảnh: phạm vi, ID tệp 16, phiên bản đối tượng u64, loại u8 (1 gốc, 2 tối ưu, 3 thu nhỏ) | 50 |
| Salt | 32 |
| Tiền tố nonce: 7 byte (AES) hoặc 19 byte (XChaCha), phần còn lại = 0 | 19 |
| Cam kết khóa | 32 |

- `khóa khúc 32 | cam kết 32 = HKDF-SHA256(salt, DEK, "duetvault/file/v1/key" | header không có cam kết)`.
- Bản rõ trong = `độ dài nội dung u64 | nội dung | byte 0 tới độ dài Padmé`.
- Cắt thành khúc, mã hóa bằng STREAM (`aead-stream`, `StreamBE32`). AAD mỗi khúc = `"duetvault/file/v1/chunk" | toàn bộ header`.

Khúc 0 cho biết độ dài thật, từ đó suy ra đúng một độ dài tệp. Vì vậy mở tệp là biết ngay tệp bị cắt hay nối thêm mà chỉ đọc khúc đầu. Hỏng ở giữa được phát hiện khi đọc tới khúc đó, hoặc bằng `verify_all`.

### Hộp kín `DVSB` (khóa được bọc, siêu dữ liệu)

`mở đầu 8 | mục đích u8 | phạm vi 25 | chủ thể 16 | phiên bản u64 | salt 32 | nonce 24 | cam kết 32 | XChaCha20-Poly1305`

- `khóa hộp 32 | cam kết 32 = HKDF-SHA256(salt, khóa bọc, "duetvault/sealed/v1/key" | header không có cam kết | u64 độ dài ràng buộc | ràng buộc)`. AAD = `"duetvault/sealed/v1/box" | header`.

| Mục đích | Chủ thể | Phiên bản | Ràng buộc |
|---|---|---|---|
| 1 khóa tệp, 3 siêu dữ liệu | ID tệp | phiên bản đối tượng | loại nội dung |
| 2 khóa siêu dữ liệu | ID két/space | epoch | rỗng |
| 4 khe mật khẩu | ID két | phiên bản khe | header `DVPS` |
| 5 khe khôi phục | ID két | phiên bản khóa khôi phục | rỗng |
| 6 khe thiết bị | ID thiết bị | epoch | rỗng |
| 7 danh tính thiết bị | ID thiết bị | 1 | rỗng |
| 8 gói chuyển két | ID phiên chuyển | số thứ tự danh mục | điều khoản `DVTT` |
| 9 phiên nhận lưu trên máy mới | ID phiên chuyển | 1 | rỗng |
| 10 bản sao lưu | ID két | phiên bản sao lưu | mọi byte đứng trước hộp |

- Siêu dữ liệu: `độ dài u32 | dữ liệu | byte 0` tới bội số 256, tối đa 64 KiB.
- Khe mật khẩu: `DVPS mở đầu 8 | KiB u32 | lượt u32 | làn u32 | salt 16`, rồi hộp mục đích 4. Mật khẩu chuẩn hóa NFC trước Argon2id. Trình đọc từ chối tham số dưới 19 MiB/2 lượt và trên 256 MiB/4 lượt/4 làn **trước khi** cấp phát.
- Khóa khôi phục hiển thị: Crockford Base32 của `khóa 32 | 3 byte đầu SHA-256("duetvault/recovery-key/v1/checksum" | khóa)`, 14 nhóm 4 ký tự.
- Danh tính: `hạt giống Ed25519 32 | hạt giống KEM 32 | khóa công khai KEM 1216`.

### Khóa công khai `DVPK` và gói cấp khóa `DVGR`

- `DVPK`: `mở đầu 8 | ID thiết bị 16 | Ed25519 32 | X-Wing 1216`. Mã đối chiếu = `SHA-256("duetvault/device/v1/fingerprint" | DVPK)`.
- `DVGR`: `mở đầu 8 | phạm vi 25 | phiên bản thành viên u64 | máy cấp 16 | máy nhận 16 | mã đối chiếu máy nhận 32 | enc 1120 | bản mã 48 | Ed25519 64`.
- HPKE Base, KEM X-Wing `0x647a`, HKDF-SHA256, ChaCha20-Poly1305, `info = "duetvault/grant/v1/hpke" | header`. Chữ ký phủ `"duetvault/grant/v1/sign" | mọi thứ đứng trước`.

HPKE Base không chứng thực người gửi. Không có chữ ký thì server tự gửi được một khóa space của nó và đọc mọi thứ thành viên tải lên sau đó.

### Danh mục `DVMF` và mốc `DVAN`

- Phần đầu: `mở đầu 8 | phạm vi 25 | số thứ tự u64 | policy u64 | thành viên u64 | thời điểm u64 | băm phần đầu trước 32 | máy ký 16 | số mục u32 | băm các mục 32`, rồi chữ ký 64, rồi các mục xếp tăng theo ID tệp.
- Mục: `ngữ cảnh 50 | độ dài bản mã u64 | SHA-256 bản mã 32 | khóa tệp đã bọc | độ dài u32 | siêu dữ liệu kín`.
- Nhãn: `"duetvault/manifest/v1/"` + `sign`, `head`, `entries`.
- Trần 100.000 mục và 128 MiB, kiểm trước mọi phép mật mã. Hộp kín có trần theo mục đích: 4 KiB cho khóa, cỡ siêu dữ liệu tối đa cho mục đích 3, cỡ danh mục tối đa cộng 4 KiB cho mục đích 8 và 10.
- Mốc: `mở đầu 8 | phạm vi 25 | số thứ tự | policy | thành viên | băm phần đầu 32`.

### Ghép cặp hai máy (FR-02a)

```text
máy mới                                       máy cũ
hiện QR ─────────────── màn hình ───────────▶ quét
lời mời DVPO ────────── qua server ─────────▶ kiểm mã băm trong QR, chữ ký, hạn (tới 30 phút theo giờ máy này, xem Bảo mật)
        ◀────────────── DVP1 ──────────────── X-Wing tới khóa dùng một lần, Noise e
Noise e, ee ─────────── DVP2 ───────────────▶
              hai màn hình hiện cùng một mã 8 chữ số, người dùng so
        ◀────────────── DVP3 ──────────────── khóa chuyển, điều khoản, chữ ký máy cũ
```

- `DVPO`: `mở đầu 8 | ID phiên 16 | hết hạn u64 | cam kết 32 | DVPK máy mới | X-Wing dùng một lần 1216 | Ed25519 64`. Cam kết = `SHA-256("commit" | số ngẫu nhiên 32)`; số đó chỉ mở ra ở DVP2. Mã băm lời mời = `SHA-256("offer-hash" | DVPO)`.
- QR `DVQR` (88 byte): `mở đầu 8 | ID phiên 16 | mã băm lời mời 32 | bí mật ngẫu nhiên 32`.
- `DVP1`: `mở đầu 8 | enc 1120 | tin Noise 48`. `DVP2`: `mở đầu 8 | tin Noise 80`, nội dung là số đã cam kết; máy cũ kiểm lại cam kết.
- Noise = `Noise_NNpsk0_25519_ChaChaPoly_SHA256`, máy cũ là bên khởi tạo. `bí mật KEM = HPKE Export(info = "kem" | mã băm lời mời, ngữ cảnh rỗng, 32)`. `PSK = HKDF-SHA256(salt = bí mật QR, ikm = bí mật KEM, "psk" | mã băm lời mời | enc)`. Prologue = `"prologue" | mã băm lời mời | enc`.
- Mã đối chiếu = 8 byte đầu của `SHA-256("code" | mã băm lời mời | DVP1 | số đã cam kết)`, lấy dư cho 10^8.
- **Vì sao phải cam kết trước.** Bản đầu tính mã từ mã băm bắt tay. Kẻ đứng giữa tráo QR của máy mới bằng QR của nó sẽ có hai phiên; nó chạy xong phiên với máy mới, biết mã đang hiện, rồi thử khoảng 10^8 khóa tạm trong DVP2 cho tới khi máy cũ hiện đúng mã đó. Nay phía hiện QR bị buộc vào số của nó trước khi thấy DVP1, còn phía quét gửi DVP1 khi chưa biết số. Mỗi lần người dùng quét, kẻ gian trúng với xác suất 10^-8 (Ember, review PR 92, lỗi H1).
- Hạn trong lời mời được mỗi máy kiểm bằng giờ của chính nó ở từng bước bắt tay, tới lúc máy cũ gửi `DVP3` và máy mới xác nhận xong. Từ đó về sau (mở gói chuyển, nhận tệp) crate không kiểm hạn nữa. Hai máy từ chối nhau khi khóa bên kia không nằm trong danh sách thiết bị đã xác minh do lớp gọi đưa vào.
- `DVP3`: `mở đầu 8 | tin Noise của (khóa chuyển 32 | DVTT | DVPK máy cũ | Ed25519 64)`. Chữ ký phủ `"source" | mã băm bắt tay | phần đứng trước`.
- Mọi nhãn trên có tiền tố `duetvault/pairing/v1/`; chữ ký lời mời dùng nhãn `offer`.

### Chuyển két và biên nhận

- Điều khoản `DVTT`: `mở đầu 8 | ID phiên 16 | mã băm bắt tay 32 | mã đối chiếu máy nhận 32 | DVAN | số tệp u32 | tổng byte bản mã u64`.
- Gói: hộp mục đích 8, khóa = khóa chuyển, bản rõ = `khóa két 32 | khóa siêu dữ liệu đã bọc | DVPK máy ký danh mục | DVMF`.
- Biên nhận `DVRC`: `mở đầu 8 | SHA-256("duetvault/transfer/v1/terms" | DVTT) | Ed25519 64`, nhãn ký `duetvault/transfer/v1/receipt`. Chỉ tạo được khi mọi tệp đã khớp danh mục.
- Tệp gửi nguyên bản mã. Nối lại sau khi ngắt: kiểm lại tệp đã có trên máy, không tin cờ "đã nhận".

### Bản sao lưu `DVBK` (FR-13)

`mở đầu 8 | phạm vi 25 | phiên bản sao lưu u64 | thời điểm u64 | phiên bản khe mật khẩu u64 | phiên bản khóa khôi phục u64 | khe mật khẩu | khe khôi phục | hộp mục đích 10`

Hộp dùng khóa két, bản rõ = `khóa siêu dữ liệu đã bọc | DVPK máy ký danh mục | DVMF`. Ghi phần này sau cùng, nên bản dở dang không có phần đầu.

## Bảo mật và riêng tư

| Server hoặc kho làm gì | Kết quả |
|---|---|
| Sửa, đổi chỗ, ghép khúc từ tệp khác | Lỗi xác thực ở khúc đó |
| Cắt cụt, nối thêm | Lỗi ngay khi mở |
| Trả tệp khác, phiên bản cũ, space khác | `ContextMismatch` |
| Tráo khe mật khẩu để dò nhiều mật khẩu mỗi lần thử | Cam kết khóa chặn |
| Tạo khóa space giả | Sai chữ ký người cấp |
| Trả danh mục cũ, rẽ nhánh, bỏ mắt xích | `RolledBack`, `Forked`, `MissingLinks` |
| Giấu một tệp | `missing_from` chỉ ra ID; chuyển két và khôi phục báo `Incomplete` |
| Tráo lời mời ghép cặp, đứng giữa hai máy | Sai mã băm trong QR hoặc sai PSK |
| Ghi lại phiên ghép cặp, sau này có máy tính lượng tử | Còn X-Wing và bí mật QR |
| Tráo QR, đứng giữa hai phiên và dò mã đối chiếu | Mỗi lần quét chỉ đoán được một lần, trúng 10^-8 |
| Máy lạ hiện QR với khóa của máy đã xác minh | Sai chữ ký lời mời |
| Cấp lại ID phiên cũ, trả gói, tệp hoặc biên nhận của phiên khác | Lỗi xác thực hoặc `ContextMismatch` |
| Ghép khe mật khẩu cũ vào bản sao lưu mới | Lỗi xác thực |

**Không chống được, lớp gọi phải lo:**

- Máy mới chưa có mốc chỉ nhận `FirstSeen`: danh mục có thể là bản cũ có chữ ký thật. Phải chặn thao tác phá hủy tới khi có mốc từ máy khác.
- Gói cấp khóa cũ vẫn có chữ ký hợp lệ. Phải so epoch và phiên bản thành viên với mốc.
- Khe mật khẩu cũ vẫn mở được bằng mật khẩu cũ. Nghi lộ thì phải xoay khóa két và khóa tệp.
- Quyền ký và đối chiếu khóa công khai do lớp gọi quyết định qua `authorize`.
- **Ảnh chụp lén QR.** Người có ảnh đóng vai máy cũ được và đẩy sang một két lạ. Chỉ mã đối chiếu và danh sách thiết bị của tài khoản chặn việc đó, nên màn hình phải bắt người dùng so mã, không cho bỏ qua.
- Hạn 15 phút dựa vào giờ máy. Máy cũ nhận lời mời còn hạn tới 30 phút, để hai đồng hồ lệch nhau tối đa 15 phút vẫn ghép được; nghĩa là theo giờ máy cũ, một lời mời có thể sống tới 30 phút. Server phải giữ hạn riêng và hủy phiên sau lần dùng đầu.
- Máy cũ phải xác thực lại người dùng trước khi gửi. Danh sách thiết bị đưa vào `send` và `confirm` phải là danh sách đã xác minh: server mà tự thêm được máy vào đó thì bước này vô nghĩa.
- Biên nhận không cho phép xóa két cũ. Việc đó chờ promote và cửa sổ hủy.
- Kho sao lưu đưa lại bản cũ: chỉ phát hiện được khi app biết phiên bản mới nhất. Luôn hiện thời điểm sao lưu.
- Bản sao lưu cho dò mật khẩu ngoại tuyến, chỉ Argon2id cản. Đổi mật khẩu thì tạo phần đầu mới rồi xóa mọi phần đầu cũ, kể cả bản ghim.
- Tạo bản sao lưu không kiểm được khe mật khẩu có mở được không, vì lúc đó không có mật khẩu. App phải mở thử khi tạo khe.
- Relay thấy ID két và ID tệp trong header `DVFC`, cùng độ dài từng tệp.
- Độ dài đã đệm Padmé, số tệp, thời điểm truy cập vẫn lộ.

**Giới hạn của thư viện:** `snow` không xóa khóa phiên khỏi bộ nhớ khi xong. `hpke-rs` giữ một số bản sao tạm của khóa không chắc được xóa; trạng thái HMAC bên trong `hkdf` cũng vậy. Khóa KEM dựng lại từ hạt giống vì thư viện chỉ cho xuất khóa bí mật khi bật `hazmat`.

## Cần quyết ở G2

1. Có giữ lớp HKDF theo tệp không. Nó cho cam kết khóa và ràng buộc header, đổi lại là thêm một primitive so với STREAM trần.
2. X-Wing và `draft-ietf-hpke-pq` vẫn là **bản nháp IETF**. Chờ bản chính thức hay ghim bản này bằng mã thuật toán riêng.
3. Chữ ký chỉ có Ed25519. Mã 2 của danh mục để dành cho Ed25519 + ML-DSA-65.
4. Kích thước khúc và tham số Argon2id: đo trên máy thật ở G3. Giá trị `PROVISIONAL` chưa đo.
5. SHA-256 của bản mã nằm trong danh mục có đủ cho sao lưu hay cần cây băm để kiểm từng phần.
6. Danh mục ghi lại toàn bộ mục mỗi lần đổi; trần 100.000 mục. Két lớn cần đo lại hoặc chia trang.
7. NNpsk0 kèm KEM trộn vào PSK, hay một biến thể Noise có KEM sẵn khi `snow` hỗ trợ ổn định.
8. Mã đối chiếu 8 chữ số (một phần 10^8 cho mỗi lần thử) có đủ, hay dùng nhóm từ tiếng Việt dễ đọc hơn.

### Nợ từ review PR 91 (Ember, 27/12)

- **F3:** đã hạ trần Argon2id khi đọc từ 1 GiB/16 lượt xuống 256 MiB/4 lượt. Vẫn là số tạm: chốt trần và tham số theo số đo trên máy yếu nhất ở G3.
- **F4:** ứng viên việc 11 yêu cầu Scope/epoch đúng và mốc membership dương tối thiểu cho `accept_grant`, đồng thời manifest không được thấp hơn epoch floor do caller cung cấp, kể cả FirstSeen. Nguồn snapshot/neo đáng tin, đối chiếu membership hiện hành, replay của khe và wiring app vẫn là nợ; không coi đã có authority thực. Không đổi wire. Xem [kiểm chứng việc 11](g2-candidate-verification.md).
- **F6:** đã sửa. `DVPK` được đóng gói thử một lần khi đọc, nên hệ số ML-KEM ngoài khoảng và điểm X25519 bậc nhỏ bị thư viện từ chối ngay. Phép thử không chứng minh bên kia giữ khóa bí mật; việc đó thuộc bước đối chiếu khóa.
- **F7:** mỗi ID tệp chỉ có một mục, nên bản gốc, bản tối ưu và ảnh thu nhỏ phải mang ID riêng, hoặc đổi khóa sắp xếp.
- **F8:** đã thêm vào job Rust của CI, gói Python ghim theo mã băm (ADR-0019).

### Nợ từ review PR 92 (Ember, 27/12)

Đã sửa: dò mã đối chiếu (H1), hạn chỉ kiểm ở bước đầu, lời mời tự ghi hạn xa tùy ý, danh sách thiết bị chỉ là lời dặn, ID phiên trùng cho phát lại điều khoản và biên nhận, đóng gói danh mục khác mốc, phần đầu sao lưu không có trần. Còn lại:

- `send` và `confirm` tin rằng người dùng đã so mã; thư viện chỉ ép danh sách thiết bị và hạn. Muốn API tự ép thì phải bắt gõ mã từ máy kia; đó là quyết định trải nghiệm của Smith.
- Biên nhận chứng minh tệp đã kiểm, không chứng minh tệp đã nằm bền trên đĩa. Kho két trên máy phải `fsync` rồi mới kiểm.
- Kẻ đứng giữa không dò được mã, nhưng có thể bỏ ngang rồi thử lại, mỗi lần trúng 1/10⁸. Thư viện không đếm số lần: app và server phải giới hạn lượt ghép cặp và báo cho người dùng khi mã không khớp.
- Biên nhận không có hạn riêng. Máy cũ phải so với điều khoản tự giữ và server phải đóng phiên theo hạn.
- `backup::create` không mở thử được khe mật khẩu và khe khôi phục, vì lúc đó không có bí mật. App phải mở thử khi tạo khe.
- `Backup` vẫn chạy Argon2id trước khi biết hộp có đúng không: khóa két nằm sau khe. Đã chặn theo độ dài; trần tham số là F3.

## Phương án khác

- **Bọc thêm một lớp cho từng tệp khi chuyển:** giấu được ID với relay, nhưng đệm Padmé lần hai có thể thêm tới 12%, vượt trần 5% + 16 MiB của FR-02a.
- **Noise KK hoặc XX với khóa tĩnh:** phải có thêm khóa X25519 cho mỗi máy. Ở đây chữ ký Ed25519 trên mã băm bắt tay làm cùng việc.
- **Dùng DEK trực tiếp cho STREAM:** đơn giản hơn nhưng AES-GCM và Poly1305 không cam kết khóa.
- **Độ dài thật trong danh mục, không trong tệp:** tệp rời danh mục (khôi phục từ bản sao) sẽ không tự kiểm được mình đủ hay thiếu.
- **CBOR/Protobuf:** nhiều cách biểu diễn cho một giá trị, bất lợi khi ký và fuzz.

## Kiểm thử

- `core/test-vectors/generate_vault_crypto_v1.py` là bản cài đặt thứ hai, không gọi mã Rust, tự viết cả ML-KEM-768, X-Wing, HPKE và Noise. Hai bên phải ra cùng chuỗi byte; gói cấp khóa, gói chuyển két và bản sao lưu do Python tạo phải mở được bằng Rust. Cùng một tác giả viết cả hai, nên nó bắt lỗi cài đặt chứ **không thay** thẩm định độc lập. Để giảm rủi ro đó, `external-primitives.json` chạy vector công bố của AES-256-GCM, XChaCha20-Poly1305, HKDF, Argon2id và Ed25519 trên đúng thư viện của lõi, còn bộ sinh kiểm X-Wing với vector của bản nháp IETF trước khi chạy. HPKE, Noise và STREAM chưa có vector ngoài.
- Workflow `core-crypto-mobile` chạy cùng bộ vector và mọi test trên iOS simulator (arm64) và Android emulator (API 29, x86_64). Chưa chạy trên điện thoại thật.
- `tests/parsers.rs` đưa byte ngẫu nhiên và mẫu bị sửa vào trình đọc. Việc 11 mở rộng ca seed cố định và parser nội bộ, đồng thời chạy thử mô hình với kết quả INCOMPLETE: xem [kiểm chứng ứng viên G2](g2-candidate-verification.md). Fuzz có dẫn hướng độ phủ chạy tay bằng `tools/core/fuzz.sh` (ADR-0017), không nằm trong CI.

Không AC nào được nâng trạng thái nhờ phần này: app chưa gọi nó.

## Kế hoạch chia việc

1. Fuzz có dẫn hướng độ phủ cho mọi trình đọc.
2. Mô hình Tamarin/ProVerif cho ghép cặp, cấp khóa và danh mục.
3. Sau G2: đổi phiên bản, đưa vào `duovault-core`, xuất qua UniFFI.
