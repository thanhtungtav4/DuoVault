# Design note: lõi mã hóa két, ứng viên v1

- **Tác giả:** Claude
- **Người duyệt:** Ember và một người bảo mật (security-rules yêu cầu hai người cho `core/`)
- **Trạng thái:** Nháp. Ứng viên để thẩm định ở G2, **không phải** định dạng đã chốt
- **Liên quan:** spec §4.3, §4.3a; ADR-0006, ADR-0011; security-rules §1, §2; H6, B-S1, B5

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

- Siêu dữ liệu: `độ dài u32 | dữ liệu | byte 0` tới bội số 256, tối đa 64 KiB.
- Khe mật khẩu: `DVPS mở đầu 8 | KiB u32 | lượt u32 | làn u32 | salt 16`, rồi hộp mục đích 4. Mật khẩu chuẩn hóa NFC trước Argon2id. Trình đọc từ chối tham số dưới 19 MiB/2 lượt và trên 1 GiB/16 lượt/4 làn **trước khi** cấp phát.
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
- Trần 100.000 mục và 128 MiB, kiểm trước mọi phép mật mã. Hộp kín có trần theo mục đích: 4 KiB cho khóa, cỡ siêu dữ liệu tối đa cho mục đích 3.
- Mốc: `mở đầu 8 | phạm vi 25 | số thứ tự | policy | thành viên | băm phần đầu 32`.

## Bảo mật và riêng tư

| Server hoặc kho làm gì | Kết quả |
|---|---|
| Sửa, đổi chỗ, ghép khúc từ tệp khác | Lỗi xác thực ở khúc đó |
| Cắt cụt, nối thêm | Lỗi ngay khi mở |
| Trả tệp khác, phiên bản cũ, space khác | `ContextMismatch` |
| Tráo khe mật khẩu để dò nhiều mật khẩu mỗi lần thử | Cam kết khóa chặn |
| Tạo khóa space giả | Sai chữ ký người cấp |
| Trả danh mục cũ, rẽ nhánh, bỏ mắt xích | `RolledBack`, `Forked`, `MissingLinks` |
| Giấu một tệp | `missing_from` chỉ ra ID |

**Không chống được, lớp gọi phải lo:**

- Máy mới chưa có mốc chỉ nhận `FirstSeen`: danh mục có thể là bản cũ có chữ ký thật. Phải chặn thao tác phá hủy tới khi có mốc từ máy khác.
- Gói cấp khóa cũ vẫn có chữ ký hợp lệ. Phải so epoch và phiên bản thành viên với mốc.
- Khe mật khẩu cũ vẫn mở được bằng mật khẩu cũ. Nghi lộ thì phải xoay khóa két và khóa tệp.
- Quyền ký và đối chiếu khóa công khai do lớp gọi quyết định qua `authorize`.
- Độ dài đã đệm Padmé, số tệp, thời điểm truy cập vẫn lộ.

**Giới hạn của thư viện:** `hpke-rs` giữ một số bản sao tạm của khóa không chắc được xóa; trạng thái HMAC bên trong `hkdf` cũng vậy. Khóa KEM dựng lại từ hạt giống vì thư viện chỉ cho xuất khóa bí mật khi bật `hazmat`.

## Cần quyết ở G2

1. Có giữ lớp HKDF theo tệp không. Nó cho cam kết khóa và ràng buộc header, đổi lại là thêm một primitive so với STREAM trần.
2. X-Wing và `draft-ietf-hpke-pq` vẫn là **bản nháp IETF**. Chờ bản chính thức hay ghim bản này bằng mã thuật toán riêng.
3. Chữ ký chỉ có Ed25519. Mã 2 của danh mục để dành cho Ed25519 + ML-DSA-65.
4. Kích thước khúc và tham số Argon2id: đo trên máy thật ở G3. Giá trị `PROVISIONAL` chưa đo.
5. SHA-256 của bản mã nằm trong danh mục có đủ cho sao lưu hay cần cây băm để kiểm từng phần.
6. Danh mục ghi lại toàn bộ mục mỗi lần đổi; trần 100.000 mục. Két lớn cần đo lại hoặc chia trang.

### Nợ từ review PR 91 (Ember, 27/12)

- **F3:** trần Argon2id khi đọc (1 GiB, 16 lượt) quá cao cho máy yếu; khe bị tráo có thể làm app bị hệ điều hành tắt. Chốt trần theo số đo G3.
- **F4:** chống phát lại gói cấp khóa, danh mục và khe đang dựa vào lớp gọi. Trước khi nối app, đưa epoch và phiên bản tối thiểu vào chữ ký hàm.
- **F6:** `DVPK` chưa kiểm hệ số ML-KEM và điểm X25519 bậc nhỏ khi đọc; khóa hỏng chỉ lộ ra lúc cấp.
- **F7:** mỗi ID tệp chỉ có một mục, nên bản gốc, bản tối ưu và ảnh thu nhỏ phải mang ID riêng, hoặc đổi khóa sắp xếp.
- **F8:** CI chưa chạy lại `generate_vault_crypto_v1.py --check`; mới chạy trên máy tác giả.

## Phương án khác

- **Dùng DEK trực tiếp cho STREAM:** đơn giản hơn nhưng AES-GCM và Poly1305 không cam kết khóa.
- **Độ dài thật trong danh mục, không trong tệp:** tệp rời danh mục (khôi phục từ bản sao) sẽ không tự kiểm được mình đủ hay thiếu.
- **CBOR/Protobuf:** nhiều cách biểu diễn cho một giá trị, bất lợi khi ký và fuzz.

## Kiểm thử

- `core/test-vectors/generate_vault_crypto_v1.py` là bản cài đặt thứ hai, không gọi mã Rust, tự viết cả ML-KEM-768, X-Wing và HPKE. Hai bên phải ra cùng chuỗi byte; gói cấp khóa do Python tạo phải mở được bằng Rust. Cùng một tác giả viết cả hai, nên nó bắt lỗi cài đặt chứ **không thay** thẩm định độc lập.
- Workflow `core-crypto-mobile` chạy cùng bộ vector và mọi test trên iOS simulator (arm64) và Android emulator (API 29, x86_64). Chưa chạy trên điện thoại thật.
- `tests/parsers.rs` đưa byte ngẫu nhiên và mẫu bị sửa vào mọi trình đọc. Fuzz dài có dẫn hướng độ phủ (`cargo-fuzz`) **chưa có**.

Không AC nào được nâng trạng thái nhờ phần này: app chưa gọi nó.

## Kế hoạch chia việc

1. Fuzz có dẫn hướng độ phủ cho năm trình đọc.
2. Ghép cặp và chuyển két (Noise), gói sao lưu: chưa có trong ứng viên này.
3. Mô hình Tamarin/ProVerif cho cấp khóa và danh mục.
4. Sau G2: đổi phiên bản, đưa vào `duovault-core`, xuất qua UniFFI.
