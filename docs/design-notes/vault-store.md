# Design note: kho két trên máy, ứng viên

- **Tác giả:** Claude
- **Người duyệt:** Dot (review chéo), Ember (bảo mật); `core/` cần hai người
- **Trạng thái:** Nháp. Prototype tới G2, chỉ dữ liệu giả; mới nối vào [két thử](dev-vault.md) trên simulator
- **Liên quan:** spec FR-02a, FR-03, FR-13, §12.1, §13; AC-01, AC-19, AC-25, AC-26, AC-56; [vault-crypto](vault-crypto-v1-candidate.md)

## Vấn đề

`vault-crypto` biết mã hóa nhưng không biết đĩa. Phần dễ làm mất ảnh của người dùng nằm ở giữa hai thứ đó: app bị tắt khi đang nhập, hết pin giữa lúc đổi mật khẩu, đầy bộ nhớ, đĩa hỏng một vùng, hoặc ai đó chép lại thư mục két của tuần trước.

Crate `core/vault-store` làm phần này. Nó không thêm thư viện ngoài nào vào `Cargo.lock`, và chỉ két thử được phụ thuộc vào nó (`tests/boundary.rs`).

## Đề xuất

### Trên đĩa

```text
lock                 khóa thư mục, một tiến trình mỗi lúc
keys, keys.copy      khe mật khẩu, khôi phục, phần cứng; khóa siêu dữ liệu đã bọc
catalog, catalog.copy  danh mục DVMF đã ký, nguyên byte
objects/<ID>         tệp DVFC đã kiểm
incoming/<ID>.part   tệp đang ghi
incoming/<ID>.sync   tệp khôi phục đang fsync, không bao giờ nối tiếp
```

Mốc chống quay lui nằm **ngoài** thư mục này, ở Keychain hoặc Keystore, qua trait `AnchorStore`.

`keys` là định dạng mới `DVKR`: `mở đầu 8 | ID két 16 | epoch u64 | khóa siêu dữ liệu đã bọc | khe thiết bị | khe mật khẩu | khe khôi phục | SHA-256 32`, khe = `phiên bản u64 | độ dài u32 | hộp kín`. Mã băm chỉ để phân biệt đĩa hỏng với sai mật khẩu. Chống sửa là việc của từng hộp kín: ID két và epoch nằm trong dữ liệu liên kết của mọi hộp, phiên bản khe thì chỉ ở khe mật khẩu và khe khôi phục.

### Cam kết qua mốc tin cậy DVTR (đề xuất ADR-0020)

Mốc ngoài thư mục giữ chính xác danh mục đã ký, mã băm toàn bộ ring và số đời
ring. Bản pending giữ thêm đúng một trạng thái kế tiếp hợp lệ; CAS nguyên tử
toàn byte là quyền cam kết, không phải tên tệp. Mốc cũ, sai định dạng hoặc mất
không tự tạo quyền mới, chỉ mở xem.

```text
nhập: mã hóa vào incoming → fsync → đọc lại/xác thực → objects
      → fsync hai thư mục → DVTR pending → hai bản catalog → DVTR committed
xóa:  DVTR pending → hai bản catalog → DVTR committed → xóa tệp
đổi khe: DVTR pending → hai bản keys → DVTR committed
xoay: ghi namespace epoch+1, fsync, xác thực toàn bộ → DVTR pending
      → kiểm/chọn thế hệ mới, bền hóa cả cặp → DVTR committed → dọn epoch cũ
```

| Bị ngắt ở đâu | Khi mở lại |
|---|---|
| Trước mốc pending | Chọn chính xác trạng thái cũ; chỉ dọn khi có mốc đã xác định |
| Sau pending nhưng trước committed | Chọn đúng cặp ring/catalog trong mốc; nếu đổi epoch, chỉ chọn next khi toàn bộ inventory mới khớp và xác thực |
| Trong lúc CAS, kết quả chưa rõ | Đọc lại bản ghi có thẩm quyền; không xóa nếu chưa xác định được |
| Sau committed | Chỉ chọn trạng thái đã cam kết; tệp hỏng sau đó không cấp lại quyền dùng khe hoặc epoch cũ |
| Mốc mất/hỏng/legacy | Xem, không ghi hoặc dọn; cần đối chiếu head hash độc lập được xác thực |

- `Ok` và `is_settled()` mới cho phép app hỏi xóa ảnh gốc. Hết chỗ trong lúc ghi cặp sau pending có thể trả `ReopenRequired`: mở lại để phân biệt trạng thái cũ/mới, không báo đã thành công hoặc chắc chắn thất bại.
- Hai bản phải được fsync bền trước CAS cuối. Rename xuyên thư mục vẫn fsync đích rồi nguồn. Một thư mục chỉ có một chủ (Lease, flock); không mở lại khi lần nhập còn sống.
- Khi reopen, kiểm từng object theo digest trên đúng byte đã xác thực AEAD, size và metadata. `Report` phân biệt mất, hỏng và chưa đọc được; không mất quyền sửa/xóa các entry khác, không làm `is_settled` sai chỉ vì hỏng một ảnh. Chi phí mở là đọc toàn bộ ciphertext (O(tổng byte), chưa đo trên thiết bị thật); không đọc lại ảnh cũ khi commit thường. Sau lần mở, mỗi lần xem vẫn tự xác thực. Đây là quyết định ứng viên cần đo ngân sách mở két lớn, có thể chuyển kiểm nền theo thiết kế sau review.
- Xoay và establish/restore phải kiểm toàn bộ inventory trước prepare; xoay pending new kiểm lại trước chọn/commit. Nếu pending new không đủ và chứng minh được lỗi dữ liệu, chọn current; lỗi đọc tạm không chứng minh được thiếu.
- Sau mốc committed, hỏng ảnh không hồi sinh khóa cũ. Dọn namespace khác chỉ sau recheck exact mốc và cặp bền; không tuyên bố xóa vật lý. Tệp Incoming dở được dọn lúc reopen settled; chưa settled thì giữ cho lần reopen sau.
- Store thật cần CAS nguyên tử, bền của nền tảng; adapter két thử chỉ mutex cùng tiến trình + lease thư mục, không chứng minh cross-process Keychain/Keystore.
- Bản rõ không xuống đĩa; khóa tệp nhập chỉ ở RAM. Sau sync tệp lỗi không thử fsync lại; bỏ và ghi lại. Restore dùng tên discard bền để không nối tiếp tệp không chắc chắn.

### Chỗ trống

Kiểm trước cho cả tệp, tính cả những lần nhập khác đang chạy, rồi kiểm lại sau mỗi 8 MiB. Luôn chừa 16 MiB cộng một danh mục. Con số chỗ trống do app đưa vào: iOS có thể tự dọn chỗ cho app nên số của hệ tệp không đúng. Đĩa đầy hẳn vẫn mở được két để xem.

### Khôi phục

`Restore` nhận bản mã theo từng đoạn, nối tiếp được sau khi app tắt, và kiểm lại từng tệp có sẵn thay vì tin cờ "đã nhận". `keys` được ghi sau cùng nên không có trạng thái khôi phục một phần mà trông như đủ. Mỗi tệp chỉ có một người ghi, và danh mục được đối chiếu là đúng chuỗi byte đã ký sẽ nằm trên đĩa: phải bằng trọn danh mục lúc bắt đầu, cùng epoch với khóa két, và hai khóa sẽ được ghi phải mở được khóa và siêu dữ liệu của mọi tệp. Tệp không được băm lại lần nữa ở `finish`: từ lúc kiểm tới lúc đó thư mục chỉ có một chủ và không còn ai ghi.

**Biên nhận chỉ được gửi khi `finish` trả `Ok` và `is_settled()`.** `Ok` mà chưa ghi được bản sao của `keys` nghĩa là máy mới chỉ có một bản khóa; máy cũ phải giữ két tới khi `retry_pending` xong. Dùng chung cho gói chuyển máy và bản sao lưu.

## Bảo mật và riêng tư

- Bản rõ không chạm đĩa, kể cả tệp tạm; có bài kiểm quét mọi byte từng được ghi.
- Lỗi không mang đường dẫn, tên tệp hay ID.
- Người có quyền đọc thư mục thấy: số tệp, độ dài đã đệm, thời điểm sửa, ID két và ID tệp.
- Xóa tệp không hứa byte cũ biến mất khỏi chip nhớ. Khóa tệp mất cùng mục danh mục, nhưng danh mục cũ có thể còn trên chip và khóa két vẫn mở được nó.
- Mốc DVTR khóa đúng byte ring trước suy khóa, chặn app chọn ring cũ. Đổi khe không đổi VMK; người giữ bản sao cũ và mật khẩu cũ vẫn có thể mở bản sao. Xoay epoch tạo VMK, metadata key, DEK và ID mới; các bản sao cũ vẫn phải thay theo chính sách của app.

**App phải lo:** đặt thư mục ở nơi không bị iCloud hoặc Google sao lưu, bật bảo vệ dữ liệu của nền tảng, trả đúng khóa thiết bị của tài khoản, và ký lại danh mục (`adopt`) sau khi chuyển máy, trước khi gỡ máy cũ.

## Phương án khác

- **SQLite + SQLCipher** (kế hoạch §3): có nhật ký sẵn, sửa từng dòng, nhưng thêm một thư viện C với mật mã riêng, và vẫn phải giữ danh mục đã ký cho sao lưu và chuyển máy. Như vậy có hai nguồn sự thật phải khớp nhau. Kho này chỉ có một.
- **Đổi lại**, mỗi thay đổi ghi lại cả danh mục, hai lần. Két vài nghìn ảnh thì cỡ vài MB; két 100.000 ảnh cần đo trên máy thật rồi mới biết có phải chia trang hay thêm nhật ký nối đuôi. Đây là điều kiện để xem lại lựa chọn này.

Ghi chú này **không** sửa kế hoạch. Chọn hẳn thì cần ADR.

## Kiểm thử

`tests/support` mô phỏng một đĩa tách "đã ghi" khỏi "đã bền": nội dung chưa `fsync` và tên chưa `fsync` thư mục có thể mất hết, còn hết, hoặc còn một phần bất kỳ. Đổi tên xuyên thư mục là hai thay đổi rời nhau, và một inode còn hai tên thì xóa một tên là mất dữ liệu. `tests/power_loss.rs` cắt điện, báo lỗi giả, "làm xong mà báo lỗi" và làm đầy đĩa ở **từng** thao tác của nhập, xóa, đổi tên, đổi mật khẩu, tạo két; `tests/restore.rs` làm vậy với khôi phục. Sau mỗi lần, két phải đúng trạng thái trước hoặc sau, và dùng tiếp được.

`tests/std_disk.rs` chạy trên hệ tệp thật và giết tiến trình bằng `SIGKILL` nhiều lần.

**Chưa chứng minh:** mới chạy trên simulator iOS và emulator Android, chưa trên máy thật, chưa cắt điện máy thật, chưa đo tốc độ. Không AC nào được nâng vì ghi chú này.

## Còn nợ

1. Nâng cấp cấu trúc dữ liệu có sao lưu trước và quay lại được (§12.1). `DVKR` mới có số phiên bản, chưa có đường nâng cấp.
2. Đĩa đầy hẳn thì không xóa được tệp, vì phải ghi danh mục trước. Có thể giữ sẵn một tệp dự phòng để giải phóng lúc đó.
3. Việc 11 đã đo ký/mở catalog 10.000/100.000 mục giả trong bộ nhớ host (debug); chưa đo store hoặc máy thật. Con số margin 16 MiB và 8 MiB chưa đo. Xem [kiểm chứng việc 11](g2-candidate-verification.md).
4. Đọc lại sau `fsync` có thể lấy từ bộ nhớ đệm của hệ điều hành, nên không chứng minh chip nhớ giữ đúng.
5. `fsync` **thư mục** lỗi rồi thử lại được coi là thành công. Chưa rõ hệ tệp của iOS và Android có giữ lời ở ca này không; cần kiểm trên máy thật.
6. Ứng viên việc 11 đã đưa `fsync` thư mục ngay sau đổi `ID.part` thành `ID.sync`, trước `fsync` tệp. Test mô hình `a_failed_file_sync_has_a_durable_discard_marker` kiểm tên discard còn bền khi fsync tệp và cleanup lỗi; thiết bị thật/mất điện vật lý chưa chứng minh. Xem [kiểm chứng việc 11](g2-candidate-verification.md).
7. CI chưa chạy lại `generate_vault_store_v1.py --check` (cần thư viện `cryptography` của Python), cùng khoản nợ F8 của `vault-crypto`.
8. Luồng xóa ảnh gốc của iOS, Android; cầu nối cho bản thật (két thử mới có bản dùng trên simulator).
