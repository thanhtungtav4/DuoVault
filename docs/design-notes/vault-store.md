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

### Danh mục đã ký là nhật ký giao dịch

Mỗi thay đổi ký một danh mục mới rồi thay tệp `catalog` bằng một lần đổi tên. Đó là điểm cam kết duy nhất.

```text
nhập:  mã hóa vào incoming → fsync → đọc lại, xác thực trọn tệp → objects
       → fsync objects → fsync incoming → catalog.copy → catalog → mốc
xóa:   catalog.copy → catalog → mốc → xóa tệp
```

| Bị ngắt ở đâu | Khi mở lại |
|---|---|
| Trước khi đổi tên `catalog` | Két như cũ; tệp dở và tệp lạ được dọn |
| Sau khi đổi tên, trước khi lưu mốc | Két mới; mốc tiến một bước |
| Giữa lúc đổi tên, không rõ kết quả | API báo `ReopenRequired`; mở lại để đọc từ đĩa, không đoán |
| Trong lúc tạo hoặc khôi phục | Chưa có `keys` thì chưa có két; làm lại hoặc làm tiếp. Báo lỗi nào khác `ReopenRequired` thì chắc chắn chưa có két |

Luật rút ra từ trật tự đó:

- `Ok` nghĩa là danh mục mới đã bền trên đĩa. App chỉ được hỏi xóa ảnh gốc khi `Ok` **và** `is_settled()`, tức là mốc cũng đã lưu.
- **Đổi tên xuyên thư mục phải `fsync` cả hai thư mục**, đích trước. Chỉ `fsync` đích thì sau mất điện tệp có thể còn cả tên cũ, và lần dọn kế tiếp xóa tên cũ kéo theo cả tệp.
- **Một thư mục có một chủ**, kể cả trong cùng tiến trình (`Lease`). Hai két mở cùng lúc sẽ ghi đè danh mục của nhau. Lần nhập đang chạy cũng giữ quyền này, vì mở lại két sẽ dọn mất tệp nó đang ghi: app khóa két thì phải hủy các lần nhập trước khi mở lại, nếu không sẽ gặp `InUse`. Khóa tệp `lock` cũng nằm trong `Lease`, nên một người ghi bị bỏ quên vẫn chặn được cả tiến trình khác, kể cả khi mọi bản sao của đĩa đã bị hủy. Khóa này là `flock` gọi qua `rustix`, không phải `File::try_lock`: thư viện chuẩn 1.90 không hỗ trợ nó trên Android, nên két không mở được ở đó. Job `core-crypto-mobile` chạy cả `std_disk` trên hai nền tảng để giữ điều này.
- **Thay đổi đã báo thất bại không được sót trong bản sao.** Bản sao được ghi trước, nên bản chính lỗi thì bản sao phải lùi lại, không lùi được thì bỏ nó. Nếu không, lúc bản chính hỏng vùng đĩa, két sẽ mở ra danh mục nhắc tới tệp đã dọn, hoặc mật khẩu đã báo là không đổi. Không làm được cả hai (đĩa hỏng hẳn) thì giữ tệp vừa nhập lại.
- Lần mở đầu `fsync` mọi thư mục cha trong cùng ổ đĩa mà app mở được, trước khi có gì bên trong: app có thể vừa tạo cả chuỗi.
- Lần ghi `keys` đầu tiên đi bản chính trước. Ghi bản sao trước thì một lần tạo báo lỗi vẫn để lại két mở được.
- Một bản không đọc được thì dùng bản kia, nhưng không dọn tệp lạ. Cả hai chưa đọc được là `Io`, không phải `Damaged`: hệ điều hành có thể chỉ đang khóa tệp.
- Mốc chậm nhất một bước. Keychain chưa ghi được thì thay đổi kế tiếp bị từ chối, vì chậm hai bước là không nối được chuỗi.
- **Chỉ dọn tệp lạ khi danh mục đọc từ bản chính và nối đúng mốc.** Với danh mục cũ, mọi ảnh mới hơn đều trông như tệp lạ; dọn lúc đó là xóa ảnh thật.
- Mất mốc thì két chỉ xem được, tới khi người dùng xác nhận (`trust_current`).
- Khóa của tệp đang nhập chỉ có trong bộ nhớ, nên lần nhập bị ngắt phải làm lại từ đầu. Đổi lại, không có khóa nào nằm trên đĩa trước khi tệp được kiểm.
- **`fsync` lỗi thì bỏ tệp và ghi lại, không thử `fsync` lại.** Hệ điều hành có thể đã bỏ phần chưa ghi mà vẫn cho đọc từ bộ nhớ đệm, nên lần sau báo thành công và đọc lại vẫn thấy đúng. Khôi phục đổi `ID.part` thành `ID.sync` **trước** khi `fsync` rồi mới đổi lại: xóa cũng lỗi, hoặc app chết lúc đó, thì tệp ấy vẫn không bao giờ được nối tiếp.
- Khe mới được mở thử ngay lúc tạo. Đổi mật khẩu báo xong thì không bản nào trên máy còn khe cũ.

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
- Chép lại `keys` cũ vào máy làm mật khẩu cũ dùng lại được: tệp này không có mốc. Ember đề nghị đưa phiên bản khe vào mốc. Việc đó chặn được trên app, nhưng **không** chặn người có cả tệp `keys` cũ lẫn mật khẩu cũ: họ mở được khóa két ở máy khác, vì đổi mật khẩu không đổi khóa két. Muốn chặn thật phải xoay khóa két (epoch mới). Quyết định gộp hai việc này ở G2.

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
