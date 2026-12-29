# Design note: két thử trên simulator và emulator

- **Tác giả:** Claude
- **Người duyệt:** Dot (review chéo), Ember (bảo mật); `core/` cần hai người
- **Trạng thái:** Nháp. Prototype tới G2, chỉ dữ liệu giả
- **Liên quan:** spec FR-02, FR-03, FR-09, §13; [vault-store](vault-store.md), [vault-crypto](vault-crypto-v1-candidate.md)

## Vấn đề

Lõi mã hóa và kho két đã chạy trong bộ kiểm thử, nhưng chưa ai bấm vào được. Cần luồng **tạo két → thêm ảnh → khóa → mở lại → xem** trên app để thấy sớm chỗ vướng của cầu nối, Keychain và bộ nhớ, trong khi định dạng vẫn chưa được duyệt.

## Đề xuất

Crate riêng `core/vault-dev` xuất một đối tượng `DevVault` qua UniFFI. App iOS gọi nó ở `Features/DevVault`, mở từ nút "Két thử có mã hóa" ở cổng khóa. App Android gọi cùng đối tượng đó qua JNA ([ADR-0015](../adr/0015-uniffi-kotlin-jna.md)) ở `feature/devvault`.

### Không lọt vào bản phát hành

Có bốn lớp, lớp nào cũng tự chặn được:

1. `duovault-core` không phụ thuộc crate này; `tests/boundary.rs` kiểm trên `Cargo.lock`.
2. Mã Swift nằm trong `#if DEBUG && targetEnvironment(simulator)`, nên máy thật chạy bản Debug cũng không có.
3. `ios/project.yml` chỉ liên kết thư viện cho Debug trên simulator, và loại các tệp này khỏi Release.
4. `check_release_artifact.py` tìm dấu vết của két thử, `vault-crypto` và `vault-store` trong bản Release đã dựng.

Android có các lớp tương ứng: mã nằm ở `src/devVault` và chỉ được thêm vào **Debug** khi có `-PduetvaultDevVault=true`, không bật thì `src/devVaultOff` thế chỗ; nút chỉ hiện trên emulator; bước 4 kiểm cả APK, gồm dấu vết của JNA. `android-runtime.yml` dựng Release với chính cờ đó đang bật rồi kiểm APK.

### Khóa luôn thắng

Dẫn xuất khóa từ mật khẩu mất hàng chục mili giây trở lên, nhập ảnh có thể mất vài giây. App vào nền giữa lúc đó thì két phải khóa và không được tự mở lại. `lock()` tăng một số đếm rồi bỏ két; mỗi lệnh mang theo số lấy trên luồng giao diện **trước khi** rời nó, nên lệnh tới lõi sau khi đã khóa bị từ chối kể cả khi két đã được mở lại. Việc đang chạy so lại số đó trước khi cài khóa, giữa các khúc và lúc đưa ảnh vào danh mục. Lệch thì trả `Locked`. `lock()` **không đợi ai**, vì nó chạy trên luồng giao diện lúc app phải che ảnh ngay: bước ngắn đang ghi danh mục (đưa ảnh vào, xóa) chạy nốt, vẫn thành công, rồi chính nó bỏ két; mở lại két phải đợi bước đó. Màn hình cũng có số đếm riêng để kết quả đến muộn không hiện lên.

Vì vậy khóa két còn trong bộ nhớ tới khi bước ngắn đó xong. Hệ điều hành treo app đúng lúc ấy thì khóa nằm lại tới khi app chạy tiếp hoặc bị tắt; bản thật nên xin thêm thời gian chạy nền.

### Keychain

Ba mục, chỉ ở máy này, chỉ đọc được khi máy mở khóa, không đồng bộ iCloud: khóa bọc của thiết bị, khóa ký đã bọc, mốc chống quay lui. Khóa thiết bị được ghi rồi **đọc lại** trước khi tạo két, vì két ký bằng khóa chưa lưu được thì lần sau không mở được nữa. Đã có két, hoặc mất cả hai tệp khóa mà còn ảnh, thì `create` không đụng tới các mục này. Khóa tệp của thư mục được giữ từ lúc kiểm "chưa có két" tới lúc tạo xong, nên hai bên cùng tạo không ghi đè khóa của nhau.

"Không đọc được lúc này" và "chưa từng có" là hai câu trả lời khác nhau. Nhầm cái đầu thành cái sau sẽ khiến két báo mất mốc.

### Android Keystore

Keystore giữ khóa chứ không giữ dữ liệu. Mỗi mục ở trên là một tệp trong `noBackupFilesDir/dev-vault-keys`, mã hóa AES-256-GCM bằng khóa nằm trong Keystore và không lấy ra được; ưu tiên StrongBox, máy không có thì dùng TEE mà **không báo**; bản thật phải ghi lại mức bảo vệ thực có. Tên mục là dữ liệu kèm nên không tráo tệp cho nhau được. Tệp không tồn tại là "chưa từng có"; mọi lỗi khác, kể cả mất khóa Keystore, là "không đọc được".

**Yếu hơn iOS ở một chỗ:** mốc chống quay lui nằm trong tệp, nên ai chép lại được **cả** thư mục riêng của app (máy đã root) thì đưa được két lẫn mốc về bản cũ mà app không thấy. Bản thật cần thêm mốc ở server hoặc ở thiết bị khác.

### Bộ chọn ảnh trên Android

Két khóa ngay khi app mất tiêu điểm (`onPause`), kể cả khi vẫn còn thấy một phần; chỉ xoay máy là ngoại lệ. Bộ chọn của hệ thống là một Activity khác, nên app tự khóa két trước khi mở nó, và ảnh trả về lúc két đang mở thì bị bỏ. Spec không nêu thời gian ân hạn nên không có ngoại lệ: app giữ địa chỉ các ảnh đã chọn, mở lại màn nhập mật khẩu, và chỉ đọc ảnh sau khi két mở. Rời app lần nữa thì bỏ lựa chọn. Bất tiện này là thật; đổi nó là quyết định sản phẩm.

### Siêu dữ liệu

Tạm thời, nằm trong hộp đã mã hóa:

```text
bản gốc:      1 | lúc thêm u64 | số byte u64 | tên UTF-8, tối đa 255 byte
ảnh thu nhỏ:  2 | ID bản gốc 16
```

Ảnh gốc và ảnh thu nhỏ vào danh mục trong cùng một lần cam kết.

### Kiểm tra ảnh trong phiên mở

Khi mở két, `unreadable_files` chỉ báo số **tệp** mất hoặc sai độ dài. Hai app hiện tiến độ riêng ngay khi có danh sách ảnh. Một tác vụ nền gọi `DevVault::scan_step(session)` từng lần. Ngừng gọi là tạm dừng, gọi lại trong cùng phiên là tiếp tục. Két rỗng không cần tác vụ. Khóa két bỏ cả hàng đợi lẫn kết quả. Mở lại bắt đầu lượt mới, kể cả với ảnh lần trước chưa đọc được.

Mỗi bước kiểm tối đa một ảnh gốc và ảnh thu nhỏ của nó. Khi bản gốc có vấn đề, dùng kết quả đó cho cả cặp. Khi bản gốc lành, kiểm tiếp ảnh thu nhỏ. Mỗi ảnh chỉ được tính một lần.

- `checked` gồm ảnh lành, hỏng (`damaged`) và thiếu tệp (`missing`). Lỗi đọc tạm (`unavailable`) được đếm riêng. Lượt quét kết thúc khi `checked + unavailable == total`. Nếu chưa đọc được một ảnh trong bốn ảnh, màn hình ghi đã kiểm 3/4.
- Lõi dùng `Store::prepare_check` để ghim trình đọc, khóa và digest đã ký trong lúc giữ két, rồi nhả két trước khi gọi `verify_exact` như `Store::check`. Digest và AEAD được xác thực trên cùng một lượt đọc, không giải mã khúc nào khi giữ két. Bộ đệm `Zeroizing` của trình đọc bị bỏ khi bước đó kết thúc. Không trả nội dung, tên hay ID qua API quét. Lớp đọc của két thử ghi nhận lỗi không tìm thấy tệp trước khi kho gộp lỗi này với sai độ dài, và kiểm phiên trước và sau mỗi lần đọc. Lệnh I/O đã vào hệ điều hành có thể phải chạy xong.
- Thêm và xóa thành công cập nhật hàng đợi cùng lúc với danh mục. Kết quả đến muộn của ảnh đã xóa bị bỏ. App bỏ cả số đếm của danh sách cũ và phiên cũ. Quét không sửa hay xóa tệp, không khóa các nút xem, thêm, xóa và không thay cảnh báo mốc chưa lưu.

Kết quả phản ánh lần xác thực nội dung mã hóa trong phiên, gồm cả phần đệm. Lõi không giải mã định dạng đồ họa, không theo dõi thay đổi trên đĩa sau khi kiểm xong một ảnh. Xem ảnh vẫn phải xác thực lại.

## Bảo mật và riêng tư

- Ô mật khẩu có nút hiện chữ, mặc định che. Bàn phím Telex của iOS đổi chữ ngay trong ô bảo mật ("ass" thành "as"), nên người dùng có thể tạo mật khẩu khác với chữ mình nghĩ. iOS vẫn nhận chữ qua `SecureField` và hiện ở dòng dưới, vì ô thường cho bàn phím của bên thứ ba đọc mật khẩu. Android giữ kiểu bàn phím mật khẩu khi hiện.
- Bản rõ không được app hay lõi ghi xuống đĩa. Có bài kiểm quét mọi tệp của két, tìm nội dung, tên ảnh, mật khẩu, khóa khôi phục và khóa thiết bị.
- **Bản rõ trong bộ nhớ chưa được xóa sạch.** Phía Rust xóa bản sao của mình; bộ đệm UniFFI, `String`, `Data` và `UIImage` của Swift, cũng như JNA, `String`, `ByteArray` và `Bitmap` của Kotlin thì không. Không gỡ được bằng cách sửa crate này.
- `PhotosPicker` trao ảnh qua bộ nhớ, nhưng hệ điều hành có tạo tệp tạm hay không thì **chưa kiểm**.
- App không xóa ảnh gốc trong thư viện, và cảnh báo đừng xóa khi mốc chưa ghi xong.

## Giới hạn

- Ảnh tối đa 64 MB và nằm trọn trong bộ nhớ. Video cần đường nhập và phát theo khúc.
- Chưa có sinh trắc học, đổi mật khẩu, sao lưu, chuyển máy.
- App bị tắt hoặc vào nền khi khóa khôi phục chưa được chép lại thì khóa đó mất; mật khẩu vẫn mở được. Bản thật phải cho tạo lại khóa khôi phục.
- Mất mốc thì két chỉ xem được, chưa có màn hình xác nhận để ghi tiếp.
- Gradle tải JNA 5.19.1 theo số phiên bản, chưa khóa bằng mã băm. Phải khóa trước khi JNA vào bản phát hành.

## Kiểm thử

`core/vault-dev/tests/dev_vault.rs` chạy luồng thật trên hệ tệp thật, gồm khóa giữa lúc nhập, khóa giữa lúc kiểm mật khẩu, chép lại thư mục cũ và Keychain từ chối ghi. `ios/DuoVaultTests/DevVaultTests.swift` gọi lõi thật từ Swift. Bài UI trong `DemoUISmokeTests.swift` dùng Keychain thật của simulator và tắt hẳn app giữa chừng. CI chỉ đăng các ảnh màn hình mà bài kiểm tự đặt tên; ảnh XCTest tự chụp khi hỏng có thể dính khóa khôi phục nên không được đăng.

Android: `DevVaultViewModelTest` chạy lõi thật qua JNA ngay trên máy tính, chỉ Keystore và ảnh là giả. `DevVaultDeviceTest` và `DevVaultUiSmokeTest` dùng Keystore, bộ giải mã ảnh và thư viện x86_64 thật trên emulator API 29, qua `android-runtime.yml`. Bài UI dựng lại Activity và ViewModel chứ chưa tắt hẳn tiến trình, và chưa bấm qua bộ chọn ảnh thật.

**Chưa chứng minh:** chưa chạy trên iPhone hay điện thoại Android thật (nên chưa thấy StrongBox/TEE thật), chưa đo tốc độ hay bộ nhớ, chưa thử với ảnh HEIC lớn. Không AC nào được nâng vì ghi chú này.
