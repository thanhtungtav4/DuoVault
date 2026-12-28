# ADR-0015: Kotlin gọi lõi Rust qua UniFFI và JNA, trước mắt chỉ trong bản Debug

- **Trạng thái:** Đề xuất
- **Ngày:** 2026-12-28
- **Liên quan:** ADR-0002, ADR-0008, spike [S8](../spikes/s8-native-uniffi.md), [két thử](../design-notes/dev-vault.md), security-rules §1

## Bối cảnh

ADR-0002 đã chọn lõi Rust dùng chung và UniFFI. Phía Swift không cần thư viện nào thêm. Binding Kotlin do UniFFI sinh ra thì gọi thư viện native qua JNA (Java Native Access), nên app Android phải có một thư viện bên thứ ba mới.

Spike S8 đã chạy JNA 5.19.1 với UniFFI 0.29.5 trên emulator API 29, nhưng chỉ với lõi khung và trong nhánh thử. Két thử có mã hóa cần cầu nối này thật.

## Quyết định

1. Dùng binding Kotlin do UniFFI sinh và **JNA 5.19.1** (`net.java.dev.jna:jna`), ghim đúng phiên bản. App dùng gói `@aar`; bài kiểm JVM dùng gói `jar` cùng phiên bản.
2. JNA và binding **chỉ nằm trong Debug**, và chỉ khi bật thuộc tính Gradle `duetvaultDevVault=true`. Không bật thì app biên dịch với bản thay thế rỗng, không cần Rust hay NDK. Release không có đường nào kéo vào; `check_release_artifact.py` kiểm lại trên APK đã dựng.
3. Mã sinh ra và thư viện `.so` không đưa vào git; `tools/mobile/build_dev_vault_android.sh` dựng lại từ mã nguồn.
4. App không tự làm mật mã. Ngoại lệ duy nhất là khóa trong Android Keystore, vốn chỉ gọi được qua `javax.crypto`.

Đưa JNA vào bản Release là quyết định khác, phải có ADR mới sau G2.

## Phương án đã cân nhắc

- **Tự viết JNI:** không cần thư viện, gọi nhanh hơn. Nhưng phải tự viết và tự soát phần đổi kiểu, quản bộ nhớ và ngoại lệ ở cả hai phía, đúng chỗ dễ sai nhất, và lệch với Swift.
- **Bộ sinh khác cho Kotlin (`uniffi-kotlin-multiplatform`, Gobley):** bỏ được JNA ở vài đích, nhưng thêm một dự án nhỏ hơn vào đường đi của khóa.
- **Chờ tới G2 mới nối Android:** không thêm gì bây giờ, nhưng lỗi ở cầu nối, Keystore và vòng đời Activity chỉ lộ ra sau khi định dạng đã khóa.

## Hệ quả

- iOS và Android dùng cùng một API lõi; đổi API thì cả hai bên hỏng lúc biên dịch.
- JNA dùng phản chiếu. Nếu sau này vào Release thì cần quy tắc R8 riêng và đo lại kích cỡ, tốc độ khởi động.
- JNA có giấy phép kép Apache-2.0 / LGPL-2.1; dự án dùng theo Apache-2.0. Cần ghi vào danh sách giấy phép nếu phát hành.
- Bí mật đi qua bộ đệm của JNA và `String`/`ByteArray` của Kotlin, không xóa sạch được, giống phía Swift.
- Xem lại khi: chuẩn bị đưa lõi vào Release, UniFFI bỏ JNA, hoặc JNA có lỗ hổng chưa vá.
