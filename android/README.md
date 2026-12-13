# android — app Android (Kotlin + Jetpack Compose)

Android 10 (API 29)+, Compose, MVVM với ViewModel + StateFlow (ADR-0008). Phiên bản thư viện ở `gradle/libs.versions.toml` (Dependabot cập nhật hằng tuần).

Mở thư mục `android/` bằng Android Studio. Lần đầu, tạo Gradle wrapper rồi commit:

```bash
cd android && gradle wrapper --gradle-version 8.11.1
```

Build và test:

```bash
./gradlew assembleDebug testDebugUnitTest lintDebug
```

- `feature/<tên>/` mỗi tính năng một package (Screen + ViewModel); `ui/theme/` token màu từ mockup v2; chuỗi tiếng Việt ở `res/values/`, tiếng Anh ở `res/values-en/`.
- `allowBackup=false` để két không vào bản sao lưu của Android.
- Hilt (DI) thêm khi có dịch vụ đầu tiên cần tiêm; lõi Rust (UniFFI + `cargo-ndk`) gắn ở spike S8.
- `applicationId` `com.duovault.app` là tạm.
