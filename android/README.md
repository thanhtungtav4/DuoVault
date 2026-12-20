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

- `feature/shell|vault|space|settings|shared/` khung demo DuetVault (cổng khóa, tab Két/Space/Cài đặt, màn dung lượng; dữ liệu giả `DemoData`, chưa mã hóa, không máy chủ, điều hướng bằng trạng thái của `ShellViewModel`); `ui/theme/` token màu từ mockup v2, `ui/components/` dùng chung; chuỗi tiếng Việt ở `res/values/`, tiếng Anh ở `res/values-en/`. Tên hiển thị DuetVault, package giữ nguyên.
- `allowBackup=false` để két không vào bản sao lưu của Android.
- Hilt (DI) thêm khi có dịch vụ đầu tiên cần tiêm; lõi Rust (UniFFI + `cargo-ndk`) gắn ở spike S8.
- `applicationId` `com.duovault.app` là tạm.
