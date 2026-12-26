# android — app Android (Kotlin + Jetpack Compose)

Android 10 (API 29)+, Compose, MVVM với ViewModel + StateFlow (ADR-0008). Phiên bản thư viện ở `gradle/libs.versions.toml` (Dependabot cập nhật hằng tuần).

Mở thư mục `android/` bằng Android Studio. Wrapper đã có trong repo; dùng JDK 17, Android SDK Platform 35 và Android SDK Build-Tools theo Gradle.

Từ root repo, build APK debug và release unsigned, chạy unit test, lint và kiểm artifact release:

```bash
bash tools/mobile/verify.sh android
```

Khi đã có cache đầy đủ, có thể thêm `--offline`. APK nằm ở
`android/app/build/outputs/apk/debug/app-debug.apk`; unit test report ở
`android/app/build/test-results/testDebugUnitTest/`. Lệnh này không chạy emulator
hay instrumented tests.

- `app/src/debug/java/.../feature/shell|vault|space|settings|shared/` khung demo DuetVault (cổng khóa, tab Két/Space/Cài đặt, màn dung lượng; dữ liệu giả `DemoData`, chưa mã hóa, không máy chủ, điều hướng bằng trạng thái của `ShellViewModel`); `ui/theme/` token màu từ mockup v2, `ui/components/` dùng chung; chuỗi demo nằm riêng ở `src/debug/res/values/` và `src/debug/res/values-en/`. Release có Activity và hai chuỗi khóa riêng; không compile demo source/resources, không có hành động mở két. Tên hiển thị DuetVault, package giữ nguyên.
- `allowBackup=false` để két không vào bản sao lưu của Android.
- `SecureWindowActivity` đặt `FLAG_SECURE` cho cả cửa sổ của cả hai variant: hệ thống chặn chụp/quay và che ảnh Recents, kể cả ảnh chụp để làm bằng chứng test. Debug bỏ nội dung khi Activity pause, khóa và reset điều hướng khi stop không phải đổi cấu hình; xoay máy vẫn che tới lúc resume. Dialog/cửa sổ mới phải giữ cờ này.
- Hilt (DI) thêm khi có dịch vụ đầu tiên cần tiêm; lõi Rust (UniFFI + `cargo-ndk`) gắn ở spike S8.
- `applicationId` `com.duovault.app` là tạm.

Smoke giao diện và số thành viên (0/1/2, tiếng Việt và tiếng Anh), chỉ dùng dữ liệu demo.
Bật một emulator Android API 29+ dành cho test, rồi chạy:

```bash
cd android && ./gradlew connectedDebugAndroidTest
```

Kết quả: `app/build/reports/androidTests/connected/debug/`. Launcher dùng adaptive icon
trong `app/src/main/res/mipmap-anydpi-v26/`, cùng biểu tượng ổ khóa với iOS.
