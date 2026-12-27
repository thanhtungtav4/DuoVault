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
- `feature/devlogin/` chỉ nằm trong source set Debug, dành cho Android emulator (`ranchu` / `goldfish`) và dữ liệu `example.test`; endpoint cố định `http://10.0.2.2:18080` (host loopback của emulator), backend bật login dev theo ADR-0014. Manifest Debug mới có INTERNET, cấu hình cleartext chỉ cho đúng 10.0.2.2, Release không có cấu hình đó. Client không lưu token, không có vòng retry của app, không theo redirect; chỉ nhận phiên `otp_only`, không nối UI/mở két. JSON dùng streaming parser của Android, không thêm dependency. Không dùng cho máy thật, staging hay production.
  - Kiểm thử JVM dùng transport/codec giả để xác nhận hợp đồng client, còn `AndroidOtpJsonCodecTest` kiểm JSON platform và chính sách cleartext bằng `connectedDebugAndroidTest` trên emulator. Build APK Debug/Release, unit, lint, và compile instrumented test đã đạt trên SDK 35/JDK 17; chưa có emulator nên chưa chạy instrumented test/OTP thật trên Android. Không tuyên bố gate/AC.
- Hilt (DI) thêm khi có dịch vụ đầu tiên cần tiêm; lõi Rust (UniFFI + `cargo-ndk`) gắn ở spike S8.
- `applicationId` `com.duovault.app` là tạm.

Smoke giao diện và số thành viên (0/1/2, tiếng Việt và tiếng Anh), chỉ dùng dữ liệu demo.
Bật một emulator Android API 29+ dành cho test, rồi chạy:

```bash
cd android && ./gradlew connectedDebugAndroidTest
```

Kết quả: `app/build/reports/androidTests/connected/debug/`. Launcher dùng adaptive icon
trong `app/src/main/res/mipmap-anydpi-v26/`, cùng biểu tượng ổ khóa với iOS.
