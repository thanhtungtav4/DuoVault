# ios — app iOS (Swift + SwiftUI)

iOS 16+, Swift 6 (strict concurrency), MVVM (ADR-0008). Project Xcode sinh từ `project.yml` bằng [XcodeGen](https://github.com/yonaskolb/XcodeGen); `DuoVault.xcodeproj` không commit.

```bash
brew install xcodegen rustup   # một lần; cần cài Xcode đầy đủ từ App Store
cd ios && xcodegen generate
open DuoVault.xcodeproj
```

`xcodegen generate` tự dựng `core/vault-dev` cho simulator vào `ios/Generated/` (không commit) trước khi sinh project. Sửa mã Rust thì chạy lại lệnh này.

Chạy XCTest thật từ root repo. Cần runtime iOS Simulator đã cài trong Xcode;
chọn đúng UUID của thiết bị test, không chốt cứng tên iPhone trong lệnh:

```bash
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
xcrun simctl list devices available
bash tools/mobile/verify.sh ios "$SIMULATOR_UDID" "$(mktemp -d)"
```

Đặt `SIMULATOR_UDID` thành UUID lấy từ lệnh liệt kê. Kết quả XCTest nằm trong
`test.xcresult` ở thư mục kết quả. `build-for-testing` chỉ biên dịch, không thay
cho `xcodebuild test`. XCTest dùng app debug, không cần ký hay backend. Runner còn build Release simulator và kiểm artifact release, không chứa demo UI/data/localizations.

- `DuoVault/App/` điểm vào app; `Features/Shell|Vault|Spaces|Settings|Shared/` khung demo chỉ Debug DuetVault (cổng khóa, tab Két/Space/Cài đặt, màn dung lượng; dữ liệu giả `DemoData`, chưa mã hóa, không máy chủ, điều hướng bằng trạng thái của `ShellViewModel`); `DesignSystem/` token màu từ mockup v2 và `Components/` dùng chung; `Resources/Localizable.xcstrings` chuỗi tiếng Việt và tiếng Anh. Tên hiển thị DuetVault, bundle/target giữ nguyên. Release loại các tệp demo và bảng Localizable, chỉ hiện màn khóa bất hoạt, không có nút mở két.
- `Features/Privacy/` che nội dung khi scene không active, khi màn hình đang bị ghi/phản chiếu, và sau tín hiệu chụp màn hình. iOS không cho app chặn chụp màn hình; tín hiệu đến sau khi ảnh đã lưu. Khi che, `ShellView` không dựng cây nội dung két phía dưới; kiểm tín hiệu capture trực tiếp trước khi hiện và khóa/reset khi scene vào background. Các sheet/alert mới hiển thị phía trên cần cùng quy tắc che.
- `Features/DevLogin/` là client hợp đồng OTP chỉ biên dịch trong Debug iOS Simulator (`#if DEBUG && targetEnvironment(simulator)`). Chỉ gọi `http://127.0.0.1:18080` và chỉ nhận email `example.test`; backend dev phải bật cờ login theo ADR-0014. Client không lưu token, không tự retry, không theo redirect và chỉ chấp nhận phiên `otp_only`; màn đăng nhập dev riêng từ cổng khóa chỉ Simulator Debug, không mở két hoặc cấp quyền thiết bị. Không dùng cho máy thật, staging hay production. Release loại thư mục này và bộ kiểm artifact chặn cả marker client/transport và URL dev.
  - Kiểm thử của lát này: Xcode 27.3 generic simulator `build-for-testing` và Release build + kiểm artifact đều đạt; 4 XCTest hợp đồng chạy trên macOS Foundation host với cùng thân mã/test (bỏ duy nhất guard nền tảng trong bản sao tạm) đạt 4/4. Probe host độc lập với transport thật, PostgreSQL 17/Mailpit và stack dev disposable đã chạy request → Mailpit → verify → trạng thái `otp_only` → logout → từ chối token cũ; stack được dọn sạch. Đây là bằng chứng host, không phải XCTest chạy trên iOS Simulator: máy kiểm thử chưa có runtime/device simulator. Chưa xác nhận UI, ATS trên iOS runtime, release credential storage hoặc gate/AC.
  - Màn OTP dev có trạng thái xin mã / nhập mã / phiên `otp_only`, thông báo 202 chung, chờ gửi lại 60 giây theo đồng hồ monotonic, hiển thị hạn và lần kiểm tra máy chủ, không tự gửi lại. UUID cài đặt chỉ giữ trong model local; không chứng minh thiết bị. Đóng màn hình, scene mất active, capture hoặc screenshot sẽ hủy thao tác và quên dữ liệu local; không tuyên bố đã đăng xuất máy chủ. Chỉ 204 xác nhận logout; 503 giữ phiên, 404 từ status/logout quên phiên và báo không khả dụng (không gọi là logout xác nhận). Kết quả async cũ không được khôi phục màn đã đóng. Cổng khóa và quyền vault độc lập.
  - Bằng chứng lát UI: 9/9 XCTest contract + state model chạy thật trên macOS với đúng thân source/test (chỉ bỏ guard simulator trong bản sao scratch), gồm 5 test model. Probe host state model với stack dev PG17/Mailpit disposable trước sửa riêng nhánh cancellation đã đạt request → Mailpit → verify → status `otp_only` → logout xác nhận → close, 160 giây, dọn sạch stack; happy path không đổi, cancellation regression đã chạy trên source cuối. Xcode generic simulator build-for-testing unit và smoke target, Release build và kiểm artifact đều đạt. Máy chưa có runtime/device iOS Simulator, nên chưa chạy UI smoke/ATS hoặc XCTest trên iOS thật; không tuyên bố gate/AC.
  - Follow-up đồng nhất Android: thêm 2 test host cho logout-denied quên phiên và từ chối timestamp ngoài khoảng hiển thị (UTC năm 9999); tổng host XCTest 11/11, không đổi happy path đã kiểm PG17/Mailpit.
- `Features/DevVault/` là két thử: ảnh **giả** được mã hóa thật bằng lõi Rust, khóa nằm trong Keychain. Chỉ biên dịch trong Debug iOS Simulator, vì định dạng chưa qua G2; bộ kiểm artifact chặn mọi dấu vết của nó trong Release. App vào nền là khóa và quên mọi thứ đang hiện. Giới hạn và phần chưa chứng minh: [`docs/design-notes/dev-vault.md`](../docs/design-notes/dev-vault.md).
- Chưa gắn `duovault-core`: đóng gói XCFramework cho bản thật là phần của spike S8.
- Bundle ID `com.duovault.app` là tạm, đổi theo tên miền thật trước khi tạo App ID trên Apple Developer.

Chạy thêm smoke giao diện trong simulator iOS 17+ đã chọn (dữ liệu mẫu; tách khỏi scheme test đơn vị):

```bash
cd ios && xcodegen generate
xcodebuild test -project DuoVault.xcodeproj -scheme DuoVaultSmoke \
  -destination "platform=iOS Simulator,id=$SIMULATOR_UDID" -parallel-testing-enabled NO CODE_SIGN_IDENTITY=-
```

App phải được ký tại chỗ (`-`), không cần tài khoản Apple: không ký thì simulator không cho dùng Keychain và bài thử két sẽ lỗi.

Launcher demo dùng `DuoVault/Resources/Assets.xcassets/AppIcon.appiconset/DemoIcon.png`.
Để sinh lại ảnh từ root, chạy `xcrun swift tools/mobile/render-demo-icon.swift ios/DuoVault/Resources/Assets.xcassets/AppIcon.appiconset/DemoIcon.png`.
