# ios — app iOS (Swift + SwiftUI)

iOS 16+, Swift 6 (strict concurrency), MVVM (ADR-0008). Project Xcode sinh từ `project.yml` bằng [XcodeGen](https://github.com/yonaskolb/XcodeGen); `DuoVault.xcodeproj` không commit.

```bash
brew install xcodegen          # một lần; cần cài Xcode đầy đủ từ App Store
cd ios && xcodegen generate
open DuoVault.xcodeproj
```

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
- Chưa gắn lõi Rust: đóng gói XCFramework và gọi qua UniFFI là phần của spike S8.
- Bundle ID `com.duovault.app` là tạm, đổi theo tên miền thật trước khi tạo App ID trên Apple Developer.

Chạy thêm smoke giao diện trong simulator iOS 17+ đã chọn (dữ liệu mẫu; tách khỏi scheme test đơn vị):

```bash
cd ios && xcodegen generate
xcodebuild test -project DuoVault.xcodeproj -scheme DuoVaultSmoke \
  -destination "platform=iOS Simulator,id=$SIMULATOR_UDID" -parallel-testing-enabled NO CODE_SIGNING_ALLOWED=NO
```

Launcher demo dùng `DuoVault/Resources/Assets.xcassets/AppIcon.appiconset/DemoIcon.png`.
Để sinh lại ảnh từ root, chạy `xcrun swift tools/mobile/render-demo-icon.swift ios/DuoVault/Resources/Assets.xcassets/AppIcon.appiconset/DemoIcon.png`.
