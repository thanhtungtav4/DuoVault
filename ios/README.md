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
cho `xcodebuild test`. Cả hai dùng app demo, không cần ký hay backend.

- `DuoVault/App/` điểm vào app; `Features/Shell|Vault|Spaces|Settings|Shared/` khung demo DuetVault (cổng khóa, tab Két/Space/Cài đặt, màn dung lượng; dữ liệu giả `DemoData`, chưa mã hóa, không máy chủ, điều hướng bằng trạng thái của `ShellViewModel`); `DesignSystem/` token màu từ mockup v2 và `Components/` dùng chung; `Resources/Localizable.xcstrings` chuỗi tiếng Việt và tiếng Anh. Tên hiển thị DuetVault, bundle/target giữ nguyên.
- Chưa gắn lõi Rust: đóng gói XCFramework và gọi qua UniFFI là phần của spike S8.
- Bundle ID `com.duovault.app` là tạm, đổi theo tên miền thật trước khi tạo App ID trên Apple Developer.
