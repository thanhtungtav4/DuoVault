# ios — app iOS (Swift + SwiftUI)

iOS 16+, Swift 6 (strict concurrency), MVVM (ADR-0008). Project Xcode sinh từ `project.yml` bằng [XcodeGen](https://github.com/yonaskolb/XcodeGen); `DuoVault.xcodeproj` không commit.

```bash
brew install xcodegen          # một lần; cần cài Xcode đầy đủ từ App Store
cd ios && xcodegen generate
open DuoVault.xcodeproj
```

Chạy test từ dòng lệnh:

```bash
xcodebuild test -project DuoVault.xcodeproj -scheme DuoVault -destination 'platform=iOS Simulator,name=iPhone 16' CODE_SIGNING_ALLOWED=NO
```

- `DuoVault/App/` điểm vào app; `Features/Shell|Vault|Spaces|Settings|Shared/` khung demo DuetVault (cổng khóa, tab Két/Space/Cài đặt, màn dung lượng; dữ liệu giả `DemoData`, chưa mã hóa, không máy chủ, điều hướng bằng trạng thái của `ShellViewModel`); `DesignSystem/` token màu từ mockup v2 và `Components/` dùng chung; `Resources/Localizable.xcstrings` chuỗi tiếng Việt và tiếng Anh. Tên hiển thị DuetVault, bundle/target giữ nguyên.
- Chưa gắn lõi Rust: đóng gói XCFramework và gọi qua UniFFI là phần của spike S8.
- Bundle ID `com.duovault.app` là tạm, đổi theo tên miền thật trước khi tạo App ID trên Apple Developer.
