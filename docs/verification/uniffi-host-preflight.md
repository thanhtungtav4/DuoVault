# UniFFI: kiểm khả năng toolchain host trước S8

**27/12/2026 — bằng chứng host, không phải kết luận spike S8.** Chưa đóng gói XCFramework/AAR; chưa chạy iOS Simulator/Android emulator hoặc máy thật. Không đổi ADR, thuật toán, định dạng, `minSdk`, AC hoặc gate. `duovault-core` vẫn là skeleton luôn khóa, chưa có mã mật mã hay đường mở khóa. Không coi số đo host là số đo mobile.

## Môi trường và phương pháp

Core và `Cargo.lock` không đổi giữa `aef0ae5` và `457017b`; UniFFI ghim 0.29.5, Rust 1.90.0, Mac ARM64, Xcode 27.3. Thử ngoài worktree sản phẩm, dữ liệu giả/không dữ liệu người dùng, không tải toolchain mới, `cargo --locked --offline`. Runner không ghi đè thư mục kết quả và không xóa target. Dùng target cache riêng nếu đã có:

```bash
# Dùng Rust 1.90.0 và Xcode đã cài; không tự tải dependency.
export CARGO_TARGET_DIR="$(mktemp -d)"
result="$(mktemp -d)/host-preflight"
bash tools/mobile/verify_core_host.sh "$result"
```

Runner: đọc version kỳ vọng từ Cargo metadata, kiểm dependency graph của core không có crate `duovault-server-digest`, build/test core và bindgen, sinh Swift/Kotlin từ dylib thật; Swift 6 compile/link trực tiếp module map/header sinh ra, kiểm `coreVersion()`, `formatVersion() = 0`, `CoreSession` khóa, `lock()` idempotent, `requireUnlocked()` trả `VaultLocked`, version 0 chưa được hỗ trợ. `otool -L` xác nhận executable link đúng dylib đã build. Mọi kết quả/log và kích thước lưu tại thư mục đích. Kotlin trong runner chỉ là **generation**, chưa compile/link.

## Kết quả preflight

| Kiểm tra | Kết quả |
|---|---|
| Build Rust debug core + bindgen, cache dependency nhưng target mới | 33,49 giây wall time |
| Unit Rust core | 16/16 đạt; 0 fail/ignore; doc-test 0 |
| Sinh binding Swift + Kotlin | Thành công từ dylib host thực |
| Swift 6 host compile/link | 1,45 giây tại lượt đầu; gọi version `0.1.0`, format `0`, khóa và hai ca âm đều đạt |
| Dylib host debug / Swift probe executable | 752.008 / 166.648 byte tại lượt đo đầu; không phải kích thước IPA/AAR |
| Kotlin compile thử với JDK 17, compiler 2.1.0 và JNA duy nhất có cache (5.6.0) | **Chưa đạt:** generated binding tham chiếu `com.sun.jna.internal.Cleaner`, dependency cache không có class này; chưa chạy Kotlin host |
| JNA 5.6.0 native Mach-O trong cache | `lipo -archs`: i386, x86_64; không có arm64 cho Mac hiện tại |

Runner kiểm lại từ worktree main `457017b` với cache target đã có: chạy thành công, Rust 16/16, warm build 1,38 giây, Swift probe link/call đạt, dylib/executable 752.104 / 166.856 byte (khác đường dẫn/debug metadata, không so sánh như số đo tối ưu). Hai ca âm thiếu tham số và thư mục kết quả đã tồn tại đều exit 2, không ghi đè. Runner chỉ sinh Kotlin; lần compile thử Kotlin ở bảng trên là phép kiểm riêng, không dùng JNA cũ để sửa generated source hay ép runner xanh.

Không sửa generated code, không nâng `minSdk`, không cài JNA/NDK để ép qua. Template Android cleaner của UniFFI 0.29.5 dùng SystemCleaner từ API 34 và fallback JNA trên API thấp hơn; vì ứng dụng đang `minSdk 29`, phải chọn/thẩm định phiên bản JNA có Cleaner, đúng native ABI và kiểm API29 thật. Đây là blocker dependency/toolchain đã quan sát, không phải lỗi logic core. Không tuyên bố candidate UniFFI 0.33.0 (#8) đạt/merge từ bằng chứng này.

## Điều kiện còn thiếu để chạy S8 chính thức

- Rust toolchain 1.90 có host `aarch64-apple-darwin` nhưng chưa cài target iOS/Android. Xcode có SDK generic simulator nhưng không có runtime/device. Android SDK 35/JDK17 có sẵn; chưa NDK, `cargo-ndk`, emulator/AVD. Cần xác nhận tài nguyên và pin công cụ tương thích; không tự cài đặt lớn hay mua dịch vụ.
- Đề xuất trình CTO duyệt rubric/timebox trước spike chính thức theo `docs/process/work-breakdown.md` §5: package XCFramework (device + simulator) và AAR (arm64-v8a/API29) từ pin hiện tại, tích hợp vào app native debug, gọi version/format và kiểm khóa fail-closed, negative lỗi thiếu/sai thư viện; đo kích thước binary/APK/IPA, cold/warm build và debug symbol; kiểm dependency boundary không chứa server-digest. So sánh #8 trên cùng base và cùng thiết bị/cấu hình; giữ HOLD tới khi có kết quả và cross-review. Nếu không đủ runtime/ABI hoặc tiêu chí chưa được duyệt, chỉ báo blocker, tiếp tục việc độc lập. Không chốt G1, G2, AC hay production release.
