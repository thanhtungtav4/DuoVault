# Bằng chứng runtime mobile dev

Không phải kiểm trên máy thật, UI-to-backend OTP, build có ký, đóng gói UniFFI hoặc gate/AC. Chỉ dữ liệu giả, không provider, không tài khoản developer hay dữ liệu người dùng.

## iOS unit XCTest trên simulator thật (27/12/2026)

Manual workflow [run 52086038373](https://github.com/thanhtungtav4/DuoVault/actions/runs/52086038373) trên standard public `macos-15`, head `68666f01dcd21022554e9f9c55af4f6a1d19d2f7` (PR #84 đã squash `ee38c63`). Log chọn iPhone 16 Pro, runtime iOS 18.5 (`com.apple.CoreSimulator.SimRuntime.iOS-18-5`), Xcode 16.4 build 16F6 (khác Xcode 27.3 trên Mac local). Scheme `DuoVault` chạy **67/67 XCTest** gồm 5 DevOtpClientTest và 6 DevOtpViewModelTest, 0 lỗi, 0 expected failure, 0 skip; `.xcresult` summary `result: Passed` và Release simulator artifact scanner đạt. Đây là test unit trên simulator, không phải `DuoVaultSmoke` hoặc HTTP OTP thực trên iOS. Bằng chứng HTTP thật trước đó là host Mac Foundation/Combine với PG17/Mailpit disposable, tách khỏi bằng chứng này.

## Lượt runtime UI/Android manual tiếp theo

- `ios.yml` vẫn chạy manual, chọn `run_ui_smoke=true` để chạy thêm hai ca `DuoVaultSmoke` trên iPhone runtime >=17. Unit summary phải >=67 và tất cả passed, UI summary phải >=2 và tất cả passed, không failure/skip/expectedFailure; thiếu bundle/summary hoặc result lạ thì fail. Xcodegen, không signing, dữ liệu demo. Chưa có kết quả UI tại thời điểm viết tài liệu.
- `android-runtime.yml` manual trên standard public `ubuntu-latest`, kiểm KVM và acceleration trước tải image API 29 x86_64 từ Android SDK; chỉ dùng license SDK đã được chấp nhận, không tự `yes` license. Emulator disposable mới, kiểm đúng API/ABI/hardware và không có thiết bị khác, giới hạn boot, dọn emulator của chính lượt chạy. `connectedDebugAndroidTest` kiểm 7 ca hiện có (2 demo, 4 codec/cleartext platform, 1 dev OTP UI), parser XML từ chối thiếu/duplicate/failure/skip. Không gọi backend, không lấy screenshot thật của người dùng, không dùng artifact upload. Chưa dispatch tại thời điểm viết tài liệu.
- Workflows manual, không tự chạy mỗi PR, job bỏ qua nếu repo private để tránh compute charge ngoài phạm vi. **Skipped job không phải evidence.** Dùng standard hosted runners của repo public; không chọn larger/paid runner. Khi chạy ghi exact SHA, runner/toolchain, runtime/API và số test thực sự chạy. Không xem CI xanh hoặc APK/IPA build là bằng chứng runtime nếu không có kết quả test.
