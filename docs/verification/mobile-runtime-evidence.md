# Bằng chứng runtime mobile dev

Không phải kiểm trên máy thật, UI-to-backend OTP, build có ký, đóng gói UniFFI hoặc gate/AC. Chỉ dữ liệu giả, không provider, không tài khoản developer hay dữ liệu người dùng.

## iOS unit XCTest trên simulator thật (27/12/2026)

Manual workflow [run 52086038373](https://github.com/thanhtungtav4/DuoVault/actions/runs/52086038373) trên standard public `macos-15`, head `68666f01dcd21022554e9f9c55af4f6a1d19d2f7` (PR #84 đã squash `ee38c63`). Log chọn iPhone 16 Pro, runtime iOS 18.5 (`com.apple.CoreSimulator.SimRuntime.iOS-18-5`), Xcode 16.4 build 16F6 (khác Xcode 27.3 trên Mac local). Scheme `DuoVault` chạy **67/67 XCTest** gồm 5 DevOtpClientTest và 6 DevOtpViewModelTest, 0 lỗi, 0 expected failure, 0 skip; `.xcresult` summary `result: Passed` và Release simulator artifact scanner đạt. Đây là test unit trên simulator, không phải `DuoVaultSmoke` hoặc HTTP OTP thực trên iOS. Bằng chứng HTTP thật trước đó là host Mac Foundation/Combine với PG17/Mailpit disposable, tách khỏi bằng chứng này.

## Quy trình runtime UI/Android manual

- `ios.yml` vẫn chạy manual, chọn `run_ui_smoke=true` để chạy thêm hai ca `DuoVaultSmoke` trên iPhone runtime >=17. Unit summary phải >=67 và tất cả passed, UI summary phải >=2 và tất cả passed, không failure/skip/expectedFailure; thiếu bundle/summary hoặc result lạ thì fail. Xcodegen, không signing, dữ liệu demo. Xem kết quả thực dưới đây.
- `android-runtime.yml` manual trên standard public `ubuntu-24.04`, kiểm KVM và acceleration trước tải image API 29 x86_64 từ Android SDK; chỉ dùng license SDK đã được chấp nhận, không tự `yes` license. Emulator disposable mới, kiểm đúng API/ABI/hardware và không có thiết bị khác, giới hạn boot, dọn emulator của chính lượt chạy. `connectedDebugAndroidTest` kiểm 8 ca bắt buộc (3 demo/capture, 4 codec/cleartext platform, 1 dev OTP UI), parser XML từ chối thiếu/duplicate/failure/skip. Không gọi backend, không lấy screenshot thật của người dùng, không dùng artifact upload. Kiểm FLAG_SECURE trên cả hai màn demo; capture null chỉ ghi nhận không khả dụng, không suy ra bảo vệ OS. Bitmap nếu có phải che đen toàn bộ vùng nội dung app; chỉ kiểm trong bộ nhớ, không lưu ảnh. Giữ nguyên tất cả assert điều hướng, quota, lock và lifecycle; có ca riêng kiểm oracle từ chối pixel không đen và bounds lỗi.
- Workflows manual, không tự chạy mỗi PR, job bỏ qua nếu repo private để tránh compute charge ngoài phạm vi. **Skipped job không phải evidence.** Dùng standard hosted runners của repo public; không chọn larger/paid runner. Khi chạy ghi exact SHA, runner/toolchain, runtime/API và số test thực sự chạy. Không xem CI xanh hoặc APK/IPA build là bằng chứng runtime nếu không có kết quả test.

## UI iOS thực trên main (27/12/2026)

[Run 52088688592](https://github.com/thanhtungtav4/DuoVault/actions/runs/52088688592), head `ca71437644181baa5bd22c1fd44d0cf9617cc3d1`: iPhone 16 Pro iOS 18.5, Xcode 16.4 (16F6), 67/67 unit + 2/2 UI smoke (testDevOtpScreenDoesNotOpenVault 24.311s và testLockSpaceDetailsBackQuotaAndLockAgain 23.727s), 0 failed/skip/expectedFailure. Parser xác nhận hai result bundle. Không phải HTTP thật từ app, ATS, hoặc thiết bị thật.

## Android connected test thực (27/12/2026)

[Run 52109801065](https://github.com/thanhtungtav4/DuoVault/actions/runs/52109801065), head `f592a9551f1fa5fc935033aa3fb4687054802945` (PR #88 đã squash `07098f1`), job 161129918894: standard Ubuntu 24.04, emulator-5554 API29 x86_64 ranchu, **8/8** connected tests, 0 thất bại/skip; XML parser xác nhận đủ tám ca bắt buộc. Space detail và Quota ghi capture unavailable, không lưu ảnh; FLAG_SECURE và tất cả assert điều hướng, quota, khóa, recreate/background/relock đạt trong lượt này. Không thể kết luận chống capture ở mọi OS/thiết bị từ null. Không phải HTTP-to-backend hay thiết bị vật lý. [Spike native S8](../spikes/s8-native-uniffi.md) là run riêng có AAR; không trộn kết quả.


## Native Android HTTP OTP dev (manual, dữ liệu giả)

Workflow `android-native-otp.yml` chỉ cho standard public hosted Linux, giữ G0 ownership lock suốt lượt. Dùng stack Compose trống riêng, kiểm DB migration và default-off, bật login chỉ trong file dev của lượt thử, seed `mobile-otp@example.test`, Mailpit loopback. Native emulator API29 chạy cả 8 ca cũ và ca HTTP bổ sung: request, đọc thư giả từ bridge Mailpit cố định, sai mã bị từ chối, mã đúng tạo session otp_only, xem session, logout và token cũ bị từ chối. Parser bắt buộc đủ 9 ca, không skip/fail. PG17 xác nhận trước có đúng một account giả và 0 session; sau có đúng một session otp_only signed_out và 0 session còn live, chỉ đọc aggregate không xuất ID/token. Restore file dev và cleanup chỉ tài nguyên thuộc lượt này. Fixture test opt-in không có trong APK app/release hay instrumentation mặc định. Chưa ghi nhận kết quả runtime của workflow mới tại thời điểm thêm; sau khi chạy lưu exact SHA/run/count. Không đánh đồng với luồng UI OTP-to-backend, thiết bị vật lý hoặc kiểm production.
