# Thiết kế việc 8–9: vòng đời space, tài khoản và sao lưu

- **Trạng thái:** Nháp của Ember, 28/12/2026. Chưa được Smith duyệt, không tick cổng, không nâng AC.
- **Liên quan:** cto-decisions mục 3, 4, 5, 7, 9, 12, 13; ADR-0016 (kho vé, thứ tự khóa hàng); ca tấn công/race việc 8–9 trong `ca-tan-cong-race-viec-6-7-8-9.md`.
- **Nguồn:** mỗi quy tắc ghi nguồn cạnh nó: `[CTO n]` = `docs/process/cto-decisions-2026-12-20.md` mục n; `[AC-nn]` = `docs/process/ac-traceability.md`; `[lifecycle.rs]`/`[account_closure.rs]`/`[email_change.rs]`/`[sensitive_action.rs]`/`[quota.rs]` = `backend/domain/src/`; `[mở]` = điểm cto-decisions còn để mở, tài liệu này đề xuất.

Tài liệu này chỉ chốt các điểm cto-decisions còn để mở cho việc 8 (vòng đời space) và việc 9 (tài khoản, sao lưu). Quy tắc đã chốt không mở lại: đóng tài khoản ngay, không mở lại `[CTO 9]`; 30 ngày là hạn xóa nền và cách ly email `[CTO 9]`; đổi email chờ 72 giờ + cooldown 24 giờ + trần 3/30 ngày `[CTO 5]`; tombstone 180 ngày `[CTO 10, 13]`.

## 1. Worker: claim, lease, khôi phục 24 giờ

- Worker chỉ claim bằng CAS nguyên tử trên hàng việc kèm fence tăng đơn điệu; claim thua không làm gì `[mở]`. Lease claim ngắn (đề xuất 120 giây, gia hạn bằng CAS cùng fence), hết lease thì việc quay lại hàng đợi, fence cũ bị từ chối ở mọi bước ghi `[mở]`.
- Mọi hiệu ứng ngoài CSDL đi qua outbox ghi cùng giao dịch với chuyển trạng thái; dispatch claim nguyên tử theo khóa idempotency `[mở]`. Kết quả mơ hồ: với gửi thông báo coi như đã làm, không tự gửi lại bằng cùng khóa `[mở]`; với xóa provider thì ngược lại — chưa xác minh từng mục thì chưa xong, worker lặp tới khi provider xác nhận hết, không coi mơ hồ là đã xóa `[CTO 9: email kết quả, xóa nền; ADR-0016 mục orphan]`.
- `RecoveryHold` của space: cửa sổ khôi phục 24 giờ, chủ khôi phục trong cửa sổ bằng máy chính + reauth; quá hạn chuyển chờ xóa `[lifecycle.rs:2738, 2871]`. Neo mốc vào trạng thái theo giờ CSDL, nửa mở `[mở]`. RecoveryHold không áp cho đóng tài khoản `[CTO 9]` và không áp cho space chờ chuyển chủ khi đóng `[CTO 9; AC-49]`.
- `DeletePending` (code: `DeletePendingLocal`/`DeletePendingProvider`) và `RecoveryHold` vẫn tính suất owned, chỉ thôi tính khi `Deleted` hoàn tất hoặc chuyển chủ hoàn tất `[CTO 12]`; dung lượng của chúng vẫn tính quota — `RecoveryHold` tính 100% tới khi xác nhận xóa xong, ciphertext chờ xóa tính tới khi xóa hoàn tất `[CTO 3; quota.rs::UsageCategory::treatment]`. Cả hai có hạn tối đa 30 ngày: trong hạn phải đi tới một đường thoát có kiểm toán — xóa terminal, khôi phục về `Active` bằng reauth của chủ, hoặc leo thang xử lý thủ công có ghi nhật ký kiểm toán (ai quyết, lý do, bằng chứng provider) `[CTO 3, 12]`. Trần 30 ngày này không kéo dài cửa sổ khôi phục 24 giờ của `RecoveryHold` ở trên `[mở]`. Quá 30 ngày mà provider chưa xác nhận xóa thì space vẫn khóa, không tuyên bố đã xóa, không tự mở lại, không tự xóa dữ liệu; leo thang/kiểm toán tiếp tục tới khi terminal, và suất/quota vẫn tính trong lúc đó `[CTO 3, 12]`.
- Worker không tự quyết nội dung: chỉ thực thi chuyển trạng thái đã ghi, kiểm fence và hạn tại thời điểm ghi, lệch thì dừng và ghi audit `[mở]`.

## 2. Chuyển chủ space

- Chỉ chủ hiện tại trên máy chính + reauth khởi tạo; `TransferOwnership` thuộc nhóm chỉ máy chính + reauth `[CTO 4, ma trận H7]`. Người nhận là thành viên hiện tại; chờ người nhận kết nối cloud và sẵn sàng là chờ tự nguyện, không hạn 72 giờ, space giữ `Active` trong lúc chờ, chủ hủy được, thành viên không hủy được `[AC-50; lifecycle.rs::voluntary_transfer_waiting_keeps_status_and_cancel_rules]`.
- Thứ tự bắt buộc: chép sang cloud chủ mới và xác minh xong mới đổi chủ, rồi mới xóa nguồn; chỉ bắt đầu chép khi đích sẵn sàng `[AC-27; lifecycle.rs::begin_copy_requires_ready_readiness, commit_transfer_happy_path_and_source_deletion]`. Quota chuyển sang chủ mới, giữ tombstone phía nguồn `[AC-27; quota_ledger.rs::transfer_moves_used_keeps_tombstone_and_reclassifies]`.
- Đổi chủ là một giao dịch sau khi chép xác minh: đổi chủ, bump `membership_version`, ghi audit hai phía, thông báo cả hai `[mở]`. Không đổi epoch chỉ vì chuyển chủ nếu thành viên không đổi; kèm thu hồi thì theo quy tắc epoch hiện hành `[mở]`.
- Vượt suất/gói: vẫn cho chuyển, space bị khóa 7 ngày thay vì từ chối hay xóa; hết 7 ngày vẫn vượt thì tiếp tục khóa, giữ nguyên dữ liệu, không tự xóa `[AC-15; CTO 12; lifecycle.rs::commit_over_limit_by_spaces_or_capacity_locks_seven_days]`. Chuyển chủ đang chờ tính suất cả hai phía `[CTO 12]`.
- Chủ cũ sau chuyển thành thành viên thường, không giữ quyền ẩn `[mở]`.

## 3. Đóng tài khoản

- Đóng ngay khi xác nhận: thu hồi phiên/thiết bị/push, chặn truy cập space, không mở lại được `[CTO 9; account_closure.rs::confirm_closure]`. Không có cửa sổ hủy đóng.
- Space sở hữu: kế hoạch đóng liệt kê từng space và cách xử lý trước khi xác nhận `[AC-16; account_closure.rs::plan_validation_each_axis_and_normalization]`. Mỗi space chọn một trong hai: xóa ngay, không qua khôi phục `[AC-16; lifecycle.rs::account_closure_choosing_delete_deletes_immediately, lifecycle.rs:383, 2626]`; hoặc chờ chuyển chủ tối đa 7 ngày ở chế độ chỉ xem — không thêm/xóa/đổi — kết nối kịp thì chép rồi mới đổi chủ, quá hạn thì xóa space, không recovery hold `[CTO 9; AC-49; lifecycle.rs::account_closure_pending_copy_commit_and_token_order, account_closure_commit_at_deadline_rejected_and_timeout_deletes]`. Không bắt chuyển xong mới được đóng `[AC-16, AC-49]`.
- Xóa nền hoàn tất ≤30 ngày kể từ `closed_at`, không gia hạn `[CTO 9; account_closure.rs:41-43]`. Token provider cần cho xóa giữ dạng mã hóa, phạm vi chỉ-xóa, tới khi xóa terminal (provider xác nhận từng mục) hoặc legal hold; quá 30 ngày chưa terminal là vi phạm hạn phải leo thang, email vẫn không thả `[CTO 9]`.
- Email cách ly 30 ngày sau đóng, chỉ thả khi hết cách ly và xóa đã terminal; legal hold thì giữ theo hold `[CTO 9]`. Đăng ký lại sau thả là tài khoản hoàn toàn mới, ID mới `[CTO 9]`.
- Thông báo/lời mời đang chờ phân giải theo account ID và bị hủy khi đóng `[CTO 9]`. Chỉ nói "đã xóa xong" khi provider xác nhận từng mục; thất bại phải nêu phần chưa xóa và cách tự xóa `[CTO 9]`.
- Thứ tự purge `[mở, trong ràng buộc CTO 9]`: cắt quyền truy cập → xóa đối tượng provider theo sổ đăng ký (ADR-0016), xác minh từng mục, lặp tới hết → xóa hàng CSDL theo retention → giữ chứng cứ tối thiểu tombstone/audit `[CTO 10, 13]`. Bước sau không chạy khi bước trước chưa xác minh xong `[mở]`.

## 4. Đổi email

- Còn email cũ: OTP hai phía (email cũ + email mới) + reauth, hiệu lực ngay khi hoàn tất `[CTO 5]`. Không có token xác nhận 24 giờ.
- Mất email cũ: chỉ khởi tạo từ thiết bị tin cậy + mật khẩu két (sinh trắc học không đủ) hoặc khóa khôi phục, cộng OTP email mới `[CTO 5; CTO 4 ngoại lệ reauth; AC-47]`. Chờ 72 giờ mới hiệu lực, thông báo email cũ/mới và thiết bị `[CTO 5]`.
- Phòng thủ trong lúc chờ: thiết bị tin cậy khác và email cũ giữ quyền hủy yêu cầu/thu hồi phòng thủ `[CTO 5]`; mức xác thực đã chốt ở mục 4 — `CancelEmailChange`/`LockAccount` chỉ bằng email cũ/OTP đơn thuần bị từ chối `[CTO 4]`, khóa phòng thủ bằng thiết bị tin cậy + reauth grant `LockAccount` hoặc cặp OTP email cũ + passkey tươi user-verified đúng goal `[CTO 4]`. Assertion OTP gắn mục đích, cửa sổ trần theo policy `[email_change.rs:599-662, 1652]`.
- Trong lúc chờ, ở nhóm phòng thủ phía khởi tạo chỉ qua được `CancelEmailChange` (qua mọi thiết bị); phía khởi tạo không được `LockAccount`/`UnlockAccount`/`RevokeDevice`/`RevokeMember` — bốn enum này chỉ qua từ thiết bị khác phía khởi tạo, trục `Unknown` cũng bị cấm như phía khởi tạo, và vẫn phải qua trust/method/evidence `[CTO 5; sensitive_action.rs::AccountRestriction]`. Trục khởi tạo lấy từ aggregate đổi email (`pending.initiated_by_device`, qua `restriction()`) trong cùng giao dịch, cấm chép từ request; `Known(None)` là khóa khôi phục trên máy lạ, presenter không thiết bị là phía khởi tạo; ảnh chụp lệch trục là `SnapshotMismatch` `[CTO 5; email_change.rs::restriction]`.
- Chặn trong lúc chờ 72 giờ theo trục thiết bị khởi tạo và toàn tài khoản như bảng mục 5 `[CTO 5]`; vẫn cho xem, tạo space máy chính và upload chỉ vào space không có thành viên khác nếu còn quota, không mời ai vào trong lúc chờ `[CTO 5]`.
- Sau hủy: cooldown 24 giờ mới khởi tạo lại, trần 3 lần khởi tạo/30 ngày/tài khoản tính cả lần hủy/hết hạn/hoàn tất, cooldown chặn cả hai đường `[CTO 5]`.
- Lịch sử khởi tạo (`initiation_history`) và mốc hủy cuối (`last_cancelled_at`) là một phần bản ghi aggregate, phải lưu bền nguyên tử cùng giao dịch/CAS `generation` với hiệu ứng và khôi phục exact khi dựng lại; migration 0012 chưa có cột cho hai trường này nên G1 phải bổ sung cột + backfill fail-closed trước khi nối persistence thật `[CTO 5; email_change.rs:280-289, AccountEmailChange::to_record]`. Hàng lưu trữ thiếu trường (cột `NULL`/không đọc được) là `InvalidRecord` và đóng băng đường đổi email của tài khoản đó, cấm mặc định lịch sử rỗng/mốc hủy `None` `[CTO 5; email_change.rs::AccountEmailChangeRecord::from_storage]`. Neo độ dài lịch sử vào `generation` khi dựng lại chỉ chặn sửa đưa độ dài ra ngoài biên áp dụng được; đóng residual cần neo ngoài bản ghi ở G1 trước khi tin cooldown/trần khôi phục `[CTO 5]`.
- Đổi xong: thu hồi phiên gắn email cũ; passkey/thiết bị/khóa/gói giữ theo account ID; email cũ không đăng nhập, không nhận lời mời `[CTO 5]`. Mời/thông báo đang chờ gắn account ID, không gắn email `[CTO 9]`.

## 5. Sao lưu (việc 9, phần còn mở)

- Sàn tối thiểu 2 bản hoàn chỉnh đã xác minh theo miền lỗi độc lập, cấu hình 2–5, cộng 1 bản đang ghi; không xóa bản hoàn chỉnh cuối trước khi bản mới xác minh `[CTO 7]`. Sổ bản sao lưu ghi trước khi tải như sổ đối tượng ADR-0016, bản dở không tính vào sàn `[mở]`.
- Pin tối đa 30 ngày tuyệt đối, không gia hạn, pin lại không đặt lại đồng hồ; hết pin bản trở lại vòng đời thường/purge, pin không phá sàn 2 bản `[CTO 7]`.
- Đổi đích: reauth + thông báo; không xóa bản đích cũ tới khi đích mới có ≥1 bản hoàn chỉnh, chỉ coi xong khi đạt sàn 2 bản `[CTO 7]`. Tắt sao lưu cần reauth + thông báo `[CTO 7]`.
- Xoay mật khẩu/khóa hoặc thu hồi thiết bị đã chạm bản sao lưu: bản cũ purge hoặc mã hóa lại/bọc lại và xác minh, không giữ bản mở được bằng vật liệu cũ `[CTO 7]`; nghi lộ áp ma trận fail-closed, hợp mọi dòng khớp `[CTO 7]`.

## 6. Thứ tự khóa hàng

Mở rộng thứ tự ADR-0016 mục 5, không đổi thứ tự đã ghi `[mở]`: đầu sổ registry thiết bị → đầu sổ lớp trước theo thứ tự đóng tài khoản → đổi email → chuyển chủ/vòng đời space → sao lưu → upload → xóa tệp → đầu sổ vé theo `account_id` tăng dần → hàng vé/dấu → hàng sổ đối tượng theo object ID → audit/outbox sau cùng. Worker claim khóa hàng việc trước khi khóa bất kỳ đầu sổ nào, và không giữ khóa CSDL khi gọi provider; hiệu ứng ngoài qua outbox `[mở]`. Cần khóa ngược thứ tự thì rollback, làm giao dịch mới `[ADR-0016]`.

## Để Smith quyết

- Retention chứng cứ tối thiểu sau đóng tài khoản và căn cứ pháp lý (G6) `[CTO 9, 13, 15]`.
- Wording hiển thị khôi phục space 24 giờ và đóng tài khoản ngay không mở lại (không hứa khôi phục sau hạn, không hứa hủy đóng) `[CTO 9]`.
