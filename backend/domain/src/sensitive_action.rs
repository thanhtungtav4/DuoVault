//! Cổng xác thực lại cho thao tác nhạy cảm (spec §4.4, FR-02b, AC-46,
//! AC-47, AC-51).
//!
//! Đăng nhập OTP email chỉ đủ dùng tài khoản ở mức thấp; mọi thao tác
//! phá hủy/nhạy cảm trong danh sách đóng §4.4 phải qua cổng này ở
//! server: thiết bị tin cậy (máy chính ở các thao tác ghi rõ dưới đây)
//! và xác thực lại tươi bằng mật khẩu két hoặc sinh trắc học tập hiện
//! tại ngay trước thao tác. Kẻ chiếm email trên máy lạ (AC-51) không có
//! thiết bị tin cậy lẫn xác thực lại nên bị từ chối toàn bộ danh sách.
//! OTP và passkey **không bao giờ** là xác thực lại ở cổng này.
//!
//! Module này chỉ là cổng bảo đảm: nó không chứa máy trạng thái đổi
//! email/OTP/cảnh báo/đăng ký thiết bị/xóa tài khoản thật (vòng đời
//! đổi email ở [`crate::email_change`]), không phân quyền vai trò/
//! trạng thái (cổng quyền đích riêng vẫn bắt buộc, xem bất biến tầng
//! gọi), không chứa địa chỉ email/PII, tên tệp hay tham số cấu hình
//! nào — đích chỉ là định danh. Riêng `ChangeEmail` gắn kết đích bằng
//! cặp danh tính email hiện tại/đích
//! ([`crate::ids::EmailIdentityId`], không phải địa chỉ): grant cấp
//! cho một cặp không dùng được cho cặp khác. Một grant là **một** thao
//! tác trên **một** đích; không có batch.
//!
//! # Bảng yêu cầu đóng
//!
//! Bảng này đóng trong domain, khớp exhaustive, không cấu hình nới
//! được:
//!
//! - **Máy chính tin cậy** ([`DeviceTrustState::TrustedPrimary`]) +
//!   [`ReauthenticationMethod::VaultPassword`] hoặc
//!   [`ReauthenticationMethod::BiometricCurrentSet`]:
//!   [`SensitiveAction::DeleteAccount`], `DeleteSpace`, `DeleteItem`,
//!   `RevokeMember`, `ChangeSpaceConfiguration`, `TransferOwnership`,
//!   `DisconnectCloud`, `TransferVault`, `DisableBackup`. Spec §4.4
//!   chỉ đòi thiết bị tin cậy cho cả danh sách, không phân biệt máy
//!   chính/phụ; cả 9 thao tác này đóng fail-closed ở máy chính, chờ
//!   Smith chốt thiết bị phụ được làm thao tác nào (nếu có) — không
//!   chỉ `DeleteAccount`/`DisconnectCloud`.
//! - **Bất kỳ thiết bị tin cậy** (chính hoặc phụ) + mật khẩu két hoặc
//!   sinh trắc học: `RevokeDevice`; `ChangeEmail` còn truy cập email cũ
//!   (kèm nghĩa vụ OTP cả hai email, AC-46).
//! - **`ChangeEmail` mất email cũ** (FR-02b, AC-47): chỉ mật khẩu két
//!   trên thiết bị tin cậy, **hoặc** khóa khôi phục — kể cả trên thiết
//!   bị mới/chưa tin cậy, `device_id` có thể `None` (máy lạ chỉ có
//!   phiên OTP) miễn bằng chứng gắn đúng `device_id` đó. Sinh trắc học
//!   bị từ chối ở biến thể này. Kèm nghĩa vụ OTP email mới + chờ an
//!   toàn (thời lượng chờ chờ Smith chốt; domain không mã hóa hằng số
//!   nào cho nó).
//! - Khóa khôi phục bị từ chối ở mọi thao tác khác. Phiên chỉ-OTP/chỉ-
//!   passkey (không bằng chứng xác thực lại) bị từ chối toàn bộ §4.4;
//!   thiết bị tin cậy mà chưa xác thực lại tươi cũng bị từ chối.
//! - Hạn chế [`AccountRestriction::PendingEmailChangeWithoutOldEmail`]
//!   chặn `DeleteAccount`, `TransferOwnership`, `TransferVault` và
//!   `ChangeEmail` trong thời gian chờ; các thao tác còn lại trong enum
//!   không bị chặn thêm bởi hạn chế này. Ở đường thường
//!   ([`authorize_sensitive_action`]) hạn chế này chặn **mọi**
//!   `ChangeEmail`, kể cả thử lại exact của lần khởi tạo đang chờ:
//!   không cờ nào của caller miễn hạn chế. Ngoại lệ duy nhất là đường
//!   riêng [`authorize_pending_email_change_retry`] dưới đây, chỉ mint
//!   grant thử lại khi hạn chế đang là đúng
//!   `PendingEmailChangeWithoutOldEmail` thật và mọi trục gắn kết khớp
//!   exact; grant đó mang cờ thử lại riêng và aggregate đổi email chỉ
//!   nhận nó cho `AlreadyPending` của đúng lần chờ đã ghi, không bao
//!   giờ cho khởi tạo mới. Căng thẳng đã ghi, chờ Smith:
//!   AC-47 nói chung "các thao tác nhạy cảm bị chặn trong thời gian
//!   chờ", trong khi FR-02b liệt kê hẹp hơn (thêm thiết bị, xóa tài
//!   khoản, chuyển chủ, chuyển két, đổi email lần nữa); cổng hiện theo
//!   danh sách FR-02b (thêm thiết bị không nằm trong enum này), Smith
//!   cần chốt câu chung của AC-47 có mở rộng tập bị chặn hay không.
//! - Mọi `Unknown` (tài khoản, độ tin cậy, phiên, hạn chế, phương thức)
//!   đều fail-closed.
//!
//! Chênh lệch đã ghi, chờ Smith: security-rules §5.3 liệt kê "thêm
//! thiết bị, xuất két" là thao tác nhạy cảm nhưng §4.4 không có hai
//! thao tác đó, nên enum đóng này **không** có chúng; thêm vào cần
//! Smith chốt spec trước, không tự suy ra từ tài liệu quy chuẩn.
//! Riêng thêm thiết bị ở [`crate::device_registry`]: khẳng định phê
//! duyệt của thiết bị tin cậy không mang phương thức xác thực lại
//! nên domain không kiểm được yêu cầu xác thực lại của §5.3 cho
//! đường đó, và phê duyệt không tự chứng minh xác thực lại.
//!
//! # Thứ tự kiểm cố định
//!
//! [`authorize_sensitive_action`] kiểm đúng thứ tự sau, và test khóa
//! thứ tự này:
//!
//! 1. Chính sách hợp lệ (`max_reauthentication_window_secs` dương).
//! 2. Tài khoản đang hoạt động.
//! 3. Hạn chế đổi email mất email cũ (và hạn chế `Unknown` chặn mọi).
//! 4. Thiết bị/phiên: độ tin cậy, tính nhất quán ngữ cảnh (thiết bị
//!    tin cậy phải có `device_id` và phiên thiết bị tin cậy; phiên
//!    chỉ-OTP/chỉ-passkey không bao giờ được trình bày thành thiết bị
//!    tin cậy/máy chính; phiên thiết bị tin cậy trên thiết bị chưa tin
//!    cậy là mâu thuẫn), mức tin cậy đủ cho thao tác, đích hợp lệ
//!    (chuyển két tới chính máy nguồn bị từ chối; thu hồi chính thiết
//!    bị đang dùng đóng fail-closed chờ Smith).
//! 5. Phương thức xác thực lại được phép cho thao tác + mức tin cậy
//!    (thiếu bằng chứng là từ chối tại bước này).
//! 6. Gắn kết bằng chứng với ngữ cảnh + thao tác + đích, **trước** cửa
//!    sổ: lệch bất kỳ trường nào là
//!    [`SensitiveActionDenial::EvidenceMismatch`] kể cả khi bằng chứng
//!    cũng đã quá hạn. Ngữ cảnh/bằng chứng mâu thuẫn không bao giờ lấy
//!    phía cao hơn.
//! 7. Độ dài cửa sổ bằng chứng (checked) không vượt trần chính sách.
//! 8. Cửa sổ chứa `now`: `observed_at <= now < valid_until`; bằng chứng
//!    trong tương lai bị từ chối, không dung sai lệch đồng hồ.
//!
//! # Thử lại khởi tạo đổi email đang chờ (đường riêng)
//!
//! [`authorize_pending_email_change_retry`] là đường mint duy nhất cho
//! thử lại exact của lần khởi tạo mất email cũ đang chờ an toàn. Nó
//! **không** nhận `action`/biến thể tự do và không nhận cờ miễn hạn
//! chế: caller trình [`PendingEmailChangeRetryBinding`] và cổng tự
//! dựng `ChangeEmail { WithoutOldEmailAccess, current_email,
//! new_email }` từ binding. Binding phải suy từ bản ghi
//! `last_operation`/`pending_change` của aggregate trong cùng giao
//! dịch, không chép từ request, và chỉ được gọi sau khi sổ khử trùng
//! lặp của tầng gọi cùng bản ghi đã nhận diện exact thao tác cuối
//! (cùng UUID + fingerprint mọi trục, lần chờ đúng `change_id`); định
//! danh không còn là thao tác cuối (A-B-A) bị sổ chặn **trước** khi
//! mint. Cổng tự thân không chứng minh được nguồn gốc binding nên
//! aggregate kiểm lại cờ thử lại + fingerprint + lần chờ khi trình
//! grant: binding bịa không khởi tạo mới được và không nhận
//! `AlreadyPending` của lần chờ khác.
//!
//! Thứ tự kiểm của đường thử lại khóa bằng test: chính sách dương →
//! tài khoản `Active` → hạn chế đúng
//! `PendingEmailChangeWithoutOldEmail` (`Unknown` là
//! `RestrictionUnknown`, `None` là `AccountRestricted` — đường này
//! chỉ dùng khi đang chờ thật) → thiết bị/phiên như đường thường →
//! thiếu bằng chứng là `ReauthenticationRequired`, phương thức mật
//! khẩu két trên thiết bị tin cậy hoặc khóa khôi phục kể cả máy lạ
//! (sinh trắc học `ReauthenticationMethodNotAllowed`, `Unknown`
//! `ReauthenticationMethodUnknown`) → gắn kết exact mọi trục
//! (ngữ cảnh/binding/bằng chứng cùng tài khoản + thiết bị, bằng chứng
//! đúng UUID thao tác + phương thức của binding + action tự dựng,
//! lệch là `EvidenceMismatch`) → độ dài cửa sổ checked không vượt
//! trần chính sách → `observed_at <= now < valid_until`. Bằng chứng
//! tiêu hao theo giá trị kể cả khi bị từ chối. Grant thử lại mang
//! [`SensitiveActionGrant::is_pending_email_change_retry`] `true` và
//! nghĩa vụ exact `[VerifyNewEmailOtp, EmailChangeSafetyWait]`; grant
//! đường thường luôn mang cờ `false`.
//!
//! Thử lại áp dụng còn email cũ không cần đường riêng (bất đối xứng có
//! chủ đích): sau áp dụng aggregate về `Idle`/hạn chế `None` nên grant
//! tươi mint ở đường thường với cùng UUID và cờ `false`.
//!
//! # Quan hệ với bằng chứng cũ ở lifecycle/item_deletion
//!
//! Module này là **nguồn sự thật** về yêu cầu bảo đảm.
//! [`crate::lifecycle::SensitiveOperationEvidence`] và
//! [`crate::item_deletion::ItemSensitiveEvidence`] chỉ là **biên nhận
//! gắn kết** cho aggregate tương ứng; tự thân chúng không chứng minh
//! mức xác thực lại nào. Đường mint biên nhận cho thao tác chồng lấp
//! là chuyển đổi đóng tiêu hao grant
//! ([`SensitiveActionGrant::into_lifecycle_evidence`],
//! [`SensitiveActionGrant::into_item_evidence`]) với ánh xạ tường minh:
//! `DeleteSpace` → `SensitiveOperationKind::DeleteSpace`;
//! `TransferOwnership` → `TransferOwnership`/`BeginTransferCopy`/
//! `CommitTransfer` (mỗi bước một grant riêng, tầng gọi chọn bước
//! nhưng chỉ trong tập cho phép của thao tác, và vai gắn trong ý định:
//! `TransferOwnership` đòi người nhận khác chủ thể — grant của chủ —
//! còn `BeginTransferCopy`/`CommitTransfer` đòi người nhận chính là
//! chủ thể — grant của người nhận tự xác thực lại; grant của vai này
//! không mint biên nhận của vai kia);
//! `DeleteAccount` → `CloseAccountDeleteSpace`/
//! `AccountClosureTransfer` (mỗi space một grant riêng, space đích
//! tường minh); `ChangeSpaceConfiguration` → `ChangeDeleteMode`;
//! `DeleteItem` → `ItemSensitiveKind::DeleteItem` (không
//! `RestoreItem`/`WithdrawOwnItemsOnLeave`). Grant không mint hai lần:
//! chuyển đổi tiêu hao grant kể cả khi bị từ chối. Các kind còn lại
//! (`Recover`, `ExtendSpace`, `ClearSecurityLock`, `ClearCloudLock`,
//! `ResolveOverLimit`, `RestoreItem`, `WithdrawOwnItemsOnLeave`) không
//! được nới qua cổng này; yêu cầu bảo đảm cho chúng là điểm mở chờ
//! Smith. Rủi ro tồn dư: trường của hai kiểu biên nhận cũ còn `pub`
//! nên tầng gọi vẫn dựng trực tiếp được; bất biến tầng gọi cấm điều
//! đó, thu hẹp visibility là refactor riêng.
//!
//! Đích tiêu thụ khử trùng lặp: sổ
//! [`crate::operation_ledger::AccountOperationLedger`] của tài
//! khoản — cặp UUID trùng có chủ đích là một mục duy nhất mang cả
//! họ chính + `sensitive_action` (sáu ngoại lệ tiêu hao cộng
//! `DeleteAccount` cặp đóng tài khoản); Sensitive đứng một mình
//! chỉ `DeleteSpace`/`DeleteItem`/`ChangeSpaceConfiguration`/
//! `TransferOwnership`. Nửa thao tác chính phía space của bốn thao
//! tác đó (cộng grant `DeleteAccount` từng space) là mục mang cả
//! `sensitive_action` ở sổ
//! [`crate::space_operation_ledger::SpaceOperationLedger`] của
//! space, cùng UUID, ghi cùng giao dịch. Hai sổ không cấp grant,
//! không thay cổng §4.4 này. Module này không đổi hành vi/API vì
//! đích đó.
//!
//! # Bất biến phía tầng gọi
//!
//! Domain thuần chỉ quyết định trên giá trị được truyền vào; các bất
//! biến sau thuộc tầng gọi (xem thêm [`crate`]):
//!
//! - Server suy ngữ cảnh, độ tin cậy, hạn chế, bằng chứng và `now` từ
//!   CSDL/server trong cùng giao dịch với hiệu ứng, không bao giờ từ
//!   request hay đồng hồ máy khách. Phiên chỉ-OTP không bao giờ ánh xạ
//!   thành thiết bị tin cậy/máy chính.
//! - Chỉ mint [`VerifiedReauthentication`] sau khi server đã xác minh
//!   khẳng định thiết bị/khóa khôi phục (cơ chế thẩm định ở G2);
//!   `observed_at` là giờ server xác minh. Không bí mật nào (mật khẩu
//!   két, khóa khôi phục, sinh trắc học) chạm server, domain hay log.
//! - Tiêu hao [`SensitiveOperationId`] lần đầu nguyên tử và vĩnh viễn
//!   chống A-B-A trong cùng giao dịch/CAS với hiệu ứng + audit +
//!   outbox, theo khóa khử trùng lặp `(account_id, operation UUID)`:
//!   cùng một tài khoản, một UUID không tái dùng giữa
//!   [`SensitiveOperationId`], [`crate::ids::DeviceOperationId`],
//!   [`crate::ids::EmailChangeOperationId`],
//!   [`crate::ids::MembershipOperationId`],
//!   [`crate::ids::CloudConnectionOperationId`],
//!   [`crate::ids::AccountClosureOperationId`],
//!   [`crate::ids::VaultBackupOperationId`] và
//!   [`crate::ids::VaultTransferOperationId`] cho thao tác khác
//!   (cặp UUID trùng nhau có chủ đích của cùng một thao tác là một
//!   mục sổ duy nhất). **Sáu ngoại lệ tiêu hao**, cả sáu chỉ cho thử
//!   lại exact còn là thao tác cuối đã ghi, fingerprint mọi trục
//!   exact, trình grant tươi cùng UUID, chỉ nhận kết cục đã ghi:
//!   không tiêu hao lại, sổ khử trùng lặp không coi lượt exact này
//!   là xung đột, không hiệu ứng mới, không sửa sổ/bản ghi. Ngoại
//!   lệ thứ nhất là đổi email: khởi tạo đang chờ còn đúng
//!   `change_id` của lần chờ, khởi tạo qua đường thử lại riêng, áp
//!   dụng qua đường thường, nhận `AlreadyPending`/
//!   `AlreadyApplied`. Ngoại lệ thứ hai là thu hồi thiết bị
//!   FR-02 ([`crate::device_registry`]): thử lại thu hồi exact còn
//!   là thao tác cuối của sổ thiết bị trình grant `RevokeDevice`
//!   tươi cùng UUID nhận `AlreadyApplied`. Ngoại lệ thứ ba là thu
//!   hồi thành viên FR-06 ([`crate::membership`]): thử lại thu hồi
//!   exact còn là thao tác cuối của aggregate tư cách thành viên
//!   trình grant `RevokeMember` tươi cùng UUID nhận
//!   `AlreadyApplied`, không xoay epoch lần hai. Ngoại lệ thứ tư là
//!   ngắt kết nối cloud FR-11/§4.4 ([`crate::cloud_connection`]):
//!   thử lại ngắt exact còn là thao tác cuối của aggregate kết nối
//!   cloud trình grant `DisconnectCloud` tươi cùng UUID (trùng
//!   [`crate::ids::CloudConnectionOperationId`] của thao tác ngắt)
//!   nhận `AlreadyApplied`, không khóa space/hủy token lần hai.
//!   Ngoại lệ thứ năm là tắt sao lưu két FR-13
//!   ([`crate::vault_backup`]): thử lại tắt exact còn là thao tác
//!   cuối của aggregate sao lưu két trình grant `DisableBackup`
//!   tươi cùng UUID (trùng [`crate::ids::VaultBackupOperationId`]
//!   của thao tác tắt) nhận `AlreadyApplied`, không hủy lịch/dọn
//!   bản dở lần hai. Ngoại lệ thứ sáu là khởi tạo chuyển két
//!   FR-02a ([`crate::vault_transfer`]): grant `TransferVault`
//!   tiêu thụ **lúc khởi tạo** lần chuyển (máy trình = máy nguồn =
//!   máy chính, đích trong grant, UUID trùng
//!   [`crate::ids::VaultTransferOperationId`] của thao tác khởi
//!   tạo), không phải lúc promote — promote tiêu hao token hoàn
//!   tất mint tại `confirm_receipt`, không grant, không tiêu hao
//!   lại định danh nhạy cảm. Thử lại khởi tạo exact còn là thao
//!   tác cuối của aggregate chuyển két trình grant `TransferVault`
//!   tươi cùng UUID nhận `AlreadyApplied`, không khởi tạo lần
//!   chuyển thứ hai.
//!   Thử lại promote chuyển máy chính trực tiếp không trình grant
//!   (chỉ biên nhận `ExactRetry` tươi) nên không phải ngoại lệ tiêu
//!   hao; thử lại exact xác nhận đóng tài khoản FR-15/R9
//!   ([`crate::account_closure`]) cũng chỉ trình biên nhận
//!   `ExactRetry` không grant nên không phải ngoại lệ tiêu hao thứ
//!   bảy — grant `DeleteAccount` cấp tài khoản của lần đóng mới do
//!   aggregate đóng tài khoản tiêu hao (kiểm lại máy chính/phương
//!   thức/nghĩa vụ rỗng/cờ thử lại `false`/UUID trùng thao tác/cửa sổ
//!   theo trần [`crate::account_closure::AccountClosurePolicy`], trần
//!   hiệu dụng là trần nhỏ hơn với [`SensitiveActionPolicy`]), còn
//!   grant từng space `CloseAccountDeleteSpace`/
//!   `AccountClosureTransfer` vẫn chuyển đổi sang biên nhận vòng đời
//!   như dưới; đăng
//!   ký thiết bị, chuyển máy chính từ bản sao lưu, hoàn tất tham
//!   gia, tự rời, rời hệ thống, tạo/sức khỏe/kết nối lại cloud, cấu
//!   hình/bắt đầu/hoàn tất/dọn dẹp/khôi phục sao lưu két không
//!   dùng [`SensitiveOperationId`]
//!   chút nào. Khác bất kỳ trục nào là
//!   xung đột; định danh không còn là thao tác cuối (A-B-A) bị sổ
//!   chặn trước khi mint grant. Bị từ chối ở bất kỳ cổng nào thì
//!   không tiêu hao định danh thao tác và không đổi sổ, nhưng bằng
//!   chứng/grant/khẳng định đã trình bị cháy (không dùng cho đích/
//!   thao tác khác); thử lại bằng bằng chứng tươi cùng UUID được vì
//!   chưa tiêu hao. Thử lại đúng thao tác/đích/tham số ngoài sáu
//!   ngoại lệ trên chỉ sau khi kiểm lại quyền hiện tại và bằng
//!   chứng tươi.
//! - Cả cổng quyền đích (vai trò/trạng thái/quyền thành viên) lẫn cổng
//!   này đều bắt buộc; lỗi ra ngoài generic duy nhất
//!   ([`SensitiveActionDenial::public_code`]) để tránh oracle IDOR,
//!   cấm đưa `Display`/`Debug` của lỗi/bằng chứng/grant ra API hay log.
//! - Cảnh báo chủ tài khoản khi bị từ chối trên máy lạ (AC-51) và
//!   rate-limit thuộc tầng gọi; domain không phát cảnh báo.
//! - Grant chỉ dùng trong giao dịch đã cấp và trước `valid_until`;
//!   grant giữ trong bộ nhớ qua request/giao dịch khác là vi phạm hợp
//!   đồng. Grant không `Clone`/`Copy`/`Serialize` (domain không phụ
//!   thuộc serde) và `Debug` đã che; bằng chứng cũng vậy. Grant
//!   `ChangeEmail` phải trình cho aggregate
//!   [`crate::email_change`] đúng cặp danh tính email đã gắn trong
//!   thao tác, cùng UUID thao tác với
//!   [`crate::ids::EmailChangeOperationId`] của lần áp dụng/khởi tạo;
//!   aggregate kiểm lại gắn kết, nghĩa vụ, phương thức/thiết bị và
//!   cửa sổ, grant một mình không đổi email. Grant thử lại khởi tạo
//!   đang chờ chỉ mint từ binding suy từ bản ghi
//!   `last_operation`/`pending_change` trong cùng giao dịch sau khi sổ
//!   và bản ghi nhận diện exact (xem mục đường riêng ở trên); cờ thử
//!   lại trên grant do cổng đóng dấu theo đường mint, caller không tự
//!   đặt được. Grant `RevokeDevice` trình cho
//!   aggregate [`crate::device_registry`] cùng UUID với
//!   [`crate::ids::DeviceOperationId`] của thao tác; aggregate kiểm
//!   lại cửa sổ grant theo trần
//!   [`crate::device_registry::DeviceRegistryPolicy`] nên hai trần
//!   cửa sổ ([`SensitiveActionPolicy`] lúc mint, trần sổ thiết bị
//!   lúc trình) phải phối hợp ở tầng cấu hình: trần hiệu dụng cho
//!   grant thu hồi là trần nhỏ hơn trong hai trần. Grant
//!   `TransferVault` trình cho aggregate [`crate::vault_transfer`]
//!   lúc khởi tạo chuyển két cùng UUID với
//!   [`crate::ids::VaultTransferOperationId`] của thao tác khởi
//!   tạo; aggregate kiểm lại gắn kết máy nguồn = máy chính/đích/
//!   phương thức/nghĩa vụ rỗng/cờ thử lại `false` và cửa sổ theo
//!   trần [`crate::vault_transfer::VaultTransferPolicy`] nên trần
//!   hiệu dụng cho grant đó là trần nhỏ hơn trong hai trần
//!   ([`SensitiveActionPolicy`] lúc mint, trần chuyển két lúc
//!   trình); promote sau đó không trình grant này nữa. Grant `RevokeMember`
//!   trình cho aggregate [`crate::membership`] cùng UUID với
//!   [`crate::ids::MembershipOperationId`] của thao tác thu hồi;
//!   đích thành viên suy từ grant, không có tham số đích tự do,
//!   aggregate kiểm lại chủ/thiết bị chính/quyền vòng đời
//!   `RevokeOrConfigure`, nghĩa vụ rỗng, cờ thử lại đổi email
//!   `false` và cửa sổ theo trần
//!   [`crate::membership::MembershipPolicy`] nên trần hiệu dụng
//!   cho grant đó cũng là trần nhỏ hơn trong hai trần
//!   ([`SensitiveActionPolicy`] lúc mint, trần tư cách thành viên
//!   lúc trình). Thu hồi không grant §4.4 bị chặn: hoàn tất tham
//!   gia và tự rời không dùng grant này và không được giả danh
//!   thành thu hồi. Grant `DisconnectCloud` trình cho aggregate
//!   [`crate::cloud_connection`] cùng UUID với
//!   [`crate::ids::CloudConnectionOperationId`] của thao tác ngắt;
//!   đích kết nối suy từ grant, không có tham số đích tự do,
//!   aggregate kiểm lại chủ/thiết bị chính/nghĩa vụ rỗng/cờ thử lại
//!   đổi email `false` và cửa sổ theo trần
//!   [`crate::cloud_connection::CloudConnectionPolicy`] nên trần hiệu
//!   dụng cho grant đó cũng là trần nhỏ hơn trong hai trần
//!   ([`SensitiveActionPolicy`] lúc mint, trần kết nối cloud lúc
//!   trình). Ngắt kết nối không grant §4.4 bị chặn: sức khỏe broker
//!   và kết nối lại không dùng grant này và không được giả danh thành
//!   ngắt bởi chủ.
//!
//! # Điểm chờ Smith, đóng fail-closed
//!
//! Thiết bị phụ được làm thao tác nào trong 9 thao tác máy-chính hiện
//! tại (§4.4 chỉ đòi thiết bị tin cậy, không phân biệt máy chính/phụ);
//! căng thẳng AC-47 câu chung "các thao tác nhạy cảm bị chặn" trong
//! chờ an toàn đổi email vs danh sách hẹp FR-02b (hiện theo FR-02b);
//! batch nhiều đích; hạng mục cấu hình space nào cần máy chính; thu
//! hồi chính thiết bị đang dùng; chênh lệch thêm thiết bị/xuất két
//! giữa security-rules §5.3 và §4.4; mặt được phép của phiên OTP mức
//! thấp; thời lượng chờ an toàn đổi email; giá trị cửa sổ xác thực
//! lại (trần chính sách do tầng gọi truyền, domain không có mặc định
//! hay hằng số; chặn trên của trần thuộc tầng cấu hình khi Smith chốt
//! số, xem [`SensitiveActionPolicy`]).
//!
//! ```compile_fail
//! use duovault_domain::sensitive_action::VerifiedReauthentication;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedReauthentication>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::sensitive_action::SensitiveActionGrant;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SensitiveActionGrant>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::sensitive_action::SensitiveActionPolicy;
//! let _policy = SensitiveActionPolicy::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::sensitive_action::PendingEmailChangeRetryBinding;
//! let _binding = PendingEmailChangeRetryBinding::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::sensitive_action::VerifiedReauthentication;
//! let _evidence = VerifiedReauthentication::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::sensitive_action::SensitiveActionGrant;
//! let _grant = SensitiveActionGrant::default();
//! ```

use std::fmt;

use thiserror::Error;

use crate::ids::{
    AccountId, CloudConnectionId, DeviceId, EmailIdentityId, ItemId, ItemOperationId,
    LifecycleOperationId, SensitiveOperationId, SpaceId,
};
use crate::invite::UnixSeconds;
use crate::item_deletion::{ItemSensitiveEvidence, ItemSensitiveKind};
use crate::lease::AccountState;
use crate::lifecycle::{SensitiveOperationEvidence, SensitiveOperationKind};

const PUBLIC_CODE: &str = "sensitive_action.not_available";

/// Biến thể đổi email (FR-02b). Không mang địa chỉ email nào: email là
/// dữ liệu cá nhân, domain chỉ cần biết còn truy cập email cũ hay không
/// để áp đúng bảng yêu cầu và nghĩa vụ đóng.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EmailChangeVariant {
    /// Còn truy cập email cũ: OTP cả hai email, hiệu lực ngay (AC-46).
    WithOldEmailAccess,
    /// Mất email cũ: mật khẩu két trên thiết bị tin cậy hoặc khóa khôi
    /// phục, OTP email mới, chờ an toàn có thể hủy (AC-47).
    WithoutOldEmailAccess,
}

/// Thao tác nhạy cảm §4.4, enum đóng đúng danh sách spec. Đích chỉ là
/// định danh; không địa chỉ email/PII, tên tệp hay tham số cấu hình.
/// Một giá trị là một thao tác trên một đích — không batch.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SensitiveAction {
    DeleteAccount,
    DeleteSpace {
        space: SpaceId,
    },
    DeleteItem {
        space: SpaceId,
        item: ItemId,
    },
    RevokeMember {
        space: SpaceId,
        member: AccountId,
    },
    RevokeDevice {
        target_device: DeviceId,
    },
    ChangeSpaceConfiguration {
        space: SpaceId,
    },
    TransferOwnership {
        space: SpaceId,
        recipient: AccountId,
    },
    DisconnectCloud {
        connection: CloudConnectionId,
    },
    /// Chuyển két sang máy chính mới; máy nguồn là thiết bị trong ngữ
    /// cảnh, đích trùng nguồn bị từ chối.
    TransferVault {
        destination_device: DeviceId,
    },
    /// Đổi email FR-02b, gắn kết đích: `current_email` là danh tính
    /// email hiện tại của tài khoản và `new_email` là danh tính đích
    /// (chỉ định danh, không địa chỉ email/PII). Grant cấp cho cặp
    /// danh tính này không dùng được cho cặp khác; aggregate vòng đời
    /// ([`crate::email_change`]) kiểm lại đúng cặp này khi áp dụng/
    /// khởi tạo.
    ChangeEmail {
        variant: EmailChangeVariant,
        current_email: EmailIdentityId,
        new_email: EmailIdentityId,
    },
    DisableBackup,
}

/// Độ tin cậy của thiết bị đang trình thao tác, do server suy. Phiên
/// chỉ-OTP trên máy lạ là [`DeviceTrustState::Untrusted`] với
/// `device_id` có thể `None`, không bịa thiết bị.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceTrustState {
    /// Máy chính tin cậy (két nằm trên thiết bị này).
    TrustedPrimary,
    /// Thiết bị tin cậy không phải máy chính.
    TrustedSecondary,
    /// Thiết bị mới/chưa tin cậy, hoặc máy lạ không có thiết bị đăng ký.
    Untrusted,
    /// Thiết bị đã bị thu hồi.
    Revoked,
    /// Không tra cứu được. Fail-closed.
    Unknown,
}

/// Cách phiên hiện tại đã xác thực, do server suy. OTP/passkey chỉ đủ
/// mức thấp (§4.4) và không bao giờ tự thành thiết bị tin cậy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionAuthentication {
    OtpOnly,
    PasskeyOnly,
    /// Phiên gắn thiết bị tin cậy đã đăng ký.
    TrustedDevice,
    /// Không khẳng định được. Fail-closed.
    Unknown,
}

/// Hạn chế đang áp lên tài khoản, do server suy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountRestriction {
    None,
    /// Đang trong thời gian chờ an toàn của đổi email mất email cũ:
    /// chặn xóa tài khoản, chuyển chủ, chuyển két và đổi email lần nữa
    /// (FR-02b).
    PendingEmailChangeWithoutOldEmail,
    /// Không tra cứu được. Fail-closed: chặn mọi thao tác.
    Unknown,
}

/// Ngữ cảnh thẩm quyền tại thời điểm xét, do server suy từ CSDL trong
/// cùng giao dịch với hiệu ứng; không trường nào lấy từ request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SensitiveActionContext {
    pub account_id: AccountId,
    pub account_state: AccountState,
    /// Thiết bị đang trình thao tác; `None` cho máy lạ chỉ có phiên OTP
    /// (không bịa thiết bị). Thiết bị tin cậy bắt buộc có `Some`.
    pub device_id: Option<DeviceId>,
    pub device_trust: DeviceTrustState,
    pub session_authentication: SessionAuthentication,
    pub restriction: AccountRestriction,
}

/// Phương thức xác thực lại tươi. OTP và passkey cố ý không có biến thể
/// ở đây: chúng không bao giờ là xác thực lại cho §4.4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReauthenticationMethod {
    VaultPassword,
    /// Sinh trắc học tập hiện tại (`biometryCurrentSet` /
    /// `setInvalidatedByBiometricEnrollment` phía nền tảng).
    BiometricCurrentSet,
    /// Khóa khôi phục, chỉ cho đổi email mất email cũ.
    RecoveryKey,
    /// Không khẳng định được phương thức. Fail-closed.
    Unknown,
}

/// Nghĩa vụ đóng đi kèm grant, tầng gọi phải hoàn tất trong cùng luồng
/// thao tác; domain không thực thi chúng và không mã hóa thời lượng
/// chờ nào.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SensitiveActionObligation {
    /// Xác minh OTP ở cả email cũ và email mới (AC-46).
    VerifyOldAndNewEmailOtp,
    /// Xác minh OTP ở email mới (AC-47).
    VerifyNewEmailOtp,
    /// Chờ an toàn trước khi đổi email có hiệu lực, có thể hủy bởi
    /// email cũ/thiết bị tin cậy (FR-02b; thời lượng chờ Smith chốt).
    EmailChangeSafetyWait,
}

/// Chính sách cửa sổ xác thực lại do tầng gọi truyền tường minh. Giá
/// trị đã chốt ở [`crate::cto_policy::REAUTHENTICATION_WINDOW_SECS`]
/// (CTO-AUTH-01, constructor [`SensitiveActionPolicy::cto`]); không
/// `Default`. [`authorize_sensitive_action`] kiểm
/// `0 < trần <= hằng CTO` trong `validate` ở bước đầu tiên — điểm
/// chặn phủ struct-literal/gán lại trường sau khi dựng; trần vượt
/// hằng CTO (kể cả gần `i64::MAX`) bị từ chối `InvalidPolicy`, không
/// mở cửa sổ phát lại bằng chứng xác thực lại.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SensitiveActionPolicy {
    pub max_reauthentication_window_secs: i64,
}

impl SensitiveActionPolicy {
    /// Trần CTO-AUTH-01: `0 < max_reauthentication_window_secs <=`
    /// [`crate::cto_policy::REAUTHENTICATION_WINDOW_SECS`]. Điểm chặn
    /// duy nhất phủ struct-literal/gán lại trường sau khi dựng.
    pub(crate) fn validate(self) -> Result<(), SensitiveActionDenial> {
        if self.max_reauthentication_window_secs <= 0
            || self.max_reauthentication_window_secs
                > crate::cto_policy::REAUTHENTICATION_WINDOW_SECS
        {
            return Err(SensitiveActionDenial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Gắn kết exact của thử lại khởi tạo đổi email mất email cũ đang chờ
/// an toàn, trình cho [`authorize_pending_email_change_retry`].
///
/// Mọi trường do tầng gọi suy từ bản ghi `last_operation`/
/// `pending_change` của aggregate trong cùng giao dịch, **không** chép
/// từ request, và chỉ trình sau khi sổ khử trùng lặp + bản ghi đã nhận
/// diện exact thao tác cuối đang chờ (đúng `change_id`). Kiểu này cố ý
/// không mang `action`/biến thể tự do hay cờ miễn hạn chế: cổng tự
/// dựng `ChangeEmail { WithoutOldEmailAccess, current_email,
/// new_email }` và đòi hạn chế đang chờ thật. `device_id`/`method` là
/// thiết bị + phương thức của lần khởi tạo đã ghi (khóa khôi phục trên
/// máy lạ có thể `device_id: None`). Không `Default`, `Debug` đã che
/// để không lộ định danh qua log.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PendingEmailChangeRetryBinding {
    pub account_id: AccountId,
    pub operation_id: SensitiveOperationId,
    pub current_email: EmailIdentityId,
    pub new_email: EmailIdentityId,
    pub device_id: Option<DeviceId>,
    pub method: ReauthenticationMethod,
}

impl PendingEmailChangeRetryBinding {
    /// Action cổng tự dựng từ binding: biến thể mất email cũ cố định,
    /// caller không chọn biến thể khác được.
    const fn action(self) -> SensitiveAction {
        SensitiveAction::ChangeEmail {
            variant: EmailChangeVariant::WithoutOldEmailAccess,
            current_email: self.current_email,
            new_email: self.new_email,
        }
    }
}

/// Bằng chứng xác thực lại đã được server xác minh, gắn chặt tài
/// khoản/thiết bị/thao tác/đích/phương thức trong cửa sổ
/// `observed_at <= now < valid_until`.
///
/// Trường riêng tư, không `Clone`/`Copy`/`Serialize`, `Debug` đã che,
/// và không có đường dựng từ bool phía máy khách: đường dựng duy nhất
/// là [`VerifiedReauthentication::from_server_verification`], khẳng
/// định server đã xác minh khẳng định thiết bị/khóa khôi phục. Bằng
/// chứng tiêu hao theo giá trị khi trình cho cổng, kể cả khi bị từ
/// chối — không trình lại cho đích khác.
pub struct VerifiedReauthentication {
    account_id: AccountId,
    device_id: Option<DeviceId>,
    operation_id: SensitiveOperationId,
    action: SensitiveAction,
    method: ReauthenticationMethod,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedReauthentication {
    /// Dựng bằng chứng từ kết quả **server đã xác minh** xác thực lại
    /// (khẳng định thiết bị/khóa khôi phục, cơ chế G2). Đây là khẳng
    /// định của tầng gọi, không phải kiểm chứng của domain: chỉ gọi
    /// sau khi xác minh thật ở server, với `observed_at` là giờ server
    /// xác minh, và không bao giờ từ cờ/bool máy khách gửi lên, OTP
    /// hay passkey. Cổng vẫn kiểm phương thức, gắn kết và cửa sổ.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn from_server_verification(
        account_id: AccountId,
        device_id: Option<DeviceId>,
        operation_id: SensitiveOperationId,
        action: SensitiveAction,
        method: ReauthenticationMethod,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            device_id,
            operation_id,
            action,
            method,
            observed_at,
            valid_until,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn device_id(&self) -> Option<DeviceId> {
        self.device_id
    }

    #[must_use]
    pub const fn operation_id(&self) -> SensitiveOperationId {
        self.operation_id
    }

    #[must_use]
    pub const fn action(&self) -> SensitiveAction {
        self.action
    }

    #[must_use]
    pub const fn method(&self) -> ReauthenticationMethod {
        self.method
    }

    #[must_use]
    pub const fn observed_at(&self) -> UnixSeconds {
        self.observed_at
    }

    #[must_use]
    pub const fn valid_until(&self) -> UnixSeconds {
        self.valid_until
    }
}

/// Grant của cổng: đúng một thao tác trên đúng một đích đã qua xác thực
/// lại tươi. Trường riêng tư, không `Clone`/`Copy`/`Serialize`,
/// `Debug` đã che. Grant chỉ dùng trong giao dịch đã cấp, trước
/// [`SensitiveActionGrant::valid_until`], kèm nghĩa vụ đóng của nó;
/// chuyển đổi sang biên nhận cũ tiêu hao grant. Cờ thử lại khởi tạo
/// đang chờ do đường mint đóng dấu (đường thường `false`, đường
/// [`authorize_pending_email_change_retry`] `true`), caller không tự
/// đặt/sửa được.
pub struct SensitiveActionGrant {
    account_id: AccountId,
    device_id: Option<DeviceId>,
    operation_id: SensitiveOperationId,
    action: SensitiveAction,
    method: ReauthenticationMethod,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
    obligations: &'static [SensitiveActionObligation],
    pending_email_change_retry: bool,
}

impl SensitiveActionGrant {
    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn device_id(&self) -> Option<DeviceId> {
        self.device_id
    }

    #[must_use]
    pub const fn operation_id(&self) -> SensitiveOperationId {
        self.operation_id
    }

    #[must_use]
    pub const fn action(&self) -> SensitiveAction {
        self.action
    }

    #[must_use]
    pub const fn method(&self) -> ReauthenticationMethod {
        self.method
    }

    #[must_use]
    pub const fn observed_at(&self) -> UnixSeconds {
        self.observed_at
    }

    #[must_use]
    pub const fn valid_until(&self) -> UnixSeconds {
        self.valid_until
    }

    /// Nghĩa vụ đóng tầng gọi phải hoàn tất cùng luồng thao tác (rỗng
    /// ngoài đổi email).
    #[must_use]
    pub const fn obligations(&self) -> &'static [SensitiveActionObligation] {
        self.obligations
    }

    /// Grant có mint từ đường thử lại khởi tạo đang chờ
    /// ([`authorize_pending_email_change_retry`]) hay không. Aggregate
    /// đổi email đòi cờ này đúng theo loại trình: thử lại khởi tạo
    /// `true`, khởi tạo mới và áp dụng (mới lẫn thử lại) `false`; lệch
    /// cờ là `GrantMismatch`. Grant chuyển đổi sang biên nhận
    /// lifecycle/item không mang cờ này (hai đường chuyển đổi giữ
    /// nguyên ngữ nghĩa).
    #[must_use]
    pub const fn is_pending_email_change_retry(&self) -> bool {
        self.pending_email_change_retry
    }
}

/// Lý do từ chối phía server, phân biệt cho nội bộ. **Cấm** đưa
/// `Display`/`Debug` ra API hay log; ra ngoài chỉ qua
/// [`SensitiveActionDenial::public_code`] generic duy nhất, giống nhau
/// cho mọi biến thể để không lộ trạng thái tài khoản/thiết bị/hạn chế
/// hay thành oracle IDOR.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum SensitiveActionDenial {
    #[error("invalid sensitive action policy")]
    InvalidPolicy,
    #[error("account is not active")]
    AccountNotActive,
    #[error("account state unknown")]
    AccountStateUnknown,
    #[error("account restriction unknown")]
    RestrictionUnknown,
    #[error("account restricted during email change safety wait")]
    AccountRestricted,
    #[error("device trust unknown")]
    DeviceTrustUnknown,
    #[error("device is revoked")]
    DeviceRevoked,
    #[error("session authentication unknown")]
    SessionUnknown,
    /// Ngữ cảnh tự mâu thuẫn (thiết bị tin cậy không có `device_id`,
    /// phiên chỉ-OTP/chỉ-passkey trình bày thành thiết bị tin cậy, hay
    /// phiên thiết bị tin cậy trên thiết bị chưa tin cậy): không lấy
    /// phía cao hơn.
    #[error("sensitive action context is inconsistent")]
    ContextInconsistent,
    #[error("device is not trusted")]
    DeviceNotTrusted,
    /// Thiết bị phụ trình thao tác chỉ dành máy chính (cả 9 thao tác
    /// máy-chính đóng fail-closed chờ Smith; §4.4 chỉ đòi thiết bị tin
    /// cậy, không phân biệt máy chính/phụ).
    #[error("device trust is insufficient for this action")]
    DeviceTrustInsufficient,
    /// Đích không hợp lệ: chuyển két tới chính máy nguồn, hoặc thu hồi
    /// chính thiết bị đang dùng (đóng fail-closed chờ Smith).
    #[error("sensitive action target is invalid")]
    InvalidActionTarget,
    /// Không có bằng chứng xác thực lại tươi (phiên chỉ-OTP/chỉ-passkey
    /// hay thiết bị tin cậy chưa xác thực lại).
    #[error("reauthentication required")]
    ReauthenticationRequired,
    #[error("reauthentication method unknown")]
    ReauthenticationMethodUnknown,
    #[error("reauthentication method not allowed for this action")]
    ReauthenticationMethodNotAllowed,
    /// Bằng chứng gắn sai tài khoản/thiết bị/thao tác/đích.
    #[error("reauthentication evidence bound to another subject or target")]
    EvidenceMismatch,
    /// Cửa sổ bằng chứng dài hơn trần chính sách (kể cả tràn miền thời
    /// gian khi tính độ dài).
    #[error("reauthentication evidence window too long")]
    EvidenceWindowTooLong,
    /// Bằng chứng ngoài cửa sổ `observed_at <= now < valid_until`
    /// (trong tương lai hoặc đã hết hiệu lực; không dung sai đồng hồ).
    #[error("reauthentication evidence outside validity window")]
    EvidenceOutsideValidityWindow,
    /// Grant không chuyển đổi được thành biên nhận cũ yêu cầu (sai
    /// kind/đích, hoặc thao tác không chồng lấp aggregate đó).
    #[error("grant cannot mint the requested evidence receipt")]
    GrantConversionNotAllowed,
}

impl SensitiveActionDenial {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài, giống nhau cho
    /// mọi lý do.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

macro_rules! redacted_debug {
    ($($name:ident),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    )+};
}

redacted_debug!(
    SensitiveAction,
    SensitiveActionContext,
    PendingEmailChangeRetryBinding,
    VerifiedReauthentication,
    SensitiveActionGrant,
    SensitiveActionDenial,
);

/// Mức bảo đảm một thao tác đòi, suy từ bảng đóng ở doc module.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Requirement {
    /// Máy chính tin cậy + mật khẩu két/sinh trắc học.
    TrustedPrimary,
    /// Bất kỳ thiết bị tin cậy + mật khẩu két/sinh trắc học.
    AnyTrusted,
    /// Mật khẩu két trên thiết bị tin cậy, hoặc khóa khôi phục kể cả
    /// thiết bị chưa tin cậy/máy lạ.
    EmailChangeWithoutOldAccess,
}

const fn requirement(action: SensitiveAction) -> Requirement {
    match action {
        SensitiveAction::DeleteAccount
        | SensitiveAction::DeleteSpace { .. }
        | SensitiveAction::DeleteItem { .. }
        | SensitiveAction::RevokeMember { .. }
        | SensitiveAction::ChangeSpaceConfiguration { .. }
        | SensitiveAction::TransferOwnership { .. }
        | SensitiveAction::DisconnectCloud { .. }
        | SensitiveAction::TransferVault { .. }
        | SensitiveAction::DisableBackup => Requirement::TrustedPrimary,
        SensitiveAction::RevokeDevice { .. }
        | SensitiveAction::ChangeEmail {
            variant: EmailChangeVariant::WithOldEmailAccess,
            ..
        } => Requirement::AnyTrusted,
        SensitiveAction::ChangeEmail {
            variant: EmailChangeVariant::WithoutOldEmailAccess,
            ..
        } => Requirement::EmailChangeWithoutOldAccess,
    }
}

/// Nghĩa vụ đóng của một biến thể đổi email: bảng duy nhất trong
/// crate, cổng mint grant từ đây và aggregate
/// [`crate::email_change`] kiểm lại grant theo đúng bảng này (không
/// chép bảng thứ hai phía aggregate).
pub(crate) const fn email_change_obligations(
    variant: EmailChangeVariant,
) -> &'static [SensitiveActionObligation] {
    match variant {
        EmailChangeVariant::WithOldEmailAccess => {
            &[SensitiveActionObligation::VerifyOldAndNewEmailOtp]
        }
        EmailChangeVariant::WithoutOldEmailAccess => &[
            SensitiveActionObligation::VerifyNewEmailOtp,
            SensitiveActionObligation::EmailChangeSafetyWait,
        ],
    }
}

const fn obligations(action: SensitiveAction) -> &'static [SensitiveActionObligation] {
    match action {
        SensitiveAction::ChangeEmail { variant, .. } => email_change_obligations(variant),
        SensitiveAction::DeleteAccount
        | SensitiveAction::DeleteSpace { .. }
        | SensitiveAction::DeleteItem { .. }
        | SensitiveAction::RevokeMember { .. }
        | SensitiveAction::RevokeDevice { .. }
        | SensitiveAction::ChangeSpaceConfiguration { .. }
        | SensitiveAction::TransferOwnership { .. }
        | SensitiveAction::DisconnectCloud { .. }
        | SensitiveAction::TransferVault { .. }
        | SensitiveAction::DisableBackup => &[],
    }
}

/// Hạn chế đổi email mất email cũ chặn đúng tập FR-02b (câu chung của
/// AC-47 rộng hơn — căng thẳng chờ Smith ghi ở doc module); hạn chế
/// `Unknown` chặn mọi thao tác.
fn check_restriction(
    restriction: AccountRestriction,
    action: SensitiveAction,
) -> Result<(), SensitiveActionDenial> {
    match restriction {
        AccountRestriction::None => Ok(()),
        AccountRestriction::Unknown => Err(SensitiveActionDenial::RestrictionUnknown),
        AccountRestriction::PendingEmailChangeWithoutOldEmail => match action {
            SensitiveAction::DeleteAccount
            | SensitiveAction::TransferOwnership { .. }
            | SensitiveAction::TransferVault { .. }
            | SensitiveAction::ChangeEmail { .. } => Err(SensitiveActionDenial::AccountRestricted),
            SensitiveAction::DeleteSpace { .. }
            | SensitiveAction::DeleteItem { .. }
            | SensitiveAction::RevokeMember { .. }
            | SensitiveAction::RevokeDevice { .. }
            | SensitiveAction::ChangeSpaceConfiguration { .. }
            | SensitiveAction::DisconnectCloud { .. }
            | SensitiveAction::DisableBackup => Ok(()),
        },
    }
}

/// Bước hạn chế của đường thử lại khởi tạo đang chờ: chỉ đúng hạn chế
/// chờ thật mới qua. `None` là `AccountRestricted` (đường này không
/// dùng khi không có lần chờ), `Unknown` fail-closed. Đây không phải
/// miễn hạn chế theo cờ caller: action do cổng tự dựng từ binding và
/// aggregate kiểm lại cờ + fingerprint + lần chờ khi trình grant.
fn check_pending_retry_restriction(
    restriction: AccountRestriction,
) -> Result<(), SensitiveActionDenial> {
    match restriction {
        AccountRestriction::PendingEmailChangeWithoutOldEmail => Ok(()),
        AccountRestriction::None => Err(SensitiveActionDenial::AccountRestricted),
        AccountRestriction::Unknown => Err(SensitiveActionDenial::RestrictionUnknown),
    }
}

/// Bước thiết bị/phiên: độ tin cậy, nhất quán ngữ cảnh, mức tin cậy đủ
/// cho thao tác, đích hợp lệ — đúng thứ tự con này.
fn check_device_session(
    context: SensitiveActionContext,
    action: SensitiveAction,
) -> Result<(), SensitiveActionDenial> {
    match context.device_trust {
        DeviceTrustState::Unknown => return Err(SensitiveActionDenial::DeviceTrustUnknown),
        DeviceTrustState::Revoked => return Err(SensitiveActionDenial::DeviceRevoked),
        DeviceTrustState::TrustedPrimary
        | DeviceTrustState::TrustedSecondary
        | DeviceTrustState::Untrusted => {}
    }
    match context.session_authentication {
        SessionAuthentication::Unknown => return Err(SensitiveActionDenial::SessionUnknown),
        SessionAuthentication::OtpOnly
        | SessionAuthentication::PasskeyOnly
        | SessionAuthentication::TrustedDevice => {}
    }
    // Nhất quán ngữ cảnh: không lấy phía cao hơn khi hai phía mâu thuẫn.
    match (context.device_trust, context.session_authentication) {
        (
            DeviceTrustState::TrustedPrimary | DeviceTrustState::TrustedSecondary,
            SessionAuthentication::TrustedDevice,
        ) => {
            if context.device_id.is_none() {
                return Err(SensitiveActionDenial::ContextInconsistent);
            }
        }
        (DeviceTrustState::TrustedPrimary | DeviceTrustState::TrustedSecondary, _)
        | (DeviceTrustState::Untrusted, SessionAuthentication::TrustedDevice) => {
            return Err(SensitiveActionDenial::ContextInconsistent);
        }
        (
            DeviceTrustState::Untrusted,
            SessionAuthentication::OtpOnly | SessionAuthentication::PasskeyOnly,
        ) => {}
        // Unknown/Revoked đã bị từ chối ở trên; các cặp còn lại đóng
        // fail-closed thay vì mặc định cho qua.
        (DeviceTrustState::Revoked | DeviceTrustState::Unknown, _)
        | (_, SessionAuthentication::Unknown) => {
            return Err(SensitiveActionDenial::ContextInconsistent);
        }
    }
    // Mức tin cậy đủ cho thao tác. Đổi email mất email cũ cho qua thiết
    // bị chưa tin cậy ở bước này vì đường khóa khôi phục tồn tại;
    // phương thức cụ thể bị xét ở bước sau.
    match (requirement(action), context.device_trust) {
        (Requirement::TrustedPrimary, DeviceTrustState::TrustedPrimary)
        | (
            Requirement::AnyTrusted,
            DeviceTrustState::TrustedPrimary | DeviceTrustState::TrustedSecondary,
        )
        | (
            Requirement::EmailChangeWithoutOldAccess,
            DeviceTrustState::TrustedPrimary
            | DeviceTrustState::TrustedSecondary
            | DeviceTrustState::Untrusted,
        ) => {}
        (Requirement::TrustedPrimary, DeviceTrustState::TrustedSecondary) => {
            return Err(SensitiveActionDenial::DeviceTrustInsufficient);
        }
        (Requirement::TrustedPrimary | Requirement::AnyTrusted, DeviceTrustState::Untrusted) => {
            return Err(SensitiveActionDenial::DeviceNotTrusted);
        }
        // Unknown/Revoked đã bị từ chối ở trên.
        (_, DeviceTrustState::Revoked) => return Err(SensitiveActionDenial::DeviceRevoked),
        (_, DeviceTrustState::Unknown) => {
            return Err(SensitiveActionDenial::DeviceTrustUnknown);
        }
    }
    // Đích hợp lệ so với thiết bị đang trình thao tác.
    match action {
        SensitiveAction::TransferVault { destination_device }
            if context.device_id == Some(destination_device) =>
        {
            Err(SensitiveActionDenial::InvalidActionTarget)
        }
        SensitiveAction::RevokeDevice { target_device }
            if context.device_id == Some(target_device) =>
        {
            Err(SensitiveActionDenial::InvalidActionTarget)
        }
        SensitiveAction::DeleteAccount
        | SensitiveAction::DeleteSpace { .. }
        | SensitiveAction::DeleteItem { .. }
        | SensitiveAction::RevokeMember { .. }
        | SensitiveAction::RevokeDevice { .. }
        | SensitiveAction::ChangeSpaceConfiguration { .. }
        | SensitiveAction::TransferOwnership { .. }
        | SensitiveAction::DisconnectCloud { .. }
        | SensitiveAction::TransferVault { .. }
        | SensitiveAction::ChangeEmail { .. }
        | SensitiveAction::DisableBackup => Ok(()),
    }
}

/// Bước phương thức: phương thức được phép cho thao tác ở mức tin cậy
/// hiện tại. Khóa khôi phục chỉ cho đổi email mất email cũ; sinh trắc
/// học bị từ chối ở biến thể đó; mật khẩu két ở biến thể đó đòi thiết
/// bị tin cậy.
fn check_method(
    context: SensitiveActionContext,
    action: SensitiveAction,
    method: ReauthenticationMethod,
) -> Result<(), SensitiveActionDenial> {
    match requirement(action) {
        Requirement::TrustedPrimary | Requirement::AnyTrusted => match method {
            ReauthenticationMethod::VaultPassword | ReauthenticationMethod::BiometricCurrentSet => {
                Ok(())
            }
            ReauthenticationMethod::RecoveryKey => {
                Err(SensitiveActionDenial::ReauthenticationMethodNotAllowed)
            }
            ReauthenticationMethod::Unknown => {
                Err(SensitiveActionDenial::ReauthenticationMethodUnknown)
            }
        },
        Requirement::EmailChangeWithoutOldAccess => {
            match (context.device_trust, method) {
                (
                    DeviceTrustState::TrustedPrimary | DeviceTrustState::TrustedSecondary,
                    ReauthenticationMethod::VaultPassword | ReauthenticationMethod::RecoveryKey,
                )
                | (DeviceTrustState::Untrusted, ReauthenticationMethod::RecoveryKey) => Ok(()),
                (
                    DeviceTrustState::TrustedPrimary
                    | DeviceTrustState::TrustedSecondary
                    | DeviceTrustState::Untrusted,
                    ReauthenticationMethod::BiometricCurrentSet,
                )
                | (DeviceTrustState::Untrusted, ReauthenticationMethod::VaultPassword) => {
                    Err(SensitiveActionDenial::ReauthenticationMethodNotAllowed)
                }
                (_, ReauthenticationMethod::Unknown) => {
                    Err(SensitiveActionDenial::ReauthenticationMethodUnknown)
                }
                // Unknown/Revoked đã bị từ chối ở bước thiết bị/phiên.
                (DeviceTrustState::Revoked | DeviceTrustState::Unknown, _) => {
                    Err(SensitiveActionDenial::ReauthenticationMethodNotAllowed)
                }
            }
        }
    }
}

/// Chế độ mint nội bộ: đường thường nhận `action` tường minh; đường
/// thử lại khởi tạo đang chờ chỉ nhận binding và tự dựng action mất
/// email cũ. Không chế độ nào là cờ miễn hạn chế của caller.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AuthorizeMode {
    Normal,
    PendingRetry(PendingEmailChangeRetryBinding),
}

/// Lõi chung của hai đường mint, đúng thứ tự kiểm khóa ở doc module.
/// `action` của đường thử lại luôn là action tự dựng từ binding (hàm
/// bọc dựng, không nhận từ caller).
fn authorize_inner(
    context: SensitiveActionContext,
    action: SensitiveAction,
    evidence: Option<VerifiedReauthentication>,
    policy: SensitiveActionPolicy,
    now: UnixSeconds,
    mode: AuthorizeMode,
) -> Result<SensitiveActionGrant, SensitiveActionDenial> {
    policy.validate()?;
    match context.account_state {
        AccountState::Active => {}
        AccountState::Inactive => return Err(SensitiveActionDenial::AccountNotActive),
        AccountState::Unknown => return Err(SensitiveActionDenial::AccountStateUnknown),
    }
    match mode {
        // Đường thường: hạn chế chờ chặn mọi ChangeEmail kể cả thử
        // lại exact; thử lại khởi tạo đang chờ phải đi đường riêng.
        AuthorizeMode::Normal => check_restriction(context.restriction, action)?,
        AuthorizeMode::PendingRetry(_) => {
            check_pending_retry_restriction(context.restriction)?;
        }
    }
    check_device_session(context, action)?;
    let Some(evidence) = evidence else {
        return Err(SensitiveActionDenial::ReauthenticationRequired);
    };
    check_method(context, action, evidence.method)?;
    // Gắn kết trước cửa sổ: lệch là EvidenceMismatch kể cả khi quá hạn.
    // Đường thử lại gắn kết exact mọi trục ngữ cảnh/binding/bằng chứng.
    let binding_matches = match mode {
        AuthorizeMode::Normal => true,
        AuthorizeMode::PendingRetry(binding) => {
            context.account_id == binding.account_id
                && binding.account_id == evidence.account_id
                && context.device_id == binding.device_id
                && binding.device_id == evidence.device_id
                && evidence.operation_id == binding.operation_id
                && evidence.method == binding.method
        }
    };
    if !binding_matches
        || evidence.account_id != context.account_id
        || evidence.device_id != context.device_id
        || evidence.action != action
    {
        return Err(SensitiveActionDenial::EvidenceMismatch);
    }
    let window_secs = evidence
        .valid_until
        .get()
        .checked_sub(evidence.observed_at.get());
    match window_secs {
        Some(window) if window <= policy.max_reauthentication_window_secs => {}
        Some(_) | None => return Err(SensitiveActionDenial::EvidenceWindowTooLong),
    }
    if !(evidence.observed_at.get() <= now.get() && now.get() < evidence.valid_until.get()) {
        return Err(SensitiveActionDenial::EvidenceOutsideValidityWindow);
    }
    Ok(SensitiveActionGrant {
        account_id: context.account_id,
        device_id: context.device_id,
        operation_id: evidence.operation_id,
        action,
        method: evidence.method,
        observed_at: evidence.observed_at,
        valid_until: evidence.valid_until,
        obligations: obligations(action),
        pending_email_change_retry: matches!(mode, AuthorizeMode::PendingRetry(_)),
    })
}

/// Cổng xác thực lại §4.4 đường thường: xét `action` trên ngữ cảnh
/// server suy, với bằng chứng xác thực lại tươi tiêu hao theo giá trị
/// (kể cả khi bị từ chối), chính sách trần cửa sổ và giờ server `now`.
///
/// Thứ tự kiểm cố định ghi ở doc module: chính sách → tài khoản → hạn
/// chế → thiết bị/phiên → phương thức → gắn kết bằng chứng → độ dài
/// cửa sổ → cửa sổ chứa `now`. Hạn chế chờ đổi email chặn mọi
/// `ChangeEmail` ở đường này kể cả thử lại exact của lần khởi tạo đang
/// chờ (đường riêng là [`authorize_pending_email_change_retry`]).
/// Grant trả về là một thao tác trên một đích, cờ thử lại đang chờ
/// `false`, dùng trong cùng giao dịch trước `valid_until`, kèm nghĩa
/// vụ đóng; cổng quyền đích riêng vẫn bắt buộc và cảnh báo/rate-limit
/// thuộc tầng gọi.
///
/// # Errors
///
/// [`SensitiveActionDenial`] phân biệt lý do cho phía server; ra ngoài
/// chỉ trả [`SensitiveActionDenial::public_code`] generic.
pub fn authorize_sensitive_action(
    context: SensitiveActionContext,
    action: SensitiveAction,
    evidence: Option<VerifiedReauthentication>,
    policy: SensitiveActionPolicy,
    now: UnixSeconds,
) -> Result<SensitiveActionGrant, SensitiveActionDenial> {
    authorize_inner(
        context,
        action,
        evidence,
        policy,
        now,
        AuthorizeMode::Normal,
    )
}

/// Cổng xác thực lại cho **thử lại exact** lần khởi tạo đổi email mất
/// email cũ đang chờ an toàn. Không nhận `action`/biến thể tự do:
/// action tự dựng là `ChangeEmail { WithoutOldEmailAccess,
/// binding.current_email, binding.new_email }`.
///
/// Chỉ gọi khi đang chờ thật, với `binding` suy từ bản ghi
/// `last_operation`/`pending_change` trong cùng giao dịch (không chép
/// request) và chỉ sau khi sổ khử trùng lặp + bản ghi đã nhận diện
/// exact thao tác cuối đúng `change_id` (A-B-A bị sổ chặn trước khi
/// mint; xem ngoại lệ tiêu hao ở doc module). Thứ tự kiểm: chính sách
/// dương → tài khoản `Active` → hạn chế đúng
/// `PendingEmailChangeWithoutOldEmail` (`Unknown` là
/// `RestrictionUnknown`, `None` là `AccountRestricted`) →
/// thiết bị/phiên như đường thường → thiếu bằng chứng là
/// `ReauthenticationRequired`, phương thức mật khẩu két trên thiết bị
/// tin cậy hoặc khóa khôi phục kể cả máy lạ (sinh trắc học
/// `ReauthenticationMethodNotAllowed`, `Unknown`
/// `ReauthenticationMethodUnknown`) → gắn kết exact mọi trục
/// ngữ cảnh/binding/bằng chứng (lệch là `EvidenceMismatch`) → độ dài
/// cửa sổ checked không vượt trần chính sách → cửa sổ chứa `now`.
/// Bằng chứng tiêu hao theo giá trị kể cả khi bị từ chối; bị từ chối
/// không tiêu hao định danh thao tác/không đổi sổ và thử lại bằng
/// bằng chứng tươi được. Grant mang cờ
/// [`SensitiveActionGrant::is_pending_email_change_retry`] `true` và
/// nghĩa vụ exact `[VerifyNewEmailOtp, EmailChangeSafetyWait]`;
/// aggregate chỉ nhận nó cho `AlreadyPending` của đúng lần chờ đã ghi,
/// không cho khởi tạo mới hay áp dụng.
///
/// # Errors
///
/// [`SensitiveActionDenial`] phân biệt lý do cho phía server; ra ngoài
/// chỉ trả [`SensitiveActionDenial::public_code`] generic.
pub fn authorize_pending_email_change_retry(
    context: SensitiveActionContext,
    binding: PendingEmailChangeRetryBinding,
    evidence: Option<VerifiedReauthentication>,
    policy: SensitiveActionPolicy,
    now: UnixSeconds,
) -> Result<SensitiveActionGrant, SensitiveActionDenial> {
    authorize_inner(
        context,
        binding.action(),
        evidence,
        policy,
        now,
        AuthorizeMode::PendingRetry(binding),
    )
}

impl SensitiveActionGrant {
    /// Mint biên nhận gắn kết cho [`crate::lifecycle`] bằng cách tiêu
    /// hao grant. Tầng gọi chọn bước `kind` và `space_id` đích tường
    /// minh, nhưng chỉ tập ánh xạ đóng ở doc module được phép (gồm vai
    /// người nhận của `TransferOwnership`: biên nhận yêu cầu chuyển
    /// chủ đòi người nhận khác chủ thể, biên nhận `BeginTransferCopy`/
    /// `CommitTransfer` đòi người nhận chính là chủ thể): sai
    /// kind, sai space, hay thao tác không chồng lấp lifecycle đều bị
    /// từ chối và grant vẫn bị tiêu hao (không mint hai lần, không
    /// trình lại cho đích khác). `DeleteAccount` nhận space đích tường
    /// minh vì mỗi space cần một grant riêng. Định danh thao tác của
    /// biên nhận mang cùng UUID với [`SensitiveOperationId`] của grant
    /// để sổ khử trùng lặp của tầng gọi khớp cả hai phía. `now` là giờ
    /// server tại chuyển đổi; grant ngoài cửa sổ không mint được.
    ///
    /// # Errors
    ///
    /// [`SensitiveActionDenial::GrantConversionNotAllowed`] khi ánh xạ
    /// không thuộc tập cho phép;
    /// [`SensitiveActionDenial::EvidenceOutsideValidityWindow`] khi
    /// `now` ngoài cửa sổ của grant. Ra ngoài chỉ trả `public_code`.
    pub fn into_lifecycle_evidence(
        self,
        kind: SensitiveOperationKind,
        space_id: SpaceId,
        now: UnixSeconds,
    ) -> Result<SensitiveOperationEvidence, SensitiveActionDenial> {
        let allowed = match self.action {
            SensitiveAction::DeleteSpace { space } => {
                space == space_id && kind == SensitiveOperationKind::DeleteSpace
            }
            SensitiveAction::TransferOwnership { space, recipient } => {
                // Vai gắn trong ý định: yêu cầu chuyển chủ là của chủ
                // (người nhận khác chủ), còn Begin/Commit là xác thực
                // lại của chính người nhận (người nhận là chủ thể) —
                // grant của vai này không mint biên nhận của vai kia.
                space == space_id
                    && match kind {
                        SensitiveOperationKind::TransferOwnership => recipient != self.account_id,
                        SensitiveOperationKind::BeginTransferCopy
                        | SensitiveOperationKind::CommitTransfer => recipient == self.account_id,
                        SensitiveOperationKind::DeleteSpace
                        | SensitiveOperationKind::Recover
                        | SensitiveOperationKind::AccountClosureTransfer
                        | SensitiveOperationKind::CloseAccountDeleteSpace
                        | SensitiveOperationKind::ChangeDeleteMode
                        | SensitiveOperationKind::ExtendSpace
                        | SensitiveOperationKind::ClearSecurityLock
                        | SensitiveOperationKind::ClearCloudLock
                        | SensitiveOperationKind::ResolveOverLimit => false,
                    }
            }
            SensitiveAction::DeleteAccount => matches!(
                kind,
                SensitiveOperationKind::CloseAccountDeleteSpace
                    | SensitiveOperationKind::AccountClosureTransfer
            ),
            SensitiveAction::ChangeSpaceConfiguration { space } => {
                space == space_id && kind == SensitiveOperationKind::ChangeDeleteMode
            }
            SensitiveAction::DeleteItem { .. }
            | SensitiveAction::RevokeMember { .. }
            | SensitiveAction::RevokeDevice { .. }
            | SensitiveAction::DisconnectCloud { .. }
            | SensitiveAction::TransferVault { .. }
            | SensitiveAction::ChangeEmail { .. }
            | SensitiveAction::DisableBackup => false,
        };
        if !allowed {
            return Err(SensitiveActionDenial::GrantConversionNotAllowed);
        }
        let Some(device_id) = self.device_id else {
            // Các thao tác chồng lấp lifecycle đều đòi thiết bị tin cậy
            // nên grant hợp lệ luôn có thiết bị; đóng fail-closed.
            return Err(SensitiveActionDenial::GrantConversionNotAllowed);
        };
        if !(self.observed_at.get() <= now.get() && now.get() < self.valid_until.get()) {
            return Err(SensitiveActionDenial::EvidenceOutsideValidityWindow);
        }
        let Some(operation_id) = LifecycleOperationId::from_uuid(self.operation_id.as_uuid())
        else {
            return Err(SensitiveActionDenial::GrantConversionNotAllowed);
        };
        Ok(SensitiveOperationEvidence {
            actor: self.account_id,
            device_id,
            space_id,
            operation_id,
            kind,
            observed_at: self.observed_at,
            valid_until: self.valid_until,
        })
    }

    /// Mint biên nhận gắn kết cho [`crate::item_deletion`] bằng cách
    /// tiêu hao grant. Chỉ `DeleteItem` đúng space + đúng tệp với kind
    /// [`ItemSensitiveKind::DeleteItem`] được phép — không
    /// `RestoreItem`/`WithdrawOwnItemsOnLeave`; sai kind/đích bị từ
    /// chối và grant vẫn bị tiêu hao. Định danh thao tác của biên nhận
    /// mang cùng UUID với [`SensitiveOperationId`] của grant. `now` là
    /// giờ server tại chuyển đổi; grant ngoài cửa sổ không mint được.
    ///
    /// # Errors
    ///
    /// [`SensitiveActionDenial::GrantConversionNotAllowed`] khi ánh xạ
    /// không thuộc tập cho phép;
    /// [`SensitiveActionDenial::EvidenceOutsideValidityWindow`] khi
    /// `now` ngoài cửa sổ của grant. Ra ngoài chỉ trả `public_code`.
    pub fn into_item_evidence(
        self,
        kind: ItemSensitiveKind,
        space_id: SpaceId,
        item_id: ItemId,
        now: UnixSeconds,
    ) -> Result<ItemSensitiveEvidence, SensitiveActionDenial> {
        let allowed = match self.action {
            SensitiveAction::DeleteItem { space, item } => {
                space == space_id && item == item_id && kind == ItemSensitiveKind::DeleteItem
            }
            SensitiveAction::DeleteAccount
            | SensitiveAction::DeleteSpace { .. }
            | SensitiveAction::RevokeMember { .. }
            | SensitiveAction::RevokeDevice { .. }
            | SensitiveAction::ChangeSpaceConfiguration { .. }
            | SensitiveAction::TransferOwnership { .. }
            | SensitiveAction::DisconnectCloud { .. }
            | SensitiveAction::TransferVault { .. }
            | SensitiveAction::ChangeEmail { .. }
            | SensitiveAction::DisableBackup => false,
        };
        if !allowed {
            return Err(SensitiveActionDenial::GrantConversionNotAllowed);
        }
        let Some(device_id) = self.device_id else {
            return Err(SensitiveActionDenial::GrantConversionNotAllowed);
        };
        if !(self.observed_at.get() <= now.get() && now.get() < self.valid_until.get()) {
            return Err(SensitiveActionDenial::EvidenceOutsideValidityWindow);
        }
        let Some(operation_id) = ItemOperationId::from_uuid(self.operation_id.as_uuid()) else {
            return Err(SensitiveActionDenial::GrantConversionNotAllowed);
        };
        Ok(ItemSensitiveEvidence {
            actor: self.account_id,
            device_id,
            space_id,
            item_id,
            operation_id,
            kind,
            observed_at: self.observed_at,
            valid_until: self.valid_until,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    const NOW: i64 = 1_700_000_000;
    const OBSERVED: i64 = NOW - 10;
    const VALID_UNTIL: i64 = NOW + 50;
    // Cửa sổ bằng chứng mẫu dài đúng trần chính sách mẫu.
    const CAP: i64 = 60;

    struct Fixture {
        account: AccountId,
        other_account: AccountId,
        device: DeviceId,
        other_device: DeviceId,
        third_device: DeviceId,
        space: SpaceId,
        other_space: SpaceId,
        item: ItemId,
        other_item: ItemId,
        connection: CloudConnectionId,
        other_connection: CloudConnectionId,
        operation: SensitiveOperationId,
        other_operation: SensitiveOperationId,
        current_email: EmailIdentityId,
        new_email: EmailIdentityId,
        other_email: EmailIdentityId,
    }

    fn id<T>(raw: u128, from: fn(Uuid) -> Option<T>) -> T {
        from(Uuid::from_u128(raw)).unwrap()
    }

    fn fixture() -> Fixture {
        Fixture {
            account: id(1, AccountId::from_uuid),
            other_account: id(2, AccountId::from_uuid),
            device: id(3, DeviceId::from_uuid),
            other_device: id(4, DeviceId::from_uuid),
            third_device: id(5, DeviceId::from_uuid),
            space: id(6, SpaceId::from_uuid),
            other_space: id(7, SpaceId::from_uuid),
            item: id(8, ItemId::from_uuid),
            other_item: id(9, ItemId::from_uuid),
            connection: id(10, CloudConnectionId::from_uuid),
            other_connection: id(11, CloudConnectionId::from_uuid),
            operation: id(12, SensitiveOperationId::from_uuid),
            other_operation: id(16, SensitiveOperationId::from_uuid),
            current_email: id(13, EmailIdentityId::from_uuid),
            new_email: id(14, EmailIdentityId::from_uuid),
            other_email: id(15, EmailIdentityId::from_uuid),
        }
    }

    /// Mọi biến thể thao tác, đổi email tính cả hai biến thể.
    fn actions(f: &Fixture) -> Vec<SensitiveAction> {
        vec![
            SensitiveAction::DeleteAccount,
            SensitiveAction::DeleteSpace { space: f.space },
            SensitiveAction::DeleteItem {
                space: f.space,
                item: f.item,
            },
            SensitiveAction::RevokeMember {
                space: f.space,
                member: f.other_account,
            },
            SensitiveAction::RevokeDevice {
                target_device: f.third_device,
            },
            SensitiveAction::ChangeSpaceConfiguration { space: f.space },
            SensitiveAction::TransferOwnership {
                space: f.space,
                recipient: f.other_account,
            },
            SensitiveAction::DisconnectCloud {
                connection: f.connection,
            },
            SensitiveAction::TransferVault {
                destination_device: f.third_device,
            },
            SensitiveAction::ChangeEmail {
                variant: EmailChangeVariant::WithOldEmailAccess,
                current_email: f.current_email,
                new_email: f.new_email,
            },
            SensitiveAction::ChangeEmail {
                variant: EmailChangeVariant::WithoutOldEmailAccess,
                current_email: f.current_email,
                new_email: f.new_email,
            },
            SensitiveAction::DisableBackup,
        ]
    }

    /// Ngữ cảnh nhất quán cho từng mức tin cậy: thiết bị tin cậy có
    /// phiên thiết bị tin cậy, thiết bị chưa tin cậy có phiên OTP.
    fn context(f: &Fixture, trust: DeviceTrustState) -> SensitiveActionContext {
        let (device_id, session_authentication) = match trust {
            DeviceTrustState::Untrusted => (Some(f.other_device), SessionAuthentication::OtpOnly),
            DeviceTrustState::TrustedPrimary
            | DeviceTrustState::TrustedSecondary
            | DeviceTrustState::Revoked
            | DeviceTrustState::Unknown => (Some(f.device), SessionAuthentication::TrustedDevice),
        };
        SensitiveActionContext {
            account_id: f.account,
            account_state: AccountState::Active,
            device_id,
            device_trust: trust,
            session_authentication,
            restriction: AccountRestriction::None,
        }
    }

    fn evidence(
        f: &Fixture,
        context: SensitiveActionContext,
        action: SensitiveAction,
        method: ReauthenticationMethod,
    ) -> VerifiedReauthentication {
        VerifiedReauthentication::from_server_verification(
            f.account,
            context.device_id,
            f.operation,
            action,
            method,
            UnixSeconds::new(OBSERVED),
            UnixSeconds::new(VALID_UNTIL),
        )
    }

    fn authorize(
        context: SensitiveActionContext,
        action: SensitiveAction,
        evidence: Option<VerifiedReauthentication>,
    ) -> Result<SensitiveActionGrant, SensitiveActionDenial> {
        authorize_sensitive_action(
            context,
            action,
            evidence,
            SensitiveActionPolicy {
                max_reauthentication_window_secs: CAP,
            },
            UnixSeconds::new(NOW),
        )
    }

    fn grant_for(
        f: &Fixture,
        trust: DeviceTrustState,
        action: SensitiveAction,
        method: ReauthenticationMethod,
    ) -> SensitiveActionGrant {
        let ctx = context(f, trust);
        authorize(ctx, action, Some(evidence(f, ctx, action, method))).unwrap()
    }

    /// Binding thử lại exact mẫu: mật khẩu két trên máy chính.
    fn retry_binding(f: &Fixture) -> PendingEmailChangeRetryBinding {
        PendingEmailChangeRetryBinding {
            account_id: f.account,
            operation_id: f.operation,
            current_email: f.current_email,
            new_email: f.new_email,
            device_id: Some(f.device),
            method: ReauthenticationMethod::VaultPassword,
        }
    }

    /// Ngữ cảnh đang chờ thật khớp binding mẫu.
    fn pending_context(f: &Fixture) -> SensitiveActionContext {
        let mut ctx = context(f, DeviceTrustState::TrustedPrimary);
        ctx.restriction = AccountRestriction::PendingEmailChangeWithoutOldEmail;
        ctx
    }

    /// Bằng chứng exact khớp binding (action tự dựng của cổng).
    fn retry_evidence(binding: PendingEmailChangeRetryBinding) -> VerifiedReauthentication {
        VerifiedReauthentication::from_server_verification(
            binding.account_id,
            binding.device_id,
            binding.operation_id,
            binding.action(),
            binding.method,
            UnixSeconds::new(OBSERVED),
            UnixSeconds::new(VALID_UNTIL),
        )
    }

    fn authorize_retry(
        context: SensitiveActionContext,
        binding: PendingEmailChangeRetryBinding,
        evidence: Option<VerifiedReauthentication>,
    ) -> Result<SensitiveActionGrant, SensitiveActionDenial> {
        authorize_pending_email_change_retry(
            context,
            binding,
            evidence,
            SensitiveActionPolicy {
                max_reauthentication_window_secs: CAP,
            },
            UnixSeconds::new(NOW),
        )
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Category {
        Primary,
        AnyTrusted,
        WithoutOld,
    }

    fn category(action: SensitiveAction) -> Category {
        match action {
            SensitiveAction::DeleteAccount
            | SensitiveAction::DeleteSpace { .. }
            | SensitiveAction::DeleteItem { .. }
            | SensitiveAction::RevokeMember { .. }
            | SensitiveAction::ChangeSpaceConfiguration { .. }
            | SensitiveAction::TransferOwnership { .. }
            | SensitiveAction::DisconnectCloud { .. }
            | SensitiveAction::TransferVault { .. }
            | SensitiveAction::DisableBackup => Category::Primary,
            SensitiveAction::RevokeDevice { .. }
            | SensitiveAction::ChangeEmail {
                variant: EmailChangeVariant::WithOldEmailAccess,
                ..
            } => Category::AnyTrusted,
            SensitiveAction::ChangeEmail {
                variant: EmailChangeVariant::WithoutOldEmailAccess,
                ..
            } => Category::WithoutOld,
        }
    }

    /// Bảng kỳ vọng độc lập cho ma trận: thứ tự thiết bị/phiên trước
    /// phương thức, thiếu bằng chứng xét ở bước phương thức.
    fn expected(
        action: SensitiveAction,
        trust: DeviceTrustState,
        method: Option<ReauthenticationMethod>,
    ) -> Result<(), SensitiveActionDenial> {
        use DeviceTrustState::{Revoked, TrustedPrimary, TrustedSecondary, Unknown, Untrusted};
        use ReauthenticationMethod::{BiometricCurrentSet, RecoveryKey, VaultPassword};
        use SensitiveActionDenial::{
            DeviceNotTrusted, DeviceRevoked, DeviceTrustInsufficient, DeviceTrustUnknown,
            ReauthenticationMethodNotAllowed, ReauthenticationMethodUnknown,
            ReauthenticationRequired,
        };
        // Bước thiết bị/phiên.
        match (category(action), trust) {
            (_, Unknown) => return Err(DeviceTrustUnknown),
            (_, Revoked) => return Err(DeviceRevoked),
            (Category::Primary, TrustedSecondary) => return Err(DeviceTrustInsufficient),
            (Category::Primary | Category::AnyTrusted, Untrusted) => {
                return Err(DeviceNotTrusted);
            }
            (Category::Primary, TrustedPrimary)
            | (Category::AnyTrusted, TrustedPrimary | TrustedSecondary)
            | (Category::WithoutOld, TrustedPrimary | TrustedSecondary | Untrusted) => {}
        }
        // Bước phương thức.
        match (category(action), trust, method) {
            (_, _, None) => Err(ReauthenticationRequired),
            (_, _, Some(ReauthenticationMethod::Unknown)) => Err(ReauthenticationMethodUnknown),
            (Category::Primary | Category::AnyTrusted, _, Some(VaultPassword))
            | (Category::Primary | Category::AnyTrusted, _, Some(BiometricCurrentSet))
            | (Category::WithoutOld, TrustedPrimary | TrustedSecondary, Some(VaultPassword))
            | (Category::WithoutOld, _, Some(RecoveryKey)) => Ok(()),
            (Category::Primary | Category::AnyTrusted, _, Some(RecoveryKey))
            | (Category::WithoutOld, _, Some(BiometricCurrentSet))
            | (Category::WithoutOld, Untrusted | Revoked | Unknown, Some(VaultPassword)) => {
                Err(ReauthenticationMethodNotAllowed)
            }
        }
    }

    /// QA độc lập: biên ±1/cực trị trần cửa sổ xác thực lại CTO
    /// qua cả hai entry point cấp grant (thường + retry đổi email).
    #[test]
    fn qa_reauthentication_window_cto_cap_plus_minus_one_extremes_both_entry_points() {
        let f = fixture();
        for (cap, ok) in [
            (299_i64, true),
            (300, true),
            (301, false),
            (i64::MAX, false),
        ] {
            let policy = SensitiveActionPolicy {
                max_reauthentication_window_secs: cap,
            };
            let ctx = context(&f, DeviceTrustState::TrustedPrimary);
            let action = SensitiveAction::DeleteSpace { space: f.space };
            let result = authorize_sensitive_action(
                ctx,
                action,
                Some(evidence(
                    &f,
                    ctx,
                    action,
                    ReauthenticationMethod::VaultPassword,
                )),
                policy,
                UnixSeconds::new(NOW),
            );
            assert_eq!(result.is_ok(), ok, "cap={cap}");
            if !ok {
                assert_eq!(result.err(), Some(SensitiveActionDenial::InvalidPolicy));
            }
            let binding = retry_binding(&f);
            let result = authorize_pending_email_change_retry(
                pending_context(&f),
                binding,
                Some(retry_evidence(binding)),
                policy,
                UnixSeconds::new(NOW),
            );
            assert_eq!(result.is_ok(), ok, "retry cap={cap}");
            if !ok {
                assert_eq!(result.err(), Some(SensitiveActionDenial::InvalidPolicy));
            }
        }
    }

    #[test]
    fn exhaustive_action_trust_method_matrix() {
        let f = fixture();
        let trusts = [
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            DeviceTrustState::Untrusted,
            DeviceTrustState::Revoked,
            DeviceTrustState::Unknown,
        ];
        let methods = [
            None,
            Some(ReauthenticationMethod::VaultPassword),
            Some(ReauthenticationMethod::BiometricCurrentSet),
            Some(ReauthenticationMethod::RecoveryKey),
            Some(ReauthenticationMethod::Unknown),
        ];
        for (index, action) in actions(&f).into_iter().enumerate() {
            for trust in trusts {
                for method in methods {
                    let ctx = context(&f, trust);
                    let ev = method.map(|m| evidence(&f, ctx, action, m));
                    let result = authorize(ctx, action, ev).map(|_| ());
                    assert_eq!(
                        result,
                        expected(action, trust, method),
                        "action #{index} trust {trust:?} method {method:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn otp_or_passkey_only_stranger_is_denied_everything_ac51() {
        let f = fixture();
        for session in [
            SessionAuthentication::OtpOnly,
            SessionAuthentication::PasskeyOnly,
        ] {
            for action in actions(&f) {
                let mut ctx = context(&f, DeviceTrustState::Untrusted);
                ctx.device_id = None;
                ctx.session_authentication = session;
                assert!(authorize(ctx, action, None).is_err());
            }
        }
        // Thiết bị tin cậy chưa xác thực lại tươi cũng bị từ chối toàn bộ.
        for action in actions(&f) {
            let ctx = context(&f, DeviceTrustState::TrustedPrimary);
            assert_eq!(
                authorize(ctx, action, None).err(),
                Some(SensitiveActionDenial::ReauthenticationRequired)
            );
        }
    }

    #[test]
    fn grant_carries_binding_method_window_and_obligations() {
        let f = fixture();
        for action in actions(&f) {
            let grant = grant_for(
                &f,
                DeviceTrustState::TrustedPrimary,
                action,
                ReauthenticationMethod::VaultPassword,
            );
            assert_eq!(grant.account_id(), f.account);
            assert_eq!(grant.device_id(), Some(f.device));
            assert_eq!(grant.operation_id(), f.operation);
            assert_eq!(grant.action(), action);
            assert_eq!(grant.method(), ReauthenticationMethod::VaultPassword);
            assert_eq!(grant.observed_at(), UnixSeconds::new(OBSERVED));
            assert_eq!(grant.valid_until(), UnixSeconds::new(VALID_UNTIL));
            let expected_obligations: &[SensitiveActionObligation] = match action {
                SensitiveAction::ChangeEmail {
                    variant: EmailChangeVariant::WithOldEmailAccess,
                    ..
                } => &[SensitiveActionObligation::VerifyOldAndNewEmailOtp],
                SensitiveAction::ChangeEmail {
                    variant: EmailChangeVariant::WithoutOldEmailAccess,
                    ..
                } => &[
                    SensitiveActionObligation::VerifyNewEmailOtp,
                    SensitiveActionObligation::EmailChangeSafetyWait,
                ],
                _ => &[],
            };
            assert_eq!(grant.obligations(), expected_obligations);
        }
    }

    #[test]
    fn recovery_key_on_stranger_device_only_for_email_change_without_old() {
        let f = fixture();
        let action = SensitiveAction::ChangeEmail {
            variant: EmailChangeVariant::WithoutOldEmailAccess,
            current_email: f.current_email,
            new_email: f.new_email,
        };
        // Máy lạ không thiết bị đăng ký, phiên chỉ-OTP hoặc chỉ-passkey,
        // bằng chứng khóa khôi phục gắn None: cả hai đều qua cổng (phiên
        // mức thấp không tự cấp quyền, khóa khôi phục mới là xác thực
        // lại ở biến thể này).
        let mut ctx = context(&f, DeviceTrustState::Untrusted);
        ctx.device_id = None;
        for session in [
            SessionAuthentication::OtpOnly,
            SessionAuthentication::PasskeyOnly,
        ] {
            ctx.session_authentication = session;
            let grant = authorize(
                ctx,
                action,
                Some(evidence(
                    &f,
                    ctx,
                    action,
                    ReauthenticationMethod::RecoveryKey,
                )),
            )
            .unwrap();
            assert_eq!(grant.device_id(), None);
            assert_eq!(
                grant.obligations(),
                &[
                    SensitiveActionObligation::VerifyNewEmailOtp,
                    SensitiveActionObligation::EmailChangeSafetyWait,
                ]
            );
        }
        // Mật khẩu két trên máy lạ không thay được khóa khôi phục.
        assert_eq!(
            authorize(
                ctx,
                action,
                Some(evidence(
                    &f,
                    ctx,
                    action,
                    ReauthenticationMethod::VaultPassword,
                )),
            )
            .err(),
            Some(SensitiveActionDenial::ReauthenticationMethodNotAllowed)
        );
    }

    #[test]
    fn change_email_grant_binds_current_and_new_email_identity() {
        let f = fixture();
        // Gắn kết đích FR-02b: bằng chứng xác thực lại cho một cặp danh
        // tính email hiện tại/đích không trình được cho cặp khác, ở cả
        // hai biến thể; grant mang đúng cặp đã gắn. Bảng yêu cầu/nghĩa
        // vụ không đổi theo cặp danh tính.
        for variant in [
            EmailChangeVariant::WithOldEmailAccess,
            EmailChangeVariant::WithoutOldEmailAccess,
        ] {
            let ctx = context(&f, DeviceTrustState::TrustedPrimary);
            let action = SensitiveAction::ChangeEmail {
                variant,
                current_email: f.current_email,
                new_email: f.new_email,
            };
            let grant = authorize(
                ctx,
                action,
                Some(evidence(
                    &f,
                    ctx,
                    action,
                    ReauthenticationMethod::VaultPassword,
                )),
            )
            .unwrap();
            assert_eq!(grant.action(), action);
            for transplanted in [
                SensitiveAction::ChangeEmail {
                    variant,
                    current_email: f.other_email,
                    new_email: f.new_email,
                },
                SensitiveAction::ChangeEmail {
                    variant,
                    current_email: f.current_email,
                    new_email: f.other_email,
                },
                SensitiveAction::ChangeEmail {
                    variant,
                    current_email: f.new_email,
                    new_email: f.current_email,
                },
            ] {
                assert_eq!(
                    authorize(
                        ctx,
                        transplanted,
                        Some(evidence(
                            &f,
                            ctx,
                            action,
                            ReauthenticationMethod::VaultPassword,
                        )),
                    )
                    .err(),
                    Some(SensitiveActionDenial::EvidenceMismatch),
                    "variant {variant:?}"
                );
            }
        }
    }

    #[test]
    fn context_contradictions_fail_closed_not_upgraded() {
        let f = fixture();
        let delete_space = SensitiveAction::DeleteSpace { space: f.space };
        // Phiên chỉ-OTP/chỉ-passkey trình bày thành thiết bị tin cậy
        // (máy chính lẫn thiết bị phụ, gồm TrustedSecondary + OtpOnly).
        for trust in [
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
        ] {
            for session in [
                SessionAuthentication::OtpOnly,
                SessionAuthentication::PasskeyOnly,
            ] {
                let mut ctx = context(&f, trust);
                ctx.session_authentication = session;
                assert_eq!(
                    authorize(
                        ctx,
                        delete_space,
                        Some(evidence(
                            &f,
                            ctx,
                            delete_space,
                            ReauthenticationMethod::VaultPassword,
                        )),
                    )
                    .err(),
                    Some(SensitiveActionDenial::ContextInconsistent),
                    "trust {trust:?} session {session:?}"
                );
            }
        }
        // Phiên thiết bị tin cậy trên thiết bị chưa tin cậy.
        let mut ctx = context(&f, DeviceTrustState::Untrusted);
        ctx.session_authentication = SessionAuthentication::TrustedDevice;
        assert_eq!(
            authorize(
                ctx,
                delete_space,
                Some(evidence(
                    &f,
                    ctx,
                    delete_space,
                    ReauthenticationMethod::VaultPassword,
                )),
            )
            .err(),
            Some(SensitiveActionDenial::ContextInconsistent)
        );
        // Thiết bị tin cậy không có device_id.
        let mut ctx = context(&f, DeviceTrustState::TrustedPrimary);
        ctx.device_id = None;
        assert_eq!(
            authorize(
                ctx,
                delete_space,
                Some(evidence(
                    &f,
                    ctx,
                    delete_space,
                    ReauthenticationMethod::VaultPassword,
                )),
            )
            .err(),
            Some(SensitiveActionDenial::ContextInconsistent)
        );
        // Phiên Unknown fail-closed ở cả hai đường.
        for trust in [
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::Untrusted,
        ] {
            let mut ctx = context(&f, trust);
            ctx.session_authentication = SessionAuthentication::Unknown;
            let action = SensitiveAction::ChangeEmail {
                variant: EmailChangeVariant::WithoutOldEmailAccess,
                current_email: f.current_email,
                new_email: f.new_email,
            };
            assert_eq!(
                authorize(
                    ctx,
                    action,
                    Some(evidence(
                        &f,
                        ctx,
                        action,
                        ReauthenticationMethod::RecoveryKey,
                    )),
                )
                .err(),
                Some(SensitiveActionDenial::SessionUnknown)
            );
        }
        // Độ tin cậy Unknown/Revoked xét trước phiên Unknown.
        for (trust, denial) in [
            (
                DeviceTrustState::Unknown,
                SensitiveActionDenial::DeviceTrustUnknown,
            ),
            (
                DeviceTrustState::Revoked,
                SensitiveActionDenial::DeviceRevoked,
            ),
        ] {
            let mut ctx = context(&f, trust);
            ctx.session_authentication = SessionAuthentication::Unknown;
            assert_eq!(authorize(ctx, delete_space, None).err(), Some(denial));
        }
    }

    #[test]
    fn invalid_targets_and_check_order() {
        let f = fixture();
        let ctx = context(&f, DeviceTrustState::TrustedPrimary);
        // Chuyển két tới chính máy nguồn; thu hồi chính thiết bị đang dùng.
        for action in [
            SensitiveAction::TransferVault {
                destination_device: f.device,
            },
            SensitiveAction::RevokeDevice {
                target_device: f.device,
            },
        ] {
            assert_eq!(
                authorize(
                    ctx,
                    action,
                    Some(evidence(
                        &f,
                        ctx,
                        action,
                        ReauthenticationMethod::VaultPassword,
                    )),
                )
                .err(),
                Some(SensitiveActionDenial::InvalidActionTarget)
            );
        }
        // Mức tin cậy xét trước đích: máy phụ chuyển két về chính nó.
        let secondary = context(&f, DeviceTrustState::TrustedSecondary);
        let action = SensitiveAction::TransferVault {
            destination_device: f.device,
        };
        assert_eq!(
            authorize(
                secondary,
                action,
                Some(evidence(
                    &f,
                    secondary,
                    action,
                    ReauthenticationMethod::VaultPassword,
                )),
            )
            .err(),
            Some(SensitiveActionDenial::DeviceTrustInsufficient)
        );
        // Thiết bị xét trước phương thức: máy lạ + khóa khôi phục xóa space.
        let untrusted = context(&f, DeviceTrustState::Untrusted);
        let action = SensitiveAction::DeleteSpace { space: f.space };
        assert_eq!(
            authorize(
                untrusted,
                action,
                Some(evidence(
                    &f,
                    untrusted,
                    action,
                    ReauthenticationMethod::RecoveryKey,
                )),
            )
            .err(),
            Some(SensitiveActionDenial::DeviceNotTrusted)
        );
        // Phương thức xét trước gắn kết: khóa khôi phục + bằng chứng tráo đích.
        assert_eq!(
            authorize(
                ctx,
                action,
                Some(evidence(
                    &f,
                    ctx,
                    SensitiveAction::DeleteSpace {
                        space: f.other_space,
                    },
                    ReauthenticationMethod::RecoveryKey,
                )),
            )
            .err(),
            Some(SensitiveActionDenial::ReauthenticationMethodNotAllowed)
        );
    }

    #[test]
    fn policy_account_restriction_order_and_sets() {
        let f = fixture();
        let action = SensitiveAction::DeleteAccount;
        // Chính sách trước tài khoản.
        let mut ctx = context(&f, DeviceTrustState::TrustedPrimary);
        ctx.account_state = AccountState::Unknown;
        assert_eq!(
            authorize_sensitive_action(
                ctx,
                action,
                None,
                SensitiveActionPolicy {
                    max_reauthentication_window_secs: 0,
                },
                UnixSeconds::new(NOW),
            )
            .err(),
            Some(SensitiveActionDenial::InvalidPolicy)
        );
        // Tài khoản trước hạn chế.
        ctx.restriction = AccountRestriction::Unknown;
        assert_eq!(
            authorize(ctx, action, None).err(),
            Some(SensitiveActionDenial::AccountStateUnknown)
        );
        ctx.account_state = AccountState::Inactive;
        assert_eq!(
            authorize(ctx, action, None).err(),
            Some(SensitiveActionDenial::AccountNotActive)
        );
        // Hạn chế Unknown chặn mọi thao tác.
        ctx.account_state = AccountState::Active;
        for action in actions(&f) {
            assert_eq!(
                authorize(
                    ctx,
                    action,
                    Some(evidence(
                        &f,
                        ctx,
                        action,
                        ReauthenticationMethod::VaultPassword,
                    )),
                )
                .err(),
                Some(SensitiveActionDenial::RestrictionUnknown)
            );
        }
        // Hạn chế chờ đổi email chặn đúng tập FR-02b, còn lại qua cổng.
        ctx.restriction = AccountRestriction::PendingEmailChangeWithoutOldEmail;
        for action in actions(&f) {
            let blocked = matches!(
                action,
                SensitiveAction::DeleteAccount
                    | SensitiveAction::TransferOwnership { .. }
                    | SensitiveAction::TransferVault { .. }
                    | SensitiveAction::ChangeEmail { .. }
            );
            let result = authorize(
                ctx,
                action,
                Some(evidence(
                    &f,
                    ctx,
                    action,
                    ReauthenticationMethod::VaultPassword,
                )),
            );
            if blocked {
                assert_eq!(result.err(), Some(SensitiveActionDenial::AccountRestricted));
            } else {
                assert!(result.is_ok());
            }
        }
        // Hạn chế xét trước thiết bị: máy lạ xóa tài khoản lúc chờ đổi email.
        let mut untrusted = context(&f, DeviceTrustState::Untrusted);
        untrusted.restriction = AccountRestriction::PendingEmailChangeWithoutOldEmail;
        assert_eq!(
            authorize(untrusted, SensitiveAction::DeleteAccount, None).err(),
            Some(SensitiveActionDenial::AccountRestricted)
        );
        assert_eq!(
            authorize(
                untrusted,
                SensitiveAction::DeleteSpace { space: f.space },
                None,
            )
            .err(),
            Some(SensitiveActionDenial::DeviceNotTrusted)
        );
    }

    fn authorize_window(
        f: &Fixture,
        observed_at: i64,
        valid_until: i64,
        cap: i64,
        now: i64,
    ) -> Result<SensitiveActionGrant, SensitiveActionDenial> {
        let ctx = context(f, DeviceTrustState::TrustedPrimary);
        let action = SensitiveAction::DeleteSpace { space: f.space };
        let ev = VerifiedReauthentication::from_server_verification(
            f.account,
            ctx.device_id,
            f.operation,
            action,
            ReauthenticationMethod::VaultPassword,
            UnixSeconds::new(observed_at),
            UnixSeconds::new(valid_until),
        );
        authorize_sensitive_action(
            ctx,
            action,
            Some(ev),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: cap,
            },
            UnixSeconds::new(now),
        )
    }

    #[test]
    fn window_and_policy_boundaries() {
        let f = fixture();
        // Cửa sổ đúng trần qua, dài hơn trần một giây bị từ chối.
        assert!(authorize_window(&f, NOW - 10, NOW + 50, CAP, NOW).is_ok());
        assert_eq!(
            authorize_window(&f, NOW - 10, NOW + 50, CAP - 1, NOW).err(),
            Some(SensitiveActionDenial::EvidenceWindowTooLong)
        );
        assert_eq!(
            authorize_window(&f, NOW - 10, NOW + 51, CAP, NOW).err(),
            Some(SensitiveActionDenial::EvidenceWindowTooLong)
        );
        // Biên chứa now: observed_at == now và now == valid_until - 1 qua.
        assert!(authorize_window(&f, NOW, NOW + CAP, CAP, NOW).is_ok());
        assert!(authorize_window(&f, NOW - CAP + 1, NOW + 1, CAP, NOW).is_ok());
        // now == valid_until là hết hiệu lực; tương lai bị từ chối, không
        // dung sai đồng hồ dù chỉ một giây.
        assert_eq!(
            authorize_window(&f, NOW - CAP, NOW, CAP, NOW).err(),
            Some(SensitiveActionDenial::EvidenceOutsideValidityWindow)
        );
        assert_eq!(
            authorize_window(&f, NOW + 1, NOW + 1 + CAP, CAP, NOW).err(),
            Some(SensitiveActionDenial::EvidenceOutsideValidityWindow)
        );
        // Cửa sổ rỗng/âm không chứa được now nào.
        assert_eq!(
            authorize_window(&f, NOW, NOW, CAP, NOW).err(),
            Some(SensitiveActionDenial::EvidenceOutsideValidityWindow)
        );
        assert_eq!(
            authorize_window(&f, NOW + 10, NOW, CAP, NOW).err(),
            Some(SensitiveActionDenial::EvidenceOutsideValidityWindow)
        );
        // Độ dài tràn miền thời gian là quá dài ở trần CTO; trần
        // vượt CTO (301/i64::MAX) là InvalidPolicy trước mọi kiểm.
        assert_eq!(
            authorize_window(&f, i64::MIN, i64::MAX, 300, 0).err(),
            Some(SensitiveActionDenial::EvidenceWindowTooLong)
        );
        assert!(authorize_window(&f, 0, 300, 300, 0).is_ok());
        assert_eq!(
            authorize_window(&f, 0, 301, 300, 0).err(),
            Some(SensitiveActionDenial::EvidenceWindowTooLong)
        );
        for cap in [301, i64::MAX] {
            assert_eq!(
                authorize_window(&f, 0, 300, cap, 0).err(),
                Some(SensitiveActionDenial::InvalidPolicy)
            );
        }
        // Chính sách không dương bị từ chối trước mọi kiểm khác.
        for cap in [0, -1, i64::MIN] {
            assert_eq!(
                authorize_window(&f, OBSERVED, VALID_UNTIL, cap, NOW).err(),
                Some(SensitiveActionDenial::InvalidPolicy)
            );
        }
    }

    #[test]
    fn evidence_binding_swaps_every_field_and_target() {
        let f = fixture();
        let ctx = context(&f, DeviceTrustState::TrustedPrimary);
        let method = ReauthenticationMethod::VaultPassword;
        // Tráo tài khoản / thiết bị của bằng chứng.
        let action = SensitiveAction::DeleteSpace { space: f.space };
        for ev in [
            VerifiedReauthentication::from_server_verification(
                f.other_account,
                ctx.device_id,
                f.operation,
                action,
                method,
                UnixSeconds::new(OBSERVED),
                UnixSeconds::new(VALID_UNTIL),
            ),
            VerifiedReauthentication::from_server_verification(
                f.account,
                Some(f.other_device),
                f.operation,
                action,
                method,
                UnixSeconds::new(OBSERVED),
                UnixSeconds::new(VALID_UNTIL),
            ),
            VerifiedReauthentication::from_server_verification(
                f.account,
                None,
                f.operation,
                action,
                method,
                UnixSeconds::new(OBSERVED),
                UnixSeconds::new(VALID_UNTIL),
            ),
        ] {
            assert_eq!(
                authorize(ctx, action, Some(ev)).err(),
                Some(SensitiveActionDenial::EvidenceMismatch)
            );
        }
        // Tráo từng đích: bằng chứng gắn đích khác thao tác được trình.
        let swaps: Vec<(SensitiveAction, SensitiveAction)> = vec![
            (
                SensitiveAction::DeleteSpace { space: f.space },
                SensitiveAction::DeleteSpace {
                    space: f.other_space,
                },
            ),
            (
                SensitiveAction::DeleteItem {
                    space: f.space,
                    item: f.item,
                },
                SensitiveAction::DeleteItem {
                    space: f.other_space,
                    item: f.item,
                },
            ),
            (
                SensitiveAction::DeleteItem {
                    space: f.space,
                    item: f.item,
                },
                SensitiveAction::DeleteItem {
                    space: f.space,
                    item: f.other_item,
                },
            ),
            (
                SensitiveAction::RevokeMember {
                    space: f.space,
                    member: f.other_account,
                },
                SensitiveAction::RevokeMember {
                    space: f.space,
                    member: f.account,
                },
            ),
            (
                SensitiveAction::RevokeDevice {
                    target_device: f.third_device,
                },
                SensitiveAction::RevokeDevice {
                    target_device: f.other_device,
                },
            ),
            (
                SensitiveAction::ChangeSpaceConfiguration { space: f.space },
                SensitiveAction::ChangeSpaceConfiguration {
                    space: f.other_space,
                },
            ),
            (
                SensitiveAction::TransferOwnership {
                    space: f.space,
                    recipient: f.other_account,
                },
                SensitiveAction::TransferOwnership {
                    space: f.space,
                    recipient: f.account,
                },
            ),
            (
                SensitiveAction::DisconnectCloud {
                    connection: f.connection,
                },
                SensitiveAction::DisconnectCloud {
                    connection: f.other_connection,
                },
            ),
            (
                SensitiveAction::TransferVault {
                    destination_device: f.third_device,
                },
                SensitiveAction::TransferVault {
                    destination_device: f.other_device,
                },
            ),
            (
                SensitiveAction::ChangeEmail {
                    variant: EmailChangeVariant::WithOldEmailAccess,
                    current_email: f.current_email,
                    new_email: f.new_email,
                },
                SensitiveAction::ChangeEmail {
                    variant: EmailChangeVariant::WithoutOldEmailAccess,
                    current_email: f.current_email,
                    new_email: f.new_email,
                },
            ),
            (
                SensitiveAction::ChangeEmail {
                    variant: EmailChangeVariant::WithoutOldEmailAccess,
                    current_email: f.current_email,
                    new_email: f.new_email,
                },
                SensitiveAction::ChangeEmail {
                    variant: EmailChangeVariant::WithOldEmailAccess,
                    current_email: f.current_email,
                    new_email: f.new_email,
                },
            ),
            (
                SensitiveAction::DeleteAccount,
                SensitiveAction::DisableBackup,
            ),
            (
                SensitiveAction::DeleteSpace { space: f.space },
                SensitiveAction::DeleteItem {
                    space: f.space,
                    item: f.item,
                },
            ),
        ];
        for (requested, bound) in swaps {
            assert_eq!(
                authorize(ctx, requested, Some(evidence(&f, ctx, bound, method))).err(),
                Some(SensitiveActionDenial::EvidenceMismatch)
            );
        }
        // Gắn kết xét trước cửa sổ: tráo đích + quá hạn/quá dài vẫn mismatch.
        for (observed, valid) in [(NOW - CAP, NOW), (NOW - CAP - 1, NOW + 1)] {
            let ev = VerifiedReauthentication::from_server_verification(
                f.account,
                ctx.device_id,
                f.operation,
                SensitiveAction::DeleteSpace {
                    space: f.other_space,
                },
                method,
                UnixSeconds::new(observed),
                UnixSeconds::new(valid),
            );
            assert_eq!(
                authorize(ctx, action, Some(ev)).err(),
                Some(SensitiveActionDenial::EvidenceMismatch)
            );
        }
        // Bằng chứng gắn thiết bị trong khi ngữ cảnh máy lạ không thiết bị.
        let email = SensitiveAction::ChangeEmail {
            variant: EmailChangeVariant::WithoutOldEmailAccess,
            current_email: f.current_email,
            new_email: f.new_email,
        };
        let mut stranger = context(&f, DeviceTrustState::Untrusted);
        stranger.device_id = None;
        let ev = VerifiedReauthentication::from_server_verification(
            f.account,
            Some(f.other_device),
            f.operation,
            email,
            ReauthenticationMethod::RecoveryKey,
            UnixSeconds::new(OBSERVED),
            UnixSeconds::new(VALID_UNTIL),
        );
        assert_eq!(
            authorize(stranger, email, Some(ev)).err(),
            Some(SensitiveActionDenial::EvidenceMismatch)
        );
    }

    #[test]
    fn new_ids_nil_round_trip_and_distinct() {
        assert_eq!(SensitiveOperationId::from_uuid(Uuid::nil()), None);
        assert_eq!(CloudConnectionId::from_uuid(Uuid::nil()), None);
        let raw = Uuid::from_u128(u128::MAX);
        assert_eq!(
            SensitiveOperationId::from_uuid(raw).map(SensitiveOperationId::as_uuid),
            Some(raw)
        );
        assert_eq!(
            CloudConnectionId::from_uuid(raw).map(CloudConnectionId::as_uuid),
            Some(raw)
        );
        assert_ne!(SensitiveOperationId::new(), SensitiveOperationId::new());
        assert_ne!(CloudConnectionId::new(), CloudConnectionId::new());
        assert!(!SensitiveOperationId::new().as_uuid().is_nil());
        assert!(!CloudConnectionId::new().as_uuid().is_nil());
    }

    #[test]
    fn debug_redacted_and_public_code_generic_for_every_denial() {
        let f = fixture();
        let ctx = context(&f, DeviceTrustState::TrustedPrimary);
        let action = SensitiveAction::DeleteSpace { space: f.space };
        let ev = evidence(&f, ctx, action, ReauthenticationMethod::VaultPassword);
        assert_eq!(format!("{ev:?}"), "VerifiedReauthentication(..)");
        assert_eq!(format!("{ctx:?}"), "SensitiveActionContext(..)");
        assert_eq!(format!("{action:?}"), "SensitiveAction(..)");
        let grant = authorize(ctx, action, Some(ev)).unwrap();
        assert_eq!(format!("{grant:?}"), "SensitiveActionGrant(..)");
        for rendered in [
            format!("{ctx:?}"),
            format!("{action:?}"),
            format!("{grant:?}"),
        ] {
            assert!(!rendered.contains(&f.account.to_string()));
            assert!(!rendered.contains(&f.device.to_string()));
            assert!(!rendered.contains(&f.space.to_string()));
        }
        let denials = [
            SensitiveActionDenial::InvalidPolicy,
            SensitiveActionDenial::AccountNotActive,
            SensitiveActionDenial::AccountStateUnknown,
            SensitiveActionDenial::RestrictionUnknown,
            SensitiveActionDenial::AccountRestricted,
            SensitiveActionDenial::DeviceTrustUnknown,
            SensitiveActionDenial::DeviceRevoked,
            SensitiveActionDenial::SessionUnknown,
            SensitiveActionDenial::ContextInconsistent,
            SensitiveActionDenial::DeviceNotTrusted,
            SensitiveActionDenial::DeviceTrustInsufficient,
            SensitiveActionDenial::InvalidActionTarget,
            SensitiveActionDenial::ReauthenticationRequired,
            SensitiveActionDenial::ReauthenticationMethodUnknown,
            SensitiveActionDenial::ReauthenticationMethodNotAllowed,
            SensitiveActionDenial::EvidenceMismatch,
            SensitiveActionDenial::EvidenceWindowTooLong,
            SensitiveActionDenial::EvidenceOutsideValidityWindow,
            SensitiveActionDenial::GrantConversionNotAllowed,
        ];
        // Khớp exhaustive để thêm biến thể mới mà quên kiểm sẽ lộ ngay.
        for denial in denials {
            match denial {
                SensitiveActionDenial::InvalidPolicy
                | SensitiveActionDenial::AccountNotActive
                | SensitiveActionDenial::AccountStateUnknown
                | SensitiveActionDenial::RestrictionUnknown
                | SensitiveActionDenial::AccountRestricted
                | SensitiveActionDenial::DeviceTrustUnknown
                | SensitiveActionDenial::DeviceRevoked
                | SensitiveActionDenial::SessionUnknown
                | SensitiveActionDenial::ContextInconsistent
                | SensitiveActionDenial::DeviceNotTrusted
                | SensitiveActionDenial::DeviceTrustInsufficient
                | SensitiveActionDenial::InvalidActionTarget
                | SensitiveActionDenial::ReauthenticationRequired
                | SensitiveActionDenial::ReauthenticationMethodUnknown
                | SensitiveActionDenial::ReauthenticationMethodNotAllowed
                | SensitiveActionDenial::EvidenceMismatch
                | SensitiveActionDenial::EvidenceWindowTooLong
                | SensitiveActionDenial::EvidenceOutsideValidityWindow
                | SensitiveActionDenial::GrantConversionNotAllowed => {}
            }
            assert_eq!(denial.public_code(), "sensitive_action.not_available");
            assert_eq!(format!("{denial:?}"), "SensitiveActionDenial(..)");
            assert!(!denial.to_string().contains(&f.account.to_string()));
        }
    }

    #[test]
    fn lifecycle_conversion_allowed_mappings_and_fields() {
        let f = fixture();
        let method = ReauthenticationMethod::VaultPassword;
        // DeleteSpace -> DeleteSpace đúng space.
        let grant = grant_for(
            &f,
            DeviceTrustState::TrustedPrimary,
            SensitiveAction::DeleteSpace { space: f.space },
            method,
        );
        let receipt = grant
            .into_lifecycle_evidence(
                SensitiveOperationKind::DeleteSpace,
                f.space,
                UnixSeconds::new(NOW),
            )
            .unwrap();
        assert_eq!(receipt.actor, f.account);
        assert_eq!(receipt.device_id, f.device);
        assert_eq!(receipt.space_id, f.space);
        assert_eq!(receipt.operation_id.as_uuid(), f.operation.as_uuid());
        assert_eq!(receipt.kind, SensitiveOperationKind::DeleteSpace);
        assert_eq!(receipt.observed_at, UnixSeconds::new(OBSERVED));
        assert_eq!(receipt.valid_until, UnixSeconds::new(VALID_UNTIL));
        // TransferOwnership: mỗi bước một grant riêng, cả ba kind qua.
        // Yêu cầu chuyển chủ là grant của chủ (người nhận khác chủ thể);
        // Begin/Commit là grant của người nhận (người nhận là chủ thể).
        for (kind, recipient) in [
            (SensitiveOperationKind::TransferOwnership, f.other_account),
            (SensitiveOperationKind::BeginTransferCopy, f.account),
            (SensitiveOperationKind::CommitTransfer, f.account),
        ] {
            let grant = grant_for(
                &f,
                DeviceTrustState::TrustedPrimary,
                SensitiveAction::TransferOwnership {
                    space: f.space,
                    recipient,
                },
                method,
            );
            let receipt = grant
                .into_lifecycle_evidence(kind, f.space, UnixSeconds::new(NOW))
                .unwrap();
            assert_eq!(receipt.kind, kind);
            assert_eq!(receipt.space_id, f.space);
        }
        // DeleteAccount: space đích tường minh, hai kind đóng tài khoản.
        for kind in [
            SensitiveOperationKind::CloseAccountDeleteSpace,
            SensitiveOperationKind::AccountClosureTransfer,
        ] {
            let grant = grant_for(
                &f,
                DeviceTrustState::TrustedPrimary,
                SensitiveAction::DeleteAccount,
                method,
            );
            let receipt = grant
                .into_lifecycle_evidence(kind, f.other_space, UnixSeconds::new(NOW))
                .unwrap();
            assert_eq!(receipt.kind, kind);
            assert_eq!(receipt.space_id, f.other_space);
        }
        // ChangeSpaceConfiguration -> ChangeDeleteMode.
        let grant = grant_for(
            &f,
            DeviceTrustState::TrustedPrimary,
            SensitiveAction::ChangeSpaceConfiguration { space: f.space },
            method,
        );
        let receipt = grant
            .into_lifecycle_evidence(
                SensitiveOperationKind::ChangeDeleteMode,
                f.space,
                UnixSeconds::new(NOW),
            )
            .unwrap();
        assert_eq!(receipt.kind, SensitiveOperationKind::ChangeDeleteMode);
    }

    #[test]
    fn lifecycle_conversion_wrong_kind_space_or_action_denied() {
        let f = fixture();
        let method = ReauthenticationMethod::VaultPassword;
        let cases: Vec<(SensitiveAction, SensitiveOperationKind, SpaceId)> = vec![
            // Sai space.
            (
                SensitiveAction::DeleteSpace { space: f.space },
                SensitiveOperationKind::DeleteSpace,
                f.other_space,
            ),
            (
                SensitiveAction::TransferOwnership {
                    space: f.space,
                    recipient: f.other_account,
                },
                SensitiveOperationKind::BeginTransferCopy,
                f.other_space,
            ),
            (
                SensitiveAction::ChangeSpaceConfiguration { space: f.space },
                SensitiveOperationKind::ChangeDeleteMode,
                f.other_space,
            ),
            // Sai kind trong tập chồng lấp khác.
            (
                SensitiveAction::DeleteSpace { space: f.space },
                SensitiveOperationKind::TransferOwnership,
                f.space,
            ),
            (
                SensitiveAction::TransferOwnership {
                    space: f.space,
                    recipient: f.other_account,
                },
                SensitiveOperationKind::CloseAccountDeleteSpace,
                f.space,
            ),
            (
                SensitiveAction::DeleteAccount,
                SensitiveOperationKind::DeleteSpace,
                f.space,
            ),
            (
                SensitiveAction::ChangeSpaceConfiguration { space: f.space },
                SensitiveOperationKind::DeleteSpace,
                f.space,
            ),
            // Kind điểm mở không được nới qua cổng này.
            (
                SensitiveAction::DeleteSpace { space: f.space },
                SensitiveOperationKind::Recover,
                f.space,
            ),
            (
                SensitiveAction::DeleteSpace { space: f.space },
                SensitiveOperationKind::ExtendSpace,
                f.space,
            ),
            (
                SensitiveAction::DeleteSpace { space: f.space },
                SensitiveOperationKind::ClearSecurityLock,
                f.space,
            ),
            (
                SensitiveAction::DeleteSpace { space: f.space },
                SensitiveOperationKind::ClearCloudLock,
                f.space,
            ),
            (
                SensitiveAction::DeleteSpace { space: f.space },
                SensitiveOperationKind::ResolveOverLimit,
                f.space,
            ),
            // Thao tác không chồng lấp lifecycle.
            (
                SensitiveAction::DeleteItem {
                    space: f.space,
                    item: f.item,
                },
                SensitiveOperationKind::DeleteSpace,
                f.space,
            ),
            (
                SensitiveAction::DisableBackup,
                SensitiveOperationKind::DeleteSpace,
                f.space,
            ),
            (
                SensitiveAction::RevokeDevice {
                    target_device: f.third_device,
                },
                SensitiveOperationKind::DeleteSpace,
                f.space,
            ),
            (
                SensitiveAction::ChangeEmail {
                    variant: EmailChangeVariant::WithOldEmailAccess,
                    current_email: f.current_email,
                    new_email: f.new_email,
                },
                SensitiveOperationKind::DeleteSpace,
                f.space,
            ),
        ];
        for (action, kind, space) in cases {
            let grant = grant_for(&f, DeviceTrustState::TrustedPrimary, action, method);
            assert_eq!(
                grant
                    .into_lifecycle_evidence(kind, space, UnixSeconds::new(NOW))
                    .err(),
                Some(SensitiveActionDenial::GrantConversionNotAllowed)
            );
        }
        // Grant ngoài cửa sổ không mint được; sai kind xét trước cửa sổ.
        let grant = grant_for(
            &f,
            DeviceTrustState::TrustedPrimary,
            SensitiveAction::DeleteSpace { space: f.space },
            method,
        );
        assert_eq!(
            grant
                .into_lifecycle_evidence(
                    SensitiveOperationKind::DeleteSpace,
                    f.space,
                    UnixSeconds::new(VALID_UNTIL),
                )
                .err(),
            Some(SensitiveActionDenial::EvidenceOutsideValidityWindow)
        );
        let grant = grant_for(
            &f,
            DeviceTrustState::TrustedPrimary,
            SensitiveAction::DeleteSpace { space: f.space },
            method,
        );
        assert_eq!(
            grant
                .into_lifecycle_evidence(
                    SensitiveOperationKind::Recover,
                    f.space,
                    UnixSeconds::new(VALID_UNTIL),
                )
                .err(),
            Some(SensitiveActionDenial::GrantConversionNotAllowed)
        );
    }

    #[test]
    fn item_conversion_only_delete_item_exact_target() {
        let f = fixture();
        let method = ReauthenticationMethod::BiometricCurrentSet;
        let action = SensitiveAction::DeleteItem {
            space: f.space,
            item: f.item,
        };
        let grant = grant_for(&f, DeviceTrustState::TrustedPrimary, action, method);
        let receipt = grant
            .into_item_evidence(
                ItemSensitiveKind::DeleteItem,
                f.space,
                f.item,
                UnixSeconds::new(NOW),
            )
            .unwrap();
        assert_eq!(receipt.actor, f.account);
        assert_eq!(receipt.device_id, f.device);
        assert_eq!(receipt.space_id, f.space);
        assert_eq!(receipt.item_id, f.item);
        assert_eq!(receipt.operation_id.as_uuid(), f.operation.as_uuid());
        assert_eq!(receipt.kind, ItemSensitiveKind::DeleteItem);
        assert_eq!(receipt.observed_at, UnixSeconds::new(OBSERVED));
        assert_eq!(receipt.valid_until, UnixSeconds::new(VALID_UNTIL));
        // Restore/Withdraw, sai space/tệp, thao tác khác đều bị từ chối.
        for (grant_action, kind, space, item) in [
            (action, ItemSensitiveKind::RestoreItem, f.space, f.item),
            (
                action,
                ItemSensitiveKind::WithdrawOwnItemsOnLeave,
                f.space,
                f.item,
            ),
            (action, ItemSensitiveKind::DeleteItem, f.other_space, f.item),
            (action, ItemSensitiveKind::DeleteItem, f.space, f.other_item),
            (
                SensitiveAction::DeleteSpace { space: f.space },
                ItemSensitiveKind::DeleteItem,
                f.space,
                f.item,
            ),
            (
                SensitiveAction::DisableBackup,
                ItemSensitiveKind::DeleteItem,
                f.space,
                f.item,
            ),
        ] {
            let grant = grant_for(
                &f,
                DeviceTrustState::TrustedPrimary,
                grant_action,
                ReauthenticationMethod::VaultPassword,
            );
            assert_eq!(
                grant
                    .into_item_evidence(kind, space, item, UnixSeconds::new(NOW))
                    .err(),
                Some(SensitiveActionDenial::GrantConversionNotAllowed)
            );
        }
        // Grant hết cửa sổ không mint được.
        let grant = grant_for(
            &f,
            DeviceTrustState::TrustedPrimary,
            action,
            ReauthenticationMethod::VaultPassword,
        );
        assert_eq!(
            grant
                .into_item_evidence(
                    ItemSensitiveKind::DeleteItem,
                    f.space,
                    f.item,
                    UnixSeconds::new(VALID_UNTIL),
                )
                .err(),
            Some(SensitiveActionDenial::EvidenceOutsideValidityWindow)
        );
    }

    #[test]
    fn conversion_exhaustive_action_kind_matrix() {
        // Mọi thao tác (đổi email cả hai biến thể; chuyển chủ cả vai chủ
        // lẫn vai người nhận) × mọi kind biên nhận, đích đúng space/tệp:
        // chỉ tập ánh xạ đóng ở doc module mint được, còn lại bị từ chối.
        let f = fixture();
        let mut conversion_actions = actions(&f);
        conversion_actions.push(SensitiveAction::TransferOwnership {
            space: f.space,
            recipient: f.account,
        });
        let lifecycle_kinds = [
            SensitiveOperationKind::DeleteSpace,
            SensitiveOperationKind::Recover,
            SensitiveOperationKind::TransferOwnership,
            SensitiveOperationKind::BeginTransferCopy,
            SensitiveOperationKind::CommitTransfer,
            SensitiveOperationKind::AccountClosureTransfer,
            SensitiveOperationKind::CloseAccountDeleteSpace,
            SensitiveOperationKind::ChangeDeleteMode,
            SensitiveOperationKind::ExtendSpace,
            SensitiveOperationKind::ClearSecurityLock,
            SensitiveOperationKind::ClearCloudLock,
            SensitiveOperationKind::ResolveOverLimit,
        ];
        // Match exhaustive buộc cập nhật mảng trên khi thêm kind mới.
        for kind in lifecycle_kinds {
            match kind {
                SensitiveOperationKind::DeleteSpace
                | SensitiveOperationKind::Recover
                | SensitiveOperationKind::TransferOwnership
                | SensitiveOperationKind::BeginTransferCopy
                | SensitiveOperationKind::CommitTransfer
                | SensitiveOperationKind::AccountClosureTransfer
                | SensitiveOperationKind::CloseAccountDeleteSpace
                | SensitiveOperationKind::ChangeDeleteMode
                | SensitiveOperationKind::ExtendSpace
                | SensitiveOperationKind::ClearSecurityLock
                | SensitiveOperationKind::ClearCloudLock
                | SensitiveOperationKind::ResolveOverLimit => {}
            }
        }
        fn lifecycle_allowed(
            f: &Fixture,
            action: SensitiveAction,
            kind: SensitiveOperationKind,
        ) -> bool {
            match (action, kind) {
                (
                    SensitiveAction::DeleteAccount,
                    SensitiveOperationKind::CloseAccountDeleteSpace
                    | SensitiveOperationKind::AccountClosureTransfer,
                ) => true,
                (SensitiveAction::DeleteSpace { space }, SensitiveOperationKind::DeleteSpace) => {
                    space == f.space
                }
                (
                    SensitiveAction::TransferOwnership { space, recipient },
                    SensitiveOperationKind::TransferOwnership,
                ) => space == f.space && recipient != f.account,
                (
                    SensitiveAction::TransferOwnership { space, recipient },
                    SensitiveOperationKind::BeginTransferCopy
                    | SensitiveOperationKind::CommitTransfer,
                ) => space == f.space && recipient == f.account,
                (
                    SensitiveAction::ChangeSpaceConfiguration { space },
                    SensitiveOperationKind::ChangeDeleteMode,
                ) => space == f.space,
                _ => false,
            }
        }
        for (index, action) in conversion_actions.iter().copied().enumerate() {
            for kind in lifecycle_kinds {
                let grant = grant_for(
                    &f,
                    DeviceTrustState::TrustedPrimary,
                    action,
                    ReauthenticationMethod::VaultPassword,
                );
                let result = grant.into_lifecycle_evidence(kind, f.space, UnixSeconds::new(NOW));
                if lifecycle_allowed(&f, action, kind) {
                    let receipt = result.unwrap();
                    assert_eq!(receipt.kind, kind, "action #{index} kind {kind:?}");
                    assert_eq!(receipt.space_id, f.space, "action #{index} kind {kind:?}");
                } else {
                    assert_eq!(
                        result.err(),
                        Some(SensitiveActionDenial::GrantConversionNotAllowed),
                        "action #{index} kind {kind:?}"
                    );
                }
            }
        }
        let item_kinds = [
            ItemSensitiveKind::DeleteItem,
            ItemSensitiveKind::WithdrawOwnItemsOnLeave,
            ItemSensitiveKind::RestoreItem,
        ];
        for kind in item_kinds {
            match kind {
                ItemSensitiveKind::DeleteItem
                | ItemSensitiveKind::WithdrawOwnItemsOnLeave
                | ItemSensitiveKind::RestoreItem => {}
            }
        }
        for (index, action) in conversion_actions.into_iter().enumerate() {
            for kind in item_kinds {
                let grant = grant_for(
                    &f,
                    DeviceTrustState::TrustedPrimary,
                    action,
                    ReauthenticationMethod::VaultPassword,
                );
                let result = grant.into_item_evidence(kind, f.space, f.item, UnixSeconds::new(NOW));
                let allowed = matches!(
                    (action, kind),
                    (
                        SensitiveAction::DeleteItem { space, item },
                        ItemSensitiveKind::DeleteItem
                    ) if space == f.space && item == f.item
                );
                if allowed {
                    let receipt = result.unwrap();
                    assert_eq!(receipt.kind, kind, "action #{index} kind {kind:?}");
                    assert_eq!(receipt.space_id, f.space, "action #{index} kind {kind:?}");
                    assert_eq!(receipt.item_id, f.item, "action #{index} kind {kind:?}");
                } else {
                    assert_eq!(
                        result.err(),
                        Some(SensitiveActionDenial::GrantConversionNotAllowed),
                        "action #{index} kind {kind:?}"
                    );
                }
            }
        }
    }

    // ---- Security PoC (bug hunter độc lập): mỗi test khẳng định hành vi
    // an toàn kỳ vọng; dữ liệu giả hoàn toàn.

    #[test]
    fn security_poc_transfer_grant_recipient_intent_not_transplantable() {
        // Chủ xác thực lại "chuyển chủ cho người khác" không mint được biên
        // nhận bước của người nhận (Begin/Commit là xác thực lại của chính
        // người nhận trong lifecycle), và grant "chuyển cho chính mình"
        // không mint được biên nhận yêu cầu chuyển chủ của chủ. Nếu không,
        // ý định gắn trong bằng chứng bị tráo vai khi chuyển đổi.
        let f = fixture();
        let method = ReauthenticationMethod::VaultPassword;
        for kind in [
            SensitiveOperationKind::BeginTransferCopy,
            SensitiveOperationKind::CommitTransfer,
        ] {
            let grant = grant_for(
                &f,
                DeviceTrustState::TrustedPrimary,
                SensitiveAction::TransferOwnership {
                    space: f.space,
                    recipient: f.other_account,
                },
                method,
            );
            assert_eq!(
                grant
                    .into_lifecycle_evidence(kind, f.space, UnixSeconds::new(NOW))
                    .err(),
                Some(SensitiveActionDenial::GrantConversionNotAllowed),
                "kind {kind:?}"
            );
            // Người nhận tự xác thực lại chuyển cho chính mình thì mint được.
            let grant = grant_for(
                &f,
                DeviceTrustState::TrustedPrimary,
                SensitiveAction::TransferOwnership {
                    space: f.space,
                    recipient: f.account,
                },
                method,
            );
            assert!(
                grant
                    .into_lifecycle_evidence(kind, f.space, UnixSeconds::new(NOW))
                    .is_ok()
            );
        }
        let grant = grant_for(
            &f,
            DeviceTrustState::TrustedPrimary,
            SensitiveAction::TransferOwnership {
                space: f.space,
                recipient: f.account,
            },
            method,
        );
        assert_eq!(
            grant
                .into_lifecycle_evidence(
                    SensitiveOperationKind::TransferOwnership,
                    f.space,
                    UnixSeconds::new(NOW),
                )
                .err(),
            Some(SensitiveActionDenial::GrantConversionNotAllowed)
        );
    }

    #[test]
    fn security_poc_email_thief_otp_or_passkey_only_stranger_all_variants() {
        // AC-51: kẻ chiếm email trên máy lạ (Untrusted, device_id None,
        // phiên chỉ-OTP/chỉ-passkey) bị từ chối toàn bộ 12 biến thể, kể cả
        // khi trình bằng chứng mật khẩu két/sinh trắc học gắn đúng ngữ cảnh
        // máy lạ. Ngoại lệ duy nhất là đổi email mất email cũ bằng khóa
        // khôi phục — đó là chiếm khóa khôi phục, không phải chiếm email.
        let f = fixture();
        for session in [
            SessionAuthentication::OtpOnly,
            SessionAuthentication::PasskeyOnly,
        ] {
            for action in actions(&f) {
                let mut ctx = context(&f, DeviceTrustState::Untrusted);
                ctx.device_id = None;
                ctx.session_authentication = session;
                assert!(authorize(ctx, action, None).is_err(), "{session:?}");
                for method in [
                    ReauthenticationMethod::VaultPassword,
                    ReauthenticationMethod::BiometricCurrentSet,
                    ReauthenticationMethod::Unknown,
                ] {
                    assert!(
                        authorize(ctx, action, Some(evidence(&f, ctx, action, method))).is_err(),
                        "{session:?} {method:?}"
                    );
                }
                let recovery = authorize(
                    ctx,
                    action,
                    Some(evidence(
                        &f,
                        ctx,
                        action,
                        ReauthenticationMethod::RecoveryKey,
                    )),
                );
                if matches!(
                    action,
                    SensitiveAction::ChangeEmail {
                        variant: EmailChangeVariant::WithoutOldEmailAccess,
                        ..
                    }
                ) {
                    assert!(recovery.is_ok());
                } else {
                    assert!(recovery.is_err());
                }
                // Bằng chứng ăn cắp gắn thiết bị tin cậy của nạn nhân cũng
                // không dùng được trên máy lạ không thiết bị.
                let stolen = VerifiedReauthentication::from_server_verification(
                    f.account,
                    Some(f.device),
                    f.operation,
                    action,
                    ReauthenticationMethod::VaultPassword,
                    UnixSeconds::new(OBSERVED),
                    UnixSeconds::new(VALID_UNTIL),
                );
                assert!(authorize(ctx, action, Some(stolen)).is_err());
            }
        }
    }

    #[test]
    fn security_poc_trusted_device_without_fresh_reauth_denied() {
        // Thiết bị tin cậy (chính/phụ) chưa xác thực lại tươi, hoặc bằng
        // chứng đã hết cửa sổ, bị từ chối; đối chứng dương: xác thực lại
        // tươi trên máy chính qua cổng.
        let f = fixture();
        for trust in [
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
        ] {
            for action in actions(&f) {
                let ctx = context(&f, trust);
                assert!(authorize(ctx, action, None).is_err(), "{trust:?}");
                let stale = VerifiedReauthentication::from_server_verification(
                    f.account,
                    ctx.device_id,
                    f.operation,
                    action,
                    ReauthenticationMethod::VaultPassword,
                    UnixSeconds::new(NOW - CAP),
                    UnixSeconds::new(NOW),
                );
                assert!(authorize(ctx, action, Some(stale)).is_err(), "{trust:?}");
            }
        }
        let ctx = context(&f, DeviceTrustState::TrustedPrimary);
        let action = SensitiveAction::DeleteSpace { space: f.space };
        assert!(
            authorize(
                ctx,
                action,
                Some(evidence(
                    &f,
                    ctx,
                    action,
                    ReauthenticationMethod::BiometricCurrentSet
                ))
            )
            .is_ok()
        );
    }

    #[test]
    fn security_poc_transplant_valid_evidence_across_every_axis() {
        // Bằng chứng hợp lệ cho một đích không transplant sang space/item/
        // member/recipient/connection/destination/variant/operation-context
        // khác: lệch thao tác/đích là EvidenceMismatch, lệch tài khoản/
        // thiết bị ngữ cảnh cũng vậy.
        let f = fixture();
        let ctx = context(&f, DeviceTrustState::TrustedPrimary);
        let method = ReauthenticationMethod::VaultPassword;
        let pairs: Vec<(SensitiveAction, SensitiveAction)> = vec![
            (
                SensitiveAction::RevokeMember {
                    space: f.other_space,
                    member: f.other_account,
                },
                SensitiveAction::RevokeMember {
                    space: f.space,
                    member: f.other_account,
                },
            ),
            (
                SensitiveAction::TransferOwnership {
                    space: f.other_space,
                    recipient: f.other_account,
                },
                SensitiveAction::TransferOwnership {
                    space: f.space,
                    recipient: f.other_account,
                },
            ),
            (
                SensitiveAction::TransferOwnership {
                    space: f.space,
                    recipient: f.account,
                },
                SensitiveAction::TransferOwnership {
                    space: f.space,
                    recipient: f.other_account,
                },
            ),
            (
                SensitiveAction::RevokeDevice {
                    target_device: f.other_device,
                },
                SensitiveAction::RevokeDevice {
                    target_device: f.third_device,
                },
            ),
            (
                SensitiveAction::ChangeEmail {
                    variant: EmailChangeVariant::WithoutOldEmailAccess,
                    current_email: f.current_email,
                    new_email: f.new_email,
                },
                SensitiveAction::ChangeEmail {
                    variant: EmailChangeVariant::WithOldEmailAccess,
                    current_email: f.current_email,
                    new_email: f.new_email,
                },
            ),
            (
                SensitiveAction::DisableBackup,
                SensitiveAction::DeleteAccount,
            ),
        ];
        for (requested, bound) in pairs {
            assert_eq!(
                authorize(ctx, requested, Some(evidence(&f, ctx, bound, method))).err(),
                Some(SensitiveActionDenial::EvidenceMismatch)
            );
        }
        // Cùng bằng chứng, ngữ cảnh tài khoản/thiết bị khác.
        let action = SensitiveAction::DeleteSpace { space: f.space };
        let mut other_ctx = ctx;
        other_ctx.account_id = f.other_account;
        assert_eq!(
            authorize(other_ctx, action, Some(evidence(&f, ctx, action, method))).err(),
            Some(SensitiveActionDenial::EvidenceMismatch)
        );
        let mut other_device_ctx = ctx;
        other_device_ctx.device_id = Some(f.third_device);
        assert_eq!(
            authorize(
                other_device_ctx,
                action,
                Some(evidence(&f, ctx, action, method))
            )
            .err(),
            Some(SensitiveActionDenial::EvidenceMismatch)
        );
    }

    #[test]
    fn security_poc_window_future_stale_long_and_extreme_policy() {
        // Cửa sổ chứa now nhưng dài hơn trần, bằng chứng tương lai/cũ, cửa
        // sổ âm/rỗng/tràn miền và chính sách cực trị đều fail-closed; trần
        // dương nhỏ nhất vẫn được tôn trọng đúng một giây.
        let f = fixture();
        // Chứa now nhưng quá dài so với trần.
        assert_eq!(
            authorize_window(&f, NOW - 3_600, NOW + 3_600, CAP, NOW).err(),
            Some(SensitiveActionDenial::EvidenceWindowTooLong)
        );
        // Tương lai một giây, hết hạn đúng biên, rỗng, âm.
        for (observed, valid) in [
            (NOW + 1, NOW + 2),
            (NOW - 1, NOW),
            (NOW, NOW),
            (NOW + 10, NOW - 10),
            (i64::MIN, i64::MAX),
            (i64::MIN, i64::MIN + 1),
        ] {
            assert!(
                authorize_window(&f, observed, valid, CAP, NOW).is_err(),
                "{observed}..{valid}"
            );
        }
        // Trần 1 giây: cửa sổ 1 giây chứa now qua, 2 giây bị từ chối.
        assert!(authorize_window(&f, NOW, NOW + 1, 1, NOW).is_ok());
        assert_eq!(
            authorize_window(&f, NOW, NOW + 2, 1, NOW).err(),
            Some(SensitiveActionDenial::EvidenceWindowTooLong)
        );
        // Chính sách không dương kể cả bằng chứng hoàn hảo.
        for cap in [0, -1, i64::MIN] {
            assert_eq!(
                authorize_window(&f, OBSERVED, VALID_UNTIL, cap, NOW).err(),
                Some(SensitiveActionDenial::InvalidPolicy)
            );
        }
    }

    #[test]
    fn security_poc_context_contradictions_never_upgrade_session() {
        // Ngữ cảnh mâu thuẫn không bao giờ lấy phía cao hơn, kể cả đường
        // khóa khôi phục đổi email mất email cũ.
        let f = fixture();
        let email = SensitiveAction::ChangeEmail {
            variant: EmailChangeVariant::WithoutOldEmailAccess,
            current_email: f.current_email,
            new_email: f.new_email,
        };
        let contradictions: Vec<(DeviceTrustState, SessionAuthentication, Option<DeviceId>)> = vec![
            (
                DeviceTrustState::TrustedPrimary,
                SessionAuthentication::OtpOnly,
                Some(f.device),
            ),
            (
                DeviceTrustState::TrustedPrimary,
                SessionAuthentication::PasskeyOnly,
                Some(f.device),
            ),
            (
                DeviceTrustState::TrustedSecondary,
                SessionAuthentication::OtpOnly,
                Some(f.device),
            ),
            (
                DeviceTrustState::Untrusted,
                SessionAuthentication::TrustedDevice,
                Some(f.other_device),
            ),
            (
                DeviceTrustState::TrustedPrimary,
                SessionAuthentication::TrustedDevice,
                None,
            ),
            (
                DeviceTrustState::TrustedSecondary,
                SessionAuthentication::TrustedDevice,
                None,
            ),
            (
                DeviceTrustState::Revoked,
                SessionAuthentication::OtpOnly,
                Some(f.device),
            ),
            (
                DeviceTrustState::Unknown,
                SessionAuthentication::OtpOnly,
                None,
            ),
        ];
        for (trust, session, device_id) in contradictions {
            let mut ctx = context(&f, trust);
            ctx.session_authentication = session;
            ctx.device_id = device_id;
            for method in [
                ReauthenticationMethod::VaultPassword,
                ReauthenticationMethod::RecoveryKey,
            ] {
                assert!(
                    authorize(ctx, email, Some(evidence(&f, ctx, email, method))).is_err(),
                    "{trust:?} {session:?} {method:?}"
                );
            }
            // Và không thao tác nào khác lọt qua ngữ cảnh mâu thuẫn.
            for action in actions(&f) {
                assert!(
                    authorize(
                        ctx,
                        action,
                        Some(evidence(
                            &f,
                            ctx,
                            action,
                            ReauthenticationMethod::VaultPassword
                        ))
                    )
                    .is_err()
                );
            }
        }
    }

    #[test]
    fn security_poc_secondary_biometric_and_recovery_key_scope() {
        // Thiết bị phụ không làm thao tác máy chính dù mật khẩu két/sinh
        // trắc học; sinh trắc học không đổi email mất email cũ ở mọi mức
        // tin cậy; khóa khôi phục không làm thao tác nào khác. Đối chứng
        // dương: phụ thu hồi thiết bị/đổi email còn email cũ được.
        let f = fixture();
        let secondary = context(&f, DeviceTrustState::TrustedSecondary);
        for action in actions(&f) {
            if category(action) == Category::Primary {
                for method in [
                    ReauthenticationMethod::VaultPassword,
                    ReauthenticationMethod::BiometricCurrentSet,
                ] {
                    assert_eq!(
                        authorize(
                            secondary,
                            action,
                            Some(evidence(&f, secondary, action, method))
                        )
                        .err(),
                        Some(SensitiveActionDenial::DeviceTrustInsufficient)
                    );
                }
            }
        }
        for action in [
            SensitiveAction::RevokeDevice {
                target_device: f.third_device,
            },
            SensitiveAction::ChangeEmail {
                variant: EmailChangeVariant::WithOldEmailAccess,
                current_email: f.current_email,
                new_email: f.new_email,
            },
        ] {
            assert!(
                authorize(
                    secondary,
                    action,
                    Some(evidence(
                        &f,
                        secondary,
                        action,
                        ReauthenticationMethod::BiometricCurrentSet
                    ))
                )
                .is_ok()
            );
        }
        let email = SensitiveAction::ChangeEmail {
            variant: EmailChangeVariant::WithoutOldEmailAccess,
            current_email: f.current_email,
            new_email: f.new_email,
        };
        for trust in [
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            DeviceTrustState::Untrusted,
        ] {
            let ctx = context(&f, trust);
            assert_eq!(
                authorize(
                    ctx,
                    email,
                    Some(evidence(
                        &f,
                        ctx,
                        email,
                        ReauthenticationMethod::BiometricCurrentSet
                    ))
                )
                .err(),
                Some(SensitiveActionDenial::ReauthenticationMethodNotAllowed),
                "{trust:?}"
            );
        }
        let primary = context(&f, DeviceTrustState::TrustedPrimary);
        for action in actions(&f) {
            if action != email {
                assert_eq!(
                    authorize(
                        primary,
                        action,
                        Some(evidence(
                            &f,
                            primary,
                            action,
                            ReauthenticationMethod::RecoveryKey
                        ))
                    )
                    .err(),
                    Some(SensitiveActionDenial::ReauthenticationMethodNotAllowed)
                );
            }
        }
    }

    #[test]
    fn security_poc_unknown_on_every_axis_fail_closed() {
        // Unknown ở tài khoản/độ tin cậy/phiên/hạn chế/phương thức và tài
        // khoản không hoạt động đều chặn toàn bộ 12 biến thể.
        let f = fixture();
        for action in actions(&f) {
            let base = context(&f, DeviceTrustState::TrustedPrimary);
            let method = ReauthenticationMethod::VaultPassword;
            let mut ctx = base;
            ctx.account_state = AccountState::Unknown;
            assert!(authorize(ctx, action, Some(evidence(&f, ctx, action, method))).is_err());
            ctx.account_state = AccountState::Inactive;
            assert!(authorize(ctx, action, Some(evidence(&f, ctx, action, method))).is_err());
            ctx = base;
            ctx.device_trust = DeviceTrustState::Unknown;
            assert!(authorize(ctx, action, Some(evidence(&f, ctx, action, method))).is_err());
            ctx = base;
            ctx.session_authentication = SessionAuthentication::Unknown;
            assert!(authorize(ctx, action, Some(evidence(&f, ctx, action, method))).is_err());
            ctx = base;
            ctx.restriction = AccountRestriction::Unknown;
            assert!(authorize(ctx, action, Some(evidence(&f, ctx, action, method))).is_err());
            assert!(
                authorize(
                    base,
                    action,
                    Some(evidence(&f, base, action, ReauthenticationMethod::Unknown))
                )
                .is_err()
            );
        }
    }

    #[test]
    fn security_poc_pending_email_change_restriction_no_bypass() {
        // Trong chờ an toàn đổi email mất email cũ (FR-02b), tập bị chặn
        // không lách được bằng phương thức/thiết bị nào, gồm khóa khôi
        // phục đổi email lần nữa từ máy lạ.
        let f = fixture();
        let blocked = [
            SensitiveAction::DeleteAccount,
            SensitiveAction::TransferOwnership {
                space: f.space,
                recipient: f.other_account,
            },
            SensitiveAction::TransferVault {
                destination_device: f.third_device,
            },
            SensitiveAction::ChangeEmail {
                variant: EmailChangeVariant::WithOldEmailAccess,
                current_email: f.current_email,
                new_email: f.new_email,
            },
            SensitiveAction::ChangeEmail {
                variant: EmailChangeVariant::WithoutOldEmailAccess,
                current_email: f.current_email,
                new_email: f.new_email,
            },
        ];
        for trust in [
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            DeviceTrustState::Untrusted,
        ] {
            for action in blocked {
                let mut ctx = context(&f, trust);
                ctx.restriction = AccountRestriction::PendingEmailChangeWithoutOldEmail;
                for method in [
                    ReauthenticationMethod::VaultPassword,
                    ReauthenticationMethod::BiometricCurrentSet,
                    ReauthenticationMethod::RecoveryKey,
                ] {
                    assert_eq!(
                        authorize(ctx, action, Some(evidence(&f, ctx, action, method))).err(),
                        Some(SensitiveActionDenial::AccountRestricted),
                        "{trust:?} {method:?}"
                    );
                }
                assert_eq!(
                    authorize(ctx, action, None).err(),
                    Some(SensitiveActionDenial::AccountRestricted)
                );
            }
        }
    }

    #[test]
    fn security_poc_grant_conversion_open_kinds_and_wrong_targets() {
        // Grant không mint biên nhận kind điểm mở (Recover/ExtendSpace/
        // ClearSecurityLock/ClearCloudLock/ResolveOverLimit/RestoreItem/
        // WithdrawOwnItemsOnLeave), không mint cho thao tác không chồng
        // lấp, và grant ngoài cửa sổ (quá khứ/tương lai) không mint được.
        let f = fixture();
        let method = ReauthenticationMethod::VaultPassword;
        let open_kinds = [
            SensitiveOperationKind::Recover,
            SensitiveOperationKind::ExtendSpace,
            SensitiveOperationKind::ClearSecurityLock,
            SensitiveOperationKind::ClearCloudLock,
            SensitiveOperationKind::ResolveOverLimit,
        ];
        for action in [
            SensitiveAction::DeleteAccount,
            SensitiveAction::DeleteSpace { space: f.space },
            SensitiveAction::TransferOwnership {
                space: f.space,
                recipient: f.other_account,
            },
            SensitiveAction::ChangeSpaceConfiguration { space: f.space },
        ] {
            for kind in open_kinds {
                let grant = grant_for(&f, DeviceTrustState::TrustedPrimary, action, method);
                assert_eq!(
                    grant
                        .into_lifecycle_evidence(kind, f.space, UnixSeconds::new(NOW))
                        .err(),
                    Some(SensitiveActionDenial::GrantConversionNotAllowed),
                    "{kind:?}"
                );
            }
        }
        // Thao tác không chồng lấp lifecycle/item không mint được gì.
        for action in [
            SensitiveAction::RevokeMember {
                space: f.space,
                member: f.other_account,
            },
            SensitiveAction::RevokeDevice {
                target_device: f.third_device,
            },
            SensitiveAction::DisconnectCloud {
                connection: f.connection,
            },
            SensitiveAction::TransferVault {
                destination_device: f.third_device,
            },
            SensitiveAction::ChangeEmail {
                variant: EmailChangeVariant::WithOldEmailAccess,
                current_email: f.current_email,
                new_email: f.new_email,
            },
            SensitiveAction::DisableBackup,
        ] {
            let grant = grant_for(&f, DeviceTrustState::TrustedPrimary, action, method);
            assert!(
                grant
                    .into_lifecycle_evidence(
                        SensitiveOperationKind::DeleteSpace,
                        f.space,
                        UnixSeconds::new(NOW)
                    )
                    .is_err()
            );
            let grant = grant_for(&f, DeviceTrustState::TrustedPrimary, action, method);
            assert!(
                grant
                    .into_item_evidence(
                        ItemSensitiveKind::DeleteItem,
                        f.space,
                        f.item,
                        UnixSeconds::new(NOW)
                    )
                    .is_err()
            );
        }
        // Grant chưa tới cửa sổ / đã hết cửa sổ không mint được.
        for now in [OBSERVED - 1, VALID_UNTIL, VALID_UNTIL + 3_600] {
            let grant = grant_for(
                &f,
                DeviceTrustState::TrustedPrimary,
                SensitiveAction::DeleteSpace { space: f.space },
                method,
            );
            assert_eq!(
                grant
                    .into_lifecycle_evidence(
                        SensitiveOperationKind::DeleteSpace,
                        f.space,
                        UnixSeconds::new(now)
                    )
                    .err(),
                Some(SensitiveActionDenial::EvidenceOutsideValidityWindow)
            );
            let grant = grant_for(
                &f,
                DeviceTrustState::TrustedPrimary,
                SensitiveAction::DeleteItem {
                    space: f.space,
                    item: f.item,
                },
                method,
            );
            assert_eq!(
                grant
                    .into_item_evidence(
                        ItemSensitiveKind::DeleteItem,
                        f.space,
                        f.item,
                        UnixSeconds::new(now)
                    )
                    .err(),
                Some(SensitiveActionDenial::EvidenceOutsideValidityWindow)
            );
        }
    }

    #[test]
    fn security_poc_manual_clone_and_receipt_forge_caller_boundary() {
        // Ranh giới tin cậy phía server (đặc tả hành vi hiện tại, không
        // phải bảo đảm của domain): getter + constructor công khai cho
        // phép tầng gọi tự clone bằng chứng/grant thành bằng chứng mới
        // (kể cả kéo dài cửa sổ), và trường pub của biên nhận cũ cho phép
        // dựng/sửa trực tiếp. Domain không tự xác minh sinh trắc học/mật
        // khẩu két/khóa khôi phục; bất biến tầng gọi cấm các đường này và
        // tiêu hao operation_id nguyên tử. Test này khóa đặc tả để khi
        // thu hẹp visibility, nó phải được cập nhật tường minh.
        let f = fixture();
        let ctx = context(&f, DeviceTrustState::TrustedPrimary);
        let action = SensitiveAction::DeleteSpace { space: f.space };
        let ev = evidence(&f, ctx, action, ReauthenticationMethod::VaultPassword);
        let cloned = VerifiedReauthentication::from_server_verification(
            ev.account_id(),
            ev.device_id(),
            ev.operation_id(),
            ev.action(),
            ev.method(),
            ev.observed_at(),
            UnixSeconds::new(VALID_UNTIL + CAP),
        );
        assert!(authorize(ctx, action, Some(ev)).is_ok());
        // Bản clone tay với cửa sổ kéo dài vẫn qua cổng ở tầng domain.
        assert!(
            authorize_sensitive_action(
                ctx,
                action,
                Some(cloned),
                SensitiveActionPolicy {
                    max_reauthentication_window_secs: CAP * 2,
                },
                UnixSeconds::new(NOW),
            )
            .is_ok()
        );
        // Biên nhận cũ dựng trực tiếp không cần grant.
        let forged = SensitiveOperationEvidence {
            actor: f.account,
            device_id: f.device,
            space_id: f.space,
            operation_id: LifecycleOperationId::from_uuid(f.operation.as_uuid()).unwrap(),
            kind: SensitiveOperationKind::DeleteSpace,
            observed_at: UnixSeconds::new(OBSERVED),
            valid_until: UnixSeconds::new(VALID_UNTIL),
        };
        let mut mutated = forged;
        mutated.space_id = f.other_space;
        mutated.kind = SensitiveOperationKind::Recover;
        assert_ne!(mutated.space_id, forged.space_id);
        assert_eq!(mutated.kind, SensitiveOperationKind::Recover);
    }

    #[test]
    fn security_poc_no_secret_pii_or_reason_oracle_in_outputs() {
        // Debug đã che, Display không chứa định danh, và public_code là
        // duy nhất cho mọi lý do từ chối (không oracle phân biệt lý do ở
        // mặt công khai; Display/Debug nội bộ cấm đưa ra ngoài).
        let f = fixture();
        let ctx = context(&f, DeviceTrustState::TrustedPrimary);
        let action = SensitiveAction::DeleteSpace { space: f.space };
        let ev = evidence(&f, ctx, action, ReauthenticationMethod::VaultPassword);
        let grant = authorize(ctx, action, Some(ev)).unwrap();
        let ids = [
            f.account.to_string(),
            f.device.to_string(),
            f.space.to_string(),
            f.operation.to_string(),
        ];
        for rendered in [
            format!("{ctx:?}"),
            format!("{action:?}"),
            format!("{grant:?}"),
        ] {
            for id in &ids {
                assert!(!rendered.contains(id.as_str()));
            }
        }
        let denials = [
            SensitiveActionDenial::InvalidPolicy,
            SensitiveActionDenial::AccountNotActive,
            SensitiveActionDenial::AccountStateUnknown,
            SensitiveActionDenial::RestrictionUnknown,
            SensitiveActionDenial::AccountRestricted,
            SensitiveActionDenial::DeviceTrustUnknown,
            SensitiveActionDenial::DeviceRevoked,
            SensitiveActionDenial::SessionUnknown,
            SensitiveActionDenial::ContextInconsistent,
            SensitiveActionDenial::DeviceNotTrusted,
            SensitiveActionDenial::DeviceTrustInsufficient,
            SensitiveActionDenial::InvalidActionTarget,
            SensitiveActionDenial::ReauthenticationRequired,
            SensitiveActionDenial::ReauthenticationMethodUnknown,
            SensitiveActionDenial::ReauthenticationMethodNotAllowed,
            SensitiveActionDenial::EvidenceMismatch,
            SensitiveActionDenial::EvidenceWindowTooLong,
            SensitiveActionDenial::EvidenceOutsideValidityWindow,
            SensitiveActionDenial::GrantConversionNotAllowed,
        ];
        let codes: std::collections::HashSet<&str> =
            denials.iter().map(|d| d.public_code()).collect();
        assert_eq!(codes.len(), 1);
        for denial in denials {
            assert_eq!(format!("{denial:?}"), "SensitiveActionDenial(..)");
            for id in &ids {
                assert!(!denial.to_string().contains(id.as_str()));
            }
        }
    }
    #[test]
    fn pending_retry_grant_flag_obligations_and_normal_flag_false() {
        let f = fixture();
        let binding = retry_binding(&f);
        // Binding Copy/Eq, Debug che định danh.
        let copied = binding;
        assert_eq!(copied, binding);
        let rendered = format!("{binding:?}");
        assert_eq!(rendered, "PendingEmailChangeRetryBinding(..)");
        for id in [f.account.to_string(), f.operation.to_string()] {
            assert!(!rendered.contains(id.as_str()));
        }
        // Exact retry: grant cờ true, nghĩa vụ exact, gắn kết nguyên.
        let grant =
            authorize_retry(pending_context(&f), binding, Some(retry_evidence(binding))).unwrap();
        assert!(grant.is_pending_email_change_retry());
        assert_eq!(grant.account_id(), f.account);
        assert_eq!(grant.device_id(), Some(f.device));
        assert_eq!(grant.operation_id(), f.operation);
        assert_eq!(grant.action(), binding.action());
        assert_eq!(grant.method(), ReauthenticationMethod::VaultPassword);
        assert_eq!(
            grant.obligations(),
            &[
                SensitiveActionObligation::VerifyNewEmailOtp,
                SensitiveActionObligation::EmailChangeSafetyWait,
            ]
        );
        // Cờ thử lại không mở chuyển đổi biên nhận lifecycle/item.
        let grant =
            authorize_retry(pending_context(&f), binding, Some(retry_evidence(binding))).unwrap();
        assert_eq!(
            grant
                .into_lifecycle_evidence(
                    SensitiveOperationKind::DeleteSpace,
                    f.space,
                    UnixSeconds::new(NOW),
                )
                .err(),
            Some(SensitiveActionDenial::GrantConversionNotAllowed)
        );
        let grant =
            authorize_retry(pending_context(&f), binding, Some(retry_evidence(binding))).unwrap();
        assert_eq!(
            grant
                .into_item_evidence(
                    ItemSensitiveKind::DeleteItem,
                    f.space,
                    f.item,
                    UnixSeconds::new(NOW),
                )
                .err(),
            Some(SensitiveActionDenial::GrantConversionNotAllowed)
        );
        // Đường thường luôn cờ false, kể cả hai biến thể đổi email.
        for action in actions(&f) {
            let grant = grant_for(
                &f,
                DeviceTrustState::TrustedPrimary,
                action,
                ReauthenticationMethod::VaultPassword,
            );
            assert!(!grant.is_pending_email_change_retry(), "{action:?}");
        }
        // Đường thường khi đang chờ chặn cả thử lại exact: không cờ
        // caller nào miễn hạn chế, phải đi đường thử lại riêng.
        assert_eq!(
            authorize(
                pending_context(&f),
                binding.action(),
                Some(retry_evidence(binding)),
            )
            .err(),
            Some(SensitiveActionDenial::AccountRestricted)
        );
        // Khóa khôi phục máy lạ device None qua đường thử lại.
        let stranger_binding = PendingEmailChangeRetryBinding {
            device_id: None,
            method: ReauthenticationMethod::RecoveryKey,
            ..binding
        };
        let mut stranger = context(&f, DeviceTrustState::Untrusted);
        stranger.device_id = None;
        stranger.restriction = AccountRestriction::PendingEmailChangeWithoutOldEmail;
        let grant = authorize_retry(
            stranger,
            stranger_binding,
            Some(retry_evidence(stranger_binding)),
        )
        .unwrap();
        assert!(grant.is_pending_email_change_retry());
        assert_eq!(grant.device_id(), None);
        assert_eq!(grant.method(), ReauthenticationMethod::RecoveryKey);
        // Mật khẩu két thiết bị phụ tin cậy và khóa khôi phục thiết bị
        // tin cậy cũng qua.
        let mut secondary = pending_context(&f);
        secondary.device_trust = DeviceTrustState::TrustedSecondary;
        assert!(authorize_retry(secondary, binding, Some(retry_evidence(binding))).is_ok());
        let recovery_binding = PendingEmailChangeRetryBinding {
            method: ReauthenticationMethod::RecoveryKey,
            ..binding
        };
        assert!(
            authorize_retry(
                pending_context(&f),
                recovery_binding,
                Some(retry_evidence(recovery_binding)),
            )
            .is_ok()
        );
        // Bị từ chối không tiêu hao định danh: bằng chứng cháy, thử
        // lại bằng bằng chứng tươi cùng binding/UUID qua được.
        let bad = VerifiedReauthentication::from_server_verification(
            f.other_account,
            binding.device_id,
            binding.operation_id,
            binding.action(),
            binding.method,
            UnixSeconds::new(OBSERVED),
            UnixSeconds::new(VALID_UNTIL),
        );
        assert_eq!(
            authorize_retry(pending_context(&f), binding, Some(bad)).err(),
            Some(SensitiveActionDenial::EvidenceMismatch)
        );
        assert!(
            authorize_retry(pending_context(&f), binding, Some(retry_evidence(binding)),).is_ok()
        );
    }

    #[test]
    fn pending_retry_check_order_locked_every_axis() {
        let f = fixture();
        let binding = retry_binding(&f);
        let action = binding.action();
        let ev = |account: AccountId,
                  device: Option<DeviceId>,
                  operation: SensitiveOperationId,
                  ev_action: SensitiveAction,
                  method: ReauthenticationMethod,
                  observed: i64,
                  valid: i64| {
            VerifiedReauthentication::from_server_verification(
                account,
                device,
                operation,
                ev_action,
                method,
                UnixSeconds::new(observed),
                UnixSeconds::new(valid),
            )
        };
        let exact = || retry_evidence(binding);
        // 1. Chính sách trước tài khoản/hạn chế/thiếu bằng chứng.
        let mut ctx = pending_context(&f);
        ctx.account_state = AccountState::Inactive;
        ctx.restriction = AccountRestriction::None;
        assert_eq!(
            authorize_pending_email_change_retry(
                ctx,
                binding,
                None,
                SensitiveActionPolicy {
                    max_reauthentication_window_secs: 0,
                },
                UnixSeconds::new(NOW),
            )
            .err(),
            Some(SensitiveActionDenial::InvalidPolicy)
        );
        // 2. Tài khoản trước hạn chế.
        ctx.restriction = AccountRestriction::Unknown;
        assert_eq!(
            authorize_retry(ctx, binding, None).err(),
            Some(SensitiveActionDenial::AccountNotActive)
        );
        ctx.account_state = AccountState::Unknown;
        ctx.restriction = AccountRestriction::None;
        assert_eq!(
            authorize_retry(ctx, binding, None).err(),
            Some(SensitiveActionDenial::AccountStateUnknown)
        );
        // 3. Hạn chế exact trước thiết bị/phương thức: None/Unknown
        // không dùng được đường thử lại kể cả thiết bị thu hồi.
        for (restriction, denial) in [
            (
                AccountRestriction::None,
                SensitiveActionDenial::AccountRestricted,
            ),
            (
                AccountRestriction::Unknown,
                SensitiveActionDenial::RestrictionUnknown,
            ),
        ] {
            let mut ctx = pending_context(&f);
            ctx.restriction = restriction;
            ctx.device_trust = DeviceTrustState::Revoked;
            assert_eq!(
                authorize_retry(ctx, binding, None).err(),
                Some(denial),
                "{restriction:?}"
            );
        }
        // 4. Thiết bị/phiên như đường thường, trước thiếu bằng chứng.
        for (mutate, denial) in [
            (
                DeviceTrustState::Revoked,
                SensitiveActionDenial::DeviceRevoked,
            ),
            (
                DeviceTrustState::Unknown,
                SensitiveActionDenial::DeviceTrustUnknown,
            ),
        ] {
            let mut ctx = pending_context(&f);
            ctx.device_trust = mutate;
            assert_eq!(authorize_retry(ctx, binding, None).err(), Some(denial));
        }
        let mut ctx = pending_context(&f);
        ctx.session_authentication = SessionAuthentication::Unknown;
        assert_eq!(
            authorize_retry(ctx, binding, None).err(),
            Some(SensitiveActionDenial::SessionUnknown)
        );
        let mut ctx = pending_context(&f);
        ctx.session_authentication = SessionAuthentication::OtpOnly;
        assert_eq!(
            authorize_retry(ctx, binding, None).err(),
            Some(SensitiveActionDenial::ContextInconsistent)
        );
        let mut ctx = context(&f, DeviceTrustState::Untrusted);
        ctx.session_authentication = SessionAuthentication::TrustedDevice;
        ctx.restriction = AccountRestriction::PendingEmailChangeWithoutOldEmail;
        assert_eq!(
            authorize_retry(ctx, binding, None).err(),
            Some(SensitiveActionDenial::ContextInconsistent)
        );
        let mut ctx = pending_context(&f);
        ctx.device_id = None;
        assert_eq!(
            authorize_retry(ctx, binding, None).err(),
            Some(SensitiveActionDenial::ContextInconsistent)
        );
        // 5. Thiếu bằng chứng trước phương thức của binding.
        let biometric_binding = PendingEmailChangeRetryBinding {
            method: ReauthenticationMethod::BiometricCurrentSet,
            ..binding
        };
        assert_eq!(
            authorize_retry(pending_context(&f), biometric_binding, None).err(),
            Some(SensitiveActionDenial::ReauthenticationRequired)
        );
        // Phương thức trước gắn kết: sinh trắc học kể cả bằng chứng
        // tráo tài khoản; Unknown riêng; mật khẩu két máy lạ bị chặn.
        assert_eq!(
            authorize_retry(
                pending_context(&f),
                biometric_binding,
                Some(ev(
                    f.other_account,
                    binding.device_id,
                    binding.operation_id,
                    action,
                    ReauthenticationMethod::BiometricCurrentSet,
                    OBSERVED,
                    VALID_UNTIL,
                )),
            )
            .err(),
            Some(SensitiveActionDenial::ReauthenticationMethodNotAllowed)
        );
        let unknown_binding = PendingEmailChangeRetryBinding {
            method: ReauthenticationMethod::Unknown,
            ..binding
        };
        assert_eq!(
            authorize_retry(
                pending_context(&f),
                unknown_binding,
                Some(retry_evidence(unknown_binding)),
            )
            .err(),
            Some(SensitiveActionDenial::ReauthenticationMethodUnknown)
        );
        let stranger_binding = PendingEmailChangeRetryBinding {
            device_id: None,
            ..binding
        };
        let mut stranger = context(&f, DeviceTrustState::Untrusted);
        stranger.device_id = None;
        stranger.restriction = AccountRestriction::PendingEmailChangeWithoutOldEmail;
        assert_eq!(
            authorize_retry(
                stranger,
                stranger_binding,
                Some(retry_evidence(stranger_binding)),
            )
            .err(),
            Some(SensitiveActionDenial::ReauthenticationMethodNotAllowed)
        );
        // 6. Gắn kết exact mọi trục, trước cửa sổ.
        let mut other_account_ctx = pending_context(&f);
        other_account_ctx.account_id = f.other_account;
        let mut other_device_ctx = pending_context(&f);
        other_device_ctx.device_id = Some(f.other_device);
        other_device_ctx.device_trust = DeviceTrustState::TrustedSecondary;
        let mismatch_cases: Vec<(
            SensitiveActionContext,
            PendingEmailChangeRetryBinding,
            VerifiedReauthentication,
        )> = vec![
            // Ngữ cảnh tài khoản khác binding/bằng chứng.
            (other_account_ctx, binding, exact()),
            // Bằng chứng tài khoản khác.
            (
                pending_context(&f),
                binding,
                ev(
                    f.other_account,
                    binding.device_id,
                    binding.operation_id,
                    action,
                    binding.method,
                    OBSERVED,
                    VALID_UNTIL,
                ),
            ),
            // Ngữ cảnh thiết bị khác binding/bằng chứng.
            (other_device_ctx, binding, exact()),
            // Thiết bị nhất quán ngữ cảnh+bằng chứng nhưng khác binding.
            (
                other_device_ctx,
                binding,
                ev(
                    f.account,
                    Some(f.other_device),
                    binding.operation_id,
                    action,
                    binding.method,
                    OBSERVED,
                    VALID_UNTIL,
                ),
            ),
            // Bằng chứng thiết bị khác / None.
            (
                pending_context(&f),
                binding,
                ev(
                    f.account,
                    Some(f.other_device),
                    binding.operation_id,
                    action,
                    binding.method,
                    OBSERVED,
                    VALID_UNTIL,
                ),
            ),
            (
                pending_context(&f),
                binding,
                ev(
                    f.account,
                    None,
                    binding.operation_id,
                    action,
                    binding.method,
                    OBSERVED,
                    VALID_UNTIL,
                ),
            ),
            // UUID thao tác bằng chứng khác binding; binding khác bằng chứng.
            (
                pending_context(&f),
                binding,
                ev(
                    f.account,
                    binding.device_id,
                    f.other_operation,
                    action,
                    binding.method,
                    OBSERVED,
                    VALID_UNTIL,
                ),
            ),
            (
                pending_context(&f),
                PendingEmailChangeRetryBinding {
                    operation_id: f.other_operation,
                    ..binding
                },
                exact(),
            ),
            // Binding current/new khác action bằng chứng.
            (
                pending_context(&f),
                PendingEmailChangeRetryBinding {
                    current_email: f.other_email,
                    ..binding
                },
                exact(),
            ),
            (
                pending_context(&f),
                PendingEmailChangeRetryBinding {
                    new_email: f.other_email,
                    ..binding
                },
                exact(),
            ),
            // Action bằng chứng khác current/new/biến thể.
            (
                pending_context(&f),
                binding,
                ev(
                    f.account,
                    binding.device_id,
                    binding.operation_id,
                    SensitiveAction::ChangeEmail {
                        variant: EmailChangeVariant::WithoutOldEmailAccess,
                        current_email: f.other_email,
                        new_email: f.new_email,
                    },
                    binding.method,
                    OBSERVED,
                    VALID_UNTIL,
                ),
            ),
            (
                pending_context(&f),
                binding,
                ev(
                    f.account,
                    binding.device_id,
                    binding.operation_id,
                    SensitiveAction::ChangeEmail {
                        variant: EmailChangeVariant::WithoutOldEmailAccess,
                        current_email: f.current_email,
                        new_email: f.other_email,
                    },
                    binding.method,
                    OBSERVED,
                    VALID_UNTIL,
                ),
            ),
            (
                pending_context(&f),
                binding,
                ev(
                    f.account,
                    binding.device_id,
                    binding.operation_id,
                    SensitiveAction::ChangeEmail {
                        variant: EmailChangeVariant::WithOldEmailAccess,
                        current_email: f.current_email,
                        new_email: f.new_email,
                    },
                    binding.method,
                    OBSERVED,
                    VALID_UNTIL,
                ),
            ),
            // Phương thức hợp lệ nhưng khác binding, cả hai chiều.
            (
                pending_context(&f),
                PendingEmailChangeRetryBinding {
                    method: ReauthenticationMethod::RecoveryKey,
                    ..binding
                },
                exact(),
            ),
            (
                pending_context(&f),
                binding,
                ev(
                    f.account,
                    binding.device_id,
                    binding.operation_id,
                    action,
                    ReauthenticationMethod::RecoveryKey,
                    OBSERVED,
                    VALID_UNTIL,
                ),
            ),
            // Lệch gắn kết thắng cửa sổ quá dài/hết hạn.
            (
                pending_context(&f),
                binding,
                ev(
                    f.other_account,
                    binding.device_id,
                    binding.operation_id,
                    action,
                    binding.method,
                    NOW - 1_000,
                    NOW + 1_000,
                ),
            ),
        ];
        for (ctx, case_binding, evidence) in mismatch_cases {
            assert_eq!(
                authorize_retry(ctx, case_binding, Some(evidence)).err(),
                Some(SensitiveActionDenial::EvidenceMismatch)
            );
        }
        // 7. Độ dài cửa sổ checked trước cửa sổ chứa now.
        for (observed, valid) in [(NOW - 10, NOW + CAP - 9), (NOW - 1_000, NOW - 900)] {
            assert_eq!(
                authorize_retry(
                    pending_context(&f),
                    binding,
                    Some(ev(
                        f.account,
                        binding.device_id,
                        binding.operation_id,
                        action,
                        binding.method,
                        observed,
                        valid,
                    )),
                )
                .err(),
                Some(SensitiveActionDenial::EvidenceWindowTooLong),
                "{observed}..{valid}"
            );
        }
        assert_eq!(
            authorize_pending_email_change_retry(
                pending_context(&f),
                binding,
                Some(ev(
                    f.account,
                    binding.device_id,
                    binding.operation_id,
                    action,
                    binding.method,
                    i64::MIN,
                    i64::MAX,
                )),
                SensitiveActionPolicy {
                    max_reauthentication_window_secs: 300,
                },
                UnixSeconds::new(0),
            )
            .err(),
            Some(SensitiveActionDenial::EvidenceWindowTooLong)
        );
        // 8. Cửa sổ chứa now: tương lai/hết hạn biên bị chặn, biên
        // trong qua.
        for (observed, valid) in [(NOW + 1, NOW + 1 + CAP), (NOW - CAP, NOW)] {
            assert_eq!(
                authorize_retry(
                    pending_context(&f),
                    binding,
                    Some(ev(
                        f.account,
                        binding.device_id,
                        binding.operation_id,
                        action,
                        binding.method,
                        observed,
                        valid,
                    )),
                )
                .err(),
                Some(SensitiveActionDenial::EvidenceOutsideValidityWindow),
                "{observed}..{valid}"
            );
        }
        for (observed, valid) in [(NOW, NOW + CAP), (NOW - CAP + 1, NOW + 1)] {
            assert!(
                authorize_retry(
                    pending_context(&f),
                    binding,
                    Some(ev(
                        f.account,
                        binding.device_id,
                        binding.operation_id,
                        action,
                        binding.method,
                        observed,
                        valid,
                    )),
                )
                .is_ok(),
                "{observed}..{valid}"
            );
        }
    }
}
