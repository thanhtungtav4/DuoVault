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
//! # Bảng yêu cầu đóng (30 enum, interim fail-closed H7/F6)
//!
//! Bảng này đóng trong domain, khớp exhaustive không wildcard, không
//! cấu hình nới được; ma trận đầy đủ chốt G1 chỉ được siết thêm/nới
//! có lý do (residual #22):
//!
//! - **Máy chính tin cậy** ([`DeviceTrustState::TrustedPrimary`]) +
//!   [`ReauthenticationMethod::VaultPassword`] hoặc
//!   [`ReauthenticationMethod::BiometricCurrentSet`]:
//!   [`SensitiveAction::DeleteAccount`], `DeleteSpace`, `DeleteItem`,
//!   `RevokeMember`, `ChangeSpaceConfiguration`, `TransferOwnership`,
//!   `DisconnectCloud`, `TransferVault`, `DisableBackup`, `AddDevice`,
//!   `ConnectCloud`, `ChangeBackupDestination`, `ConfirmMember`,
//!   `AddPasskey`, `RemovePasskey`, `UnlockSuspectedExposure`,
//!   `ConfirmAnchor`, `SendFormerMemberNotice` (chỉ chủ space — vai
//!   chủ kiểm ở cổng đích, không nhánh ops interim) và `ChangeEmail`
//!   còn truy cập email cũ (kèm nghĩa vụ OTP cả hai email, AC-46;
//!   máy phụ bị từ chối).
//! - **Chính máy đích tin cậy** (exact `destination_device`, trước
//!   promote là máy phụ vì máy nguồn vẫn là máy chính trong cửa sổ
//!   hủy 24 giờ — đòi máy chính làm grant không mint được ở trạng
//!   thái thật) + mật khẩu két hoặc sinh trắc học:
//!   `PromoteVaultTransfer`, kèm nghĩa vụ cửa sổ hủy 24 giờ. Sai máy
//!   đích/máy lạ/khóa khôi phục bị từ chối. Aggregate chuyển két
//!   tiêu thụ grant này tại `initiate_promotion` và thực thi cửa
//!   sổ hủy 24 giờ trước khi token hoàn tất mint tại
//!   `effectuate_promotion` (residual #17/#22 còn tiêu thụ nguyên
//!   tử/fence/actor tại commit).
//! - **Máy chính + chỉ mật khẩu két**: `ExportVault` (sinh trắc học
//!   bị từ chối) và `UnlockAccount { lock }` khởi tạo mở khóa đúng
//!   episode (sinh trắc đơn thuần/thiết bị phụ/OTP/passkey bị từ
//!   chối; khóa khôi phục trình thẳng aggregate, không grant).
//! - **Máy chính + mật khẩu két hiện tại hoặc khóa khôi phục**:
//!   `ChangeVaultPassword`, `RotateRecoveryKey` (sinh trắc học bị từ
//!   chối; `ChangeVaultPassword` không nới).
//! - **Chính máy đích tin cậy** (exact `destination_device`, máy
//!   chính hoặc máy phụ) + mật khẩu két hoặc khóa khôi phục tươi:
//!   `RestoreBackup { snapshot, destination_device }` và
//!   `PromoteBackup { snapshot, destination_device }` (CTO D1–D7
//!   22/12/2026; snapshot/đích bắt buộc, không `Option`). Sai máy
//!   đích là `InvalidActionTarget`; sinh trắc học/OTP/passkey/máy lạ
//!   bị từ chối. Grant hai enum này chỉ là cổng §4.4 phía tầng gọi:
//!   aggregate sao lưu/sổ thiết bị **không tiêu thụ** grant
//!   `RestoreBackup`/`PromoteBackup` (chúng tiêu hao khẳng định/
//!   biên nhận gắn exact chuỗi khôi phục), và grant tự thân không
//!   cấp quyền khôi phục/promote khi máy chính cũ còn hoạt động —
//!   cổng pha ở aggregate vẫn chặn (máy phụ chỉ khôi phục/promote
//!   khi máy chính cũ đã `Revoked`).
//! - **Máy chính + chỉ sinh trắc học tập hiện tại**:
//!   `ResetVaultPassword` (quên mật khẩu két, AC-03; ngoại lệ F6 có
//!   lý do ở docs CTO mục 4): chỉ
//!   [`DeviceTrustState::TrustedPrimary`] +
//!   [`ReauthenticationMethod::BiometricCurrentSet`]; mật khẩu két/
//!   khóa khôi phục trình cho enum này bị từ chối, máy phụ là
//!   `DeviceTrustInsufficient`, phiên chỉ-OTP bị từ chối, và hạn chế
//!   chờ đổi email vẫn chặn. Bằng chứng cho enum này chỉ được mint
//!   khi xác thực **bảo vệ khóa** (biometric-bound key unwrap,
//!   current-set) gắn exact thao tác đã thật xảy ra — prompt sinh
//!   trắc thường không đủ (doc constructor bằng chứng). Consumer
//!   đặt mật khẩu mới/bọc lại/purge/notify chưa có: residual, thẩm
//!   định G2/G5.
//! - **Bất kỳ thiết bị tin cậy** (chính hoặc phụ) + mật khẩu két hoặc
//!   sinh trắc học: `CancelEmailChange`, `LockAccount` (không nhánh
//!   OTP email cũ + passkey ở cổng này — cặp phòng thủ và khóa khôi
//!   phục chỉ trình thẳng aggregate khóa tài khoản/hủy đổi email,
//!   không mint grant §4.4).
//! - **Bất kỳ thiết bị tin cậy** + mật khẩu két, sinh trắc học hoặc
//!   khóa khôi phục: `RevokeDevice` (CTO D1–D7: khóa khôi phục mint
//!   được grant thu hồi, nhưng aggregate sổ thiết bị chỉ nhận
//!   phương thức khóa khôi phục khi đích đúng con trỏ máy chính —
//!   thu hồi máy phụ bằng khóa khôi phục bị aggregate từ chối, tự
//!   thu hồi/OTP/passkey vẫn cấm).
//! - **`ChangeEmail` mất email cũ** (FR-02b, AC-47): chỉ mật khẩu két
//!   trên thiết bị tin cậy, **hoặc** khóa khôi phục — kể cả trên thiết
//!   bị mới/chưa tin cậy, `device_id` có thể `None` (máy lạ chỉ có
//!   phiên OTP) miễn bằng chứng gắn đúng `device_id` đó. Sinh trắc học
//!   bị từ chối ở biến thể này. Kèm nghĩa vụ OTP email mới + chờ an
//!   toàn 72 giờ CTO-EMAIL-01.
//! - Khóa khôi phục bị từ chối ở mọi thao tác ngoài các nhóm trên.
//!   Phiên chỉ-OTP/chỉ-passkey (không bằng chứng xác thực lại) bị từ
//!   chối toàn bộ; thiết bị tin cậy mà chưa xác thực lại tươi cũng bị
//!   từ chối. Enum mới chưa có aggregate tiêu thụ: không aggregate nào
//!   nhận enum mới ở phần này, chỉ enum + mint grant.
//! - Hạn chế [`AccountRestriction::PendingEmailChangeWithoutOldEmail`]
//!   mang trục thiết bị khởi tạo [`RestrictionInitiator`]
//!   (CTO-EMAIL-01 bổ sung; tầng gọi suy trục từ aggregate đổi email
//!   cùng giao dịch, cấm chép request, cấm mặc định `Known`): lớp
//!   `InitiatorBlocked` (danh sách thiết bị/phiên khởi tạo mục 5,
//!   gồm `ChangeEmail` cả hai biến thể) chỉ chặn phía khởi tạo
//!   (`Known(None)` = khóa khôi phục máy lạ, presenter `None` là
//!   phía khởi tạo); lớp `AccountWideBlocked` (danh sách toàn tài
//!   khoản mục 5 + enum không liệt kê, fail-closed) chặn mọi thiết
//!   bị; phòng thủ `CancelEmailChange` qua mọi thiết bị còn
//!   `LockAccount`/`RevokeDevice`/`RevokeMember` bị cấm từ phía
//!   khởi tạo (chống phòng thủ phá hoại) và qua từ thiết bị khác,
//!   vẫn qua trust/method/evidence sau. Initiator `Unknown`
//!   fail-closed không nới hơn cũ: mọi enum bị chặn trừ
//!   `CancelEmailChange`. Ở đường thường
//!   ([`authorize_sensitive_action`]) `ChangeEmail` từ phía khởi
//!   tạo/`Unknown` bị chặn kể cả thử lại exact của lần khởi tạo
//!   đang chờ; thiết bị khác qua hạn chế này nhưng aggregate đổi
//!   email đang chờ vẫn chặn khởi tạo/áp dụng lần hai. Không cờ nào
//!   của caller miễn hạn chế. Ngoại lệ duy nhất là đường
//!   riêng [`authorize_pending_email_change_retry`] dưới đây, chỉ mint
//!   grant thử lại khi hạn chế đang là đúng
//!   `PendingEmailChangeWithoutOldEmail` thật và mọi trục gắn kết khớp
//!   exact; grant đó mang cờ thử lại riêng và aggregate đổi email chỉ
//!   nhận nó cho `AlreadyPending` của đúng lần chờ đã ghi, không bao
//!   giờ cho khởi tạo mới.
//! - Hạn chế [`AccountRestriction::Locked`] (khóa phòng thủ, trục
//!   kép với chờ đổi email qua `pending_email_change_initiator`):
//!   khi khóa chỉ mint được `UnlockAccount`, `LockAccount`,
//!   `RevokeDevice`, `CancelEmailChange`, `RevokeMember`,
//!   `RestoreBackup`/`PromoteBackup`; còn lại (gồm xóa tài khoản,
//!   đổi email, xuất két, thêm thiết bị, đổi/đặt lại mật khẩu két,
//!   xoay khóa khôi phục) bị chặn. Đồng thời chờ đổi email thì
//!   giao thêm trục khởi tạo: `UnlockAccount` phòng thủ cấm phía
//!   khởi tạo/`Unknown` như `LockAccount`/`RevokeDevice`/
//!   `RevokeMember`, `CancelEmailChange` qua mọi thiết bị,
//!   `RestoreBackup`/`PromoteBackup` bị chặn toàn tài khoản.
//!   Tầng gọi suy hạn chế từ aggregate khóa + đổi email cùng giao
//!   dịch, tài khoản vẫn `Active`.
//! - Mọi `Unknown` (tài khoản, độ tin cậy, phiên, hạn chế, phương thức)
//!   đều fail-closed.
//!
//! Thêm thiết bị ở [`crate::device_registry`]: đường phê duyệt máy
//! chính tiêu thụ grant `AddDevice` exact (đúng ứng viên, đúng máy
//! chính trình grant, reauth mật khẩu két/sinh trắc) kèm khẳng định
//! phê duyệt của đúng máy chính đang `Active`; thiết bị phụ phê
//! duyệt bị từ chối kể cả grant khai khống máy chính. Đường khóa
//! khôi phục không grant. Cả hai đường bắt buộc pending 15 phút
//! dùng một lần khớp exact digest fingerprint/nền tảng ở sổ thiết
//! bị ([`crate::device_registry`]); chuẩn hóa/tính digest, hiển
//! thị đối chiếu trên thiết bị/UI và tập người nhận thông báo vẫn
//! là residual G2/TB/tầng gọi. `param_digest` của grant
//! `AddDevice` do server tính trên `new_device_id` + digest
//! fingerprint/nền tảng của pending (fence ở `fence_digest`);
//! domain chỉ kiểm [`SensitiveGrantBinding`] hợp lệ, không tính
//! lại digest — mint grant cùng giao dịch/CAS với đăng ký là hợp
//! đồng tầng gọi.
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
//!    (chuyển két tới chính máy nguồn, thu hồi chính thiết bị đang
//!    dùng, promote không trên máy đích đều bị từ chối).
//! 5. Phương thức xác thực lại được phép cho thao tác + mức tin cậy
//!    (thiếu bằng chứng là từ chối tại bước này).
//! 6. Gắn kết bằng chứng với ngữ cảnh + thao tác + đích, **trước** cửa
//!    sổ: lệch bất kỳ trường nào là
//!    [`SensitiveActionDenial::EvidenceMismatch`] kể cả khi bằng chứng
//!    cũng đã quá hạn; [`SensitiveGrantBinding`] phiên bản lạ/digest 0
//!    là [`SensitiveActionDenial::InvalidGrantBinding`] cũng trước cửa
//!    sổ. Ngữ cảnh/bằng chứng mâu thuẫn không bao giờ lấy phía cao
//!    hơn. Bằng chứng bị từ chối ở bất kỳ bước nào đều cháy.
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
//! [`SensitiveActionGrant::into_item_evidence`],
//! [`SensitiveActionGrant::into_configuration_evidence`]) với ánh xạ
//! tường minh:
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
//! tường minh); `ChangeSpaceConfiguration` → `ChangeDeleteMode` ở
//! vòng đời và, qua `into_configuration_evidence`, biên nhận xác thực
//! lại cấu hình
//! [`crate::space_config::ConfigurationReauthenticationEvidence`]
//! đúng space (định danh thao tác cấu hình cùng UUID grant;
//! fingerprint cấu hình đề xuất do tầng gọi trình tại chuyển đổi,
//! gắn kết grant mờ không chứng minh nó — residual kỷ luật call-site,
//! không tuyên bố đóng forge);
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
//! họ chính + `sensitive_action` (bảy ngoại lệ tiêu hao cộng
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
//!   mục sổ duy nhất). **Bảy ngoại lệ tiêu hao**, cả bảy chỉ cho thử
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
//!   tạo), không phải lúc promote hiệu lực — promote hiệu lực
//!   tiêu hao token hoàn tất bind exact phiên presenter mint tại
//!   `effectuate_promotion` sau cửa sổ hủy, không grant, không
//!   tiêu hao lại định danh nhạy cảm. Thử lại khởi tạo exact còn là thao tác cuối của
//!   aggregate chuyển két trình grant `TransferVault` tươi cùng
//!   UUID nhận `AlreadyApplied`, không khởi tạo lần chuyển thứ
//!   hai. Ngoại lệ thứ bảy là khởi tạo promote chuyển két
//!   FR-02a ([`crate::vault_transfer`]): grant
//!   `PromoteVaultTransfer { destination }` tiêu thụ tại
//!   `initiate_promotion` (máy trình = máy đích
//!   `TrustedSecondary`, UUID trùng
//!   [`crate::ids::VaultTransferOperationId`] của thao tác khởi
//!   tạo promote), mở cửa sổ hủy 24 giờ; thử lại exact còn là
//!   thao tác cuối trình grant tươi cùng UUID nhận
//!   `AlreadyApplied`, không đặt lại mốc hiệu lực.
//!   Thử lại promote chuyển máy chính trực tiếp không trình grant
//!   (chỉ biên nhận `ExactRetry` tươi) nên không phải ngoại lệ tiêu
//!   hao; thử lại exact xác nhận đóng tài khoản FR-15/R9
//!   ([`crate::account_closure`]) cũng chỉ trình biên nhận
//!   `ExactRetry` không grant nên không phải ngoại lệ tiêu hao thứ
//!   tám — grant `DeleteAccount` cấp tài khoản của lần đóng mới do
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
//! # Residual, đóng fail-closed (#19/#22 đóng một phần)
//!
//! Ma trận đầy đủ thao tác × thiết bị × phương thức chốt G1 (interim
//! trên chỉ siết thêm/nới có lý do); tiêu thụ nguyên tử
//! hash/fence/actor từng aggregate tại commit (grant đã mang
//! [`SensitiveGrantBinding`], aggregate chưa đối chiếu); thông báo
//! ops cho `SendFormerMemberNotice` (không nhánh ops interim);
//! phòng thủ OTP email cũ + passkey (không nhánh interim); trục
//! **phiên** khởi tạo của hạn chế chờ đổi email (trục thiết bị đã
//! thực thi lúc mint và kiểm lại lúc tiêu thụ ở ba aggregate Part A
//! — thu hồi thiết bị [`crate::device_registry`], ngắt cloud
//! [`crate::cloud_connection`], tắt sao lưu
//! [`crate::vault_backup`] — và Part B — thu hồi thành viên
//! [`crate::membership`], vòng đời space [`crate::lifecycle`] cho
//! xóa/đóng tài khoản/chuyển chủ/đổi chế độ xóa và khôi phục loại
//! thành viên (xét như `RevokeMember` lớp phòng thủ, đích loại ghi
//! trong fingerprint để thử lại exact kiểm lại được), xóa tệp
//! thường [`crate::item_deletion`] — qua
//! `check_restriction_at_consume`, kể cả thử lại exact và
//! grant/bằng chứng mint trước hạn chế; hoàn tất tham gia/rời/rút
//! tệp khi rời/khôi phục giữ thành viên và các kind
//! ExtendSpace/ClearCloudLock/ResolveOverLimit (cùng kind Recover
//! qua ánh xạ kind thuần) cố ý không xét trục này lúc tiêu thụ, kể
//! cả `Unknown`; `ClearSecurityLock` chỉ fail-closed khi hạn chế
//! cấp cao nhất `Unknown`, Pending/Locked/initiator vẫn inert chờ
//! phân loại; aggregate
//! tiêu thụ grant còn lại chưa kiểm lại trục này lúc tiêu thụ là
//! residual, phiên residual G1); `RestoreBackup`/`PromoteBackup` trên chính máy đích tin cậy
//! (CTO D1–D7 đã đóng ở cổng này + aggregate; consumer thật G1/G2); chuẩn hóa/
//! tính digest fingerprint/nền tảng + hiển thị đối chiếu
//! `AddDevice` (pending 15 phút dùng một lần khớp exact digest đã
//! thực thi ở sổ thiết bị [`crate::device_registry`], còn
//! G2/TB/G1); tiêu thụ nguyên tử grant
//! `PromoteVaultTransfer`/fence/actor tại commit (#17, cửa sổ hủy
//! 24 giờ đã thực thi ở aggregate chuyển két); batch nhiều đích;
//! thu hồi chính thiết
//! bị đang dùng. Không tuyên bố #22 đóng: phần này chỉ enum + mint.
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
//!
//! # Tripwire visibility mint đã thu hẹp (đợt narrow 48 hàm, Tier B)
//!
//! `VerifiedReauthentication::from_server_verification_with_binding` đã
//! thu xuống `pub(crate)`: caller hợp lệ ngoài crate hiện không có; chỉ
//! nội bộ domain (gồm domain test) gọi. Không blanket-seal, không
//! feature/re-export mở lại. Mỗi block `compile_fail` dưới đây là một
//! path-expression đúng tên hàm đó từ crate ngoài (doctest là external
//! crate nên bắt visibility): nếu mutation mở lại `pub`, path resolve
//! được và block biên dịch thành công, doctest `compile_fail` sẽ đỏ.
//! Disclaimer blindness trung thực: doctest không phân biệt hàm vắng
//! mặt/private/`pub(crate)`/`cfg(test)` — mọi dạng không gọi được từ
//! ngoài đều xanh như nhau, không pin mức visibility nội bộ; tripwire
//! không chặn rename/tên khác, `From`/free function/trait
//! method/wrapper/re-export ở nơi khác, và không chứng minh không còn
//! đường forge/mint nào khác. Mức thu hẹp dựa vào visibility + review +
//! grep inventory, không dựa riêng doctest. Re-widen protocol: chỉ mở
//! lại `pub` khi adapter wiring thật có caller hợp lệ ngoài crate, ghi
//! rõ caller/lý do trong residual doc, gỡ/điều chỉnh tripwire tương ứng
//! trong cùng thay đổi và cross-review; không mở vì tiện test/fixture.
//!
//! Residual: biến thể mạnh hơn
//! `VerifiedReauthentication::from_server_verification_with_binding_and_session`
//! và `GrantSessionBinding::from_server_session` vẫn `pub` (caller app
//! ngoài crate); bản `with_binding` yếu hơn (không bind phiên) đã thu
//! `pub(crate)`. Tham số phiên của bản `_and_session` bắt buộc
//! non-`Option` [`GrantSessionBinding`]: ngoài crate không còn đường
//! mint `VerifiedReauthentication` không-bind (forcing-function, phải
//! nêu phiên tường minh). Điều này **không** giảm bề mặt forge:
//! `_and_session` còn `pub` và `GrantSessionBinding::from_server_session`
//! còn `pub` (chỉ chặn nil) nên caller ngoài crate vẫn forge được bind
//! phiên tùy ý; endpoint bắt buộc bind fail-closed grant lệch phiên,
//! còn endpoint không bắt buộc bind vẫn nhận grant bind phiên bất kỳ.
//! Không claim production wiring cho đường mint này. Coverage trung
//! thực: phía app không còn test endpoint từ chối grant unbound thật
//! (fixture `None` phía app nay bind phiên tươi khác scope, chỉ phủ
//! ca lệch phiên); ca evidence/grant unbound thật chỉ còn test nội bộ
//! domain qua bản plain `pub(crate)` — không đọc thành endpoint-level
//! unbound rejection đã được test trực tiếp phía app.
//!
//! ```compile_fail
//! let _ = duovault_domain::sensitive_action::VerifiedReauthentication::from_server_verification_with_binding;
//! ```
//!
//! Chữ ký bản `_and_session` được ghim bằng ascription fn-pointer
//! (mutation nới tham số phiên về `Option<GrantSessionBinding>` làm
//! doctest này đỏ):
//!
//! ```
//! use duovault_domain::ids::{AccountId, DeviceId, SensitiveOperationId};
//! use duovault_domain::invite::UnixSeconds;
//! use duovault_domain::sensitive_action::{
//!     GrantSessionBinding, ReauthenticationMethod, SensitiveAction,
//!     SensitiveGrantBinding, VerifiedReauthentication,
//! };
//! let _: fn(
//!     AccountId,
//!     Option<DeviceId>,
//!     SensitiveOperationId,
//!     SensitiveAction,
//!     ReauthenticationMethod,
//!     UnixSeconds,
//!     UnixSeconds,
//!     SensitiveGrantBinding,
//!     GrantSessionBinding,
//! ) -> VerifiedReauthentication =
//!     VerifiedReauthentication::from_server_verification_with_binding_and_session;
//! ```

use std::fmt;

use uuid::Uuid;

use thiserror::Error;

use crate::ids::{
    AccountId, AccountLockId, CloudConnectionId, DeviceId, EmailIdentityId, ItemId,
    ItemOperationId, LifecycleOperationId, PasskeyId, SensitiveOperationId, SpaceConfigOperationId,
    SpaceId, StorageConnectionId, VaultSnapshotId,
};
use crate::invite::UnixSeconds;
use crate::item_deletion::{ItemSensitiveEvidence, ItemSensitiveKind};
use crate::lease::AccountState;
use crate::lifecycle::{SensitiveOperationEvidence, SensitiveOperationKind};
use crate::space_config::{ConfigurationReauthenticationEvidence, SpaceConfig};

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

/// Thao tác nhạy cảm §4.4, enum đóng 30 biến thể interim H7/F6. Đích chỉ là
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
    /// Thêm thiết bị mới (interim fail-closed H7/F6: máy chính +
    /// reauth; pending/fingerprint là residual tầng gọi).
    AddDevice {
        new_device: DeviceId,
    },
    /// Kết nối cloud mới (máy chính + reauth).
    ConnectCloud {
        connection: CloudConnectionId,
    },
    /// Đổi đích sao lưu két (máy chính + reauth).
    ChangeBackupDestination {
        destination: StorageConnectionId,
    },
    /// Xuất két (máy chính + chỉ mật khẩu két; sinh trắc bị từ chối).
    ExportVault,
    /// Promote chuyển két trên máy đích (chính máy đích tin cậy —
    /// máy phụ trước promote — + reauth tươi + nghĩa vụ cửa sổ hủy
    /// 24 giờ).
    PromoteVaultTransfer {
        destination_device: DeviceId,
    },
    /// Hủy đổi email đang chờ (phòng thủ: thiết bị tin cậy bất kỳ +
    /// reauth; không nhánh OTP email cũ + passkey interim).
    CancelEmailChange,
    /// Khóa tài khoản (phòng thủ: thiết bị tin cậy bất kỳ + reauth;
    /// không nhánh OTP/passkey ở cổng này — cặp OTP email cũ +
    /// passkey và khóa khôi phục chỉ trình thẳng cho aggregate
    /// khóa tài khoản, không mint grant §4.4).
    LockAccount,
    /// Khởi tạo mở khóa tài khoản cho đúng episode `lock` (máy
    /// chính tin cậy + chỉ mật khẩu két; sinh trắc học đơn thuần,
    /// thiết bị phụ, OTP/passkey bị từ chối). Grant gắn exact
    /// episode nên grant episode cũ không mở được episode mới;
    /// aggregate khóa tài khoản kiểm lại episode/fence và đặt
    /// thời gian chờ hủy 24 giờ, tài khoản vẫn khóa khi chờ.
    UnlockAccount {
        lock: AccountLockId,
    },
    /// Xác nhận thành viên/cấp khóa (máy chính chủ + reauth).
    ConfirmMember {
        space: SpaceId,
        member: AccountId,
    },
    /// Thêm passkey (máy chính + reauth).
    AddPasskey,
    /// Gỡ passkey (máy chính + reauth).
    RemovePasskey {
        passkey: PasskeyId,
    },
    /// Đổi mật khẩu két (máy chính + mật khẩu hiện tại/khóa khôi phục).
    ChangeVaultPassword,
    /// Đặt lại mật khẩu két khi quên (AC-03): máy chính + chỉ sinh
    /// trắc học tập hiện tại qua xác thực bảo vệ khóa; không nới
    /// `ChangeVaultPassword`.
    ResetVaultPassword,
    /// Xoay khóa khôi phục (máy chính + mật khẩu hiện tại/khóa khôi phục).
    RotateRecoveryKey,
    /// Khôi phục sao lưu trên chính máy đích tin cậy (máy chính
    /// hoặc máy phụ) + mật khẩu két/khóa khôi phục tươi; snapshot
    /// và máy đích bắt buộc exact, không `Option` (CTO D6).
    RestoreBackup {
        snapshot: VaultSnapshotId,
        destination_device: DeviceId,
    },
    /// Promote bản sao lưu thành két chính trên chính máy đích tin
    /// cậy + mật khẩu két/khóa khôi phục tươi; snapshot và máy đích
    /// bắt buộc exact (CTO D6). Aggregate không tiêu thụ grant này.
    PromoteBackup {
        snapshot: VaultSnapshotId,
        destination_device: DeviceId,
    },
    /// Mở khóa nghi lộ (máy chính + reauth).
    UnlockSuspectedExposure {
        space: SpaceId,
    },
    /// Xác nhận neo B1 (máy chính + reauth).
    ConfirmAnchor {
        space: SpaceId,
    },
    /// Gửi thông báo cựu thành viên (chỉ chủ space máy chính +
    /// reauth; không nhánh ops interim, vai chủ kiểm ở cổng đích).
    SendFormerMemberNotice {
        space: SpaceId,
        former_member: AccountId,
    },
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

/// Trục thiết bị khởi tạo của hạn chế chờ đổi email mất email cũ
/// (CTO-EMAIL-01 bổ sung): tầng gọi suy từ aggregate đổi email trong
/// cùng giao dịch, **cấm chép từ request** và cấm mặc định `Known`
/// khi không suy được.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RestrictionInitiator {
    /// Đã biết thiết bị khởi tạo: `Some(device)` là thiết bị tin cậy
    /// khởi tạo; `None` là khóa khôi phục trên máy lạ không thiết bị
    /// đăng ký (presenter `device_id: None` là phía khởi tạo).
    Known(Option<DeviceId>),
    /// Không suy được trục khởi tạo. Fail-closed: không nới hơn hạn
    /// chế cũ — mọi enum bị chặn trừ `CancelEmailChange` (phòng thủ
    /// thuần qua mọi thiết bị, vẫn qua trust/method/evidence sau).
    Unknown,
}

/// Hạn chế đang áp lên tài khoản, do server suy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountRestriction {
    None,
    /// Đang trong thời gian chờ an toàn của đổi email mất email cũ,
    /// kèm trục thiết bị khởi tạo (CTO-EMAIL-01): lớp
    /// `InitiatorBlocked` chỉ chặn phía khởi tạo, lớp
    /// `AccountWideBlocked` chặn mọi thiết bị, phòng thủ phá hoại
    /// (`LockAccount`/`RevokeDevice`/`RevokeMember`) bị cấm từ phía
    /// khởi tạo/`Unknown` còn `CancelEmailChange` qua mọi thiết bị
    /// (vẫn qua trust/method/evidence ở các bước sau).
    PendingEmailChangeWithoutOldEmail {
        initiator: RestrictionInitiator,
    },
    /// Tài khoản đang khóa phòng thủ (CTO-AUTH-01 bổ sung
    /// 22/12/2026), trục kép giao quy tắc với chờ đổi email:
    /// `pending_email_change_initiator = None` là chỉ khóa;
    /// `Some(initiator)` là khóa đồng thời đang chờ đổi email mất
    /// email cũ với trục thiết bị khởi tạo đó. Tầng gọi suy từ
    /// aggregate khóa + aggregate đổi email trong cùng giao dịch
    /// (tài khoản vẫn `Active`, hạn chế là trục riêng), cấm chép
    /// request và cấm mặc định `None` khi đang chờ thật. Khi khóa
    /// chỉ mint được `UnlockAccount`, `LockAccount`,
    /// `RevokeDevice`, `CancelEmailChange`, `RevokeMember`,
    /// `RestoreBackup`/`PromoteBackup` (đích khôi phục vẫn bị
    /// aggregate sao lưu chặn khi máy chính cũ còn `Active`);
    /// mọi enum còn lại bị chặn. Trục chờ giao thêm:
    /// `UnlockAccount`/`LockAccount`/`RevokeDevice`/
    /// `RevokeMember` cấm từ phía khởi tạo/`Unknown`,
    /// `CancelEmailChange` qua mọi thiết bị,
    /// `RestoreBackup`/`PromoteBackup` bị chặn toàn tài khoản
    /// khi còn chờ.
    Locked {
        pending_email_change_initiator: Option<RestrictionInitiator>,
    },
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
    /// Khóa khôi phục, chỉ cho đổi email mất email cũ và nhóm mật khẩu
    /// két/khóa khôi phục trên máy chính.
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
    /// email cũ/thiết bị tin cậy (FR-02b; 72 giờ CTO-EMAIL-01).
    EmailChangeSafetyWait,
    /// Cửa sổ hủy 24 giờ trước khi promote chuyển két có hiệu lực
    /// (CTO-TRANSFER-01): máy nguồn/thiết bị tin cậy khác hủy được,
    /// promote chậm có chủ đích 24 giờ.
    VaultTransferPromoteCancellationWindow,
}

/// Gắn kết grant mờ do **server tính** (CTO-AUTH-01 mục 4): digest
/// tham số chuẩn hóa quyết định hệ quả, digest fence/phiên bản đích,
/// digest audience (dịch vụ + môi trường nhận), kèm phiên bản digest.
/// Domain **không chọn thuật toán** và không tính lại digest: chỉ
/// kiểm `digest_version == 1` và mọi digest khác 0 trước cửa sổ bằng
/// chứng; bảng tham số chuẩn hóa từng enum + audience ở docs CTO mục
/// 4, đích chỉ định danh không PII. Tiêu thụ nguyên tử hash/fence/
/// actor tại commit thuộc aggregate đích/tầng gọi (residual #22):
/// grant mang binding này để aggregate đối chiếu, `operation_id` là
/// nonce dùng một lần và sổ khử trùng lặp tầng gọi chặn replay.
/// `Debug` che digest.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SensitiveGrantBinding {
    pub param_digest: [u8; 32],
    pub fence_digest: [u8; 32],
    pub audience_digest: [u8; 32],
    pub digest_version: u16,
}

impl SensitiveGrantBinding {
    /// Phiên bản digest duy nhất domain chấp nhận hiện tại.
    pub const SUPPORTED_DIGEST_VERSION: u16 = 1;

    pub(crate) const fn is_valid(self) -> bool {
        self.digest_version == Self::SUPPORTED_DIGEST_VERSION
            && !is_zero_digest(&self.param_digest)
            && !is_zero_digest(&self.fence_digest)
            && !is_zero_digest(&self.audience_digest)
    }
}

const fn is_zero_digest(digest: &[u8; 32]) -> bool {
    let mut index = 0;
    while index < digest.len() {
        if digest[index] != 0 {
            return false;
        }
        index += 1;
    }
    true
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

/// Gắn kết phiên đăng nhập của bằng chứng/grant/token: định danh
/// bản ghi phiên phía server mà xác thực lại đã xảy ra trong đó
/// (với token hoàn tất chuyển trực tiếp: phiên presenter sẽ trình
/// promote cùng transaction), để endpoint đối chiếu bằng chứng
/// trình lên đúng phiên của scope (bằng chứng mint/bind ở phiên
/// này không trình được ở phiên khác cùng tài khoản/thiết bị, kể
/// cả sau khi phiên cũ bị thu hồi và đăng nhập lại). Opaque:
/// trường riêng tư, `Debug` che, không
/// `Display`/`Serialize`/`Hash`; tự nó không phải token và không
/// cấp quyền. UUID nil bị từ chối. Domain chỉ mang và đối chiếu
/// exact. Hiện endpoint/store sổ thiết bị bắt buộc bind cho
/// grant + assertion + token hoàn tất chuyển trực tiếp của sổ
/// thiết bị và aggregate [`crate::device_registry`] tự đối chiếu
/// mọi component với `expected_session_binding` non-`Option`
/// caller khai (không thẩm định phiên tồn tại/sống/thuộc
/// presenter — kỷ luật bundle/endpoint suy binding từ scope);
/// riêng domain [`crate::vault_transfer`] đã enforce
/// grant `TransferVault` + khẳng định ghép cặp (presenter máy
/// nguồn) bind exact phiên nguồn kỳ vọng ở
/// `create`/`retry_create`, khẳng định lưu tạm relay
/// (presenter máy nguồn) bind exact phiên nguồn kỳ vọng ở
/// `mark_stored`, khẳng định toàn vẹn nhận két (presenter máy
/// đích) bind exact phiên đích kỳ vọng ở `confirm_receipt` và
/// grant `PromoteVaultTransfer` bind exact phiên đích kỳ vọng
/// ở `initiate_promotion` — bằng chứng không bind (`None`) tự
/// fail. Endpoint chuyển két fake ở tầng app enforce phiên
/// còn sống/presenter đúng vai cho chín thao tác đơn pub +
/// một composite presenter người dùng đó (ba grant + confirm +
/// lưu tạm relay +
/// begin/progress/begin-receipt/effectuate/complete/cancel) và
/// suy phiên kỳ vọng từ scope
/// (domain không thẩm định hai điều này; điều kiện wiring G1:
/// khẳng định lưu tạm re-mint được từ xác minh relay tươi
/// trong phiên retry). Residual: các thao tác chuyển két còn
/// hệ thống còn lại chưa endpoint phiên người dùng, khẳng
/// định dọn relay cố ý không bind
/// phiên người dùng (system attestation worker/scheduler
/// sessionless, residual xác thực nội bộ + xác minh xóa relay
/// là BLOCK sub-scope riêng), sổ tiêu hao grant nguyên tử
/// đã nối revoke/enroll phê duyệt ở store sổ thiết bị fake
/// (hai pha cùng critical section), và các
/// aggregate/endpoint khác chưa enforce bind — residual ghi ở
/// từng aggregate/endpoint.
#[derive(PartialEq, Eq)]
pub struct GrantSessionBinding(Uuid);

impl GrantSessionBinding {
    /// Bọc định danh bản ghi phiên server đã cấp; `None` nếu nil.
    #[must_use]
    pub const fn from_server_session(id: Uuid) -> Option<Self> {
        if id.is_nil() { None } else { Some(Self(id)) }
    }

    /// Nhân bản nội bộ domain cho đối chiếu cặp component cùng một
    /// phiên kỳ vọng (khẳng định + grant/biên nhận của sổ thiết
    /// bị) và composite effectuate → promote (binding tiêu hao
    /// vào token hoàn tất rồi vẫn phải truyền làm phiên kỳ vọng
    /// cho promote): `is_bound_to_session` của bằng chứng sổ
    /// thiết bị nhận binding theo giá trị và kiểu này cố ý không
    /// `Clone`/`Copy` ở bề mặt `pub`. `pub(crate)` nên caller
    /// ngoài crate domain không nhân bản/trích xuất được (UUID
    /// vẫn riêng tư, không getter); trong crate đây chỉ là kỷ
    /// luật call-site như mọi mint nội bộ, không mở đường forge
    /// mới ra ngoài crate và không đổi visibility mint nào.
    #[must_use]
    pub(crate) const fn duplicate_for_internal_check(&self) -> Self {
        Self(self.0)
    }
}

/// Bằng chứng xác thực lại đã được server xác minh, gắn chặt tài
/// khoản/thiết bị/thao tác/đích/phương thức trong cửa sổ
/// `observed_at <= now < valid_until`.
///
/// Trường riêng tư, không `Clone`/`Copy`/`Serialize`, `Debug` đã che,
/// và không có đường dựng từ bool phía máy khách: đường dựng là
/// `VerifiedReauthentication::from_server_verification_with_binding`
/// (`pub(crate)`, không bind phiên) và biến thể mạnh hơn
/// `VerifiedReauthentication::from_server_verification_with_binding_and_session`
/// vẫn `pub` cho caller app ngoài crate với tham số phiên bắt buộc
/// non-`Option` (residual ở doc module), khẳng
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
    // Box để grant/bằng chứng không phình enum chứa chúng.
    binding: Box<SensitiveGrantBinding>,
    session_binding: Option<GrantSessionBinding>,
}

impl VerifiedReauthentication {
    /// Dựng bằng chứng từ kết quả **server đã xác minh** xác thực lại
    /// (khẳng định thiết bị/khóa khôi phục, cơ chế G2) kèm
    /// [`SensitiveGrantBinding`] server tính. Đây là khẳng định của
    /// tầng gọi, không phải kiểm chứng của domain: chỉ gọi sau khi
    /// xác minh thật ở server, với `observed_at` là giờ server xác
    /// minh, và không bao giờ từ cờ/bool máy khách gửi lên, OTP hay
    /// passkey. Riêng `ResetVaultPassword` +
    /// `BiometricCurrentSet`: chỉ mint khi xác thực **bảo vệ khóa**
    /// (biometric-bound key unwrap, current-set) gắn exact thao tác
    /// đã thật xảy ra; prompt sinh trắc thường không đủ. Rủi ro tồn
    /// dư: domain không tự thẩm định được unwrap đó (G2); tầng gọi
    /// mint sai là đặt lại mật khẩu giả — cổng chỉ kiểm mức tin cậy,
    /// phương thức, gắn kết, binding và cửa sổ.
    /// `operation_id` là nonce dùng một lần (sổ khử trùng
    /// lặp tầng gọi chặn replay/A-B-A). Cổng vẫn kiểm phương thức,
    /// gắn kết, binding (phiên bản/digest khác 0) và cửa sổ.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn from_server_verification_with_binding(
        account_id: AccountId,
        device_id: Option<DeviceId>,
        operation_id: SensitiveOperationId,
        action: SensitiveAction,
        method: ReauthenticationMethod,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        binding: SensitiveGrantBinding,
    ) -> Self {
        Self::from_parts(
            account_id,
            device_id,
            operation_id,
            action,
            method,
            observed_at,
            valid_until,
            binding,
            None,
        )
    }

    /// Như `Self::from_server_verification_with_binding` kèm
    /// [`GrantSessionBinding`] bắt buộc (non-`Option`) của phiên đăng
    /// nhập đã xác thực lại: grant mint ra mang binding này để
    /// endpoint bắt buộc bind đối chiếu với phiên của scope trình
    /// grant, lệch phiên bị từ chối fail-closed. Ngoài crate không
    /// còn đường mint bằng chứng không-bind qua hàm này.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn from_server_verification_with_binding_and_session(
        account_id: AccountId,
        device_id: Option<DeviceId>,
        operation_id: SensitiveOperationId,
        action: SensitiveAction,
        method: ReauthenticationMethod,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        binding: SensitiveGrantBinding,
        session_binding: GrantSessionBinding,
    ) -> Self {
        Self::from_parts(
            account_id,
            device_id,
            operation_id,
            action,
            method,
            observed_at,
            valid_until,
            binding,
            Some(session_binding),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_parts(
        account_id: AccountId,
        device_id: Option<DeviceId>,
        operation_id: SensitiveOperationId,
        action: SensitiveAction,
        method: ReauthenticationMethod,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        binding: SensitiveGrantBinding,
        session_binding: Option<GrantSessionBinding>,
    ) -> Self {
        Self {
            account_id,
            device_id,
            operation_id,
            action,
            method,
            observed_at,
            valid_until,
            binding: Box::new(binding),
            session_binding,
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

    /// Gắn kết grant mờ server tính đi kèm bằng chứng.
    #[must_use]
    pub fn binding(&self) -> SensitiveGrantBinding {
        *self.binding
    }

    /// Bằng chứng có bind exact phiên kỳ vọng không. Chỉ đối
    /// chiếu, không trích xuất binding ra ngoài: binding copy/
    /// transplant sang bằng chứng khác sẽ biến nó thành
    /// capability sống lâu hơn grant.
    #[must_use]
    pub fn is_bound_to_session(&self, expected: GrantSessionBinding) -> bool {
        self.session_binding.as_ref() == Some(&expected)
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
    binding: Box<SensitiveGrantBinding>,
    session_binding: Option<GrantSessionBinding>,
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

    /// Gắn kết grant mờ (tham số chuẩn hóa/fence/audience) mang từ
    /// bằng chứng: aggregate đích đối chiếu tại commit trong cùng
    /// giao dịch tiêu thụ grant (residual tiêu thụ nguyên tử #22).
    #[must_use]
    pub fn binding(&self) -> SensitiveGrantBinding {
        *self.binding
    }

    /// Grant có bind exact phiên kỳ vọng không: endpoint bắt
    /// buộc bind đối chiếu với phiên của scope, không bind/lệch
    /// đều từ chối fail-closed trước khi chạm aggregate. Chỉ đối
    /// chiếu, không trích xuất binding (chống transplant).
    #[must_use]
    pub fn is_bound_to_session(&self, expected: GrantSessionBinding) -> bool {
        self.session_binding.as_ref() == Some(&expected)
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
    /// Thiết bị phụ trình thao tác chỉ dành máy chính (bảng interim
    /// fail-closed H7/F6).
    #[error("device trust is insufficient for this action")]
    DeviceTrustInsufficient,
    /// Đích không hợp lệ: chuyển két tới chính máy nguồn, thu hồi
    /// chính thiết bị đang dùng, hoặc promote không trên máy đích.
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
    /// Gắn kết grant không hợp lệ: phiên bản digest lạ hoặc digest
    /// bằng 0 (kiểm trước cửa sổ, bằng chứng đã trình bị cháy).
    #[error("sensitive grant binding is invalid")]
    InvalidGrantBinding,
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
    SensitiveGrantBinding,
    SensitiveAction,
    SensitiveActionContext,
    PendingEmailChangeRetryBinding,
    VerifiedReauthentication,
    SensitiveActionGrant,
    GrantSessionBinding,
    SensitiveActionDenial,
);

/// Mức bảo đảm một thao tác đòi, suy từ bảng đóng ở doc module.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Requirement {
    /// Máy chính tin cậy + mật khẩu két/sinh trắc học.
    TrustedPrimary,
    /// Bất kỳ thiết bị tin cậy + mật khẩu két/sinh trắc học.
    AnyTrusted,
    /// Chính máy đích tin cậy + mật khẩu két/sinh trắc học
    /// (PromoteVaultTransfer: trước promote máy đích là
    /// `TrustedSecondary`, máy nguồn vẫn là máy chính trong cửa sổ
    /// hủy 24 giờ — đòi máy chính làm grant không mint được ở
    /// trạng thái thật; exact `destination_device` kiểm ở bước
    /// đích hợp lệ).
    TrustedDestination,
    /// Chính máy đích tin cậy (máy chính hoặc máy phụ, exact
    /// `destination_device`) + mật khẩu két hoặc khóa khôi phục
    /// (`RestoreBackup`/`PromoteBackup`, CTO D6; sinh trắc bị từ
    /// chối, sai đích `InvalidActionTarget`).
    TrustedDestinationPasswordOrRecoveryKey,
    /// Bất kỳ thiết bị tin cậy + mật khẩu két, sinh trắc học hoặc
    /// khóa khôi phục (chỉ `RevokeDevice`, CTO D6; aggregate chỉ
    /// nhận khóa khôi phục khi đích là con trỏ máy chính).
    AnyTrustedPasswordBiometricOrRecoveryKey,
    /// Mật khẩu két trên thiết bị tin cậy, hoặc khóa khôi phục kể cả
    /// thiết bị chưa tin cậy/máy lạ.
    EmailChangeWithoutOldAccess,
    /// Máy chính tin cậy + chỉ mật khẩu két (sinh trắc bị từ chối).
    TrustedPrimaryVaultPasswordOnly,
    /// Máy chính tin cậy + mật khẩu két hiện tại hoặc khóa khôi phục
    /// (sinh trắc bị từ chối).
    TrustedPrimaryPasswordOrRecoveryKey,
    /// Máy chính tin cậy + chỉ sinh trắc học tập hiện tại
    /// (`ResetVaultPassword`, AC-03; mật khẩu két/khóa khôi phục bị
    /// từ chối cho enum này).
    TrustedPrimaryBiometricOnly,
}

/// Lớp hạn chế chờ đổi email mất email cũ của một enum (CTO-EMAIL-01
/// bổ sung, đóng 3 lớp): enum không liệt kê trong hai danh sách mục 5
/// giữ `AccountWideBlocked` fail-closed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum EmailChangeWaitClass {
    /// Phòng thủ: `CancelEmailChange` qua mọi thiết bị;
    /// `LockAccount`/`RevokeDevice`/`RevokeMember` chỉ từ thiết bị
    /// khác phía khởi tạo (chống phòng thủ phá hoại tự khóa/thu hồi).
    Defensive,
    /// Chỉ chặn phía khởi tạo (mục 5 danh sách thiết bị/phiên khởi
    /// tạo); thiết bị tin cậy khác qua hạn chế này.
    InitiatorBlocked,
    /// Chặn mọi thiết bị (mục 5 danh sách toàn tài khoản + enum
    /// không liệt kê, fail-closed).
    AccountWideBlocked,
}

/// Phân loại một thao tác trên cả ba trục cổng xét: mức bảo đảm
/// ([`Requirement`]), nghĩa vụ đóng của grant, và lớp hạn chế chờ
/// đổi email mất email cũ. Một bảng đóng duy nhất cho cả ba trục:
/// thêm biến thể [`SensitiveAction`] mới buộc phân loại đủ ba trục
/// tại đây, thay vì chép danh sách biến thể ở ba bảng requirement/
/// obligations/restriction riêng dễ lệch nhau.
#[derive(Clone, Copy)]
struct ActionClassification {
    requirement: Requirement,
    obligations: &'static [SensitiveActionObligation],
    email_change_wait_class: EmailChangeWaitClass,
}

const fn classified(
    requirement: Requirement,
    obligations: &'static [SensitiveActionObligation],
    email_change_wait_class: EmailChangeWaitClass,
) -> ActionClassification {
    ActionClassification {
        requirement,
        obligations,
        email_change_wait_class,
    }
}

const fn classify(action: SensitiveAction) -> ActionClassification {
    use EmailChangeWaitClass::{AccountWideBlocked, Defensive, InitiatorBlocked};
    match action {
        // InitiatorBlocked, máy chính + reauth, không nghĩa vụ đóng.
        SensitiveAction::DeleteAccount
        | SensitiveAction::DeleteSpace { .. }
        | SensitiveAction::DeleteItem { .. }
        | SensitiveAction::ChangeSpaceConfiguration { .. }
        | SensitiveAction::TransferOwnership { .. }
        | SensitiveAction::DisconnectCloud { .. }
        | SensitiveAction::TransferVault { .. }
        | SensitiveAction::DisableBackup
        | SensitiveAction::AddDevice { .. }
        | SensitiveAction::ConnectCloud { .. } => {
            classified(Requirement::TrustedPrimary, &[], InitiatorBlocked)
        }
        // AccountWideBlocked, máy chính + reauth, không nghĩa vụ đóng.
        SensitiveAction::ChangeBackupDestination { .. }
        | SensitiveAction::ConfirmMember { .. }
        | SensitiveAction::AddPasskey
        | SensitiveAction::RemovePasskey { .. }
        | SensitiveAction::UnlockSuspectedExposure { .. }
        | SensitiveAction::ConfirmAnchor { .. }
        | SensitiveAction::SendFormerMemberNotice { .. } => {
            classified(Requirement::TrustedPrimary, &[], AccountWideBlocked)
        }
        // Phòng thủ nhưng vẫn đòi máy chính (chủ space).
        SensitiveAction::RevokeMember { .. } => {
            classified(Requirement::TrustedPrimary, &[], Defensive)
        }
        // Phòng thủ trên thiết bị tin cậy bất kỳ; RevokeDevice thêm
        // khóa khôi phục (aggregate giới hạn đích máy chính).
        SensitiveAction::RevokeDevice { .. } => classified(
            Requirement::AnyTrustedPasswordBiometricOrRecoveryKey,
            &[],
            Defensive,
        ),
        SensitiveAction::CancelEmailChange | SensitiveAction::LockAccount => {
            classified(Requirement::AnyTrusted, &[], Defensive)
        }
        SensitiveAction::PromoteVaultTransfer { .. } => classified(
            Requirement::TrustedDestination,
            &[SensitiveActionObligation::VaultTransferPromoteCancellationWindow],
            InitiatorBlocked,
        ),
        SensitiveAction::ChangeEmail {
            variant: EmailChangeVariant::WithOldEmailAccess,
            ..
        } => classified(
            Requirement::TrustedPrimary,
            email_change_obligations(EmailChangeVariant::WithOldEmailAccess),
            InitiatorBlocked,
        ),
        SensitiveAction::ChangeEmail {
            variant: EmailChangeVariant::WithoutOldEmailAccess,
            ..
        } => classified(
            Requirement::EmailChangeWithoutOldAccess,
            email_change_obligations(EmailChangeVariant::WithoutOldEmailAccess),
            InitiatorBlocked,
        ),
        SensitiveAction::ExportVault => classified(
            Requirement::TrustedPrimaryVaultPasswordOnly,
            &[],
            InitiatorBlocked,
        ),
        SensitiveAction::ChangeVaultPassword | SensitiveAction::RotateRecoveryKey => classified(
            Requirement::TrustedPrimaryPasswordOrRecoveryKey,
            &[],
            AccountWideBlocked,
        ),
        // Khôi phục/promote sao lưu: chính máy đích tin cậy (chính
        // hoặc phụ) + mật khẩu/khóa khôi phục; vẫn AccountWideBlocked
        // chờ đổi email mất email cũ.
        SensitiveAction::RestoreBackup { .. } | SensitiveAction::PromoteBackup { .. } => {
            classified(
                Requirement::TrustedDestinationPasswordOrRecoveryKey,
                &[],
                AccountWideBlocked,
            )
        }
        // Khởi tạo mở khóa: máy chính + chỉ mật khẩu két (sinh
        // trắc đơn thuần bị từ chối); lớp phòng thủ trên trục chờ
        // đổi email (cấm phía khởi tạo/Unknown như LockAccount).
        SensitiveAction::UnlockAccount { .. } => {
            classified(Requirement::TrustedPrimaryVaultPasswordOnly, &[], Defensive)
        }
        SensitiveAction::ResetVaultPassword => classified(
            Requirement::TrustedPrimaryBiometricOnly,
            &[],
            AccountWideBlocked,
        ),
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

/// Hạn chế chờ đổi email mất email cũ theo trục thiết bị khởi tạo
/// (CTO-EMAIL-01 bổ sung), xét sau trạng thái tài khoản, trước
/// thiết bị/phiên/trust/method/evidence: `None` qua; hạn chế
/// `Unknown` chặn mọi enum; `AccountWideBlocked` chặn mọi thiết bị;
/// `InitiatorBlocked` chặn đúng khi presenter là phía khởi tạo
/// (`Known(Some(d))` + `device_id == Some(d)`, hoặc `Known(None)` +
/// `device_id == None`) hoặc initiator `Unknown`; phòng thủ
/// `CancelEmailChange` qua mọi thiết bị, còn
/// `LockAccount`/`RevokeDevice`/`RevokeMember` bị chặn từ phía
/// khởi tạo/`Unknown` (chống phòng thủ phá hoại) và qua từ thiết bị
/// khác — vẫn phải qua trust/method/evidence ở các bước sau.
fn check_restriction(
    restriction: AccountRestriction,
    action: SensitiveAction,
    presenter_device: Option<DeviceId>,
) -> Result<(), SensitiveActionDenial> {
    // Trục chờ đổi email mất email cũ xét độc lập để giao với trục
    // khóa: `None` ở đây là không có trục chờ.
    let pending_initiator = match restriction {
        AccountRestriction::None => None,
        AccountRestriction::Unknown => {
            return Err(SensitiveActionDenial::RestrictionUnknown);
        }
        AccountRestriction::PendingEmailChangeWithoutOldEmail { initiator } => Some(initiator),
        AccountRestriction::Locked {
            pending_email_change_initiator,
        } => {
            // Trục khóa: chỉ danh sách phòng thủ/khôi phục đóng
            // mint được; mọi enum còn lại bị chặn trước mọi trục
            // khác (kể cả khi đồng thời đang chờ đổi email).
            let locked_allowed = matches!(
                action,
                SensitiveAction::UnlockAccount { .. }
                    | SensitiveAction::LockAccount
                    | SensitiveAction::RevokeDevice { .. }
                    | SensitiveAction::CancelEmailChange
                    | SensitiveAction::RevokeMember { .. }
                    | SensitiveAction::RestoreBackup { .. }
                    | SensitiveAction::PromoteBackup { .. }
            );
            if !locked_allowed {
                return Err(SensitiveActionDenial::AccountRestricted);
            }
            pending_email_change_initiator
        }
    };
    let Some(initiator) = pending_initiator else {
        return Ok(());
    };
    let presenter_is_initiator = match initiator {
        RestrictionInitiator::Known(Some(device)) => presenter_device == Some(device),
        RestrictionInitiator::Known(None) => presenter_device.is_none(),
        RestrictionInitiator::Unknown => true,
    };
    let blocked = match classify(action).email_change_wait_class {
        EmailChangeWaitClass::AccountWideBlocked => true,
        EmailChangeWaitClass::InitiatorBlocked => presenter_is_initiator,
        EmailChangeWaitClass::Defensive => {
            presenter_is_initiator && !matches!(action, SensitiveAction::CancelEmailChange)
        }
    };
    if blocked {
        Err(SensitiveActionDenial::AccountRestricted)
    } else {
        Ok(())
    }
}

/// Ánh xạ loại thao tác nhạy cảm vòng đời sang action §4.4 để kiểm
/// lại hạn chế lúc tiêu thụ (Part B), exhaustive không wildcard:
/// thêm biến thể [`SensitiveOperationKind`] mới buộc quyết định
/// tường minh tại đây. `Some` chỉ cho các thao tác phá hoại/cấu hình
/// thuộc lớp `InitiatorBlocked` (xóa space, đóng tài khoản xóa/chuyển
/// space, chuyển chủ cả ba chặng, đổi chế độ xóa); `None` cho
/// khôi phục/gia hạn/gỡ khóa bảo mật/gỡ khóa cloud/gỡ vượt hạn mức —
/// các đường phòng thủ/khôi phục đó **không** xét hạn chế lúc tiêu
/// thụ qua ánh xạ kind này (chống blanket); riêng
/// `ClearSecurityLock` được lifecycle tự chặn khi hạn chế cấp cao
/// nhất là `Unknown` (Pending/Locked vẫn inert, chưa phân loại).
/// Ngoại lệ còn lại nằm ngoài ánh xạ: khôi phục **loại thành viên**
/// (yêu cầu xóa không phải của chủ, thành viên còn đó) tương đương
/// thu hồi nên [`crate::lifecycle::SpaceLifecycle::recover`] tự
/// dựng `RevokeMember { space, member }` lớp phòng thủ và kiểm
/// riêng, kể cả thử lại exact qua fingerprint thành viên bị loại;
/// kind `Recover` thuần không biết hệ quả loại/giữ nên vẫn `None`
/// tại đây và khôi phục giữ thành viên vẫn inert.
/// `recipient_placeholder`
/// chỉ là chỗ giữ để dựng biến thể `TransferOwnership`: verdict của
/// [`check_restriction`] chỉ phụ thuộc **biến thể** action (bảng phân
/// loại + danh sách khóa), không bao giờ so sánh người nhận/space
/// trong action, nên placeholder không phải khẳng định người nhận
/// thật và không được dùng cho bất kỳ quyết định nào khác.
pub(crate) fn lifecycle_restriction_action(
    kind: SensitiveOperationKind,
    space: SpaceId,
    recipient_placeholder: AccountId,
) -> Option<SensitiveAction> {
    match kind {
        SensitiveOperationKind::DeleteSpace => Some(SensitiveAction::DeleteSpace { space }),
        SensitiveOperationKind::CloseAccountDeleteSpace
        | SensitiveOperationKind::AccountClosureTransfer => Some(SensitiveAction::DeleteAccount),
        SensitiveOperationKind::TransferOwnership
        | SensitiveOperationKind::BeginTransferCopy
        | SensitiveOperationKind::CommitTransfer => Some(SensitiveAction::TransferOwnership {
            space,
            recipient: recipient_placeholder,
        }),
        SensitiveOperationKind::ChangeDeleteMode => {
            Some(SensitiveAction::ChangeSpaceConfiguration { space })
        }
        SensitiveOperationKind::Recover
        | SensitiveOperationKind::ExtendSpace
        | SensitiveOperationKind::ClearSecurityLock
        | SensitiveOperationKind::ClearCloudLock
        | SensitiveOperationKind::ResolveOverLimit => None,
    }
}

/// Ánh xạ loại thao tác nhạy cảm trên tệp sang action §4.4 để kiểm
/// lại hạn chế lúc tiêu thụ (Part B), exhaustive không wildcard: chỉ
/// xóa thường `DeleteItem` (`InitiatorBlocked`) là `Some`; rút tệp
/// khi rời và khôi phục tệp là `None` — không xét hạn chế lúc tiêu
/// thụ, kể cả hạn chế `Unknown` (chống blanket chặn đường rời/khôi
/// phục). Verdict chỉ phụ thuộc biến thể action như
/// [`lifecycle_restriction_action`].
pub(crate) fn item_restriction_action(
    kind: ItemSensitiveKind,
    space: SpaceId,
    item: ItemId,
) -> Option<SensitiveAction> {
    match kind {
        ItemSensitiveKind::DeleteItem => Some(SensitiveAction::DeleteItem { space, item }),
        ItemSensitiveKind::WithdrawOwnItemsOnLeave | ItemSensitiveKind::RestoreItem => None,
    }
}

/// Kiểm lại trục hạn chế/khởi tạo **lúc tiêu thụ** ở aggregate đích
/// (Part A: thu hồi thiết bị, ngắt cloud, tắt sao lưu; Part B: thu
/// hồi thành viên [`crate::membership`], vòng đời space
/// [`crate::lifecycle`] qua `check_sensitive` với ánh xạ
/// [`lifecycle_restriction_action`] cộng khôi phục loại thành viên
/// tự dựng `RevokeMember`, xóa tệp thường
/// [`crate::item_deletion`] qua [`item_restriction_action`], đổi cấu
/// hình space [`crate::space_config`] tự dựng
/// `ChangeSpaceConfiguration` cho space của chính aggregate): grant/
/// bằng chứng mint trước khi hạn chế xuất hiện (hạn chế `None` lúc
/// mint) không được lách trục khởi tạo/khóa khi trình tiêu thụ, kể
/// cả thử lại exact còn là thao tác cuối. Aggregate truyền hạn chế
/// từ ảnh chụp thẩm quyền hiện tại (suy cùng giao dịch, cấm chép
/// request), action do chính caller dựng cho thao tác đang tiêu thụ
/// từ aggregate/đích của nó (thu hồi thiết bị: đích truyền vào; ngắt
/// cloud: kết nối của chính aggregate; tắt sao lưu: hằng
/// `DisableBackup`; thu hồi thành viên: đích trích từ biến thể grant;
/// vòng đời/tệp: ánh xạ kind ở trên, riêng khôi phục loại thành
/// viên là `RevokeMember` với thành viên sắp bị loại — hoặc đã ghi
/// trong fingerprint ở thử lại exact; cấu hình space: space của
/// chính aggregate cấu hình) — không lấy action exact từ
/// grant, gắn kết grant/bằng chứng với action đó kiểm riêng ở bước
/// gắn kết của aggregate — và thiết bị trình: `grant.device_id()`
/// cho aggregate tiêu thụ grant, `Some(snapshot.device_id)` cho
/// vòng đời/tệp/cấu hình space (biên nhận bằng chứng gắn đúng thiết
/// bị ảnh chụp).
/// Hàm này chỉ bọc [`check_restriction`] — cùng bảng phân loại,
/// không nới bất kỳ lớp nào: `RevokeMember` giữ lớp phòng thủ (qua
/// khi khóa thuần `Locked(None)`, chặn từ phía khởi tạo chờ đổi
/// email), các action Part B còn lại thuộc `InitiatorBlocked` (khóa
/// chặn mọi presenter). Aggregate gọi sau cổng ảnh chụp/thẩm quyền
/// của nó theo thứ tự đã chốt từng aggregate; điểm chung là luôn
/// chặn trước kết cục `AlreadyApplied` của thử lại exact và mọi
/// mutate: bị từ chối thì không đổi trạng thái/`generation`/
/// `last_event_at`/`last_operation` và không tiêu hao định danh
/// thao tác (grant đã trình cháy theo giá trị như mọi từ chối).
pub(crate) fn check_restriction_at_consume(
    restriction: AccountRestriction,
    action: SensitiveAction,
    presenter_device: Option<DeviceId>,
) -> Result<(), SensitiveActionDenial> {
    check_restriction(restriction, action, presenter_device)
}

/// Bước hạn chế của đường thử lại khởi tạo đang chờ: chỉ đúng hạn chế
/// chờ thật mới qua, bất kể trục khởi tạo (binding exact đã neo thiết
/// bị/phương thức của lần khởi tạo; ngữ nghĩa thử lại không đổi).
/// `None` là `AccountRestricted` (đường này không dùng khi không có
/// lần chờ), `Unknown` fail-closed. Đây không phải miễn hạn chế theo
/// cờ caller: action do cổng tự dựng từ binding và aggregate kiểm
/// lại cờ + fingerprint + lần chờ khi trình grant.
fn check_pending_retry_restriction(
    restriction: AccountRestriction,
) -> Result<(), SensitiveActionDenial> {
    match restriction {
        AccountRestriction::PendingEmailChangeWithoutOldEmail { .. } => Ok(()),
        // Đang khóa (kể cả đồng thời chờ đổi email) không mint
        // grant thử lại khởi tạo chờ: lần chờ bị đóng băng, chỉ
        // hủy chờ/mở khóa đi được.
        AccountRestriction::None | AccountRestriction::Locked { .. } => {
            Err(SensitiveActionDenial::AccountRestricted)
        }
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
    match (classify(action).requirement, context.device_trust) {
        (
            Requirement::TrustedPrimary
            | Requirement::TrustedPrimaryVaultPasswordOnly
            | Requirement::TrustedPrimaryPasswordOrRecoveryKey
            | Requirement::TrustedPrimaryBiometricOnly,
            DeviceTrustState::TrustedPrimary,
        )
        | (
            Requirement::AnyTrusted
            | Requirement::TrustedDestination
            | Requirement::TrustedDestinationPasswordOrRecoveryKey
            | Requirement::AnyTrustedPasswordBiometricOrRecoveryKey,
            DeviceTrustState::TrustedPrimary | DeviceTrustState::TrustedSecondary,
        )
        | (
            Requirement::EmailChangeWithoutOldAccess,
            DeviceTrustState::TrustedPrimary
            | DeviceTrustState::TrustedSecondary
            | DeviceTrustState::Untrusted,
        ) => {}
        (
            Requirement::TrustedPrimary
            | Requirement::TrustedPrimaryVaultPasswordOnly
            | Requirement::TrustedPrimaryPasswordOrRecoveryKey
            | Requirement::TrustedPrimaryBiometricOnly,
            DeviceTrustState::TrustedSecondary,
        ) => {
            return Err(SensitiveActionDenial::DeviceTrustInsufficient);
        }
        (
            Requirement::TrustedPrimary
            | Requirement::TrustedPrimaryVaultPasswordOnly
            | Requirement::TrustedPrimaryPasswordOrRecoveryKey
            | Requirement::TrustedPrimaryBiometricOnly
            | Requirement::AnyTrusted
            | Requirement::TrustedDestination
            | Requirement::TrustedDestinationPasswordOrRecoveryKey
            | Requirement::AnyTrustedPasswordBiometricOrRecoveryKey,
            DeviceTrustState::Untrusted,
        ) => {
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
        // Promote chỉ trên chính máy đích tin cậy (trước promote là
        // máy phụ, nguồn vẫn là máy chính trong cửa sổ hủy 24 giờ).
        SensitiveAction::PromoteVaultTransfer { destination_device }
            if context.device_id != Some(destination_device) =>
        {
            Err(SensitiveActionDenial::InvalidActionTarget)
        }
        // Khôi phục/promote sao lưu chỉ trên chính máy đích tin cậy.
        SensitiveAction::RestoreBackup {
            destination_device, ..
        }
        | SensitiveAction::PromoteBackup {
            destination_device, ..
        } if context.device_id != Some(destination_device) => {
            Err(SensitiveActionDenial::InvalidActionTarget)
        }
        // Đích tự trùng nguy hiểm chưa có aggregate tiêu thụ chặn:
        // thêm chính thiết bị đang trình, xác nhận/thu hồi/thông báo
        // chính chủ thể — chặn ngay ở cổng mint. (`TransferOwnership`
        // nhận chính chủ thể là vai người nhận hợp lệ; `ChangeEmail`
        // về chính danh tính hiện tại do aggregate đổi email chặn
        // `SameEmailIdentity` theo thứ tự kiểm đã khóa của nó.)
        SensitiveAction::AddDevice { new_device } if context.device_id == Some(new_device) => {
            Err(SensitiveActionDenial::InvalidActionTarget)
        }
        SensitiveAction::ConfirmMember { member, .. }
        | SensitiveAction::RevokeMember { member, .. }
            if member == context.account_id =>
        {
            Err(SensitiveActionDenial::InvalidActionTarget)
        }
        SensitiveAction::SendFormerMemberNotice { former_member, .. }
            if former_member == context.account_id =>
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
        | SensitiveAction::DisableBackup
        | SensitiveAction::AddDevice { .. }
        | SensitiveAction::ConnectCloud { .. }
        | SensitiveAction::ChangeBackupDestination { .. }
        | SensitiveAction::ExportVault
        | SensitiveAction::PromoteVaultTransfer { .. }
        | SensitiveAction::CancelEmailChange
        | SensitiveAction::LockAccount
        | SensitiveAction::UnlockAccount { .. }
        | SensitiveAction::ConfirmMember { .. }
        | SensitiveAction::AddPasskey
        | SensitiveAction::RemovePasskey { .. }
        | SensitiveAction::ChangeVaultPassword
        | SensitiveAction::ResetVaultPassword
        | SensitiveAction::RotateRecoveryKey
        | SensitiveAction::RestoreBackup { .. }
        | SensitiveAction::PromoteBackup { .. }
        | SensitiveAction::UnlockSuspectedExposure { .. }
        | SensitiveAction::ConfirmAnchor { .. }
        | SensitiveAction::SendFormerMemberNotice { .. } => Ok(()),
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
    match classify(action).requirement {
        Requirement::TrustedPrimary | Requirement::AnyTrusted | Requirement::TrustedDestination => {
            match method {
                ReauthenticationMethod::VaultPassword
                | ReauthenticationMethod::BiometricCurrentSet => Ok(()),
                ReauthenticationMethod::RecoveryKey => {
                    Err(SensitiveActionDenial::ReauthenticationMethodNotAllowed)
                }
                ReauthenticationMethod::Unknown => {
                    Err(SensitiveActionDenial::ReauthenticationMethodUnknown)
                }
            }
        }
        Requirement::TrustedDestinationPasswordOrRecoveryKey => match method {
            ReauthenticationMethod::VaultPassword | ReauthenticationMethod::RecoveryKey => Ok(()),
            ReauthenticationMethod::BiometricCurrentSet => {
                Err(SensitiveActionDenial::ReauthenticationMethodNotAllowed)
            }
            ReauthenticationMethod::Unknown => {
                Err(SensitiveActionDenial::ReauthenticationMethodUnknown)
            }
        },
        Requirement::AnyTrustedPasswordBiometricOrRecoveryKey => match method {
            ReauthenticationMethod::VaultPassword
            | ReauthenticationMethod::BiometricCurrentSet
            | ReauthenticationMethod::RecoveryKey => Ok(()),
            ReauthenticationMethod::Unknown => {
                Err(SensitiveActionDenial::ReauthenticationMethodUnknown)
            }
        },
        Requirement::TrustedPrimaryVaultPasswordOnly => match method {
            ReauthenticationMethod::VaultPassword => Ok(()),
            ReauthenticationMethod::BiometricCurrentSet | ReauthenticationMethod::RecoveryKey => {
                Err(SensitiveActionDenial::ReauthenticationMethodNotAllowed)
            }
            ReauthenticationMethod::Unknown => {
                Err(SensitiveActionDenial::ReauthenticationMethodUnknown)
            }
        },
        Requirement::TrustedPrimaryPasswordOrRecoveryKey => match method {
            ReauthenticationMethod::VaultPassword | ReauthenticationMethod::RecoveryKey => Ok(()),
            ReauthenticationMethod::BiometricCurrentSet => {
                Err(SensitiveActionDenial::ReauthenticationMethodNotAllowed)
            }
            ReauthenticationMethod::Unknown => {
                Err(SensitiveActionDenial::ReauthenticationMethodUnknown)
            }
        },
        Requirement::TrustedPrimaryBiometricOnly => match method {
            ReauthenticationMethod::BiometricCurrentSet => Ok(()),
            ReauthenticationMethod::VaultPassword | ReauthenticationMethod::RecoveryKey => {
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
        // Đường thường: hạn chế chờ chặn ChangeEmail từ phía khởi
        // tạo/Unknown kể cả thử lại exact; thử lại khởi tạo đang chờ
        // phải đi đường riêng.
        AuthorizeMode::Normal => {
            check_restriction(context.restriction, action, context.device_id)?;
        }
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
    // Binding gắn kết trước cửa sổ: phiên bản lạ/digest 0 từ chối
    // trước kiểm cửa sổ, bằng chứng đã trình bị cháy.
    if !evidence.binding.is_valid() {
        return Err(SensitiveActionDenial::InvalidGrantBinding);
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
        obligations: classify(action).obligations,
        pending_email_change_retry: matches!(mode, AuthorizeMode::PendingRetry(_)),
        binding: evidence.binding,
        session_binding: evidence.session_binding,
    })
}

/// Cổng xác thực lại §4.4 đường thường: xét `action` trên ngữ cảnh
/// server suy, với bằng chứng xác thực lại tươi tiêu hao theo giá trị
/// (kể cả khi bị từ chối), chính sách trần cửa sổ và giờ server `now`.
///
/// Thứ tự kiểm cố định ghi ở doc module: chính sách → tài khoản → hạn
/// chế → thiết bị/phiên → phương thức → gắn kết bằng chứng → độ dài
/// cửa sổ → cửa sổ chứa `now`. Hạn chế chờ đổi email chặn
/// `ChangeEmail` từ phía khởi tạo/initiator `Unknown` ở đường này kể
/// cả thử lại exact của lần khởi tạo đang chờ (đường riêng là
/// [`authorize_pending_email_change_retry`]); thiết bị khác qua hạn
/// chế nhưng aggregate đang chờ vẫn chặn khởi tạo/áp dụng lần hai.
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
            | SensitiveAction::DisableBackup
            | SensitiveAction::AddDevice { .. }
            | SensitiveAction::ConnectCloud { .. }
            | SensitiveAction::ChangeBackupDestination { .. }
            | SensitiveAction::ExportVault
            | SensitiveAction::PromoteVaultTransfer { .. }
            | SensitiveAction::CancelEmailChange
            | SensitiveAction::LockAccount
            | SensitiveAction::UnlockAccount { .. }
            | SensitiveAction::ConfirmMember { .. }
            | SensitiveAction::AddPasskey
            | SensitiveAction::RemovePasskey { .. }
            | SensitiveAction::ChangeVaultPassword
            | SensitiveAction::ResetVaultPassword
            | SensitiveAction::RotateRecoveryKey
            | SensitiveAction::RestoreBackup { .. }
            | SensitiveAction::PromoteBackup { .. }
            | SensitiveAction::UnlockSuspectedExposure { .. }
            | SensitiveAction::ConfirmAnchor { .. }
            | SensitiveAction::SendFormerMemberNotice { .. } => false,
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
            | SensitiveAction::DisableBackup
            | SensitiveAction::AddDevice { .. }
            | SensitiveAction::ConnectCloud { .. }
            | SensitiveAction::ChangeBackupDestination { .. }
            | SensitiveAction::ExportVault
            | SensitiveAction::PromoteVaultTransfer { .. }
            | SensitiveAction::CancelEmailChange
            | SensitiveAction::LockAccount
            | SensitiveAction::UnlockAccount { .. }
            | SensitiveAction::ConfirmMember { .. }
            | SensitiveAction::AddPasskey
            | SensitiveAction::RemovePasskey { .. }
            | SensitiveAction::ChangeVaultPassword
            | SensitiveAction::ResetVaultPassword
            | SensitiveAction::RotateRecoveryKey
            | SensitiveAction::RestoreBackup { .. }
            | SensitiveAction::PromoteBackup { .. }
            | SensitiveAction::UnlockSuspectedExposure { .. }
            | SensitiveAction::ConfirmAnchor { .. }
            | SensitiveAction::SendFormerMemberNotice { .. } => false,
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

    /// Mint biên nhận xác thực lại đổi cấu hình
    /// ([`ConfigurationReauthenticationEvidence`]) bằng cách tiêu hao
    /// grant. Chỉ grant `ChangeSpaceConfiguration` đúng `space_id`
    /// tường minh mới chuyển đổi được; sai action, sai space, grant
    /// không thiết bị hay UUID thao tác nil đều bị từ chối và grant
    /// vẫn bị tiêu hao mọi đường (không mint hai lần, không trình lại
    /// cho đích khác). Định danh thao tác cấu hình trả kèm mang cùng
    /// UUID với [`SensitiveOperationId`] của grant để sổ khử trùng lặp
    /// của tầng gọi khớp cả hai phía; biên nhận gắn chủ thể/thiết bị/
    /// cửa sổ quan sát của grant và fingerprint là `proposed` tầng gọi
    /// trình tại chuyển đổi. `now` là giờ server tại chuyển đổi; grant
    /// ngoài cửa sổ không mint được.
    ///
    /// Residual kỷ luật call-site, không tuyên bố đóng forge:
    /// `proposed` do tầng gọi trình và gắn kết grant mờ
    /// ([`SensitiveActionGrant::binding`]) không chứng minh cấu hình
    /// đề xuất đó là cấu hình người dùng đã xác thực lại; tầng gọi
    /// phải trình đúng cấu hình của thao tác đã qua cổng và đối chiếu
    /// gắn kết mờ tại commit trong cùng giao dịch tiêu thụ grant
    /// nguyên tử (sổ grant/audit/ledger là residual wiring, chưa có ở
    /// đây). Constructor biên nhận vẫn `pub(crate)`, không mở thêm
    /// đường mint ngoài crate.
    ///
    /// # Errors
    ///
    /// [`SensitiveActionDenial::GrantConversionNotAllowed`] khi action/
    /// space/thiết bị/UUID không thuộc tập cho phép;
    /// [`SensitiveActionDenial::EvidenceOutsideValidityWindow`] khi
    /// `now` ngoài cửa sổ của grant. Ra ngoài chỉ trả `public_code`.
    pub fn into_configuration_evidence(
        self,
        space_id: SpaceId,
        proposed: SpaceConfig,
        now: UnixSeconds,
    ) -> Result<
        (
            SpaceConfigOperationId,
            ConfigurationReauthenticationEvidence,
        ),
        SensitiveActionDenial,
    > {
        let allowed = match self.action {
            SensitiveAction::ChangeSpaceConfiguration { space } => space == space_id,
            SensitiveAction::DeleteAccount
            | SensitiveAction::DeleteSpace { .. }
            | SensitiveAction::DeleteItem { .. }
            | SensitiveAction::RevokeMember { .. }
            | SensitiveAction::RevokeDevice { .. }
            | SensitiveAction::TransferOwnership { .. }
            | SensitiveAction::DisconnectCloud { .. }
            | SensitiveAction::TransferVault { .. }
            | SensitiveAction::ChangeEmail { .. }
            | SensitiveAction::DisableBackup
            | SensitiveAction::AddDevice { .. }
            | SensitiveAction::ConnectCloud { .. }
            | SensitiveAction::ChangeBackupDestination { .. }
            | SensitiveAction::ExportVault
            | SensitiveAction::PromoteVaultTransfer { .. }
            | SensitiveAction::CancelEmailChange
            | SensitiveAction::LockAccount
            | SensitiveAction::UnlockAccount { .. }
            | SensitiveAction::ConfirmMember { .. }
            | SensitiveAction::AddPasskey
            | SensitiveAction::RemovePasskey { .. }
            | SensitiveAction::ChangeVaultPassword
            | SensitiveAction::ResetVaultPassword
            | SensitiveAction::RotateRecoveryKey
            | SensitiveAction::RestoreBackup { .. }
            | SensitiveAction::PromoteBackup { .. }
            | SensitiveAction::UnlockSuspectedExposure { .. }
            | SensitiveAction::ConfirmAnchor { .. }
            | SensitiveAction::SendFormerMemberNotice { .. } => false,
        };
        if !allowed {
            return Err(SensitiveActionDenial::GrantConversionNotAllowed);
        }
        let Some(device_id) = self.device_id else {
            // `ChangeSpaceConfiguration` đòi máy chính tin cậy nên grant
            // hợp lệ luôn có thiết bị; đóng fail-closed.
            return Err(SensitiveActionDenial::GrantConversionNotAllowed);
        };
        if !(self.observed_at.get() <= now.get() && now.get() < self.valid_until.get()) {
            return Err(SensitiveActionDenial::EvidenceOutsideValidityWindow);
        }
        let Some(operation_id) = SpaceConfigOperationId::from_uuid(self.operation_id.as_uuid())
        else {
            return Err(SensitiveActionDenial::GrantConversionNotAllowed);
        };
        Ok((
            operation_id,
            ConfigurationReauthenticationEvidence::new(
                space_id,
                self.account_id,
                device_id,
                operation_id,
                proposed,
                self.observed_at,
                self.valid_until,
            ),
        ))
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
            SensitiveAction::AddDevice {
                new_device: f.third_device,
            },
            SensitiveAction::ConnectCloud {
                connection: f.connection,
            },
            SensitiveAction::ChangeBackupDestination {
                destination: id(20, StorageConnectionId::from_uuid),
            },
            SensitiveAction::ExportVault,
            SensitiveAction::PromoteVaultTransfer {
                destination_device: f.device,
            },
            SensitiveAction::CancelEmailChange,
            SensitiveAction::LockAccount,
            SensitiveAction::UnlockAccount {
                lock: id(23, AccountLockId::from_uuid),
            },
            SensitiveAction::ConfirmMember {
                space: f.space,
                member: f.other_account,
            },
            SensitiveAction::AddPasskey,
            SensitiveAction::RemovePasskey {
                passkey: id(21, PasskeyId::from_uuid),
            },
            SensitiveAction::ChangeVaultPassword,
            SensitiveAction::ResetVaultPassword,
            SensitiveAction::RotateRecoveryKey,
            SensitiveAction::RestoreBackup {
                snapshot: id(22, VaultSnapshotId::from_uuid),
                destination_device: f.device,
            },
            SensitiveAction::PromoteBackup {
                snapshot: id(22, VaultSnapshotId::from_uuid),
                destination_device: f.device,
            },
            SensitiveAction::UnlockSuspectedExposure { space: f.space },
            SensitiveAction::ConfirmAnchor { space: f.space },
            SensitiveAction::SendFormerMemberNotice {
                space: f.space,
                former_member: f.other_account,
            },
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
        VerifiedReauthentication::from_server_verification_with_binding(
            f.account,
            context.device_id,
            f.operation,
            action,
            method,
            UnixSeconds::new(OBSERVED),
            UnixSeconds::new(VALID_UNTIL),
            crate::sensitive_action::SensitiveGrantBinding {
                param_digest: [1; 32],
                fence_digest: [2; 32],
                audience_digest: [3; 32],
                digest_version: 1,
            },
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

    /// Phương thức mint được trên máy chính cho từng thao tác trong
    /// vòng lặp toàn bộ enum: `ResetVaultPassword` chỉ sinh trắc,
    /// còn lại mật khẩu két.
    fn method_for(action: SensitiveAction) -> ReauthenticationMethod {
        if action == SensitiveAction::ResetVaultPassword {
            ReauthenticationMethod::BiometricCurrentSet
        } else {
            ReauthenticationMethod::VaultPassword
        }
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
        ctx.restriction = AccountRestriction::PendingEmailChangeWithoutOldEmail {
            initiator: RestrictionInitiator::Known(Some(f.device)),
        };
        ctx
    }

    /// Bằng chứng exact khớp binding (action tự dựng của cổng).
    fn retry_evidence(binding: PendingEmailChangeRetryBinding) -> VerifiedReauthentication {
        VerifiedReauthentication::from_server_verification_with_binding(
            binding.account_id,
            binding.device_id,
            binding.operation_id,
            binding.action(),
            binding.method,
            UnixSeconds::new(OBSERVED),
            UnixSeconds::new(VALID_UNTIL),
            crate::sensitive_action::SensitiveGrantBinding {
                param_digest: [1; 32],
                fence_digest: [2; 32],
                audience_digest: [3; 32],
                digest_version: 1,
            },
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
        PrimaryPasswordOnly,
        PrimaryPasswordOrRecovery,
        PrimaryBiometricOnly,
        DestinationPasswordOrRecovery,
        AnyTrustedWithRecovery,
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
            | SensitiveAction::DisableBackup
            | SensitiveAction::AddDevice { .. }
            | SensitiveAction::ConnectCloud { .. }
            | SensitiveAction::ChangeBackupDestination { .. }
            | SensitiveAction::ConfirmMember { .. }
            | SensitiveAction::AddPasskey
            | SensitiveAction::RemovePasskey { .. }
            | SensitiveAction::UnlockSuspectedExposure { .. }
            | SensitiveAction::ConfirmAnchor { .. }
            | SensitiveAction::SendFormerMemberNotice { .. }
            | SensitiveAction::ChangeEmail {
                variant: EmailChangeVariant::WithOldEmailAccess,
                ..
            } => Category::Primary,
            SensitiveAction::CancelEmailChange
            | SensitiveAction::LockAccount
            // Promote: máy đích tin cậy exact (phụ trước promote),
            // cùng mức phương thức với AnyTrusted trong ma trận này.
            | SensitiveAction::PromoteVaultTransfer { .. } => Category::AnyTrusted,
            SensitiveAction::RevokeDevice { .. } => Category::AnyTrustedWithRecovery,
            SensitiveAction::ChangeEmail {
                variant: EmailChangeVariant::WithoutOldEmailAccess,
                ..
            } => Category::WithoutOld,
            SensitiveAction::ExportVault | SensitiveAction::UnlockAccount { .. } => {
                Category::PrimaryPasswordOnly
            }
            SensitiveAction::ChangeVaultPassword | SensitiveAction::RotateRecoveryKey => {
                Category::PrimaryPasswordOrRecovery
            }
            SensitiveAction::RestoreBackup { .. } | SensitiveAction::PromoteBackup { .. } => {
                Category::DestinationPasswordOrRecovery
            }
            SensitiveAction::ResetVaultPassword => Category::PrimaryBiometricOnly,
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
            (
                Category::Primary
                | Category::PrimaryPasswordOnly
                | Category::PrimaryPasswordOrRecovery
                | Category::PrimaryBiometricOnly,
                TrustedSecondary,
            ) => return Err(DeviceTrustInsufficient),
            (
                Category::Primary
                | Category::PrimaryPasswordOnly
                | Category::PrimaryPasswordOrRecovery
                | Category::PrimaryBiometricOnly
                | Category::AnyTrusted
                | Category::DestinationPasswordOrRecovery
                | Category::AnyTrustedWithRecovery,
                Untrusted,
            ) => {
                return Err(DeviceNotTrusted);
            }
            (
                Category::Primary
                | Category::PrimaryPasswordOnly
                | Category::PrimaryPasswordOrRecovery
                | Category::PrimaryBiometricOnly,
                TrustedPrimary,
            )
            | (
                Category::AnyTrusted
                | Category::DestinationPasswordOrRecovery
                | Category::AnyTrustedWithRecovery,
                TrustedPrimary | TrustedSecondary,
            )
            | (Category::WithoutOld, TrustedPrimary | TrustedSecondary | Untrusted) => {}
        }
        // Bước phương thức.
        match (category(action), trust, method) {
            (_, _, None) => Err(ReauthenticationRequired),
            (_, _, Some(ReauthenticationMethod::Unknown)) => Err(ReauthenticationMethodUnknown),
            (Category::Primary | Category::AnyTrusted, _, Some(VaultPassword))
            | (Category::Primary | Category::AnyTrusted, _, Some(BiometricCurrentSet))
            | (Category::DestinationPasswordOrRecovery, _, Some(VaultPassword))
            | (Category::DestinationPasswordOrRecovery, _, Some(RecoveryKey))
            | (Category::AnyTrustedWithRecovery, _, Some(VaultPassword))
            | (Category::AnyTrustedWithRecovery, _, Some(BiometricCurrentSet))
            | (Category::AnyTrustedWithRecovery, _, Some(RecoveryKey))
            | (Category::PrimaryPasswordOnly, _, Some(VaultPassword))
            | (Category::PrimaryPasswordOrRecovery, _, Some(VaultPassword))
            | (Category::PrimaryPasswordOrRecovery, _, Some(RecoveryKey))
            | (Category::PrimaryBiometricOnly, _, Some(BiometricCurrentSet))
            | (Category::WithoutOld, TrustedPrimary | TrustedSecondary, Some(VaultPassword))
            | (Category::WithoutOld, _, Some(RecoveryKey)) => Ok(()),
            (Category::Primary | Category::AnyTrusted, _, Some(RecoveryKey))
            | (Category::DestinationPasswordOrRecovery, _, Some(BiometricCurrentSet))
            | (Category::PrimaryPasswordOnly, _, Some(BiometricCurrentSet))
            | (Category::PrimaryPasswordOnly, _, Some(RecoveryKey))
            | (Category::PrimaryPasswordOrRecovery, _, Some(BiometricCurrentSet))
            | (Category::PrimaryBiometricOnly, _, Some(VaultPassword))
            | (Category::PrimaryBiometricOnly, _, Some(RecoveryKey))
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
    fn reset_vault_password_primary_biometric_only_gate() {
        let f = fixture();
        let action = SensitiveAction::ResetVaultPassword;
        // Máy chính + sinh trắc tập hiện tại: mint được, grant exact.
        let ctx = context(&f, DeviceTrustState::TrustedPrimary);
        let grant = authorize(
            ctx,
            action,
            Some(evidence(
                &f,
                ctx,
                action,
                ReauthenticationMethod::BiometricCurrentSet,
            )),
        )
        .unwrap();
        assert_eq!(grant.action(), action);
        assert_eq!(grant.method(), ReauthenticationMethod::BiometricCurrentSet);
        assert!(grant.obligations().is_empty());
        // Máy chính + mật khẩu két/khóa khôi phục trình cho enum này:
        // từ chối (đi đường ChangeVaultPassword, không nới chéo).
        for method in [
            ReauthenticationMethod::VaultPassword,
            ReauthenticationMethod::RecoveryKey,
        ] {
            assert_eq!(
                authorize(ctx, action, Some(evidence(&f, ctx, action, method))).err(),
                Some(SensitiveActionDenial::ReauthenticationMethodNotAllowed),
                "{method:?}"
            );
        }
        // Máy phụ + sinh trắc: mức tin cậy không đủ.
        let secondary = context(&f, DeviceTrustState::TrustedSecondary);
        assert_eq!(
            authorize(
                secondary,
                action,
                Some(evidence(
                    &f,
                    secondary,
                    action,
                    ReauthenticationMethod::BiometricCurrentSet,
                )),
            )
            .err(),
            Some(SensitiveActionDenial::DeviceTrustInsufficient)
        );
        // ChangeVaultPassword + sinh trắc vẫn bị từ chối: không nới.
        assert_eq!(
            authorize(
                ctx,
                SensitiveAction::ChangeVaultPassword,
                Some(evidence(
                    &f,
                    ctx,
                    SensitiveAction::ChangeVaultPassword,
                    ReauthenticationMethod::BiometricCurrentSet,
                )),
            )
            .err(),
            Some(SensitiveActionDenial::ReauthenticationMethodNotAllowed)
        );
        // Chỉ-OTP / không bằng chứng: từ chối.
        let mut otp = context(&f, DeviceTrustState::Untrusted);
        otp.device_id = None;
        assert!(authorize(otp, action, None).is_err());
        assert_eq!(
            authorize(ctx, action, None).err(),
            Some(SensitiveActionDenial::ReauthenticationRequired)
        );
        // Chờ đổi email mất email cũ chặn cả enum này.
        let mut restricted = ctx;
        restricted.restriction = AccountRestriction::PendingEmailChangeWithoutOldEmail {
            initiator: RestrictionInitiator::Unknown,
        };
        assert_eq!(
            authorize(
                restricted,
                action,
                Some(evidence(
                    &f,
                    restricted,
                    action,
                    ReauthenticationMethod::BiometricCurrentSet,
                )),
            )
            .err(),
            Some(SensitiveActionDenial::AccountRestricted)
        );
    }

    #[test]
    fn reset_vault_password_evidence_transplant_change_reset_rejected() {
        let f = fixture();
        let ctx = context(&f, DeviceTrustState::TrustedPrimary);
        // Bằng chứng gắn ChangeVaultPassword trình cho
        // ResetVaultPassword (và ngược lại) lệch gắn kết exact.
        assert_eq!(
            authorize(
                ctx,
                SensitiveAction::ResetVaultPassword,
                Some(evidence(
                    &f,
                    ctx,
                    SensitiveAction::ChangeVaultPassword,
                    ReauthenticationMethod::BiometricCurrentSet,
                )),
            )
            .err(),
            Some(SensitiveActionDenial::EvidenceMismatch)
        );
        assert_eq!(
            authorize(
                ctx,
                SensitiveAction::ChangeVaultPassword,
                Some(evidence(
                    &f,
                    ctx,
                    SensitiveAction::ResetVaultPassword,
                    ReauthenticationMethod::VaultPassword,
                )),
            )
            .err(),
            Some(SensitiveActionDenial::EvidenceMismatch)
        );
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
            let method = method_for(action);
            let grant = grant_for(&f, DeviceTrustState::TrustedPrimary, action, method);
            assert_eq!(grant.account_id(), f.account);
            assert_eq!(grant.device_id(), Some(f.device));
            assert_eq!(grant.operation_id(), f.operation);
            assert_eq!(grant.action(), action);
            assert_eq!(grant.method(), method);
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
                SensitiveAction::PromoteVaultTransfer { .. } => {
                    &[SensitiveActionObligation::VaultTransferPromoteCancellationWindow]
                }
                _ => &[],
            };
            assert_eq!(grant.obligations(), expected_obligations);
            assert_eq!(
                grant.binding(),
                SensitiveGrantBinding {
                    param_digest: [1; 32],
                    fence_digest: [2; 32],
                    audience_digest: [3; 32],
                    digest_version: 1,
                }
            );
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
        // Initiator Unknown fail-closed, không nới hơn cũ: mọi enum
        // bị chặn trừ CancelEmailChange phòng thủ thuần.
        ctx.restriction = AccountRestriction::PendingEmailChangeWithoutOldEmail {
            initiator: RestrictionInitiator::Unknown,
        };
        for action in actions(&f) {
            let blocked = !matches!(action, SensitiveAction::CancelEmailChange);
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
        untrusted.restriction = AccountRestriction::PendingEmailChangeWithoutOldEmail {
            initiator: RestrictionInitiator::Unknown,
        };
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
            Some(SensitiveActionDenial::AccountRestricted)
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
        let ev = VerifiedReauthentication::from_server_verification_with_binding(
            f.account,
            ctx.device_id,
            f.operation,
            action,
            ReauthenticationMethod::VaultPassword,
            UnixSeconds::new(observed_at),
            UnixSeconds::new(valid_until),
            crate::sensitive_action::SensitiveGrantBinding {
                param_digest: [1; 32],
                fence_digest: [2; 32],
                audience_digest: [3; 32],
                digest_version: 1,
            },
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
            VerifiedReauthentication::from_server_verification_with_binding(
                f.other_account,
                ctx.device_id,
                f.operation,
                action,
                method,
                UnixSeconds::new(OBSERVED),
                UnixSeconds::new(VALID_UNTIL),
                crate::sensitive_action::SensitiveGrantBinding {
                    param_digest: [1; 32],
                    fence_digest: [2; 32],
                    audience_digest: [3; 32],
                    digest_version: 1,
                },
            ),
            VerifiedReauthentication::from_server_verification_with_binding(
                f.account,
                Some(f.other_device),
                f.operation,
                action,
                method,
                UnixSeconds::new(OBSERVED),
                UnixSeconds::new(VALID_UNTIL),
                crate::sensitive_action::SensitiveGrantBinding {
                    param_digest: [1; 32],
                    fence_digest: [2; 32],
                    audience_digest: [3; 32],
                    digest_version: 1,
                },
            ),
            VerifiedReauthentication::from_server_verification_with_binding(
                f.account,
                None,
                f.operation,
                action,
                method,
                UnixSeconds::new(OBSERVED),
                UnixSeconds::new(VALID_UNTIL),
                crate::sensitive_action::SensitiveGrantBinding {
                    param_digest: [1; 32],
                    fence_digest: [2; 32],
                    audience_digest: [3; 32],
                    digest_version: 1,
                },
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
            let ev = VerifiedReauthentication::from_server_verification_with_binding(
                f.account,
                ctx.device_id,
                f.operation,
                SensitiveAction::DeleteSpace {
                    space: f.other_space,
                },
                method,
                UnixSeconds::new(observed),
                UnixSeconds::new(valid),
                crate::sensitive_action::SensitiveGrantBinding {
                    param_digest: [1; 32],
                    fence_digest: [2; 32],
                    audience_digest: [3; 32],
                    digest_version: 1,
                },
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
        let ev = VerifiedReauthentication::from_server_verification_with_binding(
            f.account,
            Some(f.other_device),
            f.operation,
            email,
            ReauthenticationMethod::RecoveryKey,
            UnixSeconds::new(OBSERVED),
            UnixSeconds::new(VALID_UNTIL),
            crate::sensitive_action::SensitiveGrantBinding {
                param_digest: [1; 32],
                fence_digest: [2; 32],
                audience_digest: [3; 32],
                digest_version: 1,
            },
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
            SensitiveActionDenial::InvalidGrantBinding,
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
                | SensitiveActionDenial::GrantConversionNotAllowed
                | SensitiveActionDenial::InvalidGrantBinding => {}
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
    fn configuration_conversion_only_change_space_configuration_exact_space() {
        use crate::lease::AccessMode;
        use crate::permission::MemberPermissions;
        use crate::space_config::UnknownDevicePolicy;

        let f = fixture();
        let proposed = SpaceConfig::new(
            MemberPermissions {
                can_view: true,
                can_add: false,
                can_delete_own_items: false,
                can_delete_space: false,
            },
            AccessMode::Free,
            None,
            true,
            true,
            UnknownDevicePolicy::Block,
        )
        .unwrap();
        // Đúng action + đúng space: mint được, định danh thao tác cấu
        // hình mang cùng UUID với grant, biên nhận che Debug. Biên cửa
        // sổ `observed_at` và `valid_until - 1` đều trong cửa sổ.
        for now in [OBSERVED, NOW, VALID_UNTIL - 1] {
            let grant = grant_for(
                &f,
                DeviceTrustState::TrustedPrimary,
                SensitiveAction::ChangeSpaceConfiguration { space: f.space },
                ReauthenticationMethod::VaultPassword,
            );
            let (operation_id, evidence) = grant
                .into_configuration_evidence(f.space, proposed, UnixSeconds::new(now))
                .unwrap();
            assert_eq!(operation_id.as_uuid(), f.operation.as_uuid());
            assert_eq!(
                format!("{evidence:?}"),
                "ConfigurationReauthenticationEvidence(..)"
            );
        }
        // Mọi action còn lại (toàn bộ enum) và đúng action sai space
        // đều bị từ chối; grant bị tiêu hao mọi đường theo giá trị.
        for action in actions(&f) {
            let grant = grant_for(
                &f,
                DeviceTrustState::TrustedPrimary,
                action,
                method_for(action),
            );
            let result =
                grant.into_configuration_evidence(f.space, proposed, UnixSeconds::new(NOW));
            if action == (SensitiveAction::ChangeSpaceConfiguration { space: f.space }) {
                assert!(result.is_ok());
            } else {
                assert_eq!(
                    result.err(),
                    Some(SensitiveActionDenial::GrantConversionNotAllowed),
                    "action {action:?}"
                );
            }
        }
        let grant = grant_for(
            &f,
            DeviceTrustState::TrustedPrimary,
            SensitiveAction::ChangeSpaceConfiguration { space: f.space },
            ReauthenticationMethod::VaultPassword,
        );
        assert_eq!(
            grant
                .into_configuration_evidence(f.other_space, proposed, UnixSeconds::new(NOW))
                .err(),
            Some(SensitiveActionDenial::GrantConversionNotAllowed)
        );
        // Ngoài cửa sổ grant (trước quan sát / tại `valid_until`) không
        // mint được.
        for now in [OBSERVED - 1, VALID_UNTIL] {
            let grant = grant_for(
                &f,
                DeviceTrustState::TrustedPrimary,
                SensitiveAction::ChangeSpaceConfiguration { space: f.space },
                ReauthenticationMethod::VaultPassword,
            );
            assert_eq!(
                grant
                    .into_configuration_evidence(f.space, proposed, UnixSeconds::new(now))
                    .err(),
                Some(SensitiveActionDenial::EvidenceOutsideValidityWindow),
                "now {now}"
            );
        }
        // Grant không thiết bị không mint được qua cổng thật (action
        // đòi máy chính); dựng trực tiếp nội bộ để pin fail-closed.
        let grant = SensitiveActionGrant {
            account_id: f.account,
            device_id: None,
            operation_id: f.operation,
            action: SensitiveAction::ChangeSpaceConfiguration { space: f.space },
            method: ReauthenticationMethod::VaultPassword,
            observed_at: UnixSeconds::new(OBSERVED),
            valid_until: UnixSeconds::new(VALID_UNTIL),
            obligations: &[],
            pending_email_change_retry: false,
            binding: Box::new(SensitiveGrantBinding {
                param_digest: [1; 32],
                fence_digest: [2; 32],
                audience_digest: [3; 32],
                digest_version: 1,
            }),
            session_binding: None,
        };
        assert_eq!(
            grant
                .into_configuration_evidence(f.space, proposed, UnixSeconds::new(NOW))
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
                    method_for(action),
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
                    method_for(action),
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
        // phiên chỉ-OTP/chỉ-passkey) bị từ chối toàn bộ 30 enum (đổi email hai biến thể), kể cả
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
                let stolen = VerifiedReauthentication::from_server_verification_with_binding(
                    f.account,
                    Some(f.device),
                    f.operation,
                    action,
                    ReauthenticationMethod::VaultPassword,
                    UnixSeconds::new(OBSERVED),
                    UnixSeconds::new(VALID_UNTIL),
                    crate::sensitive_action::SensitiveGrantBinding {
                        param_digest: [1; 32],
                        fence_digest: [2; 32],
                        audience_digest: [3; 32],
                        digest_version: 1,
                    },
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
                let stale = VerifiedReauthentication::from_server_verification_with_binding(
                    f.account,
                    ctx.device_id,
                    f.operation,
                    action,
                    ReauthenticationMethod::VaultPassword,
                    UnixSeconds::new(NOW - CAP),
                    UnixSeconds::new(NOW),
                    crate::sensitive_action::SensitiveGrantBinding {
                        param_digest: [1; 32],
                        fence_digest: [2; 32],
                        audience_digest: [3; 32],
                        digest_version: 1,
                    },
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
        // dương: phụ thu hồi thiết bị/hủy đổi email/khóa tài khoản được;
        // đổi email còn email cũ từ máy phụ bị từ chối (máy chính).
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
            SensitiveAction::CancelEmailChange,
            SensitiveAction::LockAccount,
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
            // Khóa khôi phục chỉ cho đổi email mất email cũ, nhóm
            // mật khẩu két/khóa khôi phục trên máy chính, khôi
            // phục/promote trên chính máy đích và RevokeDevice.
            if action != email
                && !matches!(
                    category(action),
                    Category::PrimaryPasswordOrRecovery
                        | Category::DestinationPasswordOrRecovery
                        | Category::AnyTrustedWithRecovery
                )
            {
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
        // khoản không hoạt động đều chặn toàn bộ 30 enum (đổi email hai biến thể).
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
                ctx.restriction = AccountRestriction::PendingEmailChangeWithoutOldEmail {
                    initiator: RestrictionInitiator::Unknown,
                };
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
        let cloned = VerifiedReauthentication::from_server_verification_with_binding(
            ev.account_id(),
            ev.device_id(),
            ev.operation_id(),
            ev.action(),
            ev.method(),
            ev.observed_at(),
            UnixSeconds::new(VALID_UNTIL + CAP),
            crate::sensitive_action::SensitiveGrantBinding {
                param_digest: [1; 32],
                fence_digest: [2; 32],
                audience_digest: [3; 32],
                digest_version: 1,
            },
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
                method_for(action),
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
        stranger.restriction = AccountRestriction::PendingEmailChangeWithoutOldEmail {
            initiator: RestrictionInitiator::Known(None),
        };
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
        let bad = VerifiedReauthentication::from_server_verification_with_binding(
            f.other_account,
            binding.device_id,
            binding.operation_id,
            binding.action(),
            binding.method,
            UnixSeconds::new(OBSERVED),
            UnixSeconds::new(VALID_UNTIL),
            crate::sensitive_action::SensitiveGrantBinding {
                param_digest: [1; 32],
                fence_digest: [2; 32],
                audience_digest: [3; 32],
                digest_version: 1,
            },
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
            VerifiedReauthentication::from_server_verification_with_binding(
                account,
                device,
                operation,
                ev_action,
                method,
                UnixSeconds::new(observed),
                UnixSeconds::new(valid),
                crate::sensitive_action::SensitiveGrantBinding {
                    param_digest: [1; 32],
                    fence_digest: [2; 32],
                    audience_digest: [3; 32],
                    digest_version: 1,
                },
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
        ctx.restriction = AccountRestriction::PendingEmailChangeWithoutOldEmail {
            initiator: RestrictionInitiator::Known(Some(f.device)),
        };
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
        stranger.restriction = AccountRestriction::PendingEmailChangeWithoutOldEmail {
            initiator: RestrictionInitiator::Known(None),
        };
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

    /// Binding: digest 0 từng trường/phiên bản lạ từ chối trước cửa
    /// sổ (bằng chứng cũng hết hạn vẫn InvalidGrantBinding); grant
    /// mang binding; Debug che digest.
    #[test]
    fn grant_binding_zero_digest_and_unknown_version_denied_before_window() {
        let f = fixture();
        let ctx = context(&f, DeviceTrustState::TrustedPrimary);
        let action = SensitiveAction::DeleteSpace { space: f.space };
        let good = SensitiveGrantBinding {
            param_digest: [1; 32],
            fence_digest: [2; 32],
            audience_digest: [3; 32],
            digest_version: 1,
        };
        let mut bad_bindings = vec![
            SensitiveGrantBinding {
                param_digest: [0; 32],
                ..good
            },
            SensitiveGrantBinding {
                fence_digest: [0; 32],
                ..good
            },
            SensitiveGrantBinding {
                audience_digest: [0; 32],
                ..good
            },
            SensitiveGrantBinding {
                digest_version: 0,
                ..good
            },
            SensitiveGrantBinding {
                digest_version: 2,
                ..good
            },
        ];
        for binding in bad_bindings.drain(..) {
            // Bằng chứng đã hết hạn: binding vẫn xét trước cửa sổ.
            let ev = VerifiedReauthentication::from_server_verification_with_binding(
                f.account,
                ctx.device_id,
                f.operation,
                action,
                ReauthenticationMethod::VaultPassword,
                UnixSeconds::new(NOW - 100),
                UnixSeconds::new(NOW - 50),
                binding,
            );
            assert_eq!(ev.binding(), binding);
            assert_eq!(
                authorize(ctx, action, Some(ev)).err(),
                Some(SensitiveActionDenial::InvalidGrantBinding)
            );
            assert_eq!(format!("{binding:?}"), "SensitiveGrantBinding(..)");
        }
        let grant = grant_for(
            &f,
            DeviceTrustState::TrustedPrimary,
            action,
            ReauthenticationMethod::VaultPassword,
        );
        assert_eq!(grant.binding(), good);
        assert_eq!(
            SensitiveActionDenial::InvalidGrantBinding.public_code(),
            "sensitive_action.not_available"
        );
    }

    /// Interim H7/F6: ExportVault sinh trắc từ chối, ChangeEmail còn
    /// email cũ máy phụ từ chối, phòng thủ qua hạn chế chờ trên máy
    /// phụ, Promote sai máy đích từ chối + nghĩa vụ hủy 24 giờ.
    #[test]
    fn interim_matrix_export_change_email_defensive_promote() {
        let f = fixture();
        let primary = context(&f, DeviceTrustState::TrustedPrimary);
        let secondary = context(&f, DeviceTrustState::TrustedSecondary);
        assert_eq!(
            authorize(
                primary,
                SensitiveAction::ExportVault,
                Some(evidence(
                    &f,
                    primary,
                    SensitiveAction::ExportVault,
                    ReauthenticationMethod::BiometricCurrentSet,
                )),
            )
            .err(),
            Some(SensitiveActionDenial::ReauthenticationMethodNotAllowed)
        );
        let change_email = SensitiveAction::ChangeEmail {
            variant: EmailChangeVariant::WithOldEmailAccess,
            current_email: f.current_email,
            new_email: f.new_email,
        };
        assert_eq!(
            authorize(
                secondary,
                change_email,
                Some(evidence(
                    &f,
                    secondary,
                    change_email,
                    ReauthenticationMethod::VaultPassword,
                )),
            )
            .err(),
            Some(SensitiveActionDenial::DeviceTrustInsufficient)
        );
        // Phòng thủ qua hạn chế chờ trên máy phụ; enum khác bị chặn.
        let mut pending_secondary = secondary;
        pending_secondary.restriction = AccountRestriction::PendingEmailChangeWithoutOldEmail {
            initiator: RestrictionInitiator::Known(Some(f.other_device)),
        };
        for action in [
            SensitiveAction::CancelEmailChange,
            SensitiveAction::LockAccount,
            SensitiveAction::RevokeDevice {
                target_device: f.third_device,
            },
            SensitiveAction::RevokeMember {
                space: f.space,
                member: f.other_account,
            },
        ] {
            // RevokeMember đòi máy chính: qua hạn chế nhưng dừng ở
            // mức tin cậy, không phải AccountRestricted.
            let result = authorize(
                pending_secondary,
                action,
                Some(evidence(
                    &f,
                    pending_secondary,
                    action,
                    ReauthenticationMethod::VaultPassword,
                )),
            );
            if matches!(action, SensitiveAction::RevokeMember { .. }) {
                assert_eq!(
                    result.err(),
                    Some(SensitiveActionDenial::DeviceTrustInsufficient)
                );
            } else {
                assert!(result.is_ok(), "{action:?}");
            }
        }
        // Promote: thiết bị tin cậy nhưng không phải máy đích bị từ chối;
        // đúng máy đích qua kèm nghĩa vụ cửa sổ hủy 24 giờ.
        let wrong = SensitiveAction::PromoteVaultTransfer {
            destination_device: f.third_device,
        };
        assert_eq!(
            authorize(
                primary,
                wrong,
                Some(evidence(
                    &f,
                    primary,
                    wrong,
                    ReauthenticationMethod::VaultPassword,
                )),
            )
            .err(),
            Some(SensitiveActionDenial::InvalidActionTarget)
        );
        let grant = grant_for(
            &f,
            DeviceTrustState::TrustedPrimary,
            SensitiveAction::PromoteVaultTransfer {
                destination_device: f.device,
            },
            ReauthenticationMethod::BiometricCurrentSet,
        );
        assert_eq!(
            grant.obligations(),
            &[SensitiveActionObligation::VaultTransferPromoteCancellationWindow]
        );
    }

    /// Security PoC: trước promote máy đích là `TrustedSecondary`
    /// (máy nguồn vẫn là máy chính trong cửa sổ hủy 24 giờ) nên
    /// grant promote phải mint được trên đúng máy đích tin cậy đó
    /// kèm reauth tươi + nghĩa vụ cửa sổ hủy; sai máy đích, máy lạ
    /// và khóa khôi phục vẫn bị chặn.
    #[test]
    fn security_poc_promote_mints_on_trusted_secondary_destination() {
        let f = fixture();
        let secondary = context(&f, DeviceTrustState::TrustedSecondary);
        let promote = SensitiveAction::PromoteVaultTransfer {
            destination_device: f.device,
        };
        for method in [
            ReauthenticationMethod::VaultPassword,
            ReauthenticationMethod::BiometricCurrentSet,
        ] {
            let grant = authorize(
                secondary,
                promote,
                Some(evidence(&f, secondary, promote, method)),
            )
            .unwrap();
            assert_eq!(grant.device_id(), Some(f.device));
            assert_eq!(
                grant.obligations(),
                &[SensitiveActionObligation::VaultTransferPromoteCancellationWindow]
            );
        }
        // Máy phụ nhưng không phải máy đích: chặn đích.
        let wrong = SensitiveAction::PromoteVaultTransfer {
            destination_device: f.third_device,
        };
        assert_eq!(
            authorize(
                secondary,
                wrong,
                Some(evidence(
                    &f,
                    secondary,
                    wrong,
                    ReauthenticationMethod::VaultPassword,
                )),
            )
            .err(),
            Some(SensitiveActionDenial::InvalidActionTarget)
        );
        // Khóa khôi phục không thay reauth mật khẩu/sinh trắc.
        assert_eq!(
            authorize(
                secondary,
                promote,
                Some(evidence(
                    &f,
                    secondary,
                    promote,
                    ReauthenticationMethod::RecoveryKey,
                )),
            )
            .err(),
            Some(SensitiveActionDenial::ReauthenticationMethodNotAllowed)
        );
        // Máy lạ trình đúng định danh đích vẫn không tin cậy.
        let mut stranger = context(&f, DeviceTrustState::Untrusted);
        stranger.device_id = Some(f.device);
        assert_eq!(
            authorize(
                stranger,
                promote,
                Some(evidence(
                    &f,
                    stranger,
                    promote,
                    ReauthenticationMethod::VaultPassword,
                )),
            )
            .err(),
            Some(SensitiveActionDenial::DeviceNotTrusted)
        );
    }

    /// Security PoC: đích tự trùng nguy hiểm chưa có aggregate tiêu
    /// thụ bị chặn ngay ở cổng mint (thêm chính thiết bị đang trình,
    /// xác nhận/thu hồi/thông báo chính chủ thể). Đổi email về chính
    /// danh tính hiện tại do aggregate đổi email chặn
    /// `SameEmailIdentity` (test của aggregate đó).
    #[test]
    fn security_poc_self_duplicate_targets_denied() {
        let f = fixture();
        let primary = context(&f, DeviceTrustState::TrustedPrimary);
        for action in [
            SensitiveAction::AddDevice {
                new_device: f.device,
            },
            SensitiveAction::ConfirmMember {
                space: f.space,
                member: f.account,
            },
            SensitiveAction::RevokeMember {
                space: f.space,
                member: f.account,
            },
            SensitiveAction::SendFormerMemberNotice {
                space: f.space,
                former_member: f.account,
            },
        ] {
            assert_eq!(
                authorize(
                    primary,
                    action,
                    Some(evidence(
                        &f,
                        primary,
                        action,
                        ReauthenticationMethod::VaultPassword,
                    )),
                )
                .err(),
                Some(SensitiveActionDenial::InvalidActionTarget),
                "{action:?}"
            );
        }
    }
    /// QA độc lập: 30 enum (31 ca vì `ChangeEmail` hai biến thể),
    /// presenter khác phía khởi tạo: hạn chế chờ chỉ chặn đúng 12 ca
    /// AccountWideBlocked; trên máy chính 18 ca còn lại qua, trên
    /// máy phụ các ca đòi máy chính dừng ở mức tin cậy chứ không
    /// phải hạn chế; hạn chế `Unknown` chặn cả 31 ca.
    #[test]
    fn qa_sensitive_30_variants_restriction_defensive_exactly_five() {
        let f = fixture();
        let all = actions(&f);
        assert_eq!(all.len(), 31);
        for trust in [
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
        ] {
            let mut ctx = context(&f, trust);
            ctx.restriction = AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Known(Some(f.other_device)),
            };
            let (mut ok, mut restricted, mut insufficient) = (0, 0, 0);
            for action in &all {
                let result = authorize(
                    ctx,
                    *action,
                    Some(evidence(
                        &f,
                        ctx,
                        *action,
                        ReauthenticationMethod::VaultPassword,
                    )),
                );
                match result {
                    Ok(_) => ok += 1,
                    Err(SensitiveActionDenial::AccountRestricted) => restricted += 1,
                    Err(SensitiveActionDenial::DeviceTrustInsufficient) => insufficient += 1,
                    Err(other) => panic!("trust {trust:?} action {action:?}: {other:?}"),
                }
            }
            assert_eq!(restricted, 12, "trust {trust:?}");
            if trust == DeviceTrustState::TrustedPrimary {
                assert_eq!((ok, insufficient), (19, 0));
            } else {
                // Defensive Cancel/Lock/RevokeDevice + Promote đúng
                // máy đích + ChangeEmail mất cũ qua; RevokeMember và
                // 12 ca InitiatorBlocked đòi máy chính dừng ở mức
                // tin cậy.
                assert_eq!((ok, insufficient), (5, 14));
            }
        }
        let mut ctx = context(&f, DeviceTrustState::TrustedPrimary);
        ctx.restriction = AccountRestriction::Unknown;
        for action in &all {
            assert_eq!(
                authorize(
                    ctx,
                    *action,
                    Some(evidence(
                        &f,
                        ctx,
                        *action,
                        ReauthenticationMethod::VaultPassword,
                    )),
                )
                .err(),
                Some(SensitiveActionDenial::RestrictionUnknown),
                "{action:?}"
            );
        }
    }

    /// Lớp kỳ vọng độc lập cho ma trận trục khởi tạo (30 enum, 31 ca
    /// vì `ChangeEmail` hai biến thể): Defensive 5, InitiatorBlocked
    /// 13 enum/14 ca, AccountWideBlocked 12.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum WaitClass {
        Defensive,
        InitiatorBlocked,
        AccountWideBlocked,
    }

    fn wait_class(action: SensitiveAction) -> WaitClass {
        match action {
            SensitiveAction::CancelEmailChange
            | SensitiveAction::LockAccount
            | SensitiveAction::UnlockAccount { .. }
            | SensitiveAction::RevokeDevice { .. }
            | SensitiveAction::RevokeMember { .. } => WaitClass::Defensive,
            SensitiveAction::AddDevice { .. }
            | SensitiveAction::ExportVault
            | SensitiveAction::DeleteAccount
            | SensitiveAction::DeleteSpace { .. }
            | SensitiveAction::DeleteItem { .. }
            | SensitiveAction::ChangeSpaceConfiguration { .. }
            | SensitiveAction::TransferOwnership { .. }
            | SensitiveAction::TransferVault { .. }
            | SensitiveAction::PromoteVaultTransfer { .. }
            | SensitiveAction::DisconnectCloud { .. }
            | SensitiveAction::ConnectCloud { .. }
            | SensitiveAction::DisableBackup
            | SensitiveAction::ChangeEmail { .. } => WaitClass::InitiatorBlocked,
            SensitiveAction::ConfirmMember { .. }
            | SensitiveAction::AddPasskey
            | SensitiveAction::RemovePasskey { .. }
            | SensitiveAction::ChangeVaultPassword
            | SensitiveAction::ResetVaultPassword
            | SensitiveAction::RotateRecoveryKey
            | SensitiveAction::ChangeBackupDestination { .. }
            | SensitiveAction::RestoreBackup { .. }
            | SensitiveAction::PromoteBackup { .. }
            | SensitiveAction::UnlockSuspectedExposure { .. }
            | SensitiveAction::ConfirmAnchor { .. }
            | SensitiveAction::SendFormerMemberNotice { .. } => WaitClass::AccountWideBlocked,
        }
    }

    /// Ma trận 30 enum × {initiator, other trusted, Known(None)+None,
    /// Known(None)+trusted, initiator Unknown}: thứ tự hạn chế sau
    /// account-state, trước device/session (presenter máy lạ bị chặn
    /// AccountRestricted chứ không phải lỗi trust, trừ Cancel qua
    /// hạn chế rồi dừng ở trust).
    #[test]
    fn email_change_wait_initiator_axis_matrix_30_enums() {
        let f = fixture();
        let all = actions(&f);
        assert_eq!(all.len(), 31);
        let (mut defensive, mut initiator_blocked, mut account_wide) = (0, 0, 0);
        for action in &all {
            match wait_class(*action) {
                WaitClass::Defensive => defensive += 1,
                WaitClass::InitiatorBlocked => initiator_blocked += 1,
                WaitClass::AccountWideBlocked => account_wide += 1,
            }
        }
        assert_eq!((defensive, initiator_blocked, account_wide), (5, 14, 12));

        // Presenter máy chính f.device trong 4 kịch bản đầu/cuối.
        let scenarios: [(RestrictionInitiator, bool); 4] = [
            // Initiator trình: chỉ Cancel qua.
            (RestrictionInitiator::Known(Some(f.device)), true),
            // Thiết bị tin cậy khác trình: Defensive+InitiatorBlocked qua.
            (RestrictionInitiator::Known(Some(f.other_device)), false),
            // Khóa khôi phục máy lạ khởi tạo, thiết bị tin cậy trình.
            (RestrictionInitiator::Known(None), false),
            // Initiator Unknown: như initiator trình, không nới hơn cũ.
            (RestrictionInitiator::Unknown, true),
        ];
        for (initiator, presenter_is_initiator) in scenarios {
            for action in &all {
                let mut ctx = context(&f, DeviceTrustState::TrustedPrimary);
                ctx.restriction =
                    AccountRestriction::PendingEmailChangeWithoutOldEmail { initiator };
                let result = authorize(
                    ctx,
                    *action,
                    Some(evidence(&f, ctx, *action, method_for(*action))),
                );
                let expect_ok = match wait_class(*action) {
                    WaitClass::AccountWideBlocked => false,
                    WaitClass::InitiatorBlocked => !presenter_is_initiator,
                    WaitClass::Defensive => {
                        !presenter_is_initiator
                            || matches!(action, SensitiveAction::CancelEmailChange)
                    }
                };
                if expect_ok {
                    assert!(result.is_ok(), "{initiator:?} {action:?}");
                } else {
                    assert_eq!(
                        result.err(),
                        Some(SensitiveActionDenial::AccountRestricted),
                        "{initiator:?} {action:?}"
                    );
                }
            }
        }

        // Known(None) + presenter None (máy lạ khóa khôi phục là phía
        // khởi tạo): mọi enum AccountRestricted trước trust/method,
        // trừ Cancel qua hạn chế rồi bị DeviceNotTrusted.
        for action in &all {
            let mut ctx = context(&f, DeviceTrustState::Untrusted);
            ctx.device_id = None;
            ctx.restriction = AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Known(None),
            };
            let result = authorize(
                ctx,
                *action,
                Some(evidence(
                    &f,
                    ctx,
                    *action,
                    ReauthenticationMethod::RecoveryKey,
                )),
            );
            if matches!(action, SensitiveAction::CancelEmailChange) {
                assert_eq!(
                    result.err(),
                    Some(SensitiveActionDenial::DeviceNotTrusted),
                    "{action:?}"
                );
            } else {
                assert_eq!(
                    result.err(),
                    Some(SensitiveActionDenial::AccountRestricted),
                    "{action:?}"
                );
            }
        }

        // Thứ tự: account-state trước hạn chế trục; hạn chế Unknown
        // (không phải initiator Unknown) chặn hết RestrictionUnknown.
        let mut ctx = context(&f, DeviceTrustState::TrustedPrimary);
        ctx.account_state = AccountState::Inactive;
        ctx.restriction = AccountRestriction::PendingEmailChangeWithoutOldEmail {
            initiator: RestrictionInitiator::Known(Some(f.device)),
        };
        assert_eq!(
            authorize(ctx, SensitiveAction::CancelEmailChange, None).err(),
            Some(SensitiveActionDenial::AccountNotActive)
        );
        ctx.account_state = AccountState::Active;
        ctx.restriction = AccountRestriction::Unknown;
        for action in &all {
            assert_eq!(
                authorize(
                    ctx,
                    *action,
                    Some(evidence(&f, ctx, *action, method_for(*action))),
                )
                .err(),
                Some(SensitiveActionDenial::RestrictionUnknown),
                "{action:?}"
            );
        }
    }

    /// Ma trận khóa phòng thủ trục kép: 31 ca × {Locked,
    /// Locked+chờ phía khởi tạo, Locked+chờ thiết bị khác,
    /// Locked+chờ initiator Unknown}. Khi khóa chỉ 7 ca phòng
    /// thủ/khôi phục qua hạn chế (vẫn qua trust/method sau);
    /// đồng thời chờ giao trục khởi tạo: phòng thủ phá hoại +
    /// UnlockAccount cấm phía khởi tạo/Unknown, Cancel qua mọi
    /// thiết bị, Restore/Promote chặn toàn tài khoản.
    #[test]
    fn locked_restriction_dual_axis_matrix_31_cases() {
        let f = fixture();
        let all = actions(&f);
        assert_eq!(all.len(), 31);
        let locked_allowed = |action: SensitiveAction| {
            matches!(
                action,
                SensitiveAction::UnlockAccount { .. }
                    | SensitiveAction::LockAccount
                    | SensitiveAction::RevokeDevice { .. }
                    | SensitiveAction::CancelEmailChange
                    | SensitiveAction::RevokeMember { .. }
                    | SensitiveAction::RestoreBackup { .. }
                    | SensitiveAction::PromoteBackup { .. }
            )
        };
        // (restriction, presenter_is_initiator hoặc None nếu không chờ)
        let scenarios: [(AccountRestriction, Option<bool>); 4] = [
            (
                AccountRestriction::Locked {
                    pending_email_change_initiator: None,
                },
                None,
            ),
            (
                AccountRestriction::Locked {
                    pending_email_change_initiator: Some(RestrictionInitiator::Known(Some(
                        f.device,
                    ))),
                },
                Some(true),
            ),
            (
                AccountRestriction::Locked {
                    pending_email_change_initiator: Some(RestrictionInitiator::Known(Some(
                        f.other_device,
                    ))),
                },
                Some(false),
            ),
            (
                AccountRestriction::Locked {
                    pending_email_change_initiator: Some(RestrictionInitiator::Unknown),
                },
                Some(true),
            ),
        ];
        for (restriction, presenter_is_initiator) in scenarios {
            for action in &all {
                let mut ctx = context(&f, DeviceTrustState::TrustedPrimary);
                ctx.restriction = restriction;
                let result = authorize(
                    ctx,
                    *action,
                    Some(evidence(&f, ctx, *action, method_for(*action))),
                );
                let expect_ok = locked_allowed(*action)
                    && match presenter_is_initiator {
                        None => true,
                        Some(is_initiator) => match wait_class(*action) {
                            WaitClass::Defensive => {
                                !is_initiator
                                    || matches!(action, SensitiveAction::CancelEmailChange)
                            }
                            WaitClass::InitiatorBlocked | WaitClass::AccountWideBlocked => false,
                        },
                    };
                if expect_ok {
                    assert!(result.is_ok(), "{restriction:?} {action:?}");
                } else {
                    assert_eq!(
                        result.err(),
                        Some(SensitiveActionDenial::AccountRestricted),
                        "{restriction:?} {action:?}"
                    );
                }
            }
        }
        // UnlockAccount: máy phụ và sinh trắc đơn thuần trên máy
        // chính đều bị từ chối kể cả khi đang khóa.
        let unlock = SensitiveAction::UnlockAccount {
            lock: id(23, AccountLockId::from_uuid),
        };
        let mut ctx = context(&f, DeviceTrustState::TrustedSecondary);
        ctx.restriction = AccountRestriction::Locked {
            pending_email_change_initiator: None,
        };
        assert_eq!(
            authorize(
                ctx,
                unlock,
                Some(evidence(
                    &f,
                    ctx,
                    unlock,
                    ReauthenticationMethod::VaultPassword
                )),
            )
            .err(),
            Some(SensitiveActionDenial::DeviceTrustInsufficient)
        );
        let mut ctx = context(&f, DeviceTrustState::TrustedPrimary);
        ctx.restriction = AccountRestriction::Locked {
            pending_email_change_initiator: None,
        };
        assert_eq!(
            authorize(
                ctx,
                unlock,
                Some(evidence(
                    &f,
                    ctx,
                    unlock,
                    ReauthenticationMethod::BiometricCurrentSet
                )),
            )
            .err(),
            Some(SensitiveActionDenial::ReauthenticationMethodNotAllowed)
        );
    }

    /// Chống phòng thủ phá hoại: phía khởi tạo không tự khóa/thu hồi
    /// được trong lúc chờ, thiết bị tin cậy khác mint được cả
    /// RevokeDevice nhắm chính thiết bị khởi tạo, phía khởi tạo vẫn
    /// hủy được lần chờ của mình.
    #[test]
    fn email_change_wait_initiator_cannot_destructive_defence() {
        let f = fixture();
        let destructive = [
            SensitiveAction::LockAccount,
            SensitiveAction::RevokeDevice {
                target_device: f.third_device,
            },
            SensitiveAction::RevokeMember {
                space: f.space,
                member: f.other_account,
            },
        ];
        let mut initiator_ctx = context(&f, DeviceTrustState::TrustedPrimary);
        initiator_ctx.restriction = AccountRestriction::PendingEmailChangeWithoutOldEmail {
            initiator: RestrictionInitiator::Known(Some(f.device)),
        };
        for action in destructive {
            assert_eq!(
                authorize(
                    initiator_ctx,
                    action,
                    Some(evidence(
                        &f,
                        initiator_ctx,
                        action,
                        ReauthenticationMethod::VaultPassword,
                    )),
                )
                .err(),
                Some(SensitiveActionDenial::AccountRestricted),
                "{action:?}"
            );
        }
        assert!(
            authorize(
                initiator_ctx,
                SensitiveAction::CancelEmailChange,
                Some(evidence(
                    &f,
                    initiator_ctx,
                    SensitiveAction::CancelEmailChange,
                    ReauthenticationMethod::VaultPassword,
                )),
            )
            .is_ok()
        );
        // Thiết bị khác (máy chính other_device): mint được cả ba,
        // gồm thu hồi chính thiết bị khởi tạo f.device.
        let mut other_ctx = context(&f, DeviceTrustState::TrustedPrimary);
        other_ctx.device_id = Some(f.other_device);
        other_ctx.restriction = initiator_ctx.restriction;
        for action in [
            SensitiveAction::LockAccount,
            SensitiveAction::RevokeDevice {
                target_device: f.device,
            },
            SensitiveAction::RevokeMember {
                space: f.space,
                member: f.other_account,
            },
            SensitiveAction::CancelEmailChange,
        ] {
            let grant = authorize(
                other_ctx,
                action,
                Some(evidence(
                    &f,
                    other_ctx,
                    action,
                    ReauthenticationMethod::VaultPassword,
                )),
            )
            .unwrap();
            assert_eq!(grant.action(), action);
            assert_eq!(grant.device_id(), Some(f.other_device));
        }
        // Initiator Unknown: không thiết bị nào khóa/thu hồi phòng
        // thủ được, Cancel vẫn qua.
        let mut unknown_ctx = other_ctx;
        unknown_ctx.restriction = AccountRestriction::PendingEmailChangeWithoutOldEmail {
            initiator: RestrictionInitiator::Unknown,
        };
        for action in destructive {
            assert_eq!(
                authorize(
                    unknown_ctx,
                    action,
                    Some(evidence(
                        &f,
                        unknown_ctx,
                        action,
                        ReauthenticationMethod::VaultPassword,
                    )),
                )
                .err(),
                Some(SensitiveActionDenial::AccountRestricted),
                "{action:?}"
            );
        }
        assert!(
            authorize(
                unknown_ctx,
                SensitiveAction::CancelEmailChange,
                Some(evidence(
                    &f,
                    unknown_ctx,
                    SensitiveAction::CancelEmailChange,
                    ReauthenticationMethod::VaultPassword,
                )),
            )
            .is_ok()
        );
    }

    /// QA độc lập: binding phiên bản cực trị (`u16::MAX`) bị từ
    /// chối, digest chỉ một byte khác 0 ở cuối vẫn hợp lệ và grant
    /// mang nguyên binding; binding hỏng cũng chặn đường thử lại
    /// đổi email đang chờ; thứ tự: phương thức/gắn kết bằng chứng
    /// xét trước binding.
    #[test]
    fn qa_grant_binding_version_extremes_single_byte_and_retry_path() {
        let f = fixture();
        let ctx = context(&f, DeviceTrustState::TrustedPrimary);
        let action = SensitiveAction::DeleteSpace { space: f.space };
        let mut last_byte = [0_u8; 32];
        last_byte[31] = 1;
        let sparse = SensitiveGrantBinding {
            param_digest: last_byte,
            fence_digest: last_byte,
            audience_digest: last_byte,
            digest_version: SensitiveGrantBinding::SUPPORTED_DIGEST_VERSION,
        };
        let ev = VerifiedReauthentication::from_server_verification_with_binding(
            f.account,
            ctx.device_id,
            f.operation,
            action,
            ReauthenticationMethod::VaultPassword,
            UnixSeconds::new(OBSERVED),
            UnixSeconds::new(VALID_UNTIL),
            sparse,
        );
        assert_eq!(authorize(ctx, action, Some(ev)).unwrap().binding(), sparse);
        for version in [0_u16, 2, u16::MAX] {
            let ev = VerifiedReauthentication::from_server_verification_with_binding(
                f.account,
                ctx.device_id,
                f.operation,
                action,
                ReauthenticationMethod::VaultPassword,
                UnixSeconds::new(OBSERVED),
                UnixSeconds::new(VALID_UNTIL),
                SensitiveGrantBinding {
                    digest_version: version,
                    ..sparse
                },
            );
            assert_eq!(
                authorize(ctx, action, Some(ev)).err(),
                Some(SensitiveActionDenial::InvalidGrantBinding),
                "version={version}"
            );
        }
        // Thứ tự: phương thức sai và bằng chứng tráo đích đều xét
        // trước binding hỏng.
        let bad = SensitiveGrantBinding {
            param_digest: [0; 32],
            ..sparse
        };
        let ev = VerifiedReauthentication::from_server_verification_with_binding(
            f.account,
            ctx.device_id,
            f.operation,
            action,
            ReauthenticationMethod::RecoveryKey,
            UnixSeconds::new(OBSERVED),
            UnixSeconds::new(VALID_UNTIL),
            bad,
        );
        assert_eq!(
            authorize(ctx, action, Some(ev)).err(),
            Some(SensitiveActionDenial::ReauthenticationMethodNotAllowed)
        );
        let ev = VerifiedReauthentication::from_server_verification_with_binding(
            f.account,
            ctx.device_id,
            f.operation,
            SensitiveAction::DeleteSpace {
                space: f.other_space,
            },
            ReauthenticationMethod::VaultPassword,
            UnixSeconds::new(OBSERVED),
            UnixSeconds::new(VALID_UNTIL),
            bad,
        );
        assert_eq!(
            authorize(ctx, action, Some(ev)).err(),
            Some(SensitiveActionDenial::EvidenceMismatch)
        );
        // Đường thử lại đang chờ: binding hỏng cũng bị chặn.
        let binding = retry_binding(&f);
        let ev = VerifiedReauthentication::from_server_verification_with_binding(
            binding.account_id,
            binding.device_id,
            binding.operation_id,
            binding.action(),
            binding.method,
            UnixSeconds::new(OBSERVED),
            UnixSeconds::new(VALID_UNTIL),
            bad,
        );
        assert_eq!(
            authorize_retry(pending_context(&f), binding, Some(ev)).err(),
            Some(SensitiveActionDenial::InvalidGrantBinding)
        );
    }

    /// QA độc lập: Promote máy đích phụ exact qua nhưng bị hạn chế
    /// chờ chặn và thiếu `device_id` là ngữ cảnh mâu thuẫn;
    /// ExportVault/ChangeEmail ở các góc thiết bị × phương thức.
    #[test]
    fn qa_promote_restriction_missing_device_export_change_email_corners() {
        let f = fixture();
        let secondary = context(&f, DeviceTrustState::TrustedSecondary);
        let promote = SensitiveAction::PromoteVaultTransfer {
            destination_device: f.device,
        };
        assert!(
            authorize(
                secondary,
                promote,
                Some(evidence(
                    &f,
                    secondary,
                    promote,
                    ReauthenticationMethod::VaultPassword,
                )),
            )
            .is_ok()
        );
        let mut pending = secondary;
        pending.restriction = AccountRestriction::PendingEmailChangeWithoutOldEmail {
            initiator: RestrictionInitiator::Known(Some(f.device)),
        };
        assert_eq!(
            authorize(
                pending,
                promote,
                Some(evidence(
                    &f,
                    pending,
                    promote,
                    ReauthenticationMethod::VaultPassword,
                )),
            )
            .err(),
            Some(SensitiveActionDenial::AccountRestricted)
        );
        let mut no_device = secondary;
        no_device.device_id = None;
        assert_eq!(
            authorize(
                no_device,
                promote,
                Some(evidence(
                    &f,
                    no_device,
                    promote,
                    ReauthenticationMethod::VaultPassword,
                )),
            )
            .err(),
            Some(SensitiveActionDenial::ContextInconsistent)
        );

        // ExportVault: máy phụ + mật khẩu chưa đủ tin cậy; máy
        // chính + khóa khôi phục/sinh trắc bị từ chối phương thức.
        let primary = context(&f, DeviceTrustState::TrustedPrimary);
        assert_eq!(
            authorize(
                secondary,
                SensitiveAction::ExportVault,
                Some(evidence(
                    &f,
                    secondary,
                    SensitiveAction::ExportVault,
                    ReauthenticationMethod::VaultPassword,
                )),
            )
            .err(),
            Some(SensitiveActionDenial::DeviceTrustInsufficient)
        );
        for method in [
            ReauthenticationMethod::BiometricCurrentSet,
            ReauthenticationMethod::RecoveryKey,
        ] {
            assert_eq!(
                authorize(
                    primary,
                    SensitiveAction::ExportVault,
                    Some(evidence(&f, primary, SensitiveAction::ExportVault, method)),
                )
                .err(),
                Some(SensitiveActionDenial::ReauthenticationMethodNotAllowed),
                "{method:?}"
            );
        }
        // ChangeEmail còn email cũ: máy phụ dừng ở thiết bị kể cả
        // sinh trắc; mất email cũ: máy lạ + khóa khôi phục qua kèm
        // nghĩa vụ, máy lạ + mật khẩu/sinh trắc bị từ chối.
        let with_old = SensitiveAction::ChangeEmail {
            variant: EmailChangeVariant::WithOldEmailAccess,
            current_email: f.current_email,
            new_email: f.new_email,
        };
        assert_eq!(
            authorize(
                secondary,
                with_old,
                Some(evidence(
                    &f,
                    secondary,
                    with_old,
                    ReauthenticationMethod::BiometricCurrentSet,
                )),
            )
            .err(),
            Some(SensitiveActionDenial::DeviceTrustInsufficient)
        );
        let without_old = SensitiveAction::ChangeEmail {
            variant: EmailChangeVariant::WithoutOldEmailAccess,
            current_email: f.current_email,
            new_email: f.new_email,
        };
        let stranger = context(&f, DeviceTrustState::Untrusted);
        let grant = authorize(
            stranger,
            without_old,
            Some(evidence(
                &f,
                stranger,
                without_old,
                ReauthenticationMethod::RecoveryKey,
            )),
        )
        .unwrap();
        assert_eq!(
            grant.obligations(),
            &[
                SensitiveActionObligation::VerifyNewEmailOtp,
                SensitiveActionObligation::EmailChangeSafetyWait,
            ]
        );
        for method in [
            ReauthenticationMethod::VaultPassword,
            ReauthenticationMethod::BiometricCurrentSet,
        ] {
            assert_eq!(
                authorize(
                    stranger,
                    without_old,
                    Some(evidence(&f, stranger, without_old, method)),
                )
                .err(),
                Some(SensitiveActionDenial::ReauthenticationMethodNotAllowed),
                "{method:?}"
            );
        }
    }

    /// QA độc lập: mọi đích tự trùng nguy hiểm bị chặn ở cổng;
    /// hai ngoại lệ chủ đích qua cổng và do aggregate đích chặn
    /// (`ChangeEmail` về chính danh tính hiện tại ->
    /// `SameEmailIdentity` ở aggregate đổi email;
    /// `TransferOwnership` nhận chính chủ thể là vai người nhận).
    #[test]
    fn qa_self_duplicate_targets_and_intentional_exceptions() {
        let f = fixture();
        let primary = context(&f, DeviceTrustState::TrustedPrimary);
        for action in [
            SensitiveAction::TransferVault {
                destination_device: f.device,
            },
            SensitiveAction::RevokeDevice {
                target_device: f.device,
            },
            SensitiveAction::AddDevice {
                new_device: f.device,
            },
            SensitiveAction::ConfirmMember {
                space: f.space,
                member: f.account,
            },
            SensitiveAction::RevokeMember {
                space: f.space,
                member: f.account,
            },
            SensitiveAction::SendFormerMemberNotice {
                space: f.space,
                former_member: f.account,
            },
        ] {
            assert_eq!(
                authorize(
                    primary,
                    action,
                    Some(evidence(
                        &f,
                        primary,
                        action,
                        ReauthenticationMethod::VaultPassword,
                    )),
                )
                .err(),
                Some(SensitiveActionDenial::InvalidActionTarget),
                "{action:?}"
            );
        }
        // Ngoại lệ chủ đích: cổng mint qua, aggregate đích chặn.
        for action in [
            SensitiveAction::ChangeEmail {
                variant: EmailChangeVariant::WithOldEmailAccess,
                current_email: f.current_email,
                new_email: f.current_email,
            },
            SensitiveAction::ChangeEmail {
                variant: EmailChangeVariant::WithoutOldEmailAccess,
                current_email: f.current_email,
                new_email: f.current_email,
            },
            SensitiveAction::TransferOwnership {
                space: f.space,
                recipient: f.account,
            },
        ] {
            assert!(
                authorize(
                    primary,
                    action,
                    Some(evidence(
                        &f,
                        primary,
                        action,
                        ReauthenticationMethod::VaultPassword,
                    )),
                )
                .is_ok(),
                "{action:?}"
            );
        }
    }

    /// QA độc lập trục khởi tạo: presenter máy phụ là/không là phía
    /// khởi tạo, máy lạ `Some` khi `Known(None)`, máy lạ `None` khi
    /// `Known(Some)`, giả mạo bỏ `device_id` mà giữ tin cậy, và phía
    /// khởi tạo bị thu hồi/không rõ tin cậy sau khi khởi tạo. Hạn chế
    /// xét trước trust nên phía khởi tạo luôn `AccountRestricted`
    /// (trừ Cancel rơi xuống lỗi trust), thiết bị khác rơi đúng lỗi
    /// trust/đích của nó, không mint lén qua khe presenter.
    #[test]
    fn qa_email_change_wait_presenter_corners_secondary_stranger_forged_none() {
        let f = fixture();
        let pending =
            |initiator| AccountRestriction::PendingEmailChangeWithoutOldEmail { initiator };
        let run = |ctx: SensitiveActionContext, action: SensitiveAction| {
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
        };
        let revoke_member = SensitiveAction::RevokeMember {
            space: f.space,
            member: f.other_account,
        };

        // Máy phụ chính là phía khởi tạo: hạn chế chặn trước mức tin
        // cậy (không phải DeviceTrustInsufficient), Cancel qua.
        let mut sec_initiator = context(&f, DeviceTrustState::TrustedSecondary);
        sec_initiator.restriction = pending(RestrictionInitiator::Known(Some(f.device)));
        for action in [
            SensitiveAction::DeleteAccount,
            SensitiveAction::LockAccount,
            revoke_member,
        ] {
            assert_eq!(
                run(sec_initiator, action).err(),
                Some(SensitiveActionDenial::AccountRestricted),
                "{action:?}"
            );
        }
        assert!(run(sec_initiator, SensitiveAction::CancelEmailChange).is_ok());

        // Máy phụ khác phía khởi tạo: InitiatorBlocked đòi máy chính
        // dừng ở mức tin cậy, phòng thủ qua, RevokeDevice nhắm chính
        // máy khởi tạo qua, Promote chỉ đúng máy đích của presenter.
        let mut sec_other = sec_initiator;
        sec_other.device_id = Some(f.other_device);
        assert_eq!(
            run(sec_other, SensitiveAction::DeleteAccount).err(),
            Some(SensitiveActionDenial::DeviceTrustInsufficient)
        );
        assert_eq!(
            run(sec_other, revoke_member).err(),
            Some(SensitiveActionDenial::DeviceTrustInsufficient)
        );
        for action in [
            SensitiveAction::LockAccount,
            SensitiveAction::CancelEmailChange,
            SensitiveAction::RevokeDevice {
                target_device: f.device,
            },
            SensitiveAction::PromoteVaultTransfer {
                destination_device: f.other_device,
            },
        ] {
            assert!(run(sec_other, action).is_ok(), "{action:?}");
        }
        assert_eq!(
            run(
                sec_other,
                SensitiveAction::PromoteVaultTransfer {
                    destination_device: f.device,
                },
            )
            .err(),
            Some(SensitiveActionDenial::InvalidActionTarget)
        );

        // Known(None) (khóa khôi phục máy lạ khởi tạo) + presenter máy
        // lạ Some khác: không phải phía khởi tạo nên qua hạn chế rồi
        // dừng ở trust; ChangeEmail mất cũ + khóa khôi phục mint
        // được ở cổng (aggregate đang chờ chặn lần hai), còn biến
        // thể còn email cũ dừng ở trust.
        let mut stranger_some = context(&f, DeviceTrustState::Untrusted);
        stranger_some.device_id = Some(f.third_device);
        stranger_some.restriction = pending(RestrictionInitiator::Known(None));
        for action in [
            SensitiveAction::DeleteAccount,
            SensitiveAction::LockAccount,
            SensitiveAction::CancelEmailChange,
            SensitiveAction::ChangeEmail {
                variant: EmailChangeVariant::WithOldEmailAccess,
                current_email: f.current_email,
                new_email: f.new_email,
            },
        ] {
            assert_eq!(
                run(stranger_some, action).err(),
                Some(SensitiveActionDenial::DeviceNotTrusted),
                "{action:?}"
            );
        }
        let without_old = SensitiveAction::ChangeEmail {
            variant: EmailChangeVariant::WithoutOldEmailAccess,
            current_email: f.current_email,
            new_email: f.new_email,
        };
        let grant = authorize(
            stranger_some,
            without_old,
            Some(evidence(
                &f,
                stranger_some,
                without_old,
                ReauthenticationMethod::RecoveryKey,
            )),
        )
        .unwrap();
        assert_eq!(grant.device_id(), Some(f.third_device));

        // Known(Some) + presenter None máy lạ: None không phải phía
        // khởi tạo; khóa khôi phục mint ChangeEmail mất cũ ở cổng,
        // enum khác dừng ở trust chứ không AccountRestricted.
        let mut stranger_none = stranger_some;
        stranger_none.device_id = None;
        stranger_none.restriction = pending(RestrictionInitiator::Known(Some(f.device)));
        for action in [SensitiveAction::DeleteAccount, SensitiveAction::LockAccount] {
            assert_eq!(
                run(stranger_none, action).err(),
                Some(SensitiveActionDenial::DeviceNotTrusted),
                "{action:?}"
            );
        }
        let grant = authorize(
            stranger_none,
            without_old,
            Some(evidence(
                &f,
                stranger_none,
                without_old,
                ReauthenticationMethod::RecoveryKey,
            )),
        )
        .unwrap();
        assert_eq!(grant.device_id(), None);

        // Giả mạo bỏ device_id mà giữ TrustedPrimary: không thoát
        // trục khởi tạo — Known(Some) rơi ContextInconsistent kể cả
        // Cancel; Known(None) thì None là phía khởi tạo nên hạn chế
        // chặn trước, Cancel mới rơi ContextInconsistent.
        let mut forged_none = context(&f, DeviceTrustState::TrustedPrimary);
        forged_none.device_id = None;
        forged_none.restriction = pending(RestrictionInitiator::Known(Some(f.device)));
        for action in [
            SensitiveAction::DeleteAccount,
            SensitiveAction::LockAccount,
            SensitiveAction::CancelEmailChange,
        ] {
            assert_eq!(
                run(forged_none, action).err(),
                Some(SensitiveActionDenial::ContextInconsistent),
                "{action:?}"
            );
        }
        forged_none.restriction = pending(RestrictionInitiator::Known(None));
        for action in [SensitiveAction::DeleteAccount, SensitiveAction::LockAccount] {
            assert_eq!(
                run(forged_none, action).err(),
                Some(SensitiveActionDenial::AccountRestricted),
                "{action:?}"
            );
        }
        assert_eq!(
            run(forged_none, SensitiveAction::CancelEmailChange).err(),
            Some(SensitiveActionDenial::ContextInconsistent)
        );

        // Phía khởi tạo bị thu hồi/không rõ tin cậy sau khởi tạo: hạn
        // chế vẫn chặn trước lỗi trust, Cancel qua hạn chế rồi dừng
        // đúng lỗi trust của presenter.
        for (trust, cancel_denial) in [
            (
                DeviceTrustState::Revoked,
                SensitiveActionDenial::DeviceRevoked,
            ),
            (
                DeviceTrustState::Unknown,
                SensitiveActionDenial::DeviceTrustUnknown,
            ),
        ] {
            let mut ctx = context(&f, trust);
            ctx.restriction = pending(RestrictionInitiator::Known(Some(f.device)));
            for action in [SensitiveAction::DeleteAccount, SensitiveAction::LockAccount] {
                assert_eq!(
                    run(ctx, action).err(),
                    Some(SensitiveActionDenial::AccountRestricted),
                    "{trust:?} {action:?}"
                );
            }
            assert_eq!(
                run(ctx, SensitiveAction::CancelEmailChange).err(),
                Some(cancel_denial),
                "{trust:?}"
            );
        }
    }

    /// QA độc lập thứ tự denial của trục khởi tạo: hạn chế xét trước
    /// thiếu/hết hạn bằng chứng và trước đích tự trùng; phía không bị
    /// hạn chế rơi đúng lỗi bằng chứng/đích; AddDevice nhắm chính
    /// thiết bị khởi tạo từ thiết bị khác mint ở cổng (aggregate sổ
    /// thiết bị chặn đăng ký lúc chờ, residual trục aggregate).
    #[test]
    fn qa_email_change_wait_denial_order_evidence_and_self_target() {
        let f = fixture();
        let pending =
            |initiator| AccountRestriction::PendingEmailChangeWithoutOldEmail { initiator };
        let mut initiator = context(&f, DeviceTrustState::TrustedPrimary);
        initiator.restriction = pending(RestrictionInitiator::Known(Some(f.device)));
        let mut other = initiator;
        other.device_id = Some(f.other_device);

        // Thiếu bằng chứng: bị hạn chế là AccountRestricted, qua hạn
        // chế mới ReauthenticationRequired.
        for (ctx, action, denial) in [
            (
                initiator,
                SensitiveAction::DeleteAccount,
                SensitiveActionDenial::AccountRestricted,
            ),
            (
                other,
                SensitiveAction::AddPasskey,
                SensitiveActionDenial::AccountRestricted,
            ),
            (
                other,
                SensitiveAction::DeleteAccount,
                SensitiveActionDenial::ReauthenticationRequired,
            ),
            (
                initiator,
                SensitiveAction::CancelEmailChange,
                SensitiveActionDenial::ReauthenticationRequired,
            ),
        ] {
            assert_eq!(
                authorize(ctx, action, None).err(),
                Some(denial),
                "{action:?}"
            );
        }
        let mut unknown = initiator;
        unknown.restriction = pending(RestrictionInitiator::Unknown);
        assert_eq!(
            authorize(unknown, SensitiveAction::LockAccount, None).err(),
            Some(SensitiveActionDenial::AccountRestricted)
        );
        assert_eq!(
            authorize(unknown, SensitiveAction::CancelEmailChange, None).err(),
            Some(SensitiveActionDenial::ReauthenticationRequired)
        );

        // Bằng chứng hết hạn: phía khởi tạo vẫn AccountRestricted,
        // thiết bị khác mới EvidenceOutsideValidityWindow.
        let expired = |ctx: SensitiveActionContext| {
            VerifiedReauthentication::from_server_verification_with_binding(
                f.account,
                ctx.device_id,
                f.operation,
                SensitiveAction::DeleteAccount,
                ReauthenticationMethod::VaultPassword,
                UnixSeconds::new(NOW - 50),
                UnixSeconds::new(NOW - 10),
                SensitiveGrantBinding {
                    param_digest: [1; 32],
                    fence_digest: [2; 32],
                    audience_digest: [3; 32],
                    digest_version: 1,
                },
            )
        };
        assert_eq!(
            authorize(
                initiator,
                SensitiveAction::DeleteAccount,
                Some(expired(initiator)),
            )
            .err(),
            Some(SensitiveActionDenial::AccountRestricted)
        );
        assert_eq!(
            authorize(other, SensitiveAction::DeleteAccount, Some(expired(other))).err(),
            Some(SensitiveActionDenial::EvidenceOutsideValidityWindow)
        );

        // Đích tự trùng: phía khởi tạo bị hạn chế trước
        // InvalidActionTarget; thiết bị khác tự nhắm mới lỗi đích,
        // nhắm thiết bị khởi tạo (Revoke/Add) mint ở cổng.
        let run = |ctx: SensitiveActionContext, action: SensitiveAction| {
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
        };
        for action in [
            SensitiveAction::RevokeDevice {
                target_device: f.device,
            },
            SensitiveAction::AddDevice {
                new_device: f.device,
            },
        ] {
            assert_eq!(
                run(initiator, action).err(),
                Some(SensitiveActionDenial::AccountRestricted),
                "{action:?}"
            );
            assert!(run(other, action).is_ok(), "{action:?}");
        }
        assert_eq!(
            run(
                other,
                SensitiveAction::RevokeDevice {
                    target_device: f.other_device,
                },
            )
            .err(),
            Some(SensitiveActionDenial::InvalidActionTarget)
        );
    }

    /// CTO D6: Restore/Promote chỉ chính máy đích tin cậy (chính
    /// hoặc phụ) + mật khẩu/khóa khôi phục tươi, snapshot/đích bắt
    /// buộc; sai đích InvalidActionTarget, sinh trắc/OTP/passkey/
    /// máy lạ/thu hồi/Unknown chối, AccountWideBlocked chờ email
    /// vẫn chặn mọi presenter. RevokeDevice mint thêm khóa khôi
    /// phục trên thiết bị tin cậy bất kỳ; Cancel/Lock không nới.
    #[test]
    fn cto_d6_restore_promote_destination_and_revoke_recovery_matrix() {
        let f = fixture();
        let snapshot = id(22, VaultSnapshotId::from_uuid);
        for action in [
            SensitiveAction::RestoreBackup {
                snapshot,
                destination_device: f.device,
            },
            SensitiveAction::PromoteBackup {
                snapshot,
                destination_device: f.device,
            },
        ] {
            for trust in [
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedSecondary,
            ] {
                let ctx = context(&f, trust);
                for method in [
                    ReauthenticationMethod::VaultPassword,
                    ReauthenticationMethod::RecoveryKey,
                ] {
                    let grant =
                        authorize(ctx, action, Some(evidence(&f, ctx, action, method))).unwrap();
                    assert_eq!(grant.action(), action);
                    assert_eq!(grant.device_id(), Some(f.device));
                    assert!(grant.obligations().is_empty());
                }
                assert_eq!(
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
                    .err(),
                    Some(SensitiveActionDenial::ReauthenticationMethodNotAllowed)
                );
                assert_eq!(
                    authorize(ctx, action, None).err(),
                    Some(SensitiveActionDenial::ReauthenticationRequired)
                );
                // Sai máy đích: presenter tin cậy khác đích.
                let wrong = match action {
                    SensitiveAction::RestoreBackup { snapshot, .. } => {
                        SensitiveAction::RestoreBackup {
                            snapshot,
                            destination_device: f.third_device,
                        }
                    }
                    SensitiveAction::PromoteBackup { snapshot, .. } => {
                        SensitiveAction::PromoteBackup {
                            snapshot,
                            destination_device: f.third_device,
                        }
                    }
                    _ => unreachable!(),
                };
                assert_eq!(
                    authorize(
                        ctx,
                        wrong,
                        Some(evidence(
                            &f,
                            ctx,
                            wrong,
                            ReauthenticationMethod::VaultPassword
                        ))
                    )
                    .err(),
                    Some(SensitiveActionDenial::InvalidActionTarget)
                );
                // AccountWideBlocked: chờ đổi email chặn mọi presenter.
                let mut restricted = ctx;
                restricted.restriction = AccountRestriction::PendingEmailChangeWithoutOldEmail {
                    initiator: RestrictionInitiator::Known(Some(f.other_device)),
                };
                assert_eq!(
                    authorize(
                        restricted,
                        action,
                        Some(evidence(
                            &f,
                            restricted,
                            action,
                            ReauthenticationMethod::RecoveryKey
                        ))
                    )
                    .err(),
                    Some(SensitiveActionDenial::AccountRestricted)
                );
            }
            // Máy lạ (OTP/passkey) kể cả khai đúng đích, thu hồi, Unknown.
            for (trust, session, expected) in [
                (
                    DeviceTrustState::Untrusted,
                    SessionAuthentication::OtpOnly,
                    SensitiveActionDenial::DeviceNotTrusted,
                ),
                (
                    DeviceTrustState::Untrusted,
                    SessionAuthentication::PasskeyOnly,
                    SensitiveActionDenial::DeviceNotTrusted,
                ),
                (
                    DeviceTrustState::Revoked,
                    SessionAuthentication::TrustedDevice,
                    SensitiveActionDenial::DeviceRevoked,
                ),
                (
                    DeviceTrustState::Unknown,
                    SessionAuthentication::TrustedDevice,
                    SensitiveActionDenial::DeviceTrustUnknown,
                ),
            ] {
                let mut ctx = context(&f, trust);
                ctx.device_id = Some(f.device);
                ctx.session_authentication = session;
                assert_eq!(
                    authorize(
                        ctx,
                        action,
                        Some(evidence(
                            &f,
                            ctx,
                            action,
                            ReauthenticationMethod::RecoveryKey
                        ))
                    )
                    .err(),
                    Some(expected),
                    "{trust:?} {session:?}"
                );
            }
        }
        // RevokeDevice: khóa khôi phục mint trên chính/phụ tin cậy;
        // máy lạ/tự thu hồi chối. Cancel/Lock không nới recovery.
        let revoke = SensitiveAction::RevokeDevice {
            target_device: f.third_device,
        };
        for trust in [
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
        ] {
            let ctx = context(&f, trust);
            for method in [
                ReauthenticationMethod::VaultPassword,
                ReauthenticationMethod::BiometricCurrentSet,
                ReauthenticationMethod::RecoveryKey,
            ] {
                assert!(
                    authorize(ctx, revoke, Some(evidence(&f, ctx, revoke, method))).is_ok(),
                    "{trust:?} {method:?}"
                );
            }
            for action in [
                SensitiveAction::CancelEmailChange,
                SensitiveAction::LockAccount,
            ] {
                assert_eq!(
                    authorize(
                        ctx,
                        action,
                        Some(evidence(
                            &f,
                            ctx,
                            action,
                            ReauthenticationMethod::RecoveryKey
                        ))
                    )
                    .err(),
                    Some(SensitiveActionDenial::ReauthenticationMethodNotAllowed)
                );
            }
        }
        let stranger = context(&f, DeviceTrustState::Untrusted);
        assert_eq!(
            authorize(
                stranger,
                revoke,
                Some(evidence(
                    &f,
                    stranger,
                    revoke,
                    ReauthenticationMethod::RecoveryKey
                ))
            )
            .err(),
            Some(SensitiveActionDenial::DeviceNotTrusted)
        );
        let secondary = context(&f, DeviceTrustState::TrustedSecondary);
        let self_revoke = SensitiveAction::RevokeDevice {
            target_device: f.device,
        };
        assert_eq!(
            authorize(
                secondary,
                self_revoke,
                Some(evidence(
                    &f,
                    secondary,
                    self_revoke,
                    ReauthenticationMethod::RecoveryKey
                ))
            )
            .err(),
            Some(SensitiveActionDenial::InvalidActionTarget)
        );
    }

    /// QA biên cửa sổ bằng chứng và trục khởi tạo hạn chế riêng
    /// cho `RestoreBackup`/`PromoteBackup`: cửa sổ đúng trần chứa
    /// `now` ở đầu/cuối-1 qua, đúng `valid_until` và bằng chứng
    /// tương lai bị chối, dài trần+1 bị chối độ dài trước; lớp
    /// `AccountWideBlocked` chặn mọi trục khởi tạo (chính presenter,
    /// máy khác, khóa khôi phục máy lạ, `Unknown`) và hạn chế
    /// `Unknown` fail-closed, cả hai loại khóa.
    #[test]
    fn qa_restore_promote_window_restriction_initiator_boundaries() {
        let f = fixture();
        let snapshot = id(22, VaultSnapshotId::from_uuid);
        let ctx = context(&f, DeviceTrustState::TrustedSecondary);
        for action in [
            SensitiveAction::RestoreBackup {
                snapshot,
                destination_device: f.device,
            },
            SensitiveAction::PromoteBackup {
                snapshot,
                destination_device: f.device,
            },
        ] {
            for method in [
                ReauthenticationMethod::VaultPassword,
                ReauthenticationMethod::RecoveryKey,
            ] {
                for (observed, valid_until, now, expected) in [
                    (NOW, NOW + CAP, NOW, Ok(())),
                    (NOW, NOW + CAP, NOW + CAP - 1, Ok(())),
                    (
                        NOW,
                        NOW + CAP,
                        NOW + CAP,
                        Err(SensitiveActionDenial::EvidenceOutsideValidityWindow),
                    ),
                    (
                        NOW + 1,
                        NOW + 1 + CAP,
                        NOW,
                        Err(SensitiveActionDenial::EvidenceOutsideValidityWindow),
                    ),
                    (
                        NOW - 1,
                        NOW + CAP,
                        NOW,
                        Err(SensitiveActionDenial::EvidenceWindowTooLong),
                    ),
                    (
                        NOW,
                        NOW,
                        NOW,
                        Err(SensitiveActionDenial::EvidenceOutsideValidityWindow),
                    ),
                ] {
                    let evidence = VerifiedReauthentication::from_server_verification_with_binding(
                        f.account,
                        ctx.device_id,
                        f.operation,
                        action,
                        method,
                        UnixSeconds::new(observed),
                        UnixSeconds::new(valid_until),
                        crate::sensitive_action::SensitiveGrantBinding {
                            param_digest: [1; 32],
                            fence_digest: [2; 32],
                            audience_digest: [3; 32],
                            digest_version: 1,
                        },
                    );
                    let result = authorize_sensitive_action(
                        ctx,
                        action,
                        Some(evidence),
                        SensitiveActionPolicy {
                            max_reauthentication_window_secs: CAP,
                        },
                        UnixSeconds::new(now),
                    )
                    .map(|grant| {
                        assert_eq!(grant.action(), action);
                        assert_eq!(grant.method(), method);
                        assert!(grant.obligations().is_empty());
                    });
                    assert_eq!(
                        result, expected,
                        "{method:?} observed={observed} valid_until={valid_until} now={now}"
                    );
                }
                for (restriction, expected) in [
                    (
                        AccountRestriction::PendingEmailChangeWithoutOldEmail {
                            initiator: RestrictionInitiator::Known(Some(f.device)),
                        },
                        SensitiveActionDenial::AccountRestricted,
                    ),
                    (
                        AccountRestriction::PendingEmailChangeWithoutOldEmail {
                            initiator: RestrictionInitiator::Known(Some(f.other_device)),
                        },
                        SensitiveActionDenial::AccountRestricted,
                    ),
                    (
                        AccountRestriction::PendingEmailChangeWithoutOldEmail {
                            initiator: RestrictionInitiator::Known(None),
                        },
                        SensitiveActionDenial::AccountRestricted,
                    ),
                    (
                        AccountRestriction::PendingEmailChangeWithoutOldEmail {
                            initiator: RestrictionInitiator::Unknown,
                        },
                        SensitiveActionDenial::AccountRestricted,
                    ),
                    (
                        AccountRestriction::Unknown,
                        SensitiveActionDenial::RestrictionUnknown,
                    ),
                ] {
                    let mut restricted = ctx;
                    restricted.restriction = restriction;
                    assert_eq!(
                        authorize(
                            restricted,
                            action,
                            Some(evidence(&f, restricted, action, method))
                        )
                        .err(),
                        Some(expected),
                        "{method:?} restriction={restriction:?}"
                    );
                }
            }
        }
    }
    #[test]
    fn check_restriction_at_consume_initiator_axis_part_a_actions() {
        // Kiểm lại lúc tiêu thụ dùng đúng bảng mint: ba action Part A
        // (RevokeDevice phòng thủ, DisconnectCloud/DisableBackup
        // InitiatorBlocked) chặn đúng phía khởi tạo, qua từ thiết bị
        // khác, initiator Unknown/restriction Unknown fail-closed,
        // khóa thuần chỉ cho RevokeDevice qua.
        let f = fixture();
        let pending =
            |initiator| AccountRestriction::PendingEmailChangeWithoutOldEmail { initiator };
        let locked = |initiator| AccountRestriction::Locked {
            pending_email_change_initiator: initiator,
        };
        let actions = [
            SensitiveAction::RevokeDevice {
                target_device: f.third_device,
            },
            SensitiveAction::DisconnectCloud {
                connection: f.connection,
            },
            SensitiveAction::DisableBackup,
        ];
        for action in actions {
            let revoke = matches!(action, SensitiveAction::RevokeDevice { .. });
            // Không hạn chế: qua mọi presenter.
            assert_eq!(
                check_restriction_at_consume(AccountRestriction::None, action, Some(f.device)),
                Ok(())
            );
            assert_eq!(
                check_restriction_at_consume(AccountRestriction::None, action, None),
                Ok(())
            );
            // Initiator là presenter: chặn; presenter khác: qua.
            assert_eq!(
                check_restriction_at_consume(
                    pending(RestrictionInitiator::Known(Some(f.device))),
                    action,
                    Some(f.device),
                ),
                Err(SensitiveActionDenial::AccountRestricted),
                "{action:?}"
            );
            assert_eq!(
                check_restriction_at_consume(
                    pending(RestrictionInitiator::Known(Some(f.other_device))),
                    action,
                    Some(f.device),
                ),
                Ok(()),
                "{action:?}"
            );
            // Khóa khôi phục máy lạ khởi tạo: presenter None là phía
            // khởi tạo nên chặn, presenter có thiết bị là phía khác
            // nên qua; ngược lại initiator có thiết bị thì presenter
            // None qua trục này (cổng gắn kết/thiết bị sau vẫn xét).
            assert_eq!(
                check_restriction_at_consume(
                    pending(RestrictionInitiator::Known(None)),
                    action,
                    None,
                ),
                Err(SensitiveActionDenial::AccountRestricted),
                "{action:?}"
            );
            assert_eq!(
                check_restriction_at_consume(
                    pending(RestrictionInitiator::Known(None)),
                    action,
                    Some(f.device),
                ),
                Ok(()),
                "{action:?}"
            );
            assert_eq!(
                check_restriction_at_consume(
                    pending(RestrictionInitiator::Known(Some(f.device))),
                    action,
                    None,
                ),
                Ok(()),
                "{action:?}"
            );
            // Initiator Unknown và restriction Unknown: fail-closed.
            assert_eq!(
                check_restriction_at_consume(
                    pending(RestrictionInitiator::Unknown),
                    action,
                    Some(f.device),
                ),
                Err(SensitiveActionDenial::AccountRestricted),
                "{action:?}"
            );
            assert_eq!(
                check_restriction_at_consume(AccountRestriction::Unknown, action, Some(f.device)),
                Err(SensitiveActionDenial::RestrictionUnknown),
                "{action:?}"
            );
            // Khóa kèm trục chờ: RevokeDevice phòng thủ chặn phía
            // khởi tạo, qua từ thiết bị khác; Disconnect/Disable bị
            // trục khóa chặn mọi presenter. Khóa thuần tương tự.
            assert_eq!(
                check_restriction_at_consume(
                    locked(Some(RestrictionInitiator::Known(Some(f.device)))),
                    action,
                    Some(f.device),
                ),
                Err(SensitiveActionDenial::AccountRestricted),
                "{action:?}"
            );
            assert_eq!(
                check_restriction_at_consume(
                    locked(Some(RestrictionInitiator::Known(Some(f.other_device)))),
                    action,
                    Some(f.device),
                ),
                if revoke {
                    Ok(())
                } else {
                    Err(SensitiveActionDenial::AccountRestricted)
                },
                "{action:?}"
            );
            assert_eq!(
                check_restriction_at_consume(locked(None), action, Some(f.device)),
                if revoke {
                    Ok(())
                } else {
                    Err(SensitiveActionDenial::AccountRestricted)
                },
                "{action:?}"
            );
        }
    }

    #[test]
    fn check_restriction_at_consume_locked_unknown_and_none_presenter_qa() {
        // QA Part A bổ sung: trục khóa kèm initiator Unknown/
        // Known(None) và presenter None — các tổ hợp test trục
        // khởi tạo chưa phủ. Khóa thuần presenter None vẫn chỉ
        // RevokeDevice qua; initiator Unknown chặn mọi presenter.
        let f = fixture();
        let pending =
            |initiator| AccountRestriction::PendingEmailChangeWithoutOldEmail { initiator };
        let locked = |initiator| AccountRestriction::Locked {
            pending_email_change_initiator: initiator,
        };
        let actions = [
            SensitiveAction::RevokeDevice {
                target_device: f.third_device,
            },
            SensitiveAction::DisconnectCloud {
                connection: f.connection,
            },
            SensitiveAction::DisableBackup,
        ];
        for action in actions {
            let revoke = matches!(action, SensitiveAction::RevokeDevice { .. });
            for presenter in [Some(f.device), None] {
                assert_eq!(
                    check_restriction_at_consume(
                        locked(Some(RestrictionInitiator::Unknown)),
                        action,
                        presenter,
                    ),
                    Err(SensitiveActionDenial::AccountRestricted),
                    "{action:?} {presenter:?}"
                );
            }
            // Khóa kèm chờ do khóa khôi phục máy lạ khởi tạo:
            // presenter None là phía khởi tạo; presenter có thiết
            // bị chỉ qua ở RevokeDevice phòng thủ, hai action còn
            // lại bị trục khóa chặn.
            assert_eq!(
                check_restriction_at_consume(
                    locked(Some(RestrictionInitiator::Known(None))),
                    action,
                    None,
                ),
                Err(SensitiveActionDenial::AccountRestricted),
                "{action:?}"
            );
            assert_eq!(
                check_restriction_at_consume(
                    locked(Some(RestrictionInitiator::Known(None))),
                    action,
                    Some(f.device),
                ),
                if revoke {
                    Ok(())
                } else {
                    Err(SensitiveActionDenial::AccountRestricted)
                },
                "{action:?}"
            );
            // Khóa thuần presenter None: không trục chờ nên
            // RevokeDevice qua, hai action còn lại bị trục khóa chặn.
            assert_eq!(
                check_restriction_at_consume(locked(None), action, None),
                if revoke {
                    Ok(())
                } else {
                    Err(SensitiveActionDenial::AccountRestricted)
                },
                "{action:?}"
            );
            // Initiator/restriction Unknown presenter None fail-closed.
            assert_eq!(
                check_restriction_at_consume(pending(RestrictionInitiator::Unknown), action, None,),
                Err(SensitiveActionDenial::AccountRestricted),
                "{action:?}"
            );
            assert_eq!(
                check_restriction_at_consume(AccountRestriction::Unknown, action, None),
                Err(SensitiveActionDenial::RestrictionUnknown),
                "{action:?}"
            );
        }
    }

    #[test]
    fn restriction_action_mapping_exhaustive_part_b() {
        // Ánh xạ kind -> action Part B exhaustive: đúng các kind phá
        // hoại/cấu hình là Some (InitiatorBlocked), kind phòng
        // thủ/khôi phục là None qua ánh xạ kind thuần (khôi phục
        // loại thành viên xét riêng như RevokeMember ở lifecycle,
        // ma trận ở test vòng đời; giữ thành viên vẫn inert).
        let f = fixture();
        let lifecycle_cases = [
            (
                SensitiveOperationKind::DeleteSpace,
                Some(SensitiveAction::DeleteSpace { space: f.space }),
            ),
            (SensitiveOperationKind::Recover, None),
            (
                SensitiveOperationKind::TransferOwnership,
                Some(SensitiveAction::TransferOwnership {
                    space: f.space,
                    recipient: f.other_account,
                }),
            ),
            (
                SensitiveOperationKind::BeginTransferCopy,
                Some(SensitiveAction::TransferOwnership {
                    space: f.space,
                    recipient: f.other_account,
                }),
            ),
            (
                SensitiveOperationKind::CommitTransfer,
                Some(SensitiveAction::TransferOwnership {
                    space: f.space,
                    recipient: f.other_account,
                }),
            ),
            (
                SensitiveOperationKind::AccountClosureTransfer,
                Some(SensitiveAction::DeleteAccount),
            ),
            (
                SensitiveOperationKind::CloseAccountDeleteSpace,
                Some(SensitiveAction::DeleteAccount),
            ),
            (
                SensitiveOperationKind::ChangeDeleteMode,
                Some(SensitiveAction::ChangeSpaceConfiguration { space: f.space }),
            ),
            (SensitiveOperationKind::ExtendSpace, None),
            (SensitiveOperationKind::ClearSecurityLock, None),
            (SensitiveOperationKind::ClearCloudLock, None),
            (SensitiveOperationKind::ResolveOverLimit, None),
        ];
        for (kind, expected) in lifecycle_cases {
            assert_eq!(
                lifecycle_restriction_action(kind, f.space, f.other_account),
                expected,
                "{kind:?}"
            );
        }
        let item_cases = [
            (
                ItemSensitiveKind::DeleteItem,
                Some(SensitiveAction::DeleteItem {
                    space: f.space,
                    item: f.item,
                }),
            ),
            (ItemSensitiveKind::WithdrawOwnItemsOnLeave, None),
            (ItemSensitiveKind::RestoreItem, None),
        ];
        for (kind, expected) in item_cases {
            assert_eq!(
                item_restriction_action(kind, f.space, f.item),
                expected,
                "{kind:?}"
            );
        }
        // Placeholder người nhận không đổi verdict: chỉ biến thể
        // action quyết định, mọi trục hạn chế cho cùng kết quả với
        // placeholder khác nhau.
        let restrictions = [
            AccountRestriction::None,
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Known(Some(f.device)),
            },
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Known(Some(f.other_device)),
            },
            AccountRestriction::Locked {
                pending_email_change_initiator: None,
            },
            AccountRestriction::Unknown,
        ];
        for restriction in restrictions {
            let with_placeholder = lifecycle_restriction_action(
                SensitiveOperationKind::TransferOwnership,
                f.space,
                f.account,
            )
            .unwrap();
            let with_other = lifecycle_restriction_action(
                SensitiveOperationKind::TransferOwnership,
                f.other_space,
                f.other_account,
            )
            .unwrap();
            assert_eq!(
                check_restriction_at_consume(restriction, with_placeholder, Some(f.device)),
                check_restriction_at_consume(restriction, with_other, Some(f.device)),
                "{restriction:?}"
            );
        }
    }

    #[test]
    fn grant_session_binding_carried_nil_rejected_debug_redacted() {
        let f = fixture();
        let ctx = context(&f, DeviceTrustState::TrustedPrimary);
        let action = SensitiveAction::DeleteAccount;
        // Đường mint cũ: không bind.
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
        assert!(!grant.is_bound_to_session(
            GrantSessionBinding::from_server_session(Uuid::new_v4()).unwrap()
        ));
        // Nil không thành binding.
        assert_eq!(GrantSessionBinding::from_server_session(Uuid::nil()), None);
        let session = Uuid::new_v4();
        let binding = GrantSessionBinding::from_server_session(session).unwrap();
        assert_eq!(format!("{binding:?}"), "GrantSessionBinding(..)");
        assert!(!format!("{binding:?}").contains(&session.to_string()));
        let evidence = VerifiedReauthentication::from_server_verification_with_binding_and_session(
            f.account,
            ctx.device_id,
            f.operation,
            action,
            ReauthenticationMethod::VaultPassword,
            UnixSeconds::new(OBSERVED),
            UnixSeconds::new(VALID_UNTIL),
            SensitiveGrantBinding {
                param_digest: [1; 32],
                fence_digest: [2; 32],
                audience_digest: [3; 32],
                digest_version: 1,
            },
            binding,
        );
        assert!(
            evidence
                .is_bound_to_session(GrantSessionBinding::from_server_session(session).unwrap())
        );
        let grant = authorize(ctx, action, Some(evidence)).unwrap();
        assert!(
            grant.is_bound_to_session(GrantSessionBinding::from_server_session(session).unwrap())
        );
        assert!(!grant.is_bound_to_session(
            GrantSessionBinding::from_server_session(Uuid::new_v4()).unwrap()
        ));
    }
}
