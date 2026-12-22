//! Định danh có kiểu: không truyền `Uuid` hay `String` trần giữa các module.
//!
//! Định danh **không** có `Default`: sinh ID ngẫu nhiên phải là hành động
//! tường minh ([`AccountId::new`] và các hàm tương tự) để một ID bị quên
//! khởi tạo không âm thầm trở thành một danh tính mới không ai kiểm soát.
//!
//! ```compile_fail
//! use duovault_domain::ids::AccountId;
//! let _id = AccountId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::EmailIdentityId;
//! let _id = EmailIdentityId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::EmailChangeId;
//! let _id = EmailChangeId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::EmailChangeOperationId;
//! let _id = EmailChangeOperationId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::DeviceOperationId;
//! let _id = DeviceOperationId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::PendingDeviceEnrollmentId;
//! let _id = PendingDeviceEnrollmentId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::VaultSnapshotId;
//! let _id = VaultSnapshotId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::MembershipOperationId;
//! let _id = MembershipOperationId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::WatermarkAliasId;
//! let _id = WatermarkAliasId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::CloudConnectionOperationId;
//! let _id = CloudConnectionOperationId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::ProviderAccountRefId;
//! let _id = ProviderAccountRefId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::OAuthScopeBindingId;
//! let _id = OAuthScopeBindingId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::AccountClosureId;
//! let _id = AccountClosureId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::AccountClosureOperationId;
//! let _id = AccountClosureOperationId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::VaultBackupOperationId;
//! let _id = VaultBackupOperationId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::BackupDestinationId;
//! let _id = BackupDestinationId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::VaultTransferId;
//! let _id = VaultTransferId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::VaultTransferOperationId;
//! let _id = VaultTransferOperationId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::SpaceCloudMigrationId;
//! let _id = SpaceCloudMigrationId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::SpaceCloudMigrationOperationId;
//! let _id = SpaceCloudMigrationOperationId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::SpaceAuditOperationId;
//! let _id = SpaceAuditOperationId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::SpaceCreationOperationId;
//! let _id = SpaceCreationOperationId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::AccountCreationOperationId;
//! let _id = AccountCreationOperationId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::AccountAuditOperationId;
//! let _id = AccountAuditOperationId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::PasskeyId;
//! let _id = PasskeyId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::NotificationDeliveryId;
//! let _id = NotificationDeliveryId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::NotificationOperationId;
//! let _id = NotificationOperationId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::NotificationClaimId;
//! let _id = NotificationClaimId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::QuotaOperationId;
//! let _id = QuotaOperationId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::DeviceDirectiveId;
//! let _id = DeviceDirectiveId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::TicketId;
//! let _id = TicketId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::TicketOperationId;
//! let _id = TicketOperationId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::RecoveryKeyAttemptId;
//! let _id = RecoveryKeyAttemptId::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::ids::RecoveryKeyRotationOperationId;
//! let _id = RecoveryKeyRotationOperationId::default();
//! ```

use std::fmt;

use uuid::Uuid;

macro_rules! id_types {
    ($($(#[$meta:meta])* $name:ident),+ $(,)?) => {$(
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(Uuid);

        impl $name {
            /// Sinh định danh ngẫu nhiên mới. Đây là đường duy nhất tạo ID
            /// mới; cố ý không có `Default` sinh ID ngầm.
            #[must_use]
            #[allow(clippy::new_without_default)]
            pub fn new() -> Self {
                Self(Uuid::new_v4())
            }

            /// Bọc một UUID đã có (ví dụ đọc từ CSDL). UUID nil bị từ chối
            /// (`None`): nil thường là giá trị rỗng/chưa khởi tạo trong dữ
            /// liệu lưu trữ, không phải một danh tính hợp lệ, và chấp nhận
            /// nó sẽ cho nhiều bản ghi hỏng cùng chia sẻ một định danh.
            #[must_use]
            pub fn from_uuid(id: Uuid) -> Option<Self> {
                (!id.is_nil()).then_some(Self(id))
            }

            #[must_use]
            pub const fn as_uuid(self) -> Uuid {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }
    )+};
}

id_types!(
    /// Tài khoản người dùng.
    AccountId,
    /// Thiết bị đã đăng ký của một tài khoản.
    DeviceId,
    /// Space chia sẻ giữa hai người.
    SpaceId,
    /// Lời mời tham gia space (FR-05). Đây là định danh bản ghi, không phải
    /// mã/link bí mật của lời mời.
    InviteId,
    /// Lease phiên xem của một space (FR-08/FR-09, xem [`crate::lease`]).
    /// Sinh bằng CSPRNG, CSDL ràng buộc duy nhất, không tái dùng trong
    /// chuỗi phiên (lineage). Đây là định danh bản ghi lease, không phải
    /// token/vé truy cập: bản thân định danh này không cấp quyền gì.
    LeaseId,
    /// Phiên xem mà một chuỗi lease nối tiếp nhau thuộc về (FR-08/FR-09):
    /// làm mới lease giữ nguyên `SessionId`, chỉ đổi [`LeaseId`]. Sinh bằng
    /// CSPRNG và không bao giờ tái dùng cho phiên xem mới; phê duyệt của
    /// chủ và xác thực vào phiên gắn chặt với định danh này. Không phải
    /// token phiên đăng nhập và tự nó không cấp quyền gì.
    SessionId,
    /// Phê duyệt của chủ cho một phiên xem ở chế độ Cùng online
    /// (FR-08, xem [`crate::lease::OwnerApprovalEvidence`]). Tiêu hao
    /// nguyên tử khi cấp lease cho đúng phiên đó; đây là định danh bản ghi
    /// phê duyệt phía server, không phải bí mật và tự nó không cấp quyền
    /// gì.
    OwnerApprovalId,
    /// Một lần thử tham gia bằng lời mời (FR-05): khóa idempotency của thao
    /// tác tham gia. Cùng tài khoản thử lại **cùng** attempt thì nhận lại
    /// kết cục đã ghi; attempt khác sau khi lời mời đã tiêu hao bị từ chối
    /// như một lần dùng thứ hai (xem [`crate::invite`]).
    JoinAttemptId,
    /// Một lần chuyển chủ space (FR-15, xem [`crate::lifecycle`]). Định
    /// danh bản ghi chuyển chủ, không phải token cloud hay bí mật nào và
    /// tự nó không cấp quyền gì.
    TransferId,
    /// Khóa idempotency của một thao tác vòng đời space (FR-14/FR-15, xem
    /// [`crate::lifecycle`]): thử lại ngay sau thao tác cuối với cùng
    /// định danh + tham số nhận lại kết cục đã ghi, khác tham số là xung
    /// đột; tầng gọi khử trùng lặp định danh vĩnh viễn (A-B-A) ở sổ
    /// [`crate::space_operation_ledger::SpaceOperationLedger`] khóa
    /// `(space_id, operation UUID)`. Không phải bí mật và tự nó
    /// không cấp quyền gì.
    LifecycleOperationId,
    /// Một tệp (bản space của ảnh/video) trong space (xem
    /// [`crate::item_deletion`]). Định danh bản ghi tệp, không phải khóa
    /// đối tượng ở provider hay bí mật nào và tự nó không cấp quyền gì.
    ItemId,
    /// Khóa idempotency của một thao tác xóa/khôi phục từng tệp (xem
    /// [`crate::item_deletion`]): thử lại ngay sau thao tác cuối với cùng
    /// định danh + tham số nhận lại kết cục đã ghi, khác tham số là xung
    /// đột; tầng gọi khử trùng lặp định danh vĩnh viễn (A-B-A) ở sổ
    /// [`crate::space_operation_ledger::SpaceOperationLedger`] khóa
    /// `(space_id, operation UUID)`. Không phải bí mật và tự nó
    /// không cấp quyền gì.
    ItemOperationId,
    /// Một lần tải lên một tệp vào space (xem [`crate::upload`]). Định
    /// danh bản ghi đặt chỗ upload, không phải khóa đối tượng ở provider,
    /// vé proxy hay bí mật nào và tự nó không cấp quyền gì; không bao giờ
    /// tái dùng cho lần tải khác, kể cả sau khi đã đóng.
    UploadId,
    /// Khóa idempotency của một thao tác upload (đặt chỗ/commit/hủy/hủy
    /// hệ thống, xem [`crate::upload`]): thử lại commit/hủy/hủy hệ
    /// thống ngay sau thao tác cuối với cùng định danh + loại + chủ thể
    /// + tham số nhận lại kết cục đã ghi, khác bất kỳ yếu tố nào là
    /// xung đột; thử lại đặt chỗ do tầng gọi/CSDL khử trùng lặp (domain
    /// không có `AlreadyApplied` cho đặt chỗ). Định danh của thao tác
    /// đặt chỗ (`reserve_operation_id`) còn là một trường của
    /// [`crate::upload::ExpectedUploadBinding`] lịch sử: hàng chỉ mục
    /// đặt chỗ/sổ quota phải lưu nó độc lập với bản ghi upload để
    /// `rehydrate` đối chiếu, lệch là `SnapshotMismatch`, nên bản ghi
    /// bị sửa trường này không mở đường tái dùng định danh đặt chỗ gốc
    /// cho commit/hủy/hủy hệ thống. Tầng gọi khử trùng lặp định danh
    /// vĩnh viễn (A-B-A) ở sổ
    /// [`crate::space_operation_ledger::SpaceOperationLedger`] khóa
    /// `(space_id, operation UUID)`, gồm cả đặt chỗ. Không phải bí
    /// mật và tự nó không cấp quyền gì.
    UploadOperationId,
    /// Một kết nối lưu trữ (cloud của chủ) mà upload ghi đích tới (xem
    /// [`crate::upload`]). Định danh bản ghi kết nối phía server, không
    /// phải token cloud, khóa đối tượng hay đường dẫn, và tự nó không cấp
    /// quyền gì.
    StorageConnectionId,
    /// Khóa idempotency của một thao tác nhạy cảm §4.4 (xem
    /// [`crate::sensitive_action`]): một định danh cho đúng một thao tác
    /// trên đúng một đích; tầng gọi tiêu hao lần đầu nguyên tử và khử
    /// trùng lặp vĩnh viễn (A-B-A) theo khóa `(account_id, operation
    /// UUID)` cùng giao dịch/CAS với hiệu ứng + audit + outbox. Cùng
    /// một tài khoản, một UUID không tái dùng giữa định danh này,
    /// [`DeviceOperationId`], [`EmailChangeOperationId`],
    /// [`MembershipOperationId`], [`CloudConnectionOperationId`],
    /// [`AccountClosureOperationId`], [`VaultBackupOperationId`] và
    /// [`VaultTransferOperationId`]
    /// cho thao tác khác (cặp UUID trùng
    /// nhau có chủ đích của cùng
    /// một thao tác là một mục sổ duy nhất). Sáu ngoại lệ tiêu hao,
    /// cả sáu chỉ cho thử lại exact còn
    /// là thao tác cuối + fingerprint mọi trục exact trình grant
    /// tươi cùng UUID, nhận kết cục đã ghi không tiêu hao lại/không
    /// sổ-hit xung đột/không hiệu ứng/không sửa sổ: (1) đổi email
    /// (khởi tạo đang chờ đúng `change_id`, khởi tạo qua đường thử
    /// lại riêng, áp dụng qua đường thường, nhận
    /// `AlreadyPending`/`AlreadyApplied`); (2) thu hồi thiết bị
    /// FR-02 còn là thao tác cuối của sổ thiết bị, grant
    /// `RevokeDevice` tươi, nhận `AlreadyApplied`; (3) thu hồi
    /// thành viên FR-06 còn là thao tác cuối của aggregate tư cách
    /// thành viên ([`crate::membership`]), grant `RevokeMember`
    /// tươi cùng UUID, nhận `AlreadyApplied`; (4) ngắt kết nối
    /// cloud FR-11/§4.4 còn là thao tác cuối của aggregate kết nối
    /// cloud ([`crate::cloud_connection`]), grant `DisconnectCloud`
    /// tươi cùng UUID (UUID trùng [`CloudConnectionOperationId`]
    /// của thao tác ngắt), nhận `AlreadyApplied`; (5) tắt sao lưu
    /// két FR-13 còn là thao tác cuối của aggregate sao lưu két
    /// ([`crate::vault_backup`]), grant `DisableBackup` tươi cùng
    /// UUID (UUID trùng [`VaultBackupOperationId`] của thao tác
    /// tắt), nhận `AlreadyApplied`; (6) khởi tạo chuyển két
    /// FR-02a còn là thao tác cuối của aggregate chuyển két
    /// ([`crate::vault_transfer`]), grant `TransferVault` tươi
    /// cùng UUID (UUID trùng [`VaultTransferOperationId`] của thao
    /// tác khởi tạo; grant tiêu thụ lúc khởi tạo, không phải lúc
    /// promote), nhận `AlreadyApplied`. Thử lại promote chuyển máy
    /// chính trực tiếp và thử lại exact xác nhận đóng tài khoản
    /// FR-15/R9 ([`crate::account_closure`]) không trình grant nên
    /// không phải ngoại lệ tiêu hao thứ bảy; grant `DeleteAccount`
    /// cấp tài khoản của lần đóng mới do aggregate đóng tài khoản
    /// tiêu hao. Đăng ký thiết bị, chuyển máy chính từ bản sao lưu, hoàn
    /// tất tham gia, tự rời và rời hệ thống không dùng định danh
    /// này. Khác trục là xung đột, A-B-A bị sổ
    /// chặn trước khi mint, bị từ chối không tiêu hao nhưng bằng
    /// chứng đã trình bị cháy và thử lại tươi cùng UUID được. Không
    /// phải bí mật và tự nó không cấp quyền gì.
    SensitiveOperationId,
    /// Một kết nối cloud của tài khoản mà thao tác ngắt kết nối §4.4
    /// nhắm tới (xem [`crate::sensitive_action`]). Định danh bản ghi kết
    /// nối phía server, không phải token cloud hay khóa đối tượng, không
    /// thay thế [`StorageConnectionId`] của đích upload, và tự nó không
    /// cấp quyền gì.
    CloudConnectionId,
    /// Khóa idempotency của một lần đổi cấu hình space FR-04 (xem
    /// [`crate::space_config`]): thử lại ngay sau thao tác cuối với cùng
    /// định danh + chủ thể + thiết bị + cấu hình đề xuất và
    /// `policy_version` hiện tại bằng kết cục đã ghi nhận lại kết cục
    /// đó, khác bất kỳ yếu tố nào là xung đột; cả hai bằng chứng ủy
    /// quyền vòng đời và xác thực lại §4.4 gắn đúng định danh này +
    /// fingerprint cấu hình đề xuất. Tầng gọi khử trùng lặp định danh
    /// vĩnh viễn (A-B-A) ở sổ
    /// [`crate::space_operation_ledger::SpaceOperationLedger`] khóa
    /// `(space_id, operation UUID)`; genesis cấu hình là mục
    /// sequence 1 của sổ đó. Không phải bí mật và tự nó không cấp
    /// quyền gì.
    SpaceConfigOperationId,
    /// Một danh tính email của tài khoản (FR-02b, xem
    /// [`crate::email_change`]): định danh bản ghi phía server gắn với
    /// một địa chỉ email đã chuẩn hóa ở tầng gọi. Domain chỉ giữ định
    /// danh này, **không** giữ địa chỉ email hay PII nào; bản thân định
    /// danh không chứng minh quyền sở hữu hộp thư và không cấp quyền
    /// gì. Không tái dùng cho địa chỉ khác.
    EmailIdentityId,
    /// Một lần đổi email đang chờ an toàn (FR-02b, xem
    /// [`crate::email_change`]). Định danh bản ghi thay đổi đang chờ,
    /// không phải mã OTP/link xác nhận hay bí mật nào và tự nó không
    /// cấp quyền hủy/hoàn tất; không tái dùng cho lần đổi khác.
    EmailChangeId,
    /// Khóa idempotency của một thao tác vòng đời đổi email FR-02b
    /// (áp dụng ngay/khởi tạo chờ/hủy/hoàn tất, xem
    /// [`crate::email_change`]): thử lại ngay sau thao tác cuối với
    /// cùng định danh + fingerprint nhận lại kết cục đã ghi, khác
    /// fingerprint là xung đột; tầng gọi khử trùng lặp định danh vĩnh
    /// viễn (A-B-A) theo khóa `(account_id, operation UUID)` và tiêu
    /// hao lần đầu nguyên tử cùng giao dịch với hiệu ứng, với ngoại
    /// lệ tiêu hao đổi email cho thử lại exact còn là thao tác cuối
    /// như [`SensitiveOperationId`] (một trong bảy ngoại lệ, bản đầy
    /// đủ ở đó); cùng một tài khoản một UUID không tái dùng giữa
    /// định danh này, [`SensitiveOperationId`],
    /// [`DeviceOperationId`], [`MembershipOperationId`],
    /// [`CloudConnectionOperationId`], [`AccountClosureOperationId`],
    /// [`VaultBackupOperationId`] và [`VaultTransferOperationId`]
    /// cho thao tác khác. UUID của nó
    /// phải trùng UUID của [`SensitiveOperationId`] trên grant §4.4
    /// của thao tác khởi tạo/áp dụng tương ứng (thử lại khởi tạo grant
    /// cờ thử lại `true` từ đường riêng, áp dụng grant thường cờ
    /// `false`). Không phải bí mật và tự nó không cấp quyền gì.
    /// Khi thao tác phát audit, UUID của nó là nguồn entry trong sổ
    /// nhật ký bảo mật cấp tài khoản
    /// ([`crate::account_audit_log::AccountAuditLog`]), không tái dùng
    /// với [`AccountAuditOperationId`] của purge.
    EmailChangeOperationId,
    /// Khóa idempotency của một thao tác sổ thiết bị tin cậy FR-02/
    /// FR-02a (đăng ký/thu hồi/chuyển máy chính, xem
    /// [`crate::device_registry`]): thử lại ngay sau thao tác cuối với
    /// cùng định danh + fingerprint mọi trục nhận lại kết cục đã ghi,
    /// khác fingerprint là xung đột; tầng gọi khử trùng lặp vĩnh viễn
    /// (A-B-A) theo khóa `(account_id, operation UUID)`, và cùng một
    /// tài khoản một UUID không tái dùng giữa định danh này,
    /// [`EmailChangeOperationId`], [`MembershipOperationId`],
    /// [`SensitiveOperationId`], [`CloudConnectionOperationId`],
    /// [`AccountClosureOperationId`], [`VaultBackupOperationId`] và
    /// [`VaultTransferOperationId`]
    /// cho thao tác khác. Với thu hồi,
    /// UUID của nó phải trùng UUID của [`SensitiveOperationId`] trên
    /// grant §4.4 tương ứng (cùng một thao tác, một mục sổ) và tầng
    /// gọi tiêu hao định danh nhạy cảm lần đầu nguyên tử cùng giao
    /// dịch/CAS/audit/outbox; ngoại lệ tiêu hao phía sổ thiết bị
    /// (thứ hai trong bảy ngoại lệ) là thử lại thu hồi exact còn là
    /// thao tác cuối trình grant tươi
    /// cùng UUID nhận `AlreadyApplied` không tiêu hao lại/không hiệu
    /// ứng. Chuyển máy chính trực tiếp không dùng định danh nhạy
    /// cảm ở promote hiệu lực: grant `TransferVault` đã tiêu thụ
    /// lúc khởi tạo chuyển két và grant `PromoteVaultTransfer` lúc
    /// khởi tạo promote ([`crate::vault_transfer`], ngoại lệ thứ
    /// sáu/thứ bảy), promote hiệu lực tiêu hao token hoàn tất mint
    /// tại `effectuate_promotion`; thử lại promote chỉ
    /// trình biên nhận `ExactRetry` tươi, không grant. Đăng ký và
    /// chuyển máy chính từ bản sao lưu không dùng
    /// [`SensitiveOperationId`] (UUID của
    /// chúng vẫn chiếm khóa khử trùng lặp của tài khoản). Bị từ chối
    /// không tiêu hao nhưng bằng chứng đã trình bị cháy. Không phải
    /// bí mật và tự nó không cấp quyền gì.
    /// Khi thao tác phát audit, UUID của nó là nguồn entry trong sổ
    /// nhật ký bảo mật cấp tài khoản
    /// ([`crate::account_audit_log::AccountAuditLog`]), không tái dùng
    /// với [`AccountAuditOperationId`] của purge.
    DeviceOperationId,
    /// Một lần đăng ký thiết bị đang chờ (pending, FR-02, xem
    /// [`crate::device_registry`]): định danh bản ghi pending phía
    /// server, gắn đúng một ứng viên + digest fingerprint/nền tảng
    /// trong TTL 15 phút, tiêu hao một lần khi đăng ký thành công.
    /// Sinh bằng CSPRNG, không tái dùng cho lần pending khác kể cả
    /// sau khi hết hạn/hủy/tiêu hao — tầng gọi khử trùng lặp định
    /// danh này vĩnh viễn theo tài khoản (G1). Không phải khóa
    /// thiết bị, mã ghép cặp hay bí mật nào và tự nó không cấp
    /// quyền gì.
    PendingDeviceEnrollmentId,
    /// Định danh một ảnh chụp két (vault snapshot): ảnh chụp sao
    /// lưu két FR-13 trong [`crate::vault_backup`] (gắn sequence đơn
    /// điệu của aggregate sao lưu) và ảnh chụp két mà lần chuyển
    /// két trực tiếp FR-02a gắn kết (xem [`crate::vault_transfer`]
    /// và token hoàn tất ở [`crate::device_registry`]): khẳng
    /// định ghép cặp/lưu tạm/toàn vẹn nhận két/token cấp cho ảnh
    /// chụp này không trình được cho ảnh chụp khác. Không tái dùng
    /// cho ảnh chụp khác kể cả sau khi bản đã dọn/prune/khôi phục
    /// xong — tầng gọi khử trùng lặp định danh ảnh chụp vĩnh viễn
    /// theo tài khoản, aggregate chặn trùng trong tập theo dõi/thao
    /// tác cuối. Đường thoát trần hạ bounded của sao lưu két (một
    /// `Writing` vượt trần khi mọi entry là `Complete` trên sàn
    /// retention, xem [`crate::vault_backup`]) không nới quy tắc
    /// này: bản thoát vẫn mang định danh chưa từng dùng và vẫn là
    /// `Writing` duy nhất. Quan hệ với manifest/phiên bản két là
    /// điểm G2 chưa chốt; domain chỉ giữ định danh, không giữ
    /// manifest, khóa hay
    /// nội dung két. Không phải bí mật và tự nó không cấp quyền gì.
    VaultSnapshotId,
    /// Khóa idempotency của một thao tác tư cách thành viên space
    /// FR-05/FR-06 (hoàn tất tham gia/thu hồi/tự rời/rời hệ thống,
    /// xem [`crate::membership`]): thử lại ngay sau thao tác cuối
    /// với cùng định danh + fingerprint mọi trục nhận lại kết cục
    /// đã ghi, khác fingerprint là xung đột; tầng gọi khử trùng lặp
    /// định danh vĩnh viễn (A-B-A) theo khóa `(account_id,
    /// operation UUID)` cho thao tác có chủ thể và `(space_id,
    /// operation UUID)` cho rời hệ thống, và cùng một tài khoản một
    /// UUID không tái dùng giữa định danh này,
    /// [`SensitiveOperationId`], [`DeviceOperationId`],
    /// [`EmailChangeOperationId`], [`CloudConnectionOperationId`],
    /// [`AccountClosureOperationId`], [`VaultBackupOperationId`] và
    /// [`VaultTransferOperationId`] cho thao tác khác. Với thu hồi
    /// thành viên, UUID của nó phải trùng UUID của
    /// [`SensitiveOperationId`] trên grant §4.4 `RevokeMember`
    /// tương ứng (cùng một thao tác, một mục sổ) và tầng gọi tiêu
    /// hao định danh nhạy cảm lần đầu nguyên tử cùng giao
    /// dịch/CAS/audit/outbox; ngoại lệ tiêu hao thứ ba là thử lại
    /// thu hồi exact còn là thao tác cuối trình grant tươi cùng
    /// UUID nhận `AlreadyApplied` không tiêu hao lại/không hiệu
    /// ứng. Hoàn tất tham gia, tự rời và rời hệ thống không dùng
    /// [`SensitiveOperationId`] (UUID của chúng vẫn chiếm khóa khử
    /// trùng lặp). Riêng rời hệ thống ghi ở sổ
    /// [`crate::space_operation_ledger::SpaceOperationLedger`] khóa
    /// `(space_id, operation UUID)`, các kind còn lại ở sổ tài
    /// khoản phía chủ thể. Bị từ chối không tiêu hao nhưng bằng
    /// chứng/grant đã trình bị cháy. Không phải bí mật và tự nó
    /// không cấp quyền gì.
    MembershipOperationId,
    /// Bí danh watermark mờ của một lần thành viên tham gia space
    /// (FR-05/FR-10, xem [`crate::membership`]): định danh bản ghi
    /// phía server do tầng gọi sinh bằng CSPRNG, duy nhất toàn lịch
    /// sử space và không tái dùng sau khi thành viên rời/bị thu
    /// hồi. Đây **không** phải mã watermark hiển thị, khóa hay vật
    /// liệu mật mã nào: sinh/hiển thị watermark thuộc FR-10/G2,
    /// domain chỉ giữ bí danh mờ để gán/thu hồi đúng một lần. Tự nó
    /// không cấp quyền gì.
    WatermarkAliasId,
    /// Khóa idempotency của một thao tác kết nối cloud của chủ space
    /// FR-11 (tạo/sức khỏe broker/ngắt §4.4/kết nối lại, xem
    /// [`crate::cloud_connection`]): thử lại ngay sau thao tác cuối
    /// với cùng định danh + fingerprint mọi trục nhận lại kết cục đã
    /// ghi (`AlreadyApplied`, hoặc `NoChange` nếu lần đầu là
    /// `NoChange`), khác fingerprint là xung đột; tầng gọi khử trùng
    /// lặp định danh vĩnh viễn (A-B-A) theo khóa `(account_id,
    /// operation UUID)`, và cùng một tài khoản một UUID không tái
    /// dùng giữa định danh này, [`SensitiveOperationId`],
    /// [`DeviceOperationId`], [`EmailChangeOperationId`],
    /// [`MembershipOperationId`], [`AccountClosureOperationId`],
    /// [`VaultBackupOperationId`] và [`VaultTransferOperationId`]
    /// cho thao tác khác. Với ngắt kết
    /// nối, UUID của nó phải trùng UUID của [`SensitiveOperationId`]
    /// trên grant §4.4 `DisconnectCloud` tương ứng (cùng một thao
    /// tác, một mục sổ) và tầng gọi tiêu hao định danh nhạy cảm lần
    /// đầu nguyên tử cùng giao dịch/CAS/audit/outbox; ngoại lệ tiêu
    /// hao thứ tư là thử lại ngắt exact còn là thao tác cuối trình
    /// grant tươi cùng UUID nhận `AlreadyApplied` không tiêu hao
    /// lại/không hiệu ứng. Tạo/sức khỏe/kết nối lại không dùng
    /// [`SensitiveOperationId`] (UUID của chúng vẫn chiếm khóa khử
    /// trùng lặp). Bị từ chối không tiêu hao định danh nhưng bằng
    /// chứng/khẳng định/grant đã trình bị cháy. Không phải bí mật và
    /// tự nó không cấp quyền gì.
    /// Khi thao tác phát audit, UUID của nó là nguồn entry trong sổ
    /// nhật ký bảo mật cấp tài khoản
    /// ([`crate::account_audit_log::AccountAuditLog`]), không tái dùng
    /// với [`AccountAuditOperationId`] của purge.
    CloudConnectionOperationId,
    /// Tham chiếu mờ phía server tới đúng một tài khoản provider đã
    /// xác minh bởi broker (FR-11, xem [`crate::cloud_connection`]):
    /// định danh bản ghi do server sinh bằng CSPRNG, gắn bất biến
    /// với một kết nối cloud. Domain chỉ giữ định danh này, **không**
    /// giữ email/tên tài khoản provider, token, mã OAuth hay đường
    /// dẫn provider; kết nối lại bằng tài khoản provider khác là
    /// tham chiếu khác và bị aggregate từ chối. Không tái dùng cho
    /// tài khoản provider khác; tự nó không cấp quyền gì.
    ProviderAccountRefId,
    /// Gắn kết mờ phía server của đúng tập phạm vi OAuth đã cấp cho
    /// một kết nối cloud (FR-11, xem [`crate::cloud_connection`]):
    /// định danh bản ghi do server sinh, gắn bất biến với kết nối;
    /// domain không giữ tên/chuỗi phạm vi OAuth hay token. Kết nối
    /// lại với phạm vi khác (kể cả rộng hơn/tương đương, chờ G1) là
    /// gắn kết khác và bị aggregate từ chối toàn bộ. Không tái dùng
    /// cho tập phạm vi khác; tự nó không cấp quyền gì.
    OAuthScopeBindingId,
    /// Một lần đóng tài khoản + tác vụ xóa nền đi kèm (FR-15/R9, xem
    /// [`crate::account_closure`]). Định danh bản ghi phía server, không
    /// phải token cloud, địa chỉ email hay bí mật nào; không tái dùng
    /// cho lần đóng khác (đóng là terminal nên một tài khoản tối đa một
    /// định danh này) và tự nó không cấp quyền gì.
    AccountClosureId,
    /// Khóa idempotency của một thao tác đóng tài khoản/tác vụ xóa nền
    /// FR-15/R9 (xác nhận đóng/quan sát kết cục nghĩa vụ/thu hồi ủy
    /// quyền, xem [`crate::account_closure`]): thử lại ngay sau thao
    /// tác cuối với cùng định danh + fingerprint mọi trục nhận lại kết
    /// cục đã ghi, khác fingerprint là xung đột; tầng gọi khử trùng lặp
    /// vĩnh viễn (A-B-A) theo khóa `(account_id, operation UUID)`, và
    /// cùng một tài khoản một UUID không tái dùng giữa định danh này,
    /// [`SensitiveOperationId`], [`DeviceOperationId`],
    /// [`EmailChangeOperationId`], [`MembershipOperationId`],
    /// [`CloudConnectionOperationId`], [`VaultBackupOperationId`] và
    /// [`VaultTransferOperationId`] cho thao tác khác. Với xác nhận
    /// đóng, UUID của nó phải trùng UUID của [`SensitiveOperationId`]
    /// trên grant §4.4 `DeleteAccount` cấp tài khoản tương ứng (cùng
    /// một thao tác, một mục sổ) và tầng gọi tiêu hao định danh nhạy
    /// cảm lần đầu nguyên tử cùng giao dịch/CAS/audit/outbox; thử lại
    /// exact xác nhận đóng chỉ trình biên nhận `ExactRetry` không grant
    /// nên **không** phải ngoại lệ tiêu hao thứ tám (bảy ngoại lệ ở
    /// [`SensitiveOperationId`]). Quan sát kết cục/thu hồi là đường hệ
    /// thống nội bộ, không dùng [`SensitiveOperationId`] (UUID của
    /// chúng vẫn chiếm khóa khử trùng lặp). Bị từ chối không tiêu hao
    /// định danh nhưng bằng chứng/grant đã trình bị cháy. Không phải bí
    /// mật và tự nó không cấp quyền gì.
    /// Khi thao tác phát audit, UUID của nó là nguồn entry trong sổ
    /// nhật ký bảo mật cấp tài khoản
    /// ([`crate::account_audit_log::AccountAuditLog`]), không tái dùng
    /// với [`AccountAuditOperationId`] của purge.
    AccountClosureOperationId,
    /// Khóa idempotency của một thao tác sao lưu két FR-13 (tạo/cấu
    /// hình/tắt/bắt đầu/hoàn tất/thất bại/hủy/dọn dẹp/khôi phục/quan
    /// sát hết hạn pin — quan sát không hết hạn là `NoChange` không
    /// ghi/không tiêu hao định danh, xem [`crate::vault_backup`]):
    /// thử lại ngay sau thao tác cuối với cùng định danh +
    /// fingerprint mọi trục nhận lại kết
    /// cục đã ghi (`AlreadyApplied`, hoặc `NoChange` nếu lần đầu là
    /// `NoChange`), khác fingerprint là xung đột; tầng gọi khử trùng
    /// lặp vĩnh viễn (A-B-A) theo khóa `(account_id, operation
    /// UUID)`, và cùng một tài khoản một UUID không tái dùng giữa
    /// định danh này, [`SensitiveOperationId`],
    /// [`DeviceOperationId`], [`EmailChangeOperationId`],
    /// [`MembershipOperationId`], [`CloudConnectionOperationId`],
    /// [`AccountClosureOperationId`] và [`VaultTransferOperationId`]
    /// cho thao tác khác. Với tắt sao
    /// lưu, UUID của nó phải trùng UUID của [`SensitiveOperationId`]
    /// trên grant §4.4 `DisableBackup` tương ứng (cùng một thao tác,
    /// một mục sổ) và tầng gọi tiêu hao định danh nhạy cảm lần đầu
    /// nguyên tử cùng giao dịch/CAS/audit/outbox; ngoại lệ tiêu hao
    /// thứ năm là thử lại tắt exact còn là thao tác cuối trình grant
    /// tươi cùng UUID nhận `AlreadyApplied` không tiêu hao lại/không
    /// hiệu ứng. Các thao tác còn lại không dùng
    /// [`SensitiveOperationId`] (UUID của chúng vẫn chiếm khóa khử
    /// trùng lặp). Bị từ chối không tiêu hao định danh nhưng bằng
    /// chứng/khẳng định/grant đã trình bị cháy. Không phải bí mật và
    /// tự nó không cấp quyền gì.
    /// Khi thao tác phát audit, UUID của nó là nguồn entry trong sổ
    /// nhật ký bảo mật cấp tài khoản
    /// ([`crate::account_audit_log::AccountAuditLog`]), không tái dùng
    /// với [`AccountAuditOperationId`] của purge.
    VaultBackupOperationId,
    /// Đích sao lưu két mờ phía server của một tài khoản (FR-13, xem
    /// [`crate::vault_backup`]): định danh bản ghi do server sinh
    /// bằng CSPRNG, bất biến một khi đã có bất kỳ ảnh chụp nào.
    /// Domain chỉ giữ định danh này + loại đích đóng, **không** giữ
    /// email/tên tài khoản provider, token, đường dẫn provider hay
    /// tên tệp. Không tái dùng cho đích khác; tự nó không cấp quyền
    /// gì.
    BackupDestinationId,
    /// Một lần chuyển két trực tiếp giữa hai máy của cùng tài khoản
    /// FR-02a (xem [`crate::vault_transfer`]). Định danh bản ghi
    /// phía server, không phải mã ghép cặp/QR, token/vé relay hay
    /// bí mật nào; không tái dùng cho lần chuyển khác kể cả sau khi
    /// terminal/cleanup xong — tầng gọi khử trùng lặp định danh
    /// chuyển vĩnh viễn theo tài khoản — và tự nó không cấp quyền
    /// gì.
    VaultTransferId,
    /// Khóa idempotency của một thao tác chuyển két FR-02a (khởi
    /// tạo/bắt đầu/tiến trình/lưu tạm/bắt đầu nhận/confirm/khởi tạo
    /// promote/effectuate/complete/hủy/thất bại/vô hiệu/quan sát/
    /// xác nhận dọn — tiến trình bằng
    /// cũ, quan sát chưa hết hạn và lặp xác nhận dọn là `NoChange`
    /// không ghi/không tiêu hao định danh, xem
    /// [`crate::vault_transfer`]): thử lại ngay sau thao tác cuối
    /// với cùng định danh + fingerprint mọi trục nhận lại kết cục
    /// đã ghi (`AlreadyApplied`), khác fingerprint là xung đột;
    /// tầng gọi khử trùng lặp vĩnh viễn (A-B-A) theo khóa
    /// `(account_id, operation UUID)`, và cùng một tài khoản một
    /// UUID không tái dùng giữa định danh này,
    /// [`SensitiveOperationId`], [`DeviceOperationId`],
    /// [`EmailChangeOperationId`], [`MembershipOperationId`],
    /// [`CloudConnectionOperationId`], [`AccountClosureOperationId`]
    /// và [`VaultBackupOperationId`] cho thao tác khác. Với khởi
    /// tạo/khởi tạo promote, UUID của nó phải trùng UUID của
    /// [`SensitiveOperationId`] trên grant §4.4 `TransferVault`/
    /// `PromoteVaultTransfer` tương ứng (cùng một thao tác, một mục
    /// sổ; grant tiêu thụ lúc khởi tạo/khởi tạo promote) và tầng
    /// gọi tiêu hao định danh nhạy cảm lần đầu nguyên tử cùng giao
    /// dịch/CAS/audit/outbox; ngoại lệ tiêu hao thứ sáu/thứ bảy là
    /// thử lại khởi tạo/khởi tạo promote exact còn là thao tác
    /// cuối trình grant tươi cùng UUID nhận `AlreadyApplied`
    /// không tiêu hao lại/không hiệu ứng (thử lại effectuate không
    /// mint token lần hai). Các thao tác còn lại không dùng
    /// [`SensitiveOperationId`] (UUID của chúng vẫn chiếm khóa khử
    /// trùng lặp). Bị từ chối không tiêu hao định danh nhưng bằng
    /// chứng/khẳng định/grant đã trình bị cháy. Không phải bí mật
    /// và tự nó không cấp quyền gì.
    /// Khi thao tác phát audit, UUID của nó là nguồn entry trong sổ
    /// nhật ký bảo mật cấp tài khoản
    /// ([`crate::account_audit_log::AccountAuditLog`]), không tái dùng
    /// với [`AccountAuditOperationId`] của purge.
    VaultTransferOperationId,
    /// Một lần chuyển cloud của space sang cloud cá nhân dự phòng
    /// FR-12 (xem [`crate::space_cloud_migration`]). Định danh bản
    /// ghi phía server, không phải token cloud, khóa đối tượng,
    /// đường dẫn provider hay bí mật nào; sinh mới cho mỗi lần
    /// chuyển, không tái dùng kể cả sau khi lần chuyển terminal/dọn
    /// xong — tầng gọi khử trùng lặp định danh chuyển vĩnh viễn
    /// theo space — và tự nó không cấp quyền gì.
    SpaceCloudMigrationId,
    /// Khóa idempotency của một thao tác chuyển cloud của space
    /// FR-12 (bắt đầu/tiến trình/kiểm chứng/hủy/commit/xác nhận
    /// dọn/quan sát mất ủy quyền/quan sát commit chuyển chủ —
    /// tiến trình bằng cũ và quan sát mất ủy quyền khi đã chờ dọn
    /// là `NoChange` không ghi/không tiêu hao định danh, xem
    /// [`crate::space_cloud_migration`]): thử lại ngay sau thao
    /// tác cuối với cùng định danh + fingerprint mọi trục nhận lại
    /// kết cục đã ghi (`AlreadyApplied`), khác fingerprint là xung
    /// đột; tầng gọi khử trùng lặp định danh vĩnh viễn (A-B-A)
    /// theo khóa `(space_id, operation UUID)` ở sổ
    /// [`crate::space_operation_ledger::SpaceOperationLedger`];
    /// genesis đích cloud là mục sequence 2 của sổ đó. Thao tác này
    /// **không** dùng [`SensitiveOperationId`] và không tiêu hao
    /// định danh nhạy cảm §4.4 nào (xác thực lại cục bộ của lần
    /// chuyển đóng fail-closed chờ Smith, không trình bày như
    /// §4.4). Bị từ chối không tiêu hao định danh nhưng
    /// khẳng định/bằng chứng đã trình bị cháy. Không phải bí mật
    /// và tự nó không cấp quyền gì.
    SpaceCloudMigrationOperationId,
    /// Khóa idempotency của một lần purge sổ nhật ký space §11 theo
    /// retention 90 ngày (xem [`crate::space_audit_log`]): thử lại
    /// exact còn là thao tác cuối với cùng định danh + `now` nhận lại
    /// kết cục đã ghi, khác `now` là xung đột; purge không entry hết
    /// hạn là `NoChange` không ghi/không tiêu hao định danh. Tầng gọi
    /// khử trùng lặp vĩnh viễn (A-B-A) theo khóa purge
    /// `(space_id, UUID)`; khóa append là
    /// `(space_id, source UUID, kind)` (tối đa hai bản ghi kind trên
    /// một UUID nguồn và chỉ cặp hợp lệ) và khóa đóng sổ là
    /// `(space_id, UUID)`. UUID purge không tái dùng UUID nguồn đã
    /// tiêu hao và ngược lại, kể cả UUID của một trong hai entry của
    /// cặp đa-audit; một UUID cũng không tái dùng giữa các loại định
    /// danh thao tác nguồn của entry ([`LifecycleOperationId`],
    /// [`ItemOperationId`], [`UploadOperationId`],
    /// [`SpaceConfigOperationId`],
    /// [`SpaceCloudMigrationOperationId`]) cho thao tác khác. Append/
    /// đóng sổ không dùng định danh này: binding của chúng là chính
    /// định danh thao tác nguồn. Purge ghi ở sổ
    /// [`crate::space_operation_ledger::SpaceOperationLedger`] khóa
    /// `(space_id, operation UUID)`. Không phải bí mật và tự nó
    /// không cấp quyền gì.
    SpaceAuditOperationId,
    /// Khóa idempotency của một lần tạo space FR-04 (xem
    /// [`crate::space_creation`]): tầng gọi khử trùng lặp vĩnh viễn
    /// theo khóa `(owner, operation UUID)` kèm fingerprint mọi trục
    /// ý định tạo, bao cả A-B-A; thử lại exact sau commit nhận space
    /// đã tạo mà không dựng/ghi bundle genesis mới, lệch bất kỳ trục
    /// ý định nào là xung đột generic. UUID của nó phải khác UUID của
    /// [`SpaceCloudMigrationOperationId`] genesis đích cloud và
    /// [`SpaceConfigOperationId`] nguồn audit `SpaceCreated` trong
    /// cùng lần tạo, để không va khóa khử trùng lặp nguồn audit.
    /// Không phải bí mật và tự nó không cấp quyền gì.
    SpaceCreationOperationId,
    /// Khóa idempotency của một lần tạo tài khoản FR-01 (xem
    /// [`crate::account_creation`]): tầng gọi khử trùng lặp vĩnh viễn
    /// theo khóa `operation_id` kèm fingerprint mọi trục ý định
    /// genesis, bao cả A-B-A (tài khoản chưa tồn tại nên khóa không
    /// kèm `account_id`); thử lại exact sau commit nhận tài khoản đã
    /// tạo mà không dựng/ghi bundle genesis mới và không đòi khẳng
    /// định tươi, lệch bất kỳ trục ý định nào là xung đột generic.
    /// UUID của nó phải khác UUID của tài khoản/danh tính
    /// email/thiết bị đầu tiên/thao tác sao lưu genesis trong cùng
    /// lần tạo, và sau genesis không tái dùng trong mọi không gian
    /// định danh thao tác của cùng tài khoản
    /// ([`SensitiveOperationId`], [`DeviceOperationId`],
    /// [`EmailChangeOperationId`], [`MembershipOperationId`],
    /// [`CloudConnectionOperationId`], [`AccountClosureOperationId`],
    /// [`VaultBackupOperationId`], [`VaultTransferOperationId`],
    /// [`SpaceCreationOperationId`] và các định danh thao tác space
    /// khác) cho thao tác khác. Không phải bí mật và tự nó không cấp
    /// quyền gì.
    /// Khi thao tác phát audit, UUID của nó là nguồn entry trong sổ
    /// nhật ký bảo mật cấp tài khoản
    /// ([`crate::account_audit_log::AccountAuditLog`]), không tái dùng
    /// với [`AccountAuditOperationId`] của purge.
    AccountCreationOperationId,
    /// Khóa idempotency của một lần purge sổ nhật ký bảo mật cấp tài
    /// khoản theo retention chính sách (xem
    /// [`crate::account_audit_log`]): thử lại exact còn là thao tác
    /// cuối với cùng định danh + `now` nhận lại kết cục đã ghi, khác
    /// `now` là xung đột; purge không entry hết hạn là `NoChange`
    /// không ghi/không tiêu hao định danh. Tầng gọi khử trùng lặp
    /// vĩnh viễn (A-B-A) theo khóa purge `(account_id, UUID)`; khóa
    /// append là `(account_id, source UUID, kind)`. UUID của nó
    /// không tái dùng trong mọi không gian định danh thao tác của
    /// cùng tài khoản — các định danh nguồn audit genesis/thiết
    /// bị/đổi email/kết nối cloud/sao lưu két/chuyển két/đóng tài
    /// khoản ([`AccountCreationOperationId`], [`DeviceOperationId`],
    /// [`EmailChangeOperationId`], [`CloudConnectionOperationId`],
    /// [`VaultBackupOperationId`], [`VaultTransferOperationId`],
    /// [`AccountClosureOperationId`]) và ngược lại — cho thao tác
    /// khác. Append không dùng định danh này: binding của nó là
    /// chính định danh thao tác nguồn, đích tiêu thụ audit của các
    /// định danh nguồn đó là sổ nhật ký cấp tài khoản. Không phải bí
    /// mật và tự nó không cấp quyền gì.
    AccountAuditOperationId,
    /// Một bản ghi giao thông báo push/email §11 (xem
    /// [`crate::notification_delivery`]): đúng một bộ ba (hiệu ứng
    /// thông báo nguồn, người nhận cụ thể đã chốt lúc sự kiện, kênh
    /// suy từ dạng người nhận). Định danh bản ghi phía server, không
    /// phải địa chỉ email/token push hay bí mật nào; không tái dùng
    /// cho bản ghi giao khác kể cả sau purge tombstone — tầng gọi
    /// giữ chỉ mục duy nhất trên khóa khử trùng lặp enqueue
    /// `(source UUID, kind exact, người nhận exact)` + định danh này
    /// vĩnh viễn. Một UUID không tái dùng giữa định danh này, mọi
    /// biến thể định danh thao tác nguồn của cùng sự kiện,
    /// [`NotificationOperationId`] và [`NotificationClaimId`]. Tự nó
    /// không cấp quyền gửi/đọc gì.
    NotificationDeliveryId,
    /// Khóa idempotency của một thao tác sổ giao thông báo §11
    /// (claim/ghi kết cục/ức chế/quan sát thời gian/purge terminal,
    /// xem [`crate::notification_delivery`]): thử lại ngay sau thao
    /// tác cuối với cùng định danh + fingerprint mọi trục nhận lại
    /// kết cục đã ghi (`AlreadyApplied`, kể cả terminal/tombstone),
    /// khác fingerprint là xung đột; chưa đến hạn là `NoChange`
    /// không tiêu hao định danh. Tầng gọi khử trùng lặp vĩnh viễn
    /// (A-B-A) theo khóa `(delivery_id, operation UUID)`; một UUID
    /// không tái dùng giữa định danh này, định danh thao tác nguồn
    /// của sự kiện, [`NotificationDeliveryId`] và
    /// [`NotificationClaimId`] của cùng bản ghi. Bị từ chối không
    /// tiêu hao định danh nhưng khẳng định đã trình bị cháy. Không
    /// phải bí mật và tự nó không cấp quyền gì.
    NotificationOperationId,
    /// Một lần claim dispatch của sổ giao thông báo §11 (xem
    /// [`crate::notification_delivery`]): gắn đúng một lần thử của
    /// đúng một bản ghi giao, kết cục chỉ ghi được qua claim hiện
    /// hành này; claim hết hạn bị thu hồi tính lần thử đã tiêu hao
    /// và định danh claim cũ không tái dùng cho lần thử/bản ghi
    /// khác. Một UUID không tái dùng giữa định danh này, định danh
    /// thao tác nguồn của sự kiện, [`NotificationDeliveryId`] và
    /// [`NotificationOperationId`] của cùng bản ghi. Đây là định
    /// danh bản ghi claim phía server, không phải token push, vé
    /// truy cập hay bí mật nào và tự nó không cấp quyền gửi gì;
    /// `Debug` của sổ giao không bao giờ lộ nó.
    NotificationClaimId,
    /// Khóa idempotency của một thao tác sổ quota lưu trữ §10 (đặt
    /// chỗ/convert/giải phóng từng mục/giữ-giải phóng bản sao di
    /// chuyển/giải phóng space/chuyển hạch toán/purge/đóng/xóa sổ,
    /// xem [`crate::quota_ledger`]): thử lại exact theo dấu vết mục/
    /// marker hoặc fingerprint thao tác cuối nhận `AlreadyApplied`,
    /// khác trục cùng định danh là xung đột; purge không mục đủ tuổi
    /// là `NoChange` không tiêu hao định danh. Tầng gọi khử trùng lặp
    /// vĩnh viễn (A-B-A) theo khóa `(account_id, operation UUID)` và
    /// khử trùng lặp `item_id`/`migration_id` toàn cục; một UUID
    /// không tái dùng trong mọi không gian định danh thao tác của
    /// cùng tài khoản cho thao tác khác. Bị từ chối không tiêu hao
    /// định danh nhưng khẳng định đã trình bị cháy. Không phải bí mật
    /// và tự nó không cấp quyền gì.
    QuotaOperationId,
    /// Một bản ghi chỉ thị thiết bị bền vững (xem
    /// [`crate::device_directive`]): đúng một bộ ba (hiệu ứng chỉ
    /// thị nguồn, tài khoản đích, thiết bị đích) chốt lúc sự kiện.
    /// Định danh bản ghi phía server, không phải token push, vé
    /// truy cập hay bí mật nào; không tái dùng cho bản ghi chỉ thị
    /// khác kể cả sau purge bản ghi đã ack — tầng gọi giữ khóa duy
    /// nhất `(account_id, directive_id)` vĩnh viễn. Một UUID không
    /// tái dùng giữa định danh này và mọi biến thể định danh thao
    /// tác nguồn của cùng sự kiện, cũng không tái dùng trong mọi
    /// không gian định danh thao tác của cùng tài khoản cho thao
    /// tác khác. Tự nó không cấp quyền gửi/đọc gì và không chứng
    /// minh thiết bị đã thực thi chỉ thị: chỉ ack qua khẳng định
    /// server đã xác minh ở sổ chỉ thị mới là mốc thực thi.
    DeviceDirectiveId,
    /// Một passkey đã đăng ký của tài khoản (đích của thao tác nhạy
    /// cảm `RemovePasskey`, xem [`crate::sensitive_action`]). Định
    /// danh bản ghi phía server, không phải credential ID thô của
    /// nền tảng, khóa công khai, hay bí mật nào; không tái dùng cho
    /// passkey khác kể cả sau khi gỡ. Tự nó không cấp quyền gì và
    /// passkey không bao giờ là xác thực lại cho thao tác nhạy cảm.
    PasskeyId,
    /// Một vé truy cập một lần qua proxy/broker (xem
    /// [`crate::access_ticket`]): định danh bản ghi phía server do
    /// tầng gọi sinh bằng CSPRNG và ràng buộc duy nhất vĩnh viễn ở
    /// CSDL, không tái dùng kể cả sau khi vé terminal/bị purge.
    /// Đây **không** phải bearer token/secret: biết định danh này
    /// không cấp quyền gì, tiêu thụ vé còn đòi proof-of-possession
    /// khóa thiết bị gắn exact mọi trục của vé (cơ chế ký ADR G1/G2,
    /// domain chỉ nhận khẳng định server đã xác minh).
    TicketId,
    /// Khóa idempotency của một thao tác vé truy cập (cấp/tiêu
    /// thụ/hoàn tất/đánh dấu thu hồi, xem [`crate::access_ticket`]):
    /// thử lại exact còn được giữ trong aggregate nhận kết cục đã
    /// ghi, khác fingerprint là xung đột; tầng gọi khử trùng lặp
    /// vĩnh viễn (A-B-A) theo khóa `(account_id, operation UUID)`
    /// ở CSDL vì domain không giữ sổ thao tác riêng và mục vé
    /// terminal bị purge sau hạn. Không phải bearer token/secret
    /// và tự nó không cấp quyền gì.
    TicketOperationId,
    /// Một lần thử trình khóa khôi phục (xem
    /// [`crate::recovery_key_attempts`]): khóa idempotency của đúng
    /// một lần thử trên đúng một tài khoản + phiên bản khóa, dùng
    /// chung mọi mục đích trình khóa. Tầng gọi sinh bằng CSPRNG và
    /// khử trùng lặp vĩnh viễn theo `(account_id, attempt UUID)` ở
    /// CSDL (A-B-A), kể cả sau khi lần thử đã có kết cục/hết TTL/
    /// khóa đã xoay; domain chỉ giữ lần thử đang bay + lần thử cuối
    /// đã ghi. Đây là định danh bản ghi phía server, **không** phải
    /// khóa khôi phục, digest của khóa hay bí mật nào và tự nó
    /// không cấp quyền gì.
    RecoveryKeyAttemptId,
    /// Một thao tác xoay khóa khôi phục sang `version + 1` (xem
    /// [`crate::recovery_key_attempts`]): khóa idempotency/audit của
    /// đúng một lần xoay đã ghi trên đúng một tài khoản, tách rời
    /// [`RecoveryKeyAttemptId`] để audit `KeyRotated` không bao giờ
    /// dùng chung UUID với audit lần thử hết TTL quan sát trong cùng
    /// giao dịch xoay. Tầng gọi sinh bằng CSPRNG, khử trùng lặp vĩnh
    /// viễn theo `(account_id, operation UUID)` ở CSDL (A-B-A) và
    /// không tái dùng cho lần xoay khác hay không gian định danh
    /// thao tác nào khác của cùng tài khoản. Đây là định danh bản
    /// ghi phía server, **không** phải khóa khôi phục, digest của
    /// khóa hay bí mật nào và tự nó không cấp quyền gì.
    RecoveryKeyRotationOperationId,
    /// Một challenge OTP email của một tài khoản (xem
    /// [`crate::otp_passkey_defence`]): định danh bản ghi phía
    /// server do tầng gọi sinh bằng CSPRNG, khử trùng lặp vĩnh
    /// viễn theo `(account_id, challenge UUID)` ở CSDL (A-B-A).
    /// Đây **không** phải mã OTP, thẻ HMAC của mã hay bí mật nào;
    /// biết định danh này không cấp quyền gì, tiêu thụ challenge
    /// còn đòi mã đúng kiểm ở tầng gọi dưới admission một lần.
    OtpChallengeId,
    /// Một lần thử xác minh mã OTP dưới admission của đúng một
    /// challenge (xem [`crate::otp_passkey_defence`]): khóa
    /// idempotency của đúng một lần kiểm mã, tầng gọi sinh bằng
    /// CSPRNG và khử trùng lặp vĩnh viễn theo
    /// `(account_id, attempt UUID)` ở CSDL (A-B-A). Không phải
    /// mã OTP hay bí mật nào và tự nó không cấp quyền gì.
    OtpVerificationAttemptId,
    /// Một episode khóa tài khoản phòng thủ (xem
    /// `account_lock`): định danh bản ghi phía server do
    /// tầng gọi sinh bằng CSPRNG cho đúng một lần khóa, không tái
    /// dùng cho episode khác. Grant `UnlockAccount` gắn exact
    /// định danh này nên grant của episode cũ không mở được
    /// episode mới. Không phải bí mật và tự nó không cấp quyền gì.
    AccountLockId,
    /// Khóa idempotency của một thao tác khóa/mở tài khoản (xem
    /// `account_lock`): một không gian định danh duy nhất
    /// cho khóa, khởi tạo mở, hủy mở và effectuate mở của cùng một
    /// tài khoản; tầng gọi sinh bằng CSPRNG, khử trùng lặp vĩnh
    /// viễn theo `(account_id, operation UUID)` ở CSDL (A-B-A),
    /// không tái dùng chéo không gian định danh thao tác khác của
    /// cùng tài khoản. Đường grant §4.4 (`LockAccount`/
    /// `UnlockAccount`) UUID của nó trùng UUID
    /// [`SensitiveOperationId`] trên grant của cùng thao tác (một
    /// thao tác, một mục sổ phía tầng gọi). UUID của nó là nguồn
    /// entry audit/thông báo khóa tài khoản. Không phải bí mật và
    /// tự nó không cấp quyền gì.
    AccountLockOperationId,
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_ids_are_distinct() {
        assert_ne!(SpaceId::new(), SpaceId::new());
    }

    #[test]
    fn round_trips_uuid() {
        let raw = Uuid::new_v4();
        assert_eq!(AccountId::from_uuid(raw).map(AccountId::as_uuid), Some(raw));
    }

    /// Hợp đồng chung của mọi kiểu định danh, kiểm cho từng kiểu trong danh
    /// sách để thêm kiểu mới mà quên kiểm sẽ lộ ngay khi sửa danh sách này.
    macro_rules! assert_id_contract {
        ($($id:ty),+ $(,)?) => {$(
            assert_eq!(<$id>::from_uuid(Uuid::nil()), None);
            let raw = Uuid::from_u128(u128::MAX);
            assert_eq!(<$id>::from_uuid(raw).map(<$id>::as_uuid), Some(raw));
            assert_eq!(<$id>::from_uuid(raw).unwrap().to_string(), raw.to_string());
            assert!(!<$id>::new().as_uuid().is_nil());
        )+};
    }

    /// Danh sách mọi kiểu định danh dùng chung cho các test hợp đồng
    /// dưới đây: thêm kiểu mới chỉ sửa một chỗ.
    fn assert_every_id_contract() {
        assert_id_contract!(
            AccountId,
            DeviceId,
            SpaceId,
            InviteId,
            LeaseId,
            SessionId,
            OwnerApprovalId,
            JoinAttemptId,
            TransferId,
            LifecycleOperationId,
            ItemId,
            ItemOperationId,
            UploadId,
            UploadOperationId,
            StorageConnectionId,
            SensitiveOperationId,
            CloudConnectionId,
            SpaceConfigOperationId,
            EmailIdentityId,
            EmailChangeId,
            EmailChangeOperationId,
            DeviceOperationId,
            VaultSnapshotId,
            MembershipOperationId,
            WatermarkAliasId,
            CloudConnectionOperationId,
            ProviderAccountRefId,
            OAuthScopeBindingId,
            AccountClosureId,
            AccountClosureOperationId,
            VaultBackupOperationId,
            BackupDestinationId,
            VaultTransferId,
            VaultTransferOperationId,
            SpaceCloudMigrationId,
            SpaceCloudMigrationOperationId,
            SpaceAuditOperationId,
            SpaceCreationOperationId,
            AccountCreationOperationId,
            AccountAuditOperationId,
            NotificationDeliveryId,
            NotificationOperationId,
            NotificationClaimId,
            QuotaOperationId,
            PasskeyId,
            TicketId,
            TicketOperationId,
            RecoveryKeyAttemptId,
            RecoveryKeyRotationOperationId,
            OtpChallengeId,
            OtpVerificationAttemptId,
            AccountLockId,
            AccountLockOperationId
        );
    }

    #[test]
    fn nil_uuid_is_rejected_for_every_id_type() {
        assert_every_id_contract();
    }

    #[test]
    fn qa_every_id_type_round_trips_non_nil_and_new_is_never_nil() {
        assert_every_id_contract();
    }

    #[test]
    fn qa_lifecycle_ids_extreme_uuid_and_distinct_new() {
        // TransferId/LifecycleOperationId (FR-15/FR-14) giữ nguyên UUID
        // biên và sinh mới không trùng/nil qua nhiều lần.
        for raw in [1_u128, 2, u128::MAX - 1, u128::MAX] {
            let uuid = Uuid::from_u128(raw);
            assert_eq!(
                TransferId::from_uuid(uuid).map(TransferId::as_uuid),
                Some(uuid)
            );
            assert_eq!(
                LifecycleOperationId::from_uuid(uuid).map(LifecycleOperationId::as_uuid),
                Some(uuid)
            );
        }
        let mut transfers = std::collections::HashSet::new();
        let mut operations = std::collections::HashSet::new();
        for _ in 0..256 {
            assert!(transfers.insert(TransferId::new()));
            assert!(operations.insert(LifecycleOperationId::new()));
        }
        assert_eq!(TransferId::from_uuid(Uuid::nil()), None);
        assert_eq!(LifecycleOperationId::from_uuid(Uuid::nil()), None);
    }
}
