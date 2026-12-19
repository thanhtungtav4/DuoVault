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
    /// đột; tầng gọi khử trùng lặp định danh vĩnh viễn (A-B-A). Không
    /// phải bí mật và tự nó không cấp quyền gì.
    LifecycleOperationId,
    /// Một tệp (bản space của ảnh/video) trong space (xem
    /// [`crate::item_deletion`]). Định danh bản ghi tệp, không phải khóa
    /// đối tượng ở provider hay bí mật nào và tự nó không cấp quyền gì.
    ItemId,
    /// Khóa idempotency của một thao tác xóa/khôi phục từng tệp (xem
    /// [`crate::item_deletion`]): thử lại ngay sau thao tác cuối với cùng
    /// định danh + tham số nhận lại kết cục đã ghi, khác tham số là xung
    /// đột; tầng gọi khử trùng lặp định danh vĩnh viễn (A-B-A). Không
    /// phải bí mật và tự nó không cấp quyền gì.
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
    /// vĩnh viễn (A-B-A). Không phải bí mật và tự nó không cấp quyền gì.
    UploadOperationId,
    /// Một kết nối lưu trữ (cloud của chủ) mà upload ghi đích tới (xem
    /// [`crate::upload`]). Định danh bản ghi kết nối phía server, không
    /// phải token cloud, khóa đối tượng hay đường dẫn, và tự nó không cấp
    /// quyền gì.
    StorageConnectionId,
    /// Khóa idempotency của một thao tác nhạy cảm §4.4 (xem
    /// [`crate::sensitive_action`]): một định danh cho đúng một thao tác
    /// trên đúng một đích; tầng gọi tiêu hao lần đầu nguyên tử và khử
    /// trùng lặp vĩnh viễn (A-B-A) cùng giao dịch/CAS với hiệu ứng +
    /// audit + outbox. Ngoại lệ tiêu hao duy nhất: thử lại đổi email
    /// exact cùng UUID + fingerprint mọi trục còn là thao tác cuối
    /// (khởi tạo đang chờ đúng `change_id`) trình grant tươi cùng UUID
    /// — khởi tạo qua đường thử lại riêng, áp dụng qua đường thường —
    /// nhận `AlreadyPending`/`AlreadyApplied` không tiêu hao lại/
    /// không sổ-hit xung đột/không hiệu ứng/không sửa sổ; khác trục là
    /// xung đột, A-B-A bị sổ chặn trước khi mint, bị từ chối không
    /// tiêu hao nhưng bằng chứng đã trình bị cháy và thử lại tươi cùng
    /// UUID được. Không phải bí mật và tự nó không cấp quyền gì.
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
    /// vĩnh viễn (A-B-A). Không phải bí mật và tự nó không cấp quyền gì.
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
    /// viễn (A-B-A) và tiêu hao lần đầu nguyên tử cùng giao dịch với
    /// hiệu ứng, với ngoại lệ tiêu hao duy nhất cho thử lại exact còn
    /// là thao tác cuối như [`SensitiveOperationId`] (bản đầy đủ ở
    /// đó). UUID của nó
    /// phải trùng UUID của [`SensitiveOperationId`] trên grant §4.4
    /// của thao tác khởi tạo/áp dụng tương ứng (thử lại khởi tạo grant
    /// cờ thử lại `true` từ đường riêng, áp dụng grant thường cờ
    /// `false`). Không phải bí mật và tự nó không cấp quyền gì.
    EmailChangeOperationId,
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
            EmailChangeOperationId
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
