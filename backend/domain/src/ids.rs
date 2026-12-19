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

    #[test]
    fn nil_uuid_is_rejected_for_every_id_type() {
        assert_id_contract!(
            AccountId,
            DeviceId,
            SpaceId,
            InviteId,
            LeaseId,
            SessionId,
            OwnerApprovalId,
            JoinAttemptId
        );
    }

    #[test]
    fn qa_every_id_type_round_trips_non_nil_and_new_is_never_nil() {
        assert_id_contract!(
            AccountId,
            DeviceId,
            SpaceId,
            InviteId,
            LeaseId,
            SessionId,
            OwnerApprovalId,
            JoinAttemptId
        );
    }
}
