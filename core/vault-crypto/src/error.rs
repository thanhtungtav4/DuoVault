//! Lỗi phẳng, không mang dữ liệu người dùng hay vật liệu khóa.

use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Error {
    #[error("vault_crypto.malformed")]
    Malformed,
    #[error("vault_crypto.unsupported_version")]
    UnsupportedVersion,
    #[error("vault_crypto.unsupported_suite")]
    UnsupportedSuite,
    /// Dữ liệu thuộc két/space, tệp, epoch hay mục đích khác với cái đang cần.
    #[error("vault_crypto.context_mismatch")]
    ContextMismatch,
    /// Sai khóa hoặc dữ liệu bị sửa; cố ý không phân biệt hai trường hợp.
    #[error("vault_crypto.authentication_failed")]
    Authentication,
    #[error("vault_crypto.limit_exceeded")]
    LimitExceeded,
    /// Nội dung đưa vào không đúng độ dài đã khai báo.
    #[error("vault_crypto.length_mismatch")]
    LengthMismatch,
    #[error("vault_crypto.weak_parameters")]
    WeakParameters,
    #[error("vault_crypto.io")]
    Io,
    #[error("vault_crypto.random")]
    Random,
    /// Người ký không có quyền tại epoch/policy đó.
    #[error("vault_crypto.unauthorized_signer")]
    UnauthorizedSigner,
    /// Danh mục cũ hơn mốc đã neo.
    #[error("vault_crypto.rolled_back")]
    RolledBack,
    /// Danh mục mâu thuẫn với mốc đã neo ở cùng chuỗi.
    #[error("vault_crypto.forked")]
    Forked,
    /// Thiếu các đầu danh mục nằm giữa mốc đã neo và bản đang xét.
    #[error("vault_crypto.missing_links")]
    MissingLinks,
    /// Lời mời ghép cặp đã quá hạn theo giờ máy này.
    #[error("vault_crypto.expired")]
    Expired,
    /// Còn đối tượng chưa nhận hoặc chưa kiểm.
    #[error("vault_crypto.incomplete")]
    Incomplete,
}
