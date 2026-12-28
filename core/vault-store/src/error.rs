use std::io;

use thiserror::Error;

/// Lỗi phẳng, không mang đường dẫn, tên tệp hay ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Error {
    #[error(transparent)]
    Crypto(#[from] duovault_vault_crypto::Error),
    #[error("vault_store.io")]
    Io,
    /// Không đủ chỗ. Chưa có gì thay đổi trong két.
    #[error("vault_store.storage_full")]
    StorageFull,
    /// Một tiến trình khác đang mở két này.
    #[error("vault_store.in_use")]
    InUse,
    #[error("vault_store.no_vault")]
    NoVault,
    #[error("vault_store.already_exists")]
    AlreadyExists,
    #[error("vault_store.not_found")]
    NotFound,
    /// Danh mục hoặc tệp khóa hỏng ở cả hai bản.
    #[error("vault_store.damaged")]
    Damaged,
    /// Chưa có mốc nên không biết danh mục có phải bản mới nhất; chỉ được xem.
    #[error("vault_store.unanchored")]
    Unanchored,
    /// Không rõ lần ghi cuối đã xong chưa. Phải mở lại két để đọc từ đĩa; tới lúc
    /// đó không được nói thành công hay thất bại, và không xóa bản gốc.
    #[error("vault_store.reopen_required")]
    ReopenRequired,
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => Self::StorageFull,
            _ => Self::Io,
        }
    }
}
