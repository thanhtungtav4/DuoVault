use std::fmt;

use duovault_vault_crypto::Error as CryptoError;
use duovault_vault_store::Error as StoreError;

/// Lỗi phẳng: không mang đường dẫn, tên ảnh hay ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Error)]
pub enum VaultError {
    /// Két đang khóa, hoặc vừa bị khóa giữa chừng.
    Locked,
    NoVault,
    AlreadyExists,
    WrongPassword,
    /// Mật khẩu rỗng hoặc quá dài, ảnh rỗng hoặc quá lớn, ID sai dạng.
    InvalidInput,
    StorageFull,
    InUse,
    NotFound,
    Damaged,
    /// Danh mục trên đĩa cũ hơn mốc trong Keychain: có người chép lại bản cũ.
    RolledBack,
    /// Mất mốc nên chỉ xem được.
    ReadOnly,
    /// Khóa của thiết bị không còn trong Keychain.
    DeviceKeysMissing,
    /// Không rõ lần ghi cuối đã xong chưa: khóa rồi mở lại để biết.
    ReopenRequired,
    Unavailable,
}

impl VaultError {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Locked => "vault_dev.locked",
            Self::NoVault => "vault_dev.no_vault",
            Self::AlreadyExists => "vault_dev.already_exists",
            Self::WrongPassword => "vault_dev.wrong_password",
            Self::InvalidInput => "vault_dev.invalid_input",
            Self::StorageFull => "vault_dev.storage_full",
            Self::InUse => "vault_dev.in_use",
            Self::NotFound => "vault_dev.not_found",
            Self::Damaged => "vault_dev.damaged",
            Self::RolledBack => "vault_dev.rolled_back",
            Self::ReadOnly => "vault_dev.read_only",
            Self::DeviceKeysMissing => "vault_dev.device_keys_missing",
            Self::ReopenRequired => "vault_dev.reopen_required",
            Self::Unavailable => "vault_dev.unavailable",
        }
    }
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for VaultError {}

impl From<StoreError> for VaultError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Crypto(error) => error.into(),
            StoreError::Io => Self::Unavailable,
            StoreError::StorageFull => Self::StorageFull,
            StoreError::InUse => Self::InUse,
            StoreError::NoVault => Self::NoVault,
            StoreError::AlreadyExists => Self::AlreadyExists,
            StoreError::NotFound => Self::NotFound,
            StoreError::Damaged => Self::Damaged,
            StoreError::Unanchored => Self::ReadOnly,
            StoreError::ReopenRequired => Self::ReopenRequired,
        }
    }
}

impl From<CryptoError> for VaultError {
    fn from(error: CryptoError) -> Self {
        match error {
            CryptoError::Io | CryptoError::Random => Self::Unavailable,
            CryptoError::RolledBack | CryptoError::Forked | CryptoError::MissingLinks => {
                Self::RolledBack
            }
            CryptoError::WeakParameters | CryptoError::LimitExceeded => Self::InvalidInput,
            // Sai mật khẩu được phân biệt ở nơi mở khe, nên tới đây là dữ liệu bị sửa.
            _ => Self::Damaged,
        }
    }
}
