//! Lõi dùng chung cho iOS và Android, xuất sang Swift/Kotlin bằng `UniFFI` (ADR-0002).
//!
//! Skeleton fail-closed: chưa có mã mật mã, không có đường mở khóa, định
//! dạng tệp và thuật toán chỉ được viết sau khi đặc tả định dạng v1 qua
//! cổng G2 (ADR-0006, `docs/standards/security-rules.md`).
#![warn(clippy::pedantic)]

mod error;
mod limits;
mod session;

pub use error::CoreError;
pub use limits::{
    MAX_SKELETON_FFI_INPUT_BYTES, ensure_format_version_supported, validate_input_len,
};
pub use session::{CoreSession, VaultLockState};

uniffi::setup_scaffolding!();

/// Phiên bản định dạng trên đĩa. `0` nghĩa là chưa có định dạng nào được chốt.
pub const FORMAT_VERSION: u16 = 0;

/// Phiên bản của thư viện lõi, để app hiển thị và gửi kèm báo lỗi.
#[uniffi::export]
#[must_use]
pub fn core_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// Phiên bản định dạng mà lõi này đọc/ghi được.
#[uniffi::export]
#[must_use]
pub fn format_version() -> u16 {
    FORMAT_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_package_version() {
        assert_eq!(core_version(), env!("CARGO_PKG_VERSION"));
        assert!(!core_version().is_empty());
    }

    #[test]
    fn no_format_is_frozen_yet() {
        assert_eq!(format_version(), 0);
    }

    #[test]
    fn qa_format_version_const_matches_export() {
        assert_eq!(FORMAT_VERSION, format_version());
        assert_eq!(FORMAT_VERSION, 0);
    }
}
