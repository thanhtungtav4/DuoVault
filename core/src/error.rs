//! Kiểu lỗi phẳng của lõi: biến thể tĩnh, không payload dữ liệu người dùng.

use std::fmt;

/// Lỗi cục bộ của lõi. Mã `code()` ổn định cho log/hỗ trợ; đây không phải
/// registry lỗi server của `backend/contracts`, app tự ánh xạ sang thông báo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Error)]
pub enum CoreError {
    VaultLocked,
    InvalidInput,
    InputTooLarge,
    UnsupportedFormatVersion,
    Internal,
}

impl CoreError {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::VaultLocked => "core.vault_locked",
            Self::InvalidInput => "core.invalid_input",
            Self::InputTooLarge => "core.input_too_large",
            Self::UnsupportedFormatVersion => "core.unsupported_format_version",
            Self::Internal => "core.internal",
        }
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for CoreError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn codes_are_unique_and_stable() {
        let all = [
            CoreError::VaultLocked,
            CoreError::InvalidInput,
            CoreError::InputTooLarge,
            CoreError::UnsupportedFormatVersion,
            CoreError::Internal,
        ];
        let codes: HashSet<_> = all.iter().map(|e| e.code()).collect();
        assert_eq!(codes.len(), all.len());
        assert_eq!(CoreError::VaultLocked.code(), "core.vault_locked");
    }

    #[test]
    fn display_is_static_code_only() {
        assert_eq!(CoreError::Internal.to_string(), "core.internal");
    }

    #[test]
    fn qa_all_codes_and_display_exact() {
        let cases = [
            (CoreError::VaultLocked, "core.vault_locked"),
            (CoreError::InvalidInput, "core.invalid_input"),
            (CoreError::InputTooLarge, "core.input_too_large"),
            (
                CoreError::UnsupportedFormatVersion,
                "core.unsupported_format_version",
            ),
            (CoreError::Internal, "core.internal"),
        ];
        for (err, code) in cases {
            assert_eq!(err.code(), code);
            assert_eq!(err.to_string(), code);
            // Flat, payload-free: Debug is just the variant name.
            assert!(!format!("{err:?}").contains('('));
        }
    }
}
