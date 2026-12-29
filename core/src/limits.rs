//! Giới hạn đầu vào khung FFI và kiểm phiên bản định dạng.

use crate::error::CoreError;

/// Trần an toàn FFI của khung skeleton. Không phải kích thước khúc (G3),
/// giới hạn tệp hay định dạng (G2); API tệp thật phải streaming theo khúc
/// và hằng này phải bị thay/xóa khi API thật tới.
pub const MAX_SKELETON_FFI_INPUT_BYTES: u32 = 1_048_576;

/// Kiểm con số độ dài khai báo, thuần advisory: không enforce dữ liệu thật.
/// API nhận byte tương lai phải tự kiểm `slice.len()` bên trong core trước
/// khi chép/cấp phát, kèm trần tổng theo phiên, không tin app gọi hàm này.
///
/// # Errors
/// `InputTooLarge` khi `len` vượt trần khung.
#[uniffi::export]
pub fn validate_input_len(len: u64) -> Result<(), CoreError> {
    if len > u64::from(MAX_SKELETON_FFI_INPUT_BYTES) {
        Err(CoreError::InputTooLarge)
    } else {
        Ok(())
    }
}

/// Trước G2 mọi phiên bản đều bị từ chối, kể cả `0` (chưa có định dạng).
///
/// # Errors
/// Luôn `UnsupportedFormatVersion` trước G2.
#[uniffi::export]
pub fn ensure_format_version_supported(version: u16) -> Result<(), CoreError> {
    let _ = version;
    Err(CoreError::UnsupportedFormatVersion)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_len_boundaries() {
        let cap = u64::from(MAX_SKELETON_FFI_INPUT_BYTES);
        assert_eq!(validate_input_len(0), Ok(()));
        assert_eq!(validate_input_len(cap - 1), Ok(()));
        assert_eq!(validate_input_len(cap), Ok(()));
        assert_eq!(validate_input_len(cap + 1), Err(CoreError::InputTooLarge));
        assert_eq!(validate_input_len(u64::MAX), Err(CoreError::InputTooLarge));
    }

    #[test]
    fn every_format_version_rejected_before_g2() {
        for v in [0, 1, u16::MAX] {
            assert_eq!(
                ensure_format_version_supported(v),
                Err(CoreError::UnsupportedFormatVersion)
            );
        }
    }

    #[test]
    fn seeded_declared_lengths_match_the_exact_cap() {
        let cap = u64::from(MAX_SKELETON_FFI_INPUT_BYTES);
        for seed in [0_u64, cap - 1, cap, cap + 1, u64::MAX] {
            for bit in 0..64 {
                let value = seed ^ (1_u64 << bit);
                assert_eq!(
                    validate_input_len(value),
                    if value <= cap {
                        Ok(())
                    } else {
                        Err(CoreError::InputTooLarge)
                    }
                );
            }
        }
    }

    #[test]
    fn qa_cap_value_pinned() {
        assert_eq!(MAX_SKELETON_FFI_INPUT_BYTES, 1_048_576);
    }

    #[test]
    fn qa_every_u16_format_version_rejected() {
        for v in 0..=u16::MAX {
            assert_eq!(
                ensure_format_version_supported(v),
                Err(CoreError::UnsupportedFormatVersion),
                "version {v}"
            );
        }
    }
}
