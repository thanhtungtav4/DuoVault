//! Space: vai trò thành viên và epoch của khóa space (spec §4.3a, §6).

use thiserror::Error;

/// Vai trò trong một space hai người.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    Owner,
    Member,
}

/// Số epoch của khóa space.
///
/// Tạo epoch mới khi thành viên rời, bị xóa, thiết bị bị thu hồi, hoặc khi chủ
/// khôi phục space sau yêu cầu xóa (spec §4.3a, AC-61). Tệp cũ giữ epoch cũ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Epoch(u32);

impl Epoch {
    pub const INITIAL: Self = Self(1);

    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

    /// Epoch kế tiếp.
    ///
    /// # Errors
    ///
    /// [`EpochError::Exhausted`] khi bộ đếm đã ở giá trị lớn nhất.
    pub fn next(self) -> Result<Self, EpochError> {
        self.0.checked_add(1).map(Self).ok_or(EpochError::Exhausted)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum EpochError {
    #[error("space epoch counter exhausted")]
    Exhausted,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epochs_start_at_one_and_increase() {
        let next = Epoch::INITIAL.next().unwrap();
        assert_eq!(next.get(), 2);
        assert!(next > Epoch::INITIAL);
    }

    #[test]
    fn epoch_overflow_is_an_error() {
        assert_eq!(Epoch(u32::MAX).next(), Err(EpochError::Exhausted));
    }
}
