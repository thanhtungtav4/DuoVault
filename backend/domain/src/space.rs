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

    /// Bọc một số epoch đã lưu (ví dụ đọc từ CSDL). `0` bị từ chối
    /// (`None`): epoch bắt đầu từ 1 ([`Epoch::INITIAL`]), nên 0 là giá trị
    /// rỗng/chưa khởi tạo trong dữ liệu lưu trữ, không phải một epoch hợp
    /// lệ, và chấp nhận nó sẽ cho bản ghi hỏng giả làm epoch đầu tiên.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Option<Self> {
        if raw == 0 { None } else { Some(Self(raw)) }
    }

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
    fn from_raw_rejects_zero_and_round_trips_non_zero() {
        assert_eq!(Epoch::from_raw(0), None);
        assert_eq!(Epoch::from_raw(1), Some(Epoch::INITIAL));
        assert_eq!(Epoch::from_raw(u32::MAX).map(Epoch::get), Some(u32::MAX));
    }

    #[test]
    fn epoch_overflow_is_an_error() {
        assert_eq!(Epoch(u32::MAX).next(), Err(EpochError::Exhausted));
    }

    #[test]
    fn qa_epoch_boundaries_max_minus_one_and_ordering() {
        let almost_max = Epoch::from_raw(u32::MAX - 1).unwrap();
        assert_eq!(almost_max.next().unwrap().get(), u32::MAX);
        assert!(Epoch::INITIAL < almost_max);
        assert!(almost_max < Epoch::from_raw(u32::MAX).unwrap());
        assert_eq!(Epoch::from_raw(2).unwrap().next().unwrap().get(), 3);
        assert_eq!(Epoch::INITIAL.get(), 1);
    }
}
