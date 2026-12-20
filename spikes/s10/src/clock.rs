//! Đồng hồ giả xác định + phân loại lệch đồng hồ máy khách.
//!
//! Giờ **server** quyết định mọi thời hạn (CTO O8): harness chỉ truyền
//! `now` giờ server vào domain; đồng hồ máy khách không bao giờ được
//! truyền vào lease/vé. Dung sai chỉ để hiển thị/cảnh báo — phân loại ở
//! đây không cấp, không kéo dài và không khóa quyền xem nào.

use duovault_domain::invite::UnixSeconds;

/// Đồng hồ server giả: chỉ tiến khi kịch bản gọi [`FakeClock::advance_to`]
/// / [`FakeClock::advance_by`], không đọc đồng hồ hệ thống.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FakeClock {
    now: UnixSeconds,
}

impl FakeClock {
    #[must_use]
    pub const fn new(start: UnixSeconds) -> Self {
        Self { now: start }
    }

    #[must_use]
    pub const fn now(self) -> UnixSeconds {
        self.now
    }

    /// Tiến tới mốc tuyệt đối. Lùi đồng hồ là lỗi kịch bản (domain tự
    /// fail-closed với rollback ở từng aggregate; harness không mô phỏng
    /// server lùi giờ ngoài các ca âm tường minh).
    ///
    /// # Panics
    ///
    /// Panic khi `target` sớm hơn mốc hiện tại — kịch bản sai, không phải
    /// hành vi sản phẩm.
    pub fn advance_to(&mut self, target: UnixSeconds) {
        assert!(
            target >= self.now,
            "đồng hồ giả chỉ tiến: {target:?} < {:?}",
            self.now
        );
        self.now = target;
    }

    /// Tiến thêm `secs` giây (không âm).
    ///
    /// # Panics
    ///
    /// Panic khi `secs` âm hoặc cộng tràn miền thời gian.
    pub fn advance_by(&mut self, secs: i64) {
        assert!(secs >= 0, "đồng hồ giả chỉ tiến: {secs}");
        let next = self
            .now
            .get()
            .checked_add(secs)
            .expect("cộng thời gian giả tràn miền");
        self.now = UnixSeconds::new(next);
    }
}

/// Kết quả phân loại lệch đồng hồ máy khách so với giờ server, chỉ cho
/// hiển thị/cảnh báo (CTO O8). Cả hai biến thể đều **không** đổi hạn nào:
/// server vẫn xét theo giờ server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockSkewAssessment {
    /// `|client - server| <= tolerance`: hiển thị bình thường, không
    /// cảnh báo, không khóa nhầm.
    WithinTolerance {
        /// Lệch có dấu `client_now - server_now` (giây).
        skew_secs: i64,
    },
    /// Ngoài dung sai: gắn cờ/cảnh báo rõ cho người dùng; hạn vẫn theo
    /// giờ server (không kéo dài, không tự khóa chỉ vì đồng hồ máy).
    Flagged {
        /// Lệch có dấu `client_now - server_now` (giây).
        skew_secs: i64,
    },
}

impl ClockSkewAssessment {
    #[must_use]
    pub const fn skew_secs(self) -> i64 {
        match self {
            Self::WithinTolerance { skew_secs } | Self::Flagged { skew_secs } => skew_secs,
        }
    }

    #[must_use]
    pub const fn is_flagged(self) -> bool {
        matches!(self, Self::Flagged { .. })
    }
}

/// Phân loại lệch đồng hồ. `tolerance_secs` là đầu vào kịch bản, mặc
/// định trùng hằng CTO `CLOCK_SKEW_TOLERANCE_SECS` (±2 phút) trong
/// `cto_policy.rs`.
///
/// # Panics
///
/// Panic khi `tolerance_secs` âm hoặc hiệu đồng hồ tràn miền — đầu vào
/// kịch bản sai.
#[must_use]
pub fn assess_clock_skew(
    server_now: UnixSeconds,
    client_now: UnixSeconds,
    tolerance_secs: i64,
) -> ClockSkewAssessment {
    assert!(tolerance_secs >= 0, "dung sai âm: {tolerance_secs}");
    let skew_secs = client_now
        .get()
        .checked_sub(server_now.get())
        .expect("hiệu đồng hồ giả tràn miền");
    if skew_secs.unsigned_abs() <= tolerance_secs.unsigned_abs() {
        ClockSkewAssessment::WithinTolerance { skew_secs }
    } else {
        ClockSkewAssessment::Flagged { skew_secs }
    }
}
