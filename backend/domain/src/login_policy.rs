//! Số của **chủ dự án** cho đăng nhập OTP (ADR-0014, Q3 và Q7, 25/12/2026).
//!
//! Tách khỏi [`crate::cto_policy`] vì chưa số nào có trong quyết định CTO; khi
//! CTO doc thêm dòng tương ứng thì chuyển sang đó.

/// Tuổi phiên, tuyệt đối theo giờ server; dùng phiên không kéo dài hạn. Khác
/// [`crate::cto_policy::MAX_SESSION_SECS`], vốn là phiên xem nội dung.
pub const LOGIN_SESSION_LIFETIME_SECS: i64 = 7 * 24 * 60 * 60;

/// Trần phiên chưa thu hồi và chưa hết hạn của một tài khoản.
pub const MAX_ACTIVE_LOGIN_SESSIONS_PER_ACCOUNT: u32 = 5;

/// Trần lần kiểm mã OTP mỗi giờ theo `installation_id`. Máy khách tự chọn giá
/// trị đó nên đây chỉ là lớp phụ; trần theo IP và theo tài khoản mới là chính.
pub const OTP_VERIFICATION_MAX_PER_DEVICE_PER_HOUR: u32 = 20;

/// Trần lần kiểm mã OTP mỗi giờ theo IP nguồn.
pub const OTP_VERIFICATION_MAX_PER_IP_PER_HOUR: u32 = 60;
