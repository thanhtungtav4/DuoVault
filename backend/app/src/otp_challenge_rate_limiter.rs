//! Rate-limit phát hành challenge OTP fake, tiền-xác-thực, đã
//! nối vào [`crate::otp_challenge_issue_endpoint`] fake:
//! endpoint gọi component này đúng một lần trước domain ở
//! mọi lần phát hành thường (kể cả unknown), trừ lệch bundle
//! và exact-retry còn hạn không gọi. Vẫn chưa
//! router/`main`/facade/HTTP/DTO, domain không gọi component
//! này.
//!
//! # Phạm vi hẹp (hợp đồng)
//!
//! - Chỉ gác **phát hành challenge OTP** của endpoint fake:
//!   một admission nguyên tử trên ba trục độc lập — email đích
//!   tối đa
//!   [`OTP_MAX_CHALLENGES_PER_EMAIL_PER_HOUR`]/giờ, thiết bị
//!   trình diện tối đa
//!   [`OTP_MAX_CHALLENGES_PER_DEVICE_PER_HOUR`]/giờ, IP nguồn
//!   tối đa [`OTP_MAX_CHALLENGES_PER_IP_PER_HOUR`]/giờ — cửa sổ
//!   trượt nửa mở `(now - 3_600, now]`
//!   ([`OTP_ISSUE_WINDOW_SECS`], hằng CTO-AUTH-01 ở
//!   `duovault_domain::cto_policy`, không hằng bịa tại đây).
//!   Đúng `oldest + 3_600` mốc cũ nhất hết đếm, qua lại được.
//! - **Không** gác passkey, thiết bị tin cậy, facade login hay
//!   phiên đã xác thực; đường đăng nhập không-OTP không qua
//!   component này. Chạm trần **không phải lockout** tài khoản
//!   và không tạo audit kind mới (component này không audit).
//!   Không trục tài khoản/cooldown gửi lại/attempt trên
//!   challenge: domain sở hữu các trục đó, không nhân bản ở đây.
//! - Khóa trục là digest mờ do server suy ra, ba newtype riêng
//!   ([`OtpChallengeEmailKey`], [`OtpChallengeDeviceKey`],
//!   [`OtpChallengeIpKey`]) không hoán đổi chéo được ở mức kiểu,
//!   trường private, `Debug` che, constructor server-named.
//!   Không lưu email/IP/định danh thiết bị thô ở bất kỳ đâu
//!   trong component. Trung thực: constructor `pub(crate)`
//!   sealed ngoài crate, trong crate vẫn chỉ là kỷ luật
//!   call-site, không phải bằng chứng mật mã — mã trong crate
//!   gọi constructor với digest tự chế thì tự chọn khóa của
//!   mình (suy digest HMAC tương lai trong lib crate này);
//!   thuật toán/khóa suy digest chưa chốt (không khóa crypto
//!   G2 tại đây). Chuẩn hóa trước khi suy digest cũng là kỷ
//!   luật call-site còn residual G1: chuẩn hóa email
//!   (case/whitespace/alias), IP thật sau proxy (chỉ tin header
//!   forwarded từ proxy tin cậy, gộp dạng biểu diễn tương
//!   đương), và định danh thiết bị tiền-xác-thực (chưa chốt cơ
//!   chế; cấm dùng digest hằng số dùng chung cho request thiếu
//!   định danh — sẽ thành trần toàn cục tự DoS).
//! - Một [`OtpChallengeRateLimiter::admit_challenge_issue`] =
//!   ba khóa + `server_now` (giờ server, không giờ client), một
//!   `Mutex` duy nhất cho cả ba trục: prune chỉ ba khóa được
//!   chạm → kiểm cả ba → ghi cả ba hoặc không trục nào. Không
//!   closure/gọi ngoài trong khóa. Poison là fail-closed lỗi
//!   generic. Chỉ admission được cấp mới ghi mốc; bị chối
//!   không ghi (không kéo dài cửa
//!   sổ). Admission tiêu hao ngay khi cấp kể cả domain từ
//!   chối, unknown hay phát hành/gửi mail phía sau thất bại —
//!   không API hoàn/reset, thành công OTP cũng không reset bộ
//!   đếm. Đồng hồ lùi: mốc tương lai
//!   vẫn đếm, chỉ prune mốc `<= now - 3_600`. Arithmetic checked:
//!   tràn là lỗi generic, không panic.
//! - **Không idempotent, cấm retry mù**: gọi lại là admission
//!   mới và đếm thêm. Endpoint chỉ gọi đúng một lần khi sắp
//!   phát hành thường; ngoại lệ retry duy nhất là exact-retry
//!   còn hạn ở endpoint bypass hẳn component này (không gọi),
//!   dedupe/idempotency-key rộng hơn cho retry mạng là
//!   residual G1.
//! - Lỗi duy nhất [`OtpChallengeRateLimitError`], `public_code`
//!   `auth.not_available`, không `source()`, `Debug`/`Display`
//!   che, không phân biệt trục/lý do, không `retry_after`
//!   (không oracle trục nào chạm trần hay khi nào mở lại).
//! - Bounded: mỗi khóa tối đa trần trục mốc; trần số khóa mỗi
//!   trục do server cấu hình tường minh qua
//!   [`OtpChallengeRateLimiterLimits`] (chối 0, không
//!   `Default`). Hot path chỉ prune mốc hết cửa sổ của đúng ba
//!   khóa được chạm (mỗi khóa tối đa trần trục mốc) — call khóa
//!   lạ ở mốc tương lai không xóa quota khóa khác khi đồng hồ
//!   quay lui (ngoại lệ duy nhất: lần quét toàn trục lúc đầy
//!   dưới đây thu hồi khóa hết hạn theo cutoff của chính lần
//!   quét đó, đánh đổi bounded không tránh được), và chi phí
//!   dưới `Mutex` không tuyến tính theo số khóa đang lưu. Khóa
//!   hết hạn chưa được chạm vẫn chiếm chỗ trong trần (chỉ tốn
//!   bộ nhớ bounded, không đổi kết quả
//!   admission) cho tới khi trục đầy trần số khóa **và** call
//!   cần khóa mới trên trục đó: chỉ lúc ấy mới quét toàn trục
//!   đó để thu hồi khóa hết hạn. Mỗi trục giữ watermark cutoff
//!   của lần quét gần nhất; call chối lặp ở cùng cutoff (hay
//!   cutoff thấp hơn) không quét lại, chỉ cutoff cao hơn mới
//!   quét tiếp — ngoại lệ duy nhất là khóa mới ghi mốc
//!   `<= watermark` khi đồng hồ lùi sẽ hủy watermark trục đó
//!   để lần đầy trần sau quét lại đúng ngữ nghĩa. Đầy trần số
//!   khóa sau quét là chối generic fail-closed, **không
//!   evict** (evict là reset quota của kẻ tấn công); đánh đổi
//!   trung thực: xoay khóa ồ ạt lấp trần sẽ chối cả người thật
//!   tới khi mốc cũ hết cửa sổ — giảm thiểu bằng trần khóa đủ
//!   lớn + persistence/chia sẻ đa tiến trình là residual G1,
//!   fake này một tiến trình, restart mất bộ đếm.
//! - Residual CPU/sizing: hot path O(trần trục) mốc mỗi trục
//!   cộng hash, độc lập trần số khóa. Quét toàn trục tốn
//!   O(trần số khóa × trần trục) dưới `Mutex` nhưng chỉ khi
//!   trục đầy và tối đa một lần cho mỗi cutoff tăng dần trên
//!   trục đó; với giờ server thật (không phải giờ client) cutoff
//!   tăng theo giây nên trần thực tế khoảng một lần quét/giây/
//!   trục khi đầy — kẻ tấn công không ép quét nhanh hơn đồng hồ
//!   server. Server phải chọn trần số khóa cân bằng bộ nhớ
//!   (mỗi khóa: digest 32 byte + tối đa trần trục mốc + overhead
//!   hash map) với thời gian giữ `Mutex` của một lần quét và
//!   nguy cơ chối người thật khi trần bị lấp; trần quá lớn đổi
//!   lấy quét dài lúc đầy, trần quá nhỏ đổi lấy chối fail-closed
//!   sớm. Đo/sizing trên tải thật và persistence là residual G1.
//!
//! Tripwire mint `compile_fail` dưới đây: mỗi type một block
//! riêng gọi đúng constructor mint với digest hợp lệ
//! `[0u8; 32]` từ crate ngoài, để chỉ privacy chặn — không
//! gộp mint với clone. Disclaimer blindness: block xanh chỉ
//! chứng minh ngoài crate không mint **trực tiếp** được hôm
//! nay; không chứng minh kỷ luật call-site trong crate,
//! facade tương lai không mint hộ từ ID/digest trần, không
//! remint qua getter, và không chặn bypass qua
//! endpoint/store/bundle-field `pub` hay constructor mint
//! domain `pub`. Block digest dùng `[0u8; 32]` hợp lệ nên
//! không còn chứng minh từ chối chuỗi trần `&str` như doctest
//! cũ — blindness tường minh: chữ ký đổi sang chuỗi mà vẫn
//! `pub(crate)` thì block vẫn xanh. Wiring tương lai
//! (router/facade/resolver/worker/suy digest HMAC/cấp phiên)
//! phải nằm trong lib crate này, `main.rs` chỉ
//! `build_router`; cấm nới lại `pub`, cấm shim/wrapper/
//! `pub use` lách, cấm facade `pub` nhận ID/digest trần rồi
//! mint hộ.
//!
//! ```compile_fail
//! use duovault_app::otp_challenge_rate_limiter::{
//!     OtpChallengeDeviceKey, OtpChallengeEmailKey, OtpChallengeIpKey,
//!     OtpChallengeRateLimiter,
//! };
//! use duovault_domain::invite::UnixSeconds;
//! fn swapped(
//!     limiter: &OtpChallengeRateLimiter,
//!     email: OtpChallengeEmailKey,
//!     device: OtpChallengeDeviceKey,
//!     ip: OtpChallengeIpKey,
//! ) {
//!     let _ = limiter.admit_challenge_issue(device, email, ip, UnixSeconds::new(0));
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::otp_challenge_rate_limiter::{
//!     OtpChallengeDeviceKey, OtpChallengeEmailKey, OtpChallengeIpKey,
//!     OtpChallengeRateLimiter,
//! };
//! use duovault_domain::invite::UnixSeconds;
//! fn swapped(
//!     limiter: &OtpChallengeRateLimiter,
//!     email: OtpChallengeEmailKey,
//!     device: OtpChallengeDeviceKey,
//!     ip: OtpChallengeIpKey,
//! ) {
//!     let _ = limiter.admit_challenge_issue(ip, device, email, UnixSeconds::new(0));
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::otp_challenge_rate_limiter::{
//!     OtpChallengeDeviceKey, OtpChallengeEmailKey, OtpChallengeIpKey,
//!     OtpChallengeRateLimiter,
//! };
//! use duovault_domain::invite::UnixSeconds;
//! fn swapped(
//!     limiter: &OtpChallengeRateLimiter,
//!     email: OtpChallengeEmailKey,
//!     device: OtpChallengeDeviceKey,
//!     ip: OtpChallengeIpKey,
//! ) {
//!     let _ = limiter.admit_challenge_issue(email, ip, device, UnixSeconds::new(0));
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::otp_challenge_rate_limiter::OtpChallengeEmailKey;
//! let _minted = OtpChallengeEmailKey::from_server_derived_digest([0u8; 32]);
//! ```
//!
//! ```compile_fail
//! use duovault_app::otp_challenge_rate_limiter::OtpChallengeDeviceKey;
//! let _minted = OtpChallengeDeviceKey::from_server_derived_digest([0u8; 32]);
//! ```
//!
//! ```compile_fail
//! use duovault_app::otp_challenge_rate_limiter::OtpChallengeIpKey;
//! let _minted = OtpChallengeIpKey::from_server_derived_digest([0u8; 32]);
//! ```
//!
//! ```compile_fail
//! use duovault_app::otp_challenge_rate_limiter::{
//!     OtpChallengeRateLimiter, OtpChallengeRateLimiterLimits,
//! };
//! fn defaults() {
//!     let _ = OtpChallengeRateLimiter::default();
//!     let _ = OtpChallengeRateLimiterLimits::default();
//! }
//! ```

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

use duovault_domain::cto_policy::{
    OTP_ISSUE_WINDOW_SECS, OTP_MAX_CHALLENGES_PER_DEVICE_PER_HOUR,
    OTP_MAX_CHALLENGES_PER_EMAIL_PER_HOUR, OTP_MAX_CHALLENGES_PER_IP_PER_HOUR,
};
use duovault_domain::invite::UnixSeconds;

const EMAIL_AXIS_CAP: usize = OTP_MAX_CHALLENGES_PER_EMAIL_PER_HOUR as usize;
const DEVICE_AXIS_CAP: usize = OTP_MAX_CHALLENGES_PER_DEVICE_PER_HOUR as usize;
const IP_AXIS_CAP: usize = OTP_MAX_CHALLENGES_PER_IP_PER_HOUR as usize;

/// Lỗi rate-limit duy nhất, generic không chi tiết: chạm trần
/// bất kỳ trục nào, đầy trần số khóa, poison, tràn arithmetic
/// và cấu hình 0 đều cùng một lỗi này.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OtpChallengeRateLimitError;

impl OtpChallengeRateLimitError {
    /// Mã công khai generic duy nhất, khớp hằng contracts
    /// `AUTH_NOT_AVAILABLE`.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        "auth.not_available"
    }
}

impl fmt::Debug for OtpChallengeRateLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OtpChallengeRateLimitError")
    }
}

impl fmt::Display for OtpChallengeRateLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("auth not available")
    }
}

impl std::error::Error for OtpChallengeRateLimitError {}

/// Khóa trục email đích: digest mờ server suy ra từ email đã
/// chuẩn hóa ở call-site (residual chuẩn hóa: doc module).
/// Không chứa/lộ email thô.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct OtpChallengeEmailKey([u8; 32]);

impl OtpChallengeEmailKey {
    /// Dựng từ digest server suy ra; constructor `pub(crate)`
    /// sealed ngoài crate, trong crate vẫn kỷ luật call-site,
    /// không phải bằng chứng mật mã (doc module).
    #[must_use]
    // Chỉ fixture test mint hôm nay; suy digest HMAC tương lai mint
    // trong lib crate (`main.rs` chỉ `build_router`).
    // Allow scoped đúng constructor này, không module/crate.
    #[allow(dead_code)]
    pub(crate) const fn from_server_derived_digest(digest: [u8; 32]) -> Self {
        Self(digest)
    }
}

impl fmt::Debug for OtpChallengeEmailKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OtpChallengeEmailKey(..)")
    }
}

/// Khóa trục thiết bị trình diện: digest mờ server suy ra từ
/// định danh thiết bị tiền-xác-thực (cơ chế định danh là
/// residual G1, doc module). Không chứa/lộ định danh thô.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct OtpChallengeDeviceKey([u8; 32]);

impl OtpChallengeDeviceKey {
    /// Dựng từ digest server suy ra; constructor `pub(crate)`
    /// sealed ngoài crate, trong crate vẫn kỷ luật call-site,
    /// không phải bằng chứng mật mã (doc module).
    #[must_use]
    // Chỉ fixture test mint hôm nay; suy digest HMAC tương lai mint
    // trong lib crate (`main.rs` chỉ `build_router`).
    // Allow scoped đúng constructor này, không module/crate.
    #[allow(dead_code)]
    pub(crate) const fn from_server_derived_digest(digest: [u8; 32]) -> Self {
        Self(digest)
    }
}

impl fmt::Debug for OtpChallengeDeviceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OtpChallengeDeviceKey(..)")
    }
}

/// Khóa trục IP nguồn: digest mờ server suy ra từ IP thật sau
/// proxy đã xác định ở call-site (residual proxy: doc module).
/// Không chứa/lộ IP thô.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct OtpChallengeIpKey([u8; 32]);

impl OtpChallengeIpKey {
    /// Dựng từ digest server suy ra; constructor `pub(crate)`
    /// sealed ngoài crate, trong crate vẫn kỷ luật call-site,
    /// không phải bằng chứng mật mã (doc module).
    #[must_use]
    // Chỉ fixture test mint hôm nay; suy digest HMAC tương lai mint
    // trong lib crate (`main.rs` chỉ `build_router`).
    // Allow scoped đúng constructor này, không module/crate.
    #[allow(dead_code)]
    pub(crate) const fn from_server_derived_digest(digest: [u8; 32]) -> Self {
        Self(digest)
    }
}

impl fmt::Debug for OtpChallengeIpKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OtpChallengeIpKey(..)")
    }
}

/// Trần số khóa lưu tối đa mỗi trục, server cấu hình tường
/// minh; không `Default`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OtpChallengeRateLimiterLimits {
    max_email_keys: usize,
    max_device_keys: usize,
    max_ip_keys: usize,
}

impl OtpChallengeRateLimiterLimits {
    /// Dựng trần số khóa ba trục.
    ///
    /// # Errors
    /// [`OtpChallengeRateLimitError`] generic nếu bất kỳ trần
    /// nào bằng 0.
    pub const fn new(
        max_email_keys: usize,
        max_device_keys: usize,
        max_ip_keys: usize,
    ) -> Result<Self, OtpChallengeRateLimitError> {
        if max_email_keys == 0 || max_device_keys == 0 || max_ip_keys == 0 {
            return Err(OtpChallengeRateLimitError);
        }
        Ok(Self {
            max_email_keys,
            max_device_keys,
            max_ip_keys,
        })
    }
}

impl fmt::Debug for OtpChallengeRateLimiterLimits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OtpChallengeRateLimiterLimits(..)")
    }
}

/// Một trục: mốc phát hành đã cấp admission theo khóa digest,
/// mỗi `Vec` tối đa trần trục phần tử, không khóa rỗng tồn tại.
/// Khóa hết hạn chưa được chạm có thể còn nằm trong map (chiếm
/// trần số khóa) tới lần quét toàn trục lúc đầy.
#[derive(Default)]
struct Axis {
    stamps_by_key: HashMap<[u8; 32], Vec<i64>>,
    /// Watermark cutoff lần quét toàn trục gần nhất: khẳng định
    /// không khóa nào trong map hết hạn toàn bộ ở cutoff này
    /// (mọi khóa còn ít nhất một mốc `> watermark`), nên call
    /// đầy trần ở cutoff `<= watermark` chối ngay không quét
    /// lại. Khóa mới ghi mốc `<= watermark` (đồng hồ lùi) hủy
    /// khẳng định này — xem [`record_stamp`].
    swept_cutoff: Option<i64>,
}

/// Ba trục dưới một `Mutex` nguyên tử.
#[derive(Default)]
struct Inner {
    email: Axis,
    device: Axis,
    ip: Axis,
}

/// Rate-limiter phát hành challenge OTP fake ba trục, một
/// `Mutex` nguyên tử (hợp đồng ở doc module). Đã nối vào
/// endpoint phát hành OTP fake, chưa router/`main`/HTTP.
pub struct OtpChallengeRateLimiter {
    limits: OtpChallengeRateLimiterLimits,
    inner: Mutex<Inner>,
}

impl fmt::Debug for OtpChallengeRateLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OtpChallengeRateLimiter(..)")
    }
}

/// Hot path: prune mốc `<= cutoff` của đúng khóa được chạm,
/// xóa khóa nếu rỗng. Không chạm khóa khác của trục.
fn prune_touched(axis: &mut Axis, key: &[u8; 32], cutoff: i64) {
    if let Some(stamps) = axis.stamps_by_key.get_mut(key) {
        stamps.retain(|&stamp| stamp > cutoff);
        if stamps.is_empty() {
            axis.stamps_by_key.remove(key);
        }
    }
}

/// Quét toàn trục thu hồi khóa hết hạn ở `cutoff` và đặt
/// watermark. Chỉ gọi khi trục đầy trần số khóa, call cần khóa
/// mới và `cutoff` vượt watermark hiện tại.
fn sweep_axis(axis: &mut Axis, cutoff: i64) {
    axis.stamps_by_key.retain(|_, stamps| {
        stamps.retain(|&stamp| stamp > cutoff);
        !stamps.is_empty()
    });
    axis.swept_cutoff = Some(cutoff);
}

/// Tình trạng một trục sau prune khóa được chạm.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AxisRoom {
    /// Còn chỗ ghi mốc ngay.
    Room,
    /// Chối chắc chắn: khóa đã chạm trần mốc, hoặc đầy trần số
    /// khóa mà watermark cho biết quét ở cutoff này không thu
    /// hồi được gì.
    Denied,
    /// Đầy trần số khóa với khóa mới và cutoff vượt watermark:
    /// phải quét toàn trục rồi kiểm lại.
    NeedsSweep,
}

/// Phân loại trục cho `key` sau [`prune_touched`]. Chỉ đọc.
fn axis_room(
    axis: &Axis,
    key: &[u8; 32],
    axis_cap: usize,
    max_keys: usize,
    cutoff: i64,
) -> AxisRoom {
    match axis.stamps_by_key.get(key) {
        Some(stamps) => {
            if stamps.len() < axis_cap {
                AxisRoom::Room
            } else {
                AxisRoom::Denied
            }
        }
        None if axis.stamps_by_key.len() < max_keys => AxisRoom::Room,
        None => match axis.swept_cutoff {
            Some(watermark) if cutoff <= watermark => AxisRoom::Denied,
            _ => AxisRoom::NeedsSweep,
        },
    }
}

/// Ghi mốc `now` cho `key` trên trục đã chắc chắn còn chỗ.
/// Khóa mới với mốc `<= watermark` (chỉ xảy ra khi đồng hồ lùi
/// qua lần quét gần nhất) là khóa hết hạn toàn bộ ở watermark,
/// hủy khẳng định watermark để lần đầy trần sau quét lại; mốc
/// khóa đã có không hủy được vì khóa đó còn mốc `> watermark`.
fn record_stamp(axis: &mut Axis, key: [u8; 32], now: i64) {
    use std::collections::hash_map::Entry;
    match axis.stamps_by_key.entry(key) {
        Entry::Occupied(mut entry) => entry.get_mut().push(now),
        Entry::Vacant(entry) => {
            if axis.swept_cutoff.is_some_and(|watermark| now <= watermark) {
                axis.swept_cutoff = None;
            }
            entry.insert(vec![now]);
        }
    }
}

impl OtpChallengeRateLimiter {
    /// Dựng limiter từ trần số khóa server cấu hình; không
    /// `Default`, trần trục/giờ lấy từ hằng CTO-AUTH-01.
    #[must_use]
    pub fn new(limits: OtpChallengeRateLimiterLimits) -> Self {
        Self {
            limits,
            inner: Mutex::new(Inner::default()),
        }
    }

    /// Xin admission phát hành một challenge OTP: nguyên tử
    /// prune ba khóa được chạm → kiểm cả ba trục (quét toàn
    /// trục chỉ khi trục đó đầy trần số khóa và cần khóa mới,
    /// theo watermark cutoff) → ghi mốc cả ba hoặc không trục
    /// nào. `Ok` nghĩa là admission đã cấp **và đã ghi mốc**
    /// (tiêu hao kể cả phát hành phía sau thất bại; không hoàn,
    /// không reset khi OTP thành công, không idempotent — cấm
    /// retry mù, doc module).
    ///
    /// # Errors
    /// [`OtpChallengeRateLimitError`] generic duy nhất cho mọi
    /// lý do chối: chạm trần trục, đầy trần số khóa, poison,
    /// tràn arithmetic. Không phân biệt trục, không
    /// `retry_after`.
    pub fn admit_challenge_issue(
        &self,
        email: OtpChallengeEmailKey,
        device: OtpChallengeDeviceKey,
        ip: OtpChallengeIpKey,
        server_now: UnixSeconds,
    ) -> Result<(), OtpChallengeRateLimitError> {
        let now = server_now.get();
        // Checked trước khi chạm trạng thái: tràn là generic,
        // không ghi/prune dở dang.
        let cutoff = now
            .checked_sub(OTP_ISSUE_WINDOW_SECS)
            .ok_or(OtpChallengeRateLimitError)?;
        let mut inner = self.inner.lock().map_err(|_| OtpChallengeRateLimitError)?;
        // Hot path: chỉ prune đúng ba khóa được chạm, không
        // quét toàn trục, không xóa quota khóa khác.
        prune_touched(&mut inner.email, &email.0, cutoff);
        prune_touched(&mut inner.device, &device.0, cutoff);
        prune_touched(&mut inner.ip, &ip.0, cutoff);
        let email_room = axis_room(
            &inner.email,
            &email.0,
            EMAIL_AXIS_CAP,
            self.limits.max_email_keys,
            cutoff,
        );
        let device_room = axis_room(
            &inner.device,
            &device.0,
            DEVICE_AXIS_CAP,
            self.limits.max_device_keys,
            cutoff,
        );
        let ip_room = axis_room(
            &inner.ip,
            &ip.0,
            IP_AXIS_CAP,
            self.limits.max_ip_keys,
            cutoff,
        );
        // Chối chắc chắn ở bất kỳ trục nào thì chối ngay, không
        // quét trục nào khác một cách thừa.
        if [email_room, device_room, ip_room].contains(&AxisRoom::Denied) {
            return Err(OtpChallengeRateLimitError);
        }
        // Chỉ trục đầy trần số khóa cần khóa mới mới quét toàn
        // trục; watermark chặn quét lại ở cùng cutoff.
        if email_room == AxisRoom::NeedsSweep {
            sweep_axis(&mut inner.email, cutoff);
        }
        if device_room == AxisRoom::NeedsSweep {
            sweep_axis(&mut inner.device, cutoff);
        }
        if ip_room == AxisRoom::NeedsSweep {
            sweep_axis(&mut inner.ip, cutoff);
        }
        // Kiểm cả ba trước khi ghi bất kỳ trục nào: chối là
        // không trục nào bị ghi.
        if axis_room(
            &inner.email,
            &email.0,
            EMAIL_AXIS_CAP,
            self.limits.max_email_keys,
            cutoff,
        ) != AxisRoom::Room
            || axis_room(
                &inner.device,
                &device.0,
                DEVICE_AXIS_CAP,
                self.limits.max_device_keys,
                cutoff,
            ) != AxisRoom::Room
            || axis_room(
                &inner.ip,
                &ip.0,
                IP_AXIS_CAP,
                self.limits.max_ip_keys,
                cutoff,
            ) != AxisRoom::Room
        {
            return Err(OtpChallengeRateLimitError);
        }
        record_stamp(&mut inner.email, email.0, now);
        record_stamp(&mut inner.device, device.0, now);
        record_stamp(&mut inner.ip, ip.0, now);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    const T0: i64 = 1_700_000_000;

    fn digest(seed: u32) -> [u8; 32] {
        let mut bytes = [0_u8; 32];
        bytes[..4].copy_from_slice(&seed.to_le_bytes());
        bytes
    }

    fn email_key(seed: u32) -> OtpChallengeEmailKey {
        OtpChallengeEmailKey::from_server_derived_digest(digest(seed))
    }

    fn device_key(seed: u32) -> OtpChallengeDeviceKey {
        OtpChallengeDeviceKey::from_server_derived_digest(digest(seed))
    }

    fn ip_key(seed: u32) -> OtpChallengeIpKey {
        OtpChallengeIpKey::from_server_derived_digest(digest(seed))
    }

    fn limiter(max_email: usize, max_device: usize, max_ip: usize) -> OtpChallengeRateLimiter {
        OtpChallengeRateLimiter::new(
            OtpChallengeRateLimiterLimits::new(max_email, max_device, max_ip).unwrap(),
        )
    }

    fn big_limiter() -> OtpChallengeRateLimiter {
        limiter(1024, 1024, 1024)
    }

    fn admit(
        limiter: &OtpChallengeRateLimiter,
        email: u32,
        device: u32,
        ip: u32,
        now: i64,
    ) -> Result<(), OtpChallengeRateLimitError> {
        limiter.admit_challenge_issue(
            email_key(email),
            device_key(device),
            ip_key(ip),
            UnixSeconds::new(now),
        )
    }

    fn assert_generic(error: OtpChallengeRateLimitError) {
        assert_eq!(error, OtpChallengeRateLimitError);
        assert_eq!(error.public_code(), "auth.not_available");
        assert_eq!(error.public_code(), duovault_contracts::AUTH_NOT_AVAILABLE);
        assert_eq!(format!("{error:?}"), "OtpChallengeRateLimitError");
        assert_eq!(format!("{error}"), "auth not available");
        assert!(std::error::Error::source(&error).is_none());
    }

    #[test]
    fn email_axis_half_open_boundary() {
        let limiter = big_limiter();
        // 1 mốc T0 + 4 mốc T0+100 = 5 qua, lần 6 chối; thiết
        // bị/IP luôn mới để cô lập trục email.
        admit(&limiter, 1, 100, 200, T0).unwrap();
        for i in 0..4 {
            admit(&limiter, 1, 101 + i, 201 + i, T0 + 100).unwrap();
        }
        assert_generic(admit(&limiter, 1, 110, 210, T0 + 100).unwrap_err());
        // T0+3599: mốc T0 vẫn trong (now-3600, now], vẫn chối.
        assert_generic(admit(&limiter, 1, 111, 211, T0 + 3599).unwrap_err());
        // Đúng oldest+3600: mốc T0 hết đếm, qua; rồi lại đầy 5.
        admit(&limiter, 1, 112, 212, T0 + 3600).unwrap();
        assert_generic(admit(&limiter, 1, 113, 213, T0 + 3600).unwrap_err());
        // Email khác độc lập.
        admit(&limiter, 2, 114, 214, T0 + 3600).unwrap();
    }

    #[test]
    fn device_axis_half_open_boundary() {
        let limiter = big_limiter();
        admit(&limiter, 100, 1, 200, T0).unwrap();
        for i in 0..4 {
            admit(&limiter, 101 + i, 1, 201 + i, T0 + 100).unwrap();
        }
        assert_generic(admit(&limiter, 110, 1, 210, T0 + 100).unwrap_err());
        assert_generic(admit(&limiter, 111, 1, 211, T0 + 3599).unwrap_err());
        admit(&limiter, 112, 1, 212, T0 + 3600).unwrap();
        assert_generic(admit(&limiter, 113, 1, 213, T0 + 3600).unwrap_err());
        admit(&limiter, 114, 2, 214, T0 + 3600).unwrap();
    }

    #[test]
    fn ip_axis_half_open_boundary() {
        let limiter = big_limiter();
        admit(&limiter, 100, 200, 1, T0).unwrap();
        for i in 0..19 {
            admit(&limiter, 101 + i, 201 + i, 1, T0 + 100).unwrap();
        }
        // Lần 21 trong cửa sổ chối.
        assert_generic(admit(&limiter, 130, 230, 1, T0 + 100).unwrap_err());
        assert_generic(admit(&limiter, 131, 231, 1, T0 + 3599).unwrap_err());
        admit(&limiter, 132, 232, 1, T0 + 3600).unwrap();
        assert_generic(admit(&limiter, 133, 233, 1, T0 + 3600).unwrap_err());
        admit(&limiter, 134, 234, 2, T0 + 3600).unwrap();
    }

    #[test]
    fn atomic_email_full_records_nothing_on_device_or_ip() {
        let limiter = big_limiter();
        for i in 0..5 {
            admit(&limiter, 1, 100 + i, 200 + i, T0).unwrap();
        }
        // Email đầy: chối, thiết bị 999/IP 999 không bị ghi —
        // sau đó chúng còn nguyên quota đầy đủ.
        assert_generic(admit(&limiter, 1, 999, 999, T0).unwrap_err());
        for i in 0..5 {
            admit(&limiter, 10 + i, 999, 300 + i, T0).unwrap();
        }
        assert_generic(admit(&limiter, 20, 999, 310, T0).unwrap_err());
        for i in 0..20 {
            admit(&limiter, 30 + i, 400 + i, 999, T0).unwrap();
        }
        assert_generic(admit(&limiter, 60, 430, 999, T0).unwrap_err());
    }

    #[test]
    fn atomic_device_full_records_nothing_on_email_or_ip() {
        let limiter = big_limiter();
        for i in 0..5 {
            admit(&limiter, 100 + i, 1, 200 + i, T0).unwrap();
        }
        assert_generic(admit(&limiter, 999, 1, 999, T0).unwrap_err());
        for i in 0..5 {
            admit(&limiter, 999, 10 + i, 300 + i, T0).unwrap();
        }
        assert_generic(admit(&limiter, 999, 20, 310, T0).unwrap_err());
        for i in 0..20 {
            admit(&limiter, 30 + i, 400 + i, 999, T0).unwrap();
        }
        assert_generic(admit(&limiter, 60, 430, 999, T0).unwrap_err());
    }

    #[test]
    fn atomic_ip_full_records_nothing_on_email_or_device() {
        let limiter = big_limiter();
        for i in 0..20 {
            admit(&limiter, 100 + i, 200 + i, 1, T0).unwrap();
        }
        assert_generic(admit(&limiter, 999, 999, 1, T0).unwrap_err());
        for i in 0..5 {
            admit(&limiter, 999, 10 + i, 300 + i, T0).unwrap();
        }
        assert_generic(admit(&limiter, 999, 20, 310, T0).unwrap_err());
        for i in 0..5 {
            admit(&limiter, 30 + i, 999, 400 + i, T0).unwrap();
        }
        assert_generic(admit(&limiter, 40, 999, 410, T0).unwrap_err());
    }

    #[test]
    fn rejected_admission_does_not_extend_window() {
        let limiter = big_limiter();
        admit(&limiter, 1, 100, 200, T0).unwrap();
        for i in 0..4 {
            admit(&limiter, 1, 101 + i, 201 + i, T0 + 100).unwrap();
        }
        // Chối rải rác không ghi mốc: đúng T0+3600 vẫn qua.
        for (i, now) in [T0 + 200, T0 + 3000, T0 + 3599].into_iter().enumerate() {
            let seed = u32::try_from(i).unwrap();
            assert_generic(admit(&limiter, 1, 110 + seed, 210 + seed, now).unwrap_err());
        }
        admit(&limiter, 1, 120, 220, T0 + 3600).unwrap();
    }

    #[test]
    fn clock_backwards_future_stamps_still_count() {
        let limiter = big_limiter();
        // 1 mốc T0 + 4 mốc tương lai T0+1000.
        admit(&limiter, 1, 100, 200, T0).unwrap();
        for i in 0..4 {
            admit(&limiter, 1, 101 + i, 201 + i, T0 + 1000).unwrap();
        }
        // Đồng hồ lùi về T0+500: cả 5 mốc (gồm tương lai) đếm.
        assert_generic(admit(&limiter, 1, 110, 210, T0 + 500).unwrap_err());
        // Lùi sâu hơn nữa vẫn đếm, không prune mốc tương lai.
        assert_generic(admit(&limiter, 1, 111, 211, T0 - 10_000).unwrap_err());
        // T0+3600 prune mốc T0, 4 mốc tương lai còn: qua đúng 1.
        admit(&limiter, 1, 112, 212, T0 + 3600).unwrap();
        assert_generic(admit(&limiter, 1, 113, 213, T0 + 3600).unwrap_err());
    }

    #[test]
    fn future_strange_call_does_not_erase_other_keys_quota() {
        let limiter = big_limiter();
        // Nạn nhân: email/thiết bị/IP 1 cùng đầy 5 mốc tại T0
        // (IP trần 20 nên mới dùng 5/20).
        for _ in 0..5 {
            admit(&limiter, 1, 1, 1, T0).unwrap();
        }
        // Call khóa lạ hoàn toàn ở tương lai xa: hot path chỉ
        // prune ba khóa 999 được chạm, không quét toàn trục nên
        // không xóa mốc T0 của khóa 1 trên bất kỳ trục nào.
        admit(&limiter, 999, 999, 999, T0 + 7200).unwrap();
        // Đồng hồ quay lui về T0: quota nạn nhân còn nguyên —
        // email và thiết bị vẫn đầy 5, chối generic.
        assert_generic(admit(&limiter, 1, 100, 100, T0).unwrap_err());
        assert_generic(admit(&limiter, 100, 1, 100, T0).unwrap_err());
        // IP 1 còn đúng 15 chỗ (5 cũ + 15 = 20), lần 21 chối:
        // mốc cũ không hề bị call tương lai xóa.
        for i in 0..15 {
            admit(&limiter, 200 + i, 300 + i, 1, T0).unwrap();
        }
        assert_generic(admit(&limiter, 220, 320, 1, T0).unwrap_err());
        // Mốc tương lai của chính khóa 999 vẫn đếm khi đồng hồ
        // lùi: thêm đúng 4 nữa là đầy email 999.
        for i in 0..4 {
            admit(&limiter, 999, 400 + i, 500 + i, T0).unwrap();
        }
        assert_generic(admit(&limiter, 999, 410, 510, T0).unwrap_err());
    }

    #[test]
    fn expired_untouched_key_occupies_cap_until_full_sweep() {
        // Trần 2 khóa email; thiết bị/IP rộng để cô lập.
        let limiter = limiter(2, 1024, 1024);
        for i in 0..5 {
            admit(&limiter, 1, 100 + i, 200 + i, T0).unwrap();
        }
        admit(&limiter, 2, 110, 210, T0).unwrap();
        // T0+3600 chạm khóa email 2 đã có: prune/ghi đúng khóa
        // đó, trục đầy nhưng không cần khóa mới nên không quét
        // toàn trục — email 1 hết hạn vẫn nằm nguyên chiếm trần.
        admit(&limiter, 2, 111, 211, T0 + 3600).unwrap();
        {
            let inner = limiter.inner.lock().unwrap();
            assert_eq!(inner.email.stamps_by_key.len(), 2);
            assert_eq!(inner.email.stamps_by_key[&digest(1)].len(), 5);
            assert_eq!(inner.email.swept_cutoff, None);
        }
        // Chứng minh hành vi không quét sớm: đồng hồ lùi về
        // T0+100, email 1 vẫn đầy 5 mốc nên chối; nếu call trên
        // đã quét toàn trục, email 1 đã bị xóa và call này qua.
        assert_generic(admit(&limiter, 1, 112, 212, T0 + 100).unwrap_err());
        // Khóa email mới lúc trục đầy mới kích hoạt quét toàn
        // trục: email 1 hết hạn bị thu hồi, email 3 vào được.
        admit(&limiter, 3, 113, 213, T0 + 3600).unwrap();
        // Đầy lại (email 2, 3 còn hạn): khóa mới nữa chối.
        assert_generic(admit(&limiter, 4, 114, 214, T0 + 3600).unwrap_err());
    }

    #[test]
    fn watermark_blocks_resweep_at_same_or_lower_cutoff() {
        // Trần 2 khóa email đầy mốc còn hạn tại lần quét.
        let limiter = limiter(2, 1024, 1024);
        admit(&limiter, 1, 100, 200, T0 + 100).unwrap();
        admit(&limiter, 2, 101, 201, T0 + 100).unwrap();
        // T0+3600 (cutoff T0): khóa mới + đầy trần → quét toàn
        // trục một lần, không thu hồi được gì, chối, watermark
        // = T0.
        assert_generic(admit(&limiter, 3, 102, 202, T0 + 3600).unwrap_err());
        {
            let inner = limiter.inner.lock().unwrap();
            assert_eq!(inner.email.swept_cutoff, Some(T0));
        }
        // Đầu dò white-box: cấy thẳng một khóa đã hết hạn ở
        // cutoff T0 vào map (bỏ qua record_stamp nên watermark
        // không bị hủy). Call chối lặp cùng cutoff — và cả
        // cutoff thấp hơn khi đồng hồ lùi — không được quét
        // lại: khóa cấy vẫn nguyên, call vẫn chối.
        limiter
            .inner
            .lock()
            .unwrap()
            .email
            .stamps_by_key
            .insert(digest(9), vec![T0]);
        assert_generic(admit(&limiter, 3, 103, 203, T0 + 3600).unwrap_err());
        assert_generic(admit(&limiter, 3, 104, 204, T0 + 3500).unwrap_err());
        {
            let inner = limiter.inner.lock().unwrap();
            assert!(inner.email.stamps_by_key.contains_key(&digest(9)));
            assert_eq!(inner.email.swept_cutoff, Some(T0));
        }
        // Cutoff cao hơn watermark mới quét tiếp: T0+3701
        // (cutoff T0+101) thu hồi cả ba khóa cũ, email 3 qua.
        admit(&limiter, 3, 105, 205, T0 + 3701).unwrap();
        let inner = limiter.inner.lock().unwrap();
        assert_eq!(inner.email.swept_cutoff, Some(T0 + 101));
        assert!(!inner.email.stamps_by_key.contains_key(&digest(9)));
    }

    #[test]
    fn clock_backwards_new_key_invalidates_watermark() {
        // Trần 3 khóa email.
        let limiter = limiter(3, 1024, 1024);
        admit(&limiter, 1, 100, 200, T0 + 100).unwrap();
        admit(&limiter, 2, 101, 201, T0).unwrap();
        admit(&limiter, 3, 102, 202, T0).unwrap();
        // T0+3600 (cutoff T0): đầy trần + khóa mới → quét thu
        // hồi email 2, 3, ghi email 4; còn 2/3 khóa, watermark
        // = T0.
        admit(&limiter, 4, 103, 203, T0 + 3600).unwrap();
        assert_eq!(limiter.inner.lock().unwrap().email.swept_cutoff, Some(T0));
        // Đồng hồ lùi sâu: khóa email 5 mới ghi mốc T0-100
        // (<= watermark) lấp đầy trần 3/3 và hủy watermark, vì
        // khóa này hết hạn toàn bộ ở cutoff T0.
        admit(&limiter, 5, 104, 204, T0 - 100).unwrap();
        assert_eq!(limiter.inner.lock().unwrap().email.swept_cutoff, None);
        // Quay lại đúng cutoff T0: phải quét lại (không bị
        // watermark cũ chặn) thu hồi email 5, email 6 qua —
        // ngữ nghĩa trần giữ nguyên như quét toàn cục.
        admit(&limiter, 6, 105, 205, T0 + 3600).unwrap();
        assert_generic(admit(&limiter, 7, 106, 206, T0 + 3600).unwrap_err());
    }

    #[test]
    fn i64_extremes_checked_no_panic() {
        let limiter = big_limiter();
        // cutoff tràn ở đáy i64: generic, không ghi gì.
        assert_generic(admit(&limiter, 1, 1, 1, i64::MIN).unwrap_err());
        assert_generic(admit(&limiter, 1, 1, 1, i64::MIN + 3599).unwrap_err());
        // Đúng MIN+3600 cutoff = MIN, qua; và lần tràn trước
        // không ghi nên quota còn nguyên.
        admit(&limiter, 1, 1, 1, i64::MIN + 3600).unwrap();
        for i in 0..4 {
            admit(&limiter, 1, 10 + i, 10 + i, i64::MIN + 3600).unwrap();
        }
        assert_generic(admit(&limiter, 1, 20, 20, i64::MIN + 3600).unwrap_err());

        // Đỉnh i64: ghi/đếm bình thường, không panic.
        let limiter = big_limiter();
        for i in 0..5 {
            admit(&limiter, 1, 100 + i, 200 + i, i64::MAX).unwrap();
        }
        assert_generic(admit(&limiter, 1, 110, 210, i64::MAX).unwrap_err());
        // Mốc MAX vẫn đếm khi đồng hồ ở MAX-1 (tương lai).
        assert_generic(admit(&limiter, 1, 111, 211, i64::MAX - 1).unwrap_err());
    }

    #[test]
    fn key_capacity_full_fail_closed_no_evict_prune_releases() {
        // Trần 2 khóa email; thiết bị/IP rộng để cô lập.
        let limiter = limiter(2, 1024, 1024);
        for i in 0..5 {
            admit(&limiter, 1, 100 + i, 200 + i, T0).unwrap();
        }
        admit(&limiter, 2, 110, 210, T0 + 100).unwrap();
        // Khóa email mới khi đầy trần: chối generic.
        assert_generic(admit(&limiter, 3, 999, 999, T0 + 100).unwrap_err());
        // Không evict: email 1 vẫn bị nhớ đầy 5, email 2 còn
        // quota của chính nó (khóa đã có không bị trần khóa chặn).
        assert_generic(admit(&limiter, 1, 120, 220, T0 + 100).unwrap_err());
        for i in 0..4 {
            admit(&limiter, 2, 121 + i, 221 + i, T0 + 100).unwrap();
        }
        assert_generic(admit(&limiter, 2, 130, 230, T0 + 100).unwrap_err());
        // T0+3600 prune email 1 (mốc T0), email 2 còn: khóa mới
        // vào được đúng một, khóa mới nữa lại đầy.
        admit(&limiter, 3, 131, 231, T0 + 3600).unwrap();
        assert_generic(admit(&limiter, 4, 132, 232, T0 + 3600).unwrap_err());
        // Qua hết cửa sổ mọi khóa được giải phóng.
        admit(&limiter, 4, 133, 233, T0 + 3701).unwrap();
    }

    #[test]
    fn atomic_key_capacity_full_records_nothing_on_other_axes() {
        // Trần 16 khóa email đầy ở T0; lần chối khóa mới tại
        // T0+100 không được ghi thiết bị/IP 999. Tại T0+3600
        // khóa email cũ bị prune (giải phóng), trong khi mốc
        // T0+100 giả định của lần chối vẫn còn trong cửa sổ —
        // quota đầy đủ của 999 chứng minh không hề bị ghi.
        let limiter = limiter(16, 1024, 1024);
        for i in 0..16 {
            admit(&limiter, 1 + i, 100 + i, 200 + i, T0).unwrap();
        }
        assert_generic(admit(&limiter, 99, 999, 999, T0 + 100).unwrap_err());
        for i in 0..5 {
            admit(&limiter, 10 + i, 999, 300 + i, T0 + 3600).unwrap();
        }
        assert_generic(admit(&limiter, 20, 999, 310, T0 + 3600).unwrap_err());
        for i in 0..20 {
            admit(&limiter, 30 + (i % 4), 400 + i, 999, T0 + 3600).unwrap();
        }
        assert_generic(admit(&limiter, 40, 430, 999, T0 + 3600).unwrap_err());
    }

    #[test]
    fn device_and_ip_key_capacity_full_fail_closed() {
        let device_capped = limiter(1024, 1, 1024);
        admit(&device_capped, 1, 1, 1, T0).unwrap();
        assert_generic(admit(&device_capped, 2, 2, 2, T0).unwrap_err());
        admit(&device_capped, 2, 1, 2, T0).unwrap();
        admit(&device_capped, 3, 2, 3, T0 + 3600).unwrap();

        let limiter = limiter(1024, 1024, 1);
        admit(&limiter, 1, 1, 1, T0).unwrap();
        assert_generic(admit(&limiter, 2, 2, 2, T0).unwrap_err());
        admit(&limiter, 2, 2, 1, T0).unwrap();
        admit(&limiter, 3, 3, 2, T0 + 3600).unwrap();
    }

    #[test]
    fn limits_constructor_rejects_zero_each_axis() {
        assert_generic(OtpChallengeRateLimiterLimits::new(0, 1, 1).unwrap_err());
        assert_generic(OtpChallengeRateLimiterLimits::new(1, 0, 1).unwrap_err());
        assert_generic(OtpChallengeRateLimiterLimits::new(1, 1, 0).unwrap_err());
        assert_generic(OtpChallengeRateLimiterLimits::new(0, 0, 0).unwrap_err());
        let limiter = limiter(1, 1, 1);
        admit(&limiter, 1, 1, 1, T0).unwrap();
    }

    #[test]
    fn poison_fail_closed_generic() {
        let limiter = Arc::new(big_limiter());
        admit(&limiter, 1, 1, 1, T0).unwrap();
        let poisoner = Arc::clone(&limiter);
        assert!(
            std::thread::spawn(move || {
                let _guard = poisoner.inner.lock().unwrap();
                panic!("poison otp rate limiter for test");
            })
            .join()
            .is_err()
        );
        assert_generic(admit(&limiter, 2, 2, 2, T0).unwrap_err());
        assert_generic(admit(&limiter, 1, 1, 1, T0).unwrap_err());
    }

    #[test]
    fn debug_surface_redacted() {
        assert_eq!(format!("{:?}", email_key(7)), "OtpChallengeEmailKey(..)");
        assert_eq!(format!("{:?}", device_key(7)), "OtpChallengeDeviceKey(..)");
        assert_eq!(format!("{:?}", ip_key(7)), "OtpChallengeIpKey(..)");
        assert_eq!(
            format!("{:?}", OtpChallengeRateLimiterLimits::new(1, 2, 3).unwrap()),
            "OtpChallengeRateLimiterLimits(..)"
        );
        assert_eq!(
            format!("{:?}", big_limiter()),
            "OtpChallengeRateLimiter(..)"
        );
        assert_generic(OtpChallengeRateLimitError);
    }

    #[test]
    fn bounded_state_after_many_rejections() {
        let limiter = limiter(4, 4, 4);
        for i in 0..100_u32 {
            let _ = admit(&limiter, i % 4, i % 4, i % 4, T0);
        }
        let inner = limiter.inner.lock().unwrap();
        assert!(
            inner.email.stamps_by_key.len() <= 4
                && inner.device.stamps_by_key.len() <= 4
                && inner.ip.stamps_by_key.len() <= 4
        );
        assert!(
            inner
                .email
                .stamps_by_key
                .values()
                .all(|stamps| stamps.len() <= 5)
        );
        assert!(
            inner
                .device
                .stamps_by_key
                .values()
                .all(|stamps| stamps.len() <= 5)
        );
        assert!(
            inner
                .ip
                .stamps_by_key
                .values()
                .all(|stamps| stamps.len() <= 20)
        );
    }

    #[test]
    fn concurrency_same_triple_exactly_axis_cap_admitted() {
        let limiter = Arc::new(big_limiter());
        let barrier = Arc::new(Barrier::new(32));
        let handles: Vec<_> = (0..32)
            .map(|_| {
                let limiter = Arc::clone(&limiter);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    admit(&limiter, 1, 1, 1, T0)
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 5);
        assert_eq!(results.iter().filter(|r| r.is_err()).count(), 27);
    }

    #[test]
    fn concurrency_same_ip_exactly_ip_cap_admitted() {
        let limiter = Arc::new(big_limiter());
        let barrier = Arc::new(Barrier::new(40));
        let handles: Vec<_> = (0..40_u32)
            .map(|i| {
                let limiter = Arc::clone(&limiter);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    admit(&limiter, 100 + i, 200 + i, 1, T0)
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 20);
        assert_eq!(results.iter().filter(|r| r.is_err()).count(), 20);
    }
}
