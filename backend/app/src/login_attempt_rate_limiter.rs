//! Rate-limit login attempt (thử đăng nhập) fake,
//! tiền-xác-thực, **đã nối composite fake**
//! [`crate::login_attempt_endpoint`]: composite gọi đúng một
//! lần, việc đầu tiên sau parse rẻ có bound, trước seam xác
//! thực và register phiên hậu-xác-thực (đếm ở register chỉ
//! đếm thành công nên không gác ở đó). Vẫn chưa router/
//! `main`/HTTP/DTO và chưa xác thực thật; domain không gọi
//! component này.
//!
//! # Phạm vi hẹp (hợp đồng, CTO-AUTH-01 bổ sung 24/12/2026)
//!
//! - Chỉ gác **trình credential đăng nhập** tiền-xác-thực
//!   (passkey/trusted-device proof tương lai): một admission
//!   nguyên tử trên hai trục độc lập — thiết bị trình diện
//!   tối đa [`LOGIN_ATTEMPT_MAX_PER_DEVICE_PER_HOUR`]/giờ,
//!   IP nguồn tối đa [`LOGIN_ATTEMPT_MAX_PER_IP_PER_HOUR`]/
//!   giờ — cửa sổ trượt nửa mở `(now - 3_600, now]`
//!   ([`LOGIN_ATTEMPT_WINDOW_SECS`], hằng CTO-AUTH-01 ở
//!   `duovault_domain::cto_policy`, không hằng bịa tại đây,
//!   không alias hằng OTP/genesis). Đúng `oldest + 3_600`
//!   mốc cũ nhất hết đếm. Trần cao hơn genesis/OTP vì login
//!   là thao tác thường xuyên (hủy passkey, sinh trắc fail,
//!   máy dùng chung, NAT/CGNAT); đây là chống lạm dụng/CPU
//!   theo nguồn, không phải ngân sách đoán theo đích. Chạm
//!   trần **không phải lockout** tài khoản, không audit kind
//!   mới. Không trần ngày trong slice này.
//! - **Không đếm**: phát hành OTP (limiter ba trục riêng),
//!   kiểm mã OTP (domain sở hữu 5 lần/challenge + trần tài
//!   khoản 5 challenge/giờ), trình khóa khôi phục (domain
//!   cooldown riêng), register phiên sau xác thực.
//! - **Không trục email/tài khoản/toàn cục/credential/
//!   session/operation, có chủ đích**: trục email/tài khoản
//!   cho kẻ biết email nạn nhân xoay IP/thiết bị lấp trần
//!   khóa nạn nhân khỏi đăng nhập lặp lại mỗi giờ
//!   (khóa-nạn-nhân, tệ hơn genesis vì không cổng OTP
//!   thượng nguồn), thêm oracle liệt kê tài khoản và ép
//!   luồng email-first (passkey discoverable không có
//!   email); toàn cục tự DoS; ID mint tươi tự do vô dụng
//!   hoặc trình ID nạn nhân đốt quota nạn nhân.
//! - Khóa trục là digest mờ do server suy ra, hai newtype
//!   riêng ([`LoginAttemptDeviceKey`],
//!   [`LoginAttemptIpKey`]) không hoán đổi chéo được ở mức
//!   kiểu, trường private, `Debug` che, constructor
//!   server-named `pub(crate)` sealed ngoài crate. Không lưu
//!   định danh/IP thô. Trong crate constructor vẫn chỉ là kỷ
//!   luật call-site; digest phải
//!   **domain-separate** khỏi digest OTP và genesis ở cả
//!   hai trục và lẫn nhau (chống tương quan chéo, lách
//!   trần); thuật toán/khóa/xoay khóa chưa chốt G1/G2.
//!   Cấm digest hằng số cho request thiếu định danh thiết
//!   bị (thành trần toàn cục tự DoS; thiếu định danh là
//!   chối generic ở call-site tương lai, không tự chế
//!   khóa); digest toàn 0 bị chối generic ở admission.
//!   IP thật chỉ sau proxy tin cậy + gộp biểu diễn tương
//!   đương là kỷ luật call-site residual. Định danh thiết
//!   bị tiền-xác-thực giả mạo/xoay được (attestation chưa
//!   chốt G1): IP là trục cứng duy nhất; trình định danh
//!   nạn nhân đốt quota thiết bị nạn nhân và dò mức hoạt
//!   động đăng nhập qua trạng thái trần/timing (activity
//!   oracle); IP dùng chung NAT/CGNAT chạm trần chặn người
//!   thật cùng IP — residual đã chấp nhận, G1.
//! - Một [`LoginAttemptRateLimiter::admit_login_attempt`]
//!   = hai khóa + `server_now` (giờ server), một `Mutex`
//!   duy nhất: prune chỉ hai khóa được chạm → kiểm cả hai
//!   → ghi cả hai hoặc không trục nào. Không closure/gọi
//!   ngoài trong khóa; khóa limiter phải nhả trước mọi
//!   khóa store ở call-site tương lai. Poison fail-closed
//!   generic. Chỉ admission được cấp mới ghi mốc; chối
//!   không ghi/không kéo dài cửa sổ. Tiêu hao ngay khi cấp
//!   kể cả credential sai/unknown phía sau — không hoàn,
//!   **không reset khi thành công** (reset cho laundering
//!   quota dùng chung). Đồng hồ lùi: mốc tương lai vẫn
//!   đếm. Arithmetic checked, tràn generic không panic.
//! - **Không idempotent, cấm retry mù, không bypass
//!   exact-retry**: login không có ack ceremony-gated;
//!   assertion passkey dùng một lần, thử lại là attempt
//!   mới và đếm thêm. Known/unknown phải tiêu quota như
//!   nhau ở call-site (lookup trước admission là oracle
//!   liệt kê + tải DB không gác).
//! - Lỗi duy nhất [`LoginAttemptRateLimitError`],
//!   `public_code` `auth.not_available` (khớp contracts
//!   `AUTH_NOT_AVAILABLE`, cùng mã facade login/limiter
//!   OTP), không `source()`, `Debug`/`Display` che, không
//!   phân biệt trục/lý do, không `retry_after`.
//! - Đồng hồ server phải đơn điệu/hợp lệ (kỷ luật
//!   call-site): bước nhảy NTP vượt cửa sổ poison mọi khóa
//!   tới restart; sanity bound residual G1.
//! - Bounded: trần số khóa mỗi trục cấu hình tường minh
//!   qua [`LoginAttemptRateLimiterLimits`] (chối 0, không
//!   `Default`); hot path prune chỉ hai khóa được chạm;
//!   quét toàn trục chỉ khi đầy trần số khóa + khóa mới
//!   theo watermark cutoff; đầy sau quét chối generic
//!   fail-closed, **không evict**; xoay khóa lấp trần chối
//!   người thật tới khi mốc hết cửa sổ — sizing/persistence
//!   residual G1, một tiến trình, restart mất bộ đếm, đa
//!   instance chia quota. Trần số khóa không trần trên:
//!   chọn quá lớn bound bộ nhớ chỉ còn là cấu hình; hai
//!   tham số cùng `usize` hoán đổi lặng lẽ được, thứ tự
//!   thiết bị → IP là kỷ luật đọc code. Quét toàn trục
//!   O(trần khóa × trần trục) dưới `Mutex`, tối đa khoảng
//!   một lần/giây/trục khi đầy với giờ server thật.
//! - Ngoại lệ sweep: quét toàn trục lúc đầy prune cả khóa
//!   không được chạm theo cutoff của lần quét; đồng hồ quay
//!   lui sau sweep ở mốc tương lai có thể cấp vượt trần danh
//!   nghĩa trong cửa sổ thật (đánh đổi bounded, mirror
//!   genesis/OTP). Mã trong crate gọi constructor khóa với
//!   digest tự chế thì tự chọn khóa của mình — kỷ luật
//!   call-site, không phải bằng chứng mật mã; ngoài crate
//!   không mint trực tiếp được, suy digest HMAC tương lai phải
//!   trong lib crate này.
//! - Residual timing: chặn-limiter nhanh hơn kiểm
//!   credential là oracle thời gian; quét toàn trục lúc
//!   đầy là oracle mạnh hơn (lộ tồn tại khóa/map đầy).
//!   **BLOCK expose HTTP login vẫn nguyên** tới khi có xác
//!   thực thật + chống lạm dụng tầng HTTP + persistence
//!   limiter. Nếu thêm mật khẩu phía server (entropy
//!   thấp) phải chốt lại ngân sách theo đích trước khi mở.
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
//! use duovault_app::login_attempt_rate_limiter::{
//!     LoginAttemptDeviceKey, LoginAttemptIpKey,
//!     LoginAttemptRateLimiter,
//! };
//! use duovault_domain::invite::UnixSeconds;
//! fn swapped(
//!     limiter: &LoginAttemptRateLimiter,
//!     device: LoginAttemptDeviceKey,
//!     ip: LoginAttemptIpKey,
//! ) {
//!     let _ = limiter.admit_login_attempt(ip, device, UnixSeconds::new(0));
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::login_attempt_rate_limiter::LoginAttemptIpKey;
//! let _minted = LoginAttemptIpKey::from_server_derived_digest([0u8; 32]);
//! ```
//!
//! ```compile_fail
//! use duovault_app::login_attempt_rate_limiter::LoginAttemptDeviceKey;
//! let _minted = LoginAttemptDeviceKey::from_server_derived_digest([0u8; 32]);
//! ```
//!
//! ```compile_fail
//! use duovault_app::login_attempt_rate_limiter::{
//!     LoginAttemptRateLimiter, LoginAttemptRateLimiterLimits,
//! };
//! fn defaults() {
//!     let _ = LoginAttemptRateLimiter::default();
//!     let _ = LoginAttemptRateLimiterLimits::default();
//! }
//! ```

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

use duovault_domain::cto_policy::{
    LOGIN_ATTEMPT_MAX_PER_DEVICE_PER_HOUR, LOGIN_ATTEMPT_MAX_PER_IP_PER_HOUR,
    LOGIN_ATTEMPT_WINDOW_SECS,
};
use duovault_domain::invite::UnixSeconds;

const DEVICE_AXIS_CAP: usize = LOGIN_ATTEMPT_MAX_PER_DEVICE_PER_HOUR as usize;
const IP_AXIS_CAP: usize = LOGIN_ATTEMPT_MAX_PER_IP_PER_HOUR as usize;

/// Lỗi rate-limit login attempt duy nhất, generic không chi tiết:
/// chạm trần bất kỳ trục nào, đầy trần số khóa, poison, tràn
/// arithmetic và cấu hình 0 đều cùng một lỗi này.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LoginAttemptRateLimitError;

impl LoginAttemptRateLimitError {
    /// Mã công khai generic duy nhất, khớp hằng contracts
    /// `AUTH_NOT_AVAILABLE`.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        "auth.not_available"
    }
}

impl fmt::Debug for LoginAttemptRateLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LoginAttemptRateLimitError")
    }
}

impl fmt::Display for LoginAttemptRateLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("auth not available")
    }
}

impl std::error::Error for LoginAttemptRateLimitError {}

/// Khóa trục thiết bị trình diện: digest mờ server suy ra,
/// domain-separate khỏi digest OTP/genesis và lẫn nhau (doc module). Không
/// chứa/lộ định danh thô.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct LoginAttemptDeviceKey([u8; 32]);

impl LoginAttemptDeviceKey {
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

impl fmt::Debug for LoginAttemptDeviceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LoginAttemptDeviceKey(..)")
    }
}

/// Khóa trục IP nguồn: digest mờ server suy ra từ IP thật sau
/// proxy tin cậy, domain-separate khỏi digest OTP (doc
/// module). Không chứa/lộ IP thô.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct LoginAttemptIpKey([u8; 32]);

impl LoginAttemptIpKey {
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

impl fmt::Debug for LoginAttemptIpKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LoginAttemptIpKey(..)")
    }
}

/// Trần số khóa lưu tối đa mỗi trục, server cấu hình tường
/// minh; không `Default`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LoginAttemptRateLimiterLimits {
    max_device_keys: usize,
    max_ip_keys: usize,
}

impl LoginAttemptRateLimiterLimits {
    /// Dựng trần số khóa hai trục.
    ///
    /// # Errors
    /// [`LoginAttemptRateLimitError`] generic nếu bất kỳ
    /// trần nào bằng 0.
    pub const fn new(
        max_device_keys: usize,
        max_ip_keys: usize,
    ) -> Result<Self, LoginAttemptRateLimitError> {
        if max_device_keys == 0 || max_ip_keys == 0 {
            return Err(LoginAttemptRateLimitError);
        }
        Ok(Self {
            max_device_keys,
            max_ip_keys,
        })
    }
}

impl fmt::Debug for LoginAttemptRateLimiterLimits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LoginAttemptRateLimiterLimits(..)")
    }
}

/// Một trục: mốc admission đã cấp theo khóa digest, mỗi `Vec`
/// tối đa trần trục phần tử, không khóa rỗng tồn tại. Khóa
/// hết hạn chưa được chạm có thể còn nằm trong map (chiếm
/// trần số khóa) tới lần quét toàn trục lúc đầy.
#[derive(Default)]
struct Axis {
    stamps_by_key: HashMap<[u8; 32], Vec<i64>>,
    /// Watermark cutoff lần quét toàn trục gần nhất: không
    /// khóa nào trong map hết hạn toàn bộ ở cutoff này, nên
    /// call đầy trần ở cutoff `<= watermark` chối ngay không
    /// quét lại. Khóa mới ghi mốc `<= watermark` (đồng hồ
    /// lùi) hủy khẳng định này — xem [`record_stamp`].
    swept_cutoff: Option<i64>,
}

/// Hai trục dưới một `Mutex` nguyên tử.
#[derive(Default)]
struct Inner {
    device: Axis,
    ip: Axis,
}

/// Rate-limiter login attempt fake hai trục, một `Mutex` nguyên tử
/// (hợp đồng ở doc module). Đã nối composite fake
/// [`crate::login_attempt_endpoint`]; vẫn chưa router/`main`/
/// HTTP và chưa xác thực thật.
pub struct LoginAttemptRateLimiter {
    limits: LoginAttemptRateLimiterLimits,
    inner: Mutex<Inner>,
}

impl fmt::Debug for LoginAttemptRateLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LoginAttemptRateLimiter(..)")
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
/// watermark. Chỉ gọi khi trục đầy trần số khóa, call cần
/// khóa mới và `cutoff` vượt watermark hiện tại.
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
    /// Chối chắc chắn: khóa đã chạm trần mốc, hoặc đầy trần
    /// số khóa mà watermark cho biết quét ở cutoff này không
    /// thu hồi được gì.
    Denied,
    /// Đầy trần số khóa với khóa mới và cutoff vượt
    /// watermark: phải quét toàn trục rồi kiểm lại.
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
/// Khóa mới với mốc `<= watermark` (chỉ xảy ra khi đồng hồ
/// lùi qua lần quét gần nhất) hủy khẳng định watermark để lần
/// đầy trần sau quét lại.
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

impl LoginAttemptRateLimiter {
    /// Dựng limiter từ trần số khóa server cấu hình; không
    /// `Default`, trần trục/giờ lấy từ hằng CTO-AUTH-01 bổ
    /// sung 24/12/2026 (login attempt).
    #[must_use]
    pub fn new(limits: LoginAttemptRateLimiterLimits) -> Self {
        Self {
            limits,
            inner: Mutex::new(Inner::default()),
        }
    }

    /// Xin admission thử đăng nhập một lần: nguyên tử prune hai
    /// khóa được chạm → kiểm cả hai trục (quét toàn trục chỉ
    /// khi trục đó đầy trần số khóa và cần khóa mới, theo
    /// watermark cutoff) → ghi mốc cả hai hoặc không trục
    /// nào. `Ok` nghĩa là admission đã cấp **và đã ghi mốc**
    /// (tiêu hao kể cả login attempt phía sau thất bại; không hoàn,
    /// không reset khi thành công, không idempotent — cấm
    /// retry mù, doc module).
    ///
    /// # Errors
    /// [`LoginAttemptRateLimitError`] generic duy nhất cho
    /// mọi lý do chối: chạm trần trục, đầy trần số khóa,
    /// poison, tràn arithmetic. Không phân biệt trục, không
    /// `retry_after`.
    pub fn admit_login_attempt(
        &self,
        device: LoginAttemptDeviceKey,
        ip: LoginAttemptIpKey,
        server_now: UnixSeconds,
    ) -> Result<(), LoginAttemptRateLimitError> {
        let now = server_now.get();
        // Checked trước khi chạm trạng thái: tràn là generic,
        // không ghi/prune dở dang.
        let cutoff = now
            .checked_sub(LOGIN_ATTEMPT_WINDOW_SECS)
            .ok_or(LoginAttemptRateLimitError)?;
        // Digest toàn 0 là hằng số mặc định kinh điển cho
        // request thiếu định danh: chối generic trước khi
        // chạm trạng thái, không ghi mốc (doc module).
        if device.0 == [0u8; 32] || ip.0 == [0u8; 32] {
            return Err(LoginAttemptRateLimitError);
        }
        let mut inner = self.inner.lock().map_err(|_| LoginAttemptRateLimitError)?;
        // Hot path: chỉ prune đúng hai khóa được chạm, không
        // quét toàn trục, không xóa quota khóa khác.
        prune_touched(&mut inner.device, &device.0, cutoff);
        prune_touched(&mut inner.ip, &ip.0, cutoff);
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
        // Chối chắc chắn ở bất kỳ trục nào thì chối ngay,
        // không quét trục nào khác một cách thừa.
        if device_room == AxisRoom::Denied || ip_room == AxisRoom::Denied {
            return Err(LoginAttemptRateLimitError);
        }
        // Chỉ trục đầy trần số khóa cần khóa mới mới quét
        // toàn trục; watermark chặn quét lại ở cùng cutoff.
        if device_room == AxisRoom::NeedsSweep {
            sweep_axis(&mut inner.device, cutoff);
        }
        if ip_room == AxisRoom::NeedsSweep {
            sweep_axis(&mut inner.ip, cutoff);
        }
        // Kiểm cả hai trước khi ghi bất kỳ trục nào: chối là
        // không trục nào bị ghi.
        if axis_room(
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
            return Err(LoginAttemptRateLimitError);
        }
        record_stamp(&mut inner.device, device.0, now);
        record_stamp(&mut inner.ip, ip.0, now);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn at(secs: i64) -> UnixSeconds {
        UnixSeconds::new(1_700_000_000 + secs)
    }

    fn digest(seed: u32) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&seed.to_be_bytes());
        bytes[31] = 0xA5;
        bytes
    }

    fn device_key(seed: u32) -> LoginAttemptDeviceKey {
        LoginAttemptDeviceKey::from_server_derived_digest(digest(seed))
    }

    fn ip_key(seed: u32) -> LoginAttemptIpKey {
        LoginAttemptIpKey::from_server_derived_digest(digest(1_000_000 + seed))
    }

    fn limiter(max_device: usize, max_ip: usize) -> LoginAttemptRateLimiter {
        LoginAttemptRateLimiter::new(
            LoginAttemptRateLimiterLimits::new(max_device, max_ip).unwrap(),
        )
    }

    fn big_limiter() -> LoginAttemptRateLimiter {
        limiter(4096, 4096)
    }

    fn admit(
        limiter: &LoginAttemptRateLimiter,
        device: u32,
        ip: u32,
        secs: i64,
    ) -> Result<(), LoginAttemptRateLimitError> {
        limiter.admit_login_attempt(device_key(device), ip_key(ip), at(secs))
    }

    #[test]
    fn cto_caps_pinned_literal() {
        assert_eq!(LOGIN_ATTEMPT_MAX_PER_DEVICE_PER_HOUR, 20);
        assert_eq!(LOGIN_ATTEMPT_MAX_PER_IP_PER_HOUR, 60);
        assert_eq!(LOGIN_ATTEMPT_WINDOW_SECS, 3_600);
        assert_eq!(DEVICE_AXIS_CAP, 20);
        assert_eq!(IP_AXIS_CAP, 60);
    }

    fn assert_generic(error: LoginAttemptRateLimitError) {
        assert_eq!(error.public_code(), "auth.not_available");
        assert_eq!(error.public_code(), duovault_contracts::AUTH_NOT_AVAILABLE);
        assert_eq!(format!("{error:?}"), "LoginAttemptRateLimitError");
        assert_eq!(format!("{error}"), "auth not available");
        assert!(std::error::Error::source(&error).is_none());
    }

    #[test]
    fn device_axis_half_open_boundary() {
        let limiter = big_limiter();
        for i in 0..DEVICE_AXIS_CAP as u32 {
            admit(&limiter, 1, 100 + i, 0).unwrap();
        }
        assert_generic(admit(&limiter, 1, 200, 0).unwrap_err());
        assert_generic(admit(&limiter, 1, 200, 3599).unwrap_err());
        // Đúng oldest + 3_600: mốc cũ hết đếm.
        admit(&limiter, 1, 200, 3600).unwrap();
    }

    #[test]
    fn ip_axis_half_open_boundary() {
        let limiter = big_limiter();
        for i in 0..IP_AXIS_CAP as u32 {
            admit(&limiter, 100 + i, 7, 0).unwrap();
        }
        assert_generic(admit(&limiter, 200, 7, 3599).unwrap_err());
        admit(&limiter, 200, 7, 3600).unwrap();
    }

    #[test]
    fn atomic_device_full_records_nothing_on_ip() {
        let limiter = big_limiter();
        for i in 0..DEVICE_AXIS_CAP as u32 {
            admit(&limiter, 1, 100 + i, 0).unwrap();
        }
        // Thiết bị đầy: chối, IP 999 không bị ghi mốc.
        assert!(admit(&limiter, 1, 999, 10).is_err());
        for i in 0..IP_AXIS_CAP as u32 {
            admit(&limiter, 300 + i, 999, 10).unwrap();
        }
        assert!(admit(&limiter, 400, 999, 10).is_err());
    }

    #[test]
    fn atomic_ip_full_records_nothing_on_device() {
        let limiter = big_limiter();
        for i in 0..IP_AXIS_CAP as u32 {
            admit(&limiter, 100 + i, 7, 0).unwrap();
        }
        assert!(admit(&limiter, 999, 7, 10).is_err());
        for i in 0..DEVICE_AXIS_CAP as u32 {
            admit(&limiter, 999, 500 + i, 10).unwrap();
        }
        assert!(admit(&limiter, 999, 600, 10).is_err());
    }

    #[test]
    fn rejected_admission_does_not_extend_window() {
        let limiter = big_limiter();
        for i in 0..DEVICE_AXIS_CAP as u32 {
            admit(&limiter, 1, 100 + i, 0).unwrap();
        }
        for secs in [1000, 2000, 3599] {
            assert!(admit(&limiter, 1, 200, secs).is_err());
        }
        admit(&limiter, 1, 200, 3600).unwrap();
    }

    #[test]
    fn clock_backwards_future_stamps_still_count() {
        let limiter = big_limiter();
        for i in 0..DEVICE_AXIS_CAP as u32 {
            admit(&limiter, 1, 100 + i, 10_000).unwrap();
        }
        // Đồng hồ lùi: mốc tương lai vẫn đếm, không prune.
        assert!(admit(&limiter, 1, 200, 0).is_err());
        admit(&limiter, 1, 200, 13_600).unwrap();
    }

    #[test]
    fn future_strange_call_does_not_erase_other_keys_quota() {
        let limiter = big_limiter();
        for i in 0..DEVICE_AXIS_CAP as u32 {
            admit(&limiter, 1, 100 + i, 0).unwrap();
        }
        // Call khóa lạ ở mốc tương lai xa không xóa quota
        // khóa 1 khi đồng hồ quay lui.
        admit(&limiter, 2, 200, 1_000_000).unwrap();
        assert!(admit(&limiter, 1, 201, 100).is_err());
    }

    #[test]
    fn key_capacity_full_fail_closed_no_evict_sweep_releases() {
        let limiter = limiter(2, 4096);
        admit(&limiter, 1, 10, 0).unwrap();
        admit(&limiter, 2, 11, 0).unwrap();
        // Đầy trần khóa thiết bị: khóa mới chối, không evict
        // khóa cũ (khóa cũ vẫn dùng được quota của nó).
        assert_generic(admit(&limiter, 3, 12, 100).unwrap_err());
        admit(&limiter, 1, 12, 100).unwrap();
        // Sau cửa sổ, quét toàn trục thu hồi khóa hết hạn.
        admit(&limiter, 3, 12, 3601).unwrap();
    }

    #[test]
    fn atomic_key_capacity_full_records_nothing_on_other_axis() {
        let limiter = limiter(1, 4096);
        admit(&limiter, 1, 10, 0).unwrap();
        assert!(admit(&limiter, 2, 999, 10).is_err());
        // IP 999 không bị ghi mốc từ lần chối trên: thiết bị 1
        // (còn quota) qua IP 999 đủ trần thiết bị, lần kế chối vì trần
        // thiết bị chứ không phải IP đã bị ghi lén.
        for _ in 0..DEVICE_AXIS_CAP - 1 {
            admit(&limiter, 1, 999, 10).unwrap();
        }
        assert!(admit(&limiter, 1, 999, 10).is_err());
    }

    #[test]
    fn ip_key_capacity_full_fail_closed() {
        let limiter = limiter(4096, 1);
        admit(&limiter, 1, 10, 0).unwrap();
        assert!(admit(&limiter, 2, 11, 10).is_err());
        admit(&limiter, 2, 10, 10).unwrap();
    }

    #[test]
    fn watermark_blocks_resweep_at_same_or_lower_cutoff() {
        let limiter = limiter(1, 4096);
        admit(&limiter, 1, 10, 0).unwrap();
        // Đầy trần, quét ở cutoff 100-3600 không thu hồi gì,
        // watermark đặt; chối lặp cùng/thấp cutoff vẫn chối.
        assert!(admit(&limiter, 2, 11, 100).is_err());
        assert!(admit(&limiter, 2, 11, 100).is_err());
        assert!(admit(&limiter, 2, 11, 50).is_err());
        // Khóa cũ hết hạn: cutoff cao hơn quét thu hồi.
        admit(&limiter, 2, 11, 3601).unwrap();
    }

    #[test]
    fn clock_backwards_new_key_invalidates_watermark() {
        // Trần 3 khóa thiết bị.
        let limiter = limiter(3, 4096);
        admit(&limiter, 1, 100, 100).unwrap();
        admit(&limiter, 2, 101, 0).unwrap();
        admit(&limiter, 3, 102, 0).unwrap();
        // t=3600 (cutoff t=0): đầy trần + khóa mới → quét thu
        // hồi thiết bị 2, 3, ghi thiết bị 4; còn 2/3 khóa,
        // watermark = mốc t=0.
        admit(&limiter, 4, 103, 3600).unwrap();
        assert_eq!(
            limiter.inner.lock().unwrap().device.swept_cutoff,
            Some(at(0).get())
        );
        // Đồng hồ lùi sâu: khóa thiết bị 5 mới ghi mốc t=-100
        // (<= watermark) lấp đầy trần 3/3 và hủy watermark, vì
        // khóa này hết hạn toàn bộ ở cutoff t=0.
        admit(&limiter, 5, 104, -100).unwrap();
        assert_eq!(limiter.inner.lock().unwrap().device.swept_cutoff, None);
        // Quay lại đúng cutoff t=0: phải quét lại (không bị
        // watermark cũ chặn) thu hồi thiết bị 5, thiết bị 6
        // qua; khóa mới nữa lại đầy trần.
        admit(&limiter, 6, 105, 3600).unwrap();
        assert_generic(admit(&limiter, 7, 106, 3600).unwrap_err());
    }

    #[test]
    fn limits_constructor_rejects_zero_each_axis() {
        assert_generic(LoginAttemptRateLimiterLimits::new(0, 1).unwrap_err());
        assert_generic(LoginAttemptRateLimiterLimits::new(1, 0).unwrap_err());
        assert!(LoginAttemptRateLimiterLimits::new(1, 1).is_ok());
    }

    #[test]
    fn i64_extremes_checked_no_panic() {
        let limiter = big_limiter();
        let admit_at = |device: u32, ip: u32, now: i64| {
            limiter.admit_login_attempt(device_key(device), ip_key(ip), UnixSeconds::new(now))
        };
        // cutoff tràn ở đáy i64: generic, không ghi gì.
        assert_generic(admit_at(1, 1, i64::MIN).unwrap_err());
        assert_generic(admit_at(1, 1, i64::MIN + 3599).unwrap_err());
        // Đúng MIN+3600 cutoff = MIN, qua; lần tràn trước
        // không ghi nên quota còn nguyên đủ trần thiết bị.
        admit_at(1, 1, i64::MIN + 3600).unwrap();
        for i in 0..DEVICE_AXIS_CAP as u32 - 1 {
            admit_at(1, 10 + i, i64::MIN + 3600).unwrap();
        }
        assert_generic(admit_at(1, 20, i64::MIN + 3600).unwrap_err());

        // Đỉnh i64: ghi/đếm bình thường, không panic; mốc MAX
        // vẫn đếm khi đồng hồ ở MAX-1 (tương lai).
        let limiter = big_limiter();
        let admit_at = |device: u32, ip: u32, now: i64| {
            limiter.admit_login_attempt(device_key(device), ip_key(ip), UnixSeconds::new(now))
        };
        for i in 0..DEVICE_AXIS_CAP as u32 {
            admit_at(1, 100 + i, i64::MAX).unwrap();
        }
        assert_generic(admit_at(1, 110, i64::MAX).unwrap_err());
        assert_generic(admit_at(1, 111, i64::MAX - 1).unwrap_err());
    }

    #[test]
    fn zero_digest_rejected_generic_records_nothing() {
        let limiter = big_limiter();
        assert_generic(
            limiter
                .admit_login_attempt(
                    LoginAttemptDeviceKey::from_server_derived_digest([0u8; 32]),
                    ip_key(1),
                    at(0),
                )
                .unwrap_err(),
        );
        assert_generic(
            limiter
                .admit_login_attempt(
                    device_key(1),
                    LoginAttemptIpKey::from_server_derived_digest([0u8; 32]),
                    at(0),
                )
                .unwrap_err(),
        );
        // Không ghi mốc: quota khóa thật còn nguyên đủ trần.
        for i in 0..DEVICE_AXIS_CAP as u32 {
            admit(&limiter, 1, 100 + i, 0).unwrap();
        }
        assert!(admit(&limiter, 1, 200, 0).is_err());
    }

    #[test]
    fn poison_fail_closed_generic() {
        let limiter = Arc::new(big_limiter());
        let poisoner = Arc::clone(&limiter);
        let _ = std::thread::spawn(move || {
            let _guard = poisoner.inner.lock().unwrap();
            panic!("poison");
        })
        .join();
        assert_generic(admit(&limiter, 1, 1, 0).unwrap_err());
    }

    #[test]
    fn debug_surface_redacted() {
        assert_eq!(format!("{:?}", device_key(1)), "LoginAttemptDeviceKey(..)");
        assert_eq!(format!("{:?}", ip_key(1)), "LoginAttemptIpKey(..)");
        assert_eq!(
            format!("{:?}", LoginAttemptRateLimiterLimits::new(1, 2).unwrap()),
            "LoginAttemptRateLimiterLimits(..)"
        );
        assert_eq!(
            format!("{:?}", big_limiter()),
            "LoginAttemptRateLimiter(..)"
        );
    }

    #[test]
    fn concurrency_same_pair_exactly_device_cap_admitted() {
        let limiter = Arc::new(big_limiter());
        let mut handles = Vec::new();
        for i in 0..40 {
            let limiter = Arc::clone(&limiter);
            handles.push(std::thread::spawn(move || {
                limiter
                    .admit_login_attempt(device_key(1), ip_key(100 + i), at(0))
                    .is_ok()
            }));
        }
        let admitted = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|ok| *ok)
            .count();
        assert_eq!(admitted, DEVICE_AXIS_CAP);
    }

    #[test]
    fn concurrency_same_ip_exactly_ip_cap_admitted() {
        let limiter = Arc::new(big_limiter());
        let mut handles = Vec::new();
        for i in 0..96 {
            let limiter = Arc::clone(&limiter);
            handles.push(std::thread::spawn(move || {
                limiter
                    .admit_login_attempt(device_key(100 + i), ip_key(7), at(0))
                    .is_ok()
            }));
        }
        let admitted = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|ok| *ok)
            .count();
        assert_eq!(admitted, IP_AXIS_CAP);
    }
}
