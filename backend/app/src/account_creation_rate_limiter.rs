//! Rate-limit genesis (tạo tài khoản) fake, đứng trước
//! [`crate::account_creation_endpoint`] fake: facade gọi
//! component này đúng một lần, việc đầu tiên trong
//! `create_account`, trước prepare/plan/mọi khóa store;
//! exact-retry sau commit không qua component này. Vẫn chưa
//! router/`main`/HTTP/DTO, domain không gọi component này.
//!
//! # Phạm vi hẹp (hợp đồng, CTO-AUTH-01 bổ sung 24/12/2026)
//!
//! - Chỉ gác **thử genesis**: một admission nguyên tử trên hai
//!   trục độc lập — thiết bị trình diện tối đa
//!   [`ACCOUNT_CREATION_MAX_PER_DEVICE_PER_HOUR`]/giờ, IP nguồn
//!   tối đa [`ACCOUNT_CREATION_MAX_PER_IP_PER_HOUR`]/giờ — cửa
//!   sổ trượt nửa mở `(now - 3_600, now]`
//!   ([`ACCOUNT_CREATION_WINDOW_SECS`], hằng CTO-AUTH-01 ở
//!   `duovault_domain::cto_policy`, không hằng bịa tại đây,
//!   không alias hằng OTP). Đúng `oldest + 3_600` mốc cũ nhất
//!   hết đếm, qua lại được. Chạm trần **không phải lockout**
//!   tài khoản và không tạo audit kind mới.
//! - **Không trục email/tài khoản/operation/toàn cục, có chủ
//!   đích**: genesis nằm sau OTP (email đã bị gác ở phát hành
//!   challenge + assertion gắn mục đích), trục email đếm trước
//!   plan chỉ tạo khóa-nạn-nhân mới cho kẻ biết email nạn
//!   nhân; trục toàn cục là tự DoS; account/operation ID mint
//!   tươi tự do nên vô dụng. Không trần ngày trong slice này:
//!   nuôi tài khoản nhỏ giọt/disposable email là residual G1.
//! - Khóa trục là digest mờ do server suy ra, hai newtype
//!   riêng ([`AccountCreationDeviceKey`],
//!   [`AccountCreationIpKey`]) không hoán đổi chéo được ở mức
//!   kiểu, trường private, `Debug` che, constructor
//!   server-named. Không lưu định danh thiết bị/IP thô.
//!   Trung thực: constructor `pub(crate)` sealed ngoài crate,
//!   trong crate vẫn chỉ là kỷ luật call-site, facade không đối
//!   chiếu được khóa với `device_id`/IP thật của request; mã
//!   trong crate gọi constructor với digest tự chế thì tự chọn
//!   khóa của mình (suy digest HMAC tương lai trong lib crate). Digest phải **domain-separate**
//!   khỏi digest OTP cùng thiết bị/IP (chống tương quan chéo
//!   component); thuật toán/khóa/xoay khóa chưa chốt G1/G2
//!   (không khóa crypto tại đây). Cấm digest hằng số dùng
//!   chung cho request thiếu định danh thiết bị — sẽ thành
//!   trần toàn cục tự DoS; digest toàn 0 bị chối generic ở
//!   admission như hàng rào rẻ chống hằng số mặc định. Digest
//!   hai trục cũng phải domain-separate lẫn nhau (cùng một
//!   derivation cho thiết bị và IP thì trục IP không bao giờ
//!   gộp được, lách trần IP). IP thật chỉ sau proxy tin cậy +
//!   gộp biểu diễn tương đương là kỷ luật call-site residual.
//!   Trục thiết bị trình diện giả mạo/xoay được: thiết bị
//!   genesis chưa có trong sổ nên không đối chiếu xác thực
//!   được, cơ chế định danh tiền-xác-thực/attestation chưa
//!   chốt G1 — xoay định danh lách trục thiết bị, IP là trục
//!   cứng duy nhất; trình định danh nạn nhân đốt quota thiết
//!   bị nạn nhân bằng thử rác trước plan (admission trước
//!   kiểm khẳng định, không hoàn) và IP dùng chung
//!   NAT/CGNAT chạm trần 20/giờ chặn cả người thật cùng IP,
//!   mỗi lần bị chặn khẳng định OTP/vault vẫn cháy (đốt kép
//!   quota OTP phía email) — đánh đổi admission-first đã
//!   chấp nhận, residual G1.
//! - Một [`AccountCreationRateLimiter::admit_account_creation`]
//!   = hai khóa + `server_now` (giờ server, facade lấy
//!   `request.now`), một `Mutex` duy nhất cho cả hai trục:
//!   prune chỉ hai khóa được chạm → kiểm cả hai → ghi cả hai
//!   hoặc không trục nào. Không closure/gọi ngoài trong khóa.
//!   Poison fail-closed lỗi generic. Chỉ admission được cấp
//!   mới ghi mốc; bị chối không ghi (không kéo dài cửa sổ).
//!   Admission tiêu hao ngay khi cấp kể cả plan reject/
//!   capacity/poison phía sau — không API hoàn/reset, thành
//!   công genesis cũng không reset bộ đếm. Đồng hồ lùi: mốc
//!   tương lai vẫn đếm, chỉ prune mốc `<= now - 3_600`.
//!   Arithmetic checked: tràn là lỗi generic, không panic.
//! - **Không idempotent, cấm retry mù**: gọi lại là admission
//!   mới và đếm thêm. Exact-retry sau commit ở facade bypass
//!   hẳn component này (không gọi) nên không đốt quota; tần
//!   suất exact-retry chống lạm dụng là nghĩa vụ tầng
//!   HTTP/call-site tương lai.
//! - Lỗi duy nhất [`AccountCreationRateLimitError`],
//!   `public_code` `account.creation_not_available` (khớp hằng
//!   contracts `ACCOUNT_CREATION_NOT_AVAILABLE`), không
//!   `source()`, `Debug`/`Display` che, không phân biệt
//!   trục/lý do, không `retry_after` (không oracle trục nào
//!   chạm trần hay khi nào mở lại). Facade ánh xạ lỗi này vào
//!   đúng lỗi generic của facade tại biên.
//! - Đồng hồ: `server_now` phải là giờ server đơn điệu, hợp
//!   lệ (kỷ luật call-site). Mốc tương lai vẫn đếm và không
//!   có trần horizon: một bước nhảy đồng hồ server vượt xa
//!   cửa sổ (NTP step) poison mọi khóa admission trong bước
//!   nhảy — đầy quota tại mọi `now` thực tế, chiếm slot trần
//!   khóa không sweep được, chỉ restart mới hết. Sanity
//!   bound/đơn điệu hóa giờ server là residual G1.
//! - Bounded: mỗi khóa tối đa trần trục mốc; trần số khóa mỗi
//!   trục do server cấu hình tường minh qua
//!   [`AccountCreationRateLimiterLimits`] (chối 0, không
//!   `Default`). Hot path chỉ prune mốc hết cửa sổ của đúng
//!   hai khóa được chạm; khóa hết hạn chưa được chạm vẫn
//!   chiếm chỗ trong trần tới khi trục đầy trần số khóa **và**
//!   call cần khóa mới trên trục đó: chỉ lúc ấy mới quét toàn
//!   trục đó thu hồi khóa hết hạn, mỗi trục giữ watermark
//!   cutoff lần quét gần nhất (call chối lặp ở cùng cutoff hay
//!   thấp hơn không quét lại; khóa mới ghi mốc `<= watermark`
//!   khi đồng hồ lùi hủy watermark trục đó). Đầy trần số khóa
//!   sau quét là chối generic fail-closed, **không evict**
//!   (evict là reset quota của kẻ tấn công); đánh đổi trung
//!   thực: xoay khóa ồ ạt lấp trần sẽ chối cả người thật tới
//!   khi mốc cũ hết cửa sổ — trần khóa đủ lớn +
//!   persistence/chia sẻ đa tiến trình là residual G1, fake
//!   này một tiến trình, restart mất bộ đếm, đa instance chia
//!   quota. Trần số khóa không có trần trên trong code: chọn
//!   quá lớn thì bound bộ nhớ chỉ còn là cấu hình (xoay khóa
//!   gây OOM), server phải sizing tường minh; hai tham số
//!   trần khóa cùng kiểu `usize` hoán đổi lặng lẽ được ở
//!   call-site, thứ tự thiết bị → IP là kỷ luật đọc code.
//! - Residual CPU/sizing + ngoại lệ sweep: hot path chỉ prune
//!   hai khóa được chạm nên call khóa lạ ở mốc tương lai
//!   không xóa quota khóa khác khi đồng hồ quay lui — ngoại
//!   lệ duy nhất là lần quét toàn trục lúc đầy trần khóa thu
//!   hồi mốc hết hạn theo cutoff của chính lần quét đó, kể cả
//!   mốc của khóa không được chạm chưa hết hạn toàn bộ; nếu
//!   đồng hồ sau đó quay lui vào trong cửa sổ, quota khóa đó
//!   đã bị xóa một phần và admission vượt trần danh nghĩa
//!   trong cửa sổ thật có thể xảy ra (đánh đổi bounded không
//!   tránh được, mirror limiter OTP). Quét toàn trục tốn
//!   O(trần số khóa × trần trục) dưới `Mutex` nhưng chỉ khi
//!   trục đầy và tối đa một lần cho mỗi cutoff tăng dần trên
//!   trục đó; với giờ server thật cutoff tăng theo giây nên
//!   trần thực tế khoảng một lần quét/giây/trục khi đầy — kẻ
//!   tấn công không ép quét nhanh hơn đồng hồ server, nhưng
//!   trần khóa càng lớn sweep càng dài, chặn mọi admission
//!   trong lúc quét. Server phải chọn trần số khóa cân bằng
//!   bộ nhớ (mỗi khóa: digest 32 byte, tối đa trần trục mốc,
//!   overhead hash map; map giữ high-water sau sweep) với
//!   thời gian giữ `Mutex` của một lần quét và nguy cơ chối
//!   người thật khi trần bị lấp. Đo/sizing trên tải thật là
//!   residual G1.
//! - Residual timing: limiter-chặn nhanh hơn plan-reject là
//!   oracle thời gian còn lại như facade đã ghi, không tuyên
//!   bố constant-time; quét toàn trục lúc đầy trần khóa còn
//!   là oracle timing mạnh hơn (khóa mới + map đầy quét
//!   mili-giây dưới `Mutex` so với khóa cũ chạm trần/plan-
//!   reject) lộ tồn tại khóa/map đầy. Slice này chỉ đóng nửa "rate-limit
//!   đứng trước facade" ở tầng fake: **BLOCK expose HTTP
//!   genesis vẫn nguyên** tới khi có luồng xác thực thật +
//!   chống lạm dụng tầng HTTP + persistence limiter.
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
//! use duovault_app::account_creation_rate_limiter::{
//!     AccountCreationDeviceKey, AccountCreationIpKey,
//!     AccountCreationRateLimiter,
//! };
//! use duovault_domain::invite::UnixSeconds;
//! fn swapped(
//!     limiter: &AccountCreationRateLimiter,
//!     device: AccountCreationDeviceKey,
//!     ip: AccountCreationIpKey,
//! ) {
//!     let _ = limiter.admit_account_creation(ip, device, UnixSeconds::new(0));
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::account_creation_rate_limiter::AccountCreationIpKey;
//! let _minted = AccountCreationIpKey::from_server_derived_digest([0u8; 32]);
//! ```
//!
//! ```compile_fail
//! use duovault_app::account_creation_rate_limiter::AccountCreationDeviceKey;
//! let _minted = AccountCreationDeviceKey::from_server_derived_digest([0u8; 32]);
//! ```
//!
//! ```compile_fail
//! use duovault_app::account_creation_rate_limiter::{
//!     AccountCreationRateLimiter, AccountCreationRateLimiterLimits,
//! };
//! fn defaults() {
//!     let _ = AccountCreationRateLimiter::default();
//!     let _ = AccountCreationRateLimiterLimits::default();
//! }
//! ```

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

use duovault_domain::cto_policy::{
    ACCOUNT_CREATION_MAX_PER_DEVICE_PER_HOUR, ACCOUNT_CREATION_MAX_PER_IP_PER_HOUR,
    ACCOUNT_CREATION_WINDOW_SECS,
};
use duovault_domain::invite::UnixSeconds;

const DEVICE_AXIS_CAP: usize = ACCOUNT_CREATION_MAX_PER_DEVICE_PER_HOUR as usize;
const IP_AXIS_CAP: usize = ACCOUNT_CREATION_MAX_PER_IP_PER_HOUR as usize;

/// Lỗi rate-limit genesis duy nhất, generic không chi tiết:
/// chạm trần bất kỳ trục nào, đầy trần số khóa, poison, tràn
/// arithmetic và cấu hình 0 đều cùng một lỗi này.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AccountCreationRateLimitError;

impl AccountCreationRateLimitError {
    /// Mã công khai generic duy nhất, khớp hằng contracts
    /// `ACCOUNT_CREATION_NOT_AVAILABLE`.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        "account.creation_not_available"
    }
}

impl fmt::Debug for AccountCreationRateLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountCreationRateLimitError")
    }
}

impl fmt::Display for AccountCreationRateLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("account creation not available")
    }
}

impl std::error::Error for AccountCreationRateLimitError {}

/// Khóa trục thiết bị trình diện: digest mờ server suy ra,
/// domain-separate khỏi digest OTP (doc module). Không
/// chứa/lộ định danh thô.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AccountCreationDeviceKey([u8; 32]);

impl AccountCreationDeviceKey {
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

impl fmt::Debug for AccountCreationDeviceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountCreationDeviceKey(..)")
    }
}

/// Khóa trục IP nguồn: digest mờ server suy ra từ IP thật sau
/// proxy tin cậy, domain-separate khỏi digest OTP (doc
/// module). Không chứa/lộ IP thô.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AccountCreationIpKey([u8; 32]);

impl AccountCreationIpKey {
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

impl fmt::Debug for AccountCreationIpKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountCreationIpKey(..)")
    }
}

/// Trần số khóa lưu tối đa mỗi trục, server cấu hình tường
/// minh; không `Default`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AccountCreationRateLimiterLimits {
    max_device_keys: usize,
    max_ip_keys: usize,
}

impl AccountCreationRateLimiterLimits {
    /// Dựng trần số khóa hai trục.
    ///
    /// # Errors
    /// [`AccountCreationRateLimitError`] generic nếu bất kỳ
    /// trần nào bằng 0.
    pub const fn new(
        max_device_keys: usize,
        max_ip_keys: usize,
    ) -> Result<Self, AccountCreationRateLimitError> {
        if max_device_keys == 0 || max_ip_keys == 0 {
            return Err(AccountCreationRateLimitError);
        }
        Ok(Self {
            max_device_keys,
            max_ip_keys,
        })
    }
}

impl fmt::Debug for AccountCreationRateLimiterLimits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountCreationRateLimiterLimits(..)")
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

/// Rate-limiter genesis fake hai trục, một `Mutex` nguyên tử
/// (hợp đồng ở doc module). Đã nối vào facade genesis fake,
/// chưa router/`main`/HTTP.
pub struct AccountCreationRateLimiter {
    limits: AccountCreationRateLimiterLimits,
    inner: Mutex<Inner>,
}

impl fmt::Debug for AccountCreationRateLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountCreationRateLimiter(..)")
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

impl AccountCreationRateLimiter {
    /// Dựng limiter từ trần số khóa server cấu hình; không
    /// `Default`, trần trục/giờ lấy từ hằng CTO-AUTH-01 bổ
    /// sung 24/12/2026.
    #[must_use]
    pub fn new(limits: AccountCreationRateLimiterLimits) -> Self {
        Self {
            limits,
            inner: Mutex::new(Inner::default()),
        }
    }

    /// Xin admission thử genesis một lần: nguyên tử prune hai
    /// khóa được chạm → kiểm cả hai trục (quét toàn trục chỉ
    /// khi trục đó đầy trần số khóa và cần khóa mới, theo
    /// watermark cutoff) → ghi mốc cả hai hoặc không trục
    /// nào. `Ok` nghĩa là admission đã cấp **và đã ghi mốc**
    /// (tiêu hao kể cả genesis phía sau thất bại; không hoàn,
    /// không reset khi thành công, không idempotent — cấm
    /// retry mù, doc module).
    ///
    /// # Errors
    /// [`AccountCreationRateLimitError`] generic duy nhất cho
    /// mọi lý do chối: chạm trần trục, đầy trần số khóa,
    /// poison, tràn arithmetic. Không phân biệt trục, không
    /// `retry_after`.
    pub fn admit_account_creation(
        &self,
        device: AccountCreationDeviceKey,
        ip: AccountCreationIpKey,
        server_now: UnixSeconds,
    ) -> Result<(), AccountCreationRateLimitError> {
        let now = server_now.get();
        // Checked trước khi chạm trạng thái: tràn là generic,
        // không ghi/prune dở dang.
        let cutoff = now
            .checked_sub(ACCOUNT_CREATION_WINDOW_SECS)
            .ok_or(AccountCreationRateLimitError)?;
        // Digest toàn 0 là hằng số mặc định kinh điển cho
        // request thiếu định danh: chối generic trước khi
        // chạm trạng thái, không ghi mốc (doc module).
        if device.0 == [0u8; 32] || ip.0 == [0u8; 32] {
            return Err(AccountCreationRateLimitError);
        }
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| AccountCreationRateLimitError)?;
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
            return Err(AccountCreationRateLimitError);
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
            return Err(AccountCreationRateLimitError);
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

    fn device_key(seed: u32) -> AccountCreationDeviceKey {
        AccountCreationDeviceKey::from_server_derived_digest(digest(seed))
    }

    fn ip_key(seed: u32) -> AccountCreationIpKey {
        AccountCreationIpKey::from_server_derived_digest(digest(1_000_000 + seed))
    }

    fn limiter(max_device: usize, max_ip: usize) -> AccountCreationRateLimiter {
        AccountCreationRateLimiter::new(
            AccountCreationRateLimiterLimits::new(max_device, max_ip).unwrap(),
        )
    }

    fn big_limiter() -> AccountCreationRateLimiter {
        limiter(4096, 4096)
    }

    fn admit(
        limiter: &AccountCreationRateLimiter,
        device: u32,
        ip: u32,
        secs: i64,
    ) -> Result<(), AccountCreationRateLimitError> {
        limiter.admit_account_creation(device_key(device), ip_key(ip), at(secs))
    }

    fn assert_generic(error: AccountCreationRateLimitError) {
        assert_eq!(error.public_code(), "account.creation_not_available");
        assert_eq!(format!("{error:?}"), "AccountCreationRateLimitError");
        assert_eq!(format!("{error}"), "account creation not available");
        assert!(std::error::Error::source(&error).is_none());
    }

    #[test]
    fn device_axis_half_open_boundary() {
        let limiter = big_limiter();
        for i in 0..5 {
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
        for i in 0..20 {
            admit(&limiter, 100 + i, 7, 0).unwrap();
        }
        assert_generic(admit(&limiter, 200, 7, 3599).unwrap_err());
        admit(&limiter, 200, 7, 3600).unwrap();
    }

    #[test]
    fn atomic_device_full_records_nothing_on_ip() {
        let limiter = big_limiter();
        for i in 0..5 {
            admit(&limiter, 1, 100 + i, 0).unwrap();
        }
        // Thiết bị đầy: chối, IP 999 không bị ghi mốc.
        assert!(admit(&limiter, 1, 999, 10).is_err());
        for i in 0..20 {
            admit(&limiter, 300 + i, 999, 10).unwrap();
        }
        assert!(admit(&limiter, 400, 999, 10).is_err());
    }

    #[test]
    fn atomic_ip_full_records_nothing_on_device() {
        let limiter = big_limiter();
        for i in 0..20 {
            admit(&limiter, 100 + i, 7, 0).unwrap();
        }
        assert!(admit(&limiter, 999, 7, 10).is_err());
        for i in 0..5 {
            admit(&limiter, 999, 500 + i, 10).unwrap();
        }
        assert!(admit(&limiter, 999, 600, 10).is_err());
    }

    #[test]
    fn rejected_admission_does_not_extend_window() {
        let limiter = big_limiter();
        for i in 0..5 {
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
        for i in 0..5 {
            admit(&limiter, 1, 100 + i, 10_000).unwrap();
        }
        // Đồng hồ lùi: mốc tương lai vẫn đếm, không prune.
        assert!(admit(&limiter, 1, 200, 0).is_err());
        admit(&limiter, 1, 200, 13_600).unwrap();
    }

    #[test]
    fn future_strange_call_does_not_erase_other_keys_quota() {
        let limiter = big_limiter();
        for i in 0..5 {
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
        // (còn quota) qua IP 999 đủ 5 lần, lần 6 chối vì trần
        // thiết bị chứ không phải IP đã bị ghi lén.
        for _ in 0..4 {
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
        assert_generic(AccountCreationRateLimiterLimits::new(0, 1).unwrap_err());
        assert_generic(AccountCreationRateLimiterLimits::new(1, 0).unwrap_err());
        assert!(AccountCreationRateLimiterLimits::new(1, 1).is_ok());
    }

    #[test]
    fn i64_extremes_checked_no_panic() {
        let limiter = big_limiter();
        let admit_at = |device: u32, ip: u32, now: i64| {
            limiter.admit_account_creation(device_key(device), ip_key(ip), UnixSeconds::new(now))
        };
        // cutoff tràn ở đáy i64: generic, không ghi gì.
        assert_generic(admit_at(1, 1, i64::MIN).unwrap_err());
        assert_generic(admit_at(1, 1, i64::MIN + 3599).unwrap_err());
        // Đúng MIN+3600 cutoff = MIN, qua; lần tràn trước
        // không ghi nên quota còn nguyên đủ trần 5.
        admit_at(1, 1, i64::MIN + 3600).unwrap();
        for i in 0..4 {
            admit_at(1, 10 + i, i64::MIN + 3600).unwrap();
        }
        assert_generic(admit_at(1, 20, i64::MIN + 3600).unwrap_err());

        // Đỉnh i64: ghi/đếm bình thường, không panic; mốc MAX
        // vẫn đếm khi đồng hồ ở MAX-1 (tương lai).
        let limiter = big_limiter();
        let admit_at = |device: u32, ip: u32, now: i64| {
            limiter.admit_account_creation(device_key(device), ip_key(ip), UnixSeconds::new(now))
        };
        for i in 0..5 {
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
                .admit_account_creation(
                    AccountCreationDeviceKey::from_server_derived_digest([0u8; 32]),
                    ip_key(1),
                    at(0),
                )
                .unwrap_err(),
        );
        assert_generic(
            limiter
                .admit_account_creation(
                    device_key(1),
                    AccountCreationIpKey::from_server_derived_digest([0u8; 32]),
                    at(0),
                )
                .unwrap_err(),
        );
        // Không ghi mốc: quota khóa thật còn nguyên đủ trần.
        for i in 0..5 {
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
        assert_eq!(
            format!("{:?}", device_key(1)),
            "AccountCreationDeviceKey(..)"
        );
        assert_eq!(format!("{:?}", ip_key(1)), "AccountCreationIpKey(..)");
        assert_eq!(
            format!("{:?}", AccountCreationRateLimiterLimits::new(1, 2).unwrap()),
            "AccountCreationRateLimiterLimits(..)"
        );
        assert_eq!(
            format!("{:?}", big_limiter()),
            "AccountCreationRateLimiter(..)"
        );
    }

    #[test]
    fn concurrency_same_pair_exactly_device_cap_admitted() {
        let limiter = Arc::new(big_limiter());
        let mut handles = Vec::new();
        for i in 0..16 {
            let limiter = Arc::clone(&limiter);
            handles.push(std::thread::spawn(move || {
                limiter
                    .admit_account_creation(device_key(1), ip_key(100 + i), at(0))
                    .is_ok()
            }));
        }
        let admitted = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|ok| *ok)
            .count();
        assert_eq!(admitted, 5);
    }

    #[test]
    fn concurrency_same_ip_exactly_ip_cap_admitted() {
        let limiter = Arc::new(big_limiter());
        let mut handles = Vec::new();
        for i in 0..32 {
            let limiter = Arc::clone(&limiter);
            handles.push(std::thread::spawn(move || {
                limiter
                    .admit_account_creation(device_key(100 + i), ip_key(7), at(0))
                    .is_ok()
            }));
        }
        let admitted = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|ok| *ok)
            .count();
        assert_eq!(admitted, 20);
    }
}
