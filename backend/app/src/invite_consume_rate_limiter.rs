//! Rate-limit trình mã/link mời fake, tiền-resolver,
//! **đã nối composite fake**
//! [`crate::invite_presentation_endpoint`]: composite gọi
//! đúng một lần khi trình mã/link, sau cổng scope tươi,
//! trước seam resolve và `consume_invite` bind exact.
//! Resolver thật tương lai vẫn phải gọi đúng một lần trước
//! mọi lookup/hash-compare/mint assertion bên trong bước
//! sau admission (closure seam fake không chứng minh caller
//! không resolve eager — residual doc composite). **Không gác
//! `consume_invite` ở endpoint** (endpoint nhận assertion đã
//! bind exact invite; gác theo người nhận tại đó không chặn
//! đoán mã/link mà chỉ khóa exact-retry hợp lệ — doc
//! [`crate::invite_issue_rate_limiter`]). Chưa nối
//! resolver thật/router/`main`/HTTP/DTO; chưa có
//! mã/link/hash/resolver thật; domain không gọi component
//! này. Dữ liệu giả/in-memory một tiến trình, không phải
//! bằng chứng G1/production/AC nào, không tick gate/nâng
//! AC/khóa crypto/audit kind mới, và **không đóng residual**
//! cancel/reject/complete/consume-assertion (dưới).
//!
//! # Phạm vi hẹp (hợp đồng, CTO-AUTH-01 bổ sung 24/12/2026)
//!
//! - Chỉ gác **trình mã/link mời** tại resolver tương lai:
//!   một admission nguyên tử trên hai trục digest mờ độc
//!   lập — thiết bị trình diện tối đa
//!   [`INVITE_CONSUME_MAX_PER_DEVICE_PER_HOUR`]/giờ, IP nguồn
//!   tối đa [`INVITE_CONSUME_MAX_PER_IP_PER_HOUR`]/giờ — cửa
//!   sổ trượt nửa mở `(now - 3_600, now]`
//!   ([`INVITE_CONSUME_WINDOW_SECS`], hằng CTO-AUTH-01 ở
//!   `duovault_domain::cto_policy`, hằng riêng không alias
//!   hằng OTP/genesis/login/issue). Đúng `oldest + 3_600` mốc
//!   cũ nhất hết đếm; burst biên cửa sổ trượt tối đa 20 lần
//!   trình/thiết bị và 60 lần trình/IP trong một khoảng một
//!   giờ. Không trần ngày trong slice này: nhỏ giọt bền vững
//!   10/giờ/thiết bị và 30/giờ/IP là residual đã chấp nhận.
//!   Đây là **trần nguồn** chống lạm dụng/CPU, **không phải
//!   ngân sách đoán theo lời mời**: xoay thiết bị/IP (Sybil)
//!   nhân trần lên, nên nếu mã mời là **mã ngắn entropy
//!   thấp** thì bắt buộc chốt lại entropy/ngân sách đoán
//!   theo đích **trước khi nối dây** — trần này một mình
//!   không đủ bảo vệ mã ngắn. Chạm trần **không phải
//!   lockout** tài khoản/space/lời mời, không audit kind mới.
//! - **Không trục recipient/space/invite/code-hash/owner/
//!   email/session/toàn cục, có chủ đích**: trục theo đích
//!   (recipient/space/invite/code-hash/owner/email) cho kẻ
//!   biết đích xoay nguồn lấp trần khóa nạn nhân/lời mời
//!   thật khỏi tiêu hao lặp lại mỗi giờ (khóa-nạn-nhân), thêm
//!   oracle tồn tại/trạng thái lời mời, và ép lookup đích
//!   trước admission; ID/session mint tươi tự do vô dụng
//!   hoặc trình ID nạn nhân đốt quota nạn nhân; toàn cục tự
//!   DoS. Xoay tài khoản người nhận/Sybil không lách được
//!   hai trục nguồn này (nhưng xoay chính nguồn thì có —
//!   residual Sybil dưới).
//! - **Hợp đồng nối dây tương lai (bắt buộc, thứ tự cố
//!   định)**: parse rẻ có bound → kiểm scope tươi rẻ nếu
//!   luồng có xác thực (không lookup lời mời) → admission
//!   component này đúng **một lần** → lookup lời mời + so
//!   hash **constant-time** → mint assertion bind exact →
//!   `consume_invite` ở endpoint giữ nguyên không đổi.
//!   Admission đứng **trước lookup**: mã/link
//!   known/unknown/đã consumed/hết hạn tiêu quota **như
//!   nhau** (lookup trước admission là oracle liệt kê +
//!   tải DB/hash không gác). Khóa limiter nhả trước mọi
//!   khóa store (admission trả về rồi mới lookup/mint/gọi
//!   endpoint; không closure/gọi ngoài trong khóa limiter).
//! - **Outcome-blind**: admission được cấp = ghi mốc **cả
//!   hai trục nguyên tử** (một trục đầy thì không trục nào
//!   ghi), tiêu hao ngay khi cấp kể cả kết cục phía sau là
//!   mã sai/unknown/consumed/hết hạn/lệch bind/eligibility
//!   từ chối/store từ chối — **không hoàn** mọi kết cục,
//!   thành công **không reset** bộ đếm (hoàn/reset cho
//!   laundering quota dùng chung và biến admission thành
//!   oracle kết cục). Chối không ghi mốc/không kéo dài cửa
//!   sổ. **Không đếm failure-only** (đòi lookup trước
//!   admission — oracle + tải không gác, trên), **không
//!   bypass exact-retry**: mỗi lần trình mã/link, kể cả
//!   exact-retry cùng join intent/attempt, đếm thêm một mốc
//!   như lần trình mới — cấm retry mù ở caller; resolver
//!   vẫn phải resolve được lời mời đã consumed cho
//!   exact-retry phía sau admission, nhưng không đường nào
//!   miễn admission. Đồng hồ lùi: mốc tương lai vẫn đếm.
//!   Arithmetic checked, tràn generic không panic.
//! - Lỗi type riêng duy nhất [`InviteConsumeRateLimitError`],
//!   `public_code` đúng `invite.invalid` (khớp contracts
//!   `INVITE_INVALID`), không variant/`retry_after`/source/
//!   ID/mốc, `Debug`/`Display` che, không phân biệt
//!   trục/lý do. Không chạm contracts registry, không mã
//!   lỗi mới. `JoinLimitReached` (`invite.join_limit_reached`)
//!   chỉ được phân biệt ở endpoint **sau** admission + mã
//!   đúng + bind exact + eligibility — chạm trần nguồn
//!   không bao giờ lộ thành join-limit hay ngược lại.
//! - Khóa trục là digest mờ do server suy ra, hai newtype
//!   riêng ([`InviteConsumeDeviceKey`],
//!   [`InviteConsumeIpKey`]) không hoán đổi chéo được ở mức
//!   kiểu, trường private, `Debug` che, constructor
//!   server-named `pub(crate)` sealed ngoài crate. Không lưu
//!   định danh/IP thô. Trong crate constructor vẫn chỉ là kỷ
//!   luật call-site; digest phải
//!   **domain-separate** khỏi digest OTP/genesis/login ở cả
//!   hai trục và lẫn nhau (chống tương quan chéo, lách
//!   trần); thuật toán/khóa/xoay khóa chưa chốt G1/G2. Cấm
//!   digest hằng số cho request thiếu định danh thiết bị
//!   (thành trần toàn cục tự DoS; thiếu định danh là chối
//!   generic ở call-site tương lai, không tự chế khóa);
//!   digest toàn 0 bị chối generic ở admission. IP thật chỉ
//!   sau proxy tin cậy + gộp biểu diễn tương đương là kỷ
//!   luật call-site residual. Admission `pub` như limiter
//!   login, nhưng khóa mint `pub(crate)` sealed ngoài crate
//!   nên ngoài crate không tự nuôi admission được; resolver
//!   tương lai phải suy digest HMAC + mint + gọi admission
//!   trong lib crate này (mã trong crate gọi constructor với
//!   digest tự chế thì tự chọn khóa của mình — kỷ luật
//!   call-site, không phải bằng chứng mật mã).
//! - Bounded mirror limiter login/genesis: trần số khóa mỗi
//!   trục cấu hình tường minh qua
//!   [`InviteConsumeRateLimiterLimits`] (chối 0, không
//!   `Default`, không trần trên — chọn quá lớn bound bộ nhớ
//!   chỉ còn là cấu hình; hai tham số cùng `usize` hoán đổi
//!   lặng lẽ được, thứ tự thiết bị → IP là kỷ luật đọc
//!   code); mỗi khóa tối đa trần trục mốc; hot path prune
//!   chỉ hai khóa được chạm; quét toàn trục chỉ khi trục đó
//!   đầy trần số khóa + khóa mới, theo watermark cutoff
//!   (khóa mới ghi mốc `<= watermark` khi đồng hồ lùi hủy
//!   watermark); đầy sau quét chối generic fail-closed,
//!   **không evict**; một `Mutex` duy nhất cho cả hai trục;
//!   poison fail-closed generic. Đồng hồ server phải đơn
//!   điệu/hợp lệ (kỷ luật call-site): bước nhảy NTP vượt
//!   cửa sổ poison mọi khóa tới restart; sanity bound
//!   residual G1. Ngoại lệ prune (`prune_touched` +
//!   sweep): hot path prune hai khóa được chạm trước quyết
//!   định cấp/chối, nên call chạm khóa ở mốc tương lai rồi
//!   bị chối ở bước kiểm sau prune vẫn đã xóa mốc cũ
//!   `<= cutoff` của khóa được chạm; quét toàn trục lúc
//!   đầy còn prune cả khóa không được chạm theo cutoff của
//!   lần quét. Đồng hồ sau đó quay lui vào cửa sổ thật thì
//!   mốc đã xóa không trở lại, quota được cấp lại và có thể
//!   vượt trần danh nghĩa trong cửa sổ thật (đánh đổi
//!   bounded, mirror login/genesis). Đây là lý do kỷ luật
//!   đồng hồ đơn điệu/hợp lệ ở trên là bắt buộc: cutoff
//!   không bao giờ lùi thì mốc bị prune đã thật sự hết cửa
//!   sổ và không quota nào được cấp lại. Quét toàn trục
//!   O(trần khóa × trần trục) dưới `Mutex`, tối đa khoảng
//!   một lần/giây/trục khi đầy với giờ server thật.
//!
//! # Giới hạn trung thực / residual
//!
//! - Định danh thiết bị tiền-resolver giả mạo/xoay được
//!   (attestation chưa chốt G1): IP là trục cứng duy nhất;
//!   trình định danh nạn nhân đốt quota thiết bị nạn nhân
//!   và dò mức hoạt động trình mã qua trạng thái trần/
//!   timing (activity oracle); IP dùng chung NAT/CGNAT chạm
//!   trần chặn người thật cùng IP trình mã hợp lệ —
//!   residual đã chấp nhận, G1. Sybil xoay cả thiết bị lẫn
//!   IP nhân trần nguồn (trên); mã ngắn entropy thấp phải
//!   chốt lại trước nối dây (trên).
//! - Fake một tiến trình: restart mất bộ đếm, đa instance
//!   chia quota, persistence là residual G1. Trần số khóa
//!   đầy do xoay khóa (Sybil) chối người thật tới khi mốc
//!   hết cửa sổ — sizing/persistence residual G1. Nhỏ giọt
//!   không trần ngày (trên).
//! - Residual timing: chặn-limiter nhanh hơn lookup/hash là
//!   oracle thời gian; quét toàn trục lúc đầy là oracle mạnh
//!   hơn (lộ tồn tại khóa/map đầy). Lỗi generic không xóa
//!   kênh timing này.
//! - Component này **không đóng** residual spam
//!   `cancel_invite` (thu hồi fail-safe, cấm gác),
//!   `reject_join`/`complete_join` (quyết định của chủ, cấm
//!   gác) hay mint consume-assertion
//!   phía server, và **BLOCK expose HTTP** sáu thao tác lời
//!   mời vẫn nguyên tới khi có xác thực thật, DTO, mã/link mời
//!   thật kèm hash + resolver nối admission này đúng hợp
//!   đồng trên + chống lạm dụng tầng HTTP + persistence
//!   limiter.
//!
//! Tripwire `compile_fail` dưới đây chỉ gác đúng các hình
//! dạng đã xét với crate ngoài (hoán đổi hai khóa ở đúng
//! arity admission hiện tại, mint từng khóa bằng digest hợp
//! lệ `[0u8; 32]`, `Default` cho limiter/limits). Disclaimer blindness,
//! gồm **arity-blindness tường minh**: mỗi block chỉ đỏ khi
//! đúng tên + arity + receiver + hình dạng đó tái xuất hiện
//! gọi được từ ngoài crate; chúng không chặn rename/tên
//! khác, arity khác, vị trí/kiểu tham số khác, free
//! function, trait method/impl, `From` hay wrapper ở nơi
//! khác — chữ ký đổi arity thì lời gọi trong block vẫn
//! không biên dịch nên block vẫn xanh, tức tripwire không
//! pin chữ ký hiện tại. Doctest từ crate ngoài cũng không
//! phân biệt vắng mặt/private/`pub(crate)`/`cfg(test)`:
//! mọi dạng đều không gọi được từ ngoài nên xanh như nhau,
//! không pin visibility nội bộ. Chúng cũng **không** chứng
//! minh resolver tương lai gọi admission đúng một lần/trước
//! lookup, suy digest domain-separate đúng, hay HTTP tương
//! lai an toàn.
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
//! use duovault_app::invite_consume_rate_limiter::{
//!     InviteConsumeDeviceKey, InviteConsumeIpKey,
//!     InviteConsumeRateLimiter,
//! };
//! use duovault_domain::invite::UnixSeconds;
//! fn swapped(
//!     limiter: &InviteConsumeRateLimiter,
//!     device: InviteConsumeDeviceKey,
//!     ip: InviteConsumeIpKey,
//! ) {
//!     let _ = limiter.admit_invite_consume(ip, device, UnixSeconds::new(0));
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_consume_rate_limiter::InviteConsumeIpKey;
//! let _minted = InviteConsumeIpKey::from_server_derived_digest([0u8; 32]);
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_consume_rate_limiter::InviteConsumeDeviceKey;
//! let _minted = InviteConsumeDeviceKey::from_server_derived_digest([0u8; 32]);
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_consume_rate_limiter::{
//!     InviteConsumeRateLimiter, InviteConsumeRateLimiterLimits,
//! };
//! fn defaults() {
//!     let _ = InviteConsumeRateLimiter::default();
//!     let _ = InviteConsumeRateLimiterLimits::default();
//! }
//! ```
//!

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

use duovault_domain::cto_policy::{
    INVITE_CONSUME_MAX_PER_DEVICE_PER_HOUR, INVITE_CONSUME_MAX_PER_IP_PER_HOUR,
    INVITE_CONSUME_WINDOW_SECS,
};
use duovault_domain::invite::UnixSeconds;

const DEVICE_AXIS_CAP: usize = INVITE_CONSUME_MAX_PER_DEVICE_PER_HOUR as usize;
const IP_AXIS_CAP: usize = INVITE_CONSUME_MAX_PER_IP_PER_HOUR as usize;

/// Lỗi rate-limit trình mã/link mời duy nhất, generic không
/// chi tiết:
/// chạm trần bất kỳ trục nào, đầy trần số khóa, poison, tràn
/// arithmetic và cấu hình 0 đều cùng một lỗi này.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InviteConsumeRateLimitError;

impl InviteConsumeRateLimitError {
    /// Mã công khai generic duy nhất, khớp hằng contracts
    /// `INVITE_INVALID`; không bao giờ là join-limit.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        "invite.invalid"
    }
}

impl fmt::Debug for InviteConsumeRateLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteConsumeRateLimitError")
    }
}

impl fmt::Display for InviteConsumeRateLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invite invalid")
    }
}

impl std::error::Error for InviteConsumeRateLimitError {}

/// Khóa trục thiết bị trình diện: digest mờ server suy ra,
/// domain-separate khỏi digest OTP/genesis/login và lẫn nhau
/// (doc module). Không
/// chứa/lộ định danh thô.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct InviteConsumeDeviceKey([u8; 32]);

impl InviteConsumeDeviceKey {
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

impl fmt::Debug for InviteConsumeDeviceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteConsumeDeviceKey(..)")
    }
}

/// Khóa trục IP nguồn: digest mờ server suy ra từ IP thật sau
/// proxy tin cậy, domain-separate khỏi digest OTP/genesis/
/// login (doc module). Không chứa/lộ IP thô.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct InviteConsumeIpKey([u8; 32]);

impl InviteConsumeIpKey {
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

impl fmt::Debug for InviteConsumeIpKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteConsumeIpKey(..)")
    }
}

/// Trần số khóa lưu tối đa mỗi trục, server cấu hình tường
/// minh; không `Default`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InviteConsumeRateLimiterLimits {
    max_device_keys: usize,
    max_ip_keys: usize,
}

impl InviteConsumeRateLimiterLimits {
    /// Dựng trần số khóa hai trục.
    ///
    /// # Errors
    /// [`InviteConsumeRateLimitError`] generic nếu bất kỳ
    /// trần nào bằng 0.
    pub const fn new(
        max_device_keys: usize,
        max_ip_keys: usize,
    ) -> Result<Self, InviteConsumeRateLimitError> {
        if max_device_keys == 0 || max_ip_keys == 0 {
            return Err(InviteConsumeRateLimitError);
        }
        Ok(Self {
            max_device_keys,
            max_ip_keys,
        })
    }
}

impl fmt::Debug for InviteConsumeRateLimiterLimits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteConsumeRateLimiterLimits(..)")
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

/// Rate-limiter trình mã/link mời fake hai trục, một `Mutex`
/// nguyên tử (hợp đồng ở doc module). Đã nối composite fake
/// [`crate::invite_presentation_endpoint`]; vẫn chưa
/// resolver thật/router/`main`/HTTP và không gác trực tiếp
/// `consume_invite` ở endpoint (direct trong crate bypass
/// composite — residual doc composite).
pub struct InviteConsumeRateLimiter {
    limits: InviteConsumeRateLimiterLimits,
    inner: Mutex<Inner>,
}

impl fmt::Debug for InviteConsumeRateLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteConsumeRateLimiter(..)")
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

impl InviteConsumeRateLimiter {
    /// Dựng limiter từ trần số khóa server cấu hình; không
    /// `Default`, trần trục/giờ lấy từ hằng CTO-AUTH-01 bổ
    /// sung 24/12/2026 (trình mã/link mời).
    #[must_use]
    pub fn new(limits: InviteConsumeRateLimiterLimits) -> Self {
        Self {
            limits,
            inner: Mutex::new(Inner::default()),
        }
    }

    /// Xin admission trình mã/link mời một lần: nguyên tử
    /// prune hai khóa được chạm → kiểm cả hai trục (quét toàn
    /// trục chỉ khi trục đó đầy trần số khóa và cần khóa mới,
    /// theo watermark cutoff) → ghi mốc cả hai hoặc không
    /// trục nào. `Ok` nghĩa là admission đã cấp **và đã ghi
    /// mốc cả hai trục** (outcome-blind: tiêu hao kể cả mã
    /// sai/unknown/consumed/hết hạn phía sau; không hoàn,
    /// không reset khi thành công, không bypass exact-retry
    /// — mỗi lần trình đếm thêm, cấm retry mù, doc module).
    /// Resolver tương lai gọi đúng một lần, trước lookup/
    /// hash-compare/mint assertion; khóa limiter nhả khi
    /// hàm trả về, trước mọi khóa store.
    ///
    /// # Errors
    /// [`InviteConsumeRateLimitError`] generic duy nhất cho
    /// mọi lý do chối: chạm trần trục, đầy trần số khóa,
    /// poison, tràn arithmetic, digest toàn 0. `public_code`
    /// đúng `invite.invalid`, không phân biệt trục, không
    /// `retry_after`, không bao giờ join-limit.
    pub fn admit_invite_consume(
        &self,
        device: InviteConsumeDeviceKey,
        ip: InviteConsumeIpKey,
        server_now: UnixSeconds,
    ) -> Result<(), InviteConsumeRateLimitError> {
        let now = server_now.get();
        // Checked trước khi chạm trạng thái: tràn là generic,
        // không ghi/prune dở dang.
        let cutoff = now
            .checked_sub(INVITE_CONSUME_WINDOW_SECS)
            .ok_or(InviteConsumeRateLimitError)?;
        // Digest toàn 0 là hằng số mặc định kinh điển cho
        // request thiếu định danh: chối generic trước khi
        // chạm trạng thái, không ghi mốc (doc module).
        if device.0 == [0u8; 32] || ip.0 == [0u8; 32] {
            return Err(InviteConsumeRateLimitError);
        }
        let mut inner = self.inner.lock().map_err(|_| InviteConsumeRateLimitError)?;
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
            return Err(InviteConsumeRateLimitError);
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
            return Err(InviteConsumeRateLimitError);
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

    fn device_key(seed: u32) -> InviteConsumeDeviceKey {
        InviteConsumeDeviceKey::from_server_derived_digest(digest(seed))
    }

    fn ip_key(seed: u32) -> InviteConsumeIpKey {
        InviteConsumeIpKey::from_server_derived_digest(digest(1_000_000 + seed))
    }

    fn limiter(max_device: usize, max_ip: usize) -> InviteConsumeRateLimiter {
        InviteConsumeRateLimiter::new(
            InviteConsumeRateLimiterLimits::new(max_device, max_ip).unwrap(),
        )
    }

    fn big_limiter() -> InviteConsumeRateLimiter {
        limiter(4096, 4096)
    }

    fn admit(
        limiter: &InviteConsumeRateLimiter,
        device: u32,
        ip: u32,
        secs: i64,
    ) -> Result<(), InviteConsumeRateLimitError> {
        limiter.admit_invite_consume(device_key(device), ip_key(ip), at(secs))
    }

    #[test]
    fn cto_caps_pinned_literal() {
        assert_eq!(INVITE_CONSUME_MAX_PER_DEVICE_PER_HOUR, 10);
        assert_eq!(INVITE_CONSUME_MAX_PER_IP_PER_HOUR, 30);
        assert_eq!(INVITE_CONSUME_WINDOW_SECS, 3_600);
        assert_eq!(DEVICE_AXIS_CAP, 10);
        assert_eq!(IP_AXIS_CAP, 30);
    }

    fn assert_generic(error: InviteConsumeRateLimitError) {
        assert_eq!(error.public_code(), "invite.invalid");
        assert_eq!(error.public_code(), duovault_contracts::INVITE_INVALID);
        assert_ne!(
            error.public_code(),
            duovault_contracts::INVITE_JOIN_LIMIT_REACHED
        );
        assert_eq!(format!("{error:?}"), "InviteConsumeRateLimitError");
        assert_eq!(format!("{error}"), "invite invalid");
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
        assert_generic(InviteConsumeRateLimiterLimits::new(0, 1).unwrap_err());
        assert_generic(InviteConsumeRateLimiterLimits::new(1, 0).unwrap_err());
        assert!(InviteConsumeRateLimiterLimits::new(1, 1).is_ok());
    }

    #[test]
    fn i64_extremes_checked_no_panic() {
        let limiter = big_limiter();
        let admit_at = |device: u32, ip: u32, now: i64| {
            limiter.admit_invite_consume(device_key(device), ip_key(ip), UnixSeconds::new(now))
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
            limiter.admit_invite_consume(device_key(device), ip_key(ip), UnixSeconds::new(now))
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
                .admit_invite_consume(
                    InviteConsumeDeviceKey::from_server_derived_digest([0u8; 32]),
                    ip_key(1),
                    at(0),
                )
                .unwrap_err(),
        );
        assert_generic(
            limiter
                .admit_invite_consume(
                    device_key(1),
                    InviteConsumeIpKey::from_server_derived_digest([0u8; 32]),
                    at(0),
                )
                .unwrap_err(),
        );
        // Không ghi mốc: quota khóa thật còn nguyên đủ trần.
        // Chiều digest IP 0 chối: thiết bị 1 còn đủ trần.
        for i in 0..DEVICE_AXIS_CAP as u32 {
            admit(&limiter, 1, 100 + i, 0).unwrap();
        }
        assert!(admit(&limiter, 1, 200, 0).is_err());
        // Chiều digest thiết bị 0 chối: IP 1 còn đủ trần.
        for i in 0..IP_AXIS_CAP as u32 {
            admit(&limiter, 500 + i, 1, 0).unwrap();
        }
        assert!(admit(&limiter, 600, 1, 0).is_err());
    }

    #[test]
    fn exact_retry_same_device_ip_pair_counts_each_presentation() {
        // Exact-retry cùng cặp thiết bị+IP không bypass:
        // trình 11 lần cấp đúng trần thiết bị 10, lần 11
        // chối generic như lần trình mới.
        let limiter = big_limiter();
        let mut admitted = 0;
        for _ in 0..11 {
            match admit(&limiter, 1, 7, 0) {
                Ok(()) => admitted += 1,
                Err(error) => assert_generic(error),
            }
        }
        assert_eq!(admitted, DEVICE_AXIS_CAP);
        assert_eq!(admitted, 10);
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
        assert_eq!(format!("{:?}", device_key(1)), "InviteConsumeDeviceKey(..)");
        assert_eq!(format!("{:?}", ip_key(1)), "InviteConsumeIpKey(..)");
        assert_eq!(
            format!("{:?}", InviteConsumeRateLimiterLimits::new(1, 2).unwrap()),
            "InviteConsumeRateLimiterLimits(..)"
        );
        assert_eq!(
            format!("{:?}", big_limiter()),
            "InviteConsumeRateLimiter(..)"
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
                    .admit_invite_consume(device_key(1), ip_key(100 + i), at(0))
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
                    .admit_invite_consume(device_key(100 + i), ip_key(7), at(0))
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

    #[test]
    fn staggered_stamps_expire_one_by_one_both_axes() {
        // Trục thiết bị: 1 mốc t=0 + 9 mốc t=100.
        let limiter = big_limiter();
        admit(&limiter, 1, 100, 0).unwrap();
        for i in 0..DEVICE_AXIS_CAP as u32 - 1 {
            admit(&limiter, 1, 101 + i, 100).unwrap();
        }
        assert_generic(admit(&limiter, 1, 200, 3599).unwrap_err());
        // t=3600 chỉ mốc t=0 hết đếm: cấp đúng một, rồi đầy lại.
        admit(&limiter, 1, 200, 3600).unwrap();
        assert_generic(admit(&limiter, 1, 201, 3699).unwrap_err());
        admit(&limiter, 1, 201, 3700).unwrap();

        // Trục IP: 1 mốc t=0 + 29 mốc t=100.
        let limiter = big_limiter();
        admit(&limiter, 100, 7, 0).unwrap();
        for i in 0..IP_AXIS_CAP as u32 - 1 {
            admit(&limiter, 101 + i, 7, 100).unwrap();
        }
        assert_generic(admit(&limiter, 200, 7, 3599).unwrap_err());
        admit(&limiter, 200, 7, 3600).unwrap();
        assert_generic(admit(&limiter, 201, 7, 3699).unwrap_err());
        admit(&limiter, 201, 7, 3700).unwrap();
    }

    #[test]
    fn other_device_and_ip_unaffected() {
        let limiter = big_limiter();
        for i in 0..DEVICE_AXIS_CAP as u32 {
            admit(&limiter, 1, 100 + i, 0).unwrap();
        }
        assert_generic(admit(&limiter, 1, 200, 0).unwrap_err());
        // Thiết bị khác qua IP mới đủ trần của nó.
        for i in 0..DEVICE_AXIS_CAP as u32 {
            admit(&limiter, 2, 300 + i, 0).unwrap();
        }
        assert_generic(admit(&limiter, 2, 400, 0).unwrap_err());
        // IP khác đủ trần của nó với thiết bị mới mỗi lần.
        for i in 0..IP_AXIS_CAP as u32 {
            admit(&limiter, 500 + i, 9, 0).unwrap();
        }
        assert_generic(admit(&limiter, 600, 9, 0).unwrap_err());
    }

    #[test]
    fn atomic_ip_key_capacity_full_records_nothing_on_device() {
        let limiter = limiter(4096, 1);
        admit(&limiter, 1, 10, 0).unwrap();
        // IP mới đầy trần khóa: chối, thiết bị 999 không bị
        // ghi mốc — qua IP 10 nó còn đủ trần thiết bị.
        assert!(admit(&limiter, 999, 11, 10).is_err());
        for _ in 0..DEVICE_AXIS_CAP {
            admit(&limiter, 999, 10, 10).unwrap();
        }
        assert!(admit(&limiter, 999, 10, 10).is_err());
    }

    #[test]
    fn ip_key_capacity_sweep_releases_after_window() {
        let limiter = limiter(4096, 2);
        admit(&limiter, 1, 10, 0).unwrap();
        admit(&limiter, 2, 11, 0).unwrap();
        assert_generic(admit(&limiter, 3, 12, 100).unwrap_err());
        // Không evict: IP cũ vẫn dùng được quota của nó.
        admit(&limiter, 3, 10, 100).unwrap();
        // Sau cửa sổ, quét toàn trục IP thu hồi khóa hết hạn.
        admit(&limiter, 4, 12, 3601).unwrap();
    }

    #[test]
    fn watermark_ip_axis_blocks_resweep_at_same_or_lower_cutoff() {
        let limiter = limiter(4096, 1);
        admit(&limiter, 1, 10, 0).unwrap();
        assert!(admit(&limiter, 2, 11, 100).is_err());
        assert!(admit(&limiter, 2, 11, 100).is_err());
        assert!(admit(&limiter, 2, 11, 50).is_err());
        admit(&limiter, 2, 11, 3601).unwrap();
    }

    #[test]
    fn clock_backwards_new_ip_key_invalidates_watermark() {
        // Trần 3 khóa IP, gương test thiết bị.
        let limiter = limiter(4096, 3);
        admit(&limiter, 100, 1, 100).unwrap();
        admit(&limiter, 101, 2, 0).unwrap();
        admit(&limiter, 102, 3, 0).unwrap();
        admit(&limiter, 103, 4, 3600).unwrap();
        assert_eq!(
            limiter.inner.lock().unwrap().ip.swept_cutoff,
            Some(at(0).get())
        );
        admit(&limiter, 104, 5, -100).unwrap();
        assert_eq!(limiter.inner.lock().unwrap().ip.swept_cutoff, None);
        admit(&limiter, 105, 6, 3600).unwrap();
        assert_generic(admit(&limiter, 106, 7, 3600).unwrap_err());
    }
}
