//! Rate-limit phát hành lời mời fake, thu hẹp đúng một thao
//! tác: chỉ [`crate::invite_endpoint::InviteEndpoint::issue_invite`]
//! bị gác, đúng một trục tài khoản-chủ. Component độc lập
//! trong crate, endpoint mượn `&`[`InviteIssueRateLimiter`]
//! tường minh lúc dựng (cấm `Default`/`Option` limiter: thiếu
//! limiter là không dựng được endpoint, không có đường phát
//! hành không gác). Chưa nối binary/router/`main`/HTTP; dữ
//! liệu giả/in-memory một tiến trình, không phải bằng chứng
//! G1/production/AC nào, không tick gate/nâng AC/khóa crypto,
//! và **không đóng residual rate-limit chung** (dưới).
//!
//! # Phạm vi hẹp (hợp đồng, CTO-AUTH-01 bổ sung 24/12/2026)
//!
//! - Chỉ gác **phát hành** lời mời, đúng **một trục
//!   account-chủ**: khóa trục suy **trong endpoint** từ
//!   `scope.account_id()` sau cổng scope tươi + chủ bundle
//!   bằng scope; caller không trình khóa/digest nào, admission
//!   là `pub(crate)` nên ngoài crate không gọi được, không tự
//!   chọn khóa của mình hay khóa nạn nhân. Trần
//!   [`INVITE_ISSUE_MAX_PER_ACCOUNT_PER_HOUR`] lần/giờ, cửa sổ
//!   trượt nửa mở `(now - 3_600, now]`
//!   ([`INVITE_ISSUE_WINDOW_SECS`], hằng CTO-AUTH-01 ở
//!   `duovault_domain::cto_policy`, hằng riêng không alias
//!   hằng OTP/genesis/login). Đúng `oldest + 3_600` mốc cũ
//!   nhất hết đếm; burst biên cửa sổ trượt tối đa 20 lần phát
//!   hành trong một khoảng một giờ (10 cuối cửa sổ trước +
//!   10 đầu cửa sổ sau). Không trần ngày trong slice này:
//!   nhỏ giọt bền vững 10/giờ là residual đã chấp nhận.
//!   Chạm trần **không phải lockout** tài khoản, không audit
//!   kind mới.
//! - **Không trục space/invite/recipient/email/device/IP/
//!   session/toàn cục, có chủ đích**: trục space cho chủ xoay
//!   space lách trần (mọi space của cùng một chủ dùng chung
//!   quota account-chủ — hệ quả có chủ đích); trục
//!   invite/recipient mint tươi tự do hoặc đốt quota nạn
//!   nhân; email/device/IP/session xoay được và phát hành là
//!   thao tác sau xác thực nên trục account-chủ đã là danh
//!   tính cứng, thêm trục nguồn chỉ chặn người thật dùng
//!   chung NAT/máy; toàn cục tự DoS. Xoay phiên/thiết bị/IP
//!   không lách được trần này; phiên bị chiếm đốt quota của
//!   chính chủ (residual dưới).
//! - **Năm thao tác còn lại không qua limiter này**, lý do
//!   riêng: (1) `generation` chỉ đọc fence phía chủ, không
//!   tạo hiệu ứng/supersede — lý do không-gác cũ cho đọc
//!   fence **đã thay thế** 25/12/2026: đọc fence nay có
//!   limiter/bucket/hằng riêng 60/giờ account-chủ
//!   ([`crate::invite_generation_rate_limiter`], chi phí
//!   spam là probe derivation + contention guard bundles),
//!   cấm chung bucket/hằng với phát hành để trần phát hành
//!   không thành trần đọc và ngược lại; (2) `cancel_invite` là
//!   đường thu hồi fail-safe — gác hủy nghĩa là quota phát
//!   hành/đọc cạn (kể cả do phiên bị chiếm đốt) khóa luôn
//!   khả năng chủ hủy lời mời đang hiệu lực, đúng lúc cần
//!   hủy nhất, nên **cấm gác cancel mọi hình thức quota**; (3) `consume_invite` ở
//!   endpoint nhận assertion đã bind exact invite, gác theo
//!   tài khoản người nhận tại đây không chặn được đoán
//!   mã/link mời (kẻ đoán xoay tài khoản/Sybil, và hiện chưa
//!   có mã/link/hash/resolver nào) mà chỉ khóa exact-retry
//!   hợp lệ cùng attempt — hàng rào đúng chỗ cho đoán mã là
//!   rate-limit ở resolver tương lai **trước khi mint**
//!   assertion (component pre-resolver
//!   [`crate::invite_consume_rate_limiter`] hai trục thiết
//!   bị/IP đã nối vào composite trình mã/link fake/in-memory
//!   [`crate::invite_presentation_endpoint`] — admission
//!   trước resolve-seam/consume; chưa resolver/mã/link/hash
//!   thật, chưa HTTP, gọi thẳng `consume_invite` trong crate
//!   bypass admission, BLOCK HTTP nguyên ở doc
//!   [`crate::invite_endpoint`], không claim chống đoán
//!   mã/rate-limit đầy đủ), nên **cấm gác consume ở
//!   endpoint**; (4) `reject_join` là quyết định của chủ về
//!   lần thử đang chờ — gác nó theo quota phát hành nghĩa là
//!   quota cạn (kể cả do phiên bị chiếm đốt) khóa luôn khả
//!   năng chủ từ chối, và từ chối không tạo/supersede lời mời
//!   nào, nên **cấm gác reject**, từ chối không đốt/hoàn quota;
//!   (5) `complete_join` là quyết định của chủ hoàn tất lần
//!   thử đang chờ (composite bind exact invite/ứng viên/
//!   attempt) — gác nó theo quota phát hành nghĩa là quota
//!   cạn (kể cả do phiên bị chiếm đốt) khóa luôn khả năng chủ
//!   hoàn tất, và hoàn tất không tạo/supersede lời mời nào,
//!   nên **cấm gác complete**, hoàn tất không đốt/hoàn quota.
//! - Thứ tự cố định trong `issue_invite`: `require_fresh` →
//!   chủ bundle bằng scope → admission đúng **một lần** →
//!   probe presenter `Active` phía bundle → endpoint mint
//!   `InviteId` → đúng một lần gọi store trong lúc giữ guard
//!   probe. Scope stale/bundle lệch chủ bị chặn trước
//!   admission nên **không đốt quota, không probe**; khóa
//!   limiter nhả trước khóa bundle/store (admission trả về
//!   rồi mới probe/gọi store, không closure/gọi ngoài trong
//!   khóa limiter).
//! - Tiêu hao ngay khi cấp, **không hoàn** kể cả probe/store
//!   từ chối phía sau (presenter `Revoked`/bundle
//!   vắng-corrupt-grandfather, CAS lệch, phiên presenter
//!   chết/chưa register, domain từ chối, poison ô): admission
//!   đứng trước probe + kiểm phiên trong store nên phiên
//!   chết/máy `Revoked` đốt đúng một mốc quota của chính tài
//!   khoản mình, không mint/supersede (residual dưới). Thành công
//!   **không reset** bộ đếm. Chối không ghi mốc/không kéo dài
//!   cửa sổ. **Không bypass exact-retry**: phát hành không
//!   idempotent, thử lại là một lần phát hành mới supersede
//!   lời mời trước và đếm thêm một mốc — **cấm retry mù** ở
//!   caller (mỗi retry đốt quota và giết lời mời đang hiệu
//!   lực của lần trước).
//! - Lỗi generic tuyệt đối: mọi chối (chạm trần, đầy trần số
//!   khóa, poison, tràn arithmetic, cấu hình trần khóa 0) là
//!   đúng [`InviteEndpointError`] unit duy nhất, `public_code`
//!   `invite.invalid` từ contracts — không kiểu/mã/variant
//!   lỗi mới, không `retry_after`, không phân biệt lý do,
//!   không `source()`/ID/mốc, `Debug`/`Display` che. Không
//!   chạm contracts registry, không dùng `JoinLimitReached`
//!   của phía tiêu hao.
//! - Bounded/prune/watermark mirror limiter login/genesis:
//!   mỗi khóa tối đa
//!   [`INVITE_ISSUE_MAX_PER_ACCOUNT_PER_HOUR`] mốc; trần số
//!   khóa cấu hình tường minh qua
//!   [`InviteIssueRateLimiterLimits`] (chối 0, không
//!   `Default`, không trần trên — chọn quá lớn bound bộ nhớ
//!   chỉ còn là cấu hình); hot path prune chỉ khóa được chạm;
//!   quét toàn trục chỉ khi đầy trần số khóa + khóa mới, theo
//!   watermark cutoff (khóa mới ghi mốc `<= watermark` khi
//!   đồng hồ lùi hủy watermark); đầy sau quét chối generic
//!   fail-closed, **không evict**; một `Mutex` duy nhất;
//!   poison fail-closed generic; arithmetic checked, tràn là
//!   generic không panic; đồng hồ lùi thì mốc tương lai vẫn
//!   đếm. Đồng hồ server phải đơn điệu/hợp lệ (kỷ luật
//!   call-site): bước nhảy NTP vượt cửa sổ poison mọi khóa
//!   tới restart; sanity bound residual G1. Ngoại lệ sweep:
//!   quét toàn trục lúc đầy prune cả khóa không được chạm
//!   theo cutoff của lần quét; đồng hồ quay lui sau sweep ở
//!   mốc tương lai có thể cấp vượt trần danh nghĩa trong cửa
//!   sổ thật (đánh đổi bounded, mirror login/genesis).
//!
//! # Giới hạn trung thực / residual
//!
//! - Phiên chết/chưa register và presenter `Revoked`/bundle
//!   hỏng đốt quota của chính tài khoản mình (admission trước
//!   probe + kiểm phiên trong store, trên); phiên bị chiếm
//!   (kể cả trên máy `Revoked`) cũng đốt quota chủ tới hết
//!   cửa sổ — đường hủy/từ chối/hoàn tất bằng máy `Active`
//!   vẫn mở (không gác cancel/reject/complete) nhưng
//!   phát hành mới
//!   phải chờ mốc hết cửa sổ.
//! - Đoán mã/link mời ở resolver thật tương lai (component
//!   trình mã/link đã nối composite presentation fake/
//!   in-memory, admission trước resolve-seam/consume; chưa
//!   resolver/mã/link/hash thật, chưa HTTP, gọi thẳng
//!   `consume_invite` trong crate bypass admission),
//!   spam direct `consume_invite`/`cancel_invite`/
//!   `reject_join`/`complete_join` **chưa gác** tần suất ở
//!   endpoint (lý do trên; mỗi
//!   lần gọi nay thêm derivation probe đầy đủ, chi phí
//!   khuếch đại khi spam) và contention guard bundles chưa
//!   đóng (`generation` nay gác riêng 60/giờ, trên); **BLOCK
//!   expose HTTP** sáu thao tác lời mời vẫn nguyên tới khi
//!   có xác thực thật, DTO, mã/link mời thật kèm hash +
//!   resolver thật nối admission trình mã/link đứng trước.
//!   Slice
//!   này không tuyên bố đóng residual rate-limit chung,
//!   component này không đóng residual
//!   cancel/reject/complete/consume-assertion.
//! - Fake một tiến trình: restart mất bộ đếm, đa instance
//!   chia quota, persistence là residual G1. Trần số khóa
//!   đầy do xoay tài khoản (Sybil) chối người thật tới khi
//!   mốc hết cửa sổ — sizing/persistence residual G1; Sybil
//!   nhiều tài khoản-chủ mỗi tài khoản 10/giờ không bị trục
//!   này chặn (limiter genesis thượng nguồn giảm tốc tạo tài
//!   khoản, không đóng Sybil). Nhỏ giọt không trần ngày
//!   (trên).
//! - Residual timing: chặn-limiter nhanh hơn gọi store là
//!   oracle thời gian; quét toàn trục lúc đầy là oracle mạnh
//!   hơn (lộ map đầy). Lỗi generic không xóa kênh timing này.
//!
//! Tripwire `compile_fail` dưới đây chỉ gác đúng các hình
//! dạng đã xét với crate ngoài (admission gọi từ ngoài crate
//! với khóa `AccountId` trần đúng arity hiện tại,
//! `Default` cho limiter/limits). Disclaimer blindness, gồm
//! **arity-blindness tường minh**: mỗi block chỉ đỏ khi đúng
//! tên + arity + receiver + hình dạng đó tái xuất hiện gọi
//! được từ ngoài crate; chúng không chặn rename/tên khác,
//! arity khác, vị trí/kiểu tham số khác, free function,
//! trait method/impl, `From` hay wrapper ở nơi khác — chữ ký
//! đổi arity thì lời gọi trong block vẫn không biên dịch nên
//! block vẫn xanh, tức tripwire không pin chữ ký hiện tại.
//! Doctest từ crate ngoài cũng không phân biệt vắng mặt/
//! private/`pub(crate)`/`cfg(test)`: mọi dạng đều không gọi
//! được từ ngoài nên xanh như nhau, không pin visibility nội
//! bộ; admission `pub(crate)` dựa vào visibility + review +
//! grep inventory, không dựa riêng doctest. Chúng cũng
//! **không** chứng minh endpoint suy khóa đúng từ
//! `scope.account_id()` (không nhận khóa caller), thứ tự
//! cổng/admission/store, hay HTTP tương lai an toàn.
//!
//! ```compile_fail
//! use duovault_app::invite_issue_rate_limiter::InviteIssueRateLimiter;
//! use duovault_domain::ids::AccountId;
//! use duovault_domain::invite::UnixSeconds;
//! fn admit_from_outside(limiter: &InviteIssueRateLimiter, account: AccountId) {
//!     let _ = limiter.admit_invite_issue(account, UnixSeconds::new(0));
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_issue_rate_limiter::{
//!     InviteIssueRateLimiter, InviteIssueRateLimiterLimits,
//! };
//! fn defaults() {
//!     let _ = InviteIssueRateLimiter::default();
//!     let _ = InviteIssueRateLimiterLimits::default();
//! }
//! ```

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

use duovault_domain::cto_policy::{
    INVITE_ISSUE_MAX_PER_ACCOUNT_PER_HOUR, INVITE_ISSUE_WINDOW_SECS,
};
use duovault_domain::ids::AccountId;
use duovault_domain::invite::UnixSeconds;

use crate::invite_endpoint::InviteEndpointError;

const ACCOUNT_AXIS_CAP: usize = INVITE_ISSUE_MAX_PER_ACCOUNT_PER_HOUR as usize;

/// Trần số khóa tài khoản-chủ lưu tối đa, server cấu hình
/// tường minh; không `Default`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InviteIssueRateLimiterLimits {
    max_account_keys: usize,
}

impl InviteIssueRateLimiterLimits {
    /// Dựng trần số khóa tài khoản-chủ.
    ///
    /// # Errors
    /// [`InviteEndpointError`] generic duy nhất nếu trần bằng
    /// 0 (không mã/variant lỗi riêng cho cấu hình).
    pub const fn new(max_account_keys: usize) -> Result<Self, InviteEndpointError> {
        if max_account_keys == 0 {
            return Err(InviteEndpointError);
        }
        Ok(Self { max_account_keys })
    }
}

impl fmt::Debug for InviteIssueRateLimiterLimits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteIssueRateLimiterLimits(..)")
    }
}

/// Trục account-chủ duy nhất: mốc admission đã cấp theo tài
/// khoản-chủ, mỗi `Vec` tối đa trần trục phần tử, không khóa
/// rỗng tồn tại. Khóa hết hạn chưa được chạm có thể còn nằm
/// trong map (chiếm trần số khóa) tới lần quét toàn trục lúc
/// đầy.
#[derive(Default)]
struct Inner {
    stamps_by_account: HashMap<AccountId, Vec<i64>>,
    /// Watermark cutoff lần quét toàn trục gần nhất: không
    /// khóa nào trong map hết hạn toàn bộ ở cutoff này, nên
    /// call đầy trần ở cutoff `<= watermark` chối ngay không
    /// quét lại. Khóa mới ghi mốc `<= watermark` (đồng hồ
    /// lùi) hủy khẳng định này — xem [`record_stamp`].
    swept_cutoff: Option<i64>,
}

/// Rate-limiter phát hành lời mời fake một trục account-chủ,
/// một `Mutex` nguyên tử (hợp đồng ở doc module). Endpoint
/// mượn `&` tường minh; không `Default`.
pub struct InviteIssueRateLimiter {
    limits: InviteIssueRateLimiterLimits,
    inner: Mutex<Inner>,
}

impl fmt::Debug for InviteIssueRateLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteIssueRateLimiter(..)")
    }
}

/// Hot path: prune mốc `<= cutoff` của đúng khóa được chạm,
/// xóa khóa nếu rỗng. Không chạm khóa khác của trục.
fn prune_touched(inner: &mut Inner, account: &AccountId, cutoff: i64) {
    if let Some(stamps) = inner.stamps_by_account.get_mut(account) {
        stamps.retain(|&stamp| stamp > cutoff);
        if stamps.is_empty() {
            inner.stamps_by_account.remove(account);
        }
    }
}

/// Quét toàn trục thu hồi khóa hết hạn ở `cutoff` và đặt
/// watermark. Chỉ gọi khi trục đầy trần số khóa, call cần
/// khóa mới và `cutoff` vượt watermark hiện tại.
fn sweep(inner: &mut Inner, cutoff: i64) {
    inner.stamps_by_account.retain(|_, stamps| {
        stamps.retain(|&stamp| stamp > cutoff);
        !stamps.is_empty()
    });
    inner.swept_cutoff = Some(cutoff);
}

/// Tình trạng trục sau prune khóa được chạm.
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

/// Phân loại trục cho `account` sau [`prune_touched`]. Chỉ đọc.
fn axis_room(inner: &Inner, account: &AccountId, max_keys: usize, cutoff: i64) -> AxisRoom {
    match inner.stamps_by_account.get(account) {
        Some(stamps) => {
            if stamps.len() < ACCOUNT_AXIS_CAP {
                AxisRoom::Room
            } else {
                AxisRoom::Denied
            }
        }
        None if inner.stamps_by_account.len() < max_keys => AxisRoom::Room,
        None => match inner.swept_cutoff {
            Some(watermark) if cutoff <= watermark => AxisRoom::Denied,
            _ => AxisRoom::NeedsSweep,
        },
    }
}

/// Ghi mốc `now` cho `account` trên trục đã chắc chắn còn
/// chỗ. Khóa mới với mốc `<= watermark` (chỉ xảy ra khi đồng
/// hồ lùi qua lần quét gần nhất) hủy khẳng định watermark để
/// lần đầy trần sau quét lại.
fn record_stamp(inner: &mut Inner, account: AccountId, now: i64) {
    use std::collections::hash_map::Entry;
    match inner.stamps_by_account.entry(account) {
        Entry::Occupied(mut entry) => entry.get_mut().push(now),
        Entry::Vacant(entry) => {
            if inner.swept_cutoff.is_some_and(|watermark| now <= watermark) {
                inner.swept_cutoff = None;
            }
            entry.insert(vec![now]);
        }
    }
}

impl InviteIssueRateLimiter {
    /// Dựng limiter từ trần số khóa server cấu hình; không
    /// `Default`, trần trục/giờ lấy từ hằng CTO-AUTH-01 bổ
    /// sung 24/12/2026 (phát hành lời mời).
    #[must_use]
    pub fn new(limits: InviteIssueRateLimiterLimits) -> Self {
        Self {
            limits,
            inner: Mutex::new(Inner::default()),
        }
    }

    /// Xin admission phát hành lời mời một lần cho tài
    /// khoản-chủ `account`: nguyên tử prune khóa được chạm →
    /// kiểm trục (quét toàn trục chỉ khi đầy trần số khóa và
    /// cần khóa mới, theo watermark cutoff) → ghi mốc hoặc
    /// không ghi gì. `Ok` nghĩa là admission đã cấp **và đã
    /// ghi mốc** (tiêu hao kể cả store phía sau từ chối;
    /// không hoàn, không reset khi thành công, không bypass
    /// exact-retry — cấm retry mù, doc module).
    ///
    /// `pub(crate)` có chủ đích: chỉ endpoint gọi, khóa suy
    /// trong endpoint từ `scope.account_id()` sau cổng scope
    /// tươi + chủ bundle bằng scope; caller ngoài crate
    /// không trình khóa/digest được (doc module).
    ///
    /// # Errors
    /// [`InviteEndpointError`] generic duy nhất cho mọi lý do
    /// chối: chạm trần trục, đầy trần số khóa, poison, tràn
    /// arithmetic. Không phân biệt lý do, không `retry_after`.
    pub(crate) fn admit_invite_issue(
        &self,
        account: AccountId,
        server_now: UnixSeconds,
    ) -> Result<(), InviteEndpointError> {
        let now = server_now.get();
        // Checked trước khi chạm trạng thái: tràn là generic,
        // không ghi/prune dở dang.
        let cutoff = now
            .checked_sub(INVITE_ISSUE_WINDOW_SECS)
            .ok_or(InviteEndpointError)?;
        let mut inner = self.inner.lock().map_err(|_| InviteEndpointError)?;
        // Hot path: chỉ prune đúng khóa được chạm, không quét
        // toàn trục, không xóa quota khóa khác.
        prune_touched(&mut inner, &account, cutoff);
        match axis_room(&inner, &account, self.limits.max_account_keys, cutoff) {
            AxisRoom::Room => {}
            AxisRoom::Denied => return Err(InviteEndpointError),
            AxisRoom::NeedsSweep => {
                sweep(&mut inner, cutoff);
                if axis_room(&inner, &account, self.limits.max_account_keys, cutoff)
                    != AxisRoom::Room
                {
                    return Err(InviteEndpointError);
                }
            }
        }
        record_stamp(&mut inner, account, now);
        Ok(())
    }
}

#[cfg(test)]
impl InviteIssueRateLimiter {
    /// Chỉ cho test: panic khi đang giữ mutex để poison
    /// limiter, cho test endpoint pin poison qua `issue_invite`
    /// generic + fence nguyên + `generation` (bucket riêng)/
    /// `cancel_invite` (không gác) vẫn chạy. `pub(crate)` trong `cfg(test)`:
    /// không vào binary/release, không phải bề mặt ngoài crate.
    pub(crate) fn poison_mutex_for_test(&self) {
        let _guard = self.inner.lock().unwrap();
        panic!("poison invite issue limiter for test");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn at(secs: i64) -> UnixSeconds {
        UnixSeconds::new(1_700_000_000 + secs)
    }

    fn limiter(max_account_keys: usize) -> InviteIssueRateLimiter {
        InviteIssueRateLimiter::new(InviteIssueRateLimiterLimits::new(max_account_keys).unwrap())
    }

    fn big_limiter() -> InviteIssueRateLimiter {
        limiter(4096)
    }

    fn admit(
        limiter: &InviteIssueRateLimiter,
        account: AccountId,
        secs: i64,
    ) -> Result<(), InviteEndpointError> {
        limiter.admit_invite_issue(account, at(secs))
    }

    fn assert_generic(error: InviteEndpointError) {
        assert_eq!(error, InviteEndpointError);
        assert_eq!(error.public_code(), "invite.invalid");
        assert_eq!(error.public_code(), duovault_contracts::INVITE_INVALID);
        assert_ne!(
            error.public_code(),
            duovault_contracts::INVITE_JOIN_LIMIT_REACHED
        );
        assert_eq!(format!("{error:?}"), "InviteEndpointError");
        assert_eq!(format!("{error}"), "invite invalid");
        assert!(std::error::Error::source(&error).is_none());
    }

    #[test]
    fn cto_caps_pinned_literal() {
        assert_eq!(INVITE_ISSUE_MAX_PER_ACCOUNT_PER_HOUR, 10);
        assert_eq!(INVITE_ISSUE_WINDOW_SECS, 3_600);
        assert_eq!(ACCOUNT_AXIS_CAP, 10);
    }

    #[test]
    fn half_open_boundary_plus_minus_one() {
        let limiter = big_limiter();
        let account = AccountId::new();
        for _ in 0..ACCOUNT_AXIS_CAP {
            admit(&limiter, account, 0).unwrap();
        }
        assert_generic(admit(&limiter, account, 0).unwrap_err());
        assert_generic(admit(&limiter, account, 3599).unwrap_err());
        // Đúng oldest + 3_600: mốc cũ hết đếm.
        admit(&limiter, account, 3600).unwrap();
    }

    #[test]
    fn staggered_stamps_expire_one_by_one() {
        let limiter = big_limiter();
        let account = AccountId::new();
        admit(&limiter, account, 0).unwrap();
        for _ in 0..ACCOUNT_AXIS_CAP - 1 {
            admit(&limiter, account, 100).unwrap();
        }
        assert_generic(admit(&limiter, account, 3599).unwrap_err());
        // t=3600 chỉ mốc t=0 hết đếm: cấp đúng một, rồi đầy lại.
        admit(&limiter, account, 3600).unwrap();
        assert_generic(admit(&limiter, account, 3699).unwrap_err());
        admit(&limiter, account, 3700).unwrap();
    }

    #[test]
    fn other_account_unaffected() {
        let limiter = big_limiter();
        let account = AccountId::new();
        let other = AccountId::new();
        for _ in 0..ACCOUNT_AXIS_CAP {
            admit(&limiter, account, 0).unwrap();
        }
        assert_generic(admit(&limiter, account, 0).unwrap_err());
        for _ in 0..ACCOUNT_AXIS_CAP {
            admit(&limiter, other, 0).unwrap();
        }
        assert_generic(admit(&limiter, other, 0).unwrap_err());
    }

    #[test]
    fn rejected_admission_records_nothing_and_does_not_extend() {
        let limiter = big_limiter();
        let account = AccountId::new();
        for _ in 0..ACCOUNT_AXIS_CAP {
            admit(&limiter, account, 0).unwrap();
        }
        for secs in [1000, 2000, 3599] {
            assert_generic(admit(&limiter, account, secs).unwrap_err());
        }
        // Chối không ghi mốc/không kéo dài: đúng biên qua, và
        // mốc chối không chiếm chỗ của cửa sổ sau.
        admit(&limiter, account, 3600).unwrap();
        for _ in 0..ACCOUNT_AXIS_CAP - 1 {
            admit(&limiter, account, 3600).unwrap();
        }
        assert_generic(admit(&limiter, account, 3600).unwrap_err());
    }

    #[test]
    fn clock_backwards_future_stamps_still_count() {
        let limiter = big_limiter();
        let account = AccountId::new();
        for _ in 0..ACCOUNT_AXIS_CAP {
            admit(&limiter, account, 10_000).unwrap();
        }
        // Đồng hồ lùi: mốc tương lai vẫn đếm, không prune.
        assert_generic(admit(&limiter, account, 0).unwrap_err());
        admit(&limiter, account, 13_600).unwrap();
    }

    #[test]
    fn future_strange_call_does_not_erase_other_keys_quota() {
        let limiter = big_limiter();
        let account = AccountId::new();
        let other = AccountId::new();
        for _ in 0..ACCOUNT_AXIS_CAP {
            admit(&limiter, account, 0).unwrap();
        }
        // Call khóa lạ ở mốc tương lai xa không xóa quota
        // khóa cũ khi đồng hồ quay lui (hot path chỉ prune
        // khóa chạm).
        admit(&limiter, other, 1_000_000).unwrap();
        assert_generic(admit(&limiter, account, 100).unwrap_err());
    }

    #[test]
    fn key_capacity_full_fail_closed_no_evict_sweep_releases() {
        let limiter = limiter(2);
        let first = AccountId::new();
        let second = AccountId::new();
        let third = AccountId::new();
        admit(&limiter, first, 0).unwrap();
        admit(&limiter, second, 0).unwrap();
        // Đầy trần khóa: khóa mới chối generic, không evict
        // khóa cũ (khóa cũ vẫn dùng được quota của nó).
        assert_generic(admit(&limiter, third, 100).unwrap_err());
        admit(&limiter, first, 100).unwrap();
        // Sau cửa sổ, quét toàn trục thu hồi khóa hết hạn.
        admit(&limiter, third, 3601).unwrap();
    }

    #[test]
    fn watermark_blocks_resweep_at_same_or_lower_cutoff() {
        let limiter = limiter(1);
        let first = AccountId::new();
        let second = AccountId::new();
        admit(&limiter, first, 0).unwrap();
        // Đầy trần, quét ở cutoff 100-3600 không thu hồi gì,
        // watermark đặt; chối lặp cùng/thấp cutoff vẫn chối.
        assert_generic(admit(&limiter, second, 100).unwrap_err());
        assert_generic(admit(&limiter, second, 100).unwrap_err());
        assert_generic(admit(&limiter, second, 50).unwrap_err());
        // Khóa cũ hết hạn: cutoff cao hơn quét thu hồi.
        admit(&limiter, second, 3601).unwrap();
    }

    #[test]
    fn clock_backwards_new_key_invalidates_watermark() {
        // Trần 3 khóa tài khoản-chủ.
        let limiter = limiter(3);
        let accounts: Vec<AccountId> = (0..7).map(|_| AccountId::new()).collect();
        admit(&limiter, accounts[0], 100).unwrap();
        admit(&limiter, accounts[1], 0).unwrap();
        admit(&limiter, accounts[2], 0).unwrap();
        // t=3600 (cutoff t=0): đầy trần + khóa mới → quét thu
        // hồi accounts[1], accounts[2], ghi accounts[3]; còn
        // 2/3 khóa, watermark = mốc t=0.
        admit(&limiter, accounts[3], 3600).unwrap();
        assert_eq!(
            limiter.inner.lock().unwrap().swept_cutoff,
            Some(at(0).get())
        );
        // Đồng hồ lùi sâu: khóa mới accounts[4] ghi mốc
        // t=-100 (<= watermark) lấp đầy trần 3/3 và hủy
        // watermark, vì khóa này hết hạn toàn bộ ở cutoff t=0.
        admit(&limiter, accounts[4], -100).unwrap();
        assert_eq!(limiter.inner.lock().unwrap().swept_cutoff, None);
        // Quay lại đúng cutoff t=0: phải quét lại (không bị
        // watermark cũ chặn) thu hồi accounts[4],
        // accounts[5] qua; khóa mới nữa lại đầy trần.
        admit(&limiter, accounts[5], 3600).unwrap();
        assert_generic(admit(&limiter, accounts[6], 3600).unwrap_err());
    }

    #[test]
    fn limits_constructor_rejects_zero() {
        assert_generic(InviteIssueRateLimiterLimits::new(0).unwrap_err());
        assert!(InviteIssueRateLimiterLimits::new(1).is_ok());
    }

    #[test]
    fn i64_extremes_checked_no_panic() {
        let limiter = big_limiter();
        let account = AccountId::new();
        let admit_at = |now: i64| limiter.admit_invite_issue(account, UnixSeconds::new(now));
        // cutoff tràn ở đáy i64: generic, không ghi gì.
        assert_generic(admit_at(i64::MIN).unwrap_err());
        assert_generic(admit_at(i64::MIN + 3599).unwrap_err());
        // Đúng MIN+3600 cutoff = MIN, qua; lần tràn trước
        // không ghi nên quota còn nguyên đủ trần.
        for _ in 0..ACCOUNT_AXIS_CAP {
            admit_at(i64::MIN + 3600).unwrap();
        }
        assert_generic(admit_at(i64::MIN + 3600).unwrap_err());

        // Đỉnh i64: ghi/đếm bình thường, không panic; mốc MAX
        // vẫn đếm khi đồng hồ ở MAX-1 (tương lai).
        let limiter = big_limiter();
        let account = AccountId::new();
        let admit_at = |now: i64| limiter.admit_invite_issue(account, UnixSeconds::new(now));
        for _ in 0..ACCOUNT_AXIS_CAP {
            admit_at(i64::MAX).unwrap();
        }
        assert_generic(admit_at(i64::MAX).unwrap_err());
        assert_generic(admit_at(i64::MAX - 1).unwrap_err());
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
        assert_generic(admit(&limiter, AccountId::new(), 0).unwrap_err());
    }

    #[test]
    fn debug_surface_redacted() {
        assert_eq!(
            format!("{:?}", InviteIssueRateLimiterLimits::new(1).unwrap()),
            "InviteIssueRateLimiterLimits(..)"
        );
        assert_eq!(format!("{:?}", big_limiter()), "InviteIssueRateLimiter(..)");
    }

    #[test]
    fn concurrency_same_account_exactly_cap_admitted() {
        let limiter = Arc::new(big_limiter());
        let account = AccountId::new();
        let mut handles = Vec::new();
        for _ in 0..40 {
            let limiter = Arc::clone(&limiter);
            handles.push(std::thread::spawn(move || {
                limiter.admit_invite_issue(account, at(0)).is_ok()
            }));
        }
        let admitted = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|ok| *ok)
            .count();
        assert_eq!(admitted, ACCOUNT_AXIS_CAP);
        // Mỗi khóa tối đa trần mốc, không vượt dưới tranh chấp.
        let inner = limiter.inner.lock().unwrap();
        assert_eq!(inner.stamps_by_account[&account].len(), ACCOUNT_AXIS_CAP);
    }
}
