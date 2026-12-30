//! Khóa tài khoản phòng thủ cấp tài khoản (CTO-AUTH-01 bổ sung
//! 22/12/2026; spec §4.4/§11).
//!
//! Khóa có hiệu lực **ngay, không trần tần suất**: chủ tài khoản
//! nghi bị chiếm/lất thiết bị khóa được ngay bằng thiết bị tin cậy
//! kèm xác thực lại, cặp OTP email cũ cộng passkey tươi, hoặc khóa khôi
//! phục. Mở khóa hai pha chống kẻ chiếm phiên mở lại tức thì:
//! khởi tạo mở chỉ đặt deadline chờ hủy
//! [`ACCOUNT_UNLOCK_WAIT_SECS`] (24 giờ), tài khoản **vẫn khóa**
//! trong suốt thời gian chờ, và chỉ mở khi một mutation
//! effectuate/quan sát tại hoặc sau deadline — không tự mở theo
//! đồng hồ, query không mutate. Khởi tạo mở tối đa
//! [`ACCOUNT_UNLOCK_INITIATE_MAX_PER_WINDOW`] lần trong cửa sổ
//! trượt nửa mở `(now - ACCOUNT_UNLOCK_INITIATE_WINDOW_SECS, now]`,
//! đếm xuyên episode, hủy mở không hoàn hạn mức. Không hỗ trợ mở
//! thủ công ở MVP: mất máy chính lẫn khóa khôi phục thì không mở
//! được phía server.
//!
//! # Thẩm quyền đóng theo chuyển trạng thái
//!
//! - **Khóa** ([`AccountAccountLock::lock_account`] từ `Unlocked`)
//!   và **hủy mở** (cùng đường khi `UnlockPending`, hoặc
//!   [`AccountAccountLock::cancel_unlock`] tường minh): một trong
//!   ba [`AccountLockAuthority`] — grant §4.4 `LockAccount` exact
//!   trên thiết bị tin cậy chính/phụ + xác thực lại tươi; cặp
//!   [`VerifiedDefensivePair`] OTP email cũ + passkey tươi
//!   user-verified goal `LockAccount` exact, danh tính email khớp
//!   ảnh chụp, passkey còn `Active` theo ảnh chụp tầng gọi kiểm,
//!   còn tươi tại commit và mint không trước sự kiện cuối của
//!   aggregate (cặp mint trước lần khởi tạo mở không hủy được
//!   lần chờ đó, như grant/khẳng định khóa khôi phục cũ theo
//!   trục sự kiện; chỉ aggregate này tiêu thụ cặp, không mở mint
//!   grant nhạy cảm); hoặc
//!   [`VerifiedRecoveryKeyLockAssertion`] scope `Lock`/
//!   `CancelUnlock` exact tài khoản + phiên bản khóa + thao tác,
//!   cửa sổ tối đa 300 giây, tầng gọi chỉ mint sau admission +
//!   ghi thành công lần thử khóa khôi phục purpose
//!   `Reauthentication` trong cùng giao dịch.
//! - **Khởi tạo mở** ([`AccountAccountLock::initiate_unlock`]):
//!   chỉ [`AccountUnlockAuthority`] — grant §4.4
//!   `UnlockAccount { lock }` exact episode trên máy chính + mật
//!   khẩu két (sinh trắc đơn thuần bị từ chối ở cổng và kiểm lại
//!   ở đây), hoặc khẳng định khóa khôi phục scope
//!   `InitiateUnlock`. Kiểu thẩm quyền cố ý **không có biến thể**
//!   thiết bị phụ/OTP/passkey/cặp phòng thủ: các đường đó không
//!   trình được bằng cấu trúc kiểu. Grant gắn exact episode,
//!   `param_digest` phía tầng gọi ràng tài khoản + `lock_id`,
//!   `fence_digest` ràng phiên bản tài khoản/`lock_epoch`,
//!   `audience_digest` ràng dịch vụ tài khoản + môi trường;
//!   aggregate kiểm binding hợp lệ + gắn kết exact, không tính
//!   lại digest (thuật toán chờ G2).
//! - **Effectuate** sau deadline không grant; mutation khác của
//!   tầng gọi phải gọi [`AccountAccountLock::observe_time`]
//!   trước trong cùng giao dịch và thực thi hiệu ứng effectuate
//!   trước hiệu ứng của nó. Khóa/hủy/khởi tạo khi lần chờ đã tới
//!   deadline mà chưa effectuate bị từ chối
//!   `UnlockDueObserveFirst` để thứ tự hiệu ứng không đảo.
//!
//! Lý do khóa đóng [`AccountLockReason`] chỉ vào audit +
//! `param_digest` phía tầng gọi, không vào payload thông báo.
//! Khóa lại khi đang `Locked` bằng thao tác mới bị từ chối không
//! mutate/không hiệu ứng/không reset mốc nào; khởi tạo mở khi
//! đang chờ cũng vậy (deadline không gia hạn).
//!
//! # Hiệu ứng đóng, thứ tự cố định
//!
//! Tầng gọi thực thi nguyên tử cùng giao dịch/CAS `generation`
//! với audit + outbox; bất kỳ hiệu ứng nào thất bại rollback toàn
//! giao dịch. Khóa: audit → thông báo →
//! `MarkTicketAccountLock` (cắt vé ngay, không ân hạn) →
//! `RevokeAllSessions` (mọi phiên, giữ push token thiết bị) →
//! `CancelPendingDeviceEnrollments` → `FreezePendingEmailChange`
//! (không sửa aggregate đổi email ở đây; lần chờ bị đóng băng,
//! chỉ hủy được). Khởi tạo/hủy mở: audit → thông báo.
//! Effectuate: audit → thông báo → `MarkTicketAccountUnlock`,
//! không hồi sinh vé/phiên/grant cũ. Lease không cấp/làm mới khi
//! khóa do tầng gọi ánh xạ hạn chế; `lock_epoch` tăng mỗi lần
//! khóa và mỗi lần effectuate để fence grant/vé cũ. Người nhận
//! thông báo chốt ảnh chụp tại sự kiện theo
//! [`account_lock_notification_recipients`]: push mọi thiết bị
//! tin cậy `Active` (tối đa 10, gồm actor) + đúng một email hiện
//! tại; không thiết bị `Active` nào thì chỉ email, không chặn
//! chuyển trạng thái.
//!
//! # Idempotency, genesis, dựng lại
//!
//! Một không gian [`AccountLockOperationId`] cho mọi chuyển
//! trạng thái của tài khoản; fingerprint exact gồm chuyển trạng
//! thái + thẩm quyền + actor + lý do + `lock_id` đích. Thử lại
//! exact thao tác cuối nhận `AlreadyApplied` không hiệu ứng/
//! không gia hạn deadline, kể cả đồng hồ lùi; cùng định danh khác
//! fingerprint là xung đột. Grant/khẳng định/cặp trình kèm thử
//! lại vẫn cháy (tiêu hao theo giá trị) và không dùng lại được.
//! Khử trùng lặp vĩnh viễn A-B-A ở CSDL phía tầng gọi là residual.
//! Genesis trong bundle tạo tài khoản; tài khoản cũ thiếu bản ghi
//! không được suy là `Unlocked` — migration tường minh
//! fail-closed phía tầng gọi. Dựng lại ép mọi bất biến trạng
//! thái/deadline exact/lịch sử khởi tạo tối đa 3 đã sắp xếp trong
//! cửa sổ/`lock_epoch`/sàn `generation` khả thi/mốc sự kiện đơn
//! điệu; đồng hồ lùi từ chối chuyển trạng thái mới không mutate.
//!
//! Residual: endpoint/DB/migration, phiên/vé/outbox thật,
//! scheduler quan sát, đóng băng đích đổi email phía tầng gọi,
//! mẫu thư, crypto G2. Không tick gate/nâng AC/khóa crypto.
//!
//! ```compile_fail
//! use duovault_domain::account_lock::AccountAccountLock;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountAccountLock>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_lock::AccountAccountLock;
//! let _aggregate = AccountAccountLock::default();
//! ```
//!
//! # Tripwire visibility `rehydrate`/`from_storage` đã thu hẹp
//!
//! `AccountAccountLock::rehydrate` (arity 2)
//! đã thu xuống `pub(crate)` (cặp record/aggregate
//! cùng mức khi có cặp): caller hợp lệ ngoài crate hiện
//! không có. Mỗi block `compile_fail` dưới đây gọi đúng
//! tên + arity đó từ crate ngoài bằng `todo!()`; nó chỉ đỏ
//! (doctest fail) khi đúng tên/arity/receiver đó tái xuất
//! hiện gọi được từ ngoài crate. Disclaimer trung thực:
//! doctest từ crate ngoài không phân biệt hàm vắng
//! mặt/private/`pub(crate)`/`cfg(test)` — mọi dạng đều
//! không gọi được từ ngoài nên xanh như nhau, không pin mức
//! visibility nội bộ; tripwire không chặn rename/tên khác,
//! arity khác, `From`/free function/trait method/impl,
//! receiver khác hay wrapper ở nơi khác, và không chứng
//! minh không còn đường forge nào khác. Mức thu hẹp dựa vào
//! visibility + review + grep inventory, không dựa riêng
//! doctest. Re-widen protocol: chỉ mở lại `pub` khi có
//! caller hợp lệ ngoài crate do adapter wiring thật, ghi rõ
//! caller/lý do trong residual doc, gỡ/điều chỉnh tripwire
//! tương ứng trong cùng thay đổi, giữ cặp record/aggregate
//! cùng mức và review lại; không mở vì tiện test/fixture.
//!
//! ```compile_fail
//! use duovault_domain::account_lock::AccountAccountLock;
//! let _ = AccountAccountLock::rehydrate(todo!(), todo!());
//! ```
//!
//! # Tripwire visibility mint đã thu hẹp (đợt narrow 48 hàm, Tier B)
//!
//! `VerifiedRecoveryKeyLockAssertion::from_server_verification` đã thu
//! xuống `pub(crate)`: caller hợp lệ ngoài crate hiện không có; chỉ nội
//! bộ domain (gồm domain test) gọi. Không blanket-seal, không
//! feature/re-export mở lại. Mỗi block `compile_fail` dưới đây là một
//! path-expression đúng tên hàm đó từ crate ngoài (doctest là external
//! crate nên bắt visibility): nếu mutation mở lại `pub`, path resolve
//! được và block biên dịch thành công, doctest `compile_fail` sẽ đỏ.
//! Disclaimer blindness trung thực: doctest không phân biệt hàm vắng
//! mặt/private/`pub(crate)`/`cfg(test)` — mọi dạng không gọi được từ
//! ngoài đều xanh như nhau, không pin mức visibility nội bộ; tripwire
//! không chặn rename/tên khác, `From`/free function/trait
//! method/wrapper/re-export ở nơi khác, và không chứng minh không còn
//! đường forge/mint nào khác. Mức thu hẹp dựa vào visibility + review +
//! grep inventory, không dựa riêng doctest. Re-widen protocol: chỉ mở
//! lại `pub` khi adapter wiring thật có caller hợp lệ ngoài crate, ghi
//! rõ caller/lý do trong residual doc, gỡ/điều chỉnh tripwire tương ứng
//! trong cùng thay đổi và cross-review; không mở vì tiện test/fixture.
//!
//! ```compile_fail
//! let _ = duovault_domain::account_lock::VerifiedRecoveryKeyLockAssertion::from_server_verification;
//! ```
//!
//! # Tripwire visibility constructor aggregate đã thu hẹp
//!
//! `AccountAccountLock::create` đã thu xuống `pub(crate)`: caller hợp lệ ngoài
//! crate hiện không có; chỉ nội bộ domain gọi — caller production
//! duy nhất là genesis
//! [`crate::account_creation::plan_account_creation`] (aggregate
//! thứ chín của bundle tạo tài khoản), cộng domain test.
//! Không blanket-seal, không shim/wrapper/`pub use`/facade mint hộ,
//! không feature/re-export mở lại. Block `compile_fail` dưới đây là
//! một path-expression đúng tên hàm đó từ crate ngoài (doctest là
//! external crate nên bắt visibility): nếu mutation mở lại `pub`,
//! path resolve được và block biên dịch thành công, doctest
//! `compile_fail` sẽ đỏ. Disclaimer blindness trung thực: doctest
//! không phân biệt hàm vắng mặt/private/`pub(crate)`/`cfg(test)` —
//! mọi dạng không gọi được từ ngoài đều xanh như nhau, không pin mức
//! visibility nội bộ; tripwire không chặn rename/tên khác,
//! `From`/free function/trait method/wrapper/re-export ở nơi khác,
//! và không chứng minh hết đường forge/không còn đường forge nào
//! khác. Mức thu hẹp dựa vào visibility + review + grep inventory,
//! không dựa riêng doctest. Re-widen protocol: chỉ mở lại `pub` khi
//! wiring thật có caller hợp lệ ngoài crate, ghi rõ caller/lý do
//! trong residual doc, gỡ tripwire tương ứng
//! trong cùng thay đổi và cross-review; cấm mở vì tiện test/fixture.
//! (`#[allow(dead_code)]` cũ đã gỡ khi genesis nội bộ gọi thật;
//! tripwire giữ nguyên vì visibility không đổi.)
//!
//! ```compile_fail
//! let _ = duovault_domain::account_lock::AccountAccountLock::create;
//! ```

use std::fmt;

use thiserror::Error;

use crate::cto_policy::{
    ACCOUNT_UNLOCK_INITIATE_MAX_PER_WINDOW, ACCOUNT_UNLOCK_INITIATE_WINDOW_SECS,
    ACCOUNT_UNLOCK_WAIT_SECS, MAX_TRUSTED_DEVICES, SENSITIVE_GRANT_WINDOW_SECS,
};
use crate::ids::{AccountId, AccountLockId, AccountLockOperationId, DeviceId, EmailIdentityId};
use crate::invite::UnixSeconds;
use crate::lease::AccountState;
use crate::otp_passkey_defence::{DefensiveGoal, VerifiedDefensivePair};
use crate::sensitive_action::{
    AccountRestriction, DeviceTrustState, ReauthenticationMethod, RestrictionInitiator,
    SensitiveAction, SensitiveActionGrant,
};

const PUBLIC_CODE: &str = "account_lock.not_available";
/// Trần cửa sổ khẳng định khóa khôi phục cho khóa/mở: 300 giây,
/// cùng trần grant nhạy cảm.
const RECOVERY_ASSERTION_WINDOW_SECS: i64 = 300;

macro_rules! redacted_debug {
    ($($name:ty),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), " { .. }"))
            }
        }
    )+};
}

/// Lý do khóa đóng, chủ tài khoản chọn lúc khóa. Chỉ vào audit +
/// `param_digest` phía tầng gọi; cấm vào payload thông báo, cấm
/// văn bản tự do.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountLockReason {
    SuspectedCompromise,
    LostOrStolenDevice,
    Precautionary,
}

/// Lớp thẩm quyền đã thực hiện một chuyển trạng thái, payload
/// audit đóng. Actor thiết bị chỉ có ở `TrustedDevice`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountLockAuthorityKind {
    TrustedDevice,
    DefensivePair,
    RecoveryKey,
}

impl AccountLockAuthorityKind {
    const fn actor_consistent(self, actor: Option<DeviceId>) -> bool {
        match self {
            Self::TrustedDevice => actor.is_some(),
            Self::DefensivePair | Self::RecoveryKey => actor.is_none(),
        }
    }
}

/// Kind audit khóa tài khoản, bọc nguyên vào sổ nhật ký tài khoản
/// (nguồn `AccountLock`, chủ thể `None`). Payload tối thiểu đóng:
/// lý do chỉ ở `Locked`, cộng lớp thẩm quyền; cấm
/// email/IP/passkey/văn bản tự do.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountLockAuditKind {
    Locked {
        reason: AccountLockReason,
        authority: AccountLockAuthorityKind,
    },
    UnlockInitiated {
        authority: AccountLockAuthorityKind,
    },
    UnlockCancelled {
        authority: AccountLockAuthorityKind,
    },
    UnlockEffectuated,
}

/// Pha thông báo khóa tài khoản, payload duy nhất của thông báo
/// (không lý do, không actor, không đích). Ưu tiên `Security`,
/// ngữ cảnh `Account`, lớp còn đủ điều kiện ở sổ giao.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountLockNotificationPhase {
    Locked,
    UnlockInitiated,
    UnlockCancelled,
    UnlockEffectuated,
}

/// Ai khởi tạo lần mở đang chờ: máy chính tin cậy exact, hoặc
/// khóa khôi phục không gắn thiết bị.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountUnlockInitiator {
    TrustedPrimary(DeviceId),
    RecoveryKey,
}

impl AccountUnlockInitiator {
    const fn authority_kind(self) -> AccountLockAuthorityKind {
        match self {
            Self::TrustedPrimary(_) => AccountLockAuthorityKind::TrustedDevice,
            Self::RecoveryKey => AccountLockAuthorityKind::RecoveryKey,
        }
    }

    const fn actor(self) -> Option<DeviceId> {
        match self {
            Self::TrustedPrimary(device_id) => Some(device_id),
            Self::RecoveryKey => None,
        }
    }
}

/// Trạng thái khóa của một tài khoản. `UnlockPending` vẫn là
/// khóa đối với mọi hạn chế; deadline exact
/// `unlock_initiated_at + ACCOUNT_UNLOCK_WAIT_SECS`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountLockState {
    Unlocked,
    Locked {
        lock_id: AccountLockId,
        locked_at: UnixSeconds,
        reason: AccountLockReason,
        authority: AccountLockAuthorityKind,
        actor: Option<DeviceId>,
    },
    UnlockPending {
        lock_id: AccountLockId,
        locked_at: UnixSeconds,
        reason: AccountLockReason,
        authority: AccountLockAuthorityKind,
        actor: Option<DeviceId>,
        unlock_initiated_at: UnixSeconds,
        unlock_deadline: UnixSeconds,
        unlock_initiator: AccountUnlockInitiator,
    },
}

impl AccountLockState {
    #[must_use]
    pub const fn is_locked(self) -> bool {
        !matches!(self, Self::Unlocked)
    }

    #[must_use]
    pub const fn lock_id(self) -> Option<AccountLockId> {
        match self {
            Self::Unlocked => None,
            Self::Locked { lock_id, .. } | Self::UnlockPending { lock_id, .. } => Some(lock_id),
        }
    }
}

/// Scope đóng của khẳng định khóa khôi phục cho khóa/mở tài
/// khoản. Khẳng định một scope không trình được cho chuyển trạng
/// thái khác.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecoveryKeyLockScope {
    Lock,
    CancelUnlock,
    InitiateUnlock,
}

/// Khẳng định khóa khôi phục đã xác minh cho đúng một chuyển
/// trạng thái khóa/mở. Trường riêng tư, không `Clone`/`Copy`,
/// tiêu hao theo giá trị kể cả khi bị từ chối. Tầng gọi chỉ mint
/// sau admission + ghi thành công lần thử khóa khôi phục purpose
/// `Reauthentication` trong cùng giao dịch với chuyển trạng thái
/// tiêu thụ khẳng định này; domain không nhận khóa/digest nào.
pub struct VerifiedRecoveryKeyLockAssertion {
    account_id: AccountId,
    recovery_key_version: u64,
    scope: RecoveryKeyLockScope,
    operation_id: AccountLockOperationId,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedRecoveryKeyLockAssertion {
    /// Dựng từ kết quả server đã xác minh khóa khôi phục đúng
    /// scope/thao tác. Aggregate vẫn kiểm gắn kết, phiên bản hiện
    /// hành và cửa sổ tối đa 300 giây tại commit.
    #[must_use]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        recovery_key_version: u64,
        scope: RecoveryKeyLockScope,
        operation_id: AccountLockOperationId,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            recovery_key_version,
            scope,
            operation_id,
            observed_at,
            valid_until,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn scope(&self) -> RecoveryKeyLockScope {
        self.scope
    }

    #[must_use]
    pub const fn operation_id(&self) -> AccountLockOperationId {
        self.operation_id
    }
}

/// Thẩm quyền khóa/hủy mở, enum đóng ba đường. Không biến thể
/// OTP đơn thuần/passkey đơn thuần/phiên thường.
pub enum AccountLockAuthority {
    /// Grant §4.4 `LockAccount` trên thiết bị tin cậy chính/phụ.
    TrustedDevice(SensitiveActionGrant),
    /// Cặp OTP email cũ + passkey tươi goal `LockAccount`.
    DefensivePair(VerifiedDefensivePair),
    /// Khẳng định khóa khôi phục scope `Lock`/`CancelUnlock`.
    RecoveryKey(VerifiedRecoveryKeyLockAssertion),
}

/// Thẩm quyền khởi tạo mở, enum đóng hai đường. Cố ý không biến
/// thể thiết bị phụ/OTP/passkey/cặp phòng thủ.
pub enum AccountUnlockAuthority {
    /// Grant §4.4 `UnlockAccount { lock }` máy chính + mật khẩu
    /// két exact episode.
    TrustedPrimary(SensitiveActionGrant),
    /// Khẳng định khóa khôi phục scope `InitiateUnlock`.
    RecoveryKey(VerifiedRecoveryKeyLockAssertion),
}

/// Trạng thái passkey trình trong cặp phòng thủ theo sổ passkey
/// phía tầng gọi trong cùng giao dịch; `Unknown` fail-closed.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountLockPasskeyState {
    Active,
    Inactive,
    Unknown,
}

/// Ảnh chụp thẩm quyền do server suy từ CSDL trong cùng giao dịch
/// với chuyển trạng thái, không trường nào từ request. Tài khoản
/// vẫn `Active` khi khóa; hạn chế là trục riêng tầng gọi suy từ
/// aggregate khóa + đổi email.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AccountLockSnapshot {
    pub account_id: AccountId,
    pub account_state: AccountState,
    /// Thiết bị đang trình thao tác; `None` cho cặp phòng thủ/
    /// khóa khôi phục trên máy lạ.
    pub device_id: Option<DeviceId>,
    pub device_trust: DeviceTrustState,
    pub restriction: AccountRestriction,
    /// Danh tính email hiện tại để đối chiếu cặp phòng thủ.
    pub current_email_identity: EmailIdentityId,
    /// Phiên bản khóa khôi phục hiện hành; 0 là ảnh chụp hỏng
    /// khi trình khẳng định khóa khôi phục.
    pub current_recovery_key_version: u64,
    /// Passkey trong cặp phòng thủ còn `Active` không.
    pub defensive_passkey_state: AccountLockPasskeyState,
}

/// Actor của hiệu ứng audit: chủ tài khoản trên thiết bị (hoặc
/// không thiết bị cho cặp phòng thủ/khóa khôi phục), hoặc hệ
/// thống quan sát effectuate.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountLockEffectActor {
    Account { device_id: Option<DeviceId> },
    System,
}

/// Hiệu ứng tầng gọi thực thi nguyên tử cùng giao dịch theo đúng
/// thứ tự phát ra. Enum đóng, không token/phiên/nội dung két.
#[derive(PartialEq, Eq)]
pub enum AccountLockEffect {
    RecordAudit {
        operation_id: AccountLockOperationId,
        kind: AccountLockAuditKind,
        actor: AccountLockEffectActor,
    },
    Notify {
        operation_id: AccountLockOperationId,
        phase: AccountLockNotificationPhase,
    },
    /// Đánh dấu khóa ở tầng vé: cắt vé ngay, không ân hạn đọc.
    MarkTicketAccountLock {
        lock_id: AccountLockId,
        lock_epoch: u64,
    },
    /// Gỡ dấu khóa ở tầng vé sau effectuate; không hồi sinh vé cũ.
    MarkTicketAccountUnlock {
        lock_id: AccountLockId,
        lock_epoch: u64,
    },
    /// Thu hồi mọi phiên của tài khoản; giữ push token thiết bị
    /// để thông báo khóa vẫn tới được.
    RevokeAllSessions,
    CancelPendingDeviceEnrollments,
    /// Đóng băng lần đổi email đang chờ: không hoàn tất/khởi tạo/
    /// áp dụng khi khóa, chỉ hủy được; không sửa email ở đây.
    FreezePendingEmailChange,
}

/// Kết cục một lần gọi mutation.
#[derive(PartialEq, Eq)]
pub enum AccountLockOutcome {
    Applied {
        effects: Vec<AccountLockEffect>,
    },
    /// Thử lại exact thao tác cuối: không hiệu ứng, không mutate,
    /// không gia hạn deadline.
    AlreadyApplied,
    /// Quan sát chưa tới deadline: không mutate, định danh quan
    /// sát không tiêu hao.
    NoChange,
}

impl AccountLockOutcome {
    #[must_use]
    pub fn effects(&self) -> &[AccountLockEffect] {
        match self {
            Self::Applied { effects } => effects,
            Self::AlreadyApplied | Self::NoChange => &[],
        }
    }
}

/// Fingerprint thao tác cuối đã ghi, mọi trục trình bày, cho
/// idempotency thử lại ngay sau nó. Tầng gọi vẫn khử trùng lặp
/// vĩnh viễn theo `(account_id, operation UUID)` (A-B-A).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountLockOperationFingerprint {
    Locked {
        lock_id: AccountLockId,
        reason: AccountLockReason,
        authority: AccountLockAuthorityKind,
        actor: Option<DeviceId>,
    },
    UnlockInitiated {
        lock_id: AccountLockId,
        authority: AccountLockAuthorityKind,
        actor: Option<DeviceId>,
    },
    UnlockCancelled {
        lock_id: AccountLockId,
        reason: AccountLockReason,
        authority: AccountLockAuthorityKind,
        actor: Option<DeviceId>,
    },
    UnlockEffectuated {
        lock_id: AccountLockId,
    },
}

/// Thao tác cuối đã ghi của aggregate.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AccountLockLastOperation {
    pub operation_id: AccountLockOperationId,
    pub fingerprint: AccountLockOperationFingerprint,
}

/// Một người nhận trong bảng người nhận đóng của thông báo khóa
/// tài khoản, ảnh chụp tại sự kiện.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountLockNotificationRecipient {
    PushDevice { device_id: DeviceId },
    CurrentEmailIdentity,
}

/// Bảng người nhận đóng: push mọi thiết bị tin cậy `Active` của
/// tài khoản (tối đa [`MAX_TRUSTED_DEVICES`], gồm actor, không
/// trùng) rồi đúng một email hiện tại ở cuối. Không thiết bị
/// `Active` nào thì chỉ email. Ảnh chụp quá trần/trùng/actor
/// không nằm trong tập `Active` là lỗi fail-closed, không cắt
/// bớt lặng lẽ.
///
/// # Errors
///
/// [`AccountLockError::InvalidRecipients`] khi ảnh chụp không
/// khả thi.
pub fn account_lock_notification_recipients(
    active_trusted_devices: &[DeviceId],
    actor_device: Option<DeviceId>,
) -> Result<Vec<AccountLockNotificationRecipient>, AccountLockError> {
    if active_trusted_devices.len() > MAX_TRUSTED_DEVICES as usize {
        return Err(AccountLockError::InvalidRecipients);
    }
    let mut seen = std::collections::HashSet::with_capacity(active_trusted_devices.len());
    if !active_trusted_devices
        .iter()
        .all(|device_id| seen.insert(*device_id))
    {
        return Err(AccountLockError::InvalidRecipients);
    }
    if let Some(actor) = actor_device
        && !active_trusted_devices.contains(&actor)
    {
        return Err(AccountLockError::InvalidRecipients);
    }
    Ok(active_trusted_devices
        .iter()
        .map(|device_id| AccountLockNotificationRecipient::PushDevice {
            device_id: *device_id,
        })
        .chain(std::iter::once(
            AccountLockNotificationRecipient::CurrentEmailIdentity,
        ))
        .collect())
}

/// Lỗi aggregate. Mọi biến thể cùng một `public_code` generic:
/// không oracle phân biệt trạng thái khóa/thẩm quyền ra ngoài.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum AccountLockError {
    #[error("account lock not available")]
    ClockRollback,
    #[error("account lock not available")]
    OperationConflict,
    #[error("account lock not available")]
    SnapshotMismatch,
    #[error("account lock not available")]
    AccountNotActive,
    #[error("account lock not available")]
    AccountStateUnknown,
    #[error("account lock not available")]
    RestrictionUnknown,
    /// Phía khởi tạo chờ đổi email (hoặc initiator `Unknown`)
    /// trình chuyển trạng thái phòng thủ bị cấm.
    #[error("account lock not available")]
    AccountRestricted,
    /// Grant/cặp/khẳng định lệch tài khoản/đích/scope/phiên bản/
    /// thiết bị/phương thức/binding.
    #[error("account lock not available")]
    AuthorityMismatch,
    /// Bằng chứng thẩm quyền ngoài cửa sổ tươi tại commit.
    #[error("account lock not available")]
    AuthorityStale,
    #[error("account lock not available")]
    AlreadyLocked,
    #[error("account lock not available")]
    NotLocked,
    #[error("account lock not available")]
    UnlockAlreadyPending,
    #[error("account lock not available")]
    UnlockNotPending,
    #[error("account lock not available")]
    UnlockNotDue,
    /// Lần chờ đã tới deadline: effectuate/quan sát trước, hiệu
    /// ứng effectuate đi trước mọi hiệu ứng khác.
    #[error("account lock not available")]
    UnlockDueObserveFirst,
    #[error("account lock not available")]
    UnlockInitiateLimitReached,
    #[error("account lock not available")]
    InvalidTarget,
    #[error("account lock not available")]
    InvalidRecipients,
    #[error("account lock not available")]
    GenerationExhausted,
    #[error("account lock not available")]
    InvalidRecord,
    #[error("account lock not available")]
    Overflow,
}

impl AccountLockError {
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

/// Bản ghi lưu trữ của aggregate. Không email/token/phiên/nội
/// dung két nào. Không `Clone`/`Serialize`, `Debug` che.
#[derive(PartialEq, Eq)]
pub struct AccountAccountLockRecord {
    pub account_id: AccountId,
    pub state: AccountLockState,
    /// Mốc khởi tạo mở còn trong cửa sổ trần, tối đa 3, sắp xếp
    /// không giảm, xuyên episode.
    pub unlock_initiate_history: Vec<UnixSeconds>,
    pub lock_epoch: u64,
    pub last_operation: Option<AccountLockLastOperation>,
    pub created_at: UnixSeconds,
    pub last_event_at: UnixSeconds,
    pub generation: u64,
}

#[derive(Clone, PartialEq, Eq)]
struct State {
    account_id: AccountId,
    lock_state: AccountLockState,
    unlock_initiate_history: Vec<UnixSeconds>,
    lock_epoch: u64,
    last_operation: Option<AccountLockLastOperation>,
    created_at: UnixSeconds,
    last_event_at: UnixSeconds,
    generation: u64,
}

/// Aggregate khóa tài khoản của một tài khoản. Không
/// `Clone`/`Copy`/`Default`/`Serialize`, không cache qua request:
/// dựng lại từ bản ghi trong giao dịch, ghi CAS `generation`
/// cùng hiệu ứng/audit/outbox.
pub struct AccountAccountLock {
    state: State,
}

redacted_debug!(
    AccountLockReason,
    AccountLockAuthorityKind,
    AccountLockAuditKind,
    AccountLockNotificationPhase,
    AccountUnlockInitiator,
    AccountLockState,
    RecoveryKeyLockScope,
    VerifiedRecoveryKeyLockAssertion,
    AccountLockPasskeyState,
    AccountLockSnapshot,
    AccountLockEffectActor,
    AccountLockEffect,
    AccountLockOutcome,
    AccountLockOperationFingerprint,
    AccountLockLastOperation,
    AccountLockNotificationRecipient,
    AccountLockError,
    AccountAccountLockRecord,
    AccountAccountLock
);

fn window_fresh(
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
    now: UnixSeconds,
    max_window_secs: i64,
) -> bool {
    valid_until
        .get()
        .checked_sub(observed_at.get())
        .is_some_and(|window| (1..=max_window_secs).contains(&window))
        && observed_at <= now
        && now < valid_until
}

/// Deadline chờ hủy exact từ mốc khởi tạo mở; `None` khi tràn
/// `i64` (khởi tạo như vậy không đặt được deadline, bản ghi chứa
/// nó là hỏng). Một định nghĩa duy nhất cho khởi tạo + dựng lại.
fn checked_unlock_deadline(initiated_at: UnixSeconds) -> Option<UnixSeconds> {
    initiated_at
        .get()
        .checked_add(ACCOUNT_UNLOCK_WAIT_SECS)
        .map(UnixSeconds::new)
}

/// Cặp hiệu ứng đầu cố định của mọi chuyển trạng thái: audit rồi
/// thông báo. Hiệu ứng riêng của chuyển trạng thái nối sau cặp
/// này, không chèn trước/giữa.
fn audit_notify_effects(
    operation_id: AccountLockOperationId,
    kind: AccountLockAuditKind,
    phase: AccountLockNotificationPhase,
    actor: AccountLockEffectActor,
) -> Vec<AccountLockEffect> {
    vec![
        AccountLockEffect::RecordAudit {
            operation_id,
            kind,
            actor,
        },
        AccountLockEffect::Notify {
            operation_id,
            phase,
        },
    ]
}

/// Trục chờ đổi email trong hạn chế ảnh chụp, nếu có.
const fn pending_initiator(restriction: AccountRestriction) -> Option<RestrictionInitiator> {
    match restriction {
        AccountRestriction::PendingEmailChangeWithoutOldEmail { initiator } => Some(initiator),
        AccountRestriction::Locked {
            pending_email_change_initiator,
        } => pending_email_change_initiator,
        AccountRestriction::None | AccountRestriction::Unknown => None,
    }
}

/// Proof of the exact, freshly applied account-lock operation. The
/// registry may consume this to terminalize its pending enrollment without
/// impersonating a primary device or candidate. Storage must additionally
/// commit the immutable source operation and pending cut in one transaction.
#[cfg(pg17_tests)]
pub(crate) struct AccountLockPendingCut {
    account_id: AccountId,
    operation_id: AccountLockOperationId,
    observed_at: UnixSeconds,
}
#[cfg(pg17_tests)]
impl AccountLockPendingCut {
    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }
    #[must_use]
    pub const fn operation_id(&self) -> AccountLockOperationId {
        self.operation_id
    }
    #[must_use]
    pub const fn observed_at(&self) -> UnixSeconds {
        self.observed_at
    }
}

impl AccountAccountLock {
    /// Genesis trong bundle tạo tài khoản: `Unlocked`,
    /// `lock_epoch = 0`, `generation = 1`. Caller production nội
    /// bộ duy nhất là
    /// [`crate::account_creation::plan_account_creation`] (kiểm
    /// genesis-exact tại đó); vẫn `pub(crate)`, không mở
    /// visibility. Tài khoản cũ thiếu bản ghi không gọi hàm này
    /// để suy `Unlocked`; migration tường minh fail-closed phía
    /// tầng gọi.
    #[must_use]
    pub(crate) fn create(account_id: AccountId, now: UnixSeconds) -> Self {
        Self {
            state: State {
                account_id,
                lock_state: AccountLockState::Unlocked,
                unlock_initiate_history: Vec::new(),
                lock_epoch: 0,
                last_operation: None,
                created_at: now,
                last_event_at: now,
                generation: 1,
            },
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.state.account_id
    }

    /// Trạng thái đã ghi; query không mutate, lần chờ quá
    /// deadline vẫn `UnlockPending` cho tới mutation effectuate.
    #[must_use]
    pub const fn state(&self) -> AccountLockState {
        self.state.lock_state
    }

    #[must_use]
    pub const fn lock_epoch(&self) -> u64 {
        self.state.lock_epoch
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.state.generation
    }

    #[must_use]
    pub fn unlock_initiate_history(&self) -> &[UnixSeconds] {
        &self.state.unlock_initiate_history
    }

    #[must_use]
    pub const fn last_operation(&self) -> Option<AccountLockLastOperation> {
        self.state.last_operation
    }

    /// Return a sealed system cancellation proof for the exact lock
    /// episode that just applied at the caller's transaction clock.
    #[must_use]
    #[cfg(pg17_tests)]
    pub(crate) fn pending_cut(
        &self,
        operation_id: AccountLockOperationId,
        now: UnixSeconds,
    ) -> Option<AccountLockPendingCut> {
        match (self.state.last_operation, self.state.lock_state) {
            (
                Some(AccountLockLastOperation {
                    operation_id: id,
                    fingerprint: AccountLockOperationFingerprint::Locked { lock_id, .. },
                }),
                AccountLockState::Locked {
                    lock_id: episode,
                    locked_at,
                    ..
                },
            ) if id == operation_id
                && lock_id == episode
                && locked_at == now
                && self.state.last_event_at == now =>
            {
                Some(AccountLockPendingCut {
                    account_id: self.state.account_id,
                    operation_id,
                    observed_at: now,
                })
            }
            _ => None,
        }
    }

    /// Deadline mở đang chờ, nếu có; query không mutate.
    #[must_use]
    pub const fn unlock_deadline(&self) -> Option<UnixSeconds> {
        match self.state.lock_state {
            AccountLockState::UnlockPending {
                unlock_deadline, ..
            } => Some(unlock_deadline),
            AccountLockState::Unlocked | AccountLockState::Locked { .. } => None,
        }
    }

    /// Lần chờ đã tới deadline tại `now` chưa; query không
    /// mutate, tầng gọi vẫn phải effectuate bằng mutation.
    #[must_use]
    pub fn unlock_due_at(&self, now: UnixSeconds) -> bool {
        self.unlock_deadline()
            .is_some_and(|deadline| now >= deadline)
    }

    /// Hạn chế tầng gọi trình cho cổng §4.4/aggregate khác, giao
    /// trục khóa của aggregate này với trục chờ đổi email
    /// `pending_initiator` suy từ aggregate đổi email cùng giao
    /// dịch (`None` khi không chờ thật).
    #[must_use]
    pub const fn restriction(
        &self,
        pending_initiator: Option<RestrictionInitiator>,
    ) -> AccountRestriction {
        match self.state.lock_state {
            AccountLockState::Unlocked => match pending_initiator {
                Some(initiator) => {
                    AccountRestriction::PendingEmailChangeWithoutOldEmail { initiator }
                }
                None => AccountRestriction::None,
            },
            AccountLockState::Locked { .. } | AccountLockState::UnlockPending { .. } => {
                AccountRestriction::Locked {
                    pending_email_change_initiator: pending_initiator,
                }
            }
        }
    }

    fn commit(&mut self, next: State) -> Result<(), AccountLockError> {
        let generation = self
            .state
            .generation
            .checked_add(1)
            .ok_or(AccountLockError::GenerationExhausted)?;
        self.state = State { generation, ..next };
        Ok(())
    }

    /// Nhận diện thử lại/xung đột theo định danh thao tác cuối.
    /// `candidates` là fingerprint trình bày khả thi của đường
    /// gọi này; exact một ứng viên là `AlreadyApplied` kể cả
    /// đồng hồ lùi/bằng chứng đã cũ (bằng chứng trình kèm vẫn
    /// cháy), cùng định danh khác fingerprint là xung đột.
    fn retry_check(
        &self,
        operation_id: AccountLockOperationId,
        candidates: &[AccountLockOperationFingerprint],
    ) -> Result<Option<AccountLockOutcome>, AccountLockError> {
        match self.state.last_operation {
            Some(last) if last.operation_id == operation_id => {
                if candidates.contains(&last.fingerprint) {
                    Ok(Some(AccountLockOutcome::AlreadyApplied))
                } else {
                    Err(AccountLockError::OperationConflict)
                }
            }
            _ => Ok(None),
        }
    }

    fn check_clock(&self, now: UnixSeconds) -> Result<(), AccountLockError> {
        if now < self.state.last_event_at {
            return Err(AccountLockError::ClockRollback);
        }
        Ok(())
    }

    fn check_generation_available(&self) -> Result<(), AccountLockError> {
        if self.state.generation == u64::MAX {
            return Err(AccountLockError::GenerationExhausted);
        }
        Ok(())
    }

    fn check_clock_and_generation(&self, now: UnixSeconds) -> Result<(), AccountLockError> {
        self.check_clock(now)?;
        self.check_generation_available()
    }

    /// Ảnh chụp phải của đúng tài khoản aggregate. Kiểm riêng
    /// trước nhận diện thử lại ở đường gọi (lệch tài khoản thắng
    /// `AlreadyApplied`/xung đột) và kiểm lại trong
    /// [`Self::check_snapshot`] để hàm đó tự đủ fail-closed.
    fn check_snapshot_account(
        &self,
        snapshot: &AccountLockSnapshot,
    ) -> Result<(), AccountLockError> {
        if snapshot.account_id != self.state.account_id {
            return Err(AccountLockError::SnapshotMismatch);
        }
        Ok(())
    }

    fn check_snapshot(
        &self,
        snapshot: &AccountLockSnapshot,
        actor: Option<DeviceId>,
    ) -> Result<(), AccountLockError> {
        self.check_snapshot_account(snapshot)?;
        match snapshot.account_state {
            AccountState::Active => {}
            AccountState::Inactive => return Err(AccountLockError::AccountNotActive),
            AccountState::Unknown => return Err(AccountLockError::AccountStateUnknown),
        }
        if matches!(snapshot.restriction, AccountRestriction::Unknown) {
            return Err(AccountLockError::RestrictionUnknown);
        }
        // Ảnh chụp hạn chế phải khớp trục khóa của chính
        // aggregate này: mở thì không mang trục `Locked`, khóa/
        // chờ mở thì bắt buộc trục `Locked` (kèm trục chờ đổi
        // email nếu có). Lệch là ảnh chụp hỏng/cũ, fail-closed.
        let restriction_matches_state = match self.state.lock_state {
            AccountLockState::Unlocked => matches!(
                snapshot.restriction,
                AccountRestriction::None
                    | AccountRestriction::PendingEmailChangeWithoutOldEmail { .. }
            ),
            AccountLockState::Locked { .. } | AccountLockState::UnlockPending { .. } => {
                matches!(snapshot.restriction, AccountRestriction::Locked { .. })
            }
        };
        if !restriction_matches_state {
            return Err(AccountLockError::SnapshotMismatch);
        }
        // Trục khởi tạo chờ đổi email: chuyển trạng thái phòng
        // thủ (khóa/hủy mở/khởi tạo mở) cấm từ phía khởi tạo và
        // initiator Unknown, như cổng §4.4. Presenter xét theo
        // thiết bị đang trình thao tác như cổng: actor của grant
        // nếu có, ngược lại `snapshot.device_id` — cặp phòng thủ/
        // khóa khôi phục actor `None` nhưng trình trên thiết bị
        // khởi tạo vẫn là phía khởi tạo, còn trình trên thiết bị
        // đăng ký khi initiator `Known(None)` (máy lạ) thì không.
        let presenter = actor.or(snapshot.device_id);
        if let Some(initiator) = pending_initiator(snapshot.restriction) {
            let presenter_is_initiator = match initiator {
                RestrictionInitiator::Known(Some(device)) => presenter == Some(device),
                RestrictionInitiator::Known(None) => presenter.is_none(),
                RestrictionInitiator::Unknown => true,
            };
            if presenter_is_initiator {
                return Err(AccountLockError::AccountRestricted);
            }
        }
        Ok(())
    }

    /// Bằng chứng thẩm quyền (grant/khẳng định khóa khôi phục)
    /// phải mint không trước sự kiện cuối của aggregate và còn
    /// tươi trong cửa sổ tối đa tại commit; cả hai trục đều là
    /// `AuthorityStale`.
    fn check_evidence_fresh(
        &self,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        now: UnixSeconds,
        max_window_secs: i64,
    ) -> Result<(), AccountLockError> {
        if observed_at < self.state.last_event_at
            || !window_fresh(observed_at, valid_until, now, max_window_secs)
        {
            return Err(AccountLockError::AuthorityStale);
        }
        Ok(())
    }

    fn validate_grant(
        &self,
        grant: &SensitiveActionGrant,
        operation_id: AccountLockOperationId,
        snapshot: &AccountLockSnapshot,
        now: UnixSeconds,
    ) -> Result<DeviceId, AccountLockError> {
        let Some(device_id) = grant.device_id() else {
            return Err(AccountLockError::AuthorityMismatch);
        };
        if grant.account_id() != self.state.account_id
            || grant.operation_id().as_uuid() != operation_id.as_uuid()
            || grant.is_pending_email_change_retry()
            || !grant.obligations().is_empty()
            || !grant.binding().is_valid()
            || snapshot.device_id != Some(device_id)
        {
            return Err(AccountLockError::AuthorityMismatch);
        }
        self.check_evidence_fresh(
            grant.observed_at(),
            grant.valid_until(),
            now,
            SENSITIVE_GRANT_WINDOW_SECS,
        )?;
        Ok(device_id)
    }

    fn validate_recovery_assertion(
        &self,
        assertion: &VerifiedRecoveryKeyLockAssertion,
        operation_id: AccountLockOperationId,
        expected_scope: RecoveryKeyLockScope,
        snapshot: &AccountLockSnapshot,
        now: UnixSeconds,
    ) -> Result<(), AccountLockError> {
        if assertion.account_id != self.state.account_id
            || assertion.scope != expected_scope
            || assertion.operation_id != operation_id
            || assertion.recovery_key_version == 0
            || assertion.recovery_key_version != snapshot.current_recovery_key_version
        {
            return Err(AccountLockError::AuthorityMismatch);
        }
        self.check_evidence_fresh(
            assertion.observed_at,
            assertion.valid_until,
            now,
            RECOVERY_ASSERTION_WINDOW_SECS,
        )
    }

    /// Kiểm thẩm quyền khóa/hủy mở, trả lớp + actor. `cancel`
    /// chọn scope khóa khôi phục kỳ vọng theo trạng thái đích.
    fn validate_lock_authority(
        &self,
        authority: &AccountLockAuthority,
        operation_id: AccountLockOperationId,
        cancel: bool,
        snapshot: &AccountLockSnapshot,
        now: UnixSeconds,
    ) -> Result<(AccountLockAuthorityKind, Option<DeviceId>), AccountLockError> {
        match authority {
            AccountLockAuthority::TrustedDevice(grant) => {
                if grant.action() != SensitiveAction::LockAccount
                    || !matches!(
                        snapshot.device_trust,
                        DeviceTrustState::TrustedPrimary | DeviceTrustState::TrustedSecondary
                    )
                    || !matches!(
                        grant.method(),
                        ReauthenticationMethod::VaultPassword
                            | ReauthenticationMethod::BiometricCurrentSet
                    )
                {
                    return Err(AccountLockError::AuthorityMismatch);
                }
                let device_id = self.validate_grant(grant, operation_id, snapshot, now)?;
                Ok((AccountLockAuthorityKind::TrustedDevice, Some(device_id)))
            }
            AccountLockAuthority::DefensivePair(pair) => {
                if pair.account_id() != self.state.account_id
                    || pair.goal() != DefensiveGoal::LockAccount
                    || pair.email_identity() != snapshot.current_email_identity
                    || snapshot.defensive_passkey_state != AccountLockPasskeyState::Active
                {
                    return Err(AccountLockError::AuthorityMismatch);
                }
                // Cặp mint trước sự kiện cuối (vd trước lần khởi
                // tạo mở đang chờ hủy) là bằng chứng cũ theo trục
                // sự kiện, như grant/khẳng định khóa khôi phục:
                // `AuthorityStale` kể cả còn tươi theo đồng hồ.
                if pair.verified_at() < self.state.last_event_at || !pair.is_fresh_at(now) {
                    return Err(AccountLockError::AuthorityStale);
                }
                Ok((AccountLockAuthorityKind::DefensivePair, None))
            }
            AccountLockAuthority::RecoveryKey(assertion) => {
                let scope = if cancel {
                    RecoveryKeyLockScope::CancelUnlock
                } else {
                    RecoveryKeyLockScope::Lock
                };
                self.validate_recovery_assertion(assertion, operation_id, scope, snapshot, now)?;
                Ok((AccountLockAuthorityKind::RecoveryKey, None))
            }
        }
    }

    /// Trục fingerprint trình bày của thẩm quyền khóa/hủy mở,
    /// trích không kiểm tươi để nhận diện thử lại exact.
    fn lock_authority_axes(
        authority: &AccountLockAuthority,
    ) -> (AccountLockAuthorityKind, Option<DeviceId>) {
        match authority {
            AccountLockAuthority::TrustedDevice(grant) => {
                (AccountLockAuthorityKind::TrustedDevice, grant.device_id())
            }
            AccountLockAuthority::DefensivePair(_) => {
                (AccountLockAuthorityKind::DefensivePair, None)
            }
            AccountLockAuthority::RecoveryKey(_) => (AccountLockAuthorityKind::RecoveryKey, None),
        }
    }

    /// Trục fingerprint trình bày của thẩm quyền khởi tạo mở,
    /// trích không kiểm tươi như [`Self::lock_authority_axes`].
    fn unlock_authority_axes(
        authority: &AccountUnlockAuthority,
    ) -> (AccountLockAuthorityKind, Option<DeviceId>) {
        match authority {
            AccountUnlockAuthority::TrustedPrimary(grant) => {
                (AccountLockAuthorityKind::TrustedDevice, grant.device_id())
            }
            AccountUnlockAuthority::RecoveryKey(_) => (AccountLockAuthorityKind::RecoveryKey, None),
        }
    }

    /// Khóa tài khoản ngay từ `Unlocked` với episode `lock_id`
    /// mới, hoặc hủy lần mở đang chờ khi `UnlockPending` với
    /// `lock_id` là đúng episode đang chờ (về `Locked` cùng
    /// episode/lý do/thẩm quyền gốc). Đang `Locked` thao tác mới
    /// bị từ chối `AlreadyLocked` không mutate/reset. Thử lại
    /// exact thao tác cuối nhận `AlreadyApplied`.
    ///
    /// # Errors
    ///
    /// [`AccountLockError`] phân biệt lý do cho phía server; ra
    /// ngoài chỉ trả `public_code` generic.
    pub fn lock_account(
        &mut self,
        operation_id: AccountLockOperationId,
        lock_id: AccountLockId,
        reason: AccountLockReason,
        authority: AccountLockAuthority,
        snapshot: &AccountLockSnapshot,
        now: UnixSeconds,
    ) -> Result<AccountLockOutcome, AccountLockError> {
        self.lock_inner(
            operation_id,
            lock_id,
            reason,
            authority,
            snapshot,
            now,
            false,
        )
    }

    /// Hủy lần mở đang chờ tường minh, về `Locked` cùng episode.
    /// Không đang chờ là lỗi, không tự thành khóa mới. `reason`
    /// chỉ vào fingerprint idempotency của thao tác hủy, không
    /// thay lý do episode gốc và không vào audit/thông báo.
    ///
    /// # Errors
    ///
    /// Như [`AccountAccountLock::lock_account`].
    pub fn cancel_unlock(
        &mut self,
        operation_id: AccountLockOperationId,
        lock_id: AccountLockId,
        reason: AccountLockReason,
        authority: AccountLockAuthority,
        snapshot: &AccountLockSnapshot,
        now: UnixSeconds,
    ) -> Result<AccountLockOutcome, AccountLockError> {
        self.lock_inner(
            operation_id,
            lock_id,
            reason,
            authority,
            snapshot,
            now,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn lock_inner(
        &mut self,
        operation_id: AccountLockOperationId,
        lock_id: AccountLockId,
        reason: AccountLockReason,
        authority: AccountLockAuthority,
        snapshot: &AccountLockSnapshot,
        now: UnixSeconds,
        cancel_only: bool,
    ) -> Result<AccountLockOutcome, AccountLockError> {
        self.check_snapshot_account(snapshot)?;
        let (kind, actor) = Self::lock_authority_axes(&authority);
        let locked_fp = AccountLockOperationFingerprint::Locked {
            lock_id,
            reason,
            authority: kind,
            actor,
        };
        let cancelled_fp = AccountLockOperationFingerprint::UnlockCancelled {
            lock_id,
            reason,
            authority: kind,
            actor,
        };
        let candidates: &[AccountLockOperationFingerprint] = if cancel_only {
            &[cancelled_fp]
        } else {
            &[locked_fp, cancelled_fp]
        };
        if let Some(outcome) = self.retry_check(operation_id, candidates)? {
            return Ok(outcome);
        }
        self.check_clock_and_generation(now)?;
        let cancel = match self.state.lock_state {
            AccountLockState::Unlocked => {
                if cancel_only {
                    return Err(AccountLockError::UnlockNotPending);
                }
                false
            }
            AccountLockState::Locked { .. } => {
                return Err(if cancel_only {
                    AccountLockError::UnlockNotPending
                } else {
                    AccountLockError::AlreadyLocked
                });
            }
            AccountLockState::UnlockPending {
                lock_id: pending_lock_id,
                unlock_deadline,
                ..
            } => {
                if lock_id != pending_lock_id {
                    return Err(AccountLockError::InvalidTarget);
                }
                if now >= unlock_deadline {
                    return Err(AccountLockError::UnlockDueObserveFirst);
                }
                true
            }
        };
        self.check_snapshot(snapshot, actor)?;
        let (kind, actor) =
            self.validate_lock_authority(&authority, operation_id, cancel, snapshot, now)?;
        let mut next = self.state.clone();
        let effects = if cancel {
            let AccountLockState::UnlockPending {
                lock_id: episode,
                locked_at,
                reason: episode_reason,
                authority: episode_authority,
                actor: episode_actor,
                ..
            } = next.lock_state
            else {
                unreachable!("cancel only from UnlockPending")
            };
            next.lock_state = AccountLockState::Locked {
                lock_id: episode,
                locked_at,
                reason: episode_reason,
                authority: episode_authority,
                actor: episode_actor,
            };
            audit_notify_effects(
                operation_id,
                AccountLockAuditKind::UnlockCancelled { authority: kind },
                AccountLockNotificationPhase::UnlockCancelled,
                AccountLockEffectActor::Account { device_id: actor },
            )
        } else {
            next.lock_epoch = next
                .lock_epoch
                .checked_add(1)
                .ok_or(AccountLockError::Overflow)?;
            next.lock_state = AccountLockState::Locked {
                lock_id,
                locked_at: now,
                reason,
                authority: kind,
                actor,
            };
            let mut effects = audit_notify_effects(
                operation_id,
                AccountLockAuditKind::Locked {
                    reason,
                    authority: kind,
                },
                AccountLockNotificationPhase::Locked,
                AccountLockEffectActor::Account { device_id: actor },
            );
            effects.extend([
                AccountLockEffect::MarkTicketAccountLock {
                    lock_id,
                    lock_epoch: next.lock_epoch,
                },
                AccountLockEffect::RevokeAllSessions,
                AccountLockEffect::CancelPendingDeviceEnrollments,
                AccountLockEffect::FreezePendingEmailChange,
            ]);
            effects
        };
        next.last_operation = Some(AccountLockLastOperation {
            operation_id,
            fingerprint: if cancel { cancelled_fp } else { locked_fp },
        });
        next.last_event_at = now;
        self.commit(next)?;
        Ok(AccountLockOutcome::Applied { effects })
    }

    /// Khởi tạo mở khóa đúng episode `lock_id` đang `Locked`:
    /// đặt deadline chờ hủy 24 giờ, tài khoản vẫn khóa. Trần 3
    /// lần khởi tạo trong cửa sổ trượt 24 giờ xuyên episode, hủy
    /// không hoàn. Đang chờ thao tác mới bị từ chối không gia hạn
    /// deadline; chưa khóa bị từ chối.
    ///
    /// # Errors
    ///
    /// Như [`AccountAccountLock::lock_account`].
    pub fn initiate_unlock(
        &mut self,
        operation_id: AccountLockOperationId,
        lock_id: AccountLockId,
        authority: AccountUnlockAuthority,
        snapshot: &AccountLockSnapshot,
        now: UnixSeconds,
    ) -> Result<AccountLockOutcome, AccountLockError> {
        self.check_snapshot_account(snapshot)?;
        let (kind, actor) = Self::unlock_authority_axes(&authority);
        let fingerprint = AccountLockOperationFingerprint::UnlockInitiated {
            lock_id,
            authority: kind,
            actor,
        };
        if let Some(outcome) = self.retry_check(operation_id, &[fingerprint])? {
            return Ok(outcome);
        }
        self.check_clock_and_generation(now)?;
        let (locked_at, reason, episode_authority, episode_actor) = match self.state.lock_state {
            AccountLockState::Unlocked => return Err(AccountLockError::NotLocked),
            AccountLockState::UnlockPending {
                unlock_deadline, ..
            } => {
                return Err(if now >= unlock_deadline {
                    AccountLockError::UnlockDueObserveFirst
                } else {
                    AccountLockError::UnlockAlreadyPending
                });
            }
            AccountLockState::Locked {
                lock_id: episode,
                locked_at,
                reason,
                authority,
                actor,
            } => {
                if lock_id != episode {
                    return Err(AccountLockError::InvalidTarget);
                }
                (locked_at, reason, authority, actor)
            }
        };
        self.check_snapshot(snapshot, actor)?;
        let initiator = match &authority {
            AccountUnlockAuthority::TrustedPrimary(grant) => {
                if grant.action() != (SensitiveAction::UnlockAccount { lock: lock_id })
                    || snapshot.device_trust != DeviceTrustState::TrustedPrimary
                    || grant.method() != ReauthenticationMethod::VaultPassword
                {
                    return Err(AccountLockError::AuthorityMismatch);
                }
                let device_id = self.validate_grant(grant, operation_id, snapshot, now)?;
                AccountUnlockInitiator::TrustedPrimary(device_id)
            }
            AccountUnlockAuthority::RecoveryKey(assertion) => {
                self.validate_recovery_assertion(
                    assertion,
                    operation_id,
                    RecoveryKeyLockScope::InitiateUnlock,
                    snapshot,
                    now,
                )?;
                AccountUnlockInitiator::RecoveryKey
            }
        };
        // Trần cửa sổ trượt nửa mở (now - window, now]: mốc đúng
        // biên trái đã ra khỏi cửa sổ, hủy không hoàn hạn mức vì
        // lịch sử giữ nguyên qua hủy/episode. So qua `i128` để
        // `now` gần `i64::MIN` không tràn/wrap biên trái (mốc lịch
        // sử đúng `i64::MIN` vẫn trong cửa sổ khi biên toán học
        // nằm dưới `i64::MIN`).
        let window_start = i128::from(now.get()) - i128::from(ACCOUNT_UNLOCK_INITIATE_WINDOW_SECS);
        let mut history: Vec<UnixSeconds> = self
            .state
            .unlock_initiate_history
            .iter()
            .copied()
            .filter(|at| i128::from(at.get()) > window_start)
            .collect();
        if history.len() >= ACCOUNT_UNLOCK_INITIATE_MAX_PER_WINDOW as usize {
            return Err(AccountLockError::UnlockInitiateLimitReached);
        }
        let deadline = checked_unlock_deadline(now).ok_or(AccountLockError::Overflow)?;
        history.push(now);
        let mut next = self.state.clone();
        next.unlock_initiate_history = history;
        next.lock_state = AccountLockState::UnlockPending {
            lock_id,
            locked_at,
            reason,
            authority: episode_authority,
            actor: episode_actor,
            unlock_initiated_at: now,
            unlock_deadline: deadline,
            unlock_initiator: initiator,
        };
        next.last_operation = Some(AccountLockLastOperation {
            operation_id,
            fingerprint,
        });
        next.last_event_at = now;
        self.commit(next)?;
        Ok(AccountLockOutcome::Applied {
            effects: audit_notify_effects(
                operation_id,
                AccountLockAuditKind::UnlockInitiated { authority: kind },
                AccountLockNotificationPhase::UnlockInitiated,
                AccountLockEffectActor::Account { device_id: actor },
            ),
        })
    }

    /// Effectuate mở khóa đúng episode tại hoặc sau deadline,
    /// không grant. Trước deadline bị từ chối không mutate.
    ///
    /// # Errors
    ///
    /// Như [`AccountAccountLock::lock_account`].
    pub fn effectuate_unlock(
        &mut self,
        operation_id: AccountLockOperationId,
        lock_id: AccountLockId,
        now: UnixSeconds,
    ) -> Result<AccountLockOutcome, AccountLockError> {
        let fingerprint = AccountLockOperationFingerprint::UnlockEffectuated { lock_id };
        if let Some(outcome) = self.retry_check(operation_id, &[fingerprint])? {
            return Ok(outcome);
        }
        self.check_clock_and_generation(now)?;
        match self.state.lock_state {
            AccountLockState::Unlocked => Err(AccountLockError::NotLocked),
            AccountLockState::Locked { .. } => Err(AccountLockError::UnlockNotPending),
            AccountLockState::UnlockPending {
                lock_id: episode,
                unlock_deadline,
                ..
            } => {
                if lock_id != episode {
                    return Err(AccountLockError::InvalidTarget);
                }
                if now < unlock_deadline {
                    return Err(AccountLockError::UnlockNotDue);
                }
                self.apply_effectuate(operation_id, episode, now)
            }
        }
    }

    /// Quan sát thời gian trước mọi mutation khác của tầng gọi
    /// trong cùng giao dịch: lần chờ tới deadline thì
    /// effectuate và trả hiệu ứng của nó để thực thi trước;
    /// chưa tới thì `NoChange` không mutate/không tiêu hao định
    /// danh. Thử lại exact lần effectuate cuối nhận
    /// `AlreadyApplied`.
    ///
    /// # Errors
    ///
    /// Như [`AccountAccountLock::lock_account`].
    pub fn observe_time(
        &mut self,
        operation_id: AccountLockOperationId,
        now: UnixSeconds,
    ) -> Result<AccountLockOutcome, AccountLockError> {
        if let Some(last) = self.state.last_operation
            && last.operation_id == operation_id
        {
            return match last.fingerprint {
                AccountLockOperationFingerprint::UnlockEffectuated { .. } => {
                    Ok(AccountLockOutcome::AlreadyApplied)
                }
                _ => Err(AccountLockError::OperationConflict),
            };
        }
        self.check_clock(now)?;
        match self.state.lock_state {
            AccountLockState::UnlockPending {
                lock_id,
                unlock_deadline,
                ..
            } if now >= unlock_deadline => {
                // Generation chỉ xét khi thật sự mutate:
                // `NoChange` ở generation cực đại vẫn thành công.
                self.check_generation_available()?;
                self.apply_effectuate(operation_id, lock_id, now)
            }
            AccountLockState::Unlocked
            | AccountLockState::Locked { .. }
            | AccountLockState::UnlockPending { .. } => Ok(AccountLockOutcome::NoChange),
        }
    }

    fn apply_effectuate(
        &mut self,
        operation_id: AccountLockOperationId,
        lock_id: AccountLockId,
        now: UnixSeconds,
    ) -> Result<AccountLockOutcome, AccountLockError> {
        let mut next = self.state.clone();
        next.lock_epoch = next
            .lock_epoch
            .checked_add(1)
            .ok_or(AccountLockError::Overflow)?;
        next.lock_state = AccountLockState::Unlocked;
        next.last_operation = Some(AccountLockLastOperation {
            operation_id,
            fingerprint: AccountLockOperationFingerprint::UnlockEffectuated { lock_id },
        });
        next.last_event_at = now;
        let lock_epoch = next.lock_epoch;
        self.commit(next)?;
        let mut effects = audit_notify_effects(
            operation_id,
            AccountLockAuditKind::UnlockEffectuated,
            AccountLockNotificationPhase::UnlockEffectuated,
            AccountLockEffectActor::System,
        );
        effects.push(AccountLockEffect::MarkTicketAccountUnlock {
            lock_id,
            lock_epoch,
        });
        Ok(AccountLockOutcome::Applied { effects })
    }

    #[must_use]
    pub fn to_record(&self) -> AccountAccountLockRecord {
        AccountAccountLockRecord {
            account_id: self.state.account_id,
            state: self.state.lock_state,
            unlock_initiate_history: self.state.unlock_initiate_history.clone(),
            lock_epoch: self.state.lock_epoch,
            last_operation: self.state.last_operation,
            created_at: self.state.created_at,
            last_event_at: self.state.last_event_at,
            generation: self.state.generation,
        }
    }
}

impl AccountAccountLock {
    /// Dựng lại từ bản ghi, đối chiếu `expected_account_id` độc
    /// lập từ CSDL/server. Fail-closed, không tự sửa: deadline
    /// exact, `locked_at <= initiated_at <= deadline`, lịch sử
    /// khởi tạo tối đa 3 sắp xếp không giảm và còn trong cửa sổ
    /// của mốc cuối (mốc cũ hơn đã bị cắt khi khởi tạo kế),
    /// `lock_epoch` lẻ từ 1 khi khóa/chờ và chẵn khi mở (mở với
    /// epoch từ 2 bắt buộc lịch sử khởi tạo không rỗng và mốc sự
    /// kiện cuối tại/sau deadline chờ của lần khởi tạo cuối; khóa
    /// với epoch từ 3 — episode từ thứ hai — bắt buộc lịch sử
    /// không rỗng và khi khóa là thao tác cuối thì mốc khóa
    /// tại/sau deadline chờ checked của lần khởi tạo cuối
    /// (effectuate episode trước không thể sớm hơn); hủy mở là
    /// thao tác cuối thì mốc sự kiện cuối trước deadline chờ
    /// của lần khởi tạo cuối), actor
    /// khớp lớp thẩm quyền, thao tác cuối khớp trạng thái, mốc
    /// sự kiện đơn điệu, sàn `generation` khả thi từ số chuyển
    /// trạng thái tối thiểu suy được (khóa + effectuate theo
    /// epoch, khởi tạo theo lịch sử, hủy khi thao tác cuối là
    /// hủy).
    ///
    /// # Errors
    ///
    /// [`AccountLockError::SnapshotMismatch`] khi tài khoản lệch,
    /// [`AccountLockError::InvalidRecord`] cho mọi bất biến còn
    /// lại.
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn rehydrate(
        record: AccountAccountLockRecord,
        expected_account_id: AccountId,
    ) -> Result<Self, AccountLockError> {
        if record.account_id != expected_account_id {
            return Err(AccountLockError::SnapshotMismatch);
        }
        let invalid = AccountLockError::InvalidRecord;
        if record.generation == 0 || record.created_at > record.last_event_at {
            return Err(invalid);
        }
        // Lịch sử khởi tạo: tối đa trần, sắp xếp, trong đời tài
        // khoản, và mốc đầu còn trong cửa sổ của mốc cuối (khởi
        // tạo kế đã cắt mốc ngoài cửa sổ nửa mở). Span so qua
        // `i128`: mốc đầu/cuối ở hai cực `i64` là span vượt cửa
        // sổ (bản ghi hỏng), không tràn/wrap.
        let history = &record.unlock_initiate_history;
        if history.len() > ACCOUNT_UNLOCK_INITIATE_MAX_PER_WINDOW as usize
            || history
                .iter()
                .any(|at| *at < record.created_at || *at > record.last_event_at)
            || history.windows(2).any(|pair| pair[0] > pair[1])
            || (history.len() >= 2
                && i128::from(history[history.len() - 1].get()) - i128::from(history[0].get())
                    >= i128::from(ACCOUNT_UNLOCK_INITIATE_WINDOW_SECS))
        {
            return Err(invalid);
        }
        let last = record.last_operation;
        // Deadline chờ của lần khởi tạo mở cuối, nếu lịch sử có
        // mốc và deadline biểu diễn được; các nhánh trạng thái
        // dưới so mốc sự kiện/khóa/hủy với cùng một deadline này.
        let last_initiate_deadline = history.last().copied().and_then(checked_unlock_deadline);
        // Genesis exact: chưa chuyển trạng thái nào.
        if last.is_none()
            && (record.state != AccountLockState::Unlocked
                || record.lock_epoch != 0
                || !history.is_empty()
                || record.generation != 1
                || record.last_event_at != record.created_at)
        {
            return Err(invalid);
        }
        let mut cancels_min: u64 = 0;
        match record.state {
            AccountLockState::Unlocked => {
                // Epoch >= 2 nghĩa là đã khóa + effectuate ít
                // nhất một episode; effectuate chỉ sau một lần
                // khởi tạo mở và lịch sử khởi tạo chỉ bị cắt ở
                // lần khởi tạo kế, nên lịch sử rỗng là bản ghi
                // hỏng.
                if !record.lock_epoch.is_multiple_of(2)
                    || record.lock_epoch == 0 && last.is_some()
                    || record.lock_epoch >= 2 && history.is_empty()
                {
                    return Err(invalid);
                }
                // Effectuate (thao tác cuối duy nhất khi mở với
                // epoch >= 2) chỉ tại/sau deadline chờ của lần
                // khởi tạo cuối — mốc cuối lịch sử là lần khởi
                // tạo của episode vừa effectuate, vì khởi tạo kế
                // chỉ xảy ra ở episode khóa sau. Deadline tràn
                // `i64` nghĩa là lần khởi tạo đó không thể đã
                // đặt được deadline: bản ghi hỏng.
                if record.lock_epoch >= 2
                    && last_initiate_deadline.is_none_or(|deadline| record.last_event_at < deadline)
                {
                    return Err(invalid);
                }
                if let Some(last) = last
                    && !matches!(
                        last.fingerprint,
                        AccountLockOperationFingerprint::UnlockEffectuated { .. }
                    )
                {
                    return Err(invalid);
                }
            }
            AccountLockState::Locked {
                lock_id,
                locked_at,
                reason,
                authority,
                actor,
            } => {
                // Epoch >= 3 là episode khóa từ thứ hai: episode
                // trước đã effectuate nên đã có ít nhất một lần
                // khởi tạo mở, và lịch sử chỉ bị cắt ở lần khởi
                // tạo kế (luôn kèm mốc mới) nên không bao giờ
                // rỗng lại — rỗng là bản ghi hỏng.
                if record.lock_epoch.is_multiple_of(2)
                    || locked_at < record.created_at
                    || locked_at > record.last_event_at
                    || !authority.actor_consistent(actor)
                    || (record.lock_epoch >= 3 && history.is_empty())
                {
                    return Err(invalid);
                }
                match last.map(|last| last.fingerprint) {
                    Some(AccountLockOperationFingerprint::Locked {
                        lock_id: fp_lock,
                        reason: fp_reason,
                        authority: fp_authority,
                        actor: fp_actor,
                    }) => {
                        // Khóa là mutation cuối: mốc khóa exact
                        // mốc sự kiện cuối; lịch sử khởi tạo chỉ
                        // của episode trước (không sau mốc khóa
                        // trừ trùng giây effectuate + khóa lại).
                        // Epoch từ 3 là episode từ thứ hai: episode
                        // trước chỉ effectuate tại/sau deadline chờ
                        // của lần khởi tạo cuối và khóa lại không
                        // trước effectuate, nên mốc khóa tại/sau
                        // `history.last() + ACCOUNT_UNLOCK_WAIT_SECS`
                        // checked — deadline tràn `i64` nghĩa là
                        // lần khởi tạo đó không thể đã effectuate
                        // được, bản ghi hỏng.
                        if fp_lock != lock_id
                            || fp_reason != reason
                            || fp_authority != authority
                            || fp_actor != actor
                            || locked_at != record.last_event_at
                            || history.iter().any(|at| *at > locked_at)
                            || (record.lock_epoch == 1 && !history.is_empty())
                            || (record.lock_epoch >= 3
                                && last_initiate_deadline.is_none_or(|floor| locked_at < floor))
                        {
                            return Err(invalid);
                        }
                    }
                    Some(AccountLockOperationFingerprint::UnlockCancelled {
                        lock_id: fp_lock,
                        authority: fp_authority,
                        actor: fp_actor,
                        ..
                    }) => {
                        // Hủy là mutation cuối sau một khởi tạo
                        // của chính episode này, và chỉ trước
                        // deadline chờ của lần khởi tạo cuối (tại/
                        // sau deadline là `UnlockDueObserveFirst`,
                        // không hủy được): mốc sự kiện cuối —
                        // chính mốc hủy — phải trước deadline
                        // checked đó; deadline tràn `i64` nghĩa
                        // là lần khởi tạo không thể đã đặt được
                        // deadline, bản ghi hỏng.
                        if fp_lock != lock_id
                            || !fp_authority.actor_consistent(fp_actor)
                            || history.is_empty()
                            || history[history.len() - 1] < locked_at
                            || last_initiate_deadline
                                .is_none_or(|deadline| record.last_event_at >= deadline)
                        {
                            return Err(invalid);
                        }
                        cancels_min = 1;
                    }
                    _ => return Err(invalid),
                }
            }
            AccountLockState::UnlockPending {
                lock_id,
                locked_at,
                authority,
                actor,
                unlock_initiated_at,
                unlock_deadline,
                unlock_initiator,
                ..
            } => {
                if record.lock_epoch.is_multiple_of(2)
                    || locked_at < record.created_at
                    || locked_at > unlock_initiated_at
                    || checked_unlock_deadline(unlock_initiated_at) != Some(unlock_deadline)
                    || unlock_initiated_at != record.last_event_at
                    || !authority.actor_consistent(actor)
                    || history.last() != Some(&unlock_initiated_at)
                {
                    return Err(invalid);
                }
                match last.map(|last| last.fingerprint) {
                    Some(AccountLockOperationFingerprint::UnlockInitiated {
                        lock_id: fp_lock,
                        authority: fp_authority,
                        actor: fp_actor,
                    }) if fp_lock == lock_id
                        && fp_authority == unlock_initiator.authority_kind()
                        && fp_actor == unlock_initiator.actor() => {}
                    _ => return Err(invalid),
                }
            }
        }
        // Fingerprint thao tác cuối tự nhất quán actor/thẩm quyền;
        // khởi tạo mở không bao giờ từ cặp phòng thủ. Kiểm này suy
        // được từ các nhánh trạng thái trên, giữ làm phòng thủ
        // chiều sâu: sửa một nhánh không lặng lẽ mở đường cho
        // fingerprint bất nhất lọt qua dựng lại.
        if let Some(last) = last {
            let consistent = match last.fingerprint {
                AccountLockOperationFingerprint::Locked {
                    authority, actor, ..
                }
                | AccountLockOperationFingerprint::UnlockCancelled {
                    authority, actor, ..
                } => authority.actor_consistent(actor),
                AccountLockOperationFingerprint::UnlockInitiated {
                    authority, actor, ..
                } => {
                    authority != AccountLockAuthorityKind::DefensivePair
                        && authority.actor_consistent(actor)
                }
                AccountLockOperationFingerprint::UnlockEffectuated { .. } => true,
            };
            if !consistent {
                return Err(invalid);
            }
        }
        // Sàn generation: genesis 1 + mỗi chuyển trạng thái tối
        // thiểu một mutation. Khóa/effectuate suy từ epoch
        // (khóa làm epoch lẻ, effectuate làm epoch chẵn), khởi
        // tạo ít nhất lịch sử còn giữ, hủy ít nhất một khi thao
        // tác cuối là hủy. Cộng checked: epoch gần `u64::MAX`
        // làm sàn vượt mọi `generation` biểu diễn được — bản ghi
        // hỏng, không tràn/wrap sàn xuống thấp.
        let locks = record.lock_epoch.div_ceil(2);
        let effectuates = record.lock_epoch / 2;
        let generation_floor = 1_u64
            .checked_add(locks)
            .and_then(|floor| floor.checked_add(effectuates))
            .and_then(|floor| floor.checked_add(history.len() as u64))
            .and_then(|floor| floor.checked_add(cancels_min));
        if generation_floor.is_none_or(|floor| record.generation < floor) {
            return Err(invalid);
        }
        Ok(Self {
            state: State {
                account_id: record.account_id,
                lock_state: record.state,
                unlock_initiate_history: record.unlock_initiate_history,
                lock_epoch: record.lock_epoch,
                last_operation: record.last_operation,
                created_at: record.created_at,
                last_event_at: record.last_event_at,
                generation: record.generation,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{
        EmailChangeId, OtpChallengeId, OtpVerificationAttemptId, PasskeyId, SensitiveOperationId,
    };
    use crate::otp_passkey_defence::{
        AccountOtpDefence, OtpPurpose, OtpRecordOutcome, OtpVerificationOutcome,
        PasskeyProofPurpose, VerifiedPasskeyAssertion, verify_defensive_otp_passkey_pair,
    };
    use crate::sensitive_action::{
        SensitiveActionContext, SensitiveActionPolicy, SensitiveGrantBinding,
        SessionAuthentication, VerifiedReauthentication, authorize_sensitive_action,
    };
    use uuid::Uuid;

    fn id<T>(raw: u128, from: fn(Uuid) -> Option<T>) -> T {
        from(Uuid::from_u128(raw)).unwrap()
    }
    fn account() -> AccountId {
        id(1, AccountId::from_uuid)
    }
    fn primary() -> DeviceId {
        id(2, DeviceId::from_uuid)
    }
    fn secondary() -> DeviceId {
        id(3, DeviceId::from_uuid)
    }
    fn email() -> EmailIdentityId {
        id(4, EmailIdentityId::from_uuid)
    }
    fn lock_id(raw: u128) -> AccountLockId {
        id(raw, AccountLockId::from_uuid)
    }
    fn op(raw: u128) -> AccountLockOperationId {
        id(raw, AccountLockOperationId::from_uuid)
    }
    fn at(secs: i64) -> UnixSeconds {
        UnixSeconds::new(secs)
    }

    fn snapshot(
        device_id: Option<DeviceId>,
        trust: DeviceTrustState,
        restriction: AccountRestriction,
    ) -> AccountLockSnapshot {
        AccountLockSnapshot {
            account_id: account(),
            account_state: AccountState::Active,
            device_id,
            device_trust: trust,
            restriction,
            current_email_identity: email(),
            current_recovery_key_version: 7,
            defensive_passkey_state: AccountLockPasskeyState::Active,
        }
    }

    fn primary_snapshot() -> AccountLockSnapshot {
        snapshot(
            Some(primary()),
            DeviceTrustState::TrustedPrimary,
            AccountRestriction::None,
        )
    }

    fn locked_snapshot() -> AccountLockSnapshot {
        snapshot(
            Some(primary()),
            DeviceTrustState::TrustedPrimary,
            AccountRestriction::Locked {
                pending_email_change_initiator: None,
            },
        )
    }

    /// Mint grant qua cổng §4.4 thật tại `now` (cửa sổ 300 giây).
    fn grant(
        operation_id: AccountLockOperationId,
        device_id: DeviceId,
        trust: DeviceTrustState,
        restriction: AccountRestriction,
        action: SensitiveAction,
        method: ReauthenticationMethod,
        now: i64,
    ) -> SensitiveActionGrant {
        let context = SensitiveActionContext {
            account_id: account(),
            account_state: AccountState::Active,
            device_id: Some(device_id),
            device_trust: trust,
            session_authentication: SessionAuthentication::TrustedDevice,
            restriction,
        };
        let evidence = VerifiedReauthentication::from_server_verification_with_binding(
            account(),
            Some(device_id),
            id(
                operation_id.as_uuid().as_u128(),
                SensitiveOperationId::from_uuid,
            ),
            action,
            method,
            at(now),
            at(now + 300),
            SensitiveGrantBinding {
                param_digest: [1; 32],
                fence_digest: [2; 32],
                audience_digest: [3; 32],
                digest_version: 1,
            },
        );
        authorize_sensitive_action(
            context,
            action,
            Some(evidence),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            at(now),
        )
        .unwrap()
    }

    fn lock_grant(
        operation_id: AccountLockOperationId,
        device_id: DeviceId,
        trust: DeviceTrustState,
        restriction: AccountRestriction,
        method: ReauthenticationMethod,
        now: i64,
    ) -> AccountLockAuthority {
        AccountLockAuthority::TrustedDevice(grant(
            operation_id,
            device_id,
            trust,
            restriction,
            SensitiveAction::LockAccount,
            method,
            now,
        ))
    }

    fn unlock_grant(
        operation_id: AccountLockOperationId,
        lock: AccountLockId,
        now: i64,
    ) -> AccountUnlockAuthority {
        AccountUnlockAuthority::TrustedPrimary(grant(
            operation_id,
            primary(),
            DeviceTrustState::TrustedPrimary,
            AccountRestriction::Locked {
                pending_email_change_initiator: None,
            },
            SensitiveAction::UnlockAccount { lock },
            ReauthenticationMethod::VaultPassword,
            now,
        ))
    }

    fn recovery_lock(
        operation_id: AccountLockOperationId,
        scope: RecoveryKeyLockScope,
        now: i64,
    ) -> AccountLockAuthority {
        AccountLockAuthority::RecoveryKey(
            VerifiedRecoveryKeyLockAssertion::from_server_verification(
                account(),
                7,
                scope,
                operation_id,
                at(now),
                at(now + 300),
            ),
        )
    }

    fn recovery_unlock(operation_id: AccountLockOperationId, now: i64) -> AccountUnlockAuthority {
        AccountUnlockAuthority::RecoveryKey(
            VerifiedRecoveryKeyLockAssertion::from_server_verification(
                account(),
                7,
                RecoveryKeyLockScope::InitiateUnlock,
                operation_id,
                at(now),
                at(now + 300),
            ),
        )
    }

    /// Cặp phòng thủ thật qua aggregate OTP tại `now`, goal chọn.
    fn pair(seed: u128, goal: DefensiveGoal, now: i64) -> VerifiedDefensivePair {
        let mut defence = AccountOtpDefence::genesis(account(), at(now - 10));
        let challenge = id(seed, OtpChallengeId::from_uuid);
        let attempt = id(seed + 1, OtpVerificationAttemptId::from_uuid);
        let _ = defence.issue(
            challenge,
            OtpPurpose::DefensiveOldEmail,
            email(),
            at(now - 10),
        );
        let begin = defence.begin_verification(
            challenge,
            attempt,
            OtpPurpose::DefensiveOldEmail,
            email(),
            at(now - 9),
        );
        assert!(matches!(
            begin,
            crate::otp_passkey_defence::OtpBeginOutcome::Admitted { .. }
        ));
        let outcome = defence.record_outcome(
            challenge,
            attempt,
            OtpVerificationOutcome::CodeMatched,
            at(now - 8),
        );
        let OtpRecordOutcome::Verified { assertion, .. } = outcome else {
            panic!("expected verified otp assertion");
        };
        verify_defensive_otp_passkey_pair(
            assertion,
            VerifiedPasskeyAssertion::from_server_verification(
                account(),
                id(50, PasskeyId::from_uuid),
                PasskeyProofPurpose::DefensiveAccountAction,
                true,
                at(now - 8),
                at(now + 292),
            ),
            account(),
            email(),
            goal,
            at(now),
        )
        .unwrap()
    }

    fn fresh(now: i64) -> AccountAccountLock {
        AccountAccountLock::create(account(), at(now))
    }

    fn lock_now(aggregate: &mut AccountAccountLock, operation: u128, lock: u128, now: i64) {
        let outcome = aggregate
            .lock_account(
                op(operation),
                lock_id(lock),
                AccountLockReason::SuspectedCompromise,
                lock_grant(
                    op(operation),
                    primary(),
                    DeviceTrustState::TrustedPrimary,
                    AccountRestriction::None,
                    ReauthenticationMethod::VaultPassword,
                    now,
                ),
                &primary_snapshot(),
                at(now),
            )
            .unwrap();
        assert!(matches!(outcome, AccountLockOutcome::Applied { .. }));
    }

    fn initiate_now(aggregate: &mut AccountAccountLock, operation: u128, lock: u128, now: i64) {
        let outcome = aggregate
            .initiate_unlock(
                op(operation),
                lock_id(lock),
                unlock_grant(op(operation), lock_id(lock), now),
                &locked_snapshot(),
                at(now),
            )
            .unwrap();
        assert!(matches!(outcome, AccountLockOutcome::Applied { .. }));
    }

    #[test]
    fn lock_primary_effects_order_state_relock_no_reset_exact_retry_conflict() {
        let mut aggregate = fresh(1_000);
        let outcome = aggregate
            .lock_account(
                op(100),
                lock_id(200),
                AccountLockReason::LostOrStolenDevice,
                lock_grant(
                    op(100),
                    primary(),
                    DeviceTrustState::TrustedPrimary,
                    AccountRestriction::None,
                    ReauthenticationMethod::BiometricCurrentSet,
                    1_000,
                ),
                &primary_snapshot(),
                at(1_000),
            )
            .unwrap();
        assert_eq!(
            outcome.effects(),
            &[
                AccountLockEffect::RecordAudit {
                    operation_id: op(100),
                    kind: AccountLockAuditKind::Locked {
                        reason: AccountLockReason::LostOrStolenDevice,
                        authority: AccountLockAuthorityKind::TrustedDevice,
                    },
                    actor: AccountLockEffectActor::Account {
                        device_id: Some(primary()),
                    },
                },
                AccountLockEffect::Notify {
                    operation_id: op(100),
                    phase: AccountLockNotificationPhase::Locked,
                },
                AccountLockEffect::MarkTicketAccountLock {
                    lock_id: lock_id(200),
                    lock_epoch: 1,
                },
                AccountLockEffect::RevokeAllSessions,
                AccountLockEffect::CancelPendingDeviceEnrollments,
                AccountLockEffect::FreezePendingEmailChange,
            ]
        );
        assert_eq!(aggregate.lock_epoch(), 1);
        assert!(aggregate.state().is_locked());
        let before = aggregate.to_record();
        // Khóa lại thao tác mới: từ chối, không mutate/reset.
        assert_eq!(
            aggregate
                .lock_account(
                    op(101),
                    lock_id(201),
                    AccountLockReason::Precautionary,
                    lock_grant(
                        op(101),
                        primary(),
                        DeviceTrustState::TrustedPrimary,
                        AccountRestriction::Locked {
                            pending_email_change_initiator: None,
                        },
                        ReauthenticationMethod::VaultPassword,
                        1_010,
                    ),
                    &locked_snapshot(),
                    at(1_010),
                )
                .err(),
            Some(AccountLockError::AlreadyLocked)
        );
        assert_eq!(aggregate.to_record(), before);
        // Thử lại exact: AlreadyApplied không hiệu ứng, kể cả
        // grant trình kèm đã cũ và đồng hồ lùi.
        let retry = aggregate
            .lock_account(
                op(100),
                lock_id(200),
                AccountLockReason::LostOrStolenDevice,
                lock_grant(
                    op(100),
                    primary(),
                    DeviceTrustState::TrustedPrimary,
                    AccountRestriction::None,
                    ReauthenticationMethod::BiometricCurrentSet,
                    900,
                ),
                &primary_snapshot(),
                at(900),
            )
            .unwrap();
        assert_eq!(retry, AccountLockOutcome::AlreadyApplied);
        assert_eq!(aggregate.to_record(), before);
        // Cùng định danh khác lý do/actor/đích: xung đột.
        for (lock, reason, device, trust) in [
            (
                200,
                AccountLockReason::Precautionary,
                primary(),
                DeviceTrustState::TrustedPrimary,
            ),
            (
                201,
                AccountLockReason::LostOrStolenDevice,
                primary(),
                DeviceTrustState::TrustedPrimary,
            ),
            (
                200,
                AccountLockReason::LostOrStolenDevice,
                secondary(),
                DeviceTrustState::TrustedSecondary,
            ),
        ] {
            assert_eq!(
                aggregate
                    .lock_account(
                        op(100),
                        lock_id(lock),
                        reason,
                        lock_grant(
                            op(100),
                            device,
                            trust,
                            AccountRestriction::None,
                            ReauthenticationMethod::VaultPassword,
                            1_020,
                        ),
                        &snapshot(Some(device), trust, AccountRestriction::None),
                        at(1_020),
                    )
                    .err(),
                Some(AccountLockError::OperationConflict)
            );
        }
        assert_eq!(aggregate.to_record(), before);
    }

    #[test]
    fn authority_matrix_lock_secondary_pair_recovery_and_rejections() {
        // Thiết bị phụ + sinh trắc khóa được.
        let mut aggregate = fresh(0);
        aggregate
            .lock_account(
                op(100),
                lock_id(200),
                AccountLockReason::Precautionary,
                lock_grant(
                    op(100),
                    secondary(),
                    DeviceTrustState::TrustedSecondary,
                    AccountRestriction::None,
                    ReauthenticationMethod::BiometricCurrentSet,
                    0,
                ),
                &snapshot(
                    Some(secondary()),
                    DeviceTrustState::TrustedSecondary,
                    AccountRestriction::None,
                ),
                at(0),
            )
            .unwrap();
        assert!(aggregate.state().is_locked());

        // Cặp phòng thủ khóa được không cần thiết bị.
        let mut aggregate = fresh(1_000);
        let outcome = aggregate
            .lock_account(
                op(100),
                lock_id(200),
                AccountLockReason::SuspectedCompromise,
                AccountLockAuthority::DefensivePair(pair(1_000, DefensiveGoal::LockAccount, 1_000)),
                &snapshot(None, DeviceTrustState::Untrusted, AccountRestriction::None),
                at(1_000),
            )
            .unwrap();
        assert!(matches!(outcome, AccountLockOutcome::Applied { .. }));
        match aggregate.state() {
            AccountLockState::Locked {
                authority, actor, ..
            } => {
                assert_eq!(authority, AccountLockAuthorityKind::DefensivePair);
                assert_eq!(actor, None);
            }
            other => panic!("expected locked, got {other:?}"),
        }

        // Cặp sai goal / passkey không Active / danh tính lệch /
        // cặp hết tươi: từ chối không mutate.
        for (goal, passkey_state, snap_email, present_at) in [
            (
                DefensiveGoal::CancelEmailChange {
                    change_id: id(9, EmailChangeId::from_uuid),
                },
                AccountLockPasskeyState::Active,
                email(),
                1_000,
            ),
            (
                DefensiveGoal::LockAccount,
                AccountLockPasskeyState::Inactive,
                email(),
                1_000,
            ),
            (
                DefensiveGoal::LockAccount,
                AccountLockPasskeyState::Unknown,
                email(),
                1_000,
            ),
            (
                DefensiveGoal::LockAccount,
                AccountLockPasskeyState::Active,
                id(44, EmailIdentityId::from_uuid),
                1_000,
            ),
            (
                DefensiveGoal::LockAccount,
                AccountLockPasskeyState::Active,
                email(),
                1_400,
            ),
        ] {
            let mut aggregate = fresh(1_000);
            let mut snap = snapshot(None, DeviceTrustState::Untrusted, AccountRestriction::None);
            snap.defensive_passkey_state = passkey_state;
            snap.current_email_identity = snap_email;
            let result = aggregate.lock_account(
                op(100),
                lock_id(200),
                AccountLockReason::Precautionary,
                AccountLockAuthority::DefensivePair(pair(2_000, goal, 1_000)),
                &snap,
                at(present_at),
            );
            assert!(result.is_err(), "{goal:?} {passkey_state:?}");
            assert_eq!(aggregate.state(), AccountLockState::Unlocked);
            assert_eq!(aggregate.generation(), 1);
        }

        // Khóa khôi phục scope Lock khóa được; sai scope/phiên
        // bản/cửa sổ/thao tác bị từ chối.
        let mut aggregate = fresh(0);
        aggregate
            .lock_account(
                op(100),
                lock_id(200),
                AccountLockReason::Precautionary,
                recovery_lock(op(100), RecoveryKeyLockScope::Lock, 0),
                &snapshot(None, DeviceTrustState::Untrusted, AccountRestriction::None),
                at(0),
            )
            .unwrap();
        for assertion in [
            VerifiedRecoveryKeyLockAssertion::from_server_verification(
                account(),
                7,
                RecoveryKeyLockScope::CancelUnlock,
                op(100),
                at(0),
                at(300),
            ),
            VerifiedRecoveryKeyLockAssertion::from_server_verification(
                account(),
                6,
                RecoveryKeyLockScope::Lock,
                op(100),
                at(0),
                at(300),
            ),
            VerifiedRecoveryKeyLockAssertion::from_server_verification(
                account(),
                7,
                RecoveryKeyLockScope::Lock,
                op(100),
                at(0),
                at(301),
            ),
            VerifiedRecoveryKeyLockAssertion::from_server_verification(
                account(),
                7,
                RecoveryKeyLockScope::Lock,
                op(999),
                at(0),
                at(300),
            ),
            VerifiedRecoveryKeyLockAssertion::from_server_verification(
                account(),
                7,
                RecoveryKeyLockScope::Lock,
                op(100),
                at(-400),
                at(-100),
            ),
        ] {
            let mut aggregate = fresh(0);
            assert!(
                aggregate
                    .lock_account(
                        op(100),
                        lock_id(200),
                        AccountLockReason::Precautionary,
                        AccountLockAuthority::RecoveryKey(assertion),
                        &snapshot(None, DeviceTrustState::Untrusted, AccountRestriction::None),
                        at(0),
                    )
                    .is_err()
            );
            assert_eq!(aggregate.state(), AccountLockState::Unlocked);
        }
    }

    #[test]
    fn initiate_unlock_primary_password_recovery_cancel_and_deadline_half_open() {
        let mut aggregate = fresh(0);
        lock_now(&mut aggregate, 100, 200, 0);
        // Khởi tạo mở: deadline exact +24 giờ, vẫn khóa.
        let outcome = aggregate
            .initiate_unlock(
                op(101),
                lock_id(200),
                unlock_grant(op(101), lock_id(200), 100),
                &locked_snapshot(),
                at(100),
            )
            .unwrap();
        assert_eq!(
            outcome.effects(),
            &[
                AccountLockEffect::RecordAudit {
                    operation_id: op(101),
                    kind: AccountLockAuditKind::UnlockInitiated {
                        authority: AccountLockAuthorityKind::TrustedDevice,
                    },
                    actor: AccountLockEffectActor::Account {
                        device_id: Some(primary()),
                    },
                },
                AccountLockEffect::Notify {
                    operation_id: op(101),
                    phase: AccountLockNotificationPhase::UnlockInitiated,
                },
            ]
        );
        assert_eq!(aggregate.unlock_deadline(), Some(at(100 + 86_400)));
        assert!(aggregate.state().is_locked());
        assert!(!aggregate.unlock_due_at(at(100 + 86_399)));
        assert!(aggregate.unlock_due_at(at(100 + 86_400)));
        // Query không mutate.
        let before = aggregate.to_record();
        let _ = aggregate.state();
        let _ = aggregate.unlock_due_at(at(200_000));
        assert_eq!(aggregate.to_record(), before);
        // Khởi tạo lại thao tác mới: không gia hạn deadline.
        assert_eq!(
            aggregate
                .initiate_unlock(
                    op(102),
                    lock_id(200),
                    unlock_grant(op(102), lock_id(200), 200),
                    &locked_snapshot(),
                    at(200),
                )
                .err(),
            Some(AccountLockError::UnlockAlreadyPending)
        );
        assert_eq!(aggregate.to_record(), before);
        // Effectuate trước deadline: từ chối; quan sát NoChange.
        assert_eq!(
            aggregate
                .effectuate_unlock(op(103), lock_id(200), at(100 + 86_399))
                .err(),
            Some(AccountLockError::UnlockNotDue)
        );
        assert_eq!(
            aggregate.observe_time(op(103), at(100 + 86_399)).unwrap(),
            AccountLockOutcome::NoChange
        );
        assert_eq!(aggregate.to_record(), before);
        // Hủy mở bằng LockAccount về Locked cùng episode.
        let outcome = aggregate
            .lock_account(
                op(104),
                lock_id(200),
                AccountLockReason::SuspectedCompromise,
                lock_grant(
                    op(104),
                    secondary(),
                    DeviceTrustState::TrustedSecondary,
                    AccountRestriction::Locked {
                        pending_email_change_initiator: None,
                    },
                    ReauthenticationMethod::VaultPassword,
                    300,
                ),
                &snapshot(
                    Some(secondary()),
                    DeviceTrustState::TrustedSecondary,
                    AccountRestriction::Locked {
                        pending_email_change_initiator: None,
                    },
                ),
                at(300),
            )
            .unwrap();
        assert_eq!(
            outcome.effects(),
            &[
                AccountLockEffect::RecordAudit {
                    operation_id: op(104),
                    kind: AccountLockAuditKind::UnlockCancelled {
                        authority: AccountLockAuthorityKind::TrustedDevice,
                    },
                    actor: AccountLockEffectActor::Account {
                        device_id: Some(secondary()),
                    },
                },
                AccountLockEffect::Notify {
                    operation_id: op(104),
                    phase: AccountLockNotificationPhase::UnlockCancelled,
                },
            ]
        );
        match aggregate.state() {
            AccountLockState::Locked {
                lock_id: episode,
                locked_at,
                ..
            } => {
                assert_eq!(episode, lock_id(200));
                assert_eq!(locked_at, at(0));
            }
            other => panic!("expected locked, got {other:?}"),
        }
        // Khởi tạo bằng khóa khôi phục, hủy tường minh bằng cặp.
        aggregate
            .initiate_unlock(
                op(105),
                lock_id(200),
                recovery_unlock(op(105), 400),
                &snapshot(
                    None,
                    DeviceTrustState::Untrusted,
                    AccountRestriction::Locked {
                        pending_email_change_initiator: None,
                    },
                ),
                at(400),
            )
            .unwrap();
        aggregate
            .cancel_unlock(
                op(106),
                lock_id(200),
                AccountLockReason::Precautionary,
                AccountLockAuthority::DefensivePair(pair(3_000, DefensiveGoal::LockAccount, 500)),
                &snapshot(
                    None,
                    DeviceTrustState::Untrusted,
                    AccountRestriction::Locked {
                        pending_email_change_initiator: None,
                    },
                ),
                at(500),
            )
            .unwrap();
        // Khởi tạo lại rồi effectuate đúng deadline qua quan sát.
        initiate_now(&mut aggregate, 107, 200, 600);
        let outcome = aggregate.observe_time(op(108), at(600 + 86_400)).unwrap();
        assert_eq!(
            outcome.effects(),
            &[
                AccountLockEffect::RecordAudit {
                    operation_id: op(108),
                    kind: AccountLockAuditKind::UnlockEffectuated,
                    actor: AccountLockEffectActor::System,
                },
                AccountLockEffect::Notify {
                    operation_id: op(108),
                    phase: AccountLockNotificationPhase::UnlockEffectuated,
                },
                AccountLockEffect::MarkTicketAccountUnlock {
                    lock_id: lock_id(200),
                    lock_epoch: 2,
                },
            ]
        );
        assert_eq!(aggregate.state(), AccountLockState::Unlocked);
        assert_eq!(aggregate.lock_epoch(), 2);
        // Quan sát lặp: exact retry AlreadyApplied, định danh mới
        // NoChange, effectuate không hồi sinh lần hai.
        assert_eq!(
            aggregate.observe_time(op(108), at(600 + 86_400)).unwrap(),
            AccountLockOutcome::AlreadyApplied
        );
        assert_eq!(
            aggregate.observe_time(op(109), at(600 + 86_401)).unwrap(),
            AccountLockOutcome::NoChange
        );
    }

    #[test]
    fn unlock_authority_rejections_secondary_biometric_old_episode_wrong_scope() {
        let mut aggregate = fresh(0);
        lock_now(&mut aggregate, 100, 200, 0);
        // Grant episode cũ/khác đích: InvalidTarget.
        assert_eq!(
            aggregate
                .initiate_unlock(
                    op(101),
                    lock_id(999),
                    unlock_grant(op(101), lock_id(999), 10),
                    &locked_snapshot(),
                    at(10),
                )
                .err(),
            Some(AccountLockError::InvalidTarget)
        );
        // Khóa khôi phục sai scope.
        assert_eq!(
            aggregate
                .initiate_unlock(
                    op(101),
                    lock_id(200),
                    AccountUnlockAuthority::RecoveryKey(
                        VerifiedRecoveryKeyLockAssertion::from_server_verification(
                            account(),
                            7,
                            RecoveryKeyLockScope::Lock,
                            op(101),
                            at(10),
                            at(310),
                        ),
                    ),
                    &snapshot(
                        None,
                        DeviceTrustState::Untrusted,
                        AccountRestriction::Locked {
                            pending_email_change_initiator: None,
                        },
                    ),
                    at(10),
                )
                .err(),
            Some(AccountLockError::AuthorityMismatch)
        );
        // Grant LockAccount trình cho mở: lệch action.
        assert_eq!(
            aggregate
                .initiate_unlock(
                    op(101),
                    lock_id(200),
                    AccountUnlockAuthority::TrustedPrimary(grant(
                        op(101),
                        primary(),
                        DeviceTrustState::TrustedPrimary,
                        AccountRestriction::Locked {
                            pending_email_change_initiator: None,
                        },
                        SensitiveAction::LockAccount,
                        ReauthenticationMethod::VaultPassword,
                        10,
                    )),
                    &locked_snapshot(),
                    at(10),
                )
                .err(),
            Some(AccountLockError::AuthorityMismatch)
        );
        assert!(matches!(aggregate.state(), AccountLockState::Locked { .. }));
    }

    #[test]
    fn initiate_cap_three_per_24h_boundary_cancel_no_refund_cross_episode() {
        let mut aggregate = fresh(10_000);
        lock_now(&mut aggregate, 100, 200, 10_000);
        // Ba khởi tạo + hủy trong cửa sổ: hủy không hoàn hạn mức.
        for (index, now) in [10_000_i64, 10_010, 10_020].into_iter().enumerate() {
            let base = 101 + (index as u128) * 2;
            initiate_now(&mut aggregate, base, 200, now);
            aggregate
                .cancel_unlock(
                    op(base + 1),
                    lock_id(200),
                    AccountLockReason::Precautionary,
                    recovery_lock(op(base + 1), RecoveryKeyLockScope::CancelUnlock, now + 1),
                    &snapshot(
                        None,
                        DeviceTrustState::Untrusted,
                        AccountRestriction::Locked {
                            pending_email_change_initiator: None,
                        },
                    ),
                    at(now + 1),
                )
                .unwrap();
        }
        // Lần thứ tư trong cửa sổ: trần.
        assert_eq!(
            aggregate
                .initiate_unlock(
                    op(110),
                    lock_id(200),
                    unlock_grant(op(110), lock_id(200), 10_030),
                    &locked_snapshot(),
                    at(10_030),
                )
                .err(),
            Some(AccountLockError::UnlockInitiateLimitReached)
        );
        // Đúng biên nửa mở: mốc đầu 10_000 ra khỏi
        // (10_000, 96_400] nên khởi tạo được tại 96_400.
        initiate_now(&mut aggregate, 111, 200, 96_400);
        aggregate
            .effectuate_unlock(op(112), lock_id(200), at(96_400 + 86_400))
            .unwrap();
        // Episode mới: lịch sử xuyên episode vẫn đếm (10_010 và
        // 10_020 đã ra cửa sổ tại 182_800; 96_400 còn trong
        // (96_400, 182_800]? biên trái loại đúng 96_400 nên chỉ
        // còn khởi tạo mới này).
        lock_now(&mut aggregate, 113, 201, 182_800);
        initiate_now(&mut aggregate, 114, 201, 182_800);
        assert_eq!(aggregate.unlock_initiate_history(), &[at(182_800)]);
    }

    #[test]
    fn observe_expiry_once_and_due_blocks_cancel_initiate_until_observed() {
        let mut aggregate = fresh(0);
        lock_now(&mut aggregate, 100, 200, 0);
        initiate_now(&mut aggregate, 101, 200, 0);
        // Tới deadline chưa quan sát: hủy/khởi tạo bị chặn để
        // hiệu ứng effectuate đi trước.
        assert_eq!(
            aggregate
                .cancel_unlock(
                    op(102),
                    lock_id(200),
                    AccountLockReason::Precautionary,
                    recovery_lock(op(102), RecoveryKeyLockScope::CancelUnlock, 86_400),
                    &snapshot(
                        None,
                        DeviceTrustState::Untrusted,
                        AccountRestriction::Locked {
                            pending_email_change_initiator: None,
                        },
                    ),
                    at(86_400),
                )
                .err(),
            Some(AccountLockError::UnlockDueObserveFirst)
        );
        assert_eq!(
            aggregate
                .initiate_unlock(
                    op(102),
                    lock_id(200),
                    unlock_grant(op(102), lock_id(200), 86_400),
                    &locked_snapshot(),
                    at(86_400),
                )
                .err(),
            Some(AccountLockError::UnlockDueObserveFirst)
        );
        let outcome = aggregate.observe_time(op(103), at(86_400)).unwrap();
        assert_eq!(outcome.effects().len(), 3);
        // Quan sát lần hai không phát lại hiệu ứng.
        assert_eq!(
            aggregate.observe_time(op(104), at(86_400)).unwrap(),
            AccountLockOutcome::NoChange
        );
    }

    #[test]
    fn exact_retry_initiate_cancel_effectuate_and_aba_domain_boundary() {
        let mut aggregate = fresh(0);
        lock_now(&mut aggregate, 100, 200, 0);
        initiate_now(&mut aggregate, 101, 200, 10);
        // Thử lại exact khởi tạo: không gia hạn deadline.
        let before = aggregate.to_record();
        assert_eq!(
            aggregate
                .initiate_unlock(
                    op(101),
                    lock_id(200),
                    unlock_grant(op(101), lock_id(200), 20),
                    &locked_snapshot(),
                    at(20),
                )
                .unwrap(),
            AccountLockOutcome::AlreadyApplied
        );
        assert_eq!(aggregate.to_record(), before);
        // Cùng định danh khác thẩm quyền: xung đột.
        assert_eq!(
            aggregate
                .initiate_unlock(
                    op(101),
                    lock_id(200),
                    recovery_unlock(op(101), 20),
                    &snapshot(
                        None,
                        DeviceTrustState::Untrusted,
                        AccountRestriction::Locked {
                            pending_email_change_initiator: None,
                        },
                    ),
                    at(20),
                )
                .err(),
            Some(AccountLockError::OperationConflict)
        );
        // A-B-A phía domain: định danh khóa cũ trình lại sau
        // khởi tạo là chuyển trạng thái hủy theo ngữ nghĩa
        // LockAccount; khử trùng lặp vĩnh viễn phía CSDL tầng
        // gọi phải chặn trước khi gọi domain (residual).
        let outcome = aggregate
            .lock_account(
                op(100),
                lock_id(200),
                AccountLockReason::SuspectedCompromise,
                lock_grant(
                    op(100),
                    primary(),
                    DeviceTrustState::TrustedPrimary,
                    AccountRestriction::Locked {
                        pending_email_change_initiator: None,
                    },
                    ReauthenticationMethod::VaultPassword,
                    30,
                ),
                &locked_snapshot(),
                at(30),
            )
            .unwrap();
        assert!(matches!(outcome, AccountLockOutcome::Applied { .. }));
        assert!(matches!(aggregate.state(), AccountLockState::Locked { .. }));
    }

    #[test]
    fn pending_initiator_axis_blocks_defensive_from_initiator_and_unknown() {
        // Khóa khôi phục máy lạ là phía khởi tạo chờ
        // (Known(None)): trình khóa khôi phục bị chặn ở aggregate.
        let mut aggregate = fresh(0);
        let pending_stranger = AccountRestriction::PendingEmailChangeWithoutOldEmail {
            initiator: RestrictionInitiator::Known(None),
        };
        assert_eq!(
            aggregate
                .lock_account(
                    op(100),
                    lock_id(200),
                    AccountLockReason::Precautionary,
                    recovery_lock(op(100), RecoveryKeyLockScope::Lock, 0),
                    &snapshot(None, DeviceTrustState::Untrusted, pending_stranger),
                    at(0),
                )
                .err(),
            Some(AccountLockError::AccountRestricted)
        );
        // Initiator Unknown chặn cặp phòng thủ.
        let pending_unknown = AccountRestriction::PendingEmailChangeWithoutOldEmail {
            initiator: RestrictionInitiator::Unknown,
        };
        assert_eq!(
            aggregate
                .lock_account(
                    op(100),
                    lock_id(200),
                    AccountLockReason::Precautionary,
                    AccountLockAuthority::DefensivePair(
                        pair(4_000, DefensiveGoal::LockAccount, 0,)
                    ),
                    &snapshot(None, DeviceTrustState::Untrusted, pending_unknown),
                    at(0),
                )
                .err(),
            Some(AccountLockError::AccountRestricted)
        );
        // Thiết bị tin cậy khác phía khởi tạo khóa được.
        let pending_primary = AccountRestriction::PendingEmailChangeWithoutOldEmail {
            initiator: RestrictionInitiator::Known(Some(primary())),
        };
        aggregate
            .lock_account(
                op(100),
                lock_id(200),
                AccountLockReason::Precautionary,
                lock_grant(
                    op(100),
                    secondary(),
                    DeviceTrustState::TrustedSecondary,
                    pending_primary,
                    ReauthenticationMethod::VaultPassword,
                    0,
                ),
                &snapshot(
                    Some(secondary()),
                    DeviceTrustState::TrustedSecondary,
                    pending_primary,
                ),
                at(0),
            )
            .unwrap();
        // Khóa + chờ: máy chính là phía khởi tạo không khởi tạo
        // mở được (cổng chặn mint, aggregate chặn khóa khôi phục
        // khi initiator Unknown).
        assert_eq!(
            aggregate
                .initiate_unlock(
                    op(101),
                    lock_id(200),
                    recovery_unlock(op(101), 10),
                    &snapshot(
                        None,
                        DeviceTrustState::Untrusted,
                        AccountRestriction::Locked {
                            pending_email_change_initiator: Some(RestrictionInitiator::Unknown),
                        },
                    ),
                    at(10),
                )
                .err(),
            Some(AccountLockError::AccountRestricted)
        );
    }

    #[test]
    fn presenter_device_axis_pair_and_recovery_on_initiator_device_blocked() {
        // Cặp phòng thủ actor None nhưng trình trên chính thiết
        // bị khởi tạo chờ đổi email: vẫn là phía khởi tạo như
        // cổng §4.4, bị chặn không mutate.
        let pending_primary = AccountRestriction::PendingEmailChangeWithoutOldEmail {
            initiator: RestrictionInitiator::Known(Some(primary())),
        };
        let mut aggregate = fresh(0);
        let before = aggregate.to_record();
        assert_eq!(
            aggregate
                .lock_account(
                    op(100),
                    lock_id(200),
                    AccountLockReason::Precautionary,
                    AccountLockAuthority::DefensivePair(
                        pair(5_000, DefensiveGoal::LockAccount, 0,)
                    ),
                    &snapshot(
                        Some(primary()),
                        DeviceTrustState::TrustedPrimary,
                        pending_primary,
                    ),
                    at(0),
                )
                .err(),
            Some(AccountLockError::AccountRestricted)
        );
        assert_eq!(aggregate.to_record(), before);
        // Cùng cặp trình trên thiết bị khác phía khởi tạo: qua.
        aggregate
            .lock_account(
                op(100),
                lock_id(200),
                AccountLockReason::Precautionary,
                AccountLockAuthority::DefensivePair(pair(5_100, DefensiveGoal::LockAccount, 0)),
                &snapshot(
                    Some(secondary()),
                    DeviceTrustState::TrustedSecondary,
                    pending_primary,
                ),
                at(0),
            )
            .unwrap();
        // Khóa khôi phục khởi tạo mở actor None nhưng trình trên
        // thiết bị khởi tạo (khóa + chờ): bị chặn, vẫn Locked.
        let locked_pending_primary = AccountRestriction::Locked {
            pending_email_change_initiator: Some(RestrictionInitiator::Known(Some(primary()))),
        };
        let before = aggregate.to_record();
        assert_eq!(
            aggregate
                .initiate_unlock(
                    op(101),
                    lock_id(200),
                    recovery_unlock(op(101), 10),
                    &snapshot(
                        Some(primary()),
                        DeviceTrustState::TrustedPrimary,
                        locked_pending_primary,
                    ),
                    at(10),
                )
                .err(),
            Some(AccountLockError::AccountRestricted)
        );
        assert_eq!(aggregate.to_record(), before);
        // Initiator Known(None) là máy lạ: presenter có thiết bị
        // đăng ký không phải phía khởi tạo (như cổng §4.4), cặp
        // phòng thủ khóa được; presenter None đã bị chặn ở test
        // trục khởi tạo phía trên.
        let pending_stranger = AccountRestriction::PendingEmailChangeWithoutOldEmail {
            initiator: RestrictionInitiator::Known(None),
        };
        let mut aggregate = fresh(0);
        aggregate
            .lock_account(
                op(100),
                lock_id(200),
                AccountLockReason::Precautionary,
                AccountLockAuthority::DefensivePair(pair(5_200, DefensiveGoal::LockAccount, 0)),
                &snapshot(
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                    pending_stranger,
                ),
                at(0),
            )
            .unwrap();
        assert!(aggregate.state().is_locked());
    }

    #[test]
    fn snapshot_restriction_cross_checked_against_aggregate_state() {
        // Unlocked nhưng ảnh chụp mang trục Locked: lệch.
        let mut aggregate = fresh(0);
        let before = aggregate.to_record();
        assert_eq!(
            aggregate
                .lock_account(
                    op(100),
                    lock_id(200),
                    AccountLockReason::Precautionary,
                    recovery_lock(op(100), RecoveryKeyLockScope::Lock, 0),
                    &snapshot(
                        None,
                        DeviceTrustState::Untrusted,
                        AccountRestriction::Locked {
                            pending_email_change_initiator: None,
                        },
                    ),
                    at(0),
                )
                .err(),
            Some(AccountLockError::SnapshotMismatch)
        );
        assert_eq!(aggregate.to_record(), before);
        // Locked nhưng ảnh chụp None / chỉ chờ đổi email: lệch.
        lock_now(&mut aggregate, 100, 200, 0);
        for restriction in [
            AccountRestriction::None,
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Known(Some(secondary())),
            },
        ] {
            let before = aggregate.to_record();
            assert_eq!(
                aggregate
                    .initiate_unlock(
                        op(101),
                        lock_id(200),
                        recovery_unlock(op(101), 10),
                        &snapshot(None, DeviceTrustState::Untrusted, restriction),
                        at(10),
                    )
                    .err(),
                Some(AccountLockError::SnapshotMismatch)
            );
            assert_eq!(aggregate.to_record(), before);
        }
        // UnlockPending nhưng ảnh chụp không mang trục Locked:
        // hủy mở lệch, lần chờ giữ nguyên.
        initiate_now(&mut aggregate, 101, 200, 20);
        let before = aggregate.to_record();
        assert_eq!(
            aggregate
                .cancel_unlock(
                    op(102),
                    lock_id(200),
                    AccountLockReason::Precautionary,
                    recovery_lock(op(102), RecoveryKeyLockScope::CancelUnlock, 30),
                    &snapshot(None, DeviceTrustState::Untrusted, AccountRestriction::None),
                    at(30),
                )
                .err(),
            Some(AccountLockError::SnapshotMismatch)
        );
        assert_eq!(aggregate.to_record(), before);
        // Khớp trục vẫn qua: hủy với Locked, khóa lại sau
        // effectuate với None đã phủ ở các test khác.
        aggregate
            .cancel_unlock(
                op(102),
                lock_id(200),
                AccountLockReason::Precautionary,
                recovery_lock(op(102), RecoveryKeyLockScope::CancelUnlock, 30),
                &snapshot(
                    None,
                    DeviceTrustState::Untrusted,
                    AccountRestriction::Locked {
                        pending_email_change_initiator: None,
                    },
                ),
                at(30),
            )
            .unwrap();
    }

    #[test]
    fn restriction_mapping_dual_axis() {
        let mut aggregate = fresh(0);
        assert_eq!(aggregate.restriction(None), AccountRestriction::None);
        assert_eq!(
            aggregate.restriction(Some(RestrictionInitiator::Unknown)),
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Unknown,
            }
        );
        lock_now(&mut aggregate, 100, 200, 0);
        assert_eq!(
            aggregate.restriction(None),
            AccountRestriction::Locked {
                pending_email_change_initiator: None,
            }
        );
        assert_eq!(
            aggregate.restriction(Some(RestrictionInitiator::Known(Some(primary())))),
            AccountRestriction::Locked {
                pending_email_change_initiator: Some(RestrictionInitiator::Known(Some(primary(),))),
            }
        );
    }

    #[test]
    fn recipients_snapshot_actor_included_email_once_bounds() {
        let devices = [primary(), secondary()];
        assert_eq!(
            account_lock_notification_recipients(&devices, Some(secondary())).unwrap(),
            vec![
                AccountLockNotificationRecipient::PushDevice {
                    device_id: primary(),
                },
                AccountLockNotificationRecipient::PushDevice {
                    device_id: secondary(),
                },
                AccountLockNotificationRecipient::CurrentEmailIdentity,
            ]
        );
        assert_eq!(
            account_lock_notification_recipients(&[], None).unwrap(),
            vec![AccountLockNotificationRecipient::CurrentEmailIdentity]
        );
        assert_eq!(
            account_lock_notification_recipients(&devices, Some(id(99, DeviceId::from_uuid))).err(),
            Some(AccountLockError::InvalidRecipients)
        );
        assert_eq!(
            account_lock_notification_recipients(&[primary(), primary()], None).err(),
            Some(AccountLockError::InvalidRecipients)
        );
        let eleven: Vec<DeviceId> = (0..11_u128)
            .map(|raw| id(100 + raw, DeviceId::from_uuid))
            .collect();
        assert_eq!(
            account_lock_notification_recipients(&eleven, None).err(),
            Some(AccountLockError::InvalidRecipients)
        );
    }

    #[test]
    fn spam_loop_48h_notify_bounded_by_initiate_cap() {
        // Vòng lặp khởi tạo/hủy mỗi giờ trong 48 giờ: trần 3
        // khởi tạo/24 giờ chặn bão thông báo.
        let mut aggregate = fresh(0);
        lock_now(&mut aggregate, 100, 200, 0);
        let mut notify_count = 1_usize; // thông báo khóa
        let mut next_op = 101_u128;
        for hour in 0..48_i64 {
            let now = hour * 3_600;
            let initiate_op = next_op;
            next_op += 1;
            if let Ok(outcome) = aggregate.initiate_unlock(
                op(initiate_op),
                lock_id(200),
                unlock_grant(op(initiate_op), lock_id(200), now),
                &locked_snapshot(),
                at(now),
            ) {
                notify_count += outcome
                    .effects()
                    .iter()
                    .filter(|effect| matches!(effect, AccountLockEffect::Notify { .. }))
                    .count();
                let cancel_op = next_op;
                next_op += 1;
                let outcome = aggregate
                    .cancel_unlock(
                        op(cancel_op),
                        lock_id(200),
                        AccountLockReason::Precautionary,
                        recovery_lock(op(cancel_op), RecoveryKeyLockScope::CancelUnlock, now),
                        &snapshot(
                            None,
                            DeviceTrustState::Untrusted,
                            AccountRestriction::Locked {
                                pending_email_change_initiator: None,
                            },
                        ),
                        at(now),
                    )
                    .unwrap();
                notify_count += outcome
                    .effects()
                    .iter()
                    .filter(|effect| matches!(effect, AccountLockEffect::Notify { .. }))
                    .count();
            }
        }
        // Khóa 1 + tối đa 6 khởi tạo + 6 hủy trong 48 giờ.
        assert!(notify_count <= 13, "notify_count={notify_count}");
        assert!(notify_count > 1);
    }

    #[test]
    fn defensive_pair_minted_before_initiate_cannot_cancel_unlock() {
        // Cặp mint trước lần khởi tạo mở (verified_at 90 < sự
        // kiện cuối 100) còn tươi theo đồng hồ vẫn bị chặn
        // AuthorityStale, không mutate; cặp mint sau khởi tạo
        // hủy được.
        let mut aggregate = fresh(0);
        lock_now(&mut aggregate, 100, 200, 0);
        initiate_now(&mut aggregate, 101, 200, 100);
        let before = aggregate.to_record();
        assert_eq!(
            aggregate
                .cancel_unlock(
                    op(102),
                    lock_id(200),
                    AccountLockReason::Precautionary,
                    AccountLockAuthority::DefensivePair(pair(
                        6_000,
                        DefensiveGoal::LockAccount,
                        90,
                    )),
                    &snapshot(
                        None,
                        DeviceTrustState::Untrusted,
                        AccountRestriction::Locked {
                            pending_email_change_initiator: None,
                        },
                    ),
                    at(150),
                )
                .err(),
            Some(AccountLockError::AuthorityStale)
        );
        assert_eq!(aggregate.to_record(), before);
        let outcome = aggregate
            .cancel_unlock(
                op(103),
                lock_id(200),
                AccountLockReason::Precautionary,
                AccountLockAuthority::DefensivePair(pair(6_100, DefensiveGoal::LockAccount, 110)),
                &snapshot(
                    None,
                    DeviceTrustState::Untrusted,
                    AccountRestriction::Locked {
                        pending_email_change_initiator: None,
                    },
                ),
                at(150),
            )
            .unwrap();
        assert!(matches!(outcome, AccountLockOutcome::Applied { .. }));
        assert!(aggregate.state().is_locked());
    }

    #[test]
    fn rehydrate_roundtrip_each_state_and_corrupt_matrix() {
        // Roundtrip genesis/khóa/chờ/mở lại.
        let mut aggregate = fresh(0);
        assert_eq!(
            AccountAccountLock::rehydrate(aggregate.to_record(), account())
                .unwrap()
                .state(),
            AccountLockState::Unlocked
        );
        lock_now(&mut aggregate, 100, 200, 0);
        let locked_record = aggregate.to_record();
        assert!(
            AccountAccountLock::rehydrate(
                AccountAccountLockRecord {
                    account_id: locked_record.account_id,
                    state: locked_record.state,
                    unlock_initiate_history: locked_record.unlock_initiate_history.clone(),
                    lock_epoch: locked_record.lock_epoch,
                    last_operation: locked_record.last_operation,
                    created_at: locked_record.created_at,
                    last_event_at: locked_record.last_event_at,
                    generation: locked_record.generation,
                },
                account(),
            )
            .is_ok()
        );
        initiate_now(&mut aggregate, 101, 200, 100);
        let pending_record = aggregate.to_record();
        let clone_record = |record: &AccountAccountLockRecord| AccountAccountLockRecord {
            account_id: record.account_id,
            state: record.state,
            unlock_initiate_history: record.unlock_initiate_history.clone(),
            lock_epoch: record.lock_epoch,
            last_operation: record.last_operation,
            created_at: record.created_at,
            last_event_at: record.last_event_at,
            generation: record.generation,
        };
        assert!(AccountAccountLock::rehydrate(clone_record(&pending_record), account()).is_ok());
        // Tài khoản lệch.
        assert_eq!(
            AccountAccountLock::rehydrate(
                clone_record(&pending_record),
                id(77, AccountId::from_uuid)
            )
            .err(),
            Some(AccountLockError::SnapshotMismatch)
        );
        // Deadline lệch một giây.
        let mut corrupt = clone_record(&pending_record);
        if let AccountLockState::UnlockPending {
            unlock_deadline, ..
        } = &mut corrupt.state
        {
            *unlock_deadline = at(unlock_deadline.get() + 1);
        }
        assert_eq!(
            AccountAccountLock::rehydrate(corrupt, account()).err(),
            Some(AccountLockError::InvalidRecord)
        );
        // Lịch sử quá trần/không sắp xếp/span cửa sổ.
        for history in [
            vec![at(0), at(1), at(2), at(3)],
            vec![at(100), at(50)],
            vec![at(0), at(86_400)],
        ] {
            let mut corrupt = clone_record(&pending_record);
            corrupt.unlock_initiate_history = history;
            assert_eq!(
                AccountAccountLock::rehydrate(corrupt, account()).err(),
                Some(AccountLockError::InvalidRecord)
            );
        }
        // Epoch chẵn khi chờ, generation dưới sàn khả thi.
        let mut corrupt = clone_record(&pending_record);
        corrupt.lock_epoch = 2;
        assert_eq!(
            AccountAccountLock::rehydrate(corrupt, account()).err(),
            Some(AccountLockError::InvalidRecord)
        );
        let mut corrupt = clone_record(&pending_record);
        corrupt.generation = 2;
        assert_eq!(
            AccountAccountLock::rehydrate(corrupt, account()).err(),
            Some(AccountLockError::InvalidRecord)
        );
        // Thao tác cuối không khớp trạng thái chờ.
        let mut corrupt = clone_record(&pending_record);
        corrupt.last_operation = Some(AccountLockLastOperation {
            operation_id: op(101),
            fingerprint: AccountLockOperationFingerprint::UnlockInitiated {
                lock_id: lock_id(200),
                authority: AccountLockAuthorityKind::DefensivePair,
                actor: None,
            },
        });
        assert_eq!(
            AccountAccountLock::rehydrate(corrupt, account()).err(),
            Some(AccountLockError::InvalidRecord)
        );
        // Genesis chế: Unlocked epoch 0 nhưng có lịch sử.
        let mut corrupt = clone_record(&pending_record);
        corrupt.state = AccountLockState::Unlocked;
        corrupt.lock_epoch = 0;
        corrupt.last_operation = None;
        assert_eq!(
            AccountAccountLock::rehydrate(corrupt, account()).err(),
            Some(AccountLockError::InvalidRecord)
        );
        // Mở lại sau effectuate (epoch 2) mà lịch sử khởi tạo
        // rỗng: hỏng, vì effectuate chỉ sau một lần khởi tạo và
        // lịch sử chỉ cắt ở lần khởi tạo kế.
        let mut aggregate = fresh(0);
        lock_now(&mut aggregate, 100, 200, 0);
        initiate_now(&mut aggregate, 101, 200, 100);
        aggregate
            .effectuate_unlock(op(102), lock_id(200), at(100 + 86_400))
            .unwrap();
        assert_eq!(aggregate.lock_epoch(), 2);
        let unlocked_record = aggregate.to_record();
        assert!(AccountAccountLock::rehydrate(clone_record(&unlocked_record), account()).is_ok());
        let mut corrupt = clone_record(&unlocked_record);
        corrupt.unlock_initiate_history = Vec::new();
        assert_eq!(
            AccountAccountLock::rehydrate(corrupt, account()).err(),
            Some(AccountLockError::InvalidRecord)
        );
        // Actor không khớp lớp thẩm quyền khi khóa.
        let mut corrupt = clone_record(&locked_record);
        if let AccountLockState::Locked { actor, .. } = &mut corrupt.state {
            *actor = None;
        }
        assert_eq!(
            AccountAccountLock::rehydrate(corrupt, account()).err(),
            Some(AccountLockError::InvalidRecord)
        );
    }

    #[test]
    fn rehydrate_episode_history_deadline_invariants_and_overflow() {
        let clone_record = |record: &AccountAccountLockRecord| AccountAccountLockRecord {
            account_id: record.account_id,
            state: record.state,
            unlock_initiate_history: record.unlock_initiate_history.clone(),
            lock_epoch: record.lock_epoch,
            last_operation: record.last_operation,
            created_at: record.created_at,
            last_event_at: record.last_event_at,
            generation: record.generation,
        };
        // Episode thứ hai (epoch 3): lịch sử khởi tạo của episode
        // trước không bao giờ rỗng lại; rỗng là hỏng.
        let mut aggregate = fresh(0);
        lock_now(&mut aggregate, 100, 200, 0);
        initiate_now(&mut aggregate, 101, 200, 100);
        aggregate
            .effectuate_unlock(op(102), lock_id(200), at(100 + 86_400))
            .unwrap();
        lock_now(&mut aggregate, 103, 201, 100 + 86_400);
        assert_eq!(aggregate.lock_epoch(), 3);
        let episode_two = aggregate.to_record();
        assert!(AccountAccountLock::rehydrate(clone_record(&episode_two), account()).is_ok());
        let mut corrupt = clone_record(&episode_two);
        corrupt.unlock_initiate_history = Vec::new();
        assert_eq!(
            AccountAccountLock::rehydrate(corrupt, account()).err(),
            Some(AccountLockError::InvalidRecord)
        );
        // Khóa lại epoch 3 là thao tác cuối: mốc khóa tại/sau
        // deadline chờ của lần khởi tạo cuối (100 + 86_400) —
        // đúng deadline qua (effectuate + khóa lại trùng giây),
        // sớm một giây hỏng, deadline tràn `i64` hỏng.
        assert!(AccountAccountLock::rehydrate(clone_record(&episode_two), account()).is_ok());
        let mut corrupt = clone_record(&episode_two);
        if let AccountLockState::Locked { locked_at, .. } = &mut corrupt.state {
            *locked_at = at(100 + 86_400 - 1);
        }
        corrupt.last_event_at = at(100 + 86_400 - 1);
        assert_eq!(
            AccountAccountLock::rehydrate(corrupt, account()).err(),
            Some(AccountLockError::InvalidRecord)
        );
        let mut corrupt = clone_record(&episode_two);
        corrupt.unlock_initiate_history = vec![at(i64::MAX - 100)];
        if let AccountLockState::Locked { locked_at, .. } = &mut corrupt.state {
            *locked_at = at(i64::MAX);
        }
        corrupt.last_event_at = at(i64::MAX);
        assert_eq!(
            AccountAccountLock::rehydrate(corrupt, account()).err(),
            Some(AccountLockError::InvalidRecord)
        );
        // Mở epoch 2: mốc sự kiện cuối (effectuate) tại/sau
        // deadline chờ của lần khởi tạo cuối; trước deadline một
        // giây là hỏng, deadline tràn `i64` cũng hỏng.
        let mut aggregate = fresh(0);
        lock_now(&mut aggregate, 100, 200, 0);
        initiate_now(&mut aggregate, 101, 200, 100);
        aggregate
            .effectuate_unlock(op(102), lock_id(200), at(100 + 86_400))
            .unwrap();
        let unlocked = aggregate.to_record();
        assert!(AccountAccountLock::rehydrate(clone_record(&unlocked), account()).is_ok());
        let mut corrupt = clone_record(&unlocked);
        corrupt.last_event_at = at(100 + 86_400 - 1);
        assert_eq!(
            AccountAccountLock::rehydrate(corrupt, account()).err(),
            Some(AccountLockError::InvalidRecord)
        );
        let mut corrupt = clone_record(&unlocked);
        corrupt.unlock_initiate_history = vec![at(i64::MAX - 100)];
        corrupt.last_event_at = at(i64::MAX);
        assert_eq!(
            AccountAccountLock::rehydrate(corrupt, account()).err(),
            Some(AccountLockError::InvalidRecord)
        );
        // Hủy mở là thao tác cuối: mốc hủy trước deadline chờ của
        // lần khởi tạo cuối; đúng deadline là hỏng (tại deadline
        // chỉ effectuate/quan sát, không hủy).
        let mut aggregate = fresh(0);
        lock_now(&mut aggregate, 100, 200, 0);
        initiate_now(&mut aggregate, 101, 200, 100);
        aggregate
            .cancel_unlock(
                op(102),
                lock_id(200),
                AccountLockReason::Precautionary,
                recovery_lock(op(102), RecoveryKeyLockScope::CancelUnlock, 200),
                &snapshot(
                    None,
                    DeviceTrustState::Untrusted,
                    AccountRestriction::Locked {
                        pending_email_change_initiator: None,
                    },
                ),
                at(200),
            )
            .unwrap();
        let cancelled = aggregate.to_record();
        assert!(AccountAccountLock::rehydrate(clone_record(&cancelled), account()).is_ok());
        let mut boundary = clone_record(&cancelled);
        boundary.last_event_at = at(100 + 86_400 - 1);
        assert!(AccountAccountLock::rehydrate(boundary, account()).is_ok());
        let mut corrupt = clone_record(&cancelled);
        corrupt.last_event_at = at(100 + 86_400);
        assert_eq!(
            AccountAccountLock::rehydrate(corrupt, account()).err(),
            Some(AccountLockError::InvalidRecord)
        );
        // Sàn generation tràn: epoch cực đại (khóa lẻ/mở chẵn)
        // làm sàn vượt mọi generation — InvalidRecord, không
        // panic/wrap sàn xuống thấp để bản ghi qua.
        for (state, epoch, last_operation, last_event_at) in [
            (
                AccountLockState::Locked {
                    lock_id: lock_id(200),
                    locked_at: at(0),
                    reason: AccountLockReason::SuspectedCompromise,
                    authority: AccountLockAuthorityKind::RecoveryKey,
                    actor: None,
                },
                u64::MAX,
                AccountLockLastOperation {
                    operation_id: op(100),
                    fingerprint: AccountLockOperationFingerprint::Locked {
                        lock_id: lock_id(200),
                        reason: AccountLockReason::SuspectedCompromise,
                        authority: AccountLockAuthorityKind::RecoveryKey,
                        actor: None,
                    },
                },
                at(0),
            ),
            (
                AccountLockState::Unlocked,
                u64::MAX - 1,
                AccountLockLastOperation {
                    operation_id: op(100),
                    fingerprint: AccountLockOperationFingerprint::UnlockEffectuated {
                        lock_id: lock_id(200),
                    },
                },
                at(86_400),
            ),
        ] {
            let record = AccountAccountLockRecord {
                account_id: account(),
                state,
                unlock_initiate_history: vec![at(0)],
                lock_epoch: epoch,
                last_operation: Some(last_operation),
                created_at: at(0),
                last_event_at,
                generation: u64::MAX,
            };
            assert_eq!(
                AccountAccountLock::rehydrate(record, account()).err(),
                Some(AccountLockError::InvalidRecord)
            );
        }
        // Span lịch sử hai cực i64: vượt cửa sổ, InvalidRecord
        // không tràn phép trừ.
        let mut corrupt = clone_record(&unlocked);
        corrupt.created_at = at(i64::MIN);
        corrupt.last_event_at = at(i64::MAX);
        corrupt.unlock_initiate_history = vec![at(i64::MIN), at(i64::MAX)];
        assert_eq!(
            AccountAccountLock::rehydrate(corrupt, account()).err(),
            Some(AccountLockError::InvalidRecord)
        );
        // Biên trái cửa sổ khởi tạo tại i64::MIN: mốc lịch sử
        // đúng i64::MIN vẫn trong cửa sổ (biên toán học dưới
        // i64::MIN), trần 3 chặn lần thứ tư; hai mốc cũ thì lần
        // khởi tạo tại i64::MIN qua và lịch sử giữ cả ba mốc.
        let locked_at_min = |history: Vec<UnixSeconds>| AccountAccountLockRecord {
            account_id: account(),
            state: AccountLockState::Locked {
                lock_id: lock_id(200),
                locked_at: at(i64::MIN),
                reason: AccountLockReason::Precautionary,
                authority: AccountLockAuthorityKind::RecoveryKey,
                actor: None,
            },
            unlock_initiate_history: history,
            lock_epoch: 1,
            last_operation: Some(AccountLockLastOperation {
                operation_id: op(100),
                fingerprint: AccountLockOperationFingerprint::UnlockCancelled {
                    lock_id: lock_id(200),
                    reason: AccountLockReason::Precautionary,
                    authority: AccountLockAuthorityKind::RecoveryKey,
                    actor: None,
                },
            }),
            created_at: at(i64::MIN),
            last_event_at: at(i64::MIN),
            generation: 6,
        };
        let mut aggregate = AccountAccountLock::rehydrate(
            locked_at_min(vec![at(i64::MIN), at(i64::MIN), at(i64::MIN)]),
            account(),
        )
        .unwrap();
        assert_eq!(
            aggregate
                .initiate_unlock(
                    op(101),
                    lock_id(200),
                    recovery_unlock(op(101), i64::MIN),
                    &locked_snapshot(),
                    at(i64::MIN),
                )
                .err(),
            Some(AccountLockError::UnlockInitiateLimitReached)
        );
        let mut aggregate = AccountAccountLock::rehydrate(
            locked_at_min(vec![at(i64::MIN), at(i64::MIN)]),
            account(),
        )
        .unwrap();
        aggregate
            .initiate_unlock(
                op(101),
                lock_id(200),
                recovery_unlock(op(101), i64::MIN),
                &locked_snapshot(),
                at(i64::MIN),
            )
            .unwrap();
        assert_eq!(
            aggregate.to_record().unlock_initiate_history,
            vec![at(i64::MIN), at(i64::MIN), at(i64::MIN)]
        );
    }

    #[test]
    fn clock_rollback_rejects_new_transition_exact_retry_still_applied() {
        let mut aggregate = fresh(1_000);
        lock_now(&mut aggregate, 100, 200, 1_000);
        let before = aggregate.to_record();
        assert_eq!(
            aggregate
                .initiate_unlock(
                    op(101),
                    lock_id(200),
                    unlock_grant(op(101), lock_id(200), 999),
                    &locked_snapshot(),
                    at(999),
                )
                .err(),
            Some(AccountLockError::ClockRollback)
        );
        assert_eq!(aggregate.to_record(), before);
        assert_eq!(
            aggregate.observe_time(op(101), at(999)).err(),
            Some(AccountLockError::ClockRollback)
        );
    }

    #[test]
    fn generation_max_rejects_mutation_exact_retry_and_observe_due() {
        let mut aggregate = fresh(0);
        lock_now(&mut aggregate, 100, 200, 0);
        initiate_now(&mut aggregate, 101, 200, 0);
        let mut record = aggregate.to_record();
        record.generation = u64::MAX;
        let mut aggregate = AccountAccountLock::rehydrate(record, account()).unwrap();
        // Thử lại exact vẫn AlreadyApplied ở generation cực đại.
        assert_eq!(
            aggregate
                .initiate_unlock(
                    op(101),
                    lock_id(200),
                    unlock_grant(op(101), lock_id(200), 10),
                    &locked_snapshot(),
                    at(10),
                )
                .unwrap(),
            AccountLockOutcome::AlreadyApplied
        );
        // Mutation mới và quan sát tới deadline bị từ chối không
        // mutate.
        assert_eq!(
            aggregate
                .cancel_unlock(
                    op(102),
                    lock_id(200),
                    AccountLockReason::Precautionary,
                    recovery_lock(op(102), RecoveryKeyLockScope::CancelUnlock, 10),
                    &snapshot(
                        None,
                        DeviceTrustState::Untrusted,
                        AccountRestriction::Locked {
                            pending_email_change_initiator: None,
                        },
                    ),
                    at(10),
                )
                .err(),
            Some(AccountLockError::GenerationExhausted)
        );
        assert_eq!(
            aggregate.observe_time(op(103), at(86_400)).err(),
            Some(AccountLockError::GenerationExhausted)
        );
        assert!(aggregate.state().is_locked());
    }
}
