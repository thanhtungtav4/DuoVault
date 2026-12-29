//! Lời mời tham gia space (spec FR-05, AC-04, AC-24, AC-63).
//!
//! Quy tắc đã chốt được mã hóa ở đây: lời mời hết hạn sau 72 giờ, chỉ dùng
//! được một lần, mỗi space chỉ có một lời mời còn hiệu lực (tạo mới thì lời
//! mời cũ bị hủy), lời mời bị tiêu hao ngay khi người nhận bấm tham gia, và
//! hết hiệu lực sớm hơn nếu space đếm thời hạn từ lúc tạo và hết hạn trước.
//! Người nhận dùng gói miễn phí mà đã tham gia đủ số space tối đa thì bị báo
//! trước khi chấp nhận và lời mời **không** bị tiêu hao (AC-24). Chỉ phát
//! hành/tiêu hao lời mời khi space còn `DraftOrInvited` và chưa đủ hai
//! người.
//!
//! Module này cố ý không chứa khóa hay vật liệu mật mã nào: lời mời không
//! chứa khóa plaintext và chỉ có link thì không giải mã được (FR-05). Việc
//! đối chiếu mã/QR và cấp khóa space thật thuộc tầng mật mã (G2), không ở
//! đây; bước chủ xác nhận ứng viên/khóa để hoàn tất tham gia thuộc
//! aggregate [`crate::membership`]
//! ([`crate::membership::SpaceMembership::complete_join`]): chỉ nhận lời
//! mời đã tiêu hao đang `Pending` đúng ứng viên/lần thử, kèm khẳng định
//! cấp khóa đã xác minh phía server gắn exact lời mời/lần thử, và phát
//! hiệu ứng ghi kết cục `Accepted` cho tầng gọi thực thi cùng giao dịch
//! (ghi qua `Invite::record_join_outcome` với người ghi là chủ; lỗi ở
//! bất kỳ bước nào hủy toàn giao dịch). Domain **không** tự đặt TTL cho
//! trạng thái chờ xác nhận sau tiêu hao: thời lượng chờ tối đa chưa chốt
//! (chờ Smith), độ tươi của lần hoàn tất bị chặn bởi cửa sổ khẳng định
//! cấp khóa và xác nhận của chủ trên thiết bị chính, không bởi một hằng
//! số bịa trong domain. Nếu xác minh khóa thất bại hoặc chủ từ chối, lời
//! mời đã tiêu hao không sống lại: chủ tạo lời mời mới (FR-05).
//!
//! Bất biến phía tầng gọi (domain thuần không tự thực thi được):
//!
//! - [`Invite`] và [`SpaceInviteSlot`] cố ý **không** `Clone`: một bản sao
//!   trong bộ nhớ là một lời mời dùng được lần thứ hai. Không cache/clone
//!   lời mời qua request. Kho dev hiện giữ trực tiếp aggregate
//!   [`SpaceInviteSlot`]; wiring persistence thật trong tương lai phải
//!   dựng lại từ CSDL **trong cùng giao dịch** với thao tác tiêu
//!   hao/thay thế, ghi lại bằng so-sánh-và-đổi (CAS) trên phiên bản bản
//!   ghi/`policy_version` để hai request đồng thời không cùng tiêu hao,
//!   đồng thời reintroduce rehydrate validation + poison và quyết lại
//!   visibility trong một phần riêng (xem residual dưới đây).
//! - Mã/link bí mật của lời mời chỉ lưu bản băm ở tầng lưu trữ, đối chiếu
//!   theo thời gian hằng định, và mọi endpoint thử mã mời đều có rate limit.
//! - Lỗi trả ra ngoài phải generic hóa qua [`InviteError::public_code`]:
//!   chỉ `JoinLimitReached` được phân biệt (AC-24), còn lại đều là
//!   `invite.invalid` để không lộ lời mời có tồn tại, đã hết hạn, đã bị thay
//!   hay thuộc space nào (AC-63).
//! - Mọi giá trị thẩm quyền (chủ space, trạng thái, số người, hạn mức tham
//!   gia, chế độ đếm thời hạn) suy từ CSDL/server theo actor + space +
//!   `policy_version`, không bao giờ lấy từ request.
//!
//! # Tripwire visibility bộ bốn invite record đã thu hẹp
//!
//! `Invite::rehydrate` (arity 1) và
//! `SpaceInviteSlot::from_record` (arity 3) đều đã thu xuống
//! `pub(crate)`: không còn caller hợp lệ ngoài crate domain gọi đúng
//! hai tên này. `from_record` trước đây là residual `pub` thứ 7 ngoài
//! mẫu số inventory 49 hàm mang tên `rehydrate`/`from_storage`; kho
//! dev phía app nay giữ trực tiếp aggregate [`SpaceInviteSlot`] thay
//! vì bản ghi lời mời nên caller ngoài crate đó không còn, và residual
//! thứ 7 ngoài mẫu số đã đóng. Mẫu số không đổi: 43/49 hàm trong mẫu
//! số đã thu `pub(crate)`, 6 hàm còn `pub` trong mẫu số giữ nguyên —
//! không cộng vào mẫu số. `InviteRecord` (cả 6 field) cùng
//! `Invite::to_record` nay cũng đã thu `pub(crate)` cùng cặp
//! `rehydrate`/`from_record` vì không còn caller hợp lệ ngoài crate
//! domain; chúng ngoài mẫu số inventory 49 nên mẫu số giữ nguyên
//! 43/49, không cộng vào mẫu số. Đây **không** phải claim đã đóng mọi
//! đường forge lời mời: residual invite còn lại chỉ là đường phát
//! hành tươi vẫn `pub` ([`SpaceInviteSlot::new`],
//! [`SpaceInviteSlot::issue_new`], [`Invite::issue`],
//! [`SpaceInviteSlot::replace`]). Hệ quả phía kho dev: kho không còn
//! exercise record round-trip/corrupt-record poison của lời mời;
//! wiring persistence thật bắt buộc reintroduce
//! rehydrate validation + poison, quyết lại visibility của cả bộ bốn
//! `InviteRecord`/`Invite::to_record`/`Invite::rehydrate`/
//! `SpaceInviteSlot::from_record` trong một phần riêng kèm
//! CAS/unique/hash mã mời/rate limit — **BLOCK** mở lại `pub` chỉ để
//! nối DB hay tiện fixture; re-widen phải nêu caller hợp lệ ngoài
//! crate, gỡ/điều chỉnh tripwire tương ứng trong cùng thay đổi và
//! cross-review.
//! Mỗi block `compile_fail` dưới đây gọi/dựng/ghi đúng tên +
//! arity/receiver/field đó từ crate ngoài bằng `todo!()`; nó chỉ đỏ
//! (doctest fail) khi đúng tên/arity/receiver/field đó tái xuất hiện
//! gọi/dựng/ghi được từ ngoài crate.
//! Disclaimer trung thực (bao cả năm tripwire): doctest từ crate
//! ngoài không phân biệt vắng mặt/private/`pub(crate)`/`cfg(test)`
//! — mọi dạng đều không gọi/dựng/ghi được từ ngoài nên xanh như
//! nhau, không pin mức visibility nội bộ; tripwire không chặn
//! rename/tên khác, arity khác, `From`/free function/trait
//! method/impl, receiver khác hay wrapper ở nơi khác, và không chứng
//! minh hết đường forge/không còn đường forge nào khác. Mức thu hẹp
//! dựa vào visibility + review + grep inventory, không dựa riêng
//! doctest. Re-widen protocol (bao cả bộ bốn): chỉ mở lại `pub` khi
//! có caller hợp lệ ngoài crate do adapter wiring thật, ghi rõ
//! caller/lý do trong residual doc, gỡ/điều chỉnh tripwire tương ứng
//! trong cùng thay đổi, giữ bộ bốn cùng mức và cross-review lại;
//! không mở vì tiện test/fixture, và không mở chỉ để nối DB mà không
//! quyết lại validation + poison + CAS/unique/hash mã mời/rate limit
//! ở trên.
//!
//! ```compile_fail
//! use duovault_domain::invite::Invite;
//! let _ = Invite::rehydrate(todo!());
//! ```
//!
//! ```compile_fail
//! use duovault_domain::invite::SpaceInviteSlot;
//! let _ = SpaceInviteSlot::from_record(todo!(), todo!(), todo!());
//! ```
//!
//! ```compile_fail
//! use duovault_domain::invite::InviteRecord;
//! let _ = InviteRecord {
//!     id: todo!(),
//!     space_id: todo!(),
//!     owner_id: todo!(),
//!     created_at: todo!(),
//!     expires_at: todo!(),
//!     state: todo!(),
//! };
//! ```
//!
//! ```compile_fail
//! use duovault_domain::invite::InviteRecord;
//! let mut record: InviteRecord = todo!();
//! record.state = todo!();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::invite::Invite;
//! let invite: Invite = todo!();
//! let _ = invite.to_record();
//! ```
//!
//! # Tripwire visibility mint đã thu hẹp (đợt narrow 48 hàm, Tier A)
//!
//! `Invite::record_join_outcome` đã thu xuống `pub(crate)`: caller hợp
//! lệ ngoài crate hiện không có; chỉ nội bộ domain (gồm domain test)
//! gọi. Không blanket-seal, không feature/re-export mở lại. Mỗi block
//! `compile_fail` dưới đây là một path-expression đúng tên hàm đó từ
//! crate ngoài (doctest là external crate nên bắt visibility): nếu
//! mutation mở lại `pub`, path resolve được và block biên dịch thành
//! công, doctest `compile_fail` sẽ đỏ. Disclaimer blindness trung thực:
//! doctest không phân biệt hàm vắng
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
//! Residual: đường phát hành tươi
//! (`SpaceInviteSlot::new`/`issue_new`/`replace`, `Invite::issue`) và
//! wrapper `SpaceInviteSlot::record_current_join_outcome` vẫn `pub`;
//! chỉ `Invite::record_join_outcome` trần đã thu.
//!
//! ```compile_fail
//! let _ = duovault_domain::invite::Invite::record_join_outcome;
//! ```

use std::fmt;

use thiserror::Error;

use crate::ids::{AccountId, InviteId, JoinAttemptId, SpaceId};
use crate::status::SpaceStatus;

/// Thời hạn hiệu lực của lời mời: 72 giờ (FR-05, đã thống nhất).
pub const INVITE_TTL_SECS: i64 = 72 * 60 * 60;
/// CTO-AUTH-01 / CTO-SLOT-01: independent deadline from consumption.
pub const PENDING_JOIN_TTL_SECS: i64 = 72 * 60 * 60;

/// Mốc thời gian Unix (giây, UTC). Server là nguồn thời gian cho mọi hạn
/// (coding-standards §4); module này không tự đọc đồng hồ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixSeconds(i64);

impl UnixSeconds {
    #[must_use]
    pub const fn new(secs: i64) -> Self {
        Self(secs)
    }

    #[must_use]
    pub const fn get(self) -> i64 {
        self.0
    }

    fn checked_add_secs(self, secs: i64) -> Option<Self> {
        self.0.checked_add(secs).map(Self)
    }
}

/// Điều kiện tham gia của người nhận xét theo hạn mức gói (§10), do tầng gọi
/// tính trước bằng [`crate::quota`]. Tách khỏi module này vì hạn mức gói trả
/// phí chưa chốt (O12): module lời mời chỉ cần biết người nhận có bị chặn vì
/// đã đủ số space tham gia hay không, không tự đoán hạn mức của gói nào.
///
/// Đây là ảnh chụp tại thời điểm xét: tầng gọi phải tính lại và tiêu hao
/// lời mời trong cùng một giao dịch/CAS với việc đếm số space đã tham gia,
/// nếu không hai lần tham gia đồng thời trên cùng một ảnh chụp đều qua được
/// (domain thuần không tự nguyên tử được).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JoinEligibility {
    /// Được phép tham gia thêm space.
    Eligible,
    /// Đã tham gia đủ số space tối đa của gói (gói miễn phí: 3, §10).
    /// Lời mời giữ nguyên hiệu lực để người nhận rời space khác hoặc nâng
    /// cấp rồi dùng tiếp trước hạn (FR-05, AC-24).
    JoinLimitReached,
}

/// Ngữ cảnh space tại thời điểm phát hành/tiêu hao lời mời, do tầng gọi đọc
/// từ CSDL trong cùng giao dịch. Lời mời chỉ hợp lệ khi space còn
/// `DraftOrInvited` và chưa đủ hai người; mọi trạng thái/số người khác đều
/// bị từ chối (fail-closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SpaceJoinContext {
    /// Trạng thái hiệu lực của space (xem [`crate::status::effective_status`];
    /// `None` ở đó nghĩa là tầng gọi không được phát hành/tiêu hao gì cả).
    pub status: SpaceStatus,
    /// Tổng số người trong space, **gồm cả chủ**. Space mời được có đúng 1
    /// (chỉ chủ); 0 là dữ liệu không nhất quán và cũng bị từ chối.
    pub participant_count: u32,
}

impl SpaceJoinContext {
    /// Space có đang mời thêm người được hay không.
    #[must_use]
    pub const fn is_invitable(self) -> bool {
        matches!(self.status, SpaceStatus::DraftOrInvited) && self.participant_count == 1
    }
}

/// Chế độ đếm thời hạn của space (FR-04), tường minh thay vì `Option` dễ
/// fail-open: tầng gọi phải chọn một trong hai, không có mặc định ngầm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InviteDeadlineMode {
    /// Đếm từ lúc thành viên tham gia (mặc định của spec): thời gian chờ
    /// lời mời không bị trừ, lời mời chỉ hết hạn sau 72 giờ.
    FromJoin,
    /// Đếm từ lúc tạo space: lời mời hết hiệu lực tại mốc sớm hơn trong hai
    /// mốc "tạo lời mời + 72 giờ" và `space_deadline`.
    FromCreation { space_deadline: UnixSeconds },
}

/// Kết cục của một lần thử tham gia sau khi lời mời đã bị tiêu hao (FR-05):
/// tiêu hao là ngay lập tức, còn xác minh khóa/chủ xác nhận diễn ra sau.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JoinOutcome {
    /// Đã tiêu hao, đang chờ xác minh khóa và/hoặc chủ xác nhận.
    Pending,
    /// Chủ đã xác nhận; người nhận trở thành thành viên.
    Accepted,
    /// Chủ từ chối. Lời mời không sống lại; chủ tạo lời mời mới nếu muốn.
    Rejected,
    /// Xác minh khóa thất bại. Lời mời không sống lại.
    VerificationFailed,
    /// Candidate withdrew before confirmation.
    Withdrawn,
    /// Pending confirmation reached its independent deadline.
    Expired,
}

/// Ai ghi kết cục tham gia: chủ space, hoặc hệ thống (ví dụ xác minh khóa
/// thất bại tự động). Tường minh để không có đường ghi kết cục ẩn danh.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JoinOutcomeRecorder {
    Owner(AccountId),
    System,
}

/// Trạng thái quan sát được của một lời mời tại một thời điểm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InviteState {
    /// Còn hiệu lực, chưa ai bấm tham gia.
    Active,
    /// Đã bị tiêu hao bởi một tài khoản bấm tham gia (kể cả khi bước xác
    /// minh khóa sau đó thất bại hoặc chủ từ chối), gắn với lần thử
    /// (`attempt`) đã tiêu hao và kết cục hiện tại của lần thử đó.
    Consumed {
        by: AccountId,
        attempt: JoinAttemptId,
        outcome: JoinOutcome,
    },
    /// Chủ đã hủy trước khi có người tham gia.
    Cancelled,
    /// Đã bị thay bởi lời mời mới của cùng space.
    Superseded,
    /// Quá 72 giờ, hoặc space hết hạn trước (khi đếm thời hạn từ lúc tạo).
    /// Có thể được lưu trữ tường minh; [`Invite::state_at`] cũng suy ra
    /// trạng thái này từ thời gian cho lời mời `Active` đã quá hạn.
    Expired,
}

/// Kết quả tiêu hao lời mời thành công.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConsumeOutcome {
    /// Lần bấm tham gia đầu tiên: lời mời vừa bị tiêu hao, kết cục
    /// [`JoinOutcome::Pending`].
    Consumed,
    /// Cùng tài khoản thử lại **cùng** lần thử đã tiêu hao lời mời trước đó:
    /// trả kết cục hiện tại của lần thử đó, không tiêu hao thêm. `Ok` ở đây
    /// **không** đồng nghĩa người nhận còn là thành viên (kết cục có thể là
    /// `Rejected`/`VerificationFailed`, hoặc họ đã rời/bị thu hồi sau đó);
    /// tầng gọi phải kiểm tra tư cách thành viên riêng.
    Retry { outcome: JoinOutcome },
}

/// Kết quả hủy lời mời.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CancelOutcome {
    Cancelled,
    /// Hủy lại lời mời đã hủy: không đổi trạng thái (idempotent).
    AlreadyCancelled,
    /// Lời mời đã bị tiêu hao nên không hủy được nữa.
    AlreadyConsumed,
    /// Lời mời đã bị thay bởi lời mời mới.
    AlreadySuperseded,
    /// Lời mời đã hết hạn trước khi hủy.
    AlreadyExpired,
}

/// Lỗi nội bộ của lời mời, để tầng gọi ghi nhật ký. **Không** trả nguyên văn
/// ra ngoài: dùng [`InviteError::public_code`] để generic hóa (AC-63).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum InviteError {
    /// Space đã hết hạn tại thời điểm tạo lời mời (chế độ đếm từ lúc tạo).
    #[error("space already expired")]
    SpaceAlreadyExpired,
    /// Mốc thời gian vượt miền biểu diễn khi cộng 72 giờ.
    #[error("invite timestamp out of range")]
    TimestampOutOfRange,
    /// Space không ở trạng thái mời được (không phải `DraftOrInvited` hoặc
    /// đã đủ hai người/dữ liệu số người không nhất quán).
    #[error("space is not invitable")]
    SpaceNotInvitable,
    /// Lời mời chưa tới thời điểm tạo của nó (đồng hồ lệch, bản ghi tương
    /// lai, đối tượng cũ): chưa dùng được.
    #[error("invite not yet valid")]
    NotYetValid,
    /// Lời mời hết hạn (quá 72 giờ hoặc space hết hạn trước).
    #[error("invite expired")]
    Expired,
    /// Lời mời đã bị tiêu hao bởi tài khoản khác, hoặc cùng tài khoản nhưng
    /// một lần thử khác (dùng lần thứ hai).
    #[error("invite already used")]
    AlreadyUsed,
    /// Lời mời cũ sau khi chủ đã tạo lời mời mới.
    #[error("invite superseded by a newer invite")]
    Superseded,
    /// Lời mời đã bị chủ hủy.
    #[error("invite cancelled")]
    Cancelled,
    /// Người nhận đã tham gia đủ số space tối đa của gói; lời mời không bị
    /// tiêu hao (AC-24). Đây là lỗi duy nhất được phân biệt ra ngoài.
    #[error("join limit reached")]
    JoinLimitReached,
    /// Chủ space không thể tự tham gia space của mình bằng lời mời: space
    /// gồm chủ và tối đa một người được mời (§2, FR-05).
    #[error("space owner cannot join own space via invite")]
    OwnerCannotJoin,
    /// Actor không phải chủ của space/lời mời này.
    #[error("actor is not the space owner")]
    NotOwner,
    /// Lời mời không thuộc space của ô lời mời.
    #[error("invite belongs to a different space")]
    WrongSpace,
    /// Lời mời ghi chủ khác với chủ của ô lời mời.
    #[error("invite belongs to a different owner")]
    WrongOwner,
    /// Lời mời mới trùng định danh với lời mời hiện tại của ô: tái dùng định
    /// danh làm audit/idempotency không phân biệt được hai vòng đời.
    #[error("invite id duplicates the current invite")]
    DuplicateInviteId,
    /// Lời mời mới cũ hơn lời mời hiện tại của ô (theo `created_at`).
    #[error("invite is older than the current invite")]
    StaleInvite,
    /// Lời mời đưa vào ô không còn hiệu lực tại thời điểm đưa vào (đã hủy/
    /// tiêu hao/bị thay/hết hạn): cài nó sẽ đầu độc ô và giết lời mời đang
    /// hiệu lực.
    #[error("invite is not active")]
    InviteNotActive,
    /// Ô lời mời đang trống.
    #[error("no current invite")]
    NoCurrentInvite,
    /// Bản ghi lưu trữ vi phạm bất biến của lời mời (xem `Invite::rehydrate`).
    #[error("invalid invite record")]
    InvalidRecord,
    /// Ghi kết cục tham gia cho lời mời chưa bị tiêu hao.
    #[error("invite is not consumed")]
    NotConsumed,
    /// Kết cục tham gia đã được ghi rồi; chỉ ghi được từ `Pending`.
    #[error("join outcome already recorded")]
    OutcomeAlreadyRecorded,
    /// Kết cục ghi vào không hợp lệ (ghi lại `Pending`).
    #[error("invalid join outcome")]
    InvalidJoinOutcome,
}

impl InviteError {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài. Chỉ
    /// [`InviteError::JoinLimitReached`] được phân biệt (người nhận phải
    /// biết để rời space khác/nâng cấp, AC-24); mọi lỗi còn lại đều là
    /// `invite.invalid` để không lộ lời mời có tồn tại, đã hết hạn, đã bị
    /// thay/hủy, thuộc space/chủ nào hay space đang ở trạng thái gì (AC-63).
    /// Kèm theo đó tầng gọi phải rate-limit mọi endpoint thử mã mời và chỉ
    /// lưu bản băm của mã/link bí mật.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        match self {
            Self::JoinLimitReached => "invite.join_limit_reached",
            _ => "invite.invalid",
        }
    }
}

/// Bản ghi lưu trữ của một lời mời: dữ liệu thuần để tầng lưu trữ ghi/đọc
/// CSDL. Không `Clone` để không trở thành đường sao chép lời mời trong bộ
/// nhớ; dựng lại [`Invite`] bằng `Invite::rehydrate` trong giao dịch.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct InviteRecord {
    pub(crate) id: InviteId,
    pub(crate) space_id: SpaceId,
    pub(crate) owner_id: AccountId,
    pub(crate) created_at: UnixSeconds,
    pub(crate) expires_at: UnixSeconds,
    pub(crate) state: InviteState,
    pub(crate) consumed_at: Option<UnixSeconds>,
}

/// Một lời mời của một space. Không chứa khóa, mã bí mật hay thông tin nội
/// dung; mã/link bí mật và bản băm của nó thuộc tầng lưu trữ/bảo mật.
///
/// Cố ý không `Clone` (FR-05: chỉ dùng một lần; bản sao trong bộ nhớ là lần
/// dùng thứ hai):
///
/// ```compile_fail
/// use duovault_domain::invite::Invite;
/// fn assert_clone<T: Clone>() {}
/// assert_clone::<Invite>();
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct Invite {
    id: InviteId,
    space_id: SpaceId,
    owner_id: AccountId,
    created_at: UnixSeconds,
    expires_at: UnixSeconds,
    state: InviteState,
    // Presence is the existing Consumed discriminant, not a second tag.
    consumed_at: UnixSeconds,
}

impl Invite {
    /// Tạo lời mời mới cho một space đang mời được.
    ///
    /// `deadline_mode` tường minh: [`InviteDeadlineMode::FromJoin`] (đếm từ
    /// lúc tham gia) hoặc [`InviteDeadlineMode::FromCreation`] với mốc hết
    /// hạn của space (lời mời hết hiệu lực tại mốc sớm hơn trong hai mốc
    /// "tạo + 72 giờ" và mốc đó).
    ///
    /// # Errors
    ///
    /// [`InviteError::SpaceNotInvitable`] nếu `context` không phải
    /// `DraftOrInvited` với đúng một người (chủ);
    /// [`InviteError::SpaceAlreadyExpired`] nếu mốc hết hạn của space không
    /// còn ở tương lai so với `created_at`;
    /// [`InviteError::TimestampOutOfRange`] nếu cộng 72 giờ tràn miền thời
    /// gian.
    pub fn issue(
        id: InviteId,
        space_id: SpaceId,
        owner_id: AccountId,
        created_at: UnixSeconds,
        deadline_mode: InviteDeadlineMode,
        context: SpaceJoinContext,
    ) -> Result<Self, InviteError> {
        if !context.is_invitable() {
            return Err(InviteError::SpaceNotInvitable);
        }
        let ttl_deadline = created_at
            .checked_add_secs(INVITE_TTL_SECS)
            .ok_or(InviteError::TimestampOutOfRange)?;
        let expires_at = match deadline_mode {
            InviteDeadlineMode::FromJoin => ttl_deadline,
            InviteDeadlineMode::FromCreation { space_deadline } if space_deadline <= created_at => {
                return Err(InviteError::SpaceAlreadyExpired);
            }
            InviteDeadlineMode::FromCreation { space_deadline } => ttl_deadline.min(space_deadline),
        };
        Ok(Self {
            id,
            space_id,
            owner_id,
            created_at,
            expires_at,
            state: InviteState::Active,
            consumed_at: created_at,
        })
    }

    /// Dựng lại lời mời từ bản ghi lưu trữ, kiểm mọi bất biến ở mọi trạng
    /// thái (kể cả `Expired` lưu trữ tường minh): `expires_at > created_at`,
    /// hiệu lực không quá 72 giờ, và người tiêu hao không phải chủ space.
    /// Bản ghi vi phạm bị từ chối thay vì được tin tưởng.
    ///
    /// # Errors
    ///
    /// [`InviteError::InvalidRecord`] khi bất kỳ bất biến nào bị vi phạm.
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn rehydrate(record: InviteRecord) -> Result<Self, InviteError> {
        let lifetime = i128::from(record.expires_at.get()) - i128::from(record.created_at.get());
        if lifetime <= 0 || lifetime > i128::from(INVITE_TTL_SECS) {
            return Err(InviteError::InvalidRecord);
        }
        match (record.state, record.consumed_at) {
            (InviteState::Consumed { by, .. }, Some(at))
                if by != record.owner_id
                    && record.created_at <= at
                    && at < record.expires_at
                    && at.checked_add_secs(PENDING_JOIN_TTL_SECS).is_some() => {}
            (InviteState::Consumed { .. }, _) | (_, Some(_)) => {
                return Err(InviteError::InvalidRecord);
            }
            (_, None) => {}
        }
        Ok(Self {
            id: record.id,
            space_id: record.space_id,
            owner_id: record.owner_id,
            created_at: record.created_at,
            expires_at: record.expires_at,
            state: record.state,
            consumed_at: record.consumed_at.unwrap_or(record.created_at),
        })
    }

    /// Bản ghi để tầng lưu trữ ghi CSDL. Chỉ dùng cho việc lưu trữ; không
    /// dùng để sao chép/cache lời mời qua request.
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    #[must_use]
    pub(crate) fn to_record(&self) -> InviteRecord {
        InviteRecord {
            id: self.id,
            space_id: self.space_id,
            owner_id: self.owner_id,
            created_at: self.created_at,
            expires_at: self.expires_at,
            state: self.state,
            consumed_at: self.consumed_at(),
        }
    }

    #[must_use]
    pub const fn id(&self) -> InviteId {
        self.id
    }

    #[must_use]
    pub const fn space_id(&self) -> SpaceId {
        self.space_id
    }

    #[must_use]
    pub const fn owner_id(&self) -> AccountId {
        self.owner_id
    }

    #[must_use]
    pub const fn created_at(&self) -> UnixSeconds {
        self.created_at
    }

    #[must_use]
    pub const fn expires_at(&self) -> UnixSeconds {
        self.expires_at
    }

    #[must_use]
    pub const fn consumed_at(&self) -> Option<UnixSeconds> {
        if matches!(self.state, InviteState::Consumed { .. }) {
            Some(self.consumed_at)
        } else {
            None
        }
    }

    /// Pending deadline is independent of the original invitation expiry.
    #[must_use]
    pub fn pending_deadline(&self) -> Option<UnixSeconds> {
        self.consumed_at()
            .and_then(|at| at.checked_add_secs(PENDING_JOIN_TTL_SECS))
    }

    /// Trạng thái tại `now`. Lời mời còn hiệu lực khi
    /// `created_at <= now < expires_at`; đúng mốc hết hạn đã là hết hiệu lực
    /// ("hết hạn sau 72 giờ", FR-05). Trạng thái cuối (đã tiêu hao/hủy/bị
    /// thay/hết hạn lưu trữ) không đổi theo thời gian.
    #[must_use]
    pub fn state_at(&self, now: UnixSeconds) -> InviteState {
        match self.state {
            InviteState::Active if now >= self.expires_at => InviteState::Expired,
            InviteState::Consumed {
                by,
                attempt,
                outcome: JoinOutcome::Pending,
            } if self
                .pending_deadline()
                .is_some_and(|deadline| now >= deadline) =>
            {
                InviteState::Consumed {
                    by,
                    attempt,
                    outcome: JoinOutcome::Expired,
                }
            }
            state => state,
        }
    }

    /// Thời gian hiệu lực còn lại để hiển thị (ví dụ khi space đếm từ lúc
    /// tạo, lời mời hiển thị thời hạn còn lại — FR-04, AC-22). `None` khi
    /// lời mời không còn hiệu lực, kể cả trước `created_at` (không bao giờ
    /// hiển thị quá 72 giờ).
    #[must_use]
    pub fn remaining_secs(&self, now: UnixSeconds) -> Option<i64> {
        self.is_active_at(now)
            .then(|| self.expires_at.get().saturating_sub(now.get()))
    }

    /// Lời mời có đang còn hiệu lực tại `now` không:
    /// `created_at <= now < expires_at` và chưa ở trạng thái cuối. Khác
    /// [`Invite::state_at`] ở chỗ trước `created_at` cũng là không hiệu
    /// lực, dù trạng thái lưu trữ vẫn là `Active`.
    fn is_active_at(&self, now: UnixSeconds) -> bool {
        now >= self.created_at && self.state_at(now) == InviteState::Active
    }

    /// Người nhận bấm tham gia: tiêu hao lời mời (FR-05).
    ///
    /// Thứ tự kiểm tra có chủ đích:
    ///
    /// 1. Cùng tài khoản + cùng `attempt` đã tiêu hao: trả kết cục hiện tại
    ///    ([`ConsumeOutcome::Retry`]) kể cả khi đã qua mốc hết hạn hay space
    ///    đã đủ hai người, vì thao tác tham gia phải idempotent. Khác tài
    ///    khoản hoặc khác `attempt` sau khi đã tiêu hao:
    ///    [`InviteError::AlreadyUsed`].
    /// 2. Trạng thái cuối, chưa tới `created_at`, hết hạn, chủ tự tham gia,
    ///    và ngữ cảnh space không còn mời được đều bị từ chối **trước** khi
    ///    xét hạn mức, để mã lỗi công khai không lộ thông tin space.
    /// 3. Hạn mức tham gia xét **trước** khi tiêu hao để lời mời không bị
    ///    mất khi người nhận đã đủ 3 space miễn phí (AC-24).
    ///
    /// Tầng gọi phải đếm hạn mức, đọc `context` và tiêu hao trong cùng một
    /// giao dịch/CAS; domain thuần không tự nguyên tử được.
    ///
    /// # Errors
    ///
    /// Xem [`InviteError`]; trả ra ngoài qua [`InviteError::public_code`].
    /// Mọi lỗi đều không làm đổi trạng thái lời mời.
    pub fn consume(
        &mut self,
        recipient: AccountId,
        attempt: JoinAttemptId,
        eligibility: JoinEligibility,
        context: SpaceJoinContext,
        now: UnixSeconds,
    ) -> Result<ConsumeOutcome, InviteError> {
        match self.state_at(now) {
            InviteState::Consumed {
                by,
                attempt: consumed_attempt,
                outcome,
            } if by == recipient && consumed_attempt == attempt => {
                return Ok(ConsumeOutcome::Retry { outcome });
            }
            InviteState::Consumed { .. } => return Err(InviteError::AlreadyUsed),
            InviteState::Cancelled => return Err(InviteError::Cancelled),
            InviteState::Superseded => return Err(InviteError::Superseded),
            InviteState::Expired => return Err(InviteError::Expired),
            InviteState::Active => {}
        }
        if now < self.created_at {
            return Err(InviteError::NotYetValid);
        }
        if now >= self.expires_at {
            return Err(InviteError::Expired);
        }
        if recipient == self.owner_id {
            return Err(InviteError::OwnerCannotJoin);
        }
        if !context.is_invitable() {
            return Err(InviteError::SpaceNotInvitable);
        }
        if eligibility == JoinEligibility::JoinLimitReached {
            return Err(InviteError::JoinLimitReached);
        }
        now.checked_add_secs(PENDING_JOIN_TTL_SECS)
            .ok_or(InviteError::TimestampOutOfRange)?;
        self.consumed_at = now;
        self.state = InviteState::Consumed {
            by: recipient,
            attempt,
            outcome: JoinOutcome::Pending,
        };
        Ok(ConsumeOutcome::Consumed)
    }

    /// Ghi kết cục cuối của lần thử đã tiêu hao lời mời, chỉ từ
    /// [`JoinOutcome::Pending`]. `recorder` tường minh: chủ space (phải
    /// đúng chủ) hoặc hệ thống. Kết cục đã ghi không ghi đè được.
    ///
    /// # Errors
    ///
    /// [`InviteError::NotOwner`] nếu `recorder` là chủ nhưng không phải chủ
    /// của lời mời; [`InviteError::NotConsumed`] nếu lời mời chưa bị tiêu
    /// hao; [`InviteError::OutcomeAlreadyRecorded`] nếu kết cục đã ghi hoặc
    /// đã tới hạn chờ; [`InviteError::NotYetValid`] nếu trước lúc tiêu hao;
    /// [`InviteError::InvalidJoinOutcome`] nếu ghi lại `Pending`.
    pub(crate) fn record_join_outcome(
        &mut self,
        recorder: JoinOutcomeRecorder,
        outcome: JoinOutcome,
        now: UnixSeconds,
    ) -> Result<(), InviteError> {
        if let JoinOutcomeRecorder::Owner(actor) = recorder
            && actor != self.owner_id
        {
            return Err(InviteError::NotOwner);
        }
        if matches!(
            outcome,
            JoinOutcome::Pending | JoinOutcome::Withdrawn | JoinOutcome::Expired
        ) {
            return Err(InviteError::InvalidJoinOutcome);
        }
        if self.consumed_at().is_some_and(|at| now < at) {
            return Err(InviteError::NotYetValid);
        }
        // state_at owns the half-open 72-hour deadline. Do not materialize
        // another outcome (including system failure) after virtual expiry.
        if !matches!(
            self.state_at(now),
            InviteState::Consumed {
                outcome: JoinOutcome::Pending,
                ..
            }
        ) {
            return if matches!(self.state, InviteState::Consumed { .. }) {
                Err(InviteError::OutcomeAlreadyRecorded)
            } else {
                Err(InviteError::NotConsumed)
            };
        }
        match &mut self.state {
            InviteState::Consumed {
                outcome: current @ JoinOutcome::Pending,
                ..
            } => {
                *current = outcome;
                Ok(())
            }
            InviteState::Consumed { .. } => Err(InviteError::OutcomeAlreadyRecorded),
            _ => Err(InviteError::NotConsumed),
        }
    }

    /// Terminalize the exact pending attempt by the candidate, only before
    /// its deadline. At the deadline the system expiry transition wins.
    /// # Errors
    /// Wrong candidate/attempt, not pending, clock rollback or expired.
    pub(crate) fn withdraw_pending(
        &mut self,
        candidate: AccountId,
        attempt: JoinAttemptId,
        now: UnixSeconds,
    ) -> Result<(), InviteError> {
        if self.consumed_at().is_none_or(|at| now < at) {
            return Err(InviteError::NotYetValid);
        }
        match self.state_at(now) {
            InviteState::Consumed {
                by,
                attempt: stored,
                outcome: JoinOutcome::Pending,
            } if by == candidate && stored == attempt => {
                self.state = InviteState::Consumed {
                    by,
                    attempt,
                    outcome: JoinOutcome::Withdrawn,
                };
                Ok(())
            }
            _ => Err(InviteError::OutcomeAlreadyRecorded),
        }
    }
    /// Observe the half-open deadline and persist the specific expired outcome.
    /// # Errors
    /// Not pending, or the database time has not reached the deadline.
    pub(crate) fn expire_pending(&mut self, now: UnixSeconds) -> Result<(), InviteError> {
        if let InviteState::Consumed {
            by,
            attempt,
            outcome: JoinOutcome::Pending,
        } = self.state
            && self
                .pending_deadline()
                .is_some_and(|deadline| now >= deadline)
        {
            self.state = InviteState::Consumed {
                by,
                attempt,
                outcome: JoinOutcome::Expired,
            };
            return Ok(());
        }
        Err(InviteError::InvalidJoinOutcome)
    }

    /// Chủ hủy lời mời còn hiệu lực (FR-05). Hủy không làm sống lại được;
    /// muốn mời tiếp chủ tạo lời mời mới.
    ///
    /// # Errors
    ///
    /// [`InviteError::NotOwner`] nếu `actor` không phải chủ của lời mời.
    pub fn cancel(
        &mut self,
        actor: AccountId,
        now: UnixSeconds,
    ) -> Result<CancelOutcome, InviteError> {
        if actor != self.owner_id {
            return Err(InviteError::NotOwner);
        }
        Ok(match self.state_at(now) {
            InviteState::Active => {
                self.state = InviteState::Cancelled;
                CancelOutcome::Cancelled
            }
            InviteState::Cancelled => CancelOutcome::AlreadyCancelled,
            InviteState::Consumed { .. } => CancelOutcome::AlreadyConsumed,
            InviteState::Superseded => CancelOutcome::AlreadySuperseded,
            InviteState::Expired => CancelOutcome::AlreadyExpired,
        })
    }

    /// Đánh dấu bị thay bởi lời mời mới. Chỉ lời mời đang còn hiệu lực mới
    /// chuyển sang `Superseded`; lời mời đã tiêu hao/hủy giữ nguyên trạng
    /// thái cuối của nó. Trả `true` nếu vừa bị thay.
    fn supersede(&mut self, now: UnixSeconds) -> bool {
        if self.is_active_at(now) {
            self.state = InviteState::Superseded;
            true
        } else {
            false
        }
    }
}

/// Lời mời bị ô từ chối khi [`SpaceInviteSlot::replace`]: trả lại nguyên
/// lời mời kèm lỗi, không nuốt mất và không đụng tới lời mời hiện tại.
#[derive(Debug, PartialEq, Eq)]
pub struct ReplaceError {
    pub error: InviteError,
    pub invite: Invite,
}

impl fmt::Display for ReplaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invite rejected by slot: {}", self.error)
    }
}

impl std::error::Error for ReplaceError {}

/// Ô lời mời của một space: bảo đảm mỗi space chỉ có một lời mời còn hiệu
/// lực tại một thời điểm (FR-05), ràng buộc cả space lẫn chủ. Tầng lưu trữ
/// phải thực thi cùng bất biến này bằng ràng buộc duy nhất/giao dịch/CAS;
/// struct này là quy tắc thuần để kiểm thử và để tầng gọi dùng chung một
/// cách hiểu. Không phơi `&mut` tới lời mời hiện tại: mọi thao tác đi qua
/// method của ô để kiểm tra actor/ngữ cảnh không bị bỏ qua.
///
/// Cố ý không `Clone` (bản sao của ô giữ lời mời đã bị thay sống song song
/// với lời mời mới):
///
/// ```compile_fail
/// use duovault_domain::invite::SpaceInviteSlot;
/// fn assert_clone<T: Clone>() {}
/// assert_clone::<SpaceInviteSlot>();
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct SpaceInviteSlot {
    space_id: SpaceId,
    owner_id: AccountId,
    current: Option<Invite>,
}

/// Phân loại audit riêng của chuyển chủ; không dùng loại reject thường.
/// Adapter G1 lưu effect cùng bản ghi invite terminal và commit chuyển chủ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnershipTransferInviteAuditKind {
    ActiveCancelledOnOwnershipTransfer,
    PendingRejectedOnOwnershipTransfer,
}

/// Kế hoạch terminal hóa ô; giữ mượn exclusive ô đến lúc commit.
/// Chỉ lifecycle composite gọi; drop không làm thay đổi ô.
pub(crate) struct PreparedInviteOwnerTransfer<'a> {
    slot: &'a mut SpaceInviteSlot,
    new_owner: AccountId,
    terminal: Option<InviteState>,
    audit: Option<OwnershipTransferInviteAuditKind>,
}

impl PreparedInviteOwnerTransfer<'_> {
    pub(crate) fn commit(self) -> (Option<Invite>, Option<OwnershipTransferInviteAuditKind>) {
        let mut terminal = self.slot.current.take();
        if let (Some(invite), Some(state)) = (&mut terminal, self.terminal) {
            invite.state = state;
        }
        self.slot.owner_id = self.new_owner;
        (terminal, self.audit)
    }
}

impl SpaceInviteSlot {
    /// Ô lời mời rỗng genesis đúng space/chủ, một phần bundle của kế
    /// hoạch [`crate::space_creation::plan_space_creation`]; tự thân
    /// không cấp quyền tạo space hay phát hành lời mời.
    #[must_use]
    pub const fn new(space_id: SpaceId, owner_id: AccountId) -> Self {
        Self {
            space_id,
            owner_id,
            current: None,
        }
    }

    /// Dựng lại ô từ bản ghi lưu trữ, kiểm bất biến của lời mời hiện tại
    /// (nếu có) và ràng buộc space/chủ của ô.
    ///
    /// Đã thu xuống `pub(crate)` cùng `Invite::rehydrate`: residual
    /// `pub` thứ 7 ngoài mẫu số inventory 49 hàm mang tên
    /// `rehydrate`/`from_storage` đã đóng khi kho dev phía app chuyển
    /// sang giữ trực tiếp aggregate này (mẫu số giữ nguyên 43/49, 6
    /// hàm `pub` trong mẫu số không đổi). `InviteRecord` (cả 6 field)
    /// cùng `Invite::to_record` nay cũng đã thu `pub(crate)` cùng cặp
    /// `rehydrate`/`from_record` vì không còn caller ngoài crate
    /// (ngoài mẫu số, 43/49 giữ nguyên); residual invite còn lại chỉ
    /// là đường phát hành tươi `pub`
    /// (`SpaceInviteSlot::new`/`issue_new`/`replace`,
    /// `Invite::issue`), không claim đóng mọi đường forge. Wiring
    /// persistence thật phải reintroduce rehydrate validation +
    /// poison, quyết lại visibility cả bộ bốn
    /// `InviteRecord`/`Invite::to_record`/`Invite::rehydrate`/
    /// `SpaceInviteSlot::from_record` trong phần riêng kèm
    /// CAS/unique/hash mã mời/rate limit — **BLOCK** mở lại `pub` chỉ
    /// để nối DB hay tiện fixture; re-widen phải nêu caller hợp lệ,
    /// gỡ/điều chỉnh tripwire cùng thay đổi, cross-review. Xem
    /// residual doc ở đầu module.
    ///
    /// # Errors
    ///
    /// [`InviteError::InvalidRecord`] nếu bản ghi vi phạm bất biến;
    /// [`InviteError::WrongSpace`]/[`InviteError::WrongOwner`] nếu lời mời
    /// không thuộc space/chủ của ô.
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn from_record(
        space_id: SpaceId,
        owner_id: AccountId,
        current: Option<InviteRecord>,
    ) -> Result<Self, InviteError> {
        let current = match current {
            Some(record) => {
                let invite = Invite::rehydrate(record)?;
                if invite.space_id != space_id {
                    return Err(InviteError::WrongSpace);
                }
                if invite.owner_id != owner_id {
                    return Err(InviteError::WrongOwner);
                }
                Some(invite)
            }
            None => None,
        };
        Ok(Self {
            space_id,
            owner_id,
            current,
        })
    }

    #[must_use]
    pub const fn space_id(&self) -> SpaceId {
        self.space_id
    }

    #[must_use]
    pub const fn owner_id(&self) -> AccountId {
        self.owner_id
    }

    #[must_use]
    pub const fn current(&self) -> Option<&Invite> {
        self.current.as_ref()
    }

    /// Validate exact old ownership and terminal state without mutation.
    pub(crate) fn prepare_owner_transfer(
        &mut self,
        space: SpaceId,
        old_owner: AccountId,
        new_owner: AccountId,
        now: UnixSeconds,
    ) -> Result<PreparedInviteOwnerTransfer<'_>, InviteError> {
        if self.space_id != space {
            return Err(InviteError::WrongSpace);
        }
        if self.owner_id != old_owner {
            return Err(InviteError::WrongOwner);
        }
        let (terminal, audit) = if let Some(invite) = &self.current {
            if invite.space_id != space {
                return Err(InviteError::WrongSpace);
            }
            if invite.owner_id != old_owner {
                return Err(InviteError::WrongOwner);
            }
            if invite.created_at > now {
                return Err(InviteError::NotYetValid);
            }
            match invite.state_at(now) {
                InviteState::Active => (
                    Some(InviteState::Cancelled),
                    Some(OwnershipTransferInviteAuditKind::ActiveCancelledOnOwnershipTransfer),
                ),
                InviteState::Consumed {
                    by,
                    attempt,
                    outcome: JoinOutcome::Pending,
                } => (
                    Some(InviteState::Consumed {
                        by,
                        attempt,
                        outcome: JoinOutcome::Rejected,
                    }),
                    Some(OwnershipTransferInviteAuditKind::PendingRejectedOnOwnershipTransfer),
                ),
                state => (Some(state), None),
            }
        } else {
            (None, None)
        };
        Ok(PreparedInviteOwnerTransfer {
            slot: self,
            new_owner,
            terminal,
            audit,
        })
    }

    /// Phát hành lời mời mới trực tiếp trong ô (đường ưu tiên: không có đối
    /// tượng lời mời ngoài ô để bị cài sai). Lời mời cũ còn hiệu lực bị thay;
    /// trả về ID của nó nếu vừa bị thay để tầng gọi ghi nhật ký và thu hồi
    /// mã/link cũ.
    ///
    /// Mọi kiểm tra diễn ra trước khi đụng tới lời mời hiện tại: khi bị từ
    /// chối, lời mời hiện tại giữ nguyên.
    ///
    /// # Errors
    ///
    /// [`InviteError::NotOwner`] nếu `actor` không phải chủ;
    /// [`InviteError::NotYetValid`] nếu `created_at` ở tương lai so với
    /// `now`; [`InviteError::DuplicateInviteId`] nếu `id` trùng lời mời
    /// hiện tại; [`InviteError::StaleInvite`] nếu `created_at` cũ hơn lời
    /// mời hiện tại; cộng các lỗi của [`Invite::issue`];
    /// [`InviteError::InviteNotActive`] nếu lời mời vừa dựng đã hết hiệu
    /// lực tại `now` (mốc hết hạn của nó không còn ở tương lai so với
    /// `now`).
    pub fn issue_new(
        &mut self,
        actor: AccountId,
        id: InviteId,
        created_at: UnixSeconds,
        deadline_mode: InviteDeadlineMode,
        context: SpaceJoinContext,
        now: UnixSeconds,
    ) -> Result<Option<InviteId>, InviteError> {
        if actor != self.owner_id {
            return Err(InviteError::NotOwner);
        }
        if created_at > now {
            return Err(InviteError::NotYetValid);
        }
        self.check_against_current(id, created_at)?;
        let invite = Invite::issue(
            id,
            self.space_id,
            self.owner_id,
            created_at,
            deadline_mode,
            context,
        )?;
        if invite.state_at(now) != InviteState::Active {
            return Err(InviteError::InviteNotActive);
        }
        Ok(self.install(invite, now))
    }

    /// Đặt một lời mời đã dựng sẵn vào ô. Chỉ nhận lời mời còn hiệu lực tại
    /// `now`, đúng space/chủ, `created_at <= now`, không cũ hơn và không
    /// trùng ID với lời mời hiện tại, và space còn mời được. Khi bị từ chối,
    /// lời mời hiện tại **không** bị thay và lời mời truyền vào được trả lại
    /// trong [`ReplaceError`], không bị nuốt.
    ///
    /// # Errors
    ///
    /// [`ReplaceError`] chứa lỗi cụ thể và lời mời bị trả lại.
    pub fn replace(
        &mut self,
        actor: AccountId,
        invite: Invite,
        context: SpaceJoinContext,
        now: UnixSeconds,
    ) -> Result<Option<InviteId>, ReplaceError> {
        let reject = |error: InviteError, invite: Invite| ReplaceError { error, invite };
        if actor != self.owner_id {
            return Err(reject(InviteError::NotOwner, invite));
        }
        if invite.space_id != self.space_id {
            return Err(reject(InviteError::WrongSpace, invite));
        }
        if invite.owner_id != self.owner_id {
            return Err(reject(InviteError::WrongOwner, invite));
        }
        if !context.is_invitable() {
            return Err(reject(InviteError::SpaceNotInvitable, invite));
        }
        if invite.created_at > now {
            return Err(reject(InviteError::NotYetValid, invite));
        }
        if invite.state_at(now) != InviteState::Active {
            return Err(reject(InviteError::InviteNotActive, invite));
        }
        if let Err(error) = self.check_against_current(invite.id, invite.created_at) {
            return Err(reject(error, invite));
        }
        Ok(self.install(invite, now))
    }

    /// Lời mời sắp đưa vào ô không được trùng định danh hay cũ hơn lời mời
    /// hiện tại. Dùng chung cho [`SpaceInviteSlot::issue_new`] và
    /// [`SpaceInviteSlot::replace`]; mỗi đường gọi nó tại đúng vị trí trong
    /// thứ tự kiểm tra lỗi của mình.
    fn check_against_current(
        &self,
        id: InviteId,
        created_at: UnixSeconds,
    ) -> Result<(), InviteError> {
        if let Some(current) = &self.current {
            if id == current.id {
                return Err(InviteError::DuplicateInviteId);
            }
            if created_at < current.created_at {
                return Err(InviteError::StaleInvite);
            }
        }
        Ok(())
    }

    /// Lời mời hiện tại để thao tác qua method của ô. Chỉ dùng nội bộ: ô
    /// không phơi `&mut` này ra ngoài (xem doc của [`SpaceInviteSlot`]).
    fn current_mut(&mut self) -> Result<&mut Invite, InviteError> {
        self.current.as_mut().ok_or(InviteError::NoCurrentInvite)
    }

    /// Cài lời mời mới đã qua mọi kiểm tra, thay lời mời cũ còn hiệu lực.
    fn install(&mut self, invite: Invite, now: UnixSeconds) -> Option<InviteId> {
        let superseded = self.current.as_mut().and_then(|old| {
            let id = old.id;
            old.supersede(now).then_some(id)
        });
        self.current = Some(invite);
        superseded
    }

    /// Tiêu hao lời mời hiện tại của ô; xem [`Invite::consume`].
    ///
    /// # Errors
    ///
    /// [`InviteError::NoCurrentInvite`] nếu ô trống; còn lại như
    /// [`Invite::consume`].
    pub fn consume_current(
        &mut self,
        recipient: AccountId,
        attempt: JoinAttemptId,
        eligibility: JoinEligibility,
        context: SpaceJoinContext,
        now: UnixSeconds,
    ) -> Result<ConsumeOutcome, InviteError> {
        self.current_mut()?
            .consume(recipient, attempt, eligibility, context, now)
    }

    /// Chủ hủy lời mời hiện tại của ô; xem [`Invite::cancel`].
    ///
    /// # Errors
    ///
    /// [`InviteError::NoCurrentInvite`] nếu ô trống;
    /// [`InviteError::NotOwner`] nếu `actor` không phải chủ.
    pub fn cancel_current(
        &mut self,
        actor: AccountId,
        now: UnixSeconds,
    ) -> Result<CancelOutcome, InviteError> {
        self.current_mut()?.cancel(actor, now)
    }

    /// Candidate withdraws the exact pending attempt before deadline.
    /// # Errors
    /// Missing/mismatched attempt or terminal/expired state.
    pub fn withdraw_current_pending(
        &mut self,
        candidate: AccountId,
        attempt: JoinAttemptId,
        now: UnixSeconds,
    ) -> Result<(), InviteError> {
        self.current_mut()?
            .withdraw_pending(candidate, attempt, now)
    }

    /// System observes the actual pending deadline.
    /// # Errors
    /// Missing or not-yet-expired pending attempt.
    pub fn expire_current_pending(&mut self, now: UnixSeconds) -> Result<(), InviteError> {
        self.current_mut()?.expire_pending(now)
    }

    /// Ghi kết cục tham gia cho lời mời hiện tại của ô; xem
    /// `Invite::record_join_outcome`.
    ///
    /// # Errors
    ///
    /// [`InviteError::NoCurrentInvite`] nếu ô trống; còn lại như
    /// `Invite::record_join_outcome`.
    pub fn record_current_join_outcome(
        &mut self,
        recorder: JoinOutcomeRecorder,
        outcome: JoinOutcome,
        now: UnixSeconds,
    ) -> Result<(), InviteError> {
        self.current_mut()?
            .record_join_outcome(recorder, outcome, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: UnixSeconds = UnixSeconds::new(1_700_000_000);

    fn at(offset_secs: i64) -> UnixSeconds {
        UnixSeconds::new(T0.get() + offset_secs)
    }

    fn draft() -> SpaceJoinContext {
        SpaceJoinContext {
            status: SpaceStatus::DraftOrInvited,
            participant_count: 1,
        }
    }

    fn issue_at(space_id: SpaceId, owner: AccountId, created_at: UnixSeconds) -> Invite {
        Invite::issue(
            InviteId::new(),
            space_id,
            owner,
            created_at,
            InviteDeadlineMode::FromJoin,
            draft(),
        )
        .unwrap()
    }

    fn make_invite() -> (Invite, AccountId) {
        let owner = AccountId::new();
        (issue_at(SpaceId::new(), owner, T0), owner)
    }

    fn consume(
        invite: &mut Invite,
        recipient: AccountId,
        now: UnixSeconds,
    ) -> Result<ConsumeOutcome, InviteError> {
        invite.consume(
            recipient,
            JoinAttemptId::new(),
            JoinEligibility::Eligible,
            draft(),
            now,
        )
    }

    #[test]
    fn expires_exactly_72_hours_after_issue() {
        let (mut invite, _owner) = make_invite();
        assert_eq!(invite.expires_at(), at(INVITE_TTL_SECS));
        assert_eq!(
            invite.state_at(at(INVITE_TTL_SECS - 1)),
            InviteState::Active
        );
        assert_eq!(invite.remaining_secs(at(0)), Some(INVITE_TTL_SECS));
        assert_eq!(invite.remaining_secs(at(INVITE_TTL_SECS - 1)), Some(1));
        // Đúng mốc 72 giờ đã hết hiệu lực (AC-63: quá 72 giờ bị từ chối).
        assert_eq!(invite.state_at(at(INVITE_TTL_SECS)), InviteState::Expired);
        assert_eq!(invite.remaining_secs(at(INVITE_TTL_SECS)), None);
        let recipient = AccountId::new();
        assert_eq!(
            consume(&mut invite, recipient, at(INVITE_TTL_SECS)),
            Err(InviteError::Expired)
        );
        assert_eq!(
            consume(&mut invite, recipient, at(INVITE_TTL_SECS + 1)),
            Err(InviteError::Expired)
        );
    }

    #[test]
    fn space_deadline_shortens_invite_when_counting_from_creation() {
        // Space hết hạn sau 24 giờ: lời mời hết hiệu lực theo space, không
        // chờ đủ 72 giờ (FR-05, AC-22).
        let owner = AccountId::new();
        let invite = Invite::issue(
            InviteId::new(),
            SpaceId::new(),
            owner,
            T0,
            InviteDeadlineMode::FromCreation {
                space_deadline: at(24 * 60 * 60),
            },
            draft(),
        )
        .unwrap();
        assert_eq!(invite.expires_at(), at(24 * 60 * 60));
        assert_eq!(invite.state_at(at(24 * 60 * 60 - 1)), InviteState::Active);
        assert_eq!(invite.state_at(at(24 * 60 * 60)), InviteState::Expired);

        // Space còn hạn dài hơn 72 giờ: mốc 72 giờ vẫn là mốc hết hạn.
        let invite = Invite::issue(
            InviteId::new(),
            SpaceId::new(),
            owner,
            T0,
            InviteDeadlineMode::FromCreation {
                space_deadline: at(30 * 24 * 60 * 60),
            },
            draft(),
        )
        .unwrap();
        assert_eq!(invite.expires_at(), at(INVITE_TTL_SECS));
    }

    #[test]
    fn issuing_for_expired_space_is_rejected() {
        let owner = AccountId::new();
        for deadline in [at(0), at(-1)] {
            assert_eq!(
                Invite::issue(
                    InviteId::new(),
                    SpaceId::new(),
                    owner,
                    T0,
                    InviteDeadlineMode::FromCreation {
                        space_deadline: deadline
                    },
                    draft(),
                ),
                Err(InviteError::SpaceAlreadyExpired)
            );
        }
    }

    #[test]
    fn issuing_near_timestamp_limit_is_rejected_not_wrapped() {
        assert_eq!(
            Invite::issue(
                InviteId::new(),
                SpaceId::new(),
                AccountId::new(),
                UnixSeconds::new(i64::MAX - 60),
                InviteDeadlineMode::FromJoin,
                draft(),
            ),
            Err(InviteError::TimestampOutOfRange)
        );
    }

    #[test]
    fn issue_and_consume_require_invitable_space() {
        let owner = AccountId::new();
        // Đã đủ hai người, trạng thái khác DraftOrInvited, hoặc số người
        // không nhất quán (0) đều không phát hành/tiêu hao được.
        for context in [
            SpaceJoinContext {
                status: SpaceStatus::DraftOrInvited,
                participant_count: 2,
            },
            SpaceJoinContext {
                status: SpaceStatus::DraftOrInvited,
                participant_count: 0,
            },
            SpaceJoinContext {
                status: SpaceStatus::Active,
                participant_count: 1,
            },
            SpaceJoinContext {
                status: SpaceStatus::RecoveryHold,
                participant_count: 1,
            },
            SpaceJoinContext {
                status: SpaceStatus::Deleted,
                participant_count: 1,
            },
        ] {
            assert_eq!(
                Invite::issue(
                    InviteId::new(),
                    SpaceId::new(),
                    owner,
                    T0,
                    InviteDeadlineMode::FromJoin,
                    context,
                ),
                Err(InviteError::SpaceNotInvitable),
                "{context:?}"
            );
            let (mut invite, _owner) = make_invite();
            assert_eq!(
                invite.consume(
                    AccountId::new(),
                    JoinAttemptId::new(),
                    JoinEligibility::Eligible,
                    context,
                    at(60),
                ),
                Err(InviteError::SpaceNotInvitable),
                "{context:?}"
            );
            assert_eq!(invite.state_at(at(60)), InviteState::Active);
        }
    }

    #[test]
    fn consume_is_single_use_and_idempotent_for_same_account_and_attempt() {
        let (mut invite, _owner) = make_invite();
        let recipient = AccountId::new();
        let other = AccountId::new();
        let attempt = JoinAttemptId::new();
        assert_eq!(
            invite.consume(
                recipient,
                attempt,
                JoinEligibility::Eligible,
                draft(),
                at(60)
            ),
            Ok(ConsumeOutcome::Consumed)
        );
        assert_eq!(
            invite.state_at(at(120)),
            InviteState::Consumed {
                by: recipient,
                attempt,
                outcome: JoinOutcome::Pending
            }
        );
        // Thử lại cùng tài khoản + cùng attempt: trả kết cục hiện tại, kể cả
        // sau mốc hết hạn và khi space đã đủ hai người.
        let full = SpaceJoinContext {
            status: SpaceStatus::Active,
            participant_count: 2,
        };
        assert_eq!(
            invite.consume(recipient, attempt, JoinEligibility::Eligible, full, at(120)),
            Ok(ConsumeOutcome::Retry {
                outcome: JoinOutcome::Pending
            })
        );
        assert_eq!(
            invite.consume(
                recipient,
                attempt,
                JoinEligibility::Eligible,
                full,
                at(INVITE_TTL_SECS + 3600),
            ),
            Ok(ConsumeOutcome::Retry {
                outcome: JoinOutcome::Expired
            })
        );
        // Cùng tài khoản nhưng attempt khác, hoặc tài khoản khác: dùng lần
        // thứ hai, bị từ chối (AC-63).
        assert_eq!(
            invite.consume(
                recipient,
                JoinAttemptId::new(),
                JoinEligibility::Eligible,
                draft(),
                at(120),
            ),
            Err(InviteError::AlreadyUsed)
        );
        assert_eq!(
            consume(&mut invite, other, at(120)),
            Err(InviteError::AlreadyUsed)
        );
    }

    #[test]
    fn pending_terminal_outcome_cannot_resurrect_at_half_open_deadline() {
        for outcome in [
            JoinOutcome::Accepted,
            JoinOutcome::Rejected,
            JoinOutcome::VerificationFailed,
        ] {
            let (mut invite, owner) = make_invite();
            invite
                .consume(
                    AccountId::new(),
                    JoinAttemptId::new(),
                    JoinEligibility::Eligible,
                    draft(),
                    at(60),
                )
                .unwrap();
            let deadline = at(60 + PENDING_JOIN_TTL_SECS);
            assert!(matches!(
                invite.state_at(deadline),
                InviteState::Consumed {
                    outcome: JoinOutcome::Expired,
                    ..
                }
            ));
            assert_eq!(
                invite.record_join_outcome(JoinOutcomeRecorder::Owner(owner), outcome, deadline),
                Err(InviteError::OutcomeAlreadyRecorded)
            );
            assert_eq!(
                invite.record_join_outcome(
                    JoinOutcomeRecorder::Owner(owner),
                    outcome,
                    UnixSeconds::new(deadline.get() + 1)
                ),
                Err(InviteError::OutcomeAlreadyRecorded)
            );
            assert_eq!(
                invite.record_join_outcome(JoinOutcomeRecorder::Owner(owner), outcome, at(59)),
                Err(InviteError::NotYetValid)
            );
            assert!(matches!(
                invite.state_at(UnixSeconds::new(deadline.get() - 1)),
                InviteState::Consumed {
                    outcome: JoinOutcome::Pending,
                    ..
                }
            ));
            invite
                .record_join_outcome(
                    JoinOutcomeRecorder::Owner(owner),
                    outcome,
                    UnixSeconds::new(deadline.get() - 1),
                )
                .unwrap();
            assert!(
                matches!(invite.state_at(deadline),InviteState::Consumed{outcome:recorded,..} if recorded==outcome)
            );
        }
    }

    #[test]
    fn join_outcome_recorded_once_from_pending_by_owner_or_system() {
        let (mut invite, owner) = make_invite();
        // Chưa tiêu hao thì không ghi kết cục được.
        assert_eq!(
            invite.record_join_outcome(
                JoinOutcomeRecorder::Owner(owner),
                JoinOutcome::Accepted,
                at(60)
            ),
            Err(InviteError::NotConsumed)
        );
        let recipient = AccountId::new();
        let attempt = JoinAttemptId::new();
        invite
            .consume(
                recipient,
                attempt,
                JoinEligibility::Eligible,
                draft(),
                at(60),
            )
            .unwrap();
        // Ghi lại Pending và người không phải chủ đều bị từ chối.
        assert_eq!(
            invite.record_join_outcome(JoinOutcomeRecorder::System, JoinOutcome::Pending, at(60)),
            Err(InviteError::InvalidJoinOutcome)
        );
        assert_eq!(
            invite.record_join_outcome(
                JoinOutcomeRecorder::Owner(AccountId::new()),
                JoinOutcome::Rejected,
                at(60)
            ),
            Err(InviteError::NotOwner)
        );
        invite
            .record_join_outcome(
                JoinOutcomeRecorder::Owner(owner),
                JoinOutcome::Rejected,
                at(60),
            )
            .unwrap();
        // Đã ghi thì không ghi đè; retry trả kết cục đã ghi (Ok không đồng
        // nghĩa còn là thành viên).
        assert_eq!(
            invite.record_join_outcome(JoinOutcomeRecorder::System, JoinOutcome::Accepted, at(60)),
            Err(InviteError::OutcomeAlreadyRecorded)
        );
        assert_eq!(
            invite.consume(
                recipient,
                attempt,
                JoinEligibility::Eligible,
                draft(),
                at(120)
            ),
            Ok(ConsumeOutcome::Retry {
                outcome: JoinOutcome::Rejected
            })
        );

        // Hệ thống ghi VerificationFailed.
        let (mut invite, _owner) = make_invite();
        invite
            .consume(
                AccountId::new(),
                JoinAttemptId::new(),
                JoinEligibility::Eligible,
                draft(),
                at(60),
            )
            .unwrap();
        invite
            .record_join_outcome(
                JoinOutcomeRecorder::System,
                JoinOutcome::VerificationFailed,
                at(60),
            )
            .unwrap();
    }

    #[test]
    fn join_limit_rejection_does_not_consume_invite() {
        // AC-24: người miễn phí đã tham gia đủ 3 space được báo trước khi
        // chấp nhận; lời mời không bị tiêu hao và còn dùng được sau khi họ
        // rời space khác hoặc nâng cấp.
        let (mut invite, _owner) = make_invite();
        let recipient = AccountId::new();
        assert_eq!(
            invite.consume(
                recipient,
                JoinAttemptId::new(),
                JoinEligibility::JoinLimitReached,
                draft(),
                at(60),
            ),
            Err(InviteError::JoinLimitReached)
        );
        assert_eq!(invite.state_at(at(60)), InviteState::Active);
        assert_eq!(
            consume(&mut invite, recipient, at(3600)),
            Ok(ConsumeOutcome::Consumed)
        );
    }

    #[test]
    fn expired_invite_reports_expired_even_when_join_limit_reached() {
        let (mut invite, _owner) = make_invite();
        assert_eq!(
            invite.consume(
                AccountId::new(),
                JoinAttemptId::new(),
                JoinEligibility::JoinLimitReached,
                draft(),
                at(INVITE_TTL_SECS),
            ),
            Err(InviteError::Expired)
        );
    }

    #[test]
    fn owner_cannot_consume_own_invite() {
        let (mut invite, owner) = make_invite();
        assert_eq!(
            consume(&mut invite, owner, at(60)),
            Err(InviteError::OwnerCannotJoin)
        );
        assert_eq!(invite.state_at(at(60)), InviteState::Active);
    }

    #[test]
    fn invite_not_usable_before_created_at() {
        // Lời mời chưa tới thời điểm tạo (đồng hồ lệch, bản ghi tương lai,
        // đối tượng cũ) không được tiêu hao và thời gian còn lại không vượt
        // 72 giờ.
        let (mut invite, _owner) = make_invite();
        assert_eq!(invite.remaining_secs(at(-3600)), None);
        assert_eq!(
            consume(&mut invite, AccountId::new(), at(-1)),
            Err(InviteError::NotYetValid)
        );
        assert_eq!(invite.state_at(at(0)), InviteState::Active);
    }

    #[test]
    fn cancel_requires_owner_and_is_terminal_and_idempotent() {
        let (mut invite, owner) = make_invite();
        assert_eq!(
            invite.cancel(AccountId::new(), at(60)),
            Err(InviteError::NotOwner)
        );
        assert_eq!(invite.state_at(at(60)), InviteState::Active);
        assert_eq!(invite.cancel(owner, at(60)), Ok(CancelOutcome::Cancelled));
        assert_eq!(
            invite.cancel(owner, at(120)),
            Ok(CancelOutcome::AlreadyCancelled)
        );
        assert_eq!(
            consume(&mut invite, AccountId::new(), at(120)),
            Err(InviteError::Cancelled)
        );
        assert_eq!(invite.remaining_secs(at(120)), None);
    }

    #[test]
    fn cancel_after_consume_or_expiry_changes_nothing() {
        let (mut invite, owner) = make_invite();
        let recipient = AccountId::new();
        let attempt = JoinAttemptId::new();
        invite
            .consume(
                recipient,
                attempt,
                JoinEligibility::Eligible,
                draft(),
                at(60),
            )
            .unwrap();
        assert_eq!(
            invite.cancel(owner, at(120)),
            Ok(CancelOutcome::AlreadyConsumed)
        );
        assert_eq!(
            invite.state_at(at(120)),
            InviteState::Consumed {
                by: recipient,
                attempt,
                outcome: JoinOutcome::Pending
            }
        );

        let (mut invite, owner) = make_invite();
        assert_eq!(
            invite.cancel(owner, at(INVITE_TTL_SECS)),
            Ok(CancelOutcome::AlreadyExpired)
        );
        assert_eq!(invite.state_at(at(INVITE_TTL_SECS)), InviteState::Expired);
    }

    #[test]
    fn pending_clock_and_distinct_terminal_reasons() {
        let (mut invite, owner) = make_invite();
        let candidate = AccountId::new();
        let attempt = JoinAttemptId::new();
        let consumed = at(300);
        assert_eq!(
            invite.consume(
                candidate,
                attempt,
                JoinEligibility::Eligible,
                draft(),
                consumed
            ),
            Ok(ConsumeOutcome::Consumed)
        );
        let deadline = at(300 + PENDING_JOIN_TTL_SECS);
        assert_eq!(invite.pending_deadline(), Some(deadline));
        assert_eq!(
            invite.state_at(at(300 + PENDING_JOIN_TTL_SECS - 1)),
            InviteState::Consumed {
                by: candidate,
                attempt,
                outcome: JoinOutcome::Pending
            }
        );
        assert_eq!(
            invite.expire_pending(at(300 + PENDING_JOIN_TTL_SECS - 1)),
            Err(InviteError::InvalidJoinOutcome)
        );
        assert_eq!(
            invite.withdraw_pending(AccountId::new(), attempt, at(301)),
            Err(InviteError::OutcomeAlreadyRecorded)
        );
        assert_eq!(
            invite.state_at(deadline),
            InviteState::Consumed {
                by: candidate,
                attempt,
                outcome: JoinOutcome::Expired
            }
        );
        assert_eq!(
            invite.withdraw_pending(candidate, attempt, deadline),
            Err(InviteError::OutcomeAlreadyRecorded)
        );
        invite.expire_pending(deadline).unwrap();
        assert_eq!(
            invite.state_at(consumed),
            InviteState::Consumed {
                by: candidate,
                attempt,
                outcome: JoinOutcome::Expired
            }
        );
        assert_eq!(
            invite.consume(
                candidate,
                attempt,
                JoinEligibility::Eligible,
                draft(),
                deadline
            ),
            Ok(ConsumeOutcome::Retry {
                outcome: JoinOutcome::Expired
            })
        );
        assert_eq!(
            invite.record_join_outcome(
                JoinOutcomeRecorder::Owner(owner),
                JoinOutcome::Accepted,
                deadline
            ),
            Err(InviteError::OutcomeAlreadyRecorded)
        );
        let (mut invite, _) = make_invite();
        invite
            .consume(
                candidate,
                attempt,
                JoinEligibility::Eligible,
                draft(),
                consumed,
            )
            .unwrap();
        invite
            .withdraw_pending(candidate, attempt, at(301))
            .unwrap();
        assert_eq!(
            invite.state_at(deadline),
            InviteState::Consumed {
                by: candidate,
                attempt,
                outcome: JoinOutcome::Withdrawn
            }
        );
        assert_eq!(
            invite.consume(
                candidate,
                attempt,
                JoinEligibility::Eligible,
                draft(),
                at(302)
            ),
            Ok(ConsumeOutcome::Retry {
                outcome: JoinOutcome::Withdrawn
            })
        );
    }

    #[test]
    fn rehydrate_validates_invariants_for_every_state() {
        let owner = AccountId::new();
        let recipient = AccountId::new();
        let base = |state: InviteState| InviteRecord {
            id: InviteId::new(),
            space_id: SpaceId::new(),
            owner_id: owner,
            created_at: T0,
            expires_at: at(INVITE_TTL_SECS),
            consumed_at: matches!(state, InviteState::Consumed { .. }).then_some(T0),
            state,
        };
        // Mọi trạng thái hợp lệ đều dựng lại được, kể cả Expired lưu trữ.
        for state in [
            InviteState::Active,
            InviteState::Cancelled,
            InviteState::Superseded,
            InviteState::Expired,
            InviteState::Consumed {
                by: recipient,
                attempt: JoinAttemptId::new(),
                outcome: JoinOutcome::Accepted,
            },
        ] {
            let invite = Invite::rehydrate(base(state)).unwrap();
            assert_eq!(invite.state_at(T0), state);
        }
        // expires <= created và hiệu lực quá 72 giờ bị từ chối ở mọi trạng
        // thái, kể cả Expired lưu trữ.
        for state in [InviteState::Active, InviteState::Expired] {
            let mut record = base(state);
            record.expires_at = T0;
            assert_eq!(Invite::rehydrate(record), Err(InviteError::InvalidRecord));
            let mut record = base(state);
            record.expires_at = at(INVITE_TTL_SECS + 1);
            assert_eq!(Invite::rehydrate(record), Err(InviteError::InvalidRecord));
        }
        // Người tiêu hao là chủ: bản ghi hỏng.
        assert_eq!(
            Invite::rehydrate(base(InviteState::Consumed {
                by: owner,
                attempt: JoinAttemptId::new(),
                outcome: JoinOutcome::Pending,
            })),
            Err(InviteError::InvalidRecord)
        );
        // Round-trip qua bản ghi giữ nguyên lời mời.
        let (invite, _owner) = make_invite();
        assert_eq!(Invite::rehydrate(invite.to_record()).unwrap(), invite);
    }

    #[test]
    fn public_error_code_only_distinguishes_join_limit() {
        assert_eq!(
            InviteError::JoinLimitReached.public_code(),
            "invite.join_limit_reached"
        );
        for error in [
            InviteError::Expired,
            InviteError::AlreadyUsed,
            InviteError::Superseded,
            InviteError::Cancelled,
            InviteError::OwnerCannotJoin,
            InviteError::SpaceNotInvitable,
            InviteError::NotYetValid,
            InviteError::WrongSpace,
            InviteError::WrongOwner,
            InviteError::NotOwner,
            InviteError::NoCurrentInvite,
            InviteError::InvalidRecord,
        ] {
            assert_eq!(error.public_code(), "invite.invalid", "{error:?}");
        }
    }

    #[test]
    fn new_invite_supersedes_previous_active_one() {
        // Mỗi space một lời mời hiệu lực; lời mời cũ dùng sau đó bị từ chối
        // và chủ tạo lại được (FR-05, AC-63).
        let space_id = SpaceId::new();
        let owner = AccountId::new();
        let mut slot = SpaceInviteSlot::new(space_id, owner);
        assert_eq!(
            slot.issue_new(
                owner,
                InviteId::new(),
                T0,
                InviteDeadlineMode::FromJoin,
                draft(),
                T0
            ),
            Ok(None)
        );
        let first_id = slot.current().map(Invite::id).unwrap();

        assert_eq!(
            slot.issue_new(
                owner,
                InviteId::new(),
                at(3600),
                InviteDeadlineMode::FromJoin,
                draft(),
                at(3600)
            ),
            Ok(Some(first_id))
        );
        assert_ne!(slot.current().map(Invite::id), Some(first_id));

        // Lời mời mới dùng được bình thường qua ô.
        assert_eq!(
            slot.consume_current(
                AccountId::new(),
                JoinAttemptId::new(),
                JoinEligibility::Eligible,
                draft(),
                at(3700),
            ),
            Ok(ConsumeOutcome::Consumed)
        );
    }

    #[test]
    fn superseded_invite_cannot_be_used() {
        let space_id = SpaceId::new();
        let owner = AccountId::new();
        let mut old = issue_at(space_id, owner, T0);
        assert!(old.supersede(at(60)));
        assert_eq!(old.state_at(at(60)), InviteState::Superseded);
        assert_eq!(
            consume(&mut old, AccountId::new(), at(120)),
            Err(InviteError::Superseded)
        );
        assert_eq!(
            old.cancel(owner, at(120)),
            Ok(CancelOutcome::AlreadySuperseded)
        );
        // Thay lần nữa không đổi trạng thái cuối.
        assert!(!old.supersede(at(180)));
    }

    #[test]
    fn replacing_consumed_or_expired_invite_reports_no_supersede() {
        let space_id = SpaceId::new();
        let owner = AccountId::new();
        let mut slot = SpaceInviteSlot::new(space_id, owner);
        slot.issue_new(
            owner,
            InviteId::new(),
            T0,
            InviteDeadlineMode::FromJoin,
            draft(),
            T0,
        )
        .unwrap();
        slot.consume_current(
            AccountId::new(),
            JoinAttemptId::new(),
            JoinEligibility::Eligible,
            draft(),
            at(60),
        )
        .unwrap();
        // Xác minh thất bại/chủ từ chối sau khi tiêu hao: chủ tạo lời mời
        // mới, lời mời đã tiêu hao giữ nguyên trạng thái (FR-05).
        assert_eq!(
            slot.issue_new(
                owner,
                InviteId::new(),
                at(120),
                InviteDeadlineMode::FromJoin,
                draft(),
                at(120)
            ),
            Ok(None)
        );

        assert_eq!(
            slot.issue_new(
                owner,
                InviteId::new(),
                at(180 + INVITE_TTL_SECS),
                InviteDeadlineMode::FromJoin,
                draft(),
                at(180 + INVITE_TTL_SECS)
            ),
            Ok(None),
            "lời mời cũ đã hết hạn thì không tính là bị thay"
        );
    }

    #[test]
    fn slot_rejects_invite_of_another_space_and_returns_it() {
        let owner = AccountId::new();
        let mut slot = SpaceInviteSlot::new(SpaceId::new(), owner);
        let foreign = issue_at(SpaceId::new(), owner, T0);
        let foreign_id = foreign.id();
        let rejected = slot.replace(owner, foreign, draft(), T0).unwrap_err();
        assert_eq!(rejected.error, InviteError::WrongSpace);
        // Lời mời bị trả lại nguyên vẹn, không bị nuốt; ô vẫn trống.
        assert_eq!(rejected.invite.id(), foreign_id);
        assert!(slot.current().is_none());
    }

    #[test]
    fn replace_rejects_dead_invite_and_keeps_active_current() {
        // replace() nhận lời mời đã hủy: nó không được supersede lời mời
        // đang hiệu lực rồi cài một lời mời chết vào slot (DoS/đầu độc ô),
        // và lời mời chết được trả lại cho tầng gọi.
        let space_id = SpaceId::new();
        let owner = AccountId::new();
        let mut slot = SpaceInviteSlot::new(space_id, owner);
        slot.issue_new(
            owner,
            InviteId::new(),
            T0,
            InviteDeadlineMode::FromJoin,
            draft(),
            T0,
        )
        .unwrap();
        let active_id = slot.current().map(Invite::id).unwrap();

        let mut dead = issue_at(space_id, owner, at(60));
        dead.cancel(owner, at(60)).unwrap();
        let rejected = slot.replace(owner, dead, draft(), at(60)).unwrap_err();
        assert_eq!(rejected.error, InviteError::InviteNotActive);
        assert_eq!(slot.current().map(Invite::id), Some(active_id));
        assert_eq!(
            slot.current().map(|invite| invite.state_at(at(60))),
            Some(InviteState::Active)
        );
    }

    #[test]
    fn replace_rejects_duplicate_invite_id_and_stale_or_future_invite() {
        let space_id = SpaceId::new();
        let owner = AccountId::new();
        let mut slot = SpaceInviteSlot::new(space_id, owner);
        let invite_id = InviteId::new();
        slot.issue_new(
            owner,
            invite_id,
            at(60),
            InviteDeadlineMode::FromJoin,
            draft(),
            at(60),
        )
        .unwrap();

        // Trùng ID với lời mời vừa bị supersede làm sống lại cùng định danh.
        let duplicate = Invite::issue(
            invite_id,
            space_id,
            owner,
            at(120),
            InviteDeadlineMode::FromJoin,
            draft(),
        )
        .unwrap();
        let rejected = slot
            .replace(owner, duplicate, draft(), at(120))
            .unwrap_err();
        assert_eq!(rejected.error, InviteError::DuplicateInviteId);

        // Cũ hơn lời mời hiện tại.
        let stale = issue_at(space_id, owner, T0);
        let rejected = slot.replace(owner, stale, draft(), at(120)).unwrap_err();
        assert_eq!(rejected.error, InviteError::StaleInvite);

        // Tạo trong tương lai so với now.
        let future = issue_at(space_id, owner, at(3600));
        let rejected = slot.replace(owner, future, draft(), at(120)).unwrap_err();
        assert_eq!(rejected.error, InviteError::NotYetValid);

        // Lời mời hiện tại không hề bị đụng tới qua các lần từ chối.
        assert_eq!(slot.current().map(Invite::id), Some(invite_id));
        assert_eq!(
            slot.current().map(|invite| invite.state_at(at(120))),
            Some(InviteState::Active)
        );
    }

    #[test]
    fn slot_binds_owner_and_actor_must_be_owner() {
        // Slot ràng buộc cả owner: lời mời ghi owner là kẻ tấn công khiến
        // kiểm tra OwnerCannotJoin xét sai người; actor không phải chủ cũng
        // không phát hành/thay/hủy được.
        let space_id = SpaceId::new();
        let owner = AccountId::new();
        let attacker = AccountId::new();
        let mut slot = SpaceInviteSlot::new(space_id, owner);
        slot.issue_new(
            owner,
            InviteId::new(),
            T0,
            InviteDeadlineMode::FromJoin,
            draft(),
            T0,
        )
        .unwrap();
        let active_id = slot.current().map(Invite::id).unwrap();

        let forged = issue_at(space_id, attacker, at(60));
        let rejected = slot.replace(owner, forged, draft(), at(60)).unwrap_err();
        assert_eq!(rejected.error, InviteError::WrongOwner);

        let legit = issue_at(space_id, owner, at(60));
        let rejected = slot.replace(attacker, legit, draft(), at(60)).unwrap_err();
        assert_eq!(rejected.error, InviteError::NotOwner);

        assert_eq!(
            slot.issue_new(
                attacker,
                InviteId::new(),
                at(60),
                InviteDeadlineMode::FromJoin,
                draft(),
                at(60)
            ),
            Err(InviteError::NotOwner)
        );
        assert_eq!(
            slot.cancel_current(attacker, at(60)),
            Err(InviteError::NotOwner)
        );
        assert_eq!(slot.current().map(Invite::id), Some(active_id));
        assert_eq!(
            slot.current().map(|invite| invite.state_at(at(60))),
            Some(InviteState::Active)
        );
    }

    #[test]
    fn slot_from_record_validates_binding() {
        let space_id = SpaceId::new();
        let owner = AccountId::new();
        let invite = issue_at(space_id, owner, T0);
        let slot = SpaceInviteSlot::from_record(space_id, owner, Some(invite.to_record())).unwrap();
        assert_eq!(slot.current().map(Invite::id), Some(invite.id()));

        let foreign = issue_at(SpaceId::new(), owner, T0);
        assert_eq!(
            SpaceInviteSlot::from_record(space_id, owner, Some(foreign.to_record())),
            Err(InviteError::WrongSpace)
        );
        let wrong_owner = issue_at(space_id, AccountId::new(), T0);
        assert_eq!(
            SpaceInviteSlot::from_record(space_id, owner, Some(wrong_owner.to_record())),
            Err(InviteError::WrongOwner)
        );
        assert!(
            SpaceInviteSlot::from_record(space_id, owner, None)
                .unwrap()
                .current()
                .is_none()
        );
    }

    #[test]
    fn empty_slot_operations_fail_closed() {
        let owner = AccountId::new();
        let mut slot = SpaceInviteSlot::new(SpaceId::new(), owner);
        assert_eq!(
            slot.consume_current(
                AccountId::new(),
                JoinAttemptId::new(),
                JoinEligibility::Eligible,
                draft(),
                T0,
            ),
            Err(InviteError::NoCurrentInvite)
        );
        assert_eq!(
            slot.cancel_current(owner, T0),
            Err(InviteError::NoCurrentInvite)
        );
        assert_eq!(
            slot.record_current_join_outcome(
                JoinOutcomeRecorder::System,
                JoinOutcome::Accepted,
                at(60)
            ),
            Err(InviteError::NoCurrentInvite)
        );
    }

    #[test]
    fn contract_join_eligibility_must_be_recomputed_inside_the_transaction() {
        // AC-24: gói miễn phí tham gia tối đa 3 space. Eligibility là ảnh
        // chụp do tầng gọi tính; domain thuần không tự nguyên tử được. Hợp
        // đồng phía tầng gọi: đếm lại + tiêu hao trong cùng giao dịch/CAS,
        // nên lần tham gia thứ hai xét trên số đã cập nhật (joined=3) bị
        // chặn và lời mời thứ hai không bị tiêu hao.
        let recipient = AccountId::new();
        let (mut first, _owner_a) = make_invite();
        let (mut second, _owner_b) = make_invite();
        let eligibility = crate::quota::join_eligibility(2, crate::quota::FREE_MAX_JOINED_SPACES);
        assert_eq!(
            first.consume(
                recipient,
                JoinAttemptId::new(),
                eligibility,
                draft(),
                at(60)
            ),
            Ok(ConsumeOutcome::Consumed)
        );
        // Sau lần đầu, giao dịch thứ hai phải thấy joined=3.
        let recomputed = crate::quota::join_eligibility(3, crate::quota::FREE_MAX_JOINED_SPACES);
        assert_eq!(
            second.consume(recipient, JoinAttemptId::new(), recomputed, draft(), at(60)),
            Err(InviteError::JoinLimitReached)
        );
        assert_eq!(second.state_at(at(60)), InviteState::Active);
    }

    #[test]
    fn qa_join_limit_never_masks_other_rejections() {
        // AC-24/AC-63: chỉ lỗi hạn mức được phân biệt ra ngoài, nên mọi lý
        // do từ chối khác phải thắng JoinLimitReached; nếu không, người đã
        // đủ 3 space dò được lời mời hủy/hết hạn/đã dùng còn "sống" hay
        // không qua mã lỗi công khai.
        let recipient = AccountId::new();
        let attempt = || JoinAttemptId::new();
        let limit = JoinEligibility::JoinLimitReached;

        // Đã hủy.
        let (mut invite, owner) = make_invite();
        invite.cancel(owner, at(10)).unwrap();
        assert_eq!(
            invite.consume(recipient, attempt(), limit, draft(), at(60)),
            Err(InviteError::Cancelled)
        );
        // Đã bị thay.
        let (mut invite, _owner) = make_invite();
        assert!(invite.supersede(at(10)));
        assert_eq!(
            invite.consume(recipient, attempt(), limit, draft(), at(60)),
            Err(InviteError::Superseded)
        );
        // Đã tiêu hao bởi người khác.
        let (mut invite, _owner) = make_invite();
        consume(&mut invite, AccountId::new(), at(10)).unwrap();
        assert_eq!(
            invite.consume(recipient, attempt(), limit, draft(), at(60)),
            Err(InviteError::AlreadyUsed)
        );
        // Chủ tự dùng, chưa tới created_at, space không mời được.
        let (mut invite, owner) = make_invite();
        assert_eq!(
            invite.consume(owner, attempt(), limit, draft(), at(60)),
            Err(InviteError::OwnerCannotJoin)
        );
        assert_eq!(
            invite.consume(recipient, attempt(), limit, draft(), at(-1)),
            Err(InviteError::NotYetValid)
        );
        let full = SpaceJoinContext {
            status: SpaceStatus::Active,
            participant_count: 2,
        };
        assert_eq!(
            invite.consume(recipient, attempt(), limit, full, at(60)),
            Err(InviteError::SpaceNotInvitable)
        );
        // Không lần nào ở trên tiêu hao lời mời.
        assert_eq!(invite.state_at(at(60)), InviteState::Active);
    }

    #[test]
    fn qa_retry_needs_same_account_and_attempt_and_returns_final_outcome() {
        // AttemptId không phải chứng thư: tài khoản khác cầm cùng attempt
        // vẫn là dùng lần thứ hai.
        let (mut invite, owner) = make_invite();
        let recipient = AccountId::new();
        let attempt = JoinAttemptId::new();
        invite
            .consume(
                recipient,
                attempt,
                JoinEligibility::Eligible,
                draft(),
                at(60),
            )
            .unwrap();
        assert_eq!(
            invite.consume(
                AccountId::new(),
                attempt,
                JoinEligibility::Eligible,
                draft(),
                at(120)
            ),
            Err(InviteError::AlreadyUsed)
        );
        // Retry idempotent kể cả khi eligibility nay đã chạm hạn mức, và
        // trả kết cục cuối Accepted.
        invite
            .record_join_outcome(
                JoinOutcomeRecorder::Owner(owner),
                JoinOutcome::Accepted,
                at(60),
            )
            .unwrap();
        assert_eq!(
            invite.consume(
                recipient,
                attempt,
                JoinEligibility::JoinLimitReached,
                draft(),
                at(180)
            ),
            Ok(ConsumeOutcome::Retry {
                outcome: JoinOutcome::Accepted
            })
        );

        // VerificationFailed cũng là kết cục cuối cho retry.
        let (mut invite, _owner) = make_invite();
        let recipient = AccountId::new();
        let attempt = JoinAttemptId::new();
        invite
            .consume(
                recipient,
                attempt,
                JoinEligibility::Eligible,
                draft(),
                at(60),
            )
            .unwrap();
        invite
            .record_join_outcome(
                JoinOutcomeRecorder::System,
                JoinOutcome::VerificationFailed,
                at(60),
            )
            .unwrap();
        assert_eq!(
            invite.consume(
                recipient,
                attempt,
                JoinEligibility::Eligible,
                draft(),
                at(120)
            ),
            Ok(ConsumeOutcome::Retry {
                outcome: JoinOutcome::VerificationFailed
            })
        );
        assert_eq!(invite.remaining_secs(at(120)), None);
    }

    #[test]
    fn qa_invitable_context_is_exactly_draft_with_one_person() {
        for status in [
            SpaceStatus::DraftOrInvited,
            SpaceStatus::Active,
            SpaceStatus::Locked(crate::status::LockReason::SecurityEvent),
            SpaceStatus::Locked(crate::status::LockReason::CloudQuotaOrPolicy),
            SpaceStatus::DeletePendingLocal,
            SpaceStatus::DeletePendingProvider,
            SpaceStatus::TransferPending,
            SpaceStatus::RecoveryHold,
            SpaceStatus::Deleted,
        ] {
            for count in [0, 1, 2, 3, u32::MAX] {
                let context = SpaceJoinContext {
                    status,
                    participant_count: count,
                };
                assert_eq!(
                    context.is_invitable(),
                    status == SpaceStatus::DraftOrInvited && count == 1,
                    "{context:?}"
                );
            }
        }
    }

    #[test]
    fn qa_space_deadline_exact_boundaries() {
        let owner = AccountId::new();
        // Deadline đúng 72 giờ và quá 72 giờ: mốc 72 giờ thắng.
        for deadline in [at(INVITE_TTL_SECS), at(INVITE_TTL_SECS + 1)] {
            let invite = Invite::issue(
                InviteId::new(),
                SpaceId::new(),
                owner,
                T0,
                InviteDeadlineMode::FromCreation {
                    space_deadline: deadline,
                },
                draft(),
            )
            .unwrap();
            assert_eq!(invite.expires_at(), at(INVITE_TTL_SECS));
        }
        // Space còn đúng 1 giây: lời mời sống đúng 1 giây đó.
        let mut invite = Invite::issue(
            InviteId::new(),
            SpaceId::new(),
            owner,
            T0,
            InviteDeadlineMode::FromCreation {
                space_deadline: at(1),
            },
            draft(),
        )
        .unwrap();
        assert_eq!(invite.remaining_secs(T0), Some(1));
        assert_eq!(
            consume(&mut invite, AccountId::new(), at(1)),
            Err(InviteError::Expired)
        );
        assert_eq!(
            consume(&mut invite, AccountId::new(), T0),
            Ok(ConsumeOutcome::Consumed)
        );
    }

    #[test]
    fn qa_replace_success_and_dead_or_wrong_context_rejections_keep_current() {
        let space_id = SpaceId::new();
        let owner = AccountId::new();
        // Replace vào ô trống thành công, không có gì bị thay.
        let mut slot = SpaceInviteSlot::new(space_id, owner);
        let first = issue_at(space_id, owner, T0);
        let first_id = first.id();
        assert_eq!(slot.replace(owner, first, draft(), T0), Ok(None));
        // Replace lời mời đang hiệu lực: trả ID cũ, lời mời mới dùng được.
        let second = issue_at(space_id, owner, at(60));
        let second_id = second.id();
        assert_eq!(
            slot.replace(owner, second, draft(), at(60)),
            Ok(Some(first_id))
        );
        assert_eq!(slot.current().map(Invite::id), Some(second_id));

        // Mọi trạng thái chết (tiêu hao/bị thay/hết hạn theo thời gian) và
        // ngữ cảnh không mời được đều bị từ chối, ô giữ nguyên lời mời sống.
        let mut consumed = issue_at(space_id, owner, at(120));
        consume(&mut consumed, AccountId::new(), at(120)).unwrap();
        let mut superseded = issue_at(space_id, owner, at(120));
        assert!(superseded.supersede(at(120)));
        let expired = issue_at(space_id, owner, at(120));
        for (dead, now) in [
            (consumed, at(180)),
            (superseded, at(180)),
            (expired, at(120 + INVITE_TTL_SECS)),
        ] {
            let rejected = slot.replace(owner, dead, draft(), now).unwrap_err();
            assert_eq!(rejected.error, InviteError::InviteNotActive);
            assert_eq!(slot.current().map(Invite::id), Some(second_id));
        }
        for context in [
            SpaceJoinContext {
                status: SpaceStatus::Active,
                participant_count: 2,
            },
            SpaceJoinContext {
                status: SpaceStatus::DraftOrInvited,
                participant_count: 0,
            },
            SpaceJoinContext {
                status: SpaceStatus::DraftOrInvited,
                participant_count: 3,
            },
        ] {
            let candidate = issue_at(space_id, owner, at(180));
            let candidate_id = candidate.id();
            let rejected = slot
                .replace(owner, candidate, context, at(180))
                .unwrap_err();
            assert_eq!(rejected.error, InviteError::SpaceNotInvitable);
            assert_eq!(rejected.invite.id(), candidate_id);
            assert_eq!(slot.current().map(Invite::id), Some(second_id));
        }
        assert_eq!(
            slot.current().map(|invite| invite.state_at(at(180))),
            Some(InviteState::Active)
        );
    }

    #[test]
    fn qa_issue_new_failures_keep_current_and_same_timestamp_supersedes() {
        let space_id = SpaceId::new();
        let owner = AccountId::new();
        let mut slot = SpaceInviteSlot::new(space_id, owner);
        let current_id = InviteId::new();
        slot.issue_new(
            owner,
            current_id,
            at(60),
            InviteDeadlineMode::FromJoin,
            draft(),
            at(60),
        )
        .unwrap();
        let full = SpaceJoinContext {
            status: SpaceStatus::Active,
            participant_count: 2,
        };
        // Tương lai, trùng ID, cũ hơn, space không mời được, space đã hết
        // hạn: tất cả bị từ chối và lời mời hiện tại còn nguyên.
        assert_eq!(
            slot.issue_new(
                owner,
                InviteId::new(),
                at(3600),
                InviteDeadlineMode::FromJoin,
                draft(),
                at(120)
            ),
            Err(InviteError::NotYetValid)
        );
        assert_eq!(
            slot.issue_new(
                owner,
                current_id,
                at(120),
                InviteDeadlineMode::FromJoin,
                draft(),
                at(120)
            ),
            Err(InviteError::DuplicateInviteId)
        );
        assert_eq!(
            slot.issue_new(
                owner,
                InviteId::new(),
                T0,
                InviteDeadlineMode::FromJoin,
                draft(),
                at(120)
            ),
            Err(InviteError::StaleInvite)
        );
        assert_eq!(
            slot.issue_new(
                owner,
                InviteId::new(),
                at(120),
                InviteDeadlineMode::FromJoin,
                full,
                at(120)
            ),
            Err(InviteError::SpaceNotInvitable)
        );
        assert_eq!(
            slot.issue_new(
                owner,
                InviteId::new(),
                at(120),
                InviteDeadlineMode::FromCreation {
                    space_deadline: at(120)
                },
                draft(),
                at(120)
            ),
            Err(InviteError::SpaceAlreadyExpired)
        );
        assert_eq!(slot.current().map(Invite::id), Some(current_id));
        assert_eq!(
            slot.current().map(|invite| invite.state_at(at(120))),
            Some(InviteState::Active)
        );
        // Cùng mốc created_at với lời mời hiện tại không phải stale: thay
        // được và báo ID bị thay.
        assert_eq!(
            slot.issue_new(
                owner,
                InviteId::new(),
                at(60),
                InviteDeadlineMode::FromJoin,
                draft(),
                at(120)
            ),
            Ok(Some(current_id))
        );
    }

    #[test]
    fn issue_new_rejects_expired_invite_and_keeps_active_current() {
        // Kill-vector: lời mời mới đã hết hiệu lực tại `now` không được
        // supersede lời mời hiện tại đang hiệu lực rồi cài một lời mời
        // chết vào ô (đầu độc ô), dù mốc hết hạn của space đúng `now`
        // hay đã qua trước `now`.
        let space_id = SpaceId::new();
        let owner = AccountId::new();
        let mut slot = SpaceInviteSlot::new(space_id, owner);
        slot.issue_new(
            owner,
            InviteId::new(),
            T0,
            InviteDeadlineMode::FromJoin,
            draft(),
            T0,
        )
        .unwrap();
        let current_id = slot.current().map(Invite::id).unwrap();

        for space_deadline in [at(180), at(179)] {
            assert_eq!(
                slot.issue_new(
                    owner,
                    InviteId::new(),
                    at(120),
                    InviteDeadlineMode::FromCreation { space_deadline },
                    draft(),
                    at(180)
                ),
                Err(InviteError::InviteNotActive)
            );
            assert_eq!(slot.current().map(Invite::id), Some(current_id));
            assert_eq!(
                slot.current().map(|invite| invite.state_at(at(180))),
                Some(InviteState::Active)
            );
        }

        // Lời mời hiện tại vẫn tiêu hao được sau các lần từ chối.
        assert_eq!(
            slot.consume_current(
                AccountId::new(),
                JoinAttemptId::new(),
                JoinEligibility::Eligible,
                draft(),
                at(180),
            ),
            Ok(ConsumeOutcome::Consumed)
        );
    }

    #[test]
    fn issue_new_empty_slot_rejects_invite_expired_at_now() {
        // Vô điều kiện mọi ô: ô trống cũng không nhận lời mời đã hết
        // hiệu lực tại `now`; một giây trước mốc hết hạn vẫn nhận.
        let mut slot = SpaceInviteSlot::new(SpaceId::new(), AccountId::new());
        let owner = slot.owner_id();
        assert_eq!(
            slot.issue_new(
                owner,
                InviteId::new(),
                T0,
                InviteDeadlineMode::FromJoin,
                draft(),
                at(INVITE_TTL_SECS)
            ),
            Err(InviteError::InviteNotActive)
        );
        assert!(slot.current().is_none());

        assert_eq!(
            slot.issue_new(
                owner,
                InviteId::new(),
                T0,
                InviteDeadlineMode::FromJoin,
                draft(),
                at(INVITE_TTL_SECS - 1)
            ),
            Ok(None)
        );
        assert_eq!(
            slot.current().map(Invite::expires_at),
            Some(at(INVITE_TTL_SECS))
        );
        assert_eq!(
            slot.current()
                .map(|invite| invite.state_at(at(INVITE_TTL_SECS - 1))),
            Some(InviteState::Active)
        );
    }

    #[test]
    fn issue_new_from_creation_deadline_one_second_after_now_is_active() {
        // Biên còn hiệu lực: mốc hết hạn của space đúng một giây sau
        // `now` thì lời mời nhận được và hết hạn tại mốc đó.
        let mut slot = SpaceInviteSlot::new(SpaceId::new(), AccountId::new());
        let owner = slot.owner_id();
        assert_eq!(
            slot.issue_new(
                owner,
                InviteId::new(),
                at(120),
                InviteDeadlineMode::FromCreation {
                    space_deadline: at(181)
                },
                draft(),
                at(180)
            ),
            Ok(None)
        );
        assert_eq!(slot.current().map(Invite::expires_at), Some(at(181)));
        assert_eq!(
            slot.current().map(|invite| invite.state_at(at(180))),
            Some(InviteState::Active)
        );
    }

    #[test]
    fn issue_new_rejects_expired_invite_and_keeps_consumed_current() {
        // Lời mời hiện tại đã tiêu hao cũng giữ nguyên khi lời mời mới
        // đã hết hiệu lực tại `now` bị từ chối.
        let space_id = SpaceId::new();
        let owner = AccountId::new();
        let mut slot = SpaceInviteSlot::new(space_id, owner);
        slot.issue_new(
            owner,
            InviteId::new(),
            T0,
            InviteDeadlineMode::FromJoin,
            draft(),
            T0,
        )
        .unwrap();
        let current_id = slot.current().map(Invite::id).unwrap();
        slot.consume_current(
            AccountId::new(),
            JoinAttemptId::new(),
            JoinEligibility::Eligible,
            draft(),
            at(60),
        )
        .unwrap();
        let consumed_state = slot
            .current()
            .map(|invite| invite.state_at(at(60)))
            .unwrap();
        assert!(matches!(consumed_state, InviteState::Consumed { .. }));

        assert_eq!(
            slot.issue_new(
                owner,
                InviteId::new(),
                at(120),
                InviteDeadlineMode::FromCreation {
                    space_deadline: at(180)
                },
                draft(),
                at(180)
            ),
            Err(InviteError::InviteNotActive)
        );
        assert_eq!(slot.current().map(Invite::id), Some(current_id));
        assert_eq!(
            slot.current().map(|invite| invite.state_at(at(180))),
            Some(consumed_state)
        );
    }

    #[test]
    fn issue_new_expired_invite_error_precedence() {
        // InviteNotActive đứng cuối: mọi lỗi trước nó vẫn thắng khi lời
        // mời đồng thời đã hết hiệu lực tại `now`.
        let space_id = SpaceId::new();
        let owner = AccountId::new();
        let mut slot = SpaceInviteSlot::new(space_id, owner);
        let current_id = InviteId::new();
        slot.issue_new(
            owner,
            current_id,
            at(60),
            InviteDeadlineMode::FromJoin,
            draft(),
            at(60),
        )
        .unwrap();
        let full = SpaceJoinContext {
            status: SpaceStatus::Active,
            participant_count: 2,
        };
        // Tham số lời mời chết dùng chung: tạo at(120), hết hạn at(180),
        // xét tại at(180).
        let dead = InviteDeadlineMode::FromCreation {
            space_deadline: at(180),
        };

        assert_eq!(
            slot.issue_new(
                AccountId::new(),
                InviteId::new(),
                at(120),
                dead,
                draft(),
                at(180)
            ),
            Err(InviteError::NotOwner)
        );
        // created_at ở tương lai so với now, đồng thời mốc hết hạn
        // at(180) đã tới tại now: NotYetValid thắng InviteNotActive
        // (mốc space này cũng <= created_at, nên thắng cả
        // SpaceAlreadyExpired).
        assert_eq!(
            slot.issue_new(owner, InviteId::new(), at(240), dead, draft(), at(180)),
            Err(InviteError::NotYetValid)
        );
        assert_eq!(
            slot.issue_new(owner, current_id, at(120), dead, draft(), at(180)),
            Err(InviteError::DuplicateInviteId)
        );
        // Cũ hơn lời mời hiện tại và đã hết hiệu lực tại `now`.
        assert_eq!(
            slot.issue_new(
                owner,
                InviteId::new(),
                T0,
                InviteDeadlineMode::FromCreation {
                    space_deadline: at(30)
                },
                draft(),
                at(180)
            ),
            Err(InviteError::StaleInvite)
        );
        assert_eq!(
            slot.issue_new(owner, InviteId::new(), at(120), dead, full, at(180)),
            Err(InviteError::SpaceNotInvitable)
        );
        // space_deadline <= created_at <= now: SpaceAlreadyExpired thắng.
        assert_eq!(
            slot.issue_new(
                owner,
                InviteId::new(),
                at(120),
                InviteDeadlineMode::FromCreation {
                    space_deadline: at(120)
                },
                draft(),
                at(180)
            ),
            Err(InviteError::SpaceAlreadyExpired)
        );
        // Cộng 72 giờ tràn miền thời gian thắng cả mốc space đã qua.
        let extreme = UnixSeconds::new(i64::MAX - 60);
        assert_eq!(
            slot.issue_new(
                owner,
                InviteId::new(),
                extreme,
                InviteDeadlineMode::FromCreation {
                    space_deadline: extreme
                },
                draft(),
                extreme
            ),
            Err(InviteError::TimestampOutOfRange)
        );

        assert_eq!(slot.current().map(Invite::id), Some(current_id));
        assert_eq!(
            slot.current().map(|invite| invite.state_at(at(180))),
            Some(InviteState::Active)
        );
    }

    #[test]
    fn qa_rehydrate_extremes_and_stored_terminal_states() {
        let owner = AccountId::new();
        let record = |created: i64, expires: i64, state: InviteState| InviteRecord {
            id: InviteId::new(),
            space_id: SpaceId::new(),
            owner_id: owner,
            created_at: UnixSeconds::new(created),
            expires_at: UnixSeconds::new(expires),
            consumed_at: matches!(state, InviteState::Consumed { .. })
                .then_some(UnixSeconds::new(created)),
            state,
        };
        // Hiệu lực 1 giây hợp lệ; khoảng thời gian cực trị không wrap.
        assert!(Invite::rehydrate(record(0, 1, InviteState::Active)).is_ok());
        assert_eq!(
            Invite::rehydrate(record(i64::MIN, i64::MAX, InviteState::Active)),
            Err(InviteError::InvalidRecord)
        );
        assert_eq!(
            Invite::rehydrate(record(i64::MAX, i64::MIN, InviteState::Active)),
            Err(InviteError::InvalidRecord)
        );
        // Trạng thái cuối lưu trữ tường minh: không tiêu hao/hủy sống lại
        // được, remaining luôn None.
        for (state, consume_err, cancel_outcome) in [
            (
                InviteState::Expired,
                InviteError::Expired,
                CancelOutcome::AlreadyExpired,
            ),
            (
                InviteState::Superseded,
                InviteError::Superseded,
                CancelOutcome::AlreadySuperseded,
            ),
            (
                InviteState::Cancelled,
                InviteError::Cancelled,
                CancelOutcome::AlreadyCancelled,
            ),
        ] {
            let mut invite =
                Invite::rehydrate(record(T0.get(), at(INVITE_TTL_SECS).get(), state)).unwrap();
            assert_eq!(invite.remaining_secs(T0), None);
            assert_eq!(
                consume(&mut invite, AccountId::new(), at(60)),
                Err(consume_err)
            );
            assert_eq!(invite.cancel(owner, at(60)), Ok(cancel_outcome));
            assert_eq!(
                invite.record_join_outcome(
                    JoinOutcomeRecorder::System,
                    JoinOutcome::Accepted,
                    at(60)
                ),
                Err(InviteError::NotConsumed)
            );
        }
        // Round-trip bản ghi giữ nguyên attempt + kết cục đã tiêu hao.
        let (mut invite, _owner) = make_invite();
        let recipient = AccountId::new();
        let attempt = JoinAttemptId::new();
        invite
            .consume(
                recipient,
                attempt,
                JoinEligibility::Eligible,
                draft(),
                at(60),
            )
            .unwrap();
        invite
            .record_join_outcome(
                JoinOutcomeRecorder::System,
                JoinOutcome::VerificationFailed,
                at(60),
            )
            .unwrap();
        assert_eq!(Invite::rehydrate(invite.to_record()).unwrap(), invite);
        // Ô dựng từ bản ghi hỏng bị từ chối, không tin tưởng dữ liệu lưu trữ.
        let bad = record(T0.get(), at(INVITE_TTL_SECS + 1).get(), InviteState::Active);
        let bad_space = bad.space_id;
        assert_eq!(
            SpaceInviteSlot::from_record(bad_space, owner, Some(bad)),
            Err(InviteError::InvalidRecord)
        );
    }

    #[test]
    fn qa_public_code_is_generic_for_every_error_variant() {
        for error in [
            InviteError::SpaceAlreadyExpired,
            InviteError::TimestampOutOfRange,
            InviteError::SpaceNotInvitable,
            InviteError::NotYetValid,
            InviteError::Expired,
            InviteError::AlreadyUsed,
            InviteError::Superseded,
            InviteError::Cancelled,
            InviteError::OwnerCannotJoin,
            InviteError::NotOwner,
            InviteError::WrongSpace,
            InviteError::WrongOwner,
            InviteError::DuplicateInviteId,
            InviteError::StaleInvite,
            InviteError::InviteNotActive,
            InviteError::NoCurrentInvite,
            InviteError::InvalidRecord,
            InviteError::NotConsumed,
            InviteError::OutcomeAlreadyRecorded,
            InviteError::InvalidJoinOutcome,
        ] {
            assert_eq!(error.public_code(), "invite.invalid", "{error:?}");
        }
    }

    #[test]
    fn qa_slot_lifecycle_cancel_and_record_outcome_through_slot() {
        let space_id = SpaceId::new();
        let owner = AccountId::new();
        let mut slot = SpaceInviteSlot::new(space_id, owner);
        slot.issue_new(
            owner,
            InviteId::new(),
            T0,
            InviteDeadlineMode::FromJoin,
            draft(),
            T0,
        )
        .unwrap();
        assert_eq!(
            slot.cancel_current(owner, at(60)),
            Ok(CancelOutcome::Cancelled)
        );
        assert_eq!(
            slot.cancel_current(owner, at(120)),
            Ok(CancelOutcome::AlreadyCancelled)
        );
        // Lời mời mới sau hủy: tiêu hao + ghi kết cục qua ô, actor sai bị
        // chặn ở cả hai đường ghi kết cục.
        slot.issue_new(
            owner,
            InviteId::new(),
            at(180),
            InviteDeadlineMode::FromJoin,
            draft(),
            at(180),
        )
        .unwrap();
        slot.consume_current(
            AccountId::new(),
            JoinAttemptId::new(),
            JoinEligibility::Eligible,
            draft(),
            at(240),
        )
        .unwrap();
        assert_eq!(
            slot.record_current_join_outcome(
                JoinOutcomeRecorder::Owner(AccountId::new()),
                JoinOutcome::Accepted,
                at(240)
            ),
            Err(InviteError::NotOwner)
        );
        assert_eq!(
            slot.record_current_join_outcome(
                JoinOutcomeRecorder::Owner(owner),
                JoinOutcome::Accepted,
                at(240)
            ),
            Ok(())
        );
        assert_eq!(
            slot.record_current_join_outcome(
                JoinOutcomeRecorder::System,
                JoinOutcome::Rejected,
                at(240)
            ),
            Err(InviteError::OutcomeAlreadyRecorded)
        );
    }
}
