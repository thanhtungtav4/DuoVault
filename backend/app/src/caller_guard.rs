//! Canh tầng gọi thuần cho lease/vé (residual F1, F3, F4, F6,
//! F7, F8, F9, F10 của spike S10,
//! `docs/spikes/s10-lease-clock.md`; quyết định CTO bổ sung
//! 20/12/2026 ở `docs/process/cto-decisions-2026-12-20.md` mục
//! 14).
//!
//! Domain thuần cố ý không tự thực thi các residual này: ảnh
//! chụp phiên cấp vé, đối tượng/đoạn đang xem, challenge/body
//! digest kỳ vọng, độ tươi bằng chứng hiện diện và kích thước
//! chunk đều thuộc tầng gọi. Module này chốt các quyết định đó
//! ở dạng **logic thuần fail-closed** để tầng gọi thật (DB,
//! proxy, broker) dùng lại và kiểm thử được không cần mạng:
//!
//! - [`authorize_ticket_session`]: suy trạng thái phiên cấp vé
//!   từ lease **hiện hành** + `authorize_lease_request` ở **mỗi
//!   lần** cấp, không cache ảnh chụp `Active` (F6). Mất hiện
//!   diện/thoát Cùng online sinh [`CoOnlineExitPlan`] đánh dấu
//!   thu hồi để vé đọc cũ chỉ ân hạn trong trần byte H1, vé phá
//!   hủy bị chặn, không cấp vé mới (F1). Mất hiện diện chỉ phát
//!   hiện tại/sau `expires_at` (lease đã `Expired`) cũng sinh kế
//!   hoạch qua đường recovery hẹp
//!   [`plan_expired_co_online_exit`]: chỉ khi ảnh chụp hiện diện
//!   tường minh `NotSatisfied`/`Unknown`, đúng chủ thể/fence —
//!   hết hạn tự nhiên (`NotRequired`/bằng chứng còn hợp lệ) thì
//!   không ghi dấu.
//! - [`derive_ticket_purpose`]: server tự suy mục đích vé từ vị
//!   trí khoảng byte so với đối tượng/đoạn đang xem phía
//!   server; nhãn máy khách khai không có tác dụng (F3/F7).
//! - [`ExpectedPresentationRegistry`]: sổ challenge + body
//!   digest kỳ vọng một lần dùng, khớp exact, hết hạn thì cháy
//!   (F4/F8). **Không** mint khẳng định crypto: xác minh chữ
//!   ký proof-of-possession thật vẫn chờ ADR G1/G2, module này
//!   chỉ chứng minh phần trình khớp giá trị server đã cấp.
//! - [`check_presence_evidence_window`]: trần cửa sổ bằng
//!   chứng hiện diện kiểm **trước** khi xét lease (F9).
//! - [`chunk_permit`]: permit chunk trần
//!   [`TRANSFER_CHUNK_PERMIT_MAX_BYTES`] và không vượt ngân
//!   sách deadline theo tốc độ tối thiểu tầng gọi khai; xét lại
//!   deadline trước **mỗi** chunk (F10).
//! - [`classify_clock_skew`]: dung sai đồng hồ máy
//!   ±[`CLOCK_SKEW_TOLERANCE_SECS`] giây chỉ để hiển thị/cảnh
//!   báo, không đổi hạn theo giờ server (F2).
//!
//! # Giới hạn (đọc trước khi dùng)
//!
//! - **Chưa nối đường chạy thật:** module chưa được gắn vào
//!   router/proxy/broker/DB, chưa staging VPS/thiết bị/mạng
//!   thật. Đây không phải bằng chứng gate nào đạt, không khóa
//!   lựa chọn crypto G2, và độ trễ lan truyền thu hồi thật
//!   (F5) vẫn chưa đo.
//! - Mọi đầu vào thẩm quyền (lease dựng lại từ CSDL, ảnh chụp
//!   thẩm quyền, ngữ cảnh đang xem, fence sau chuyển trạng
//!   thái, tốc độ tối thiểu) phải suy từ phía server trong cùng
//!   giao dịch/CAS với lần ghi tương ứng; module thuần không tự
//!   nguyên tử được nếu tầng gọi xét trên ảnh chụp cũ.
//! - Kế hoạch thu hồi phải thực thi trong **cùng giao dịch**
//!   với chuyển trạng thái nguồn (thoát Cùng online + bump trục
//!   mở lại), `committed_at` bằng giờ ghi dấu; thực thi muộn bị
//!   từ chối thay vì ghi lùi ngày. Lập lại kế hoạch từ lease đã
//!   kết thúc chỉ cho thử lại cùng lần thoát trước khi vào lại:
//!   kế hoạch cũ áp sau khi vào lại (fence đã bump, vé mới đã
//!   cấp) vẫn chặn vé phá hủy mới theo sequence dấu — tầng gọi
//!   không tái dùng lease/kế hoạch cũ sau vào lại. Dấu `Member`
//!   chạm mọi thiết bị của tài khoản trong space, không chỉ
//!   thiết bị thoát (phạm vi riêng Cùng online là residual
//!   ADR G1).
//! - [`check_presence_evidence_window`] phải chạy trước cả
//!   cấp/làm mới lease, không chỉ cấp vé:
//!   [`authorize_ticket_session`] chỉ bao đường cấp vé, domain
//!   lease không tự trần cửa sổ bằng chứng.
//! - Xác minh chữ ký proof-of-possession trên phần trình phải
//!   chạy **trước** [`ExpectedPresentationRegistry::verify_and_consume`]:
//!   sổ chỉ chống trình chéo tài khoản/thiết bị khai khác, bên
//!   thứ ba giả khai đúng định danh nạn nhân vẫn cháy được mục
//!   nếu tầng gọi đối chiếu sổ trước khi xác minh chữ ký.
//! - Permit chunk là thời điểm cấp phép, không phải giao byte:
//!   byte thật qua socket sau deadline phụ thuộc tầng gọi cắt
//!   socket, là residual đo ở staging.
//! - Lỗi chi tiết chỉ cho phía server/test; ra ngoài chỉ
//!   [`CallerGuardError::public_code`] generic duy nhất, cấm
//!   đưa `Display`/`Debug` nội bộ ra API hay log. Không kiểu
//!   nào trong module `Serialize`; `Debug` che định
//!   danh/digest (trừ [`ClockSkew`] không mang định
//!   danh/digest). Ngoại lệ `Clone`/`Copy` + field `pub` duy
//!   nhất trong nhóm trình vé là [`PresentationClaim`]: dữ
//!   liệu máy khách trình lên, không mang thẩm quyền — tài
//!   khoản/thiết bị trong claim là khai báo bị đối chiếu exact
//!   với kỳ vọng phía server đã seal, xác minh
//!   proof-of-possession chạy trước đối chiếu sổ, dựng claim
//!   không chứng minh gì. [`ExpectedPresentation`] giữ
//!   `Clone`/`Copy` nhưng field `pub(crate)` (ngoài crate
//!   không dựng/đọc field được; cấm API `pub` trả giá trị này
//!   theo giá trị trong tương lai mà không review lại, vì cầm
//!   được giá trị là sao chép được). Cùng ngoại lệ
//!   `Clone`/`Copy` còn [`CallerGuardError`]/
//!   [`CoOnlineExitApplyError`]/[`ClockSkew`]; các kiểu thẩm
//!   quyền/bằng chứng còn lại không `Clone`.
//!
//! # Tripwire visibility `ViewingContext::new`/`ExpectedPresentation`
//!
//! `ViewingContext::new` (arity 3) và cả 13 field của
//! [`ExpectedPresentation`] đã thu xuống `pub(crate)`:
//! caller hợp lệ ngoài crate hiện không có, wiring cấp vé
//! thật dựng cả hai trong lib crate này từ trạng thái phía
//! server. Mỗi block `compile_fail` dưới đây là một block
//! riêng gọi đúng tên + arity/struct-literal đủ field đó,
//! cộng một block riêng truy cập từng field của
//! [`ExpectedPresentation`], từ crate ngoài bằng `todo!()`
//! hợp lệ về kiểu; nó chỉ đỏ (doctest fail) khi đúng
//! tên/arity/field đó tái xuất hiện gọi/dựng/đọc được từ
//! ngoài crate. Disclaimer blindness:
//! block xanh chỉ chứng minh ngoài crate không
//! mint/dựng **trực tiếp** được hôm nay; không chứng minh kỷ
//! luật call-site trong crate, facade tương lai không mint
//! hộ từ ID/digest trần, không remint qua getter, và không
//! chặn bypass qua endpoint/store/bundle-field `pub` hay
//! constructor mint domain `pub`. `todo!()` cũng mù kiểu đối
//! số: đổi kiểu tham số/field mà vẫn `pub(crate)` thì block
//! vẫn xanh, chỉ pin tên + arity/field + privacy hôm nay.
//! Tripwire từng field bắt partial re-widen: nới riêng một
//! field lên `pub` thì block truy cập field đó biên dịch
//! được và doctest đỏ, dù block struct-literal vẫn bị các
//! field `pub(crate)` còn lại chặn. Điểm mù thêm/đổi tên
//! field: thêm/đổi tên field làm block struct-literal (và
//! block truy cập tên cũ khi đổi tên) đỏ vì lý do khác
//! (thiếu/thừa/tên field lạ) mà doctest vẫn xanh như khi
//! privacy chặn; field mới/đổi tên chưa có block riêng thì
//! không bị bắt, nên thêm/đổi tên field phải thêm/sửa block
//! từng field tương ứng trong cùng thay đổi; tripwire không
//! chặn facade/`From`/getter-remint hay kỷ
//! luật trong crate. Wiring tương lai (router/facade/
//! resolver/worker/suy digest HMAC/cấp phiên) phải nằm trong
//! lib crate này, `main.rs` chỉ `build_router`; cấm nới lại
//! `pub`, cấm shim/wrapper/`pub use` lách, cấm facade `pub`
//! nhận ID/digest trần rồi mint hộ. Re-widen protocol: chỉ
//! mở lại `pub` khi có caller hợp lệ ngoài crate do adapter
//! wiring thật, ghi rõ caller/lý do trong residual doc,
//! gỡ/điều chỉnh tripwire tương ứng trong cùng thay đổi, giữ
//! cặp record/aggregate cùng mức và review lại; không mở vì
//! tiện test/fixture.
//!
//! ```compile_fail
//! use duovault_app::caller_guard::ViewingContext;
//! let _ = ViewingContext::new(todo!(), todo!(), todo!());
//! ```
//!
//! ```compile_fail
//! use duovault_app::caller_guard::ExpectedPresentation;
//! let _ = ExpectedPresentation {
//!     ticket_id: todo!(),
//!     account_id: todo!(),
//!     device_id: todo!(),
//!     space_id: todo!(),
//!     item_id: todo!(),
//!     operation: todo!(),
//!     method: todo!(),
//!     range: todo!(),
//!     body_digest: todo!(),
//!     audience_digest: todo!(),
//!     challenge_digest: todo!(),
//!     issued_at: todo!(),
//!     expires_at: todo!(),
//! };
//! ```
//!
//! ```compile_fail
//! use duovault_app::caller_guard::ExpectedPresentation;
//! let v: ExpectedPresentation = todo!();
//! let _ = v.ticket_id;
//! ```
//!
//! ```compile_fail
//! use duovault_app::caller_guard::ExpectedPresentation;
//! let v: ExpectedPresentation = todo!();
//! let _ = v.account_id;
//! ```
//!
//! ```compile_fail
//! use duovault_app::caller_guard::ExpectedPresentation;
//! let v: ExpectedPresentation = todo!();
//! let _ = v.device_id;
//! ```
//!
//! ```compile_fail
//! use duovault_app::caller_guard::ExpectedPresentation;
//! let v: ExpectedPresentation = todo!();
//! let _ = v.space_id;
//! ```
//!
//! ```compile_fail
//! use duovault_app::caller_guard::ExpectedPresentation;
//! let v: ExpectedPresentation = todo!();
//! let _ = v.item_id;
//! ```
//!
//! ```compile_fail
//! use duovault_app::caller_guard::ExpectedPresentation;
//! let v: ExpectedPresentation = todo!();
//! let _ = v.operation;
//! ```
//!
//! ```compile_fail
//! use duovault_app::caller_guard::ExpectedPresentation;
//! let v: ExpectedPresentation = todo!();
//! let _ = v.method;
//! ```
//!
//! ```compile_fail
//! use duovault_app::caller_guard::ExpectedPresentation;
//! let v: ExpectedPresentation = todo!();
//! let _ = v.range;
//! ```
//!
//! ```compile_fail
//! use duovault_app::caller_guard::ExpectedPresentation;
//! let v: ExpectedPresentation = todo!();
//! let _ = v.body_digest;
//! ```
//!
//! ```compile_fail
//! use duovault_app::caller_guard::ExpectedPresentation;
//! let v: ExpectedPresentation = todo!();
//! let _ = v.audience_digest;
//! ```
//!
//! ```compile_fail
//! use duovault_app::caller_guard::ExpectedPresentation;
//! let v: ExpectedPresentation = todo!();
//! let _ = v.challenge_digest;
//! ```
//!
//! ```compile_fail
//! use duovault_app::caller_guard::ExpectedPresentation;
//! let v: ExpectedPresentation = todo!();
//! let _ = v.issued_at;
//! ```
//!
//! ```compile_fail
//! use duovault_app::caller_guard::ExpectedPresentation;
//! let v: ExpectedPresentation = todo!();
//! let _ = v.expires_at;
//! ```

use std::cell::Cell;
use std::fmt;

use duovault_domain::access_ticket::{
    AccessTicketError, AccessTicketOutcome, AccountAccessTickets, AudienceDigest, BodyDigest,
    ByteRange, ChallengeDigest, RevocationScope, SpaceFence, TicketBinding, TicketMethod,
    TicketOperation, TicketPurpose, TicketSessionSnapshot, TicketSessionState,
};
use duovault_domain::cto_policy::{
    CLOCK_SKEW_TOLERANCE_SECS, CO_PRESENCE_EVIDENCE_MAX_WINDOW_SECS,
    OWNER_APPROVAL_EVIDENCE_MAX_WINDOW_SECS, TICKET_MAX_OUTSTANDING_PER_ACCOUNT,
    TICKET_MAX_RANGE_BYTES, TICKET_TTL_SECS, TRANSFER_CHUNK_PERMIT_MAX_BYTES,
};
use duovault_domain::ids::{
    AccountId, DeviceId, ItemId, SessionId, SpaceId, TicketId, TicketOperationId,
};
use duovault_domain::invite::UnixSeconds;
use duovault_domain::lease::{
    AccessMode, EndReason, Lease, LeaseAuthorizationSnapshot, LeaseDenial, LeaseRequestError,
    LeaseState, PresenceEvidence, authorize_lease_request,
};
use duovault_domain::quota::ByteCount;

/// Mã công khai dùng chung với lỗi vé truy cập: không tạo mã riêng
/// cho tầng guard, tránh oracle phân biệt tầng chặn và lộ tên module
/// nội bộ ra API.
const PUBLIC_CODE: &str = "access_ticket.not_available";

macro_rules! redacted_debug {
    ($($name:ty),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), " { .. }"))
            }
        }
    )+};
}

/// Lỗi guard ra ngoài chỉ một mã/`Display` generic duy nhất,
/// giống nhau cho mọi biến thể: chi tiết chỉ cho phía
/// server/test, không lộ định danh/digest/trạng thái hiện diện.
macro_rules! generic_guard_error {
    ($($name:ty),+ $(,)?) => {$(
        impl $name {
            /// Mã lỗi công khai duy nhất được phép trả ra ngoài,
            /// giống nhau cho mọi biến thể.
            #[must_use]
            pub const fn public_code(self) -> &'static str {
                PUBLIC_CODE
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("access ticket not available")
            }
        }

        impl std::error::Error for $name {}
    )+};
}

/// Lỗi canh tầng gọi, phân biệt lý do cho phía server/test; ra
/// ngoài chỉ [`CallerGuardError::public_code`] generic duy
/// nhất, `Display`/`Debug` che, không lộ định danh/digest/trạng
/// thái hiện diện của phía kia.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CallerGuardError {
    /// Cửa sổ bằng chứng hiện diện dài hơn trần CTO theo loại
    /// bằng chứng (F9) hoặc không dương.
    PresenceEvidenceWindowTooLong,
    /// Bằng chứng hiện diện quan sát trong tương lai hoặc đã
    /// hết hiệu lực tại `now` (F9); domain cũng từ chối ca này,
    /// guard chặn trước khi xét lease.
    PresenceEvidenceStale,
    /// Ngữ cảnh đang xem không nhất quán (đoạn kế không liền
    /// sau đoạn hiện tại).
    InvalidViewingContext,
    /// Vé đọc nhắm đối tượng khác đối tượng đang xem phía
    /// server, bất kể nhãn máy khách khai (F7).
    WrongItem,
    /// Khoảng byte vé đọc ngoài đoạn hiện tại và đoạn kế tiếp
    /// của đối tượng đang xem (đoạn xa, tràn biên đoạn, thiếu
    /// khoảng), bất kể nhãn máy khách khai (F3/F7).
    OutsideViewingSegments,
    /// Binding vé không khớp mục đích server suy ra hoặc chủ
    /// thể/phiên đã suy từ lease hiện hành.
    BindingMismatch,
    /// Ảnh chụp phiên suy ra được dùng ngoài giây đã xét thẩm
    /// quyền: phải xét lại từ lease hiện hành, không cache ảnh
    /// chụp `Active` qua request/giây khác (F6).
    DerivedSessionStale,
    /// Kế hoạch thoát Cùng online đã áp thành công với một
    /// `operation_id` khác: không ghi dấu thu hồi thứ hai từ
    /// cùng kế hoạch, chỉ thử lại exact cùng thao tác.
    ExitPlanAlreadyApplied,
    /// Lease không ở trạng thái cho phép lập kế hoạch thoát
    /// Cùng online (không phải Cùng online, đã terminal vì lý
    /// do khác mất hiện diện, hoặc recovery sau hết hạn mà hiện
    /// diện không tường minh `NotSatisfied`/`Unknown`).
    LeaseNotCoOnlineActive,
    /// Fence sau chuyển trạng thái lùi so với lease hiện hành
    /// (rollback), không lập kế hoạch thu hồi trên fence cũ.
    FenceRollback,
    /// Kế hoạch thu hồi thực thi không đúng giờ cam kết của nó:
    /// phải lập lại kế hoạch tại giờ giao dịch thật, không ghi
    /// lùi ngày.
    RevocationPlanStale,
    /// Sổ kỳ vọng đầy trần mục đang chờ; không evict mục cũ để
    /// nhường chỗ.
    ExpectedRegistryFull,
    /// Đăng ký kỳ vọng trùng vé hoặc trùng challenge với mục
    /// đang chờ.
    ExpectedDuplicate,
    /// Cửa sổ kỳ vọng không hợp lệ: không dương, dài hơn TTL
    /// vé, hoặc đã hết hạn/chưa tới lúc đăng ký.
    ExpectedWindowInvalid,
    /// Kỳ vọng thuộc tài khoản khác sổ kỳ vọng của tài khoản
    /// này.
    ExpectedAccountMismatch,
    /// Không có kỳ vọng đang chờ cho vé trình ra (chưa đăng ký,
    /// đã dùng, đã cháy vì trình sai/hết hạn, hoặc đã purge).
    ExpectedNotFound,
    /// Phần trình lệch bất kỳ trường kỳ vọng nào; mục kỳ vọng
    /// đã cháy, trình lại exact cũng không qua được nữa.
    ExpectedMismatch,
    /// Kỳ vọng đã hết hạn hoặc chưa tới cửa sổ khi trình; mục
    /// đã cháy.
    ExpectedExpired,
    /// Đồng hồ server đi lùi so với mốc sổ kỳ vọng đã quan sát.
    ClockRollback,
    /// Chunk yêu cầu 0 byte, phần range còn lại bằng 0, hoặc
    /// tốc độ tối thiểu khai bằng 0.
    InvalidChunk,
    /// Đã tới/quá deadline vé: permit 0 byte.
    DeadlineReached,
}

generic_guard_error!(CallerGuardError);
redacted_debug!(CallerGuardError);

/// Phân loại lệch đồng hồ máy so với giờ server (F2): trong
/// dung sai ±[`CLOCK_SKEW_TOLERANCE_SECS`] giây thì không gắn
/// cờ, ngoài dung sai gắn cờ hiển thị/cảnh báo. Phân loại này
/// **không** đổi hạn lease/vé — hạn luôn theo giờ server, đồng
/// hồ máy chậm không kéo dài quyền xem, đồng hồ máy nhanh
/// không khóa nhầm trước hạn server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClockSkew {
    /// `|client_now - server_now| <= CLOCK_SKEW_TOLERANCE_SECS`.
    WithinTolerance,
    /// Lệch ngoài dung sai; chỉ gắn cờ, không tự khóa/kéo dài.
    Flagged,
}

/// Xếp loại lệch đồng hồ máy tại một thời điểm. Hiệu tính bằng
/// `i128` để biên `i64::MIN`/`i64::MAX` không tràn.
#[must_use]
pub fn classify_clock_skew(client_now: UnixSeconds, server_now: UnixSeconds) -> ClockSkew {
    let skew = i128::from(client_now.get()) - i128::from(server_now.get());
    if skew.unsigned_abs() <= CLOCK_SKEW_TOLERANCE_SECS as u128 {
        ClockSkew::WithinTolerance
    } else {
        ClockSkew::Flagged
    }
}

/// Kiểm trần cửa sổ + độ tươi bằng chứng hiện diện **trước**
/// khi xét lease (F9): đồng hiện diện cửa sổ
/// `valid_until - observed_at` phải dương và không quá
/// [`CO_PRESENCE_EVIDENCE_MAX_WINDOW_SECS`] giây, phê duyệt
/// của chủ không quá
/// [`OWNER_APPROVAL_EVIDENCE_MAX_WINDOW_SECS`] giây, và
/// `observed_at <= now < valid_until`. Độ tươi xét trước trần
/// cửa sổ: bằng chứng vừa cũ vừa dài cửa sổ là
/// `PresenceEvidenceStale` để [`authorize_ticket_session`]
/// đưa qua domain kết thúc lease + sinh kế hoạch thu hồi,
/// thay vì dừng ở lỗi trần và giữ lease `Active`.
///
/// `NotRequired`/`NotSatisfied`/`Unknown` không có cửa sổ để
/// trần: hàm trả `Ok` và domain quyết định khớp chế độ/mất
/// hiện diện như cũ — guard không biến mất hiện diện thành đạt.
///
/// # Errors
///
/// [`CallerGuardError::PresenceEvidenceWindowTooLong`] khi cửa
/// sổ không dương hoặc vượt trần theo loại bằng chứng;
/// [`CallerGuardError::PresenceEvidenceStale`] khi bằng chứng
/// quan sát trong tương lai hoặc đã hết hiệu lực.
pub fn check_presence_evidence_window(
    evidence: PresenceEvidence,
    now: UnixSeconds,
) -> Result<(), CallerGuardError> {
    let (observed_at, valid_until, max_window_secs) = match evidence {
        PresenceEvidence::BothAppsOnline(evidence) | PresenceEvidence::BothInSpace(evidence) => (
            evidence.observed_at(),
            evidence.valid_until(),
            CO_PRESENCE_EVIDENCE_MAX_WINDOW_SECS,
        ),
        PresenceEvidence::OwnerApproved(evidence) => (
            evidence.observed_at(),
            evidence.valid_until(),
            OWNER_APPROVAL_EVIDENCE_MAX_WINDOW_SECS,
        ),
        PresenceEvidence::NotRequired
        | PresenceEvidence::NotSatisfied
        | PresenceEvidence::Unknown => return Ok(()),
    };
    if observed_at > now || valid_until <= now {
        return Err(CallerGuardError::PresenceEvidenceStale);
    }
    let window_secs = valid_until
        .get()
        .checked_sub(observed_at.get())
        .ok_or(CallerGuardError::PresenceEvidenceWindowTooLong)?;
    if window_secs <= 0 || window_secs > max_window_secs {
        return Err(CallerGuardError::PresenceEvidenceWindowTooLong);
    }
    Ok(())
}

/// Ảnh chụp phiên cấp vé suy từ lease hiện hành trong lần xét
/// này. Chỉ dựng được qua [`authorize_ticket_session`] khi
/// `authorize_lease_request` đạt; tầng gọi **không** cache giá
/// trị này qua request — mỗi lần cấp vé suy lại từ lease hiện
/// hành (F6). Không `Clone`/`Serialize`, `Debug` che.
pub struct DerivedTicketSession {
    snapshot: TicketSessionSnapshot,
    authorized_at: UnixSeconds,
}

redacted_debug!(DerivedTicketSession);

impl DerivedTicketSession {
    /// Giây server đã xét thẩm quyền suy ra ảnh chụp này.
    #[must_use]
    pub const fn authorized_at(&self) -> UnixSeconds {
        self.authorized_at
    }

    /// Tiêu hao ảnh chụp phiên để truyền cho
    /// `AccountAccessTickets::issue` trong **cùng giao dịch, cùng
    /// giây** đã xét thẩm quyền. Dùng một lần theo kiểu (tiêu hao
    /// `self`): cache qua request/giây khác bị từ chối, mất hiện
    /// diện sau giây xét không cấp thêm vé bằng ảnh chụp cũ (F6).
    /// Giá trị [`TicketSessionSnapshot`] trả ra là `Copy` của
    /// domain nên tầng gọi vẫn phải dùng ngay trong giao dịch đó
    /// và bỏ, không lưu lại — residual hợp đồng tầng gọi.
    ///
    /// # Errors
    ///
    /// [`CallerGuardError::DerivedSessionStale`] khi `now` khác
    /// giây đã xét thẩm quyền.
    pub fn into_snapshot_at(
        self,
        now: UnixSeconds,
    ) -> Result<TicketSessionSnapshot, CallerGuardError> {
        if now != self.authorized_at {
            return Err(CallerGuardError::DerivedSessionStale);
        }
        Ok(self.snapshot)
    }

    /// Kiểm binding sắp cấp khớp đúng phiên/chủ thể đã suy từ
    /// lease hiện hành (lease/tài khoản/thiết bị/space). Domain
    /// kiểm lại khi cấp; guard chặn sớm binding gắn lease cũ đã
    /// bị thay/thu hồi.
    ///
    /// # Errors
    ///
    /// [`CallerGuardError::BindingMismatch`] khi bất kỳ trục nào
    /// lệch.
    pub fn check_binding(&self, binding: &TicketBinding) -> Result<(), CallerGuardError> {
        let session = self.snapshot;
        if binding.lease_id != session.lease_id
            || binding.account_id != session.account_id
            || binding.device_id != session.device_id
            || binding.space_id != session.space_id
        {
            return Err(CallerGuardError::BindingMismatch);
        }
        Ok(())
    }
}

/// Kế hoạch đánh dấu thu hồi khi thoát/mất hiện diện Cùng
/// online (F1, quyết định CTO bổ sung 20/12/2026).
///
/// Domain `access_ticket` không có phạm vi thu hồi riêng cho
/// "thoát Cùng online". Phạm vi hẹp nhất đúng ngữ nghĩa ân hạn
/// là [`RevocationScope::Member`] trên đúng space này trong
/// aggregate của đúng tài khoản người xem: vé đọc cấp trước
/// chỉ còn ân hạn tới hạn vé dưới đặt chỗ byte H1 (256
/// MiB/thiết bị/space, 1,25 GiB/dấu), vé `Write`/`Overwrite`/
/// `Delete` cấp trước bị chặn khi tiêu thụ sau dấu, và cấp vé
/// mới bị chặn. [`RevocationScope::Device`] bị loại vì chặn
/// vĩnh viễn theo `DeviceId` trên mọi space; `Account`/
/// `SpaceLocked` bị loại vì cắt ngay không ân hạn, trái quyết
/// định ân hạn vé đọc cũ trong trần H1.
///
/// Hệ quả bắt buộc của phạm vi `Member`: mở lại cấp vé đòi
/// `epoch` hoặc `membership_version` lớn hơn fence của dấu.
/// Tầng gọi phải bump trục đó trong giao dịch thoát (fence
/// truyền vào là fence **sau** bump) và bump tiếp khi vào lại
/// Cùng online trước khi cấp vé mới — xem
/// [`CoOnlineExitPlan::requires_fence_bump_before_reissue`].
/// Phạm vi riêng cho Cùng online (không cần bump epoch toàn
/// space mỗi lần ra/vào) là residual ADR G1, ghi trong docs
/// CTO mục 14; module này không tự thêm kind vào domain.
///
/// Không `Clone`/`Serialize`, `Debug` che.
pub struct CoOnlineExitPlan {
    scope: RevocationScope,
    account_id: AccountId,
    device_id: DeviceId,
    space_id: SpaceId,
    fence_at_revocation: SpaceFence,
    committed_at: UnixSeconds,
    /// Thao tác đã áp thành công, nếu có: chặn ghi dấu thứ hai
    /// từ cùng kế hoạch dưới `operation_id` khác (đặt chỗ H1
    /// tính hai lần, chặn phá hủy sau vào lại). Thử lại exact
    /// cùng thao tác vẫn qua để domain trả `AlreadyApplied`.
    applied_operation: Cell<Option<TicketOperationId>>,
}

redacted_debug!(CoOnlineExitPlan);

impl CoOnlineExitPlan {
    /// Phạm vi dấu thu hồi sẽ ghi: luôn
    /// [`RevocationScope::Member`] trên space của lease.
    #[must_use]
    pub const fn scope(&self) -> RevocationScope {
        self.scope
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    #[must_use]
    pub const fn space_id(&self) -> SpaceId {
        self.space_id
    }

    /// Fence sau chuyển trạng thái nguồn mà dấu sẽ ghi kèm.
    #[must_use]
    pub const fn fence_at_revocation(&self) -> SpaceFence {
        self.fence_at_revocation
    }

    /// Giờ cam kết của giao dịch thoát; dấu phải ghi đúng giờ
    /// này.
    #[must_use]
    pub const fn committed_at(&self) -> UnixSeconds {
        self.committed_at
    }

    /// Luôn `true` với phạm vi `Member`: cấp vé mới sau dấu chỉ
    /// mở khi `epoch` hoặc `membership_version` tiến qua fence
    /// của dấu (bump khi vào lại Cùng online).
    #[must_use]
    pub const fn requires_fence_bump_before_reissue(&self) -> bool {
        true
    }

    /// Thực thi kế hoạch: ghi dấu thu hồi vào aggregate vé của
    /// tài khoản người xem. `served` là byte đã phục vụ của vé
    /// in-flight khớp dấu tại giờ ghi (không đo được thì truyền
    /// rỗng, domain tính toàn bộ khoảng vào đặt chỗ H1).
    ///
    /// # Errors
    ///
    /// [`CallerGuardError::RevocationPlanStale`] khi `now` khác
    /// giờ cam kết của kế hoạch (thực thi muộn/sớm: lập lại kế
    /// hoạch tại giờ giao dịch thật, không ghi lùi ngày) hoặc
    /// aggregate thuộc tài khoản khác kế hoạch
    /// ([`CallerGuardError::BindingMismatch`]).
    /// [`AccessTicketError`] từ domain khi dấu bị từ chối
    /// (trùng thao tác khác fingerprint, `served` không hợp lệ,
    /// đồng hồ lùi…); thử lại exact cùng `operation_id` nhận
    /// `AlreadyApplied` từ domain.
    pub fn apply(
        &self,
        tickets: &mut AccountAccessTickets,
        operation_id: TicketOperationId,
        served: &[(TicketId, ByteCount)],
        now: UnixSeconds,
    ) -> Result<AccessTicketOutcome, CoOnlineExitApplyError> {
        if now != self.committed_at {
            return Err(CoOnlineExitApplyError::Guard(
                CallerGuardError::RevocationPlanStale,
            ));
        }
        if tickets.account_id() != self.account_id {
            return Err(CoOnlineExitApplyError::Guard(
                CallerGuardError::BindingMismatch,
            ));
        }
        if let Some(applied) = self.applied_operation.get()
            && applied != operation_id
        {
            return Err(CoOnlineExitApplyError::Guard(
                CallerGuardError::ExitPlanAlreadyApplied,
            ));
        }
        let outcome = tickets
            .mark_revocation(
                operation_id,
                self.scope,
                self.fence_at_revocation,
                self.committed_at,
                served,
                now,
            )
            .map_err(CoOnlineExitApplyError::Ticket)?;
        self.applied_operation.set(Some(operation_id));
        Ok(outcome)
    }
}

/// Lỗi thực thi [`CoOnlineExitPlan`]: lỗi guard tầng gọi hoặc
/// lỗi domain vé. Ra ngoài chỉ `public_code` generic.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CoOnlineExitApplyError {
    Guard(CallerGuardError),
    Ticket(AccessTicketError),
}

generic_guard_error!(CoOnlineExitApplyError);
redacted_debug!(CoOnlineExitApplyError);

/// Kết cục xét phiên cấp vé từ lease hiện hành.
pub enum SessionAuthorization {
    /// Lease hiện hành đạt `authorize_lease_request` tại `now`;
    /// ảnh chụp phiên suy từ chính lease đó, dùng một lần cho
    /// giao dịch cấp vé này rồi bỏ, không cache.
    Authorized(DerivedTicketSession),
    /// Bị từ chối. `co_online_exit_plan` có mặt khi lease Cùng
    /// online mất hiện diện/phê duyệt trong lần xét này, hoặc
    /// lease đã `Expired` mà ảnh chụp hiện diện tường minh
    /// `NotSatisfied`/`Unknown` đúng chủ thể/fence (recovery
    /// hẹp F1, xem [`plan_expired_co_online_exit`]): tầng gọi
    /// phải thực thi kế hoạch trong cùng giao dịch ghi lại lease
    /// đã kết thúc/hết hạn. Các denial khác (thu hồi thành
    /// viên/thiết bị, khóa space/tài khoản…) và hết hạn tự
    /// nhiên không sinh kế hoạch ở đây vì dấu thu hồi của chúng
    /// thuộc giao dịch nguồn tương ứng, hoặc không có mất hiện
    /// diện tường minh để ghi dấu.
    Denied {
        error: LeaseRequestError,
        co_online_exit_plan: Option<CoOnlineExitPlan>,
    },
}

redacted_debug!(SessionAuthorization);

/// Denial thuộc mất hiện diện/phê duyệt Cùng online hay không.
const fn is_presence_denial(error: LeaseRequestError) -> bool {
    matches!(
        error,
        LeaseRequestError::Denied(
            LeaseDenial::PresenceNotSatisfied
                | LeaseDenial::PresenceUnknown
                | LeaseDenial::PresenceModeMismatch
                | LeaseDenial::PresenceEvidenceMismatch
                | LeaseDenial::PresenceEvidenceStale
                | LeaseDenial::PresenceEvidenceWindowTooLong
                | LeaseDenial::OwnerApprovalMismatch
                | LeaseDenial::OwnerApprovalExpired
                | LeaseDenial::OwnerApprovalWindowTooLong
        )
    )
}

/// Fence sau chuyển trạng thái không được lùi so với lease
/// (rollback) và `policy_version` phải dương.
fn check_fence_not_rolled_back(
    lease: &Lease,
    fence_at_revocation: SpaceFence,
) -> Result<(), CallerGuardError> {
    if fence_at_revocation.epoch < lease.epoch()
        || fence_at_revocation.policy_version < lease.policy_version()
        || fence_at_revocation.policy_version.get() == 0
    {
        return Err(CallerGuardError::FenceRollback);
    }
    Ok(())
}

/// Lease thuộc chế độ Cùng online hay không.
const fn is_co_online(lease: &Lease) -> bool {
    matches!(lease.access_mode(), AccessMode::CoOnline(_))
}

/// Ảnh chụp hiện diện tường minh mất/không khẳng định được hay
/// không. Chỉ hai biến thể này mở đường recovery sau hết hạn:
/// `NotRequired` là hết hạn tự nhiên, bằng chứng còn hợp lệ
/// (kể cả đã cũ ngoài cửa sổ) không phải khẳng định mất hiện
/// diện tại lần xét này.
const fn is_explicit_presence_loss(presence: PresenceEvidence) -> bool {
    matches!(
        presence,
        PresenceEvidence::NotSatisfied | PresenceEvidence::Unknown
    )
}

/// Điều kiện recovery hẹp F1 sau hết hạn, dùng chung cho
/// [`authorize_ticket_session`] và
/// [`plan_expired_co_online_exit`] để hai đường không lệch
/// nhau: lease Cùng online đã `Expired` lưu trữ, `now` không
/// trước `expires_at`, ảnh chụp hiện diện tường minh
/// `NotSatisfied`/`Unknown`, đúng chủ thể
/// (space/tài khoản/thiết bị) của lease và fence ảnh chụp
/// (`epoch`/`policy_version`) không lùi so với lease. Fence
/// sau chuyển trạng thái xét riêng ở [`co_online_exit_plan`].
fn check_expired_presence_loss(
    lease: &Lease,
    snapshot: &LeaseAuthorizationSnapshot,
    now: UnixSeconds,
) -> Result<(), CallerGuardError> {
    if !is_co_online(lease)
        || lease.state() != LeaseState::Expired
        || !is_explicit_presence_loss(snapshot.presence)
    {
        return Err(CallerGuardError::LeaseNotCoOnlineActive);
    }
    if snapshot.space_id != lease.space_id()
        || snapshot.account_id != lease.account_id()
        || snapshot.device_id != lease.device_id()
    {
        return Err(CallerGuardError::BindingMismatch);
    }
    if snapshot.epoch < lease.epoch() || snapshot.policy_version < lease.policy_version() {
        return Err(CallerGuardError::FenceRollback);
    }
    if now < lease.expires_at() {
        return Err(CallerGuardError::RevocationPlanStale);
    }
    Ok(())
}

/// Lập kế hoạch thu hồi từ lease Cùng online, kiểm fence không
/// lùi so với lease.
fn co_online_exit_plan(
    lease: &Lease,
    fence_at_revocation: SpaceFence,
    now: UnixSeconds,
) -> Result<CoOnlineExitPlan, CallerGuardError> {
    if now < lease.issued_at() {
        return Err(CallerGuardError::RevocationPlanStale);
    }
    check_fence_not_rolled_back(lease, fence_at_revocation)?;
    Ok(CoOnlineExitPlan {
        scope: RevocationScope::Member {
            space_id: lease.space_id(),
        },
        account_id: lease.account_id(),
        device_id: lease.device_id(),
        space_id: lease.space_id(),
        fence_at_revocation,
        committed_at: now,
        applied_operation: Cell::new(None),
    })
}

/// Suy trạng thái phiên cấp vé từ lease **hiện hành** ở mỗi lần
/// cấp (F6), kèm trần cửa sổ bằng chứng hiện diện trước khi
/// xét (F9) và kế hoạch thu hồi khi mất hiện diện Cùng online
/// (F1).
///
/// Thứ tự chốt cứng: trần cửa sổ bằng chứng →
/// `authorize_lease_request` trên lease hiện hành với ảnh chụp
/// thẩm quyền mới đọc → suy ảnh chụp phiên từ lease (không từ
/// ảnh chụp, không cache `Active` cũ). Lease có thể bị kết
/// thúc bởi denial; tầng gọi ghi lại lease bằng CAS trong cùng
/// giao dịch, và thực thi `co_online_exit_plan` nếu có trong
/// cùng giao dịch đó.
///
/// Domain xét hết hạn trước hiện diện: mất hiện diện chỉ phát
/// hiện tại/sau `expires_at` cho `Expired`/
/// `AlreadyTerminated(Expired)` thay vì denial hiện diện. Ca
/// đó vẫn sinh kế hoạch theo đường recovery hẹp
/// [`plan_expired_co_online_exit`] khi ảnh chụp hiện diện
/// tường minh `NotSatisfied`/`Unknown` đúng chủ thể/fence;
/// hết hạn với `NotRequired`/bằng chứng hợp lệ (kể cả bằng
/// chứng cũ ngoài cửa sổ) không sinh kế hoạch — tầng gọi phải
/// khẳng định lại hiện diện thành `NotSatisfied`/`Unknown`
/// bằng kiểm tra mới, không truyền bằng chứng cũ.
///
/// `fence_at_revocation` là fence sau chuyển trạng thái nguồn
/// (đã bump trục mở lại) tầng gọi suy từ CSDL, chỉ dùng khi mất
/// hiện diện Cùng online; fence lùi so với lease là lỗi guard
/// kể cả khi phiên đạt, để kế hoạch tương lai không dựng trên
/// fence cũ.
///
/// # Errors
///
/// [`CallerGuardError`] khi cửa sổ bằng chứng vượt trần (lease
/// **không** bị kết thúc vì lỗi này: bằng chứng heartbeat tươi
/// đúng trần có thể xét lại, nhưng không cấp vé trên bằng
/// chứng này) hoặc fence lùi. Bằng chứng đã hết hiệu lực/quan
/// sát trong tương lai không phải lỗi guard ở đây: nó đi tiếp
/// qua `authorize_lease_request` để domain kết thúc lease và
/// sinh kế hoạch thu hồi như mất hiện diện thật. Denial thẩm
/// quyền/hiện diện nằm trong [`SessionAuthorization::Denied`].
pub fn authorize_ticket_session(
    lease: &mut Lease,
    snapshot: &LeaseAuthorizationSnapshot,
    session_id: SessionId,
    fence_at_revocation: SpaceFence,
    now: UnixSeconds,
) -> Result<SessionAuthorization, CallerGuardError> {
    match check_presence_evidence_window(snapshot.presence, now) {
        Ok(()) | Err(CallerGuardError::PresenceEvidenceStale) => {}
        Err(error) => return Err(error),
    }
    check_fence_not_rolled_back(lease, fence_at_revocation)?;
    match authorize_lease_request(lease, snapshot, session_id, now) {
        Ok(()) => Ok(SessionAuthorization::Authorized(DerivedTicketSession {
            authorized_at: now,
            snapshot: TicketSessionSnapshot {
                lease_id: lease.id(),
                account_id: lease.account_id(),
                device_id: lease.device_id(),
                space_id: lease.space_id(),
                state: TicketSessionState::Active,
            },
        })),
        Err(error) => {
            // Mất hiện diện trước hạn: denial hiện diện kết thúc
            // lease. Tại/sau hạn: domain trả Expired trước khi
            // xét hiện diện, chỉ recovery hẹp (hiện diện tường
            // minh mất/không khẳng định, đúng chủ thể/fence)
            // mới sinh kế hoạch; điều kiện recovery không đạt
            // thì không kế hoạch, lỗi Expired giữ nguyên cho
            // tầng gọi đọc ảnh chụp mới rồi xét recovery riêng.
            let needs_exit_plan = (is_co_online(lease) && is_presence_denial(error))
                || (matches!(
                    error,
                    LeaseRequestError::Expired
                        | LeaseRequestError::AlreadyTerminated(LeaseState::Expired)
                ) && check_expired_presence_loss(lease, snapshot, now).is_ok());
            let plan = if needs_exit_plan {
                Some(co_online_exit_plan(lease, fence_at_revocation, now)?)
            } else {
                None
            };
            Ok(SessionAuthorization::Denied {
                error,
                co_online_exit_plan: plan,
            })
        }
    }
}

/// Lập kế hoạch thoát Cùng online tường minh (người dùng rời
/// phiên, heartbeat hiện diện mất ngoài request): kết thúc
/// lease hiện hành nếu còn `Active`, trả kế hoạch đánh dấu thu
/// hồi để thực thi trong cùng giao dịch.
///
/// Lease đã `Ended(PresenceUnavailable)` (mất hiện diện phát
/// hiện ở request/làm mới trước đó),
/// `Ended(OwnerApprovalExpired)` (phê duyệt chủ hết hạn/sai
/// gắn kết, cùng lớp denial sinh kế hoạch trong
/// [`authorize_ticket_session`]) hoặc `Ended(SessionEnded)`
/// (thoát tường minh thử lại) vẫn lập được kế hoạch để dấu
/// thu hồi không bị bỏ sót khi kế hoạch của lần xét trước
/// không được thực thi; dấu ghi trùng được domain khử bằng
/// `operation_id`. Lease terminal vì lý do khác (thu hồi, đã
/// bị thay) bị từ chối: dấu của các đường đó thuộc giao dịch
/// nguồn tương ứng, và lease đã bị thay nghĩa là phiên còn
/// sống bằng lease mới hơn — thoát phải xét trên lease hiện
/// hành đó. Lease `Expired` cũng bị từ chối ở hàm này vì nó
/// không mang bằng chứng hiện diện: mất hiện diện phát hiện
/// tại/sau hạn đi qua đường recovery hẹp
/// [`plan_expired_co_online_exit`] với ảnh chụp tường minh.
///
/// # Errors
///
/// [`CallerGuardError::LeaseNotCoOnlineActive`] khi lease không
/// phải Cùng online hoặc đã terminal vì lý do khác;
/// [`CallerGuardError::FenceRollback`] khi fence lùi so với
/// lease.
pub fn plan_co_online_exit(
    lease: &mut Lease,
    fence_at_revocation: SpaceFence,
    now: UnixSeconds,
) -> Result<CoOnlineExitPlan, CallerGuardError> {
    if !is_co_online(lease) {
        return Err(CallerGuardError::LeaseNotCoOnlineActive);
    }
    match lease.state() {
        LeaseState::Active => {
            let plan = co_online_exit_plan(lease, fence_at_revocation, now)?;
            lease.end();
            Ok(plan)
        }
        LeaseState::Ended(
            EndReason::PresenceUnavailable
            | EndReason::OwnerApprovalExpired
            | EndReason::SessionEnded,
        ) => co_online_exit_plan(lease, fence_at_revocation, now),
        _ => Err(CallerGuardError::LeaseNotCoOnlineActive),
    }
}

/// Lập lại kế hoạch thoát Cùng online khi mất hiện diện chỉ
/// được phát hiện tại/sau `expires_at` của lease (residual F1,
/// quyết định CTO bổ sung 20/12/2026): domain xét hết hạn
/// trước hiện diện nên [`authorize_ticket_session`] trả
/// `Expired` thay vì denial hiện diện, và
/// [`plan_co_online_exit`] từ chối lease `Expired` vì không
/// mang bằng chứng hiện diện. Không có đường này, dấu thu hồi
/// `Member` (ân hạn đọc H1, chặn phá hủy/cấp mới) bị bỏ sót
/// đúng ca mất hiện diện quanh biên hết hạn.
///
/// Đường recovery **hẹp**, mọi điều kiện phải đạt:
///
/// - lease Cùng online đã `Expired` lưu trữ (lease `Active`
///   quá hạn phải qua [`authorize_ticket_session`]/
///   `Lease::observe_expiry` trước) và `now >= expires_at`;
/// - ảnh chụp mới đọc phía server khẳng định hiện diện tường
///   minh `NotSatisfied` hoặc `Unknown` — `NotRequired` (hết
///   hạn tự nhiên) và mọi bằng chứng hợp lệ/khác, kể cả bằng
///   chứng đồng hiện diện/phê duyệt đã cũ ngoài cửa sổ, đều
///   bị từ chối: tầng gọi khẳng định lại hiện diện bằng kiểm
///   tra mới thành hai biến thể trên, không truyền bằng chứng
///   cũ để suy mất hiện diện;
/// - ảnh chụp đúng chủ thể của lease (space/tài khoản/thiết
///   bị) và fence ảnh chụp (`epoch`/`policy_version`) không
///   lùi so với lease; `fence_at_revocation` là fence sau bump
///   trục mở lại, không lùi so với lease như
///   [`plan_co_online_exit`].
///
/// Kế hoạch trả ra ghi dấu `Member` như thoát Cùng online
/// thường, thực thi trong cùng giao dịch CAS ghi lại lease
/// `Expired`; dấu ghi trùng khử bằng `operation_id` của
/// domain. Như recovery `Ended(PresenceUnavailable)`, không
/// tái dùng lease/kế hoạch cũ sau khi vào lại Cùng online
/// bằng lease mới: dấu muộn vẫn chặn vé phá hủy mới theo
/// sequence dấu.
///
/// # Errors
///
/// [`CallerGuardError::LeaseNotCoOnlineActive`] khi lease
/// không phải Cùng online `Expired` hoặc hiện diện không
/// tường minh `NotSatisfied`/`Unknown`;
/// [`CallerGuardError::BindingMismatch`] khi ảnh chụp lệch
/// chủ thể; [`CallerGuardError::FenceRollback`] khi fence ảnh
/// chụp hoặc fence sau chuyển trạng thái lùi so với lease;
/// [`CallerGuardError::RevocationPlanStale`] khi `now` trước
/// `expires_at` (đồng hồ lùi sau khi đã quan sát hết hạn).
pub fn plan_expired_co_online_exit(
    lease: &Lease,
    snapshot: &LeaseAuthorizationSnapshot,
    fence_at_revocation: SpaceFence,
    now: UnixSeconds,
) -> Result<CoOnlineExitPlan, CallerGuardError> {
    check_expired_presence_loss(lease, snapshot, now)?;
    co_online_exit_plan(lease, fence_at_revocation, now)
}

/// Ngữ cảnh đang xem phía server: đối tượng đang xem, đoạn
/// hiện tại đang phát và đoạn kế tiếp liền sau (nếu có). Suy
/// từ trạng thái phiên phát phía server, **không** lấy từ
/// nhãn/khai báo của máy khách. Constructor `pub(crate)`:
/// chỉ dựng trong lib crate này từ trạng thái server, ngoài
/// crate không tự khai ngữ cảnh đang xem được. Không
/// `Clone`/`Serialize`, `Debug` che.
pub struct ViewingContext {
    current_item: ItemId,
    current_segment: ByteRange,
    next_segment: Option<ByteRange>,
}

redacted_debug!(ViewingContext);

impl ViewingContext {
    /// Dựng ngữ cảnh trong lib crate từ trạng thái phiên phát
    /// phía server (`pub(crate)`, xem doc kiểu): đoạn kế, nếu
    /// có, phải bắt đầu đúng cuối
    /// đoạn hiện tại (đoạn kế tiếp thật, không phải đoạn xa
    /// tùy ý máy khách chỉ định). Mỗi đoạn dài tối đa
    /// [`TICKET_MAX_RANGE_BYTES`]: đoạn dài hơn biến mọi vị trí
    /// trong đối tượng thành đoạn hiện tại/kế, lách giới hạn
    /// prefetch (F3/F7).
    ///
    /// # Errors
    ///
    /// [`CallerGuardError::InvalidViewingContext`] khi đoạn kế
    /// không liền sau đoạn hiện tại hoặc đoạn nào vượt trần
    /// khoảng vé.
    // Chỉ fixture test dựng hôm nay; wiring cấp vé thật dựng trong lib
    // crate từ trạng thái server (`main.rs` chỉ `build_router`).
    // Allow scoped đúng constructor này, không module/crate.
    #[allow(dead_code)]
    pub(crate) fn new(
        current_item: ItemId,
        current_segment: ByteRange,
        next_segment: Option<ByteRange>,
    ) -> Result<Self, CallerGuardError> {
        if current_segment.len() > TICKET_MAX_RANGE_BYTES
            || next_segment.is_some_and(|next| next.len() > TICKET_MAX_RANGE_BYTES)
        {
            return Err(CallerGuardError::InvalidViewingContext);
        }
        if let Some(next) = next_segment
            && next.start() != current_segment.end()
        {
            return Err(CallerGuardError::InvalidViewingContext);
        }
        Ok(Self {
            current_item,
            current_segment,
            next_segment,
        })
    }

    #[must_use]
    pub const fn current_item(&self) -> ItemId {
        self.current_item
    }

    #[must_use]
    pub const fn current_segment(&self) -> ByteRange {
        self.current_segment
    }

    #[must_use]
    pub const fn next_segment(&self) -> Option<ByteRange> {
        self.next_segment
    }
}

/// Khoảng `range` nằm trọn trong `segment` hay không.
const fn range_within(range: ByteRange, segment: ByteRange) -> bool {
    range.start() >= segment.start() && range.end() <= segment.end()
}

/// Server tự suy mục đích vé đọc từ vị trí khoảng byte (F3/F7);
/// `client_label` là nhãn máy khách khai, **không** ảnh hưởng
/// kết quả — đổi nhãn không đổi mục đích và không mở được
/// khoảng ngoài vùng cho phép.
///
/// Định nghĩa chốt (fail-closed):
///
/// - `Interactive` chỉ cho khoảng nằm trọn trong **đoạn hiện
///   tại** của đối tượng đang xem. Tua tới vị trí khác phải
///   cập nhật ngữ cảnh đang xem phía server trước, rồi xin vé
///   cho đoạn hiện tại mới; khoảng tràn qua biên đoạn hiện tại
///   bị từ chối, tầng gọi tách tại biên đoạn.
/// - `Prefetch` chỉ cho khoảng nằm trọn trong **đoạn kế tiếp**
///   của đối tượng đang xem. Không có đoạn kế (cuối đối tượng)
///   thì không prefetch được.
/// - Đối tượng khác đối tượng đang xem, đoạn xa hơn đoạn kế,
///   khoảng tràn biên đoạn, hoặc vé đọc thiếu khoảng đều bị
///   từ chối bất kể nhãn.
/// - Thao tác ngoài `Read`: mục đích server suy ra luôn là
///   `Interactive` bất kể nhãn (ghi đối tượng mới không phải
///   đối tượng đang xem là hợp lệ); binding mang `Prefetch`
///   cho thao tác ngoài `Read` bị [`check_binding_purpose`]
///   từ chối vì lệch mục đích suy ra, và domain cũng chặn.
///   Thẩm quyền ghi do các lớp khác quyết, hàm này không cấp
///   quyền.
///
/// # Errors
///
/// [`CallerGuardError::WrongItem`] hoặc
/// [`CallerGuardError::OutsideViewingSegments`] theo định
/// nghĩa trên.
pub fn derive_ticket_purpose(
    viewing: &ViewingContext,
    operation: TicketOperation,
    item_id: ItemId,
    range: Option<ByteRange>,
    client_label: TicketPurpose,
) -> Result<TicketPurpose, CallerGuardError> {
    // Nhãn máy khách không bao giờ quyết định mục đích (F7).
    let _ = client_label;
    if operation != TicketOperation::Read {
        return Ok(TicketPurpose::Interactive);
    }
    if item_id != viewing.current_item {
        return Err(CallerGuardError::WrongItem);
    }
    let range = range.ok_or(CallerGuardError::OutsideViewingSegments)?;
    if range_within(range, viewing.current_segment) {
        return Ok(TicketPurpose::Interactive);
    }
    if let Some(next_segment) = viewing.next_segment
        && range_within(range, next_segment)
    {
        return Ok(TicketPurpose::Prefetch);
    }
    Err(CallerGuardError::OutsideViewingSegments)
}

/// Kiểm binding sắp cấp khớp mục đích server suy ra từ ngữ
/// cảnh đang xem: binding mang mục đích khác mục đích suy ra
/// (kể cả relabel prefetch thành interactive trong binding) bị
/// từ chối, không âm thầm sửa binding.
///
/// # Errors
///
/// Lỗi của [`derive_ticket_purpose`], hoặc
/// [`CallerGuardError::BindingMismatch`] khi
/// `binding.purpose` khác mục đích suy ra.
pub fn check_binding_purpose(
    viewing: &ViewingContext,
    binding: &TicketBinding,
    client_label: TicketPurpose,
) -> Result<TicketPurpose, CallerGuardError> {
    let derived = derive_ticket_purpose(
        viewing,
        binding.operation,
        binding.item_id,
        binding.range,
        client_label,
    )?;
    if binding.purpose != derived {
        return Err(CallerGuardError::BindingMismatch);
    }
    Ok(derived)
}

/// Giá trị kỳ vọng server đã cấp cho một lần trình vé (F4/F8):
/// challenge sinh mới bằng CSPRNG mỗi lần trình và body digest
/// của thân request kỳ vọng (thân rỗng cho request không thân),
/// gắn exact mọi trục của lần trình. Field `pub(crate)`: chỉ
/// dựng trong lib crate này từ bản ghi phía server, ngoài
/// crate không tự khai kỳ vọng được; sổ kỳ vọng kiểm cửa
/// sổ/trùng lặp khi đăng ký. Giữ `Clone`/`Copy` cho dùng
/// trong crate — cấm API `pub` trả giá trị này theo giá trị
/// trong tương lai mà không review lại, vì cầm được giá trị
/// là sao chép/remint được ngoài crate. `Debug` che.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExpectedPresentation {
    pub(crate) ticket_id: TicketId,
    pub(crate) account_id: AccountId,
    pub(crate) device_id: DeviceId,
    pub(crate) space_id: SpaceId,
    pub(crate) item_id: ItemId,
    pub(crate) operation: TicketOperation,
    pub(crate) method: TicketMethod,
    pub(crate) range: Option<ByteRange>,
    pub(crate) body_digest: BodyDigest,
    pub(crate) audience_digest: AudienceDigest,
    pub(crate) challenge_digest: ChallengeDigest,
    /// Giờ server cấp challenge.
    pub(crate) issued_at: UnixSeconds,
    /// Hạn trình: cửa sổ `issued_at <= now < expires_at`,
    /// độ dài không quá TTL vé [`TICKET_TTL_SECS`] giây.
    pub(crate) expires_at: UnixSeconds,
}

redacted_debug!(ExpectedPresentation);

/// Phần trình thực tế tại proxy/broker kèm challenge/body
/// digest máy khách trình, để đối chiếu exact với
/// [`ExpectedPresentation`]. Field `pub` + `Clone`/`Copy` cố
/// ý giữ nguyên: đây là dữ liệu máy khách trình lên, không
/// mang thẩm quyền — tài khoản/thiết bị trong claim là khai
/// báo bị đối chiếu exact với kỳ vọng phía server đã seal,
/// xác minh proof-of-possession phải chạy trước đối chiếu
/// sổ, và dựng/sao chép claim không chứng minh gì. `Debug`
/// che.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PresentationClaim {
    pub ticket_id: TicketId,
    pub account_id: AccountId,
    pub device_id: DeviceId,
    pub space_id: SpaceId,
    pub item_id: ItemId,
    pub operation: TicketOperation,
    pub method: TicketMethod,
    pub range: Option<ByteRange>,
    pub body_digest: BodyDigest,
    pub audience_digest: AudienceDigest,
    pub challenge_digest: ChallengeDigest,
}

redacted_debug!(PresentationClaim);

impl PresentationClaim {
    /// Khớp exact mọi trục với kỳ vọng hay không. Đột biến nhất
    /// quán cả phần trình lẫn payload ký vẫn lệch kỳ vọng phía
    /// server nên bị từ chối (F8).
    fn matches(&self, expected: &ExpectedPresentation) -> bool {
        self.ticket_id == expected.ticket_id
            && self.account_id == expected.account_id
            && self.device_id == expected.device_id
            && self.space_id == expected.space_id
            && self.item_id == expected.item_id
            && self.operation == expected.operation
            && self.method == expected.method
            && self.range == expected.range
            && self.body_digest == expected.body_digest
            && self.audience_digest == expected.audience_digest
            && self.challenge_digest == expected.challenge_digest
    }
}

/// Bằng chứng phần trình đã khớp exact kỳ vọng một lần dùng.
/// Đây **không** phải khẳng định proof-of-possession crypto:
/// tầng gọi còn phải xác minh chữ ký khóa thiết bị thật (ADR
/// G1/G2) trên đúng các giá trị này trước khi mint khẳng định
/// domain. Không `Clone`/`Serialize`, `Debug` che.
pub struct VerifiedExpectedPresentation {
    ticket_id: TicketId,
    challenge_digest: ChallengeDigest,
    body_digest: BodyDigest,
}

redacted_debug!(VerifiedExpectedPresentation);

impl VerifiedExpectedPresentation {
    #[must_use]
    pub const fn ticket_id(&self) -> TicketId {
        self.ticket_id
    }

    #[must_use]
    pub const fn challenge_digest(&self) -> ChallengeDigest {
        self.challenge_digest
    }

    #[must_use]
    pub const fn body_digest(&self) -> BodyDigest {
        self.body_digest
    }
}

/// Sổ kỳ vọng trình vé của **một tài khoản** (F4/F8): mỗi vé
/// tối đa một kỳ vọng đang chờ, mỗi challenge tối đa một kỳ
/// vọng đang chờ, trần mục đang chờ bằng trần vé outstanding
/// mỗi tài khoản [`TICKET_MAX_OUTSTANDING_PER_ACCOUNT`].
///
/// Một lần dùng theo nghĩa chặt: trình đúng thì tiêu hao,
/// trình sai/hết hạn của đúng tài khoản/thiết bị cũng **cháy**
/// mục kỳ vọng (không dò từng trường bằng nhiều lần trình),
/// trình lại exact sau đó là
/// [`CallerGuardError::ExpectedNotFound`]. Trình chéo tài
/// khoản/thiết bị hoặc vé không tồn tại không cháy mục và
/// không ghi nhận đồng hồ, để bên thứ ba chưa xác minh PoP
/// không phá kỳ vọng của nạn nhân chỉ bằng `ticket_id`. Mục hết hạn bị
/// purge khi đăng ký/trình/purge tường minh; challenge đã
/// purge không được tái dùng — tầng gọi sinh challenge mới
/// bằng CSPRNG mỗi lần trình, và domain giữ challenge đã tiêu
/// thụ để chặn replay khi tiêu thụ vé.
///
/// Sổ trong bộ nhớ của logic thuần: tầng gọi thật phải giữ sổ
/// nhất quán mạnh (một instance/vùng theo audience hoặc kho
/// dùng chung) để cùng kỳ vọng không trình được ở hai nơi;
/// lỗi kho fail-closed. Không `Clone`/`Serialize`, `Debug`
/// che.
pub struct ExpectedPresentationRegistry {
    account_id: AccountId,
    entries: Vec<ExpectedPresentation>,
    last_observed: Option<UnixSeconds>,
}

redacted_debug!(ExpectedPresentationRegistry);

impl ExpectedPresentationRegistry {
    /// Sổ rỗng cho một tài khoản.
    #[must_use]
    pub fn new(account_id: AccountId) -> Self {
        Self {
            account_id,
            entries: Vec::new(),
            last_observed: None,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    /// Số kỳ vọng đang chờ (kể cả mục đã hết hạn chưa purge).
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.entries.len()
    }

    /// Ghi nhận mốc đồng hồ, từ chối rollback fail-closed để
    /// mục hết hạn không hồi sinh khi đồng hồ lùi.
    fn observe_clock(&mut self, now: UnixSeconds) -> Result<(), CallerGuardError> {
        if let Some(last) = self.last_observed
            && now < last
        {
            return Err(CallerGuardError::ClockRollback);
        }
        self.last_observed = Some(now);
        Ok(())
    }

    /// Bỏ mọi mục đã hết hạn tại `now`, trả số mục đã bỏ.
    fn purge_expired_at(&mut self, now: UnixSeconds) -> usize {
        let before = self.entries.len();
        self.entries.retain(|entry| entry.expires_at > now);
        before - self.entries.len()
    }

    /// Purge tường minh mục hết hạn tại `now`.
    ///
    /// # Errors
    ///
    /// [`CallerGuardError::ClockRollback`] khi `now` lùi so với
    /// mốc đã quan sát.
    pub fn prune_expired(&mut self, now: UnixSeconds) -> Result<usize, CallerGuardError> {
        self.observe_clock(now)?;
        Ok(self.purge_expired_at(now))
    }

    /// Đăng ký kỳ vọng server vừa cấp. Mục hết hạn được purge
    /// trước khi xét trần/trùng lặp.
    ///
    /// # Errors
    ///
    /// [`CallerGuardError::ClockRollback`],
    /// [`CallerGuardError::ExpectedAccountMismatch`] khi kỳ
    /// vọng thuộc tài khoản khác,
    /// [`CallerGuardError::ExpectedWindowInvalid`] khi cửa sổ
    /// không dương/dài hơn TTL vé/đã hết hạn tại `now`/quan sát
    /// trong tương lai, [`CallerGuardError::ExpectedDuplicate`]
    /// khi trùng vé hoặc challenge đang chờ,
    /// [`CallerGuardError::ExpectedRegistryFull`] khi chạm trần
    /// mục đang chờ (không evict).
    pub fn register(
        &mut self,
        expected: ExpectedPresentation,
        now: UnixSeconds,
    ) -> Result<(), CallerGuardError> {
        // Kiểm tài khoản/cửa sổ trước khi ghi nhận đồng hồ/purge:
        // đăng ký không hợp lệ tại `now` tương lai xa không được
        // purge mục đang chờ hay đầu độc đồng hồ sổ.
        if expected.account_id != self.account_id {
            return Err(CallerGuardError::ExpectedAccountMismatch);
        }
        let window_secs = expected
            .expires_at
            .get()
            .checked_sub(expected.issued_at.get())
            .ok_or(CallerGuardError::ExpectedWindowInvalid)?;
        if window_secs <= 0
            || window_secs > TICKET_TTL_SECS
            || expected.issued_at > now
            || expected.expires_at <= now
        {
            return Err(CallerGuardError::ExpectedWindowInvalid);
        }
        self.observe_clock(now)?;
        self.purge_expired_at(now);
        if self.entries.iter().any(|entry| {
            entry.ticket_id == expected.ticket_id
                || entry.challenge_digest == expected.challenge_digest
        }) {
            return Err(CallerGuardError::ExpectedDuplicate);
        }
        if self.entries.len() >= TICKET_MAX_OUTSTANDING_PER_ACCOUNT as usize {
            return Err(CallerGuardError::ExpectedRegistryFull);
        }
        self.entries.push(expected);
        Ok(())
    }

    /// Đối chiếu phần trình với kỳ vọng và tiêu hao kỳ vọng
    /// đúng một lần, kể cả khi trình sai/hết hạn.
    ///
    /// # Errors
    ///
    /// [`CallerGuardError::ClockRollback`] (mục không cháy vì
    /// lỗi đồng hồ phía server),
    /// [`CallerGuardError::ExpectedNotFound`] khi không có kỳ
    /// vọng đang chờ cho vé này,
    /// [`CallerGuardError::ExpectedExpired`] khi ngoài cửa sổ
    /// kỳ vọng (mục cháy),
    /// [`CallerGuardError::ExpectedMismatch`] khi lệch bất kỳ
    /// trường nào (mục cháy).
    pub fn verify_and_consume(
        &mut self,
        claim: &PresentationClaim,
        now: UnixSeconds,
    ) -> Result<VerifiedExpectedPresentation, CallerGuardError> {
        // Rollback xét đọc-thuần trước: trình vé không tồn tại
        // hoặc chéo tài khoản/thiết bị (chưa xác minh PoP) không
        // ghi nhận đồng hồ và không cháy kỳ vọng của nạn nhân.
        if let Some(last) = self.last_observed
            && now < last
        {
            return Err(CallerGuardError::ClockRollback);
        }
        let index = self
            .entries
            .iter()
            .position(|entry| entry.ticket_id == claim.ticket_id)
            .ok_or(CallerGuardError::ExpectedNotFound)?;
        if claim.account_id != self.entries[index].account_id
            || claim.device_id != self.entries[index].device_id
        {
            return Err(CallerGuardError::ExpectedMismatch);
        }
        self.observe_clock(now)?;
        // Cháy mục trước mọi kiểm tra nội dung còn lại: một lần
        // trình đúng chủ thể, đúng hay sai, là hết kỳ vọng.
        let expected = self.entries.swap_remove(index);
        if now < expected.issued_at || now >= expected.expires_at {
            return Err(CallerGuardError::ExpectedExpired);
        }
        if !claim.matches(&expected) {
            return Err(CallerGuardError::ExpectedMismatch);
        }
        Ok(VerifiedExpectedPresentation {
            ticket_id: expected.ticket_id,
            challenge_digest: expected.challenge_digest,
            body_digest: expected.body_digest,
        })
    }
}

/// Giấy phép phục vụ chunk tiếp theo: đúng
/// [`ChunkPermit::len`] byte, không hơn. Tầng gọi phải xét lại
/// deadline vé trước chunk kế tiếp
/// ([`ChunkPermit::must_recheck_deadline`]) và cắt socket tại
/// deadline; permit không bảo đảm byte giao xong trước
/// deadline qua socket thật (residual F10 đo ở staging).
/// Không `Clone`/`Serialize`, `Debug` che.
pub struct ChunkPermit {
    len: u64,
    deadline: UnixSeconds,
}

redacted_debug!(ChunkPermit);

impl ChunkPermit {
    /// Số byte được phép phục vụ trong chunk này.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }

    /// Deadline vé mà permit này bị chặn bởi.
    #[must_use]
    pub const fn deadline(&self) -> UnixSeconds {
        self.deadline
    }

    /// Luôn `true`: mỗi chunk phải qua [`chunk_permit`] với
    /// `now` mới, không tái dùng permit cũ cho chunk sau.
    #[must_use]
    pub const fn must_recheck_deadline(&self) -> bool {
        true
    }
}

/// Cấp permit chunk tại `now` (F10): trần
/// [`TRANSFER_CHUNK_PERMIT_MAX_BYTES`] byte, không vượt phần
/// range còn lại, và co lại theo ngân sách deadline
/// `min_bytes_per_sec × (deadline - now)` với tốc độ tối thiểu
/// tầng gọi khai — chunk được cấp phép, ở tốc độ tối thiểu đó,
/// giao xong không quá deadline theo độ phân giải giây. Tốc độ
/// thật chậm hơn khai báo thì byte qua socket sau deadline là
/// residual tầng gọi cắt socket + đo staging, không phải
/// permit này bảo đảm. Ngân sách deadline là trần kích thước
/// **một** chunk, không phải rate-limit tổng: nhiều chunk
/// trong cùng một giây vẫn bị chốt bởi trần 1 MiB/chunk, phần
/// range còn lại của vé và xét lại deadline trước mỗi chunk.
/// Permit song song cho cùng vé (nhiều chunk in-flight cùng
/// lúc) cộng dồn vượt ngân sách deadline của một chunk: tầng
/// gọi phải tuần tự hóa chunk theo vé hoặc tự theo dõi tổng
/// byte in-flight, permit thuần không giữ trạng thái đó.
///
/// Gọi lại hàm này trước **mỗi** chunk với `now` giờ server
/// mới và phần range còn lại mới; permit cũ không dùng lại.
///
/// # Errors
///
/// [`CallerGuardError::DeadlineReached`] khi `now >= deadline`
/// (permit 0 byte, kể cả chunk yêu cầu 0),
/// [`CallerGuardError::InvalidChunk`] khi yêu cầu 0 byte, phần
/// còn lại bằng 0, hoặc tốc độ tối thiểu khai bằng 0.
pub fn chunk_permit(
    requested_len: u64,
    remaining_range_len: u64,
    now: UnixSeconds,
    deadline: UnixSeconds,
    min_bytes_per_sec: u64,
) -> Result<ChunkPermit, CallerGuardError> {
    if now >= deadline {
        return Err(CallerGuardError::DeadlineReached);
    }
    if requested_len == 0 || remaining_range_len == 0 || min_bytes_per_sec == 0 {
        return Err(CallerGuardError::InvalidChunk);
    }
    // Hiệu bằng i128: biên i64::MIN/i64::MAX không tràn.
    let seconds_left = u128::try_from(i128::from(deadline.get()) - i128::from(now.get()))
        .map_err(|_| CallerGuardError::DeadlineReached)?;
    let deadline_budget = u128::from(min_bytes_per_sec) * seconds_left;
    let capped = requested_len
        .min(remaining_range_len)
        .min(TRANSFER_CHUNK_PERMIT_MAX_BYTES);
    // Ngân sách deadline ít nhất 1 byte (tốc độ >= 1, còn ít
    // nhất 1 giây) nên permit không bao giờ rỗng ở đây.
    let len = u128::from(capped).min(deadline_budget);
    let len = u64::try_from(len).map_err(|_| CallerGuardError::InvalidChunk)?;
    if len == 0 {
        return Err(CallerGuardError::InvalidChunk);
    }
    Ok(ChunkPermit { len, deadline })
}

#[cfg(test)]
mod tests {
    use super::*;
    use duovault_domain::access_ticket::{
        AccessTicketPolicy, CiphertextDigest, DestructiveCheckKind, ManifestVersion,
        MembershipVersion, ObjectVersion, StateVersion, TicketIssueSnapshot, TicketObjectKind,
        TicketPresentation, VerifiedDestructiveExecutionAssertion,
        VerifiedProofOfPossessionAssertion,
    };
    use duovault_domain::cto_policy::TICKET_MAX_RANGE_BYTES;
    use duovault_domain::ids::{LeaseId, OwnerApprovalId};
    use duovault_domain::lease::{
        AccountState, CoOnlineRequirement, CoPresenceEvidence, DeviceState, EndReason,
        EntryAuthentication, EntryAuthenticationEvidence, LeasePolicy, LeasePolicyError,
        MembershipState, OwnerApprovalEvidence, PolicyVersion,
    };
    use duovault_domain::lifecycle::{DeleteMode, LifecycleSnapshot, SpaceLifecycle};
    use duovault_domain::permission::{DeviceContext, MemberPermissions};
    use duovault_domain::sensitive_action::AccountRestriction;
    use duovault_domain::space::{Epoch, Role};
    use duovault_domain::status::SpaceStatus;
    use uuid::Uuid;

    const T0: i64 = 1_700_000_000;
    const MIB: u64 = 1024 * 1024;

    fn at(offset_secs: i64) -> UnixSeconds {
        UnixSeconds::new(T0 + offset_secs)
    }

    fn id<T>(n: u128, from_uuid: fn(Uuid) -> Option<T>) -> T {
        from_uuid(Uuid::from_u128(n)).expect("định danh giả khác nil")
    }

    fn viewer() -> AccountId {
        id(2, AccountId::from_uuid)
    }
    fn owner() -> AccountId {
        id(31, AccountId::from_uuid)
    }
    fn device() -> DeviceId {
        id(3, DeviceId::from_uuid)
    }
    fn other_device() -> DeviceId {
        id(32, DeviceId::from_uuid)
    }
    fn space() -> SpaceId {
        id(1, SpaceId::from_uuid)
    }
    fn session() -> SessionId {
        id(4, SessionId::from_uuid)
    }
    fn item() -> ItemId {
        id(51, ItemId::from_uuid)
    }
    fn other_item() -> ItemId {
        id(52, ItemId::from_uuid)
    }
    fn lease_id() -> LeaseId {
        id(100, LeaseId::from_uuid)
    }
    fn ticket_id(n: u128) -> TicketId {
        id(20_000 + n, TicketId::from_uuid)
    }
    fn operation_id(n: u128) -> TicketOperationId {
        id(10_000 + n, TicketOperationId::from_uuid)
    }

    fn fence() -> SpaceFence {
        SpaceFence {
            epoch: Epoch::INITIAL,
            policy_version: PolicyVersion::new(1),
            membership_version: MembershipVersion::INITIAL,
            manifest_version: ManifestVersion::INITIAL,
            state_version: StateVersion::INITIAL,
        }
    }

    /// Fence sau bump epoch khi thoát Cùng online.
    fn fence_after_exit() -> SpaceFence {
        SpaceFence {
            epoch: Epoch::from_raw(2).expect("epoch giả"),
            ..fence()
        }
    }

    fn co_presence(observed_at: UnixSeconds, valid_until: UnixSeconds) -> PresenceEvidence {
        PresenceEvidence::BothAppsOnline(CoPresenceEvidence::new(
            viewer(),
            device(),
            space(),
            owner(),
            other_device(),
            observed_at,
            valid_until,
        ))
    }

    fn owner_approval(observed_at: UnixSeconds, valid_until: UnixSeconds) -> PresenceEvidence {
        PresenceEvidence::OwnerApproved(OwnerApprovalEvidence::new(
            id(5, OwnerApprovalId::from_uuid),
            session(),
            space(),
            viewer(),
            device(),
            owner(),
            observed_at,
            valid_until,
        ))
    }

    fn snapshot(presence: PresenceEvidence) -> LeaseAuthorizationSnapshot {
        LeaseAuthorizationSnapshot {
            space_id: space(),
            account_id: viewer(),
            device_id: device(),
            account: AccountState::Active,
            membership: MembershipState::Active(Role::Member),
            member_permissions: MemberPermissions {
                can_view: true,
                can_add: true,
                can_delete_own_items: true,
                can_delete_space: false,
            },
            device: DeviceState::Active(DeviceContext::Primary),
            status: Some(SpaceStatus::Active),
            epoch: Epoch::INITIAL,
            policy_version: PolicyVersion::new(1),
            access_mode: AccessMode::CoOnline(CoOnlineRequirement::BothAppsOnline),
            space_deadline: None,
            presence,
        }
    }

    fn fresh_snapshot(now: UnixSeconds) -> LeaseAuthorizationSnapshot {
        snapshot(co_presence(now, UnixSeconds::new(now.get() + 60)))
    }

    fn entry_authentication() -> EntryAuthentication {
        EntryAuthentication::Satisfied(EntryAuthenticationEvidence::new(
            viewer(),
            device(),
            space(),
            session(),
            at(0),
            at(300),
        ))
    }

    fn issue_lease_with(snapshot: LeaseAuthorizationSnapshot) -> Lease {
        Lease::issue(
            lease_id(),
            session(),
            snapshot,
            entry_authentication(),
            LeasePolicy::cto().expect("chính sách lease CTO"),
            at(0),
        )
        .expect("cấp lease giả")
    }

    fn issue_lease() -> Lease {
        issue_lease_with(fresh_snapshot(at(0)))
    }

    fn ticket_aggregate(account_id: AccountId) -> AccountAccessTickets {
        AccountAccessTickets::create(account_id, AccessTicketPolicy::cto(), at(0))
            .expect("aggregate vé giả")
    }

    fn lifecycle() -> SpaceLifecycle {
        SpaceLifecycle::new(
            space(),
            owner(),
            Some(viewer()),
            DeleteMode::Immediate,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            at(0),
        )
        .expect("vòng đời giả")
    }

    fn binding(
        n: u128,
        operation: TicketOperation,
        purpose: TicketPurpose,
        range: Option<ByteRange>,
    ) -> TicketBinding {
        TicketBinding {
            ticket_id: ticket_id(n),
            account_id: viewer(),
            device_id: device(),
            lease_id: lease_id(),
            space_id: space(),
            item_id: item(),
            object_kind: TicketObjectKind::Original,
            object_version: ObjectVersion::INITIAL,
            ciphertext_digest: CiphertextDigest::from_parts(1, [7; 32]).expect("digest giả"),
            object_ciphertext_size: ByteCount::new(8 * TICKET_MAX_RANGE_BYTES),
            operation,
            purpose,
            method: operation.method(),
            range,
            audience_digest: AudienceDigest::from_parts(1, [9; 32]).expect("digest giả"),
            fence: fence(),
        }
    }

    fn issue_ticket(
        tickets: &mut AccountAccessTickets,
        lifecycle: &SpaceLifecycle,
        binding: TicketBinding,
        op: u128,
        now: UnixSeconds,
    ) -> Result<AccessTicketOutcome, AccessTicketError> {
        let issue_snapshot = TicketIssueSnapshot {
            lifecycle: LifecycleSnapshot {
                space_id: space(),
                actor: viewer(),
                device_id: device(),
                account: AccountState::Active,
                membership: MembershipState::Active(Role::Member),
                member_permissions: MemberPermissions {
                    can_view: true,
                    can_add: true,
                    can_delete_own_items: true,
                    can_delete_space: false,
                },
                device: DeviceState::Active(DeviceContext::Primary),
                expected_owner: owner(),
                expected_member: Some(viewer()),
                epoch: Epoch::INITIAL,
                policy_version: PolicyVersion::new(1),
                restriction: AccountRestriction::None,
            },
            added_by_actor: true,
        };
        let session_snapshot = TicketSessionSnapshot {
            lease_id: lease_id(),
            account_id: viewer(),
            device_id: device(),
            space_id: space(),
            state: TicketSessionState::Active,
        };
        tickets.issue(
            lifecycle,
            &issue_snapshot,
            &session_snapshot,
            operation_id(op),
            binding,
            now,
        )
    }

    /// Tiêu thụ vé bằng khẳng định giả khớp exact (dữ liệu giả,
    /// không crypto): chỉ để xét ân hạn/chặn của dấu thu hồi.
    fn consume_ticket(
        tickets: &mut AccountAccessTickets,
        binding: &TicketBinding,
        op: u128,
        challenge_byte: u8,
        now: UnixSeconds,
    ) -> Result<AccessTicketOutcome, AccessTicketError> {
        let body = BodyDigest::from_parts(1, [3; 32]).expect("digest giả");
        let presentation = TicketPresentation {
            ticket_id: binding.ticket_id,
            method: binding.method,
            range: binding.range,
            body_digest: body,
            audience_digest: binding.audience_digest,
        };
        let pop = VerifiedProofOfPossessionAssertion::from_server_verification(
            binding.ticket_id,
            binding.account_id,
            binding.device_id,
            binding.space_id,
            binding.item_id,
            binding.operation,
            binding.method,
            binding.range,
            body,
            binding.audience_digest,
            binding.fence.membership_version,
            binding.fence.epoch,
            binding.fence.policy_version,
            binding.object_version,
            binding.ciphertext_digest,
            ChallengeDigest::from_parts(1, [challenge_byte; 32]).expect("digest giả"),
            now,
            UnixSeconds::new(now.get() + 10),
        );
        let destructive = matches!(
            binding.operation,
            TicketOperation::Overwrite | TicketOperation::Delete
        )
        .then(|| {
            VerifiedDestructiveExecutionAssertion::from_server_verification(
                binding.ticket_id,
                binding.operation,
                binding.account_id,
                binding.device_id,
                binding.space_id,
                binding.item_id,
                DestructiveCheckKind::OnlineCheck,
                binding.fence,
                AccountState::Active,
                MembershipState::Active(Role::Member),
                DeviceState::Active(DeviceContext::Primary),
                TicketSessionState::Active,
                now,
                UnixSeconds::new(now.get() + 10),
            )
        });
        tickets.consume(operation_id(op), presentation, pop, destructive, now)
    }

    fn range(start: u64, len: u64) -> ByteRange {
        ByteRange::new(start, len).expect("khoảng giả")
    }

    #[test]
    fn clock_skew_boundaries_and_extremes() {
        for offset in [-120, -1, 0, 1, 120] {
            assert_eq!(
                classify_clock_skew(at(offset), at(0)),
                ClockSkew::WithinTolerance,
                "offset {offset}"
            );
        }
        for offset in [-600, -121, 121, 600] {
            assert_eq!(
                classify_clock_skew(at(offset), at(0)),
                ClockSkew::Flagged,
                "offset {offset}"
            );
        }
        assert_eq!(
            classify_clock_skew(UnixSeconds::new(i64::MAX), UnixSeconds::new(i64::MIN)),
            ClockSkew::Flagged
        );
        assert_eq!(
            classify_clock_skew(UnixSeconds::new(i64::MIN), UnixSeconds::new(i64::MIN)),
            ClockSkew::WithinTolerance
        );
    }

    #[test]
    fn presence_window_caps_and_freshness() {
        // Đồng hiện diện: đúng trần 60 giây đạt, 61 giây bị chặn.
        assert_eq!(
            check_presence_evidence_window(co_presence(at(0), at(60)), at(0)),
            Ok(())
        );
        assert_eq!(
            check_presence_evidence_window(co_presence(at(0), at(59)), at(58)),
            Ok(())
        );
        assert_eq!(
            check_presence_evidence_window(co_presence(at(0), at(61)), at(0)),
            Err(CallerGuardError::PresenceEvidenceWindowTooLong)
        );
        assert_eq!(
            check_presence_evidence_window(co_presence(at(0), at(100_000)), at(0)),
            Err(CallerGuardError::PresenceEvidenceWindowTooLong)
        );
        // Cửa sổ không dương tại now là bằng chứng đã hết hiệu
        // lực (độ tươi xét trước trần cửa sổ).
        assert_eq!(
            check_presence_evidence_window(co_presence(at(10), at(10)), at(10)),
            Err(CallerGuardError::PresenceEvidenceStale)
        );
        assert_eq!(
            check_presence_evidence_window(co_presence(at(10), at(9)), at(10)),
            Err(CallerGuardError::PresenceEvidenceStale)
        );
        // Vừa cũ vừa dài cửa sổ: Stale, không dừng ở lỗi trần.
        assert_eq!(
            check_presence_evidence_window(co_presence(at(-100_000), at(-1)), at(0)),
            Err(CallerGuardError::PresenceEvidenceStale)
        );
        // Cũ: quan sát trong tương lai / hết hiệu lực tại now.
        assert_eq!(
            check_presence_evidence_window(co_presence(at(1), at(61)), at(0)),
            Err(CallerGuardError::PresenceEvidenceStale)
        );
        assert_eq!(
            check_presence_evidence_window(co_presence(at(0), at(60)), at(60)),
            Err(CallerGuardError::PresenceEvidenceStale)
        );
        // Phê duyệt chủ: trần 300 giây.
        assert_eq!(
            check_presence_evidence_window(owner_approval(at(0), at(300)), at(0)),
            Ok(())
        );
        assert_eq!(
            check_presence_evidence_window(owner_approval(at(0), at(301)), at(0)),
            Err(CallerGuardError::PresenceEvidenceWindowTooLong)
        );
        assert_eq!(
            check_presence_evidence_window(owner_approval(at(0), at(300)), at(300)),
            Err(CallerGuardError::PresenceEvidenceStale)
        );
        // Không có cửa sổ: guard không quyết, domain quyết.
        for evidence in [
            PresenceEvidence::NotRequired,
            PresenceEvidence::NotSatisfied,
            PresenceEvidence::Unknown,
        ] {
            assert_eq!(check_presence_evidence_window(evidence, at(0)), Ok(()));
        }
    }

    #[test]
    fn authorize_session_derives_snapshot_from_current_lease() {
        let mut lease = issue_lease();
        let outcome = authorize_ticket_session(
            &mut lease,
            &fresh_snapshot(at(10)),
            session(),
            fence_after_exit(),
            at(10),
        )
        .expect("guard đạt");
        let SessionAuthorization::Authorized(derived) = outcome else {
            panic!("phải được cấp phiên");
        };
        assert_eq!(derived.authorized_at(), at(10));
        let good = binding(
            1,
            TicketOperation::Read,
            TicketPurpose::Interactive,
            Some(range(0, MIB)),
        );
        assert_eq!(derived.check_binding(&good), Ok(()));
        let mut stale_lease = good;
        stale_lease.lease_id = id(101, LeaseId::from_uuid);
        assert_eq!(
            derived.check_binding(&stale_lease),
            Err(CallerGuardError::BindingMismatch)
        );
        let mut wrong_device = good;
        wrong_device.device_id = other_device();
        assert_eq!(
            derived.check_binding(&wrong_device),
            Err(CallerGuardError::BindingMismatch)
        );
        let session_snapshot = derived
            .into_snapshot_at(at(10))
            .expect("cùng giây xét thẩm quyền");
        assert_eq!(session_snapshot.lease_id, lease_id());
        assert_eq!(session_snapshot.account_id, viewer());
        assert_eq!(session_snapshot.device_id, device());
        assert_eq!(session_snapshot.space_id, space());
        assert_eq!(session_snapshot.state, TicketSessionState::Active);
    }

    #[test]
    fn authorize_session_long_presence_window_blocked_lease_kept() {
        let mut lease = issue_lease();
        let long_window = snapshot(co_presence(at(0), at(100_000)));
        assert_eq!(
            authorize_ticket_session(
                &mut lease,
                &long_window,
                session(),
                fence_after_exit(),
                at(10)
            )
            .map(|_| ()),
            Err(CallerGuardError::PresenceEvidenceWindowTooLong)
        );
        // Lease không bị kết thúc vì bằng chứng tầng gọi dựng sai
        // trần; bằng chứng tươi đúng trần xét lại được.
        assert_eq!(lease.state(), LeaseState::Active);
        assert!(matches!(
            authorize_ticket_session(
                &mut lease,
                &fresh_snapshot(at(10)),
                session(),
                fence_after_exit(),
                at(10)
            ),
            Ok(SessionAuthorization::Authorized(_))
        ));
    }

    #[test]
    fn authorize_session_fence_rollback_rejected() {
        let mut lease = issue_lease();
        let mut rolled_back = fence();
        rolled_back.epoch = Epoch::INITIAL;
        rolled_back.policy_version = PolicyVersion::new(0);
        assert_eq!(
            authorize_ticket_session(
                &mut lease,
                &fresh_snapshot(at(10)),
                session(),
                rolled_back,
                at(10)
            )
            .map(|_| ()),
            Err(CallerGuardError::FenceRollback)
        );
        assert_eq!(lease.state(), LeaseState::Active);
    }

    /// F1/F6 tích hợp domain: mất hiện diện kết thúc lease, kế
    /// hoạch dấu Member ân hạn vé đọc cũ trong H1, chặn vé phá
    /// hủy cũ và chặn cấp vé mới.
    #[test]
    fn presence_loss_plan_graces_read_blocks_destructive_and_new_issue() {
        let lifecycle = lifecycle();
        let mut tickets = ticket_aggregate(viewer());
        let read = binding(
            1,
            TicketOperation::Read,
            TicketPurpose::Prefetch,
            Some(range(0, 64 * MIB)),
        );
        let delete = binding(2, TicketOperation::Delete, TicketPurpose::Interactive, None);
        issue_ticket(&mut tickets, &lifecycle, read, 1, at(0)).expect("cấp vé đọc");
        issue_ticket(&mut tickets, &lifecycle, delete, 2, at(0)).expect("cấp vé xóa");

        let mut lease = issue_lease();
        // Ảnh chụp Active cũ không được cache: lần xét này hiện
        // diện đã mất nên phải từ chối kèm kế hoạch.
        let lost = snapshot(PresenceEvidence::NotSatisfied);
        let outcome =
            authorize_ticket_session(&mut lease, &lost, session(), fence_after_exit(), at(10))
                .expect("guard xét");
        let SessionAuthorization::Denied {
            error,
            co_online_exit_plan: Some(plan),
        } = outcome
        else {
            panic!("mất hiện diện phải bị từ chối kèm kế hoạch");
        };
        assert!(matches!(
            error,
            LeaseRequestError::Denied(LeaseDenial::PresenceNotSatisfied)
        ));
        assert_eq!(
            lease.state(),
            LeaseState::Ended(EndReason::PresenceUnavailable)
        );
        assert_eq!(plan.scope(), RevocationScope::Member { space_id: space() });
        assert_eq!(plan.account_id(), viewer());
        assert_eq!(plan.space_id(), space());
        assert!(plan.requires_fence_bump_before_reissue());
        assert_eq!(plan.committed_at(), at(10));

        // Thực thi muộn bị từ chối, không ghi lùi ngày.
        assert_eq!(
            plan.apply(&mut tickets, operation_id(3), &[], at(11))
                .map(|_| ()),
            Err(CoOnlineExitApplyError::Guard(
                CallerGuardError::RevocationPlanStale
            ))
        );
        plan.apply(&mut tickets, operation_id(3), &[], at(10))
            .expect("ghi dấu đúng giờ");
        // Thử lại exact nhận AlreadyApplied, không dấu thứ hai.
        assert!(matches!(
            plan.apply(&mut tickets, operation_id(3), &[], at(10)),
            Ok(AccessTicketOutcome::AlreadyApplied { .. })
        ));
        assert_eq!(tickets.revocation_mark_count(), 1);

        // Vé đọc cũ ân hạn trong hạn, đặt chỗ H1 toàn khoảng.
        consume_ticket(&mut tickets, &read, 4, 1, at(20)).expect("vé đọc ân hạn");
        assert_eq!(tickets.post_revocation_reserved().get(), 64 * MIB);
        // Vé phá hủy cũ bị chặn sau dấu.
        assert_eq!(
            consume_ticket(&mut tickets, &delete, 5, 2, at(20)).map(|_| ()),
            Err(AccessTicketError::RevocationBlocked)
        );
        // Cấp vé mới bị chặn dù ảnh chụp phiên khai Active.
        let new_read = binding(
            3,
            TicketOperation::Read,
            TicketPurpose::Interactive,
            Some(range(0, MIB)),
        );
        assert_eq!(
            issue_ticket(&mut tickets, &lifecycle, new_read, 6, at(20)).map(|_| ()),
            Err(AccessTicketError::RevocationBlocked)
        );
    }

    #[test]
    fn presence_unknown_and_stale_evidence_also_plan_exit() {
        for presence in [
            PresenceEvidence::Unknown,
            // Bằng chứng hết hiệu lực: đi qua domain để lease kết
            // thúc + kế hoạch, không dừng ở lỗi guard.
            co_presence(at(-30), at(30)),
            // Vừa hết hiệu lực vừa dài cửa sổ quá trần F9: vẫn
            // phải kết thúc lease + kế hoạch, không giữ Active.
            co_presence(at(-100_000), at(30)),
        ] {
            let mut lease = issue_lease();
            let outcome = authorize_ticket_session(
                &mut lease,
                &snapshot(presence),
                session(),
                fence_after_exit(),
                at(30),
            )
            .expect("guard xét");
            assert!(matches!(
                outcome,
                SessionAuthorization::Denied {
                    co_online_exit_plan: Some(_),
                    ..
                }
            ));
            assert_eq!(
                lease.state(),
                LeaseState::Ended(EndReason::PresenceUnavailable)
            );
        }
    }

    #[test]
    fn non_presence_denial_has_no_exit_plan() {
        let mut lease = issue_lease();
        let mut not_member = fresh_snapshot(at(10));
        not_member.membership = MembershipState::NotMember;
        let outcome = authorize_ticket_session(
            &mut lease,
            &not_member,
            session(),
            fence_after_exit(),
            at(10),
        )
        .expect("guard xét");
        assert!(matches!(
            outcome,
            SessionAuthorization::Denied {
                co_online_exit_plan: None,
                ..
            }
        ));
    }

    #[test]
    fn plan_co_online_exit_voluntary_retry_and_rejections() {
        let mut lease = issue_lease();
        let plan = plan_co_online_exit(&mut lease, fence_after_exit(), at(10)).expect("thoát");
        assert_eq!(lease.state(), LeaseState::Ended(EndReason::SessionEnded));
        assert_eq!(plan.scope(), RevocationScope::Member { space_id: space() });
        // Thử lại thoát vẫn lập được kế hoạch (dấu khử trùng ở
        // domain bằng operation_id).
        let retry = plan_co_online_exit(&mut lease, fence_after_exit(), at(10)).expect("thử lại");
        assert_eq!(retry.committed_at(), at(10));

        // Fence lùi bị từ chối và lease giữ nguyên.
        let mut lease = issue_lease();
        let mut rolled_back = fence_after_exit();
        rolled_back.policy_version = PolicyVersion::new(0);
        assert_eq!(
            plan_co_online_exit(&mut lease, rolled_back, at(10)).map(|_| ()),
            Err(CallerGuardError::FenceRollback)
        );
        assert_eq!(lease.state(), LeaseState::Active);

        // Lease đã thu hồi tường minh: dấu thuộc giao dịch nguồn.
        let mut lease = issue_lease();
        lease.revoke(duovault_domain::lease::RevocationReason::Explicit);
        assert_eq!(
            plan_co_online_exit(&mut lease, fence_after_exit(), at(10)).map(|_| ()),
            Err(CallerGuardError::LeaseNotCoOnlineActive)
        );
    }

    #[test]
    fn exit_plan_apply_wrong_account_rejected() {
        let mut lease = issue_lease();
        let plan = plan_co_online_exit(&mut lease, fence_after_exit(), at(10)).expect("thoát");
        let mut other_tickets = ticket_aggregate(owner());
        assert_eq!(
            plan.apply(&mut other_tickets, operation_id(1), &[], at(10))
                .map(|_| ()),
            Err(CoOnlineExitApplyError::Guard(
                CallerGuardError::BindingMismatch
            ))
        );
        assert_eq!(other_tickets.revocation_mark_count(), 0);
    }

    fn viewing() -> ViewingContext {
        ViewingContext::new(item(), range(0, 64 * MIB), Some(range(64 * MIB, 64 * MIB)))
            .expect("ngữ cảnh giả")
    }

    #[test]
    fn viewing_context_requires_contiguous_next_segment() {
        assert!(ViewingContext::new(item(), range(0, MIB), None).is_ok());
        for next in [range(MIB + 1, MIB), range(0, MIB), range(MIB / 2, MIB)] {
            assert_eq!(
                ViewingContext::new(item(), range(0, MIB), Some(next)).map(|_| ()),
                Err(CallerGuardError::InvalidViewingContext)
            );
        }
    }

    #[test]
    fn purpose_derived_from_position_not_client_label() {
        let viewing = viewing();
        for label in [TicketPurpose::Interactive, TicketPurpose::Prefetch] {
            // Đoạn hiện tại: Interactive bất kể nhãn.
            assert_eq!(
                derive_ticket_purpose(
                    &viewing,
                    TicketOperation::Read,
                    item(),
                    Some(range(0, MIB)),
                    label
                ),
                Ok(TicketPurpose::Interactive)
            );
            assert_eq!(
                derive_ticket_purpose(
                    &viewing,
                    TicketOperation::Read,
                    item(),
                    Some(range(63 * MIB, MIB)),
                    label
                ),
                Ok(TicketPurpose::Interactive)
            );
            // Đoạn kế: Prefetch bất kể nhãn (chống relabel).
            assert_eq!(
                derive_ticket_purpose(
                    &viewing,
                    TicketOperation::Read,
                    item(),
                    Some(range(64 * MIB, MIB)),
                    label
                ),
                Ok(TicketPurpose::Prefetch)
            );
            assert_eq!(
                derive_ticket_purpose(
                    &viewing,
                    TicketOperation::Read,
                    item(),
                    Some(range(64 * MIB, 64 * MIB)),
                    label
                ),
                Ok(TicketPurpose::Prefetch)
            );
            // Đối tượng khác: từ chối bất kể nhãn.
            assert_eq!(
                derive_ticket_purpose(
                    &viewing,
                    TicketOperation::Read,
                    other_item(),
                    Some(range(0, MIB)),
                    label
                ),
                Err(CallerGuardError::WrongItem)
            );
            // Đoạn xa, tràn biên đoạn, thiếu khoảng: từ chối.
            for bad in [
                Some(range(128 * MIB, MIB)),
                Some(range(63 * MIB, 2 * MIB)),
                Some(range(127 * MIB, 2 * MIB)),
                None,
            ] {
                assert_eq!(
                    derive_ticket_purpose(&viewing, TicketOperation::Read, item(), bad, label),
                    Err(CallerGuardError::OutsideViewingSegments)
                );
            }
        }
        // Cuối đối tượng không có đoạn kế: không prefetch được.
        let last = ViewingContext::new(item(), range(0, MIB), None).expect("ngữ cảnh giả");
        assert_eq!(
            derive_ticket_purpose(
                &last,
                TicketOperation::Read,
                item(),
                Some(range(MIB, MIB)),
                TicketPurpose::Prefetch
            ),
            Err(CallerGuardError::OutsideViewingSegments)
        );
        // Ngoài Read: mục đích suy ra luôn Interactive bất kể
        // nhãn, kể cả đối tượng mới; binding Prefetch ngoài
        // Read bị check_binding_purpose chặn (test dưới).
        for operation in [
            TicketOperation::Write,
            TicketOperation::Overwrite,
            TicketOperation::Delete,
        ] {
            for label in [TicketPurpose::Interactive, TicketPurpose::Prefetch] {
                assert_eq!(
                    derive_ticket_purpose(
                        &viewing,
                        operation,
                        other_item(),
                        Some(range(0, MIB)),
                        label
                    ),
                    Ok(TicketPurpose::Interactive)
                );
            }
        }
    }

    #[test]
    fn binding_purpose_must_match_derived() {
        let viewing = viewing();
        let prefetch = binding(
            1,
            TicketOperation::Read,
            TicketPurpose::Prefetch,
            Some(range(64 * MIB, MIB)),
        );
        assert_eq!(
            check_binding_purpose(&viewing, &prefetch, TicketPurpose::Interactive),
            Ok(TicketPurpose::Prefetch)
        );
        // Binding relabel đoạn kế thành Interactive bị từ chối.
        let mut relabeled = prefetch;
        relabeled.purpose = TicketPurpose::Interactive;
        assert_eq!(
            check_binding_purpose(&viewing, &relabeled, TicketPurpose::Interactive),
            Err(CallerGuardError::BindingMismatch)
        );
        let mut wrong_item = prefetch;
        wrong_item.item_id = other_item();
        assert_eq!(
            check_binding_purpose(&viewing, &wrong_item, TicketPurpose::Prefetch),
            Err(CallerGuardError::WrongItem)
        );
        // Binding Prefetch ngoài Read lệch mục đích suy ra
        // Interactive nên bị chặn bất kể nhãn máy khách.
        let write_prefetch = binding(
            2,
            TicketOperation::Write,
            TicketPurpose::Prefetch,
            Some(range(0, MIB)),
        );
        for label in [TicketPurpose::Interactive, TicketPurpose::Prefetch] {
            assert_eq!(
                check_binding_purpose(&viewing, &write_prefetch, label),
                Err(CallerGuardError::BindingMismatch)
            );
        }
    }

    fn expected_presentation(n: u128, challenge_byte: u8) -> ExpectedPresentation {
        ExpectedPresentation {
            ticket_id: ticket_id(n),
            account_id: viewer(),
            device_id: device(),
            space_id: space(),
            item_id: item(),
            operation: TicketOperation::Read,
            method: TicketMethod::Get,
            range: Some(range(0, MIB)),
            body_digest: BodyDigest::from_parts(1, [3; 32]).expect("digest giả"),
            audience_digest: AudienceDigest::from_parts(1, [9; 32]).expect("digest giả"),
            challenge_digest: ChallengeDigest::from_parts(1, [challenge_byte; 32])
                .expect("digest giả"),
            issued_at: at(0),
            expires_at: at(90),
        }
    }

    fn claim(expected: &ExpectedPresentation) -> PresentationClaim {
        PresentationClaim {
            ticket_id: expected.ticket_id,
            account_id: expected.account_id,
            device_id: expected.device_id,
            space_id: expected.space_id,
            item_id: expected.item_id,
            operation: expected.operation,
            method: expected.method,
            range: expected.range,
            body_digest: expected.body_digest,
            audience_digest: expected.audience_digest,
            challenge_digest: expected.challenge_digest,
        }
    }

    #[test]
    fn expected_registry_one_time_exact_match() {
        let mut registry = ExpectedPresentationRegistry::new(viewer());
        let expected = expected_presentation(1, 1);
        registry.register(expected, at(0)).expect("đăng ký");
        assert_eq!(registry.pending_count(), 1);
        let verified = registry
            .verify_and_consume(&claim(&expected), at(89))
            .expect("khớp exact");
        assert_eq!(verified.ticket_id(), ticket_id(1));
        assert_eq!(verified.challenge_digest(), expected.challenge_digest);
        assert_eq!(verified.body_digest(), expected.body_digest);
        assert_eq!(registry.pending_count(), 0);
        // Dùng lần hai: không còn kỳ vọng.
        assert_eq!(
            registry
                .verify_and_consume(&claim(&expected), at(89))
                .map(|_| ()),
            Err(CallerGuardError::ExpectedNotFound)
        );
    }

    #[test]
    fn expected_registry_mismatch_burns_entry() {
        // Chéo tài khoản/thiết bị không cháy mục (PoC riêng dưới);
        // lệch các trục còn lại của đúng chủ thể thì cháy.
        type Mutate = fn(&mut PresentationClaim);
        let mutations: [Mutate; 8] = [
            |claim| claim.space_id = id(41, SpaceId::from_uuid),
            |claim| claim.item_id = other_item(),
            |claim| claim.operation = TicketOperation::Write,
            |claim| claim.method = TicketMethod::Put,
            |claim| claim.range = Some(range(MIB, MIB)),
            |claim| claim.body_digest = BodyDigest::from_parts(1, [4; 32]).expect("digest giả"),
            |claim| {
                claim.audience_digest = AudienceDigest::from_parts(1, [8; 32]).expect("digest giả")
            },
            |claim| {
                claim.challenge_digest =
                    ChallengeDigest::from_parts(1, [2; 32]).expect("digest giả")
            },
        ];
        for mutate in mutations {
            let mut registry = ExpectedPresentationRegistry::new(viewer());
            let expected = expected_presentation(1, 1);
            registry.register(expected, at(0)).expect("đăng ký");
            let mut bad = claim(&expected);
            mutate(&mut bad);
            assert_eq!(
                registry.verify_and_consume(&bad, at(10)).map(|_| ()),
                Err(CallerGuardError::ExpectedMismatch)
            );
            // Mục đã cháy: trình lại exact cũng không qua.
            assert_eq!(
                registry
                    .verify_and_consume(&claim(&expected), at(10))
                    .map(|_| ()),
                Err(CallerGuardError::ExpectedNotFound)
            );
        }
    }

    #[test]
    fn expected_registry_expiry_burns_and_window_validation() {
        let mut registry = ExpectedPresentationRegistry::new(viewer());
        let expected = expected_presentation(1, 1);
        registry.register(expected, at(0)).expect("đăng ký");
        assert_eq!(
            registry
                .verify_and_consume(&claim(&expected), at(90))
                .map(|_| ()),
            Err(CallerGuardError::ExpectedExpired)
        );
        assert_eq!(registry.pending_count(), 0);

        // Cửa sổ không hợp lệ khi đăng ký.
        for (issued, expires, now) in [
            (at(0), at(0), at(0)),
            (at(0), at(91), at(0)),
            (at(10), at(90), at(0)),
            (at(0), at(90), at(90)),
            (at(90), at(0), at(0)),
        ] {
            let mut registry = ExpectedPresentationRegistry::new(viewer());
            let mut bad = expected_presentation(1, 1);
            bad.issued_at = issued;
            bad.expires_at = expires;
            assert_eq!(
                registry.register(bad, now),
                Err(CallerGuardError::ExpectedWindowInvalid)
            );
        }
        // Đúng trần TTL vé thì đăng ký được.
        let mut registry = ExpectedPresentationRegistry::new(viewer());
        assert_eq!(
            registry.register(expected_presentation(1, 1), at(0)),
            Ok(())
        );
    }

    #[test]
    fn expected_registry_duplicates_account_full_prune_rollback() {
        let mut registry = ExpectedPresentationRegistry::new(viewer());
        registry
            .register(expected_presentation(1, 1), at(0))
            .expect("đăng ký");
        // Trùng vé, trùng challenge, khác tài khoản.
        assert_eq!(
            registry.register(expected_presentation(1, 2), at(0)),
            Err(CallerGuardError::ExpectedDuplicate)
        );
        assert_eq!(
            registry.register(expected_presentation(2, 1), at(0)),
            Err(CallerGuardError::ExpectedDuplicate)
        );
        let mut foreign = expected_presentation(3, 3);
        foreign.account_id = owner();
        assert_eq!(
            registry.register(foreign, at(0)),
            Err(CallerGuardError::ExpectedAccountMismatch)
        );
        // Đồng hồ lùi fail-closed, mục không cháy.
        assert_eq!(
            registry
                .verify_and_consume(&claim(&expected_presentation(1, 1)), at(-1))
                .map(|_| ()),
            Err(CallerGuardError::ClockRollback)
        );
        assert_eq!(registry.pending_count(), 1);
        // Purge hết hạn giải phóng chỗ + trùng lặp.
        assert_eq!(registry.prune_expired(at(90)), Ok(1));
        assert_eq!(registry.pending_count(), 0);
        let mut renewed = expected_presentation(1, 1);
        renewed.issued_at = at(90);
        renewed.expires_at = at(180);
        assert_eq!(registry.register(renewed, at(90)), Ok(()));

        // Trần mục đang chờ bằng trần outstanding tài khoản.
        let mut registry = ExpectedPresentationRegistry::new(viewer());
        for n in 1..=20_u128 {
            let byte = u8::try_from(n).expect("byte giả");
            registry
                .register(expected_presentation(n, byte), at(0))
                .expect("đăng ký");
        }
        assert_eq!(
            registry.register(expected_presentation(21, 21), at(0)),
            Err(CallerGuardError::ExpectedRegistryFull)
        );
        assert_eq!(registry.pending_count(), 20);
    }

    #[test]
    fn chunk_permit_caps_and_deadline_budget() {
        // Trần 1 MiB kể cả yêu cầu/range lớn hơn.
        let permit = chunk_permit(64 * MIB, 64 * MIB, at(0), at(90), 64 * MIB).expect("permit");
        assert_eq!(permit.len(), MIB);
        assert_eq!(permit.deadline(), at(90));
        assert!(permit.must_recheck_deadline());
        assert!(!permit.is_empty());
        // Yêu cầu nhỏ hơn / phần còn lại nhỏ hơn thắng.
        assert_eq!(
            chunk_permit(100, 64 * MIB, at(0), at(90), MIB).map(|permit| permit.len()),
            Ok(100)
        );
        assert_eq!(
            chunk_permit(64 * MIB, 100, at(0), at(90), MIB).map(|permit| permit.len()),
            Ok(100)
        );
        // Ngân sách deadline co permit: còn 2 giây, tốc độ tối
        // thiểu 100 byte/giây thì tối đa 200 byte.
        assert_eq!(
            chunk_permit(MIB, MIB, at(88), at(90), 100).map(|permit| permit.len()),
            Ok(200)
        );
        assert_eq!(
            chunk_permit(200, MIB, at(88), at(90), 100).map(|permit| permit.len()),
            Ok(200)
        );
        assert_eq!(
            chunk_permit(201, MIB, at(88), at(90), 100).map(|permit| permit.len()),
            Ok(200)
        );
        // Tốc độ cực trị không tràn.
        assert_eq!(
            chunk_permit(MIB, MIB, at(0), at(90), u64::MAX).map(|permit| permit.len()),
            Ok(MIB)
        );
    }

    #[test]
    fn chunk_permit_rejections() {
        // Tại/sau deadline: 0 byte, kể cả yêu cầu 0.
        for (requested, now) in [(MIB, at(90)), (MIB, at(91)), (0, at(90))] {
            assert_eq!(
                chunk_permit(requested, MIB, now, at(90), MIB).map(|_| ()),
                Err(CallerGuardError::DeadlineReached)
            );
        }
        // Chunk rỗng, hết range, tốc độ khai bằng 0.
        for (requested, remaining, rate) in [(0, MIB, MIB), (MIB, 0, MIB), (MIB, MIB, 0)] {
            assert_eq!(
                chunk_permit(requested, remaining, at(0), at(90), rate).map(|_| ()),
                Err(CallerGuardError::InvalidChunk)
            );
        }
    }

    /// PoC Security S10: ảnh chụp phiên suy ra không cache qua
    /// giây khác được — mất hiện diện sau giây xét thì ảnh chụp
    /// cũ không cấp vé mới (F6).
    #[test]
    fn poc_derived_session_not_reusable_after_authorized_second() {
        for now in [at(9), at(11), at(10_000)] {
            let mut lease = issue_lease();
            let outcome = authorize_ticket_session(
                &mut lease,
                &fresh_snapshot(at(10)),
                session(),
                fence_after_exit(),
                at(10),
            )
            .expect("guard đạt");
            let SessionAuthorization::Authorized(derived) = outcome else {
                panic!("phải được cấp phiên");
            };
            assert_eq!(
                derived.into_snapshot_at(now).map(|_| ()),
                Err(CallerGuardError::DerivedSessionStale)
            );
        }
    }

    /// PoC Security S10: `deadline - now` tràn `i64` ở biên miền
    /// thời gian không được panic/wrap thành ngân sách nhỏ.
    #[test]
    fn poc_chunk_permit_time_extremes_no_overflow() {
        assert_eq!(
            chunk_permit(
                MIB,
                MIB,
                UnixSeconds::new(i64::MIN),
                UnixSeconds::new(i64::MAX),
                1,
            )
            .map(|permit| permit.len()),
            Ok(MIB)
        );
    }

    /// PoC Security S10: đoạn hiện tại/kế dài hơn trần khoảng vé
    /// biến mọi vị trí trong đối tượng thành Interactive/Prefetch,
    /// lách giới hạn đoạn đang xem + đoạn kế (F3/F7).
    #[test]
    fn poc_viewing_segment_length_capped_at_ticket_range() {
        assert_eq!(
            ViewingContext::new(item(), range(0, 64 * MIB + 1), None).map(|_| ()),
            Err(CallerGuardError::InvalidViewingContext)
        );
        assert_eq!(
            ViewingContext::new(
                item(),
                range(0, 64 * MIB),
                Some(range(64 * MIB, 64 * MIB + 1)),
            )
            .map(|_| ()),
            Err(CallerGuardError::InvalidViewingContext)
        );
    }

    /// PoC Security S10: cùng một kế hoạch thoát áp hai
    /// `operation_id` khác nhau ghi hai dấu Member, tính đặt chỗ
    /// H1 hai lần cho cùng vé in-flight và chặn phá hủy sau vào
    /// lại; chỉ thử lại exact cùng thao tác mới được phép.
    #[test]
    fn poc_exit_plan_second_distinct_operation_rejected() {
        let mut lease = issue_lease();
        let plan = plan_co_online_exit(&mut lease, fence_after_exit(), at(10)).expect("thoát");
        let mut tickets = ticket_aggregate(viewer());
        plan.apply(&mut tickets, operation_id(1), &[], at(10))
            .expect("dấu đầu");
        assert!(
            plan.apply(&mut tickets, operation_id(2), &[], at(10))
                .is_err(),
            "kế hoạch đã áp không được ghi dấu thứ hai"
        );
        assert_eq!(tickets.revocation_mark_count(), 1);
        assert!(matches!(
            plan.apply(&mut tickets, operation_id(1), &[], at(10)),
            Ok(AccessTicketOutcome::AlreadyApplied { .. })
        ));
    }

    /// PoC Security S10: đăng ký kỳ vọng không hợp lệ (khác tài
    /// khoản) tại `now` tương lai xa không được purge mục đang
    /// chờ của tài khoản này hay đầu độc đồng hồ sổ.
    #[test]
    fn poc_expected_invalid_register_does_not_purge_or_poison() {
        let mut registry = ExpectedPresentationRegistry::new(viewer());
        let expected = expected_presentation(1, 1);
        registry.register(expected, at(0)).expect("đăng ký");
        let mut foreign = expected_presentation(2, 2);
        foreign.account_id = owner();
        foreign.issued_at = at(10_000);
        foreign.expires_at = at(10_090);
        assert_eq!(
            registry.register(foreign, at(10_000)),
            Err(CallerGuardError::ExpectedAccountMismatch)
        );
        assert_eq!(registry.pending_count(), 1);
        assert!(
            registry
                .verify_and_consume(&claim(&expected), at(10))
                .is_ok(),
            "mục hợp lệ không bị purge/đầu độc đồng hồ bởi đăng ký lỗi"
        );
    }

    /// PoC Security S10: trình chéo tài khoản/thiết bị (chưa xác
    /// minh PoP) không được cháy kỳ vọng của nạn nhân; trình vé
    /// không tồn tại tại `now` tương lai không đầu độc đồng hồ.
    #[test]
    fn poc_expected_cross_claim_and_unknown_do_not_burn_or_poison() {
        let mut registry = ExpectedPresentationRegistry::new(viewer());
        let expected = expected_presentation(1, 1);
        registry.register(expected, at(0)).expect("đăng ký");
        let mut cross_account = claim(&expected);
        cross_account.account_id = owner();
        assert_eq!(
            registry
                .verify_and_consume(&cross_account, at(10))
                .map(|_| ()),
            Err(CallerGuardError::ExpectedMismatch)
        );
        let mut cross_device = claim(&expected);
        cross_device.device_id = other_device();
        assert_eq!(
            registry
                .verify_and_consume(&cross_device, at(10))
                .map(|_| ()),
            Err(CallerGuardError::ExpectedMismatch)
        );
        let mut unknown = claim(&expected);
        unknown.ticket_id = ticket_id(99);
        assert_eq!(
            registry
                .verify_and_consume(&unknown, at(10_000))
                .map(|_| ()),
            Err(CallerGuardError::ExpectedNotFound)
        );
        assert!(
            registry
                .verify_and_consume(&claim(&expected), at(10))
                .is_ok(),
            "kỳ vọng nạn nhân còn nguyên sau trình chéo/không tồn tại"
        );
    }

    /// QA F9: biến thể BothInSpace cùng trần 60 giây như
    /// BothAppsOnline; cửa sổ 1 giây/đúng trần sát `now`; cực
    /// trị miền thời gian không tràn/panic.
    #[test]
    fn qa_presence_both_in_space_and_window_extremes() {
        let both_in_space = |observed_at, valid_until| {
            PresenceEvidence::BothInSpace(CoPresenceEvidence::new(
                viewer(),
                device(),
                space(),
                owner(),
                other_device(),
                observed_at,
                valid_until,
            ))
        };
        assert_eq!(
            check_presence_evidence_window(both_in_space(at(0), at(60)), at(0)),
            Ok(())
        );
        assert_eq!(
            check_presence_evidence_window(both_in_space(at(0), at(61)), at(0)),
            Err(CallerGuardError::PresenceEvidenceWindowTooLong)
        );
        assert_eq!(
            check_presence_evidence_window(both_in_space(at(0), at(60)), at(60)),
            Err(CallerGuardError::PresenceEvidenceStale)
        );
        // Cửa sổ tối thiểu 1 giây và đúng trần kết thúc ngay sau now.
        assert_eq!(
            check_presence_evidence_window(co_presence(at(0), at(1)), at(0)),
            Ok(())
        );
        assert_eq!(
            check_presence_evidence_window(co_presence(at(-59), at(1)), at(0)),
            Ok(())
        );
        assert_eq!(
            check_presence_evidence_window(co_presence(at(-60), at(0)), at(0)),
            Err(CallerGuardError::PresenceEvidenceStale)
        );
        assert_eq!(
            check_presence_evidence_window(owner_approval(at(-299), at(1)), at(0)),
            Ok(())
        );
        // Cực trị: hiệu cửa sổ tràn i64 là quá dài, không wrap.
        assert_eq!(
            check_presence_evidence_window(
                co_presence(UnixSeconds::new(i64::MIN), UnixSeconds::new(i64::MAX)),
                at(0)
            ),
            Err(CallerGuardError::PresenceEvidenceWindowTooLong)
        );
        assert_eq!(
            check_presence_evidence_window(
                co_presence(UnixSeconds::new(i64::MIN), UnixSeconds::new(i64::MIN + 60)),
                UnixSeconds::new(i64::MIN)
            ),
            Ok(())
        );
        assert_eq!(
            check_presence_evidence_window(
                owner_approval(UnixSeconds::new(i64::MAX - 300), UnixSeconds::new(i64::MAX)),
                UnixSeconds::new(i64::MAX - 1)
            ),
            Ok(())
        );
        // Đường authorize với chế độ BothInSpace: bằng chứng
        // tươi đúng biến thể cấp phiên, cửa sổ 61 giây bị guard
        // chặn và lease giữ Active.
        let mut in_space_snapshot = snapshot(both_in_space(at(0), at(60)));
        in_space_snapshot.access_mode = AccessMode::CoOnline(CoOnlineRequirement::BothInSpace);
        let mut lease = issue_lease_with(in_space_snapshot);
        let mut fresh_in_space = snapshot(both_in_space(at(10), at(70)));
        fresh_in_space.access_mode = AccessMode::CoOnline(CoOnlineRequirement::BothInSpace);
        assert!(matches!(
            authorize_ticket_session(
                &mut lease,
                &fresh_in_space,
                session(),
                fence_after_exit(),
                at(10)
            ),
            Ok(SessionAuthorization::Authorized(_))
        ));
        let mut long_in_space = snapshot(both_in_space(at(10), at(71)));
        long_in_space.access_mode = AccessMode::CoOnline(CoOnlineRequirement::BothInSpace);
        assert_eq!(
            authorize_ticket_session(
                &mut lease,
                &long_in_space,
                session(),
                fence_after_exit(),
                at(10)
            )
            .map(|_| ()),
            Err(CallerGuardError::PresenceEvidenceWindowTooLong)
        );
        assert_eq!(lease.state(), LeaseState::Active);
    }

    /// QA F2: cực trị lệch đồng hồ còn lại và thứ tự lỗi trần
    /// phiên trong `LeasePolicy::new` trực tiếp (không chỉ qua
    /// `cto_with`).
    #[test]
    fn qa_clock_skew_extremes_and_lease_policy_cap_order() {
        assert_eq!(
            classify_clock_skew(UnixSeconds::new(i64::MAX), UnixSeconds::new(i64::MAX)),
            ClockSkew::WithinTolerance
        );
        assert_eq!(
            classify_clock_skew(UnixSeconds::new(i64::MIN), UnixSeconds::new(i64::MAX)),
            ClockSkew::Flagged
        );
        assert!(LeasePolicy::new(300, 299, 3_600).is_ok());
        assert!(LeasePolicy::new(1, 0, 3_600).is_ok());
        assert_eq!(
            LeasePolicy::new(300, 299, 3_601),
            Err(LeasePolicyError::MaxSessionExceedsCtoCap)
        );
        assert_eq!(
            LeasePolicy::new(1, 0, 3_601),
            Err(LeasePolicyError::MaxSessionExceedsCtoCap)
        );
        assert_eq!(
            LeasePolicy::new(300, 0, i64::MAX),
            Err(LeasePolicyError::MaxSessionExceedsCtoCap)
        );
        // Thứ tự lỗi: trần TTL và renew xét trước trần phiên.
        assert_eq!(
            LeasePolicy::new(301, 0, 3_601),
            Err(LeasePolicyError::TtlExceedsCtoCap)
        );
        assert_eq!(
            LeasePolicy::new(300, 300, 3_601),
            Err(LeasePolicyError::RenewBeforeNotLessThanTtl)
        );
        let cto = LeasePolicy::cto().expect("chính sách CTO");
        assert_eq!(
            (
                cto.ttl_secs(),
                cto.renew_before_expiry_secs(),
                cto.max_session_secs()
            ),
            (300, 150, 3_600)
        );
    }

    /// QA F6: `check_binding` chặn lệch từng trục còn lại
    /// (tài khoản/space), không chỉ lease/thiết bị.
    #[test]
    fn qa_derived_session_binding_all_axes() {
        let mut lease = issue_lease();
        let outcome = authorize_ticket_session(
            &mut lease,
            &fresh_snapshot(at(10)),
            session(),
            fence_after_exit(),
            at(10),
        )
        .expect("guard đạt");
        let SessionAuthorization::Authorized(derived) = outcome else {
            panic!("phải được cấp phiên");
        };
        let good = binding(
            1,
            TicketOperation::Read,
            TicketPurpose::Interactive,
            Some(range(0, MIB)),
        );
        assert_eq!(derived.check_binding(&good), Ok(()));
        let mut wrong_account = good;
        wrong_account.account_id = owner();
        assert_eq!(
            derived.check_binding(&wrong_account),
            Err(CallerGuardError::BindingMismatch)
        );
        let mut wrong_space = good;
        wrong_space.space_id = id(41, SpaceId::from_uuid);
        assert_eq!(
            derived.check_binding(&wrong_space),
            Err(CallerGuardError::BindingMismatch)
        );
    }

    /// QA F1/F6 thứ tự lỗi authorize: chủ thể trước phiên,
    /// trần cửa sổ trước fence, fence trước domain (lease giữ
    /// Active để thử lại với fence đúng, không mất dấu).
    #[test]
    fn qa_authorize_error_ordering() {
        let other_session = id(44, SessionId::from_uuid);
        // Lệch chủ thể + lệch phiên: SubjectMismatch thắng, không plan.
        let mut lease = issue_lease();
        let mut foreign = fresh_snapshot(at(10));
        foreign.account_id = owner();
        let outcome = authorize_ticket_session(
            &mut lease,
            &foreign,
            other_session,
            fence_after_exit(),
            at(10),
        )
        .expect("guard xét");
        assert!(matches!(
            outcome,
            SessionAuthorization::Denied {
                error: LeaseRequestError::SubjectMismatch,
                co_online_exit_plan: None,
            }
        ));
        assert_eq!(lease.state(), LeaseState::Active);
        // Lệch phiên đơn thuần: SessionMismatch, không plan.
        let outcome = authorize_ticket_session(
            &mut lease,
            &fresh_snapshot(at(10)),
            other_session,
            fence_after_exit(),
            at(10),
        )
        .expect("guard xét");
        assert!(matches!(
            outcome,
            SessionAuthorization::Denied {
                error: LeaseRequestError::SessionMismatch,
                co_online_exit_plan: None,
            }
        ));
        assert_eq!(lease.state(), LeaseState::Active);

        let mut rolled_back = fence_after_exit();
        rolled_back.policy_version = PolicyVersion::new(0);
        // Cửa sổ quá dài + fence lùi: lỗi trần cửa sổ thắng.
        let long_window = snapshot(co_presence(at(0), at(100_000)));
        assert_eq!(
            authorize_ticket_session(&mut lease, &long_window, session(), rolled_back, at(10))
                .map(|_| ()),
            Err(CallerGuardError::PresenceEvidenceWindowTooLong)
        );
        // Mất hiện diện + fence lùi: FenceRollback, lease chưa
        // kết thúc; thử lại fence đúng thì denial + plan như cũ.
        let lost = snapshot(PresenceEvidence::NotSatisfied);
        assert_eq!(
            authorize_ticket_session(&mut lease, &lost, session(), rolled_back, at(10)).map(|_| ()),
            Err(CallerGuardError::FenceRollback)
        );
        assert_eq!(lease.state(), LeaseState::Active);
        let outcome =
            authorize_ticket_session(&mut lease, &lost, session(), fence_after_exit(), at(10))
                .expect("guard xét lại");
        assert!(matches!(
            outcome,
            SessionAuthorization::Denied {
                co_online_exit_plan: Some(_),
                ..
            }
        ));
    }

    /// QA F1 residual: biên hết hạn lease (bị cắt bởi
    /// valid_until bằng chứng cấp) — tại expires_at-1 còn cấp
    /// phiên; tại/sau expires_at domain trả Expired xét trước
    /// hiện diện nhưng hiện diện tường minh NotSatisfied/Unknown
    /// đúng chủ thể/fence vẫn sinh kế hoạch dấu Member ghi H1.
    /// plan_co_online_exit (không mang bằng chứng) vẫn từ chối
    /// Expired; recovery tường minh lập lại được khi kế hoạch
    /// trong authorize bị bỏ.
    #[test]
    fn qa_authorize_lease_expiry_boundary_precedes_presence_loss() {
        let mut lease = issue_lease();
        assert_eq!(lease.expires_at(), at(60));
        assert!(matches!(
            authorize_ticket_session(
                &mut lease,
                &fresh_snapshot(at(59)),
                session(),
                fence_after_exit(),
                at(59)
            ),
            Ok(SessionAuthorization::Authorized(_))
        ));

        // Vé cấp trước hạn: dấu recovery tại đúng expires_at
        // ân hạn đọc trong H1, chặn phá hủy và cấp mới như mất
        // hiện diện trước hạn.
        let lifecycle = lifecycle();
        let mut tickets = ticket_aggregate(viewer());
        let read = binding(
            1,
            TicketOperation::Read,
            TicketPurpose::Prefetch,
            Some(range(0, 64 * MIB)),
        );
        let delete = binding(2, TicketOperation::Delete, TicketPurpose::Interactive, None);
        issue_ticket(&mut tickets, &lifecycle, read, 1, at(0)).expect("cấp vé đọc");
        issue_ticket(&mut tickets, &lifecycle, delete, 2, at(0)).expect("cấp vé xóa");

        let mut lease = issue_lease();
        let lost = snapshot(PresenceEvidence::NotSatisfied);
        let outcome =
            authorize_ticket_session(&mut lease, &lost, session(), fence_after_exit(), at(60))
                .expect("guard xét");
        let SessionAuthorization::Denied {
            error,
            co_online_exit_plan: Some(plan),
        } = outcome
        else {
            panic!("mất hiện diện tại hạn phải kèm kế hoạch recovery");
        };
        assert!(matches!(error, LeaseRequestError::Expired));
        assert_eq!(lease.state(), LeaseState::Expired);
        assert_eq!(plan.scope(), RevocationScope::Member { space_id: space() });
        assert_eq!(plan.account_id(), viewer());
        assert_eq!(plan.committed_at(), at(60));
        plan.apply(&mut tickets, operation_id(3), &[], at(60))
            .expect("ghi dấu recovery đúng giờ");
        assert_eq!(tickets.revocation_mark_count(), 1);
        consume_ticket(&mut tickets, &read, 4, 1, at(70)).expect("vé đọc ân hạn H1");
        assert_eq!(tickets.post_revocation_reserved().get(), 64 * MIB);
        assert_eq!(
            consume_ticket(&mut tickets, &delete, 5, 2, at(70)).map(|_| ()),
            Err(AccessTicketError::RevocationBlocked)
        );
        let new_read = binding(
            3,
            TicketOperation::Read,
            TicketPurpose::Interactive,
            Some(range(0, MIB)),
        );
        assert_eq!(
            issue_ticket(&mut tickets, &lifecycle, new_read, 6, at(70)).map(|_| ()),
            Err(AccessTicketError::RevocationBlocked)
        );

        // Unknown sau hạn cũng recovery; kế hoạch bị bỏ thì
        // đường tường minh lập lại tại giờ giao dịch mới, còn
        // plan_co_online_exit không bằng chứng vẫn từ chối.
        let mut lease = issue_lease();
        let unknown = snapshot(PresenceEvidence::Unknown);
        let outcome =
            authorize_ticket_session(&mut lease, &unknown, session(), fence_after_exit(), at(61))
                .expect("guard xét");
        assert!(matches!(
            outcome,
            SessionAuthorization::Denied {
                error: LeaseRequestError::Expired,
                co_online_exit_plan: Some(_),
            }
        ));
        assert_eq!(
            plan_co_online_exit(&mut lease, fence_after_exit(), at(62)).map(|_| ()),
            Err(CallerGuardError::LeaseNotCoOnlineActive)
        );
        let recovery = plan_expired_co_online_exit(&lease, &unknown, fence_after_exit(), at(62))
            .expect("recovery tường minh sau hạn");
        assert_eq!(recovery.committed_at(), at(62));
        let mut tickets = ticket_aggregate(viewer());
        recovery
            .apply(&mut tickets, operation_id(7), &[], at(62))
            .expect("ghi dấu recovery");
        assert_eq!(tickets.revocation_mark_count(), 1);

        // Lease đã Expired từ lần xét hết hạn tự nhiên trước:
        // authorize lại với hiện diện tường minh mất vẫn sinh
        // kế hoạch (AlreadyTerminated(Expired)).
        let mut lease = issue_lease();
        let natural = snapshot(PresenceEvidence::NotRequired);
        let outcome =
            authorize_ticket_session(&mut lease, &natural, session(), fence_after_exit(), at(60))
                .expect("guard xét");
        assert!(matches!(
            outcome,
            SessionAuthorization::Denied {
                error: LeaseRequestError::Expired,
                co_online_exit_plan: None,
            }
        ));
        let outcome =
            authorize_ticket_session(&mut lease, &lost, session(), fence_after_exit(), at(63))
                .expect("guard xét lại");
        assert!(matches!(
            outcome,
            SessionAuthorization::Denied {
                error: LeaseRequestError::AlreadyTerminated(LeaseState::Expired),
                co_online_exit_plan: Some(_),
            }
        ));
    }

    /// QA F1 âm: hết hạn tự nhiên/không khẳng định mất hiện
    /// diện tường minh thì không kế hoạch ở cả authorize lẫn
    /// recovery — NotRequired, bằng chứng hợp lệ tươi và bằng
    /// chứng cũ ngoài cửa sổ đều không mở đường hẹp.
    #[test]
    fn expired_recovery_rejects_non_explicit_presence() {
        for presence in [
            PresenceEvidence::NotRequired,
            co_presence(at(60), at(120)),
            co_presence(at(0), at(60)),
            owner_approval(at(60), at(360)),
            owner_approval(at(-240), at(60)),
        ] {
            let mut lease = issue_lease();
            let outcome = authorize_ticket_session(
                &mut lease,
                &snapshot(presence),
                session(),
                fence_after_exit(),
                at(60),
            )
            .expect("guard xét");
            assert!(matches!(
                outcome,
                SessionAuthorization::Denied {
                    error: LeaseRequestError::Expired,
                    co_online_exit_plan: None,
                }
            ));
            assert_eq!(lease.state(), LeaseState::Expired);
            assert_eq!(
                plan_expired_co_online_exit(
                    &lease,
                    &snapshot(presence),
                    fence_after_exit(),
                    at(60)
                )
                .map(|_| ()),
                Err(CallerGuardError::LeaseNotCoOnlineActive)
            );
        }
    }

    /// QA F1 âm/biên recovery: lệch chủ thể từng trục, fence
    /// ảnh chụp/fence thu hồi lùi, đồng hồ lùi trước expires_at,
    /// lease chưa Expired lưu trữ, lease không Cùng online và
    /// lease đã Ended đều bị từ chối; đúng biên expires_at và
    /// fence tiến thì đạt.
    #[test]
    fn expired_recovery_subject_fence_and_state_boundaries() {
        let lost = snapshot(PresenceEvidence::NotSatisfied);
        let mut lease = issue_lease();
        assert!(lease.observe_expiry(at(60)));
        // Đúng biên expires_at đạt.
        assert!(plan_expired_co_online_exit(&lease, &lost, fence_after_exit(), at(60)).is_ok());
        // Đồng hồ lùi trước expires_at sau khi đã quan sát hết
        // hạn: không ghi dấu lùi ngày.
        assert_eq!(
            plan_expired_co_online_exit(&lease, &lost, fence_after_exit(), at(59)).map(|_| ()),
            Err(CallerGuardError::RevocationPlanStale)
        );
        // Lệch chủ thể từng trục.
        for mutate in [
            (|snapshot: &mut LeaseAuthorizationSnapshot| snapshot.account_id = owner())
                as fn(&mut LeaseAuthorizationSnapshot),
            |snapshot: &mut LeaseAuthorizationSnapshot| snapshot.device_id = other_device(),
            |snapshot: &mut LeaseAuthorizationSnapshot| {
                snapshot.space_id = id(99, SpaceId::from_uuid);
            },
        ] {
            let mut wrong_subject = lost;
            mutate(&mut wrong_subject);
            assert_eq!(
                plan_expired_co_online_exit(&lease, &wrong_subject, fence_after_exit(), at(60))
                    .map(|_| ()),
                Err(CallerGuardError::BindingMismatch)
            );
        }
        // Fence thu hồi lùi (policy_version 0).
        let mut rolled_back = fence_after_exit();
        rolled_back.policy_version = PolicyVersion::new(0);
        assert_eq!(
            plan_expired_co_online_exit(&lease, &lost, rolled_back, at(60)).map(|_| ()),
            Err(CallerGuardError::FenceRollback)
        );
        // Fence ảnh chụp lùi so với lease epoch/policy 2: cả
        // recovery tường minh lẫn authorize đều không kế hoạch.
        let advanced_snapshot = || {
            let mut advanced = fresh_snapshot(at(0));
            advanced.epoch = Epoch::from_raw(2).expect("epoch giả");
            advanced.policy_version = PolicyVersion::new(2);
            advanced
        };
        let mut advanced_lease = issue_lease_with(advanced_snapshot());
        assert!(advanced_lease.observe_expiry(at(60)));
        let mut advanced_fence = fence_after_exit();
        advanced_fence.policy_version = PolicyVersion::new(2);
        assert_eq!(
            plan_expired_co_online_exit(&advanced_lease, &lost, advanced_fence, at(60)).map(|_| ()),
            Err(CallerGuardError::FenceRollback)
        );
        let advanced_snapshot = || {
            let mut advanced = fresh_snapshot(at(0));
            advanced.epoch = Epoch::from_raw(2).expect("epoch giả");
            advanced.policy_version = PolicyVersion::new(2);
            advanced
        };
        let mut advanced_lease = issue_lease_with(advanced_snapshot());
        let outcome = authorize_ticket_session(
            &mut advanced_lease,
            &lost,
            session(),
            advanced_fence,
            at(60),
        )
        .expect("guard xét");
        assert!(matches!(
            outcome,
            SessionAuthorization::Denied {
                error: LeaseRequestError::Expired,
                co_online_exit_plan: None,
            }
        ));
        // Lệch chủ thể tại hạn trong authorize: SubjectMismatch
        // thắng, lease chưa chuyển Expired, không kế hoạch.
        let mut lease = issue_lease();
        let mut wrong_subject = lost;
        wrong_subject.account_id = owner();
        let outcome = authorize_ticket_session(
            &mut lease,
            &wrong_subject,
            session(),
            fence_after_exit(),
            at(60),
        )
        .expect("guard xét");
        assert!(matches!(
            outcome,
            SessionAuthorization::Denied {
                error: LeaseRequestError::SubjectMismatch,
                co_online_exit_plan: None,
            }
        ));
        assert_eq!(lease.state(), LeaseState::Active);

        // Lease Active (kể cả đã qua hạn chưa quan sát) không
        // recovery trực tiếp; quan sát hết hạn xong mới đạt.
        let mut lease = issue_lease();
        assert_eq!(
            plan_expired_co_online_exit(&lease, &lost, fence_after_exit(), at(10)).map(|_| ()),
            Err(CallerGuardError::LeaseNotCoOnlineActive)
        );
        assert_eq!(
            plan_expired_co_online_exit(&lease, &lost, fence_after_exit(), at(61)).map(|_| ()),
            Err(CallerGuardError::LeaseNotCoOnlineActive)
        );
        assert!(lease.observe_expiry(at(61)));
        assert!(plan_expired_co_online_exit(&lease, &lost, fence_after_exit(), at(61)).is_ok());

        // Lease không Cùng online hết hạn: không dấu recovery.
        let mut free = snapshot(PresenceEvidence::NotRequired);
        free.access_mode = AccessMode::Free;
        let mut free_lease = issue_lease_with(free);
        assert!(free_lease.observe_expiry(at(300)));
        assert_eq!(
            plan_expired_co_online_exit(&free_lease, &lost, fence_after_exit(), at(300))
                .map(|_| ()),
            Err(CallerGuardError::LeaseNotCoOnlineActive)
        );

        // Lease đã Ended(PresenceUnavailable): đường của nó là
        // plan_co_online_exit, không phải recovery Expired.
        let mut lease = issue_lease();
        let outcome =
            authorize_ticket_session(&mut lease, &lost, session(), fence_after_exit(), at(10))
                .expect("guard xét");
        assert!(matches!(
            outcome,
            SessionAuthorization::Denied {
                co_online_exit_plan: Some(_),
                ..
            }
        ));
        assert_eq!(
            plan_expired_co_online_exit(&lease, &lost, fence_after_exit(), at(60)).map(|_| ()),
            Err(CallerGuardError::LeaseNotCoOnlineActive)
        );
    }

    /// QA F1: denial phê duyệt chủ hết hạn sinh plan trong
    /// authorize; nếu plan đó không được thực thi (giao dịch
    /// hỏng), đường recovery plan_co_online_exit phải lập lại
    /// được như ca PresenceUnavailable, không bỏ sót dấu.
    #[test]
    fn qa_plan_exit_recovery_after_owner_approval_denial() {
        let mut owner_snapshot = snapshot(owner_approval(at(0), at(300)));
        owner_snapshot.access_mode =
            AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession);
        let mut lease = issue_lease_with(owner_snapshot);
        // Cửa sổ phê duyệt 301 giây tươi: guard chặn trước
        // domain, lease giữ Active để xét lại bằng chứng đúng trần.
        let mut long_approval = snapshot(owner_approval(at(0), at(301)));
        long_approval.access_mode = AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession);
        assert_eq!(
            authorize_ticket_session(
                &mut lease,
                &long_approval,
                session(),
                fence_after_exit(),
                at(10)
            )
            .map(|_| ()),
            Err(CallerGuardError::PresenceEvidenceWindowTooLong)
        );
        assert_eq!(lease.state(), LeaseState::Active);
        let mut expired_approval = snapshot(owner_approval(at(-290), at(10)));
        expired_approval.access_mode =
            AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession);
        let outcome = authorize_ticket_session(
            &mut lease,
            &expired_approval,
            session(),
            fence_after_exit(),
            at(10),
        )
        .expect("guard xét");
        assert!(matches!(
            outcome,
            SessionAuthorization::Denied {
                error: LeaseRequestError::Denied(LeaseDenial::OwnerApprovalExpired),
                co_online_exit_plan: Some(_),
            }
        ));
        assert_eq!(
            lease.state(),
            LeaseState::Ended(EndReason::OwnerApprovalExpired)
        );
        // Plan trong outcome trên bị bỏ (không apply): recovery
        // phải lập lại được tại giờ giao dịch mới.
        let plan = plan_co_online_exit(&mut lease, fence_after_exit(), at(11))
            .expect("recovery sau phê duyệt chủ hết hạn");
        assert_eq!(plan.committed_at(), at(11));
        let mut tickets = ticket_aggregate(viewer());
        plan.apply(&mut tickets, operation_id(1), &[], at(11))
            .expect("ghi dấu recovery");
        assert_eq!(tickets.revocation_mark_count(), 1);
    }

    /// QA F1: thứ tự lỗi apply (stale trước sai tài khoản/đã
    /// áp), exact-retry chỉ cùng giây cam kết và cùng served;
    /// recovery PresenceUnavailable tại giờ muộn hơn ghi dấu
    /// tại giờ mới; thoát trước issued_at bị từ chối, lease
    /// giữ Active.
    #[test]
    fn qa_exit_plan_apply_error_order_and_exact_retry() {
        let mut lease = issue_lease();
        assert_eq!(
            plan_co_online_exit(&mut lease, fence_after_exit(), at(-1)).map(|_| ()),
            Err(CallerGuardError::RevocationPlanStale)
        );
        assert_eq!(lease.state(), LeaseState::Active);
        let plan = plan_co_online_exit(&mut lease, fence_after_exit(), at(10)).expect("thoát");
        let mut tickets = ticket_aggregate(viewer());
        let mut other_tickets = ticket_aggregate(owner());
        // Vừa stale vừa sai tài khoản: stale thắng.
        assert_eq!(
            plan.apply(&mut other_tickets, operation_id(1), &[], at(11))
                .map(|_| ()),
            Err(CoOnlineExitApplyError::Guard(
                CallerGuardError::RevocationPlanStale
            ))
        );
        plan.apply(&mut tickets, operation_id(1), &[], at(10))
            .expect("ghi dấu");
        // Exact-retry cùng giây/cùng served: AlreadyApplied.
        assert!(matches!(
            plan.apply(&mut tickets, operation_id(1), &[], at(10)),
            Ok(AccessTicketOutcome::AlreadyApplied { .. })
        ));
        // Cùng operation nhưng served khác: xung đột fingerprint.
        assert_eq!(
            plan.apply(
                &mut tickets,
                operation_id(1),
                &[(ticket_id(1), ByteCount::new(1))],
                at(10)
            )
            .map(|_| ()),
            Err(CoOnlineExitApplyError::Ticket(
                AccessTicketError::OperationConflict
            ))
        );
        // Exact-retry muộn 1 giây: stale, không AlreadyApplied;
        // stale cũng thắng ExitPlanAlreadyApplied.
        assert_eq!(
            plan.apply(&mut tickets, operation_id(1), &[], at(11))
                .map(|_| ()),
            Err(CoOnlineExitApplyError::Guard(
                CallerGuardError::RevocationPlanStale
            ))
        );
        assert_eq!(
            plan.apply(&mut tickets, operation_id(2), &[], at(11))
                .map(|_| ()),
            Err(CoOnlineExitApplyError::Guard(
                CallerGuardError::RevocationPlanStale
            ))
        );
        assert_eq!(tickets.revocation_mark_count(), 1);

        // Recovery: plan đầu bị bỏ, lập lại tại giờ muộn hơn.
        let mut lease = issue_lease();
        let lost = snapshot(PresenceEvidence::NotSatisfied);
        let outcome =
            authorize_ticket_session(&mut lease, &lost, session(), fence_after_exit(), at(10))
                .expect("guard xét");
        assert!(matches!(
            outcome,
            SessionAuthorization::Denied {
                co_online_exit_plan: Some(_),
                ..
            }
        ));
        let recovery = plan_co_online_exit(&mut lease, fence_after_exit(), at(25))
            .expect("recovery mất hiện diện");
        let mut tickets = ticket_aggregate(viewer());
        recovery
            .apply(&mut tickets, operation_id(7), &[], at(25))
            .expect("ghi dấu recovery");
        assert_eq!(tickets.revocation_mark_count(), 1);
    }

    /// QA F3/F7: biên ±1 byte quanh đoạn không bắt đầu từ 0,
    /// đoạn đúng trần/1 byte, cực trị u64, thứ tự lỗi
    /// WrongItem > OutsideViewingSegments > BindingMismatch.
    #[test]
    fn qa_viewing_segment_byte_boundaries() {
        let viewing = ViewingContext::new(item(), range(1000, 100), Some(range(1100, 100)))
            .expect("ngữ cảnh giả");
        for (candidate, expected) in [
            (range(999, 1), Err(CallerGuardError::OutsideViewingSegments)),
            (range(1000, 1), Ok(TicketPurpose::Interactive)),
            (range(1099, 1), Ok(TicketPurpose::Interactive)),
            (range(1000, 100), Ok(TicketPurpose::Interactive)),
            (
                range(1099, 2),
                Err(CallerGuardError::OutsideViewingSegments),
            ),
            (
                range(1000, 101),
                Err(CallerGuardError::OutsideViewingSegments),
            ),
            (range(1100, 1), Ok(TicketPurpose::Prefetch)),
            (range(1199, 1), Ok(TicketPurpose::Prefetch)),
            (range(1100, 100), Ok(TicketPurpose::Prefetch)),
            (
                range(1200, 1),
                Err(CallerGuardError::OutsideViewingSegments),
            ),
        ] {
            assert_eq!(
                derive_ticket_purpose(
                    &viewing,
                    TicketOperation::Read,
                    item(),
                    Some(candidate),
                    TicketPurpose::Prefetch
                ),
                expected,
                "range {}+{}",
                candidate.start(),
                candidate.len()
            );
        }
        // Đoạn đúng trần khoảng vé và đoạn 1 byte đều hợp lệ.
        assert!(
            ViewingContext::new(item(), range(0, 64 * MIB), Some(range(64 * MIB, 64 * MIB)))
                .is_ok()
        );
        assert!(ViewingContext::new(item(), range(5, 1), Some(range(6, 1))).is_ok());
        // Cực trị u64: end == u64::MAX hợp lệ, tràn bị ByteRange chặn.
        assert!(ByteRange::new(u64::MAX - 1, 1).is_some());
        assert!(ByteRange::new(u64::MAX - 1, 2).is_none());
        assert!(ByteRange::new(u64::MAX, 1).is_none());
        let tail = ViewingContext::new(item(), range(u64::MAX - 1, 1), None).expect("ngữ cảnh giả");
        assert_eq!(
            derive_ticket_purpose(
                &tail,
                TicketOperation::Read,
                item(),
                Some(range(u64::MAX - 1, 1)),
                TicketPurpose::Interactive
            ),
            Ok(TicketPurpose::Interactive)
        );
        assert_eq!(
            derive_ticket_purpose(
                &tail,
                TicketOperation::Read,
                item(),
                Some(range(u64::MAX - 2, 1)),
                TicketPurpose::Interactive
            ),
            Err(CallerGuardError::OutsideViewingSegments)
        );
        // Thứ tự lỗi: sai đối tượng thắng ngoài đoạn; ngoài
        // đoạn thắng lệch purpose trong binding.
        assert_eq!(
            derive_ticket_purpose(
                &viewing,
                TicketOperation::Read,
                other_item(),
                Some(range(1200, 1)),
                TicketPurpose::Interactive
            ),
            Err(CallerGuardError::WrongItem)
        );
        let mut outside_wrong_purpose = binding(
            1,
            TicketOperation::Read,
            TicketPurpose::Prefetch,
            Some(range(1200, 1)),
        );
        outside_wrong_purpose.item_id = item();
        assert_eq!(
            check_binding_purpose(&viewing, &outside_wrong_purpose, TicketPurpose::Interactive),
            Err(CallerGuardError::OutsideViewingSegments)
        );
    }

    /// QA F4/F8: cửa sổ 1 giây, đăng ký tại expires-1,
    /// exact-retry đăng ký là Duplicate không cháy mục, thứ
    /// tự lỗi đầy/trùng/hết hạn/chéo chủ thể/rollback, purge
    /// biên ±1 giây giải phóng trần.
    #[test]
    fn qa_expected_registry_boundaries_error_order_exact_retry() {
        // Cửa sổ tối thiểu 1 giây: trình tại issued_at đạt.
        let mut registry = ExpectedPresentationRegistry::new(viewer());
        let mut one_second = expected_presentation(1, 1);
        one_second.expires_at = at(1);
        registry.register(one_second, at(0)).expect("đăng ký");
        assert!(
            registry
                .verify_and_consume(&claim(&one_second), at(0))
                .is_ok()
        );
        // Đăng ký tại expires_at-1 đạt, trình cùng giây đạt.
        let mut registry = ExpectedPresentationRegistry::new(viewer());
        let expected = expected_presentation(1, 1);
        registry
            .register(expected, at(89))
            .expect("đăng ký sát hạn");
        // Exact-retry đăng ký: Duplicate, mục gốc không cháy.
        assert_eq!(
            registry.register(expected, at(89)),
            Err(CallerGuardError::ExpectedDuplicate)
        );
        assert_eq!(registry.pending_count(), 1);
        assert!(
            registry
                .verify_and_consume(&claim(&expected), at(89))
                .is_ok()
        );

        // Đăng ký cửa sổ không hợp lệ tại now tương lai không
        // purge/đầu độc đồng hồ (như ca khác tài khoản của Security).
        let mut registry = ExpectedPresentationRegistry::new(viewer());
        registry.register(expected, at(0)).expect("đăng ký");
        let mut bad_window = expected_presentation(2, 2);
        bad_window.issued_at = at(9_999);
        bad_window.expires_at = at(10_090);
        assert_eq!(
            registry.register(bad_window, at(10_000)),
            Err(CallerGuardError::ExpectedWindowInvalid)
        );
        assert_eq!(registry.pending_count(), 1);
        // Trình chéo tài khoản tại now tương lai cũng không đầu độc.
        let mut cross_future = claim(&expected);
        cross_future.account_id = owner();
        assert_eq!(
            registry
                .verify_and_consume(&cross_future, at(10_000))
                .map(|_| ()),
            Err(CallerGuardError::ExpectedMismatch)
        );
        assert!(
            registry
                .verify_and_consume(&claim(&expected), at(10))
                .is_ok()
        );

        // Lệch trường + hết hạn: ExpectedExpired thắng, mục cháy.
        let mut registry = ExpectedPresentationRegistry::new(viewer());
        registry.register(expected, at(0)).expect("đăng ký");
        let mut bad_body = claim(&expected);
        bad_body.body_digest = BodyDigest::from_parts(1, [4; 32]).expect("digest giả");
        assert_eq!(
            registry.verify_and_consume(&bad_body, at(90)).map(|_| ()),
            Err(CallerGuardError::ExpectedExpired)
        );
        assert_eq!(registry.pending_count(), 0);
        // Chéo tài khoản + hết hạn: Mismatch, không cháy; trình
        // exact sau đó mới Expired và cháy.
        let mut registry = ExpectedPresentationRegistry::new(viewer());
        registry.register(expected, at(0)).expect("đăng ký");
        let mut cross = claim(&expected);
        cross.account_id = owner();
        assert_eq!(
            registry.verify_and_consume(&cross, at(90)).map(|_| ()),
            Err(CallerGuardError::ExpectedMismatch)
        );
        assert_eq!(registry.pending_count(), 1);
        assert_eq!(
            registry
                .verify_and_consume(&claim(&expected), at(90))
                .map(|_| ()),
            Err(CallerGuardError::ExpectedExpired)
        );
        // Range None so với Some cũng cháy mục.
        let mut registry = ExpectedPresentationRegistry::new(viewer());
        registry.register(expected, at(0)).expect("đăng ký");
        let mut no_range = claim(&expected);
        no_range.range = None;
        assert_eq!(
            registry.verify_and_consume(&no_range, at(10)).map(|_| ()),
            Err(CallerGuardError::ExpectedMismatch)
        );
        assert_eq!(
            registry
                .verify_and_consume(&claim(&expected), at(10))
                .map(|_| ()),
            Err(CallerGuardError::ExpectedNotFound)
        );
        // Vé không tồn tại + đồng hồ lùi: ClockRollback thắng NotFound.
        let mut registry = ExpectedPresentationRegistry::new(viewer());
        let mut later = expected_presentation(1, 1);
        later.issued_at = at(10);
        later.expires_at = at(100);
        registry.register(later, at(10)).expect("đăng ký");
        let mut unknown = claim(&later);
        unknown.ticket_id = ticket_id(99);
        assert_eq!(
            registry.verify_and_consume(&unknown, at(9)).map(|_| ()),
            Err(CallerGuardError::ClockRollback)
        );
        // Purge biên: expires-1 giữ, expires bỏ, lặp lại 0, lùi lỗi.
        assert_eq!(registry.prune_expired(at(99)), Ok(0));
        assert_eq!(registry.prune_expired(at(100)), Ok(1));
        assert_eq!(registry.prune_expired(at(100)), Ok(0));
        assert_eq!(
            registry.prune_expired(at(99)),
            Err(CallerGuardError::ClockRollback)
        );

        // Đầy + trùng: Duplicate thắng Full; tại hạn, purge
        // tự động giải phóng cả trần để đăng ký mục mới.
        let mut registry = ExpectedPresentationRegistry::new(viewer());
        for n in 1..=20_u128 {
            let byte = u8::try_from(n).expect("byte giả");
            registry
                .register(expected_presentation(n, byte), at(0))
                .expect("đăng ký");
        }
        assert_eq!(
            registry.register(expected_presentation(1, 99), at(0)),
            Err(CallerGuardError::ExpectedDuplicate)
        );
        let mut twenty_first = expected_presentation(21, 21);
        twenty_first.issued_at = at(90);
        twenty_first.expires_at = at(180);
        assert_eq!(registry.register(twenty_first, at(90)), Ok(()));
        assert_eq!(registry.pending_count(), 1);
    }

    /// QA F10: biên ±1 byte của ngân sách deadline/trần 1 MiB,
    /// cực trị u64, thứ tự lỗi deadline trước chunk rỗng, dãy
    /// chunk tuần tự cộng đúng phần còn lại rồi dừng tại deadline.
    #[test]
    fn qa_chunk_permit_byte_boundaries_and_sequence() {
        assert_eq!(
            chunk_permit(1, 1, at(89), at(90), 1).map(|p| p.len()),
            Ok(1)
        );
        assert_eq!(
            chunk_permit(MIB, MIB, at(89), at(90), 1).map(|p| p.len()),
            Ok(1)
        );
        assert_eq!(
            chunk_permit(MIB, MIB, at(89), at(90), MIB - 1).map(|p| p.len()),
            Ok(MIB - 1)
        );
        assert_eq!(
            chunk_permit(MIB, MIB, at(89), at(90), MIB).map(|p| p.len()),
            Ok(MIB)
        );
        assert_eq!(
            chunk_permit(MIB, MIB, at(89), at(90), MIB + 1).map(|p| p.len()),
            Ok(MIB)
        );
        assert_eq!(
            chunk_permit(199, MIB, at(88), at(90), 100).map(|p| p.len()),
            Ok(199)
        );
        assert_eq!(
            chunk_permit(200, MIB, at(88), at(90), 100).map(|p| p.len()),
            Ok(200)
        );
        assert_eq!(
            chunk_permit(
                u64::MAX,
                u64::MAX,
                UnixSeconds::new(i64::MIN),
                UnixSeconds::new(i64::MAX),
                u64::MAX
            )
            .map(|p| p.len()),
            Ok(MIB)
        );
        // Deadline thắng cả tốc độ 0; trước deadline 1 giây thì InvalidChunk.
        assert_eq!(
            chunk_permit(MIB, MIB, at(90), at(90), 0).map(|_| ()),
            Err(CallerGuardError::DeadlineReached)
        );
        assert_eq!(
            chunk_permit(MIB, MIB, at(89), at(90), 0).map(|_| ()),
            Err(CallerGuardError::InvalidChunk)
        );
        // Dãy tuần tự: 200 + 50 = trọn 250 byte còn lại, tại
        // deadline permit tiếp theo 0 byte.
        let first = chunk_permit(250, 250, at(88), at(90), 100).expect("permit đầu");
        assert_eq!(first.len(), 200);
        let second = chunk_permit(50, 50, at(89), at(90), 100).expect("permit sau");
        assert_eq!(second.len(), 50);
        assert_eq!(first.len() + second.len(), 250);
        assert_eq!(
            chunk_permit(1, 1, at(90), at(90), 100).map(|_| ()),
            Err(CallerGuardError::DeadlineReached)
        );
    }

    #[test]
    fn public_code_generic_for_all_errors() {
        for error in [
            CallerGuardError::PresenceEvidenceWindowTooLong,
            CallerGuardError::WrongItem,
            CallerGuardError::ExpectedMismatch,
            CallerGuardError::DeadlineReached,
        ] {
            assert_eq!(error.public_code(), "access_ticket.not_available");
            assert_eq!(format!("{error}"), "access ticket not available");
            assert_eq!(format!("{error:?}"), "CallerGuardError { .. }");
        }
    }
}
