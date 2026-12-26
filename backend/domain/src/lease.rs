//! Lease phiên xem của một space (spec FR-08, FR-09, FR-11).
//!
//! Lease là bằng chứng phía server rằng tại thời điểm cấp/làm mới, một
//! tài khoản + thiết bị cụ thể còn được xem một space cụ thể theo chế độ
//! truy cập của space đó: tự do ([`AccessMode::Free`]), cùng online
//! ([`AccessMode::CoOnline`]) hoặc giới hạn thời gian
//! ([`AccessMode::TimeLimited`]). Lease sống ngắn, phải làm mới định kỳ
//! ([`Lease::renew`]) và mỗi lần làm mới xét lại toàn bộ ảnh chụp thẩm
//! quyền ([`LeaseAuthorizationSnapshot`]) — đó là điểm thu hồi có hiệu lực:
//! mất tư cách thành viên, thiết bị bị thu hồi, quyền xem bị rút, space bị
//! khóa/xóa, bằng chứng hiện diện không còn đúng hay space hết hạn đều làm
//! lần làm mới bị từ chối và lease cũ bị kết thúc ngay trong lần xét đó,
//! kể cả khi lần làm mới đến quá sớm hay mang định danh trùng (xem
//! [`Lease::renew`]).
//!
//! Thời lượng lease, mốc làm mới trước hạn, thời lượng phiên tối
//! đa và dung sai lệch đồng hồ đã chốt ở [`crate::cto_policy`]
//! ([`crate::cto_policy::LEASE_TTL_SECS`],
//! [`crate::cto_policy::LEASE_RENEW_BEFORE_EXPIRY_SECS`],
//! [`crate::cto_policy::MAX_SESSION_SECS`],
//! [`crate::cto_policy::CLOCK_SKEW_TOLERANCE_SECS`]; CTO-BS2-01
//! bổ sung 20/12/2026 đóng residual F2 của spike S10 ở mức hằng
//! số, constructor [`LeasePolicy::cto`], phiên ngắn hơn trần qua
//! [`LeasePolicy::cto_with`]). Dung sai đồng hồ chỉ để hiển
//! thị/cảnh báo phía client, hạn luôn theo giờ server.
//! [`LeasePolicy::new`] thực thi trần TTL CTO (lỗi
//! `TtlExceedsCtoCap`) và trần phiên CTO (lỗi
//! `MaxSessionExceedsCtoCap`) cộng nhất quán nội tại; renew vẫn
//! phải nhỏ hơn TTL. Hằng số duy
//! nhất trong module này là ân hạn 30 giây sau mất kết nối của FR-09
//! ([`CONTINUATION_GRACE_SECS`]), đã chốt trong spec.
//!
//! Bất biến phía tầng gọi (domain thuần không tự thực thi được):
//!
//! - **Ảnh chụp, chính sách, bằng chứng và thời gian đều suy từ
//!   CSDL/server**, không bao giờ lấy từ request hay đồng hồ máy khách:
//!   trạng thái tài khoản/tư cách thành viên/thiết bị, quyền thành viên,
//!   trạng thái hiệu lực của space, epoch, `policy_version`, chế độ truy
//!   cập, hạn space và bằng chứng hiện diện/xác thực vào phiên đều đọc từ
//!   phía server theo actor + space tại thời điểm xét. Bằng chứng
//!   ([`PresenceEvidence`], [`EntryAuthentication`]) phải là kết quả server
//!   tự xác minh và **gắn chặt** với chủ thể/phiên/space/thiết bị của nó
//!   (xem [`CoPresenceEvidence`], [`OwnerApprovalEvidence`],
//!   [`EntryAuthenticationEvidence`]); domain kiểm tra sự gắn chặt đó,
//!   cửa sổ `observed_at <= now < valid_until` và độ dài cửa sổ theo
//!   trần đóng từ [`crate::cto_policy`] tại điểm tiêu thụ (không
//!   trường policy): đồng hiện diện
//!   [`crate::cto_policy::CO_PRESENCE_EVIDENCE_MAX_WINDOW_SECS`] 60
//!   giây, phê duyệt của chủ
//!   [`crate::cto_policy::OWNER_APPROVAL_EVIDENCE_MAX_WINDOW_SECS`]
//!   300 giây (F9, bổ sung domain bên cạnh `caller_guard` tầng gọi,
//!   không nới/xóa guard đó), xác thực vào phiên khi cấp mới
//!   [`crate::cto_policy::AUTH_ASSERTION_WINDOW_SECS`] 300 giây.
//!   Thứ tự kiểm của lease: gắn kết lệch trước, độ tươi (stale) trước
//!   độ dài cửa sổ như `caller_guard`, kể cả ở làm mới/request; dựng
//!   lại bản ghi kiểm độ dài cùng các bất biến bản ghi (không xét độ
//!   tươi theo `now`). Domain không tự xác minh
//!   được phía kia thật sự đang online hay phê duyệt thật sự do chủ hiện tại
//!   cấp — tầng gọi phải suy các giá trị đó từ bản ghi phía server.
//!   `now` là giờ server.
//! - **FR-11: kiểm tra lại toàn bộ ở mọi request.** Lease còn dùng được
//!   ([`Lease::is_usable_at`]) là điều kiện **cần, không đủ**, để chạm
//!   ciphertext. Mọi request nội dung phải gọi [`authorize_lease_request`]
//!   với **ảnh chụp thẩm quyền đầy đủ, mới đọc** (không dùng lại ảnh chụp
//!   lúc cấp/làm mới, không suy quyền từ lease một mình): hàm đó kiểm tra
//!   chủ thể/phiên, trạng thái lease, toàn bộ ảnh chụp qua
//!   [`crate::permission::authorize`] cùng hiện diện/hạn, hàng rào
//!   epoch/`policy_version` **bằng nhau** với lease, và lease còn dùng
//!   được tại `now`, trước khi cấp vé hay chạm ciphertext. Hàng rào đã
//!   tiến (cấu hình/quyền đổi) thì request bị từ chối generic và máy khách
//!   phải làm mới lease; hàng rào lùi (rollback/replica cũ) hay chế
//!   độ/hạn/phê duyệt/tài khoản phía kia trôi lệch khi hàng rào không đổi
//!   thì lease bị kết thúc ngay. Riêng `approval_id` đổi là phê duyệt mới:
//!   bắt buộc `policy_version` tiến, epoch tiến một mình không đủ — thiếu
//!   thì là trôi lệch và lease bị kết thúc, ở cả làm mới lẫn request (xem
//!   bất biến phê duyệt bên dưới).
//! - **Lease không phải vé proxy.** Vé truy cập một lần qua
//!   proxy/broker là aggregate riêng
//!   [`crate::access_ticket::AccountAccessTickets`] (CTO-BS2-01:
//!   TTL/trần outstanding/tần suất/đặt chỗ byte hậu-thu-hồi,
//!   proof-of-possession + kiểm phá hủy là khẳng định mờ server
//!   đã xác minh); định dạng/ký vé + thuật toán PoP chờ ADR
//!   G1/G2, proxy/kho mạnh/DB là residual tầng gọi. Thu hồi/kết
//!   thúc lease chặn cấp mới, làm mới và request mới; nó không
//!   tự cắt vé đã cấp — cắt/ân hạn vé đi qua dấu thu hồi của
//!   aggregate vé cùng giao dịch thu hồi/khóa ở nguồn.
//! - **CSDL là nguồn sự thật; ghi phải nguyên tử và CAS theo
//!   `generation`.** [`Lease`]/[`LeaseRecord`] trong bộ nhớ chỉ là ảnh chụp
//!   của một bản ghi: hai bản dựng lại từ cùng một bản ghi đều có thể
//!   "làm mới thành công" trong domain thuần, nên tính duy nhất chỉ đến từ
//!   tầng lưu trữ. Bắt buộc: (1) mọi lần ghi (cấp, làm mới, thu hồi, kết
//!   thúc, hết hạn) là giao dịch hoặc CAS trên
//!   `(id, generation)` — `generation` tăng **mỗi lần ghi** (cấp là 1, làm
//!   mới lease mới là `generation` cũ + 1 và lease cũ bị thay cũng tăng,
//!   thu hồi/kết thúc/hết hạn chuyển trạng thái cũng tăng), nên hai lần ghi
//!   đồng thời trên cùng một ảnh chụp chỉ một lần CAS thắng; (2) ràng buộc
//!   duy nhất trong CSDL: **tối đa một lease `Active` cho mỗi phiên**
//!   (unique partial index trên `session_id`); (3) lần đọc ảnh chụp thẩm
//!   quyền và lần ghi lease nằm trong cùng giao dịch/CAS, để không làm mới
//!   trên ảnh chụp cũ. Khi thẩm quyền thay đổi (thu hồi thành viên/thiết
//!   bị, rút quyền, khóa/xóa space, đổi chế độ/hạn/phê duyệt, đổi chủ),
//!   tầng gọi thu hồi các lease đang hoạt động và tăng
//!   epoch/`policy_version` **trong cùng giao dịch thay đổi đó**, không chờ
//!   tới lần làm mới kế tiếp mới phát hiện. Epoch và `policy_version` đều
//!   là bộ đếm **tăng đơn điệu**: ảnh chụp mang giá trị nhỏ hơn lease
//!   (rollback) bị từ chối và kết thúc lease; giá trị lớn hơn mở cửa làm
//!   mới sớm nhưng chặn request cho tới khi làm mới.
//! - **Định danh sinh bằng CSPRNG, không tái dùng.** `LeaseId`/`SessionId`
//!   do tầng gọi sinh tường minh bằng CSPRNG (ví dụ [`LeaseId::new`]) và
//!   CSDL ràng buộc duy nhất; một `SessionId` không bao giờ tái dùng cho
//!   phiên xem mới, và [`Lease::renew`] cấm mọi `LeaseId` đã dùng trong
//!   chuỗi phiên (lineage lưu trong bản ghi). Định danh tự nó không cấp
//!   quyền gì: biết `LeaseId`/`SessionId` không thay được kiểm tra thẩm
//!   quyền phía server.
//! - **Phê duyệt của chủ tiêu hao nguyên tử khi cấp.** Phê duyệt
//!   ([`OwnerApprovalEvidence`]) gắn với đúng một phiên/chủ thể/space/thiết
//!   bị và một `approver_account_id` mà tầng gọi phải bảo đảm là **chủ hiện
//!   tại** của space tại thời điểm xét (domain chỉ kiểm tra người phê duyệt
//!   khác người xem). Khi cấp lease, tầng gọi tiêu hao phê duyệt nguyên tử
//!   trong cùng giao dịch (ràng buộc duy nhất trên `approval_id` gắn với
//!   phiên đó): cùng phê duyệt không cấp được cho phiên/chủ thể khác, còn
//!   làm mới **cùng phiên** thì dùng tiếp phê duyệt đó tới `valid_until`.
//!   Cùng `approval_id` không được kéo dài/thay đổi `valid_until` hay người
//!   phê duyệt khi hàng rào không đổi — đó là trôi lệch cấu hình, bị từ
//!   chối và kết thúc lease (xem [`Lease::renew`]). Phê duyệt mới
//!   (lease đang giữ không có approval, hoặc `approval_id` khác) phải
//!   đi kèm tăng `policy_version`
//!   **riêng**: epoch tiến mà `policy_version` không đổi vẫn là trôi lệch
//!   ([`LeaseDenial::ConfigurationDrift`]) và kết thúc lease, áp dụng ở cả
//!   [`Lease::renew`] lẫn [`authorize_lease_request`] — ở request, trường
//!   hợp này không được nới thành chỉ chặn chờ làm mới.
//! - **Không clone/cache lease qua request, không làm mới nền.** [`Lease`]
//!   và [`LeaseRecord`] cố ý không `Clone`: một bản sao trong bộ nhớ là một
//!   lease dùng được song song sau khi bản gốc đã bị thay/thu hồi. Dựng lại
//!   từ CSDL (`Lease::rehydrate`) trong giao dịch của thao tác; bản ghi
//!   chỉ đến từ CSDL, **không bao giờ nhận từ request**. Không làm mới
//!   lease ở nền (background) khi người dùng không còn hiện diện trong
//!   phiên; app quay lại tiền cảnh (resume) sau khi đã rời phiên phải xác
//!   thực vào phiên lại và cấp lease mới, không hồi sinh lease cũ; phiên
//!   kết thúc/đăng xuất/thiết bị khóa thì kết thúc ([`Lease::end`]/thu hồi)
//!   các lease của phiên trong CSDL.
//! - **Lỗi chi tiết không ra ngoài, không vào log.** [`LeaseDenial`] và các
//!   kiểu lỗi phân biệt lý do cho phía server, nhưng **cấm** đưa `Display`
//!   hay `Debug` của lỗi — cũng như `Debug` của lease/bản ghi/ảnh chụp/bằng
//!   chứng, vốn đã được che (redact) — ra API hay log: chúng lộ chế độ truy
//!   cập, hiện diện của phía kia, trạng thái space, tư cách thành viên và
//!   định danh. Ra ngoài chỉ có `public_code` generic duy nhất
//!   (`"lease.not_available"`) của mọi kiểu lỗi trong module này.
//! - **Không bí mật, không dữ liệu người dùng.** Lease và bản ghi của nó chỉ
//!   chứa định danh, mốc thời gian, hàng rào epoch/`policy_version`, chế độ
//!   và bằng chứng hiện diện đã xét. Không khóa, không token, không nội
//!   dung, không tên hay thông tin cá nhân nào ở đây.
//!
//! Xác thực vào phiên ([`EntryAuthentication`]) chỉ xét khi **cấp mới**;
//! làm mới không xác thực lại nhưng xét lại toàn bộ ảnh chụp thẩm quyền.
//! Lease hết hạn không làm mới được — phải cấp mới kèm xác thực vào phiên,
//! và hạn tuyệt đối của phiên ([`Lease::absolute_deadline`]) chặn mọi lần
//! làm mới bất kể chính sách lúc làm mới có nới ra sao.
//!
//! # Tripwire visibility `rehydrate`/`from_storage` đã thu hẹp
//!
//! `LeaseRecord::from_storage` (arity 17), `Lease::rehydrate` (arity 4)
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
//! use duovault_domain::lease::LeaseRecord;
//! let _ = LeaseRecord::from_storage(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(),
//! );
//! ```
//!
//! ```compile_fail
//! use duovault_domain::lease::Lease;
//! let _ = Lease::rehydrate(todo!(), todo!(), todo!(), todo!());
//! ```

use std::fmt;

use thiserror::Error;

use crate::ids::{AccountId, DeviceId, LeaseId, OwnerApprovalId, SessionId, SpaceId};
use crate::invite::UnixSeconds;
use crate::permission::{Action, DeviceContext, MemberPermissions, authorize};
use crate::space::{Epoch, Role};
use crate::status::SpaceStatus;

/// Thời gian xem tiếp sau khi mất kết nối: tối đa 30 giây và không bao giờ
/// quá hạn lease (FR-09, xem [`Lease::continuation_deadline`]).
pub const CONTINUATION_GRACE_SECS: i64 = 30;

/// Mã lỗi công khai generic duy nhất của mọi kiểu lỗi lease (một nguồn
/// duy nhất để các `public_code` không lệch nhau mà lộ lý do).
const PUBLIC_CODE: &str = "lease.not_available";

/// Phiên bản chính sách của space tại thời điểm xét lease.
///
/// Là bộ đếm **tăng đơn điệu** do tầng lưu trữ tăng khi cấu hình/quyền/trạng
/// thái space thay đổi; lease ghi lại phiên bản lúc cấp/làm mới làm hàng
/// rào (fence). Ảnh chụp mang phiên bản lớn hơn lease mở cửa làm mới sớm
/// và chặn request tới khi làm mới; phiên bản nhỏ hơn lease là rollback
/// (replica cũ/bản ghi giả) và bị từ chối kèm kết thúc lease. Không có mặc
/// định:
///
/// ```compile_fail
/// use duovault_domain::lease::PolicyVersion;
/// let _version = PolicyVersion::default();
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PolicyVersion(u64);

impl PolicyVersion {
    #[must_use]
    pub const fn new(version: u64) -> Self {
        Self(version)
    }

    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Chính sách thời lượng lease do tầng gọi truyền tường minh.
///
/// Thời lượng lease, mốc làm mới và phiên tối đa đã chốt ở
/// [`crate::cto_policy`] (CTO-BS2-01, constructor
/// [`LeasePolicy::cto`]; [`LeasePolicy::cto_with`] cho phiên ngắn
/// hơn trần). **Không có mặc định** (`Default`): mọi lease đều
/// nhận chính sách từ tầng gọi; [`LeasePolicy::new`] chặn TTL và
/// phiên tối đa vượt trần CTO.
///
/// ```compile_fail
/// use duovault_domain::lease::LeasePolicy;
/// let _policy = LeasePolicy::default();
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LeasePolicy {
    ttl_secs: i64,
    renew_before_expiry_secs: i64,
    max_session_secs: i64,
}

/// Chính sách lease không hợp lệ (lỗi cấu hình phía tầng gọi, không phải
/// từ chối thẩm quyền).
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum LeasePolicyError {
    /// Thời lượng lease phải dương.
    #[error("lease ttl must be positive")]
    NonPositiveTtl,
    /// Thời lượng lease vượt trần CTO-BS2-01
    /// [`crate::cto_policy::LEASE_TTL_SECS`].
    #[error("lease ttl exceeds CTO cap")]
    TtlExceedsCtoCap,
    /// Mốc làm mới trước hạn không được âm.
    #[error("lease renew-before must not be negative")]
    NegativeRenewBefore,
    /// Mốc làm mới trước hạn phải nhỏ hơn thời lượng lease. Bằng 0 là hợp
    /// lệ: cửa sổ làm mới rỗng, lease chỉ làm mới sớm được khi
    /// epoch/`policy_version` tiến, còn lại phải cấp mới sau khi hết hạn.
    #[error("lease renew-before must be less than ttl")]
    RenewBeforeNotLessThanTtl,
    /// Thời lượng phiên tối đa phải dương.
    #[error("lease max session must be positive")]
    NonPositiveMaxSession,
    /// Thời lượng phiên tối đa phải ít nhất bằng thời lượng một lease:
    /// phiên ngắn hơn một lease thì hạn tuyệt đối luôn cắt lease đầu tiên,
    /// dấu hiệu cấu hình sai chứ không phải lựa chọn O8 hợp lệ.
    #[error("lease max session must be at least ttl")]
    MaxSessionLessThanTtl,
    /// Thời lượng phiên tối đa vượt trần CTO-BS2-01
    /// [`crate::cto_policy::MAX_SESSION_SECS`].
    #[error("lease max session exceeds CTO cap")]
    MaxSessionExceedsCtoCap,
}

impl LeasePolicy {
    /// Dựng chính sách: `ttl_secs > 0`,
    /// `0 <= renew_before_expiry_secs < ttl_secs` và
    /// `max_session_secs >= ttl_secs` (do đó cũng dương), TTL không
    /// vượt trần CTO [`crate::cto_policy::LEASE_TTL_SECS`]
    /// ([`LeasePolicyError::TtlExceedsCtoCap`]) và phiên tối đa
    /// không vượt trần CTO [`crate::cto_policy::MAX_SESSION_SECS`]
    /// ([`LeasePolicyError::MaxSessionExceedsCtoCap`]); mọi con số
    /// đã chốt ở [`crate::cto_policy`] (CTO-BS2-01).
    ///
    /// # Errors
    ///
    /// [`LeasePolicyError`] khi một điều kiện trên bị vi phạm.
    pub fn new(
        ttl_secs: i64,
        renew_before_expiry_secs: i64,
        max_session_secs: i64,
    ) -> Result<Self, LeasePolicyError> {
        if ttl_secs <= 0 {
            return Err(LeasePolicyError::NonPositiveTtl);
        }
        if ttl_secs > crate::cto_policy::LEASE_TTL_SECS {
            return Err(LeasePolicyError::TtlExceedsCtoCap);
        }
        if renew_before_expiry_secs < 0 {
            return Err(LeasePolicyError::NegativeRenewBefore);
        }
        if renew_before_expiry_secs >= ttl_secs {
            return Err(LeasePolicyError::RenewBeforeNotLessThanTtl);
        }
        if max_session_secs <= 0 {
            return Err(LeasePolicyError::NonPositiveMaxSession);
        }
        if max_session_secs < ttl_secs {
            return Err(LeasePolicyError::MaxSessionLessThanTtl);
        }
        if max_session_secs > crate::cto_policy::MAX_SESSION_SECS {
            return Err(LeasePolicyError::MaxSessionExceedsCtoCap);
        }
        Ok(Self {
            ttl_secs,
            renew_before_expiry_secs,
            max_session_secs,
        })
    }

    #[must_use]
    pub const fn ttl_secs(self) -> i64 {
        self.ttl_secs
    }

    #[must_use]
    pub const fn renew_before_expiry_secs(self) -> i64 {
        self.renew_before_expiry_secs
    }

    #[must_use]
    pub const fn max_session_secs(self) -> i64 {
        self.max_session_secs
    }
}

/// Điều kiện hiện diện của chế độ Cùng online (FR-08).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CoOnlineRequirement {
    /// Cả hai app đang online.
    BothAppsOnline,
    /// Cả hai đang ở trong space.
    BothInSpace,
    /// Chủ đã phê duyệt phiên xem này.
    OwnerApprovedSession,
}

/// Chế độ truy cập của space (FR-08), do server suy từ cấu hình space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccessMode {
    /// Xem tự do khi còn quyền.
    Free,
    /// Chỉ xem khi điều kiện hiện diện đi kèm được thỏa.
    CoOnline(CoOnlineRequirement),
    /// Chỉ xem tới hạn của space; ảnh chụp bắt buộc có hạn space, thiếu là
    /// từ chối (fail-closed) chứ không mặc định thành không giới hạn.
    TimeLimited,
}

/// Bằng chứng cả hai phía đang hiện diện, do **server** xác minh và gắn
/// chặt với người xem (`account_id`/`device_id`), space và phía kia
/// (`counterpart_account_id`/`counterpart_device_id` — thành viên còn lại
/// của space hai người, do server suy, không lấy từ request).
///
/// Chỉ có hiệu lực trong cửa sổ `observed_at <= now < valid_until`:
/// bằng chứng quan sát trong tương lai hay đã quá `valid_until` đều bị từ
/// chối, và `valid_until` chặn trên hạn lease như hạn space. Tầng gọi phải
/// lấy bằng chứng mới cho mỗi lần cấp/làm mới/request, không tái dùng bằng
/// chứng cũ ngoài cửa sổ của nó.
///
/// `counterpart_account_id` là danh tính thành viên còn lại: đổi tài khoản
/// phía kia trong khi epoch/`policy_version` không đổi là trôi lệch cấu
/// hình ([`LeaseDenial::ConfigurationDrift`], kết thúc lease ở cả làm mới
/// lẫn request) — thành viên còn lại không thể âm thầm thành người khác
/// mà hàng rào không tăng. Đổi `counterpart_device_id` (phía kia chuyển
/// thiết bị) khi hàng rào không đổi vẫn hợp lệ.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CoPresenceEvidence {
    account_id: AccountId,
    device_id: DeviceId,
    space_id: SpaceId,
    counterpart_account_id: AccountId,
    counterpart_device_id: DeviceId,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl CoPresenceEvidence {
    #[must_use]
    pub const fn new(
        account_id: AccountId,
        device_id: DeviceId,
        space_id: SpaceId,
        counterpart_account_id: AccountId,
        counterpart_device_id: DeviceId,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            device_id,
            space_id,
            counterpart_account_id,
            counterpart_device_id,
            observed_at,
            valid_until,
        }
    }

    #[must_use]
    pub const fn account_id(self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn device_id(self) -> DeviceId {
        self.device_id
    }

    #[must_use]
    pub const fn space_id(self) -> SpaceId {
        self.space_id
    }

    #[must_use]
    pub const fn counterpart_account_id(self) -> AccountId {
        self.counterpart_account_id
    }

    #[must_use]
    pub const fn counterpart_device_id(self) -> DeviceId {
        self.counterpart_device_id
    }

    #[must_use]
    pub const fn observed_at(self) -> UnixSeconds {
        self.observed_at
    }

    #[must_use]
    pub const fn valid_until(self) -> UnixSeconds {
        self.valid_until
    }
}

/// Phê duyệt của chủ cho đúng một phiên xem, từ bản ghi phê duyệt phía
/// server: gắn chặt với `session_id`, space, người xem
/// (`account_id`/`device_id`) và người phê duyệt (`approver_account_id`,
/// tầng gọi bảo đảm là chủ hiện tại; domain kiểm tra khác người xem).
///
/// Chỉ có hiệu lực trong cửa sổ `observed_at <= now < valid_until` và
/// `valid_until` chặn trên hạn lease. Tiêu hao nguyên tử khi cấp lease,
/// làm mới cùng phiên dùng tiếp, cùng `approval_id` không đổi được
/// `valid_until`/người phê duyệt khi hàng rào không đổi (xem bất biến ở
/// đầu module).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct OwnerApprovalEvidence {
    approval_id: OwnerApprovalId,
    session_id: SessionId,
    space_id: SpaceId,
    account_id: AccountId,
    device_id: DeviceId,
    approver_account_id: AccountId,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl OwnerApprovalEvidence {
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        approval_id: OwnerApprovalId,
        session_id: SessionId,
        space_id: SpaceId,
        account_id: AccountId,
        device_id: DeviceId,
        approver_account_id: AccountId,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            approval_id,
            session_id,
            space_id,
            account_id,
            device_id,
            approver_account_id,
            observed_at,
            valid_until,
        }
    }

    #[must_use]
    pub const fn approval_id(self) -> OwnerApprovalId {
        self.approval_id
    }

    #[must_use]
    pub const fn session_id(self) -> SessionId {
        self.session_id
    }

    #[must_use]
    pub const fn space_id(self) -> SpaceId {
        self.space_id
    }

    #[must_use]
    pub const fn account_id(self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn device_id(self) -> DeviceId {
        self.device_id
    }

    #[must_use]
    pub const fn approver_account_id(self) -> AccountId {
        self.approver_account_id
    }

    #[must_use]
    pub const fn observed_at(self) -> UnixSeconds {
        self.observed_at
    }

    #[must_use]
    pub const fn valid_until(self) -> UnixSeconds {
        self.valid_until
    }
}

/// Bằng chứng hiện diện do **server** xác minh tại thời điểm xét.
///
/// Phải khớp **chính xác** với [`AccessMode`] của ảnh chụp: chế độ tự do và
/// giới hạn thời gian yêu cầu [`PresenceEvidence::NotRequired`], từng điều
/// kiện Cùng online yêu cầu đúng biến thể bằng chứng của nó, và bằng chứng
/// phải gắn đúng chủ thể/phiên/space/thiết bị đang xét trong cửa sổ hiệu
/// lực của nó. Bằng chứng thừa (ví dụ phê duyệt của chủ trong chế độ tự
/// do) cũng bị từ chối, để một phê duyệt không âm thầm nới hay đổi ngữ
/// nghĩa của chế độ khác.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum PresenceEvidence {
    /// Chế độ không yêu cầu hiện diện.
    NotRequired,
    /// Server xác minh cả hai app đang online.
    BothAppsOnline(CoPresenceEvidence),
    /// Server xác minh cả hai đang ở trong space.
    BothInSpace(CoPresenceEvidence),
    /// Chủ đã phê duyệt đúng phiên này.
    OwnerApproved(OwnerApprovalEvidence),
    /// Điều kiện hiện diện không được thỏa tại thời điểm xét.
    NotSatisfied,
    /// Server không xác minh được hiện diện (ví dụ phía kia không liên lạc
    /// được để khẳng định). Fail-closed như không thỏa, nhưng phân biệt để
    /// ghi nhật ký nội bộ.
    Unknown,
}

impl PresenceEvidence {
    /// Mốc hết hiệu lực của bằng chứng nếu có; chặn trên hạn lease và hạn
    /// xem tiếp sau mất kết nối.
    #[must_use]
    pub const fn valid_until(self) -> Option<UnixSeconds> {
        match self {
            Self::BothAppsOnline(evidence) | Self::BothInSpace(evidence) => {
                Some(evidence.valid_until)
            }
            Self::OwnerApproved(evidence) => Some(evidence.valid_until),
            Self::NotRequired | Self::NotSatisfied | Self::Unknown => None,
        }
    }

    /// Phê duyệt của chủ nếu có (cho kiểm tra trôi lệch phê duyệt).
    const fn owner_approval(self) -> Option<OwnerApprovalEvidence> {
        match self {
            Self::OwnerApproved(evidence) => Some(evidence),
            _ => None,
        }
    }

    /// Tài khoản phía kia nếu là hiện diện hai phía (cho kiểm tra trôi
    /// lệch tài khoản phía kia).
    const fn counterpart_account_id(self) -> Option<AccountId> {
        match self {
            Self::BothAppsOnline(evidence) | Self::BothInSpace(evidence) => {
                Some(evidence.counterpart_account_id)
            }
            _ => None,
        }
    }
}

/// Trạng thái tài khoản của người xem, do server suy. Mọi trạng thái không
/// hoạt động (đóng, tạm khóa, đã xóa…) đều quy về [`AccountState::Inactive`]
/// ở tầng gọi; không tra cứu được là [`AccountState::Unknown`], không mặc
/// định thành đang hoạt động.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountState {
    Active,
    Inactive,
    Unknown,
}

/// Tư cách thành viên của người xem trong space, do server suy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MembershipState {
    /// Đang là thành viên với vai trò đi kèm.
    Active(Role),
    /// Không phải thành viên (chưa tham gia, đã rời hoặc đã bị thu hồi).
    NotMember,
    /// Không tra cứu được tư cách thành viên. Fail-closed.
    Unknown,
}

/// Trạng thái thiết bị đang xem, do server suy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceState {
    /// Thiết bị còn hiệu lực, kèm loại thiết bị cho
    /// [`crate::permission::authorize`].
    Active(DeviceContext),
    /// Thiết bị đã bị thu hồi.
    Revoked,
    /// Không tra cứu được thiết bị. Fail-closed.
    Unknown,
}

/// Bằng chứng xác thực vào phiên xem, gắn chặt với người xem
/// (`account_id`/`device_id`), space và phiên (`session_id`) sắp cấp.
/// Chỉ có hiệu lực trong cửa sổ `observed_at <= now < valid_until`: một
/// lần xác thực cho phiên/chủ thể khác, trong tương lai hay đã cũ đều
/// không cấp được lease.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct EntryAuthenticationEvidence {
    account_id: AccountId,
    device_id: DeviceId,
    space_id: SpaceId,
    session_id: SessionId,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl EntryAuthenticationEvidence {
    #[must_use]
    pub const fn new(
        account_id: AccountId,
        device_id: DeviceId,
        space_id: SpaceId,
        session_id: SessionId,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            device_id,
            space_id,
            session_id,
            observed_at,
            valid_until,
        }
    }

    #[must_use]
    pub const fn account_id(self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn device_id(self) -> DeviceId {
        self.device_id
    }

    #[must_use]
    pub const fn space_id(self) -> SpaceId {
        self.space_id
    }

    #[must_use]
    pub const fn session_id(self) -> SessionId {
        self.session_id
    }

    #[must_use]
    pub const fn observed_at(self) -> UnixSeconds {
        self.observed_at
    }

    #[must_use]
    pub const fn valid_until(self) -> UnixSeconds {
        self.valid_until
    }
}

/// Xác thực vào phiên xem khi cấp lease mới (FR-08/FR-09). Chỉ xét khi cấp
/// mới; làm mới không xác thực lại.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryAuthentication {
    Satisfied(EntryAuthenticationEvidence),
    NotSatisfied,
    /// Không khẳng định được kết quả xác thực. Fail-closed.
    Unknown,
}

/// Ảnh chụp thẩm quyền tại thời điểm cấp/làm mới/request, do tầng gọi đọc
/// từ CSDL/server trong cùng giao dịch/CAS với lần ghi lease (FR-11: ảnh
/// chụp đầy đủ, mới đọc ở **mọi** request, xem [`authorize_lease_request`]).
///
/// Mọi trường đều là giá trị thẩm quyền phía server (xem bất biến ở đầu
/// module): không trường nào được lấy từ request hay máy khách, kể cả
/// `presence` và `space_deadline`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LeaseAuthorizationSnapshot {
    pub space_id: SpaceId,
    pub account_id: AccountId,
    pub device_id: DeviceId,
    pub account: AccountState,
    pub membership: MembershipState,
    /// Quyền chủ cấp cho thành viên; chỉ có nghĩa khi người xem là thành
    /// viên, nhưng luôn truyền tường minh để [`authorize`] hợp thành.
    pub member_permissions: MemberPermissions,
    pub device: DeviceState,
    /// Trạng thái hiệu lực của space (xem
    /// [`crate::status::effective_status`]). `None` là fail-closed: không
    /// cấp/làm mới/request, không mặc định thành `Active`.
    pub status: Option<SpaceStatus>,
    pub epoch: Epoch,
    pub policy_version: PolicyVersion,
    pub access_mode: AccessMode,
    /// Hạn của space nếu có. Bắt buộc ở [`AccessMode::TimeLimited`]; ở các
    /// chế độ khác, nếu có thì vẫn chặn trên hạn lease.
    pub space_deadline: Option<UnixSeconds>,
    pub presence: PresenceEvidence,
}

/// Lý do thu hồi lease (mất thẩm quyền hoặc thu hồi tường minh).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RevocationReason {
    /// Tầng gọi thu hồi tường minh qua [`Lease::revoke`].
    Explicit,
    /// Tài khoản không còn hoạt động hoặc không khẳng định được.
    AccountUnavailable,
    /// Không còn là thành viên hoặc không khẳng định được.
    MembershipUnavailable,
    /// Thiết bị bị thu hồi hoặc không khẳng định được.
    DeviceUnavailable,
    /// Quyền xem bị rút, trạng thái space không còn cho xem/không khẳng
    /// định được, hoặc cấu hình/hàng rào trôi lệch/rollback.
    AuthorizationWithdrawn,
}

/// Lý do lease kết thúc mà không phải thu hồi thẩm quyền.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EndReason {
    /// Phiên xem kết thúc tường minh qua [`Lease::end`].
    SessionEnded,
    /// Điều kiện hiện diện không còn thỏa/không khẳng định được/không khớp
    /// chế độ/chủ thể hay ngoài cửa sổ hiệu lực tại lần xét.
    PresenceUnavailable,
    /// Hạn space đã tới, hoặc chế độ giới hạn thời gian mất hạn space.
    SpaceDeadlineUnavailable,
    /// Phê duyệt của chủ cho phiên đã hết hạn hoặc không gắn đúng phiên.
    OwnerApprovalExpired,
    /// Hạn tuyệt đối của phiên đã tới: không làm mới thêm được nữa, phải
    /// xác thực vào phiên lại và cấp phiên mới.
    SessionDeadlineReached,
}

/// Trạng thái của một lease. Lý do thu hồi/kết thúc nằm ngay trong biến thể
/// để trạng thái cuối và lý do không thể lệch nhau trong bản ghi lưu trữ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LeaseState {
    Active,
    /// Đã bị lease mới của cùng phiên thay thế khi làm mới.
    Superseded,
    Revoked(RevocationReason),
    Ended(EndReason),
    /// Đã quá hạn, ghi tường minh khi lần xét đầu tiên sau hạn quan sát
    /// thấy hết hạn ([`Lease::observe_expiry`], [`Lease::renew`],
    /// [`authorize_lease_request`]): đồng hồ lùi sau đó không hồi sinh
    /// được lease. [`Lease::state_at`] cũng suy ra trạng thái này từ thời
    /// gian cho lease `Active` đã quá `expires_at` chưa được quan sát.
    Expired,
}

/// Lý do từ chối cấp/làm mới/request, chi tiết cho phía server. **Cấm** đưa
/// `Display`/`Debug` của kiểu này ra API hay log; ra ngoài chỉ qua
/// [`LeaseDenial::public_code`].
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum LeaseDenial {
    #[error("account is not active")]
    AccountNotActive,
    #[error("account state unknown")]
    AccountStateUnknown,
    #[error("account is not a member of the space")]
    NotMember,
    #[error("membership state unknown")]
    MembershipStateUnknown,
    #[error("device is revoked")]
    DeviceRevoked,
    #[error("device state unknown")]
    DeviceStateUnknown,
    /// Trạng thái hiệu lực của space là `None` (fail-closed).
    #[error("space status unavailable")]
    StatusUnavailable,
    /// [`authorize`] từ chối tác vụ xem với trạng thái/vai trò/quyền/thiết
    /// bị hiện tại.
    #[error("view not authorized")]
    ViewNotAuthorized,
    #[error("presence requirement not satisfied")]
    PresenceNotSatisfied,
    #[error("presence unknown")]
    PresenceUnknown,
    /// Bằng chứng hiện diện không khớp chính xác chế độ truy cập.
    #[error("presence evidence does not match access mode")]
    PresenceModeMismatch,
    /// Bằng chứng hiện diện gắn sai chủ thể/space/phía kia (kể cả phía kia
    /// trùng người xem).
    #[error("presence evidence bound to another subject")]
    PresenceEvidenceMismatch,
    /// Bằng chứng hiện diện ngoài cửa sổ `observed_at <= now <
    /// valid_until` (quan sát trong tương lai hoặc đã hết hiệu lực).
    #[error("presence evidence stale")]
    PresenceEvidenceStale,
    /// Cửa sổ bằng chứng đồng hiện diện còn tươi nhưng dài hơn trần
    /// F9 [`crate::cto_policy::CO_PRESENCE_EVIDENCE_MAX_WINDOW_SECS`]
    /// giây (tràn miền tính là quá dài; cửa sổ không dương đã bị báo
    /// stale trước).
    #[error("presence evidence window too long")]
    PresenceEvidenceWindowTooLong,
    /// Phê duyệt của chủ gắn sai phiên/chủ thể/space/thiết bị, hoặc người
    /// phê duyệt trùng người xem.
    #[error("owner approval bound to another session or subject")]
    OwnerApprovalMismatch,
    /// Chế độ giới hạn thời gian nhưng ảnh chụp không có hạn space.
    #[error("time-limited space has no deadline")]
    MissingSpaceDeadline,
    #[error("space deadline reached")]
    SpaceDeadlineReached,
    #[error("owner approval expired")]
    OwnerApprovalExpired,
    /// Cửa sổ phê duyệt của chủ còn tươi nhưng dài hơn trần F9
    /// [`crate::cto_policy::OWNER_APPROVAL_EVIDENCE_MAX_WINDOW_SECS`]
    /// giây (tràn miền tính là quá dài; cửa sổ không dương đã bị báo
    /// hết hạn trước).
    #[error("owner approval window too long")]
    OwnerApprovalWindowTooLong,
    /// Hạn tuyệt đối của phiên đã tới tại lần làm mới.
    #[error("session absolute deadline reached")]
    SessionDeadlineReached,
    /// Chế độ truy cập/hạn space/phê duyệt/tài khoản phía kia trong ảnh
    /// chụp khác lease đang giữ trong khi epoch/`policy_version` không
    /// đổi, hoặc `approval_id` đổi mà `policy_version` không tiến (epoch
    /// tiến một mình không đủ cho phê duyệt mới): cấu hình đã đổi mà hàng
    /// rào tương ứng không tăng, ảnh chụp không nhất quán.
    #[error("access configuration drifted without fence change")]
    ConfigurationDrift,
    /// Epoch trong ảnh chụp nhỏ hơn epoch của lease (rollback/replica cũ).
    #[error("epoch rollback")]
    EpochRollback,
    /// `policy_version` trong ảnh chụp nhỏ hơn của lease (rollback).
    #[error("policy version rollback")]
    PolicyVersionRollback,
    /// `now + ttl`/`now + max_session` tràn miền thời gian. Đây là lỗi
    /// đồng hồ/cấu hình, không phải từ chối thẩm quyền: khi làm mới, lease
    /// cũ không bị kết thúc vì lỗi này (xem [`Lease::renew`]).
    #[error("lease timestamp out of range")]
    TimestampOutOfRange,
}

impl LeaseDenial {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài, giống nhau cho mọi
    /// lý do để không lộ chế độ truy cập, hiện diện của phía kia, trạng
    /// thái space hay tư cách thành viên.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }

    /// Trạng thái kết thúc áp cho lease cũ khi lần xét bị từ chối vì lý do
    /// này. `None` nghĩa là không kết thúc lease cũ (lỗi đồng hồ/cấu hình,
    /// không phải mất thẩm quyền).
    const fn termination(self) -> Option<LeaseState> {
        match self {
            Self::AccountNotActive | Self::AccountStateUnknown => {
                Some(LeaseState::Revoked(RevocationReason::AccountUnavailable))
            }
            Self::NotMember | Self::MembershipStateUnknown => {
                Some(LeaseState::Revoked(RevocationReason::MembershipUnavailable))
            }
            Self::DeviceRevoked | Self::DeviceStateUnknown => {
                Some(LeaseState::Revoked(RevocationReason::DeviceUnavailable))
            }
            Self::StatusUnavailable
            | Self::ViewNotAuthorized
            | Self::ConfigurationDrift
            | Self::EpochRollback
            | Self::PolicyVersionRollback => Some(LeaseState::Revoked(
                RevocationReason::AuthorizationWithdrawn,
            )),
            Self::PresenceNotSatisfied
            | Self::PresenceUnknown
            | Self::PresenceModeMismatch
            | Self::PresenceEvidenceMismatch
            | Self::PresenceEvidenceStale
            | Self::PresenceEvidenceWindowTooLong => {
                Some(LeaseState::Ended(EndReason::PresenceUnavailable))
            }
            Self::MissingSpaceDeadline | Self::SpaceDeadlineReached => {
                Some(LeaseState::Ended(EndReason::SpaceDeadlineUnavailable))
            }
            Self::OwnerApprovalMismatch
            | Self::OwnerApprovalExpired
            | Self::OwnerApprovalWindowTooLong => {
                Some(LeaseState::Ended(EndReason::OwnerApprovalExpired))
            }
            Self::SessionDeadlineReached => {
                Some(LeaseState::Ended(EndReason::SessionDeadlineReached))
            }
            Self::TimestampOutOfRange => None,
        }
    }
}

/// Lỗi cấp lease mới. Chi tiết chỉ cho phía server; trả ra ngoài qua
/// [`LeaseIssueError::public_code`], cấm `Display`/`Debug` ra API/log.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum LeaseIssueError {
    /// Xác thực vào phiên chưa thỏa.
    #[error("entry authentication not satisfied")]
    EntryAuthenticationNotSatisfied,
    /// Không khẳng định được kết quả xác thực vào phiên.
    #[error("entry authentication unknown")]
    EntryAuthenticationUnknown,
    /// Bằng chứng xác thực gắn sai chủ thể/space/phiên sắp cấp.
    #[error("entry authentication bound to another session or subject")]
    EntryAuthenticationMismatch,
    /// Bằng chứng xác thực ngoài cửa sổ `observed_at <= now <
    /// valid_until`.
    #[error("entry authentication stale")]
    EntryAuthenticationStale,
    /// Cửa sổ bằng chứng xác thực vào phiên còn tươi nhưng dài hơn
    /// trần [`crate::cto_policy::AUTH_ASSERTION_WINDOW_SECS`] giây
    /// (tràn miền tính là quá dài; cửa sổ không dương đã bị báo stale
    /// trước); chỉ xét khi cấp mới.
    #[error("entry authentication window too long")]
    EntryAuthenticationWindowTooLong,
    /// Ảnh chụp thẩm quyền bị từ chối.
    #[error("{0}")]
    Denied(#[from] LeaseDenial),
}

impl LeaseIssueError {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài, giống nhau cho mọi
    /// lý do.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

/// Lỗi làm mới lease. Chi tiết chỉ cho phía server; trả ra ngoài qua
/// [`LeaseRenewError::public_code`], cấm `Display`/`Debug` ra API/log.
///
/// Lease cũ bị kết thúc khi lỗi là [`LeaseRenewError::Denied`] vì mất thẩm
/// quyền/hiện diện/hạn/trôi lệch/rollback — kể cả khi lần làm mới đồng
/// thời quá sớm hay trùng định danh, vì ảnh chụp được xét **trước** hai
/// kiểm tra đó. Ngoại lệ duy nhất là lỗi đồng hồ
/// [`LeaseDenial::TimestampOutOfRange`]. Lệch chủ thể, quá sớm với ảnh chụp
/// đạt, trùng định danh với ảnh chụp đạt, đồng hồ lùi trước lúc cấp và đã
/// ở trạng thái cuối không đụng vào lease cũ; đã quá hạn thì lease cũ được
/// ghi `Expired` tường minh.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum LeaseRenewError {
    /// Ảnh chụp thuộc space/tài khoản/thiết bị khác với lease cũ. Lease cũ
    /// giữ nguyên: một ảnh chụp của chủ thể khác không được kết thúc lease
    /// của chủ thể này.
    #[error("snapshot subject does not match lease")]
    SubjectMismatch,
    /// Định danh lease mới đã dùng trong chuỗi phiên này (trùng lease hiện
    /// tại hoặc bất kỳ lease tiền nhiệm nào): tái dùng định danh làm
    /// audit/idempotency không phân biệt được hai vòng đời. Lease cũ giữ
    /// nguyên khi ảnh chụp đạt.
    #[error("new lease id already used in session")]
    DuplicateLeaseId,
    /// Lease đã ở trạng thái cuối; không làm mới, không hồi sinh được.
    #[error("lease already terminated")]
    AlreadyTerminated(LeaseState),
    /// `now` trước thời điểm cấp lease cũ (đồng hồ lệch/bản ghi tương
    /// lai). Lease cũ giữ nguyên.
    #[error("lease not yet valid")]
    NotYetValid,
    /// Lease cũ đã quá hạn và vừa được ghi `Expired` tường minh: không làm
    /// mới được nữa, phải cấp mới kèm xác thực vào phiên.
    #[error("lease expired")]
    Expired,
    /// Chưa tới cửa sổ làm mới, hàng rào không tiến và ảnh chụp đạt. Lease
    /// cũ giữ nguyên và vẫn dùng được tới hạn của nó.
    #[error("lease renewal too early")]
    TooEarly {
        /// Mốc sớm nhất làm mới được theo cửa sổ thường.
        renew_after: UnixSeconds,
    },
    /// Bộ đếm `generation` của chuỗi phiên đã cạn: không làm mới được nữa,
    /// phải cấp phiên mới. Lease cũ giữ nguyên tới hạn của nó.
    #[error("lease generation exhausted")]
    GenerationExhausted,
    /// Ảnh chụp thẩm quyền bị từ chối; lease cũ bị kết thúc theo lý do
    /// (trừ lỗi đồng hồ [`LeaseDenial::TimestampOutOfRange`]).
    #[error("{0}")]
    Denied(#[from] LeaseDenial),
}

impl LeaseRenewError {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài, giống nhau cho mọi
    /// lý do (kể cả quá sớm: máy khách đã biết `renew_after` của lease của
    /// chính nó, API không cần phân biệt thêm).
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

/// Lỗi kiểm tra lease cho một request nội dung (FR-11, xem
/// [`authorize_lease_request`]). Chi tiết chỉ cho phía server; trả ra
/// ngoài qua [`LeaseRequestError::public_code`], cấm `Display`/`Debug` ra
/// API/log.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum LeaseRequestError {
    /// Ảnh chụp thuộc space/tài khoản/thiết bị khác với lease. Lease giữ
    /// nguyên.
    #[error("snapshot subject does not match lease")]
    SubjectMismatch,
    /// Phiên của request khác phiên của lease. Lease giữ nguyên.
    #[error("request session does not match lease")]
    SessionMismatch,
    /// Lease đã ở trạng thái cuối.
    #[error("lease already terminated")]
    AlreadyTerminated(LeaseState),
    /// `now` trước thời điểm cấp lease. Lease giữ nguyên.
    #[error("lease not yet valid")]
    NotYetValid,
    /// Lease đã quá hạn và vừa được ghi `Expired` tường minh.
    #[error("lease expired")]
    Expired,
    /// Epoch/`policy_version` hiện tại đã tiến so với lease: cấu hình/quyền
    /// đã đổi, request bị chặn cho tới khi làm mới lease. Lease không bị
    /// kết thúc vì lý do này. (`approval_id` đổi mà `policy_version` không
    /// tiến không thuộc trường hợp này: đó là
    /// [`LeaseDenial::ConfigurationDrift`] và kết thúc lease.)
    #[error("lease fence changed; renewal required")]
    FenceChanged,
    /// Ảnh chụp thẩm quyền bị từ chối (gồm trôi lệch/rollback); lease bị
    /// kết thúc theo lý do (trừ lỗi đồng hồ
    /// [`LeaseDenial::TimestampOutOfRange`], không phát sinh ở request).
    #[error("{0}")]
    Denied(#[from] LeaseDenial),
}

impl LeaseRequestError {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài, giống nhau cho mọi
    /// lý do.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

impl LeasePolicyError {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài. Lỗi cấu hình phía
    /// server cũng generic hóa như mọi lỗi lease khác.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

/// Bản ghi lưu trữ của một lease: dữ liệu thuần để tầng lưu trữ ghi/đọc
/// CSDL. Trường đều riêng tư (đọc qua getter, dựng từ hàng CSDL qua
/// `LeaseRecord::from_storage`) để không ai sửa lẻ một trường rồi dựng
/// lại thành lease khác; không `Clone` để không trở thành đường sao chép
/// lease trong bộ nhớ. Dựng lại [`Lease`] bằng `Lease::rehydrate` trong
/// giao dịch. Bản ghi **chỉ** đến từ CSDL của server, không bao giờ nhận
/// từ request.
///
/// Bản ghi không chứa khóa, token hay dữ liệu người dùng. `generation` là
/// phiên bản bản ghi cho CAS bắt buộc và `previous_lease_ids` là lineage
/// của chuỗi phiên (xem bất biến ở đầu module); CSDL là nguồn sự thật,
/// bản ghi trong bộ nhớ chỉ là ảnh chụp.
///
/// ```compile_fail
/// use duovault_domain::lease::LeaseRecord;
/// fn assert_clone<T: Clone>() {}
/// assert_clone::<LeaseRecord>();
/// ```
///
/// ```compile_fail
/// use duovault_domain::lease::LeaseRecord;
/// fn read_field(record: &LeaseRecord) {
///     let _state = record.state;
/// }
/// ```
#[derive(PartialEq, Eq)]
pub struct LeaseRecord {
    id: LeaseId,
    session_id: SessionId,
    space_id: SpaceId,
    account_id: AccountId,
    device_id: DeviceId,
    issued_at: UnixSeconds,
    expires_at: UnixSeconds,
    renew_after: UnixSeconds,
    absolute_deadline: UnixSeconds,
    epoch: Epoch,
    policy_version: PolicyVersion,
    access_mode: AccessMode,
    space_deadline: Option<UnixSeconds>,
    presence: PresenceEvidence,
    state: LeaseState,
    generation: u64,
    previous_lease_ids: Vec<LeaseId>,
}

impl LeaseRecord {
    /// Dựng bản ghi từ một hàng CSDL. Đây là đường duy nhất tầng lưu trữ
    /// đưa dữ liệu đã lưu vào domain; tính nhất quán được kiểm ở
    /// `Lease::rehydrate`, không ở đây.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn from_storage(
        id: LeaseId,
        session_id: SessionId,
        space_id: SpaceId,
        account_id: AccountId,
        device_id: DeviceId,
        issued_at: UnixSeconds,
        expires_at: UnixSeconds,
        renew_after: UnixSeconds,
        absolute_deadline: UnixSeconds,
        epoch: Epoch,
        policy_version: PolicyVersion,
        access_mode: AccessMode,
        space_deadline: Option<UnixSeconds>,
        presence: PresenceEvidence,
        state: LeaseState,
        generation: u64,
        previous_lease_ids: Vec<LeaseId>,
    ) -> Self {
        Self {
            id,
            session_id,
            space_id,
            account_id,
            device_id,
            issued_at,
            expires_at,
            renew_after,
            absolute_deadline,
            epoch,
            policy_version,
            access_mode,
            space_deadline,
            presence,
            state,
            generation,
            previous_lease_ids,
        }
    }

    #[must_use]
    pub const fn id(&self) -> LeaseId {
        self.id
    }

    #[must_use]
    pub const fn session_id(&self) -> SessionId {
        self.session_id
    }

    #[must_use]
    pub const fn space_id(&self) -> SpaceId {
        self.space_id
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
    pub const fn issued_at(&self) -> UnixSeconds {
        self.issued_at
    }

    #[must_use]
    pub const fn expires_at(&self) -> UnixSeconds {
        self.expires_at
    }

    #[must_use]
    pub const fn renew_after(&self) -> UnixSeconds {
        self.renew_after
    }

    #[must_use]
    pub const fn absolute_deadline(&self) -> UnixSeconds {
        self.absolute_deadline
    }

    #[must_use]
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    #[must_use]
    pub const fn policy_version(&self) -> PolicyVersion {
        self.policy_version
    }

    #[must_use]
    pub const fn access_mode(&self) -> AccessMode {
        self.access_mode
    }

    #[must_use]
    pub const fn space_deadline(&self) -> Option<UnixSeconds> {
        self.space_deadline
    }

    #[must_use]
    pub const fn presence(&self) -> PresenceEvidence {
        self.presence
    }

    #[must_use]
    pub const fn state(&self) -> LeaseState {
        self.state
    }

    /// Phiên bản bản ghi cho CAS: tăng mỗi lần ghi (xem bất biến ở đầu
    /// module).
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Định danh mọi lease tiền nhiệm trong chuỗi phiên, theo thứ tự cấp.
    #[must_use]
    pub fn previous_lease_ids(&self) -> &[LeaseId] {
        &self.previous_lease_ids
    }
}

/// Chủ thể/phiên/hàng rào mà tầng gọi độc lập kỳ vọng bản ghi lease mang
/// theo khi dựng lại (`Lease::rehydrate`): suy từ hàng phiên/space hiện
/// tại trong CSDL, không lấy từ chính bản ghi lease hay từ request.
/// `epoch`/`policy_version` là hàng rào **hiện tại** của space: bản ghi
/// mang hàng rào lớn hơn (từ tương lai/rollback phía space) bị từ chối,
/// hàng rào nhỏ hơn được chấp nhận để lần làm mới sớm xử lý thay đổi cấu
/// hình. `absolute_deadline` là hạn tuyệt đối của phiên chốt lúc
/// cấp lease đầu tiên, suy độc lập từ hàng phiên: bản ghi lease đã
/// làm mới sửa hạn này (span tính từ `issued_at` mới vẫn vừa
/// `max_session_secs`) bị từ chối, phiên không kéo quá trần phiên
/// tối đa qua rehydrate.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExpectedLeaseBinding {
    pub session_id: SessionId,
    pub space_id: SpaceId,
    pub account_id: AccountId,
    pub device_id: DeviceId,
    pub epoch: Epoch,
    pub policy_version: PolicyVersion,
    pub absolute_deadline: UnixSeconds,
}

/// Lỗi dựng lại lease từ bản ghi lưu trữ. Trả ra ngoài qua
/// [`LeaseRehydrateError::public_code`], cấm `Display`/`Debug` ra API/log.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum LeaseRehydrateError {
    /// Bản ghi vi phạm bất biến của lease (xem `Lease::rehydrate`).
    #[error("invalid lease record")]
    InvalidRecord,
}

impl LeaseRehydrateError {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

/// `Debug` của lease/bản ghi/ảnh chụp/bằng chứng/lỗi bị che toàn bộ: các
/// giá trị này chứa định danh, chế độ truy cập, hiện diện phía kia và lý
/// do từ chối — không được lộ vào log qua một lần `{:?}` vô ý. Ra ngoài
/// chỉ có `public_code` generic.
macro_rules! redacted_debug {
    ($($name:ident),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    )+};
}

redacted_debug!(
    CoPresenceEvidence,
    OwnerApprovalEvidence,
    PresenceEvidence,
    EntryAuthenticationEvidence,
    EntryAuthentication,
    LeaseAuthorizationSnapshot,
    LeaseDenial,
    LeaseIssueError,
    LeaseRenewError,
    LeaseRequestError,
    LeasePolicyError,
    LeaseRehydrateError,
    LeaseRecord,
    ExpectedLeaseBinding,
    Lease,
);

/// Bằng chứng hiện diện có khớp chính xác **loại** chế độ truy cập hay
/// không (chưa xét gắn chủ thể/cửa sổ hiệu lực).
const fn presence_kind_matches(mode: AccessMode, presence: PresenceEvidence) -> bool {
    matches!(
        (mode, presence),
        (AccessMode::Free, PresenceEvidence::NotRequired)
            | (AccessMode::TimeLimited, PresenceEvidence::NotRequired)
            | (
                AccessMode::CoOnline(CoOnlineRequirement::BothAppsOnline),
                PresenceEvidence::BothAppsOnline(_)
            )
            | (
                AccessMode::CoOnline(CoOnlineRequirement::BothInSpace),
                PresenceEvidence::BothInSpace(_)
            )
            | (
                AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession),
                PresenceEvidence::OwnerApproved(_)
            )
    )
}

/// Bằng chứng hai phía gắn đúng người xem/space và phía kia khác người
/// xem (cả tài khoản lẫn thiết bị). Một định nghĩa cho cả xét ảnh chụp
/// lẫn dựng lại bản ghi; cửa sổ hiệu lực xét riêng ở từng nơi.
fn co_presence_bound(
    evidence: CoPresenceEvidence,
    account_id: AccountId,
    device_id: DeviceId,
    space_id: SpaceId,
) -> bool {
    evidence.account_id == account_id
        && evidence.device_id == device_id
        && evidence.space_id == space_id
        && evidence.counterpart_account_id != account_id
        && evidence.counterpart_device_id != device_id
}

/// Phê duyệt gắn đúng phiên/space/người xem, người phê duyệt khác người
/// xem. Cùng vai trò một-nguồn như `co_presence_bound`.
fn owner_approval_bound(
    evidence: OwnerApprovalEvidence,
    session_id: SessionId,
    space_id: SpaceId,
    account_id: AccountId,
    device_id: DeviceId,
) -> bool {
    evidence.session_id == session_id
        && evidence.space_id == space_id
        && evidence.account_id == account_id
        && evidence.device_id == device_id
        && evidence.approver_account_id != account_id
}

/// Xét toàn bộ ảnh chụp thẩm quyền tại `now` cho phiên `session_id`:
/// tài khoản đang hoạt động, đang là thành viên, thiết bị còn hiệu lực,
/// trạng thái space có mặt, [`authorize`] cho phép xem, hiện diện khớp
/// chính xác chế độ + gắn đúng chủ thể/phiên/space/thiết bị (phía kia/người
/// phê duyệt khác người xem) + trong cửa sổ hiệu lực, chế độ giới hạn thời
/// gian có hạn space, và các trần hạn space/hạn bằng chứng chưa tới.
/// Fail-closed ở mọi cổng `Unknown`/thiếu dữ liệu.
///
/// Thứ tự trần tường minh: hạn space được báo trước hạn bằng chứng khi cả
/// hai cùng qua.
fn validate_authorization(
    snapshot: &LeaseAuthorizationSnapshot,
    session_id: SessionId,
    now: UnixSeconds,
) -> Result<(), LeaseDenial> {
    match snapshot.account {
        AccountState::Active => {}
        AccountState::Inactive => return Err(LeaseDenial::AccountNotActive),
        AccountState::Unknown => return Err(LeaseDenial::AccountStateUnknown),
    }
    let role = match snapshot.membership {
        MembershipState::Active(role) => role,
        MembershipState::NotMember => return Err(LeaseDenial::NotMember),
        MembershipState::Unknown => return Err(LeaseDenial::MembershipStateUnknown),
    };
    let device = match snapshot.device {
        DeviceState::Active(context) => context,
        DeviceState::Revoked => return Err(LeaseDenial::DeviceRevoked),
        DeviceState::Unknown => return Err(LeaseDenial::DeviceStateUnknown),
    };
    let status = snapshot.status.ok_or(LeaseDenial::StatusUnavailable)?;
    if !authorize(
        status,
        role,
        snapshot.member_permissions,
        Action::View,
        device,
    ) {
        return Err(LeaseDenial::ViewNotAuthorized);
    }
    if !presence_kind_matches(snapshot.access_mode, snapshot.presence) {
        return Err(match snapshot.presence {
            PresenceEvidence::NotSatisfied => LeaseDenial::PresenceNotSatisfied,
            PresenceEvidence::Unknown => LeaseDenial::PresenceUnknown,
            _ => LeaseDenial::PresenceModeMismatch,
        });
    }
    // Gắn chủ thể của bằng chứng: một bằng chứng cho phiên/chủ thể/space/
    // thiết bị khác không bao giờ thỏa cho lần xét này, và phía kia/người
    // phê duyệt trùng người xem không phải bằng chứng hai phía.
    match snapshot.presence {
        PresenceEvidence::BothAppsOnline(evidence) | PresenceEvidence::BothInSpace(evidence) => {
            if !co_presence_bound(
                evidence,
                snapshot.account_id,
                snapshot.device_id,
                snapshot.space_id,
            ) {
                return Err(LeaseDenial::PresenceEvidenceMismatch);
            }
        }
        PresenceEvidence::OwnerApproved(evidence) => {
            if !owner_approval_bound(
                evidence,
                session_id,
                snapshot.space_id,
                snapshot.account_id,
                snapshot.device_id,
            ) {
                return Err(LeaseDenial::OwnerApprovalMismatch);
            }
        }
        PresenceEvidence::NotRequired
        | PresenceEvidence::NotSatisfied
        | PresenceEvidence::Unknown => {}
    }
    if snapshot.access_mode == AccessMode::TimeLimited && snapshot.space_deadline.is_none() {
        return Err(LeaseDenial::MissingSpaceDeadline);
    }
    if let Some(deadline) = snapshot.space_deadline
        && deadline <= now
    {
        return Err(LeaseDenial::SpaceDeadlineReached);
    }
    // Cửa sổ hiệu lực của bằng chứng: observed_at <= now < valid_until.
    match snapshot.presence {
        PresenceEvidence::BothAppsOnline(evidence) | PresenceEvidence::BothInSpace(evidence) => {
            if evidence.observed_at > now || evidence.valid_until <= now {
                return Err(LeaseDenial::PresenceEvidenceStale);
            }
        }
        PresenceEvidence::OwnerApproved(evidence) => {
            if evidence.observed_at > now {
                return Err(LeaseDenial::PresenceEvidenceStale);
            }
            if evidence.valid_until <= now {
                return Err(LeaseDenial::OwnerApprovalExpired);
            }
        }
        PresenceEvidence::NotRequired
        | PresenceEvidence::NotSatisfied
        | PresenceEvidence::Unknown => {}
    }
    // Trần độ dài cửa sổ F9 xét sau độ tươi như `caller_guard`: bằng
    // chứng vừa cũ vừa dài cửa sổ báo stale/hết hạn như cũ, bằng
    // chứng còn tươi nhưng cửa sổ quá dài bị từ chối tại domain ở cả
    // cấp/làm mới/request (guard tầng gọi giữ nguyên, không nới).
    match snapshot.presence {
        PresenceEvidence::BothAppsOnline(evidence) | PresenceEvidence::BothInSpace(evidence) => {
            if crate::cto_policy::evidence_window_too_long(
                evidence.observed_at,
                evidence.valid_until,
                crate::cto_policy::CO_PRESENCE_EVIDENCE_MAX_WINDOW_SECS,
            ) {
                return Err(LeaseDenial::PresenceEvidenceWindowTooLong);
            }
        }
        PresenceEvidence::OwnerApproved(evidence) => {
            if crate::cto_policy::evidence_window_too_long(
                evidence.observed_at,
                evidence.valid_until,
                crate::cto_policy::OWNER_APPROVAL_EVIDENCE_MAX_WINDOW_SECS,
            ) {
                return Err(LeaseDenial::OwnerApprovalWindowTooLong);
            }
        }
        PresenceEvidence::NotRequired
        | PresenceEvidence::NotSatisfied
        | PresenceEvidence::Unknown => {}
    }
    Ok(())
}

/// `renew_after = max(issued_at, expires_at - renew_before)`.
/// `expires_at - renew_before` tràn dưới nghĩa là mốc đó nằm trước mọi mốc
/// biểu diễn được, tức chắc chắn trước `issued_at`: `renew_after` là
/// `issued_at`. Không dùng phép trừ bão hòa che mất trường hợp này.
fn renew_after_for(
    issued_at: UnixSeconds,
    expires_at: UnixSeconds,
    renew_before_expiry_secs: i64,
) -> UnixSeconds {
    match expires_at.get().checked_sub(renew_before_expiry_secs) {
        Some(candidate) if candidate > issued_at.get() => UnixSeconds::new(candidate),
        _ => issued_at,
    }
}

/// Chặn trên một mốc hạn bởi hạn space và hạn bằng chứng hiện diện (nếu
/// có): hạn lease và hạn xem tiếp đều không vượt hai trần này.
fn cap_by_space_and_presence(
    deadline: UnixSeconds,
    space_deadline: Option<UnixSeconds>,
    presence: PresenceEvidence,
) -> UnixSeconds {
    let mut deadline = deadline;
    if let Some(space_deadline) = space_deadline {
        deadline = deadline.min(space_deadline);
    }
    if let Some(valid_until) = presence.valid_until() {
        deadline = deadline.min(valid_until);
    }
    deadline
}

/// Xét ảnh chụp và tính điều khoản của lease cấp/làm mới tại `now`.
///
/// Hạn lease là mốc sớm nhất trong `now + ttl` (cộng có kiểm tra tràn),
/// hạn space nếu có, hạn bằng chứng hiện diện nếu có và hạn tuyệt đối của
/// phiên. `absolute_deadline` là `None` khi cấp mới (tính bằng
/// `now + max_session_secs`, cộng có kiểm tra tràn) và là hạn tuyệt đối đã
/// chốt của phiên khi làm mới — làm mới không bao giờ kéo dài được hạn
/// tuyệt đối, kể cả khi chính sách lúc làm mới nới `max_session_secs`.
/// Trần nào đã tới hoặc qua `now` đều từ chối thay vì cấp lease đã chết.
fn validate_snapshot(
    snapshot: &LeaseAuthorizationSnapshot,
    session_id: SessionId,
    policy: LeasePolicy,
    now: UnixSeconds,
    absolute_deadline: Option<UnixSeconds>,
) -> Result<(UnixSeconds, UnixSeconds, UnixSeconds), LeaseDenial> {
    validate_authorization(snapshot, session_id, now)?;
    let absolute_deadline = match absolute_deadline {
        Some(deadline) => {
            if deadline <= now {
                return Err(LeaseDenial::SessionDeadlineReached);
            }
            deadline
        }
        None => now
            .get()
            .checked_add(policy.max_session_secs)
            .map(UnixSeconds::new)
            .ok_or(LeaseDenial::TimestampOutOfRange)?,
    };
    // Cộng có kiểm tra trước khi lấy mốc sớm nhất với các trần, nhất quán
    // với lời mời: tràn miền thời gian là lỗi đồng hồ/cấu hình và bị từ
    // chối kể cả khi một trần hữu hạn lẽ ra đã chặn hạn lease xuống.
    let ttl_deadline = now
        .get()
        .checked_add(policy.ttl_secs)
        .map(UnixSeconds::new)
        .ok_or(LeaseDenial::TimestampOutOfRange)?;
    let expires_at = cap_by_space_and_presence(
        ttl_deadline.min(absolute_deadline),
        snapshot.space_deadline,
        snapshot.presence,
    );
    let renew_after = renew_after_for(now, expires_at, policy.renew_before_expiry_secs);
    Ok((expires_at, renew_after, absolute_deadline))
}

/// Lease phiên xem của một tài khoản + thiết bị trong một space.
///
/// Chỉ dựng được qua [`Lease::issue`], [`Lease::renew`] và
/// `Lease::rehydrate`; trường đều riêng tư. Cố ý không `Clone` (bản sao
/// trong bộ nhớ là một lease dùng được song song sau khi bản gốc đã bị
/// thay/thu hồi):
///
/// ```compile_fail
/// use duovault_domain::lease::Lease;
/// fn assert_clone<T: Clone>() {}
/// assert_clone::<Lease>();
/// ```
#[derive(PartialEq, Eq)]
pub struct Lease {
    id: LeaseId,
    session_id: SessionId,
    space_id: SpaceId,
    account_id: AccountId,
    device_id: DeviceId,
    issued_at: UnixSeconds,
    expires_at: UnixSeconds,
    renew_after: UnixSeconds,
    absolute_deadline: UnixSeconds,
    epoch: Epoch,
    policy_version: PolicyVersion,
    access_mode: AccessMode,
    space_deadline: Option<UnixSeconds>,
    presence: PresenceEvidence,
    state: LeaseState,
    generation: u64,
    previous_lease_ids: Vec<LeaseId>,
}

impl Lease {
    /// Cấp lease mới cho một phiên xem, kèm xác thực vào phiên.
    ///
    /// `id`/`session_id` do tầng gọi sinh tường minh bằng CSPRNG, không tái
    /// dùng phiên cũ; `snapshot`, `entry_authentication`, `policy` và `now`
    /// đều suy từ CSDL/server (xem bất biến ở đầu module). Bằng chứng xác
    /// thực phải gắn đúng chủ thể/space/phiên sắp cấp và còn trong cửa sổ
    /// hiệu lực. Lease dùng được trong `[now, expires_at)`, hạn tuyệt đối
    /// của phiên là `now + policy.max_session_secs` (cộng có kiểm tra
    /// tràn) và `generation` khởi đầu là 1. Tầng gọi ghi lease, tiêu hao
    /// phê duyệt của chủ nếu có và ràng buộc một lease `Active`/phiên
    /// trong cùng giao dịch.
    ///
    /// # Errors
    ///
    /// [`LeaseIssueError`] khi xác thực vào phiên chưa thỏa/không khẳng
    /// định được/gắn sai/cũ (xét trước ảnh chụp, không lộ trạng thái thẩm
    /// quyền), hoặc [`LeaseIssueError::Denied`] khi ảnh chụp bị từ chối.
    pub fn issue(
        id: LeaseId,
        session_id: SessionId,
        snapshot: LeaseAuthorizationSnapshot,
        entry_authentication: EntryAuthentication,
        policy: LeasePolicy,
        now: UnixSeconds,
    ) -> Result<Self, LeaseIssueError> {
        match entry_authentication {
            EntryAuthentication::Satisfied(evidence) => {
                if evidence.account_id != snapshot.account_id
                    || evidence.device_id != snapshot.device_id
                    || evidence.space_id != snapshot.space_id
                    || evidence.session_id != session_id
                {
                    return Err(LeaseIssueError::EntryAuthenticationMismatch);
                }
                if evidence.observed_at > now || evidence.valid_until <= now {
                    return Err(LeaseIssueError::EntryAuthenticationStale);
                }
                if crate::cto_policy::evidence_window_too_long(
                    evidence.observed_at,
                    evidence.valid_until,
                    crate::cto_policy::AUTH_ASSERTION_WINDOW_SECS,
                ) {
                    return Err(LeaseIssueError::EntryAuthenticationWindowTooLong);
                }
            }
            EntryAuthentication::NotSatisfied => {
                return Err(LeaseIssueError::EntryAuthenticationNotSatisfied);
            }
            EntryAuthentication::Unknown => {
                return Err(LeaseIssueError::EntryAuthenticationUnknown);
            }
        }
        let (expires_at, renew_after, absolute_deadline) =
            validate_snapshot(&snapshot, session_id, policy, now, None)?;
        Ok(Self::from_snapshot(
            id,
            session_id,
            &snapshot,
            now,
            expires_at,
            renew_after,
            absolute_deadline,
            1,
            Vec::new(),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn from_snapshot(
        id: LeaseId,
        session_id: SessionId,
        snapshot: &LeaseAuthorizationSnapshot,
        issued_at: UnixSeconds,
        expires_at: UnixSeconds,
        renew_after: UnixSeconds,
        absolute_deadline: UnixSeconds,
        generation: u64,
        previous_lease_ids: Vec<LeaseId>,
    ) -> Self {
        Self {
            id,
            session_id,
            space_id: snapshot.space_id,
            account_id: snapshot.account_id,
            device_id: snapshot.device_id,
            issued_at,
            expires_at,
            renew_after,
            absolute_deadline,
            epoch: snapshot.epoch,
            policy_version: snapshot.policy_version,
            access_mode: snapshot.access_mode,
            space_deadline: snapshot.space_deadline,
            presence: snapshot.presence,
            state: LeaseState::Active,
            generation,
            previous_lease_ids,
        }
    }

    /// Chuyển lease `Active` sang trạng thái cuối và tăng `generation`
    /// (mỗi lần ghi tăng một). Trả `false` nếu đã ở trạng thái cuối:
    /// trạng thái cuối đầu tiên thắng, không hồi sinh, không tăng
    /// `generation` cho lần ghi không đổi gì. `generation` bão hòa ở
    /// `u64::MAX` thay vì tràn — thu hồi/kết thúc/hết hạn phải luôn ghi
    /// được; chuỗi phiên chạm trần đó không làm mới được nữa
    /// ([`LeaseRenewError::GenerationExhausted`]).
    fn transition(&mut self, state: LeaseState) -> bool {
        if self.state == LeaseState::Active {
            self.state = state;
            self.generation = self.generation.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// Ảnh chụp thuộc đúng space/tài khoản/thiết bị của lease này không
    /// (lệch chủ thể thì lease giữ nguyên; kiểm tra này luôn đứng đầu).
    fn snapshot_subject_matches(&self, snapshot: &LeaseAuthorizationSnapshot) -> bool {
        snapshot.space_id == self.space_id
            && snapshot.account_id == self.account_id
            && snapshot.device_id == self.device_id
    }

    /// Kết thúc lease theo lý do từ chối (lỗi đồng hồ thì không). Một
    /// đường duy nhất cho làm mới/request, tránh bỏ qua denial (fail-open).
    fn terminate_on_denial(&mut self, denial: LeaseDenial) {
        if let Some(termination) = denial.termination() {
            self.transition(termination);
        }
    }

    /// Trôi lệch/rollback giữa lease đang giữ và ảnh chụp mới: epoch hay
    /// `policy_version` lùi là rollback; hàng rào không đổi mà chế độ truy
    /// cập, hạn space, phê duyệt (định danh/`valid_until`/người phê duyệt)
    /// hay tài khoản phía kia khác lease là cấu hình trôi lệch (đổi thiết
    /// bị phía kia thì không). Riêng nhận approval mới (kể cả None → Some) yêu cầu
    /// `policy_version` tiến: epoch tiến một mình không đủ, vẫn là trôi
    /// lệch. Cả hai đều là denial kết thúc lease. Ngoài ngoại lệ phê duyệt
    /// mới đó, hàng rào tiến thì các thay đổi trên hợp lệ (đi kèm tăng
    /// hàng rào trong cùng giao dịch phía tầng gọi).
    fn drift_denial(&self, snapshot: &LeaseAuthorizationSnapshot) -> Option<LeaseDenial> {
        if snapshot.epoch < self.epoch {
            return Some(LeaseDenial::EpochRollback);
        }
        if snapshot.policy_version < self.policy_version {
            return Some(LeaseDenial::PolicyVersionRollback);
        }
        // Phê duyệt mới phải đi kèm tăng policy_version riêng: kiểm tra
        // trước quy tắc hàng rào chung để epoch tiến không che được nó.
        let held_approval = self.presence.owner_approval();
        let fresh_approval = snapshot.presence.owner_approval();
        let approval_is_new = match (held_approval, fresh_approval) {
            (None, Some(_)) => true,
            (Some(held), Some(fresh)) => held.approval_id != fresh.approval_id,
            _ => false,
        };
        if approval_is_new && snapshot.policy_version == self.policy_version {
            return Some(LeaseDenial::ConfigurationDrift);
        }
        if snapshot.epoch == self.epoch && snapshot.policy_version == self.policy_version {
            let approval_drifted = matches!(
                (held_approval, fresh_approval),
                (Some(held), Some(fresh))
                    if held.approval_id != fresh.approval_id
                        || held.valid_until != fresh.valid_until
                        || held.approver_account_id != fresh.approver_account_id
            );
            let counterpart_drifted = matches!(
                (
                    self.presence.counterpart_account_id(),
                    snapshot.presence.counterpart_account_id(),
                ),
                (Some(held), Some(fresh)) if held != fresh
            );
            if snapshot.access_mode != self.access_mode
                || snapshot.space_deadline != self.space_deadline
                || approval_drifted
                || counterpart_drifted
            {
                return Some(LeaseDenial::ConfigurationDrift);
            }
        }
        None
    }

    /// Làm mới lease: xét lại toàn bộ ảnh chụp thẩm quyền (không xác thực
    /// vào phiên lại) và, nếu đạt, thay lease này bằng lease mới cùng
    /// phiên, cùng hạn tuyệt đối, `generation` tăng một và lineage nối dài
    /// thêm định danh lease cũ.
    ///
    /// Thứ tự xét cố định: lệch chủ thể (không đụng lease cũ) → đã ở trạng
    /// thái cuối → đồng hồ lùi trước lúc cấp (không đụng) → đã quá hạn (ghi
    /// `Expired` tường minh) → **toàn bộ ảnh chụp + trôi lệch/rollback**
    /// (denial kết thúc lease cũ ngay, kể cả khi lần làm mới quá sớm hay
    /// trùng định danh) → quá sớm → trùng định danh trong chuỗi phiên →
    /// đạt. Chỉ làm mới được trong cửa sổ `[renew_after, expires_at)`,
    /// hoặc sớm hơn khi epoch/`policy_version` của ảnh chụp **tiến** so với
    /// hàng rào của lease cũ. Lease đã hết hạn không làm mới được kể cả khi
    /// hàng rào tiến; hạn tuyệt đối của phiên chặn trên mọi hạn lease mới.
    ///
    /// Tầng gọi ghi cả hai lease (cũ đã thay/kết thúc, mới nếu có) trong
    /// cùng giao dịch/CAS trên `generation` với lần đọc ảnh chụp, kèm ràng
    /// buộc một lease `Active`/phiên. Không làm mới ở nền khi người dùng
    /// không còn hiện diện trong phiên.
    ///
    /// # Errors
    ///
    /// Xem [`LeaseRenewError`]; trả ra ngoài qua
    /// [`LeaseRenewError::public_code`].
    pub fn renew(
        &mut self,
        new_id: LeaseId,
        snapshot: LeaseAuthorizationSnapshot,
        policy: LeasePolicy,
        now: UnixSeconds,
    ) -> Result<Self, LeaseRenewError> {
        if !self.snapshot_subject_matches(&snapshot) {
            return Err(LeaseRenewError::SubjectMismatch);
        }
        if self.state != LeaseState::Active {
            return Err(LeaseRenewError::AlreadyTerminated(self.state));
        }
        if now < self.issued_at {
            return Err(LeaseRenewError::NotYetValid);
        }
        if now >= self.absolute_deadline {
            // Hạn tuyệt đối của phiên là điểm dừng cứng: phiên kết thúc,
            // không làm mới thêm dù ảnh chụp còn đạt.
            self.transition(LeaseState::Ended(EndReason::SessionDeadlineReached));
            return Err(LeaseRenewError::Denied(LeaseDenial::SessionDeadlineReached));
        }
        if now >= self.expires_at {
            self.transition(LeaseState::Expired);
            return Err(LeaseRenewError::Expired);
        }
        // Ảnh chụp xét trước quá-sớm/trùng-định-danh: denial đã biết không
        // bị che để lease cũ sống tiếp tới hạn (fail-open).
        let terms = validate_snapshot(
            &snapshot,
            self.session_id,
            policy,
            now,
            Some(self.absolute_deadline),
        )
        .and_then(|terms| match self.drift_denial(&snapshot) {
            Some(denial) => Err(denial),
            None => Ok(terms),
        });
        let (expires_at, renew_after, absolute_deadline) = match terms {
            Ok(terms) => terms,
            Err(denial) => {
                self.terminate_on_denial(denial);
                return Err(LeaseRenewError::Denied(denial));
            }
        };
        let fence_advanced =
            snapshot.epoch > self.epoch || snapshot.policy_version > self.policy_version;
        if now < self.renew_after && !fence_advanced {
            return Err(LeaseRenewError::TooEarly {
                renew_after: self.renew_after,
            });
        }
        if new_id == self.id || self.previous_lease_ids.contains(&new_id) {
            return Err(LeaseRenewError::DuplicateLeaseId);
        }
        let Some(generation) = self.generation.checked_add(1) else {
            return Err(LeaseRenewError::GenerationExhausted);
        };
        let mut previous_lease_ids = self.previous_lease_ids.clone();
        previous_lease_ids.push(self.id);
        let renewed = Self::from_snapshot(
            new_id,
            self.session_id,
            &snapshot,
            now,
            expires_at,
            renew_after,
            absolute_deadline,
            generation,
            previous_lease_ids,
        );
        self.transition(LeaseState::Superseded);
        Ok(renewed)
    }

    /// Thu hồi lease. Chỉ lease đang `Active` mới chuyển trạng thái (và
    /// tăng `generation`); thu hồi/kết thúc lại một lease đã ở trạng thái
    /// cuối không đổi gì và không hồi sinh được (idempotent, trạng thái
    /// cuối đầu tiên thắng). Trả `true` khi lần gọi này vừa chuyển trạng
    /// thái, để tầng gọi biết có cần ghi/audit hay không.
    pub fn revoke(&mut self, reason: RevocationReason) -> bool {
        self.transition(LeaseState::Revoked(reason))
    }

    /// Kết thúc phiên xem tường minh ([`EndReason::SessionEnded`]). Cùng
    /// ngữ nghĩa idempotent/không hồi sinh như [`Lease::revoke`].
    pub fn end(&mut self) -> bool {
        self.transition(LeaseState::Ended(EndReason::SessionEnded))
    }

    /// Quan sát hết hạn: lease `Active` với `now >= expires_at` chuyển
    /// sang `Expired` lưu trữ tường minh và tăng `generation`, để đồng hồ
    /// lùi sau đó không hồi sinh được. Trả `true` khi vừa chuyển trạng
    /// thái (tầng gọi ghi lại bằng CAS). [`Lease::renew`] và
    /// [`authorize_lease_request`] tự làm việc này khi gặp lease quá hạn.
    pub fn observe_expiry(&mut self, now: UnixSeconds) -> bool {
        self.state == LeaseState::Active
            && now >= self.expires_at
            && self.transition(LeaseState::Expired)
    }

    /// Trạng thái tại `now`: lease `Active` đã tới/quá `expires_at` là
    /// [`LeaseState::Expired`]; trạng thái cuối lưu trữ không đổi theo thời
    /// gian. Trước `issued_at` trạng thái lưu trữ vẫn là `Active` nhưng
    /// lease chưa dùng được (xem [`Lease::is_usable_at`]).
    #[must_use]
    pub fn state_at(&self, now: UnixSeconds) -> LeaseState {
        match self.state {
            LeaseState::Active if now >= self.expires_at => LeaseState::Expired,
            state => state,
        }
    }

    /// Lease có đang dùng được tại `now` không: đang `Active` và
    /// `issued_at <= now < expires_at`. Đây là điều kiện cần, không đủ, để
    /// chạm ciphertext — FR-11 vẫn kiểm tra lại toàn bộ ở mọi request qua
    /// [`authorize_lease_request`].
    #[must_use]
    pub fn is_usable_at(&self, now: UnixSeconds) -> bool {
        self.state == LeaseState::Active && self.issued_at <= now && now < self.expires_at
    }

    /// Hạn xem tiếp sau khi mất kết nối (FR-09), hoặc `None` khi không còn
    /// ân hạn nào.
    ///
    /// Chỉ lease `Active` mới có ân hạn, và chỉ khi
    /// `issued_at <= disconnected_at <= now < expires_at` (biên chốt: mất
    /// kết nối đúng lúc cấp hay đúng `now` đều hợp lệ; `now` chạm hạn lease
    /// là hết ân hạn; mốc mất kết nối trong tương lai so với `now` bị từ
    /// chối). Lease đã thu hồi/kết thúc/bị thay/hết hạn luôn trả `None`.
    /// Hạn trả về là mốc sớm nhất trong `disconnected_at + 30 giây`, hạn
    /// lease, hạn space, hạn bằng chứng hiện diện/phê duyệt và hạn tuyệt
    /// đối của phiên — ân hạn không bao giờ kéo dài qua bất kỳ trần nào.
    ///
    /// `Some` **không** tự nó nghĩa là còn ân hạn: mất kết nối đã lâu thì
    /// hạn trả về có thể bằng hoặc trước `now` (ân hạn đã cạn). Tầng gọi
    /// bắt buộc so hạn trả về với giờ server hiện tại và chỉ cho xem tiếp
    /// khi hạn đó **lớn hơn** `now` (`deadline > now`); `deadline <= now`
    /// hay `None` đều là hết ân hạn.
    #[must_use]
    pub fn continuation_deadline(
        &self,
        now: UnixSeconds,
        disconnected_at: UnixSeconds,
    ) -> Option<UnixSeconds> {
        if self.state != LeaseState::Active
            || disconnected_at < self.issued_at
            || disconnected_at > now
            || now >= self.expires_at
        {
            return None;
        }
        let mut deadline = cap_by_space_and_presence(
            self.expires_at.min(self.absolute_deadline),
            self.space_deadline,
            self.presence,
        );
        // Cộng tràn miền thời gian nghĩa là ân hạn vượt mọi mốc biểu diễn
        // được, tức chắc chắn vượt các trần hữu hạn ở trên: trần thắng.
        if let Some(grace_deadline) = disconnected_at
            .get()
            .checked_add(CONTINUATION_GRACE_SECS)
            .map(UnixSeconds::new)
        {
            deadline = deadline.min(grace_deadline);
        }
        Some(deadline)
    }

    /// Bản ghi để tầng lưu trữ ghi CSDL (CAS trên `generation`, ràng buộc
    /// một lease `Active`/phiên). Chỉ dùng cho việc lưu trữ; không dùng để
    /// sao chép/cache lease qua request.
    #[must_use]
    pub fn to_record(&self) -> LeaseRecord {
        LeaseRecord {
            id: self.id,
            session_id: self.session_id,
            space_id: self.space_id,
            account_id: self.account_id,
            device_id: self.device_id,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            renew_after: self.renew_after,
            absolute_deadline: self.absolute_deadline,
            epoch: self.epoch,
            policy_version: self.policy_version,
            access_mode: self.access_mode,
            space_deadline: self.space_deadline,
            presence: self.presence,
            state: self.state,
            generation: self.generation,
            previous_lease_ids: self.previous_lease_ids.clone(),
        }
    }

    /// Dựng lại lease từ bản ghi lưu trữ, đối chiếu với chủ thể/phiên/hàng
    /// rào hiện tại mà tầng gọi độc lập kỳ vọng ([`ExpectedLeaseBinding`]),
    /// chính sách đang áp và giờ server `now`. Bản ghi chỉ đến từ CSDL,
    /// không bao giờ từ request.
    ///
    /// Kiểm mọi bất biến ở mọi trạng thái, bản ghi vi phạm bị từ chối thay
    /// vì được tin tưởng:
    ///
    /// - chủ thể/phiên khớp chính xác kỳ vọng; epoch/`policy_version` của
    ///   bản ghi không lớn hơn hàng rào hiện tại (không đến từ tương lai);
    /// - `issued_at <= now` (bản ghi tương lai bị từ chối),
    ///   `expires_at > issued_at`, thời lượng `expires_at - issued_at`
    ///   không vượt `policy.ttl_secs`, `renew_after` đúng công thức
    ///   `max(issued_at, expires_at - renew_before)` của chính sách;
    /// - hạn tuyệt đối khớp chính xác kỳ vọng độc lập từ hàng phiên
    ///   ([`ExpectedLeaseBinding::absolute_deadline`]), không sớm hơn
    ///   `expires_at` và không xa `issued_at` quá
    ///   `policy.max_session_secs`;
    /// - hiện diện khớp chính xác chế độ và gắn đúng chủ thể/phiên/space/
    ///   thiết bị của bản ghi, phía kia/người phê duyệt khác người xem,
    ///   bằng chứng quan sát không sau `issued_at` và còn hiệu lực qua
    ///   `expires_at` — nên `NotSatisfied`/`Unknown` không bao giờ nằm
    ///   trong một lease đã cấp; chế độ giới hạn thời gian có hạn space;
    ///   hạn lease không vượt hạn space/phê duyệt nếu có;
    /// - lineage không trùng lặp, không chứa chính định danh của bản ghi;
    ///   `generation` nhất quán với lineage và trạng thái: lease `Active`
    ///   có `generation == lineage + 1`, lease ở trạng thái cuối có
    ///   `generation == lineage + 2` (đúng một lần chuyển trạng thái cuối
    ///   đã ghi).
    ///
    /// Lease `Active` đã quá hạn tại `now` dựng lại được nhưng không dùng
    /// được; tầng gọi ghi hết hạn qua [`Lease::observe_expiry`] (hoặc lần
    /// làm mới/request kế tiếp tự ghi). Lease `Expired` dựng lại ở `now`
    /// sớm hơn hạn (đồng hồ lùi) vẫn giữ nguyên trạng thái cuối, không hồi
    /// sinh.
    ///
    /// # Errors
    ///
    /// [`LeaseRehydrateError::InvalidRecord`] khi bất kỳ bất biến nào bị
    /// vi phạm.
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn rehydrate(
        record: LeaseRecord,
        expected: &ExpectedLeaseBinding,
        policy: LeasePolicy,
        now: UnixSeconds,
    ) -> Result<Self, LeaseRehydrateError> {
        let invalid = LeaseRehydrateError::InvalidRecord;
        if record.session_id != expected.session_id
            || record.space_id != expected.space_id
            || record.account_id != expected.account_id
            || record.device_id != expected.device_id
            || record.epoch > expected.epoch
            || record.policy_version > expected.policy_version
            || record.absolute_deadline != expected.absolute_deadline
        {
            return Err(invalid);
        }
        if record.issued_at > now || record.expires_at <= record.issued_at {
            return Err(invalid);
        }
        let duration = record
            .expires_at
            .get()
            .checked_sub(record.issued_at.get())
            .ok_or(invalid)?;
        if duration > policy.ttl_secs {
            return Err(invalid);
        }
        if record.renew_after
            != renew_after_for(
                record.issued_at,
                record.expires_at,
                policy.renew_before_expiry_secs,
            )
        {
            return Err(invalid);
        }
        if record.absolute_deadline < record.expires_at {
            return Err(invalid);
        }
        let session_span = record
            .absolute_deadline
            .get()
            .checked_sub(record.issued_at.get())
            .ok_or(invalid)?;
        if session_span > policy.max_session_secs {
            return Err(invalid);
        }
        if !presence_kind_matches(record.access_mode, record.presence) {
            return Err(invalid);
        }
        match record.presence {
            PresenceEvidence::BothAppsOnline(evidence)
            | PresenceEvidence::BothInSpace(evidence) => {
                if !co_presence_bound(
                    evidence,
                    record.account_id,
                    record.device_id,
                    record.space_id,
                ) || evidence.observed_at > record.issued_at
                    || evidence.valid_until < record.expires_at
                    || crate::cto_policy::evidence_window_too_long(
                        evidence.observed_at,
                        evidence.valid_until,
                        crate::cto_policy::CO_PRESENCE_EVIDENCE_MAX_WINDOW_SECS,
                    )
                {
                    return Err(invalid);
                }
            }
            PresenceEvidence::OwnerApproved(evidence) => {
                if !owner_approval_bound(
                    evidence,
                    record.session_id,
                    record.space_id,
                    record.account_id,
                    record.device_id,
                ) || evidence.observed_at > record.issued_at
                    || evidence.valid_until < record.expires_at
                    || crate::cto_policy::evidence_window_too_long(
                        evidence.observed_at,
                        evidence.valid_until,
                        crate::cto_policy::OWNER_APPROVAL_EVIDENCE_MAX_WINDOW_SECS,
                    )
                {
                    return Err(invalid);
                }
            }
            PresenceEvidence::NotRequired
            | PresenceEvidence::NotSatisfied
            | PresenceEvidence::Unknown => {}
        }
        if record.access_mode == AccessMode::TimeLimited && record.space_deadline.is_none() {
            return Err(invalid);
        }
        if let Some(deadline) = record.space_deadline
            && record.expires_at > deadline
        {
            return Err(invalid);
        }
        // Lineage: không trùng, không chứa chính mình; generation khớp
        // lineage + trạng thái (xem tài liệu hàm).
        let lineage_len = record.previous_lease_ids.len() as u64;
        for (index, previous) in record.previous_lease_ids.iter().enumerate() {
            if *previous == record.id || record.previous_lease_ids[..index].contains(previous) {
                return Err(invalid);
            }
        }
        let expected_generation = match record.state {
            LeaseState::Active => lineage_len.checked_add(1),
            LeaseState::Superseded
            | LeaseState::Revoked(_)
            | LeaseState::Ended(_)
            | LeaseState::Expired => lineage_len.checked_add(2),
        };
        if expected_generation != Some(record.generation) {
            return Err(invalid);
        }
        Ok(Self {
            id: record.id,
            session_id: record.session_id,
            space_id: record.space_id,
            account_id: record.account_id,
            device_id: record.device_id,
            issued_at: record.issued_at,
            expires_at: record.expires_at,
            renew_after: record.renew_after,
            absolute_deadline: record.absolute_deadline,
            epoch: record.epoch,
            policy_version: record.policy_version,
            access_mode: record.access_mode,
            space_deadline: record.space_deadline,
            presence: record.presence,
            state: record.state,
            generation: record.generation,
            previous_lease_ids: record.previous_lease_ids,
        })
    }

    #[must_use]
    pub const fn id(&self) -> LeaseId {
        self.id
    }

    #[must_use]
    pub const fn session_id(&self) -> SessionId {
        self.session_id
    }

    #[must_use]
    pub const fn space_id(&self) -> SpaceId {
        self.space_id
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
    pub const fn issued_at(&self) -> UnixSeconds {
        self.issued_at
    }

    #[must_use]
    pub const fn expires_at(&self) -> UnixSeconds {
        self.expires_at
    }

    #[must_use]
    pub const fn renew_after(&self) -> UnixSeconds {
        self.renew_after
    }

    /// Hạn tuyệt đối của phiên, chốt lúc cấp bằng
    /// `issued_at + max_session_secs` của lần cấp đầu tiên và giữ nguyên
    /// qua mọi lần làm mới.
    #[must_use]
    pub const fn absolute_deadline(&self) -> UnixSeconds {
        self.absolute_deadline
    }

    #[must_use]
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    #[must_use]
    pub const fn policy_version(&self) -> PolicyVersion {
        self.policy_version
    }

    #[must_use]
    pub const fn access_mode(&self) -> AccessMode {
        self.access_mode
    }

    #[must_use]
    pub const fn space_deadline(&self) -> Option<UnixSeconds> {
        self.space_deadline
    }

    #[must_use]
    pub const fn presence(&self) -> PresenceEvidence {
        self.presence
    }

    /// Trạng thái lưu trữ, chưa suy hết hạn theo thời gian (xem
    /// [`Lease::state_at`]).
    #[must_use]
    pub const fn state(&self) -> LeaseState {
        self.state
    }

    /// Phiên bản bản ghi cho CAS: tăng mỗi lần ghi.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Định danh mọi lease tiền nhiệm trong chuỗi phiên, theo thứ tự cấp.
    #[must_use]
    pub fn previous_lease_ids(&self) -> &[LeaseId] {
        &self.previous_lease_ids
    }
}

/// Kiểm tra lease cho một request nội dung (FR-11): điều kiện để cấp vé
/// hay chạm ciphertext, gọi ở **mọi** request với ảnh chụp thẩm quyền đầy
/// đủ mới đọc từ CSDL/server.
///
/// Kiểm tra, theo thứ tự: chủ thể của ảnh chụp và `session_id` của request
/// khớp lease (lệch thì lease giữ nguyên) → lease chưa ở trạng thái cuối →
/// `now` không trước lúc cấp → chưa quá hạn (quá hạn thì ghi `Expired`
/// tường minh) → toàn bộ ảnh chụp thẩm quyền như khi cấp/làm mới (denial
/// kết thúc lease ngay) → hàng rào epoch/`policy_version` **bằng nhau**
/// với lease và không trôi lệch chế độ/hạn/phê duyệt/tài khoản phía kia
/// (hàng rào tiến: từ chối generic, lease giữ nguyên, máy khách làm mới;
/// rollback/trôi lệch: kết thúc lease; riêng `approval_id` đổi mà
/// `policy_version` không tiến là trôi lệch kết thúc lease kể cả khi epoch
/// đã tiến, không phải trường hợp chờ làm mới) → lease còn dùng được tại
/// `now`.
///
/// Tầng gọi ghi lại lease nếu trạng thái/`generation` đã đổi (kết thúc/hết
/// hạn) bằng CAS trong cùng giao dịch với lần đọc ảnh chụp. Ra ngoài chỉ
/// trả [`LeaseRequestError::public_code`].
///
/// # Errors
///
/// Xem [`LeaseRequestError`].
pub fn authorize_lease_request(
    lease: &mut Lease,
    snapshot: &LeaseAuthorizationSnapshot,
    session_id: SessionId,
    now: UnixSeconds,
) -> Result<(), LeaseRequestError> {
    if !lease.snapshot_subject_matches(snapshot) {
        return Err(LeaseRequestError::SubjectMismatch);
    }
    if session_id != lease.session_id {
        return Err(LeaseRequestError::SessionMismatch);
    }
    if lease.state != LeaseState::Active {
        return Err(LeaseRequestError::AlreadyTerminated(lease.state));
    }
    if now < lease.issued_at {
        return Err(LeaseRequestError::NotYetValid);
    }
    if now >= lease.expires_at {
        lease.transition(LeaseState::Expired);
        return Err(LeaseRequestError::Expired);
    }
    let denial = validate_authorization(snapshot, session_id, now)
        .err()
        .or_else(|| lease.drift_denial(snapshot));
    if let Some(denial) = denial {
        lease.terminate_on_denial(denial);
        return Err(LeaseRequestError::Denied(denial));
    }
    if snapshot.epoch > lease.epoch || snapshot.policy_version > lease.policy_version {
        return Err(LeaseRequestError::FenceChanged);
    }
    debug_assert!(lease.is_usable_at(now));
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::LockReason;
    use uuid::Uuid;

    const T0: UnixSeconds = UnixSeconds::new(1_700_000_000);

    fn at(offset_secs: i64) -> UnixSeconds {
        UnixSeconds::new(T0.get() + offset_secs)
    }

    fn space_id() -> SpaceId {
        SpaceId::from_uuid(Uuid::from_u128(1)).unwrap()
    }

    fn account_id() -> AccountId {
        AccountId::from_uuid(Uuid::from_u128(2)).unwrap()
    }

    fn device_id() -> DeviceId {
        DeviceId::from_uuid(Uuid::from_u128(3)).unwrap()
    }

    fn lease_id(n: u128) -> LeaseId {
        LeaseId::from_uuid(Uuid::from_u128(100 + n)).unwrap()
    }

    fn session_id() -> SessionId {
        SessionId::from_uuid(Uuid::from_u128(4)).unwrap()
    }

    fn approval_id() -> OwnerApprovalId {
        OwnerApprovalId::from_uuid(Uuid::from_u128(5)).unwrap()
    }

    /// Chính sách giả cho test: lease 300 giây (đúng trần CTO), cửa sổ
    /// làm mới 60 giây cuối, phiên tối đa 1800 giây.
    fn policy() -> LeasePolicy {
        LeasePolicy::new(300, 60, 1800).unwrap()
    }

    fn counterpart_account_id() -> AccountId {
        AccountId::from_uuid(Uuid::from_u128(31)).unwrap()
    }

    fn counterpart_device_id() -> DeviceId {
        DeviceId::from_uuid(Uuid::from_u128(32)).unwrap()
    }

    fn approver_account_id() -> AccountId {
        AccountId::from_uuid(Uuid::from_u128(33)).unwrap()
    }

    /// Bằng chứng cả hai app online gắn đúng chủ thể mặc định, cửa sổ
    /// đúng trần F9 60 giây từ T0: dùng cho cấp/làm mới/request trong
    /// các test không xét riêng cửa sổ bằng chứng.
    fn co_presence_evidence() -> CoPresenceEvidence {
        CoPresenceEvidence::new(
            account_id(),
            device_id(),
            space_id(),
            counterpart_account_id(),
            counterpart_device_id(),
            at(0),
            at(60),
        )
    }

    /// Bằng chứng đồng hiện diện tươi cửa sổ đúng trần 60 giây từ
    /// `start`, gắn đúng chủ thể mặc định.
    fn co_presence_evidence_at(start: UnixSeconds) -> CoPresenceEvidence {
        CoPresenceEvidence::new(
            account_id(),
            device_id(),
            space_id(),
            counterpart_account_id(),
            counterpart_device_id(),
            start,
            UnixSeconds::new(start.get() + 60),
        )
    }

    fn both_apps_presence() -> PresenceEvidence {
        PresenceEvidence::BothAppsOnline(co_presence_evidence())
    }

    fn both_in_space_presence() -> PresenceEvidence {
        PresenceEvidence::BothInSpace(co_presence_evidence())
    }

    /// Phê duyệt của chủ gắn đúng phiên/chủ thể mặc định, quan sát tại
    /// T0, hạn cho trước (cửa sổ = `valid_until - T0`, trần F9 300).
    fn owner_approved_presence(valid_until: UnixSeconds) -> PresenceEvidence {
        PresenceEvidence::OwnerApproved(OwnerApprovalEvidence::new(
            approval_id(),
            session_id(),
            space_id(),
            account_id(),
            device_id(),
            approver_account_id(),
            at(0),
            valid_until,
        ))
    }

    /// Bằng chứng xác thực vào phiên gắn đúng chủ thể/phiên mặc định, quan
    /// sát đúng `now`, cửa sổ đúng trần 300 giây (bão hòa ở biên miền).
    fn entry_auth_at(now: UnixSeconds) -> EntryAuthentication {
        EntryAuthentication::Satisfied(EntryAuthenticationEvidence::new(
            account_id(),
            device_id(),
            space_id(),
            session_id(),
            now,
            UnixSeconds::new(now.get().saturating_add(300)),
        ))
    }

    /// Kỳ vọng dựng lại mặc định: chủ thể/phiên mặc định, hàng rào hiện tại
    /// epoch đầu + policy_version 1.
    fn expected_binding() -> ExpectedLeaseBinding {
        ExpectedLeaseBinding {
            session_id: session_id(),
            space_id: space_id(),
            account_id: account_id(),
            device_id: device_id(),
            epoch: Epoch::INITIAL,
            policy_version: PolicyVersion::new(1),
            // policy() phiên tối đa 1800 giây cấp tại T0.
            absolute_deadline: at(1800),
        }
    }

    fn rehydrate_default(record: LeaseRecord) -> Result<Lease, LeaseRehydrateError> {
        Lease::rehydrate(record, &expected_binding(), policy(), T0)
    }

    const ALL_PERMISSIONS: MemberPermissions = MemberPermissions {
        can_view: true,
        can_add: true,
        can_delete_own_items: true,
        can_delete_space: true,
    };

    const VIEW_ONLY: MemberPermissions = MemberPermissions {
        can_view: true,
        can_add: false,
        can_delete_own_items: false,
        can_delete_space: false,
    };

    const NO_PERMISSIONS: MemberPermissions = MemberPermissions {
        can_view: false,
        can_add: false,
        can_delete_own_items: false,
        can_delete_space: false,
    };

    /// Ảnh chụp hợp lệ mặc định: chủ, thiết bị chính, space Active, chế độ
    /// tự do. Test sửa từng trường để xét từng cổng fail-closed.
    fn snapshot() -> LeaseAuthorizationSnapshot {
        LeaseAuthorizationSnapshot {
            space_id: space_id(),
            account_id: account_id(),
            device_id: device_id(),
            account: AccountState::Active,
            membership: MembershipState::Active(Role::Owner),
            member_permissions: ALL_PERMISSIONS,
            device: DeviceState::Active(DeviceContext::Primary),
            status: Some(SpaceStatus::Active),
            epoch: Epoch::INITIAL,
            policy_version: PolicyVersion::new(1),
            access_mode: AccessMode::Free,
            space_deadline: None,
            presence: PresenceEvidence::NotRequired,
        }
    }

    fn member_snapshot(can_view: bool) -> LeaseAuthorizationSnapshot {
        LeaseAuthorizationSnapshot {
            membership: MembershipState::Active(Role::Member),
            member_permissions: if can_view { VIEW_ONLY } else { NO_PERMISSIONS },
            ..snapshot()
        }
    }

    fn issue_with(
        snapshot: LeaseAuthorizationSnapshot,
        policy: LeasePolicy,
        now: UnixSeconds,
    ) -> Result<Lease, LeaseIssueError> {
        Lease::issue(
            lease_id(1),
            session_id(),
            snapshot,
            entry_auth_at(now),
            policy,
            now,
        )
    }

    fn issue_ok(snapshot: LeaseAuthorizationSnapshot) -> Lease {
        issue_with(snapshot, policy(), T0).unwrap()
    }

    fn assert_issue_denied(snapshot: LeaseAuthorizationSnapshot, denial: LeaseDenial) {
        assert_eq!(
            issue_with(snapshot, policy(), T0),
            Err(LeaseIssueError::Denied(denial))
        );
    }

    #[test]
    fn policy_validation_bounds() {
        assert_eq!(
            LeasePolicy::new(0, 0, 1800),
            Err(LeasePolicyError::NonPositiveTtl)
        );
        assert_eq!(
            LeasePolicy::new(-300, 0, 1800),
            Err(LeasePolicyError::NonPositiveTtl)
        );
        assert_eq!(
            LeasePolicy::new(i64::MIN, 0, 1800),
            Err(LeasePolicyError::NonPositiveTtl)
        );
        // Trần CTO-BS2-01: biên 299/300 qua, 301 và cực trị bị chặn
        // bằng biến thể riêng (renew/max hợp lệ để tách trục trần).
        assert!(LeasePolicy::new(299, 60, 1800).is_ok());
        assert!(LeasePolicy::new(300, 60, 1800).is_ok());
        assert_eq!(
            LeasePolicy::new(301, 60, 1800),
            Err(LeasePolicyError::TtlExceedsCtoCap)
        );
        assert_eq!(
            LeasePolicy::new(i64::MAX, 60, i64::MAX),
            Err(LeasePolicyError::TtlExceedsCtoCap)
        );
        assert_eq!(
            LeasePolicy::new(300, -1, 1800),
            Err(LeasePolicyError::NegativeRenewBefore)
        );
        assert_eq!(
            LeasePolicy::new(300, 300, 1800),
            Err(LeasePolicyError::RenewBeforeNotLessThanTtl)
        );
        assert_eq!(
            LeasePolicy::new(300, 301, 1800),
            Err(LeasePolicyError::RenewBeforeNotLessThanTtl)
        );
        assert_eq!(
            LeasePolicy::new(300, 60, 0),
            Err(LeasePolicyError::NonPositiveMaxSession)
        );
        assert_eq!(
            LeasePolicy::new(300, 60, -1),
            Err(LeasePolicyError::NonPositiveMaxSession)
        );
        // Phiên tối đa ngắn hơn một lease là cấu hình sai.
        assert_eq!(
            LeasePolicy::new(300, 60, 299),
            Err(LeasePolicyError::MaxSessionLessThanTtl)
        );
        // Các biên hợp lệ: mốc làm mới 0, ttl - 1, phiên tối đa bằng ttl.
        let zero = LeasePolicy::new(300, 0, 1800).unwrap();
        assert_eq!(zero.ttl_secs(), 300);
        assert_eq!(zero.renew_before_expiry_secs(), 0);
        assert_eq!(zero.max_session_secs(), 1800);
        assert!(LeasePolicy::new(300, 299, 1800).is_ok());
        assert!(LeasePolicy::new(300, 60, 300).is_ok());
        assert!(LeasePolicy::new(1, 0, 1).is_ok());
    }

    /// QA độc lập: record sửa hạn lease dài hơn trần TTL CTO một
    /// cách nhất quán (renew_after sửa theo công thức) vẫn bị
    /// rehydrate từ chối; 299/300 giây qua.
    #[test]
    fn qa_rehydrate_record_lease_duration_above_cto_cap_tampered() {
        for (duration, ok) in [(299_i64, true), (300, true), (301, false)] {
            let mut record = base_record();
            record.expires_at = at(duration);
            record.renew_after = at(duration - 60);
            let result = rehydrate_default(record);
            assert_eq!(result.is_ok(), ok, "duration={duration}");
            if !ok {
                assert_eq!(result.map(|_| ()), Err(LeaseRehydrateError::InvalidRecord));
            }
        }
    }

    #[test]
    fn policy_version_is_monotonic_fence() {
        assert_eq!(PolicyVersion::new(7), PolicyVersion::new(7));
        assert_ne!(PolicyVersion::new(7), PolicyVersion::new(8));
        assert!(PolicyVersion::new(8) > PolicyVersion::new(7));
        assert_eq!(PolicyVersion::new(7).get(), 7);
    }

    #[test]
    fn issue_happy_path_fields_and_window() {
        let lease = issue_ok(snapshot());
        assert_eq!(lease.id(), lease_id(1));
        assert_eq!(lease.session_id(), session_id());
        assert_eq!(lease.space_id(), space_id());
        assert_eq!(lease.account_id(), account_id());
        assert_eq!(lease.device_id(), device_id());
        assert_eq!(lease.issued_at(), T0);
        assert_eq!(lease.expires_at(), at(300));
        assert_eq!(lease.renew_after(), at(240));
        assert_eq!(lease.epoch(), Epoch::INITIAL);
        assert_eq!(lease.policy_version(), PolicyVersion::new(1));
        assert_eq!(lease.access_mode(), AccessMode::Free);
        assert_eq!(lease.space_deadline(), None);
        assert_eq!(lease.presence(), PresenceEvidence::NotRequired);
        assert_eq!(lease.state(), LeaseState::Active);
        assert_eq!(lease.generation(), 1);
        assert_eq!(lease.absolute_deadline(), at(1800));
        assert!(lease.previous_lease_ids().is_empty());
        // Dùng được trong [issued_at, expires_at), không ngoài khoảng đó.
        assert!(!lease.is_usable_at(at(-1)));
        assert!(lease.is_usable_at(T0));
        assert!(lease.is_usable_at(at(299)));
        assert!(!lease.is_usable_at(at(300)));
        assert_eq!(lease.state_at(at(299)), LeaseState::Active);
        assert_eq!(lease.state_at(at(300)), LeaseState::Expired);
    }

    #[test]
    fn mode_presence_matrix_exact_match_only() {
        let modes = [
            AccessMode::Free,
            AccessMode::CoOnline(CoOnlineRequirement::BothAppsOnline),
            AccessMode::CoOnline(CoOnlineRequirement::BothInSpace),
            AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession),
            AccessMode::TimeLimited,
        ];
        let presences = [
            PresenceEvidence::NotRequired,
            both_apps_presence(),
            both_in_space_presence(),
            owner_approved_presence(at(300)),
            PresenceEvidence::NotSatisfied,
            PresenceEvidence::Unknown,
        ];
        // Chỉ số bằng chứng khớp chính xác từng chế độ trong hai mảng trên.
        let matching = [0, 1, 2, 3, 0];
        for (mode_index, mode) in modes.into_iter().enumerate() {
            for (presence_index, presence) in presences.into_iter().enumerate() {
                let snap = LeaseAuthorizationSnapshot {
                    access_mode: mode,
                    space_deadline: Some(at(1800)),
                    presence,
                    ..snapshot()
                };
                let result = issue_with(snap, policy(), T0);
                if presence_index == matching[mode_index] {
                    assert!(result.is_ok(), "{mode:?} + {presence:?} phải đạt");
                } else {
                    let expected = match presence {
                        PresenceEvidence::NotSatisfied => LeaseDenial::PresenceNotSatisfied,
                        PresenceEvidence::Unknown => LeaseDenial::PresenceUnknown,
                        _ => LeaseDenial::PresenceModeMismatch,
                    };
                    assert_eq!(
                        result,
                        Err(LeaseIssueError::Denied(expected)),
                        "{mode:?} + {presence:?} phải bị từ chối"
                    );
                }
            }
        }
    }

    #[test]
    fn time_limited_requires_deadline_and_deadline_caps_every_mode() {
        // Thiếu hạn space ở chế độ giới hạn thời gian: fail-closed.
        assert_issue_denied(
            LeaseAuthorizationSnapshot {
                access_mode: AccessMode::TimeLimited,
                space_deadline: None,
                ..snapshot()
            },
            LeaseDenial::MissingSpaceDeadline,
        );
        // Hạn space chặn hạn lease ở mọi chế độ khi sớm hơn ttl, và
        // renew_after tính từ hạn đã bị chặn.
        // Đồng hiện diện cửa sổ tối đa 60 giây nên hạn space phải sớm
        // hơn mốc đó mới là trần binding ở chế độ Cùng online.
        for (mode, presence, deadline, expires, renew_after) in [
            (
                AccessMode::Free,
                PresenceEvidence::NotRequired,
                at(150),
                at(150),
                at(90),
            ),
            (
                AccessMode::CoOnline(CoOnlineRequirement::BothAppsOnline),
                both_apps_presence(),
                at(50),
                at(50),
                T0,
            ),
            (
                AccessMode::TimeLimited,
                PresenceEvidence::NotRequired,
                at(150),
                at(150),
                at(90),
            ),
        ] {
            let lease = issue_ok(LeaseAuthorizationSnapshot {
                access_mode: mode,
                space_deadline: Some(deadline),
                presence,
                ..snapshot()
            });
            assert_eq!(lease.expires_at(), expires, "{mode:?}");
            assert_eq!(lease.renew_after(), renew_after, "{mode:?}");
            assert_eq!(lease.space_deadline(), Some(deadline));
        }
        // ttl sớm hơn hạn space thì ttl thắng.
        let lease = issue_ok(LeaseAuthorizationSnapshot {
            access_mode: AccessMode::TimeLimited,
            space_deadline: Some(at(1800)),
            ..snapshot()
        });
        assert_eq!(lease.expires_at(), at(300));
        // Hạn space rất gần: renew_after bị kéo về issued_at, cửa sổ làm
        // mới mở ngay.
        let lease = issue_ok(LeaseAuthorizationSnapshot {
            access_mode: AccessMode::TimeLimited,
            space_deadline: Some(at(30)),
            ..snapshot()
        });
        assert_eq!(lease.expires_at(), at(30));
        assert_eq!(lease.renew_after(), T0);
    }

    #[test]
    fn owner_approval_caps_expiry_and_combines_with_deadline() {
        let approved =
            |valid_until: UnixSeconds, deadline: Option<UnixSeconds>| LeaseAuthorizationSnapshot {
                access_mode: AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession),
                space_deadline: deadline,
                presence: owner_approved_presence(valid_until),
                ..snapshot()
            };
        let lease = issue_ok(approved(at(200), None));
        assert_eq!(lease.expires_at(), at(200));
        assert_eq!(lease.renew_after(), at(140));
        // Mốc sớm nhất trong ttl/hạn space/hạn phê duyệt thắng.
        let lease = issue_ok(approved(at(250), Some(at(150))));
        assert_eq!(lease.expires_at(), at(150));
        let lease = issue_ok(approved(at(200), Some(at(300))));
        assert_eq!(lease.expires_at(), at(200));
        // Phê duyệt cửa sổ tối đa 300 giây: ttl ngắn hơn trần phê
        // duyệt/hạn space thì ttl thắng.
        let lease = issue_with(
            approved(at(300), Some(at(1800))),
            LeasePolicy::new(120, 60, 1800).unwrap(),
            T0,
        )
        .unwrap();
        assert_eq!(lease.expires_at(), at(120));
    }

    #[test]
    fn ceiling_at_or_before_now_is_denied() {
        for deadline in [T0, at(-1)] {
            assert_issue_denied(
                LeaseAuthorizationSnapshot {
                    space_deadline: Some(deadline),
                    ..snapshot()
                },
                LeaseDenial::SpaceDeadlineReached,
            );
        }
        for valid_until in [T0, at(-1)] {
            assert_issue_denied(
                LeaseAuthorizationSnapshot {
                    access_mode: AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession),
                    presence: owner_approved_presence(valid_until),
                    ..snapshot()
                },
                LeaseDenial::OwnerApprovalExpired,
            );
        }
        // Cả hai trần cùng qua: hạn space được báo trước (thứ tự xét tường
        // minh trong domain).
        assert_issue_denied(
            LeaseAuthorizationSnapshot {
                access_mode: AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession),
                space_deadline: Some(at(-10)),
                presence: owner_approved_presence(at(-5)),
                ..snapshot()
            },
            LeaseDenial::SpaceDeadlineReached,
        );
    }

    #[test]
    fn entry_authentication_required_only_at_issue() {
        for (entry, expected) in [
            (
                EntryAuthentication::NotSatisfied,
                LeaseIssueError::EntryAuthenticationNotSatisfied,
            ),
            (
                EntryAuthentication::Unknown,
                LeaseIssueError::EntryAuthenticationUnknown,
            ),
        ] {
            assert_eq!(
                Lease::issue(lease_id(1), session_id(), snapshot(), entry, policy(), T0),
                Err(expected)
            );
        }
        // Xác thực vào phiên xét trước ảnh chụp: cả hai cùng hỏng thì lỗi
        // xác thực được báo, không lộ trạng thái thẩm quyền.
        let mut snap = snapshot();
        snap.account = AccountState::Inactive;
        assert_eq!(
            Lease::issue(
                lease_id(1),
                session_id(),
                snap,
                EntryAuthentication::NotSatisfied,
                policy(),
                T0,
            ),
            Err(LeaseIssueError::EntryAuthenticationNotSatisfied)
        );
    }

    #[test]
    fn account_membership_device_states_fail_closed() {
        let mut snap = snapshot();
        snap.account = AccountState::Inactive;
        assert_issue_denied(snap, LeaseDenial::AccountNotActive);
        snap.account = AccountState::Unknown;
        assert_issue_denied(snap, LeaseDenial::AccountStateUnknown);

        snap = snapshot();
        snap.membership = MembershipState::NotMember;
        assert_issue_denied(snap, LeaseDenial::NotMember);
        snap.membership = MembershipState::Unknown;
        assert_issue_denied(snap, LeaseDenial::MembershipStateUnknown);

        snap = snapshot();
        snap.device = DeviceState::Revoked;
        assert_issue_denied(snap, LeaseDenial::DeviceRevoked);
        snap.device = DeviceState::Unknown;
        assert_issue_denied(snap, LeaseDenial::DeviceStateUnknown);
    }

    #[test]
    fn permission_composition_status_role_grant_device() {
        // Trạng thái hiệu lực None: fail-closed kể cả với chủ.
        let mut snap = snapshot();
        snap.status = None;
        assert_issue_denied(snap, LeaseDenial::StatusUnavailable);

        // Thành viên không có can_view bị từ chối; có can_view thì đạt,
        // kể cả trên thiết bị phụ (thiết bị phụ được xem theo quyền).
        assert_issue_denied(member_snapshot(false), LeaseDenial::ViewNotAuthorized);
        assert!(issue_with(member_snapshot(true), policy(), T0).is_ok());
        let mut secondary_member = member_snapshot(true);
        secondary_member.device = DeviceState::Active(DeviceContext::Secondary);
        assert!(issue_with(secondary_member, policy(), T0).is_ok());
        let mut secondary_member_no_view = member_snapshot(false);
        secondary_member_no_view.device = DeviceState::Active(DeviceContext::Secondary);
        assert_issue_denied(secondary_member_no_view, LeaseDenial::ViewNotAuthorized);
        let mut secondary_owner = snapshot();
        secondary_owner.device = DeviceState::Active(DeviceContext::Secondary);
        assert!(issue_with(secondary_owner, policy(), T0).is_ok());

        // Hợp thành trạng thái × vai trò cho tác vụ xem, đúng ma trận của
        // permission::authorize: lease không tự nới hay thu hẹp thêm.
        let table = [
            (SpaceStatus::DraftOrInvited, true, false),
            (SpaceStatus::Active, true, true),
            (SpaceStatus::Locked(LockReason::SecurityEvent), true, false),
            (
                SpaceStatus::Locked(LockReason::CloudQuotaOrPolicy),
                false,
                false,
            ),
            (SpaceStatus::DeletePendingLocal, false, false),
            (SpaceStatus::DeletePendingProvider, false, false),
            (SpaceStatus::TransferPending, true, true),
            (SpaceStatus::RecoveryHold, false, false),
            (SpaceStatus::Deleted, false, false),
        ];
        for (status, owner_ok, member_ok) in table {
            let mut owner = snapshot();
            owner.status = Some(status);
            assert_eq!(
                issue_with(owner, policy(), T0).is_ok(),
                owner_ok,
                "chủ ở {status:?}"
            );
            let mut member = member_snapshot(true);
            member.status = Some(status);
            assert_eq!(
                issue_with(member, policy(), T0).is_ok(),
                member_ok,
                "thành viên ở {status:?}"
            );
        }
    }

    #[test]
    fn issue_timestamp_overflow_is_clock_error() {
        let near_max = UnixSeconds::new(i64::MAX - 10);
        assert_eq!(
            issue_with(snapshot(), policy(), near_max),
            Err(LeaseIssueError::Denied(LeaseDenial::TimestampOutOfRange))
        );
        // Trần hạn space hữu hạn không cứu phép cộng ttl tràn: nhất quán
        // với lời mời, tràn là lỗi đồng hồ/cấu hình bị từ chối.
        let mut snap = snapshot();
        snap.space_deadline = Some(UnixSeconds::new(i64::MAX));
        assert_eq!(
            issue_with(snap, policy(), near_max),
            Err(LeaseIssueError::Denied(LeaseDenial::TimestampOutOfRange))
        );
    }

    #[test]
    fn renew_after_underflow_clamps_to_issued() {
        // Hạn bị chặn gần đầu miền thời gian và mốc làm mới lớn:
        // expires - renew_before tràn dưới, renew_after phải là issued_at.
        let now = UnixSeconds::new(i64::MIN + 10);
        let snap = LeaseAuthorizationSnapshot {
            space_deadline: Some(UnixSeconds::new(i64::MIN + 15)),
            ..snapshot()
        };
        let lease = issue_with(snap, LeasePolicy::new(300, 299, 300).unwrap(), now).unwrap();
        assert_eq!(lease.expires_at(), UnixSeconds::new(i64::MIN + 15));
        assert_eq!(lease.renew_after(), now);
    }

    #[test]
    fn zero_renew_before_means_empty_window_but_fence_renew_works() {
        let zero = LeasePolicy::new(300, 0, 1800).unwrap();
        let mut lease = issue_with(snapshot(), zero, T0).unwrap();
        assert_eq!(lease.renew_after(), lease.expires_at());
        // Bản ghi của lease này dựng lại được dù renew_after == expires_at,
        // khi đối chiếu với chính sách mốc-làm-mới-0 lúc cấp.
        assert_eq!(
            Lease::rehydrate(lease.to_record(), &expected_binding(), zero, T0).unwrap(),
            lease
        );
        // Trong hạn nhưng chưa đổi hàng rào: quá sớm, lease cũ giữ nguyên.
        assert_eq!(
            lease.renew(lease_id(2), snapshot(), zero, at(299)),
            Err(LeaseRenewError::TooEarly {
                renew_after: at(300)
            })
        );
        assert!(lease.is_usable_at(at(299)));
        // Hàng rào đổi thì làm mới sớm được ngay cả với cửa sổ rỗng.
        let mut changed = snapshot();
        changed.policy_version = PolicyVersion::new(2);
        let renewed = lease.renew(lease_id(2), changed, zero, at(299)).unwrap();
        assert_eq!(renewed.issued_at(), at(299));
        assert_eq!(lease.state(), LeaseState::Superseded);
    }

    #[test]
    fn renew_window_boundaries_and_success_terms() {
        // Quá sớm: lỗi kèm renew_after, lease cũ nguyên trạng và dùng được.
        let mut lease = issue_ok(snapshot());
        assert_eq!(
            lease.renew(lease_id(2), snapshot(), policy(), at(239)),
            Err(LeaseRenewError::TooEarly {
                renew_after: at(240)
            })
        );
        assert_eq!(lease.state(), LeaseState::Active);
        assert!(lease.is_usable_at(at(239)));

        // Đúng mốc renew_after: đạt. Lease cũ bị thay, lease mới cùng phiên
        // và chủ thể, định danh/hàng rào/chế độ/hạn theo ảnh chụp mới.
        let mut next_snapshot = snapshot();
        next_snapshot.epoch = Epoch::INITIAL.next().unwrap();
        next_snapshot.policy_version = PolicyVersion::new(2);
        next_snapshot.access_mode = AccessMode::CoOnline(CoOnlineRequirement::BothInSpace);
        next_snapshot.presence = PresenceEvidence::BothInSpace(co_presence_evidence_at(at(240)));
        next_snapshot.space_deadline = Some(at(5000));
        let renewed = lease
            .renew(lease_id(2), next_snapshot, policy(), at(240))
            .unwrap();
        assert_eq!(lease.state(), LeaseState::Superseded);
        assert!(!lease.is_usable_at(at(240)));
        assert_eq!(renewed.id(), lease_id(2));
        assert_eq!(renewed.session_id(), session_id());
        assert_eq!(renewed.space_id(), space_id());
        assert_eq!(renewed.account_id(), account_id());
        assert_eq!(renewed.device_id(), device_id());
        assert_eq!(renewed.issued_at(), at(240));
        // Hạn bị chặn bởi valid_until của bằng chứng đồng hiện diện
        // (cửa sổ 60 giây), sớm hơn ttl/hạn space.
        assert_eq!(renewed.expires_at(), at(300));
        assert_eq!(renewed.renew_after(), at(240));
        assert_eq!(renewed.epoch(), Epoch::INITIAL.next().unwrap());
        assert_eq!(renewed.policy_version(), PolicyVersion::new(2));
        assert_eq!(
            renewed.access_mode(),
            AccessMode::CoOnline(CoOnlineRequirement::BothInSpace)
        );
        assert_eq!(
            renewed.presence(),
            PresenceEvidence::BothInSpace(co_presence_evidence_at(at(240)))
        );
        assert_eq!(renewed.space_deadline(), Some(at(5000)));
        assert!(renewed.is_usable_at(at(240)));

        // Giây cuối trước hạn vẫn làm mới được.
        let mut lease = issue_ok(snapshot());
        assert!(
            lease
                .renew(lease_id(2), snapshot(), policy(), at(299))
                .is_ok()
        );
    }

    #[test]
    fn renew_immediately_when_renew_after_is_issued() {
        let mut lease = issue_ok(LeaseAuthorizationSnapshot {
            access_mode: AccessMode::TimeLimited,
            space_deadline: Some(at(30)),
            ..snapshot()
        });
        assert_eq!(lease.renew_after(), T0);
        let renewed = lease
            .renew(
                lease_id(2),
                LeaseAuthorizationSnapshot {
                    access_mode: AccessMode::TimeLimited,
                    space_deadline: Some(at(30)),
                    ..snapshot()
                },
                policy(),
                T0,
            )
            .unwrap();
        assert_eq!(renewed.expires_at(), at(30));
        assert_eq!(lease.state(), LeaseState::Superseded);
    }

    #[test]
    fn renew_early_only_on_fence_change() {
        // Epoch đổi: làm mới sớm được.
        let mut lease = issue_ok(snapshot());
        let mut changed = snapshot();
        changed.epoch = Epoch::INITIAL.next().unwrap();
        let renewed = lease
            .renew(lease_id(2), changed, policy(), at(100))
            .unwrap();
        assert_eq!(renewed.epoch(), Epoch::INITIAL.next().unwrap());
        assert_eq!(lease.state(), LeaseState::Superseded);

        // policy_version đổi: làm mới sớm được.
        let mut lease = issue_ok(snapshot());
        let mut changed = snapshot();
        changed.policy_version = PolicyVersion::new(2);
        assert!(lease.renew(lease_id(2), changed, policy(), at(100)).is_ok());

        // Hàng rào đổi nhưng ảnh chụp bị từ chối: lease cũ bị kết thúc ngay
        // dù chưa tới cửa sổ thường.
        let mut lease = issue_ok(snapshot());
        let mut changed = snapshot();
        changed.policy_version = PolicyVersion::new(2);
        changed.account = AccountState::Inactive;
        assert_eq!(
            lease.renew(lease_id(2), changed, policy(), at(100)),
            Err(LeaseRenewError::Denied(LeaseDenial::AccountNotActive))
        );
        assert_eq!(
            lease.state(),
            LeaseState::Revoked(RevocationReason::AccountUnavailable)
        );
        assert!(!lease.is_usable_at(at(100)));
    }

    #[test]
    fn expired_lease_cannot_renew_even_on_fence_change() {
        for now in [at(300), at(301), at(1799)] {
            let mut lease = issue_ok(snapshot());
            let mut changed = snapshot();
            changed.epoch = Epoch::INITIAL.next().unwrap();
            changed.policy_version = PolicyVersion::new(2);
            assert_eq!(
                lease.renew(lease_id(2), changed, policy(), now),
                Err(LeaseRenewError::Expired)
            );
            // Hết hạn được ghi tường minh + tăng generation: đồng hồ lùi
            // sau đó không hồi sinh được.
            assert_eq!(lease.state(), LeaseState::Expired);
            assert_eq!(lease.generation(), 2);
            assert_eq!(lease.state_at(now), LeaseState::Expired);
            assert!(!lease.is_usable_at(at(500)));
        }
    }

    #[test]
    fn renew_subject_mismatch_never_touches_old_lease() {
        let mutations: [fn(&mut LeaseAuthorizationSnapshot); 3] = [
            |snap| snap.space_id = SpaceId::from_uuid(Uuid::from_u128(11)).unwrap(),
            |snap| snap.account_id = AccountId::from_uuid(Uuid::from_u128(12)).unwrap(),
            |snap| snap.device_id = DeviceId::from_uuid(Uuid::from_u128(13)).unwrap(),
        ];
        for mutate in mutations {
            let mut lease = issue_ok(snapshot());
            let mut snap = snapshot();
            mutate(&mut snap);
            // Kể cả khi ảnh chụp lệch chủ thể đồng thời bị từ chối thẩm
            // quyền, lease cũ vẫn nguyên trạng.
            snap.account = AccountState::Inactive;
            assert_eq!(
                lease.renew(lease_id(2), snap, policy(), at(240)),
                Err(LeaseRenewError::SubjectMismatch)
            );
            assert_eq!(lease.state(), LeaseState::Active);
            assert!(lease.is_usable_at(at(240)));
        }
    }

    #[test]
    fn renew_duplicate_id_and_clock_errors_leave_old_lease() {
        let mut lease = issue_ok(snapshot());
        assert_eq!(
            lease.renew(lease_id(1), snapshot(), policy(), at(240)),
            Err(LeaseRenewError::DuplicateLeaseId)
        );
        assert!(lease.is_usable_at(at(240)));

        // Đồng hồ lùi trước issued_at, kể cả khi hàng rào đổi.
        let mut changed = snapshot();
        changed.policy_version = PolicyVersion::new(2);
        assert_eq!(
            lease.renew(lease_id(2), changed, policy(), at(-1)),
            Err(LeaseRenewError::NotYetValid)
        );
        assert_eq!(lease.state(), LeaseState::Active);
        assert!(lease.is_usable_at(T0));
    }

    #[test]
    fn renew_timestamp_overflow_leaves_old_lease_usable() {
        // issued + ttl/max còn trong miền, nhưng renew_at + ttl tràn:
        // hạn tuyệt đối (issued + 400) vẫn sau renew_at nên tràn ttl
        // là lỗi được xét.
        let issued = UnixSeconds::new(i64::MAX - 500);
        let mut lease =
            issue_with(snapshot(), LeasePolicy::new(300, 299, 400).unwrap(), issued).unwrap();
        let renew_at = UnixSeconds::new(i64::MAX - 250);
        assert_eq!(
            lease.renew(
                lease_id(2),
                snapshot(),
                LeasePolicy::new(300, 60, 400).unwrap(),
                renew_at,
            ),
            Err(LeaseRenewError::Denied(LeaseDenial::TimestampOutOfRange))
        );
        assert_eq!(lease.state(), LeaseState::Active);
        assert!(lease.is_usable_at(renew_at));
    }

    #[test]
    fn renew_denial_ends_old_lease_by_reason() {
        fn case(snap: LeaseAuthorizationSnapshot, denial: LeaseDenial, expected_state: LeaseState) {
            let mut lease = issue_ok(snapshot());
            assert_eq!(
                lease.renew(lease_id(2), snap, policy(), at(240)),
                Err(LeaseRenewError::Denied(denial)),
                "{denial:?}"
            );
            assert_eq!(lease.state(), expected_state, "{denial:?}");
            assert!(!lease.is_usable_at(at(240)), "{denial:?}");
            // Đã kết thúc thì không làm mới/hồi sinh được nữa.
            assert_eq!(
                lease.renew(lease_id(3), snapshot(), policy(), at(240)),
                Err(LeaseRenewError::AlreadyTerminated(expected_state)),
                "{denial:?}"
            );
        }

        let mut snap = snapshot();
        snap.account = AccountState::Inactive;
        case(
            snap,
            LeaseDenial::AccountNotActive,
            LeaseState::Revoked(RevocationReason::AccountUnavailable),
        );
        snap.account = AccountState::Unknown;
        case(
            snap,
            LeaseDenial::AccountStateUnknown,
            LeaseState::Revoked(RevocationReason::AccountUnavailable),
        );

        snap = snapshot();
        snap.membership = MembershipState::NotMember;
        case(
            snap,
            LeaseDenial::NotMember,
            LeaseState::Revoked(RevocationReason::MembershipUnavailable),
        );
        snap.membership = MembershipState::Unknown;
        case(
            snap,
            LeaseDenial::MembershipStateUnknown,
            LeaseState::Revoked(RevocationReason::MembershipUnavailable),
        );

        snap = snapshot();
        snap.device = DeviceState::Revoked;
        case(
            snap,
            LeaseDenial::DeviceRevoked,
            LeaseState::Revoked(RevocationReason::DeviceUnavailable),
        );
        snap.device = DeviceState::Unknown;
        case(
            snap,
            LeaseDenial::DeviceStateUnknown,
            LeaseState::Revoked(RevocationReason::DeviceUnavailable),
        );

        snap = snapshot();
        snap.status = None;
        case(
            snap,
            LeaseDenial::StatusUnavailable,
            LeaseState::Revoked(RevocationReason::AuthorizationWithdrawn),
        );
        case(
            member_snapshot(false),
            LeaseDenial::ViewNotAuthorized,
            LeaseState::Revoked(RevocationReason::AuthorizationWithdrawn),
        );

        snap = snapshot();
        snap.presence = PresenceEvidence::NotSatisfied;
        case(
            snap,
            LeaseDenial::PresenceNotSatisfied,
            LeaseState::Ended(EndReason::PresenceUnavailable),
        );
        snap.presence = PresenceEvidence::Unknown;
        case(
            snap,
            LeaseDenial::PresenceUnknown,
            LeaseState::Ended(EndReason::PresenceUnavailable),
        );
        snap.presence = both_apps_presence();
        case(
            snap,
            LeaseDenial::PresenceModeMismatch,
            LeaseState::Ended(EndReason::PresenceUnavailable),
        );

        // Đổi sang giới hạn thời gian mà mất hạn space, hạn space đã tới,
        // và phê duyệt của chủ đã hết hạn đều kết thúc lease cũ.
        snap = snapshot();
        snap.access_mode = AccessMode::TimeLimited;
        snap.space_deadline = None;
        case(
            snap,
            LeaseDenial::MissingSpaceDeadline,
            LeaseState::Ended(EndReason::SpaceDeadlineUnavailable),
        );
        snap = snapshot();
        snap.space_deadline = Some(at(240));
        case(
            snap,
            LeaseDenial::SpaceDeadlineReached,
            LeaseState::Ended(EndReason::SpaceDeadlineUnavailable),
        );
        snap = snapshot();
        snap.access_mode = AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession);
        snap.presence = owner_approved_presence(at(240));
        case(
            snap,
            LeaseDenial::OwnerApprovalExpired,
            LeaseState::Ended(EndReason::OwnerApprovalExpired),
        );
    }

    #[test]
    fn renew_rechecks_full_snapshot_without_reauthentication() {
        // Làm mới không có tham số xác thực vào phiên, nhưng mọi cổng của
        // ảnh chụp đều xét lại: ở đây quyền xem bị rút giữa chừng.
        let mut lease = issue_ok(member_snapshot(true));
        assert_eq!(
            lease.renew(lease_id(2), member_snapshot(false), policy(), at(240)),
            Err(LeaseRenewError::Denied(LeaseDenial::ViewNotAuthorized))
        );
        assert_eq!(
            lease.state(),
            LeaseState::Revoked(RevocationReason::AuthorizationWithdrawn)
        );

        // Ảnh chụp còn đạt thì làm mới không cần xác thực lại.
        let mut lease = issue_ok(member_snapshot(true));
        assert!(
            lease
                .renew(lease_id(2), member_snapshot(true), policy(), at(240))
                .is_ok()
        );
    }

    #[test]
    fn terminal_lease_cannot_renew() {
        let mut revoked = issue_ok(snapshot());
        assert!(revoked.revoke(RevocationReason::Explicit));
        assert_eq!(
            revoked.renew(lease_id(2), snapshot(), policy(), at(240)),
            Err(LeaseRenewError::AlreadyTerminated(LeaseState::Revoked(
                RevocationReason::Explicit
            )))
        );

        let mut ended = issue_ok(snapshot());
        assert!(ended.end());
        assert_eq!(
            ended.renew(lease_id(2), snapshot(), policy(), at(240)),
            Err(LeaseRenewError::AlreadyTerminated(LeaseState::Ended(
                EndReason::SessionEnded
            )))
        );

        let mut superseded = issue_ok(snapshot());
        let _renewed = superseded
            .renew(lease_id(2), snapshot(), policy(), at(240))
            .unwrap();
        assert_eq!(
            superseded.renew(lease_id(3), snapshot(), policy(), at(240)),
            Err(LeaseRenewError::AlreadyTerminated(LeaseState::Superseded))
        );

        // Hết hạn lưu trữ tường minh cũng là trạng thái cuối.
        let mut record = issue_ok(snapshot()).to_record();
        record.state = LeaseState::Expired;
        record.generation = 2;
        let mut expired = rehydrate_default(record).unwrap();
        assert_eq!(
            expired.renew(lease_id(2), snapshot(), policy(), at(240)),
            Err(LeaseRenewError::AlreadyTerminated(LeaseState::Expired))
        );
    }

    #[test]
    fn revoke_and_end_are_idempotent_and_never_revive() {
        let mut lease = issue_ok(snapshot());
        assert!(lease.revoke(RevocationReason::DeviceUnavailable));
        assert!(!lease.is_usable_at(T0));
        // Trạng thái cuối đầu tiên thắng: thu hồi/kết thúc lại không đổi.
        assert!(!lease.revoke(RevocationReason::Explicit));
        assert!(!lease.end());
        assert_eq!(
            lease.state(),
            LeaseState::Revoked(RevocationReason::DeviceUnavailable)
        );
        assert_eq!(lease.state_at(at(1800)), lease.state());

        let mut lease = issue_ok(snapshot());
        assert!(lease.end());
        assert!(!lease.revoke(RevocationReason::Explicit));
        assert!(!lease.end());
        assert_eq!(lease.state(), LeaseState::Ended(EndReason::SessionEnded));
        assert!(!lease.is_usable_at(T0));

        // Thu hồi sau khi đã quá hạn theo thời gian vẫn ghi nhận thu hồi
        // (trạng thái lưu trữ còn Active), lease vẫn không dùng được.
        let mut lease = issue_ok(snapshot());
        assert!(lease.revoke(RevocationReason::Explicit));
        assert_eq!(lease.state_at(at(1800)), lease.state());
    }

    fn base_record() -> LeaseRecord {
        issue_ok(snapshot()).to_record()
    }

    #[test]
    fn rehydrate_round_trips_every_state_and_mode() {
        let states = [
            LeaseState::Active,
            LeaseState::Superseded,
            LeaseState::Revoked(RevocationReason::Explicit),
            LeaseState::Revoked(RevocationReason::AccountUnavailable),
            LeaseState::Revoked(RevocationReason::MembershipUnavailable),
            LeaseState::Revoked(RevocationReason::DeviceUnavailable),
            LeaseState::Revoked(RevocationReason::AuthorizationWithdrawn),
            LeaseState::Ended(EndReason::SessionEnded),
            LeaseState::Ended(EndReason::PresenceUnavailable),
            LeaseState::Ended(EndReason::SpaceDeadlineUnavailable),
            LeaseState::Ended(EndReason::OwnerApprovalExpired),
            LeaseState::Ended(EndReason::SessionDeadlineReached),
            LeaseState::Expired,
        ];
        for state in states {
            // Trạng thái cuối đã ghi đúng một lần chuyển: generation 2.
            let generation = if state == LeaseState::Active { 1 } else { 2 };
            let mut record = base_record();
            record.state = state;
            record.generation = generation;
            let lease = rehydrate_default(record).unwrap();
            assert_eq!(lease.state(), state);
            let mut expected = base_record();
            expected.state = state;
            expected.generation = generation;
            assert_eq!(lease.to_record(), expected);
        }

        // Mọi chế độ đã cấp đều qua vòng ghi/đọc bản ghi nguyên vẹn.
        for (mode, presence, deadline) in [
            (AccessMode::Free, PresenceEvidence::NotRequired, None),
            (
                AccessMode::CoOnline(CoOnlineRequirement::BothAppsOnline),
                both_apps_presence(),
                None,
            ),
            (
                AccessMode::CoOnline(CoOnlineRequirement::BothInSpace),
                both_in_space_presence(),
                Some(at(1800)),
            ),
            (
                AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession),
                owner_approved_presence(at(300)),
                None,
            ),
            (
                AccessMode::TimeLimited,
                PresenceEvidence::NotRequired,
                Some(at(1800)),
            ),
        ] {
            let lease = issue_ok(LeaseAuthorizationSnapshot {
                access_mode: mode,
                space_deadline: deadline,
                presence,
                ..snapshot()
            });
            assert_eq!(rehydrate_default(lease.to_record()).unwrap(), lease);
        }
    }

    #[test]
    fn rehydrate_rejects_invalid_records() {
        fn assert_invalid(mutate: impl FnOnce(&mut LeaseRecord)) {
            let mut record = base_record();
            mutate(&mut record);
            assert_eq!(
                rehydrate_default(record),
                Err(LeaseRehydrateError::InvalidRecord)
            );
        }

        // Khoảng thời gian và cửa sổ làm mới.
        assert_invalid(|record| record.expires_at = record.issued_at);
        assert_invalid(|record| record.expires_at = at(-1));
        assert_invalid(|record| record.renew_after = at(-1));
        assert_invalid(|record| record.renew_after = at(301));
        // renew_after == expires_at chỉ hợp lệ khi chính sách lúc cấp có
        // mốc làm mới trước hạn bằng 0; với chính sách thường nó lệch công
        // thức renew_after và bị từ chối.
        let mut record = base_record();
        record.renew_after = record.expires_at;
        assert_eq!(
            rehydrate_default(record),
            Err(LeaseRehydrateError::InvalidRecord)
        );
        let mut record = base_record();
        record.renew_after = record.expires_at;
        assert!(
            Lease::rehydrate(
                record,
                &expected_binding(),
                LeasePolicy::new(300, 0, 1800).unwrap(),
                T0,
            )
            .is_ok()
        );

        // Hiện diện không khớp chế độ, gồm phê duyệt nằm ngoài biến thể
        // Cùng online phê duyệt và bằng chứng không thỏa/không rõ.
        assert_invalid(|record| record.presence = both_apps_presence());
        assert_invalid(|record| {
            record.presence = owner_approved_presence(at(300));
        });
        assert_invalid(|record| record.presence = PresenceEvidence::NotSatisfied);
        assert_invalid(|record| record.presence = PresenceEvidence::Unknown);
        assert_invalid(|record| {
            record.access_mode = AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession);
        });

        // Giới hạn thời gian thiếu hạn; hạn lease vượt hạn space/phê duyệt.
        assert_invalid(|record| record.access_mode = AccessMode::TimeLimited);
        assert_invalid(|record| record.space_deadline = Some(at(299)));
        assert_invalid(|record| {
            record.access_mode = AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession);
            record.presence = owner_approved_presence(at(299));
        });

        // Bất biến áp cả ở trạng thái cuối, không chỉ Active.
        assert_invalid(|record| {
            record.state = LeaseState::Revoked(RevocationReason::Explicit);
            record.expires_at = record.issued_at;
        });
        assert_invalid(|record| {
            record.state = LeaseState::Ended(EndReason::SessionEnded);
            record.presence = PresenceEvidence::Unknown;
        });
    }

    #[test]
    fn continuation_deadline_boundaries_and_caps() {
        let lease = issue_ok(snapshot());
        // Mất kết nối sớm: xem tiếp đủ 30 giây kể từ mốc mất kết nối.
        assert_eq!(lease.continuation_deadline(at(100), at(100)), Some(at(130)));
        assert_eq!(lease.continuation_deadline(at(200), at(100)), Some(at(130)));
        // Biên chốt: mất kết nối đúng lúc cấp hợp lệ; đúng `now` hợp lệ.
        assert_eq!(lease.continuation_deadline(T0, T0), Some(at(30)));
        // Ân hạn chạm/vượt hạn lease: hạn lease thắng.
        assert_eq!(lease.continuation_deadline(at(270), at(270)), Some(at(300)));
        assert_eq!(lease.continuation_deadline(at(299), at(290)), Some(at(300)));
        // `now` chạm hạn lease, mốc mất kết nối trong tương lai, trước lúc
        // cấp: không ân hạn.
        assert_eq!(lease.continuation_deadline(at(300), at(290)), None);
        assert_eq!(lease.continuation_deadline(at(100), at(500)), None);
        assert_eq!(lease.continuation_deadline(at(100), at(-1)), None);

        // Trần hạn space/phê duyệt/hạn tuyệt đối chặn ân hạn dù hạn lease
        // còn xa hơn (hạn lease vốn đã bị các trần này chặn, kiểm tra lại
        // ở đây qua lease cấp với trần sớm).
        let capped = issue_ok(LeaseAuthorizationSnapshot {
            access_mode: AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession),
            space_deadline: Some(at(200)),
            presence: owner_approved_presence(at(180)),
            ..snapshot()
        });
        assert_eq!(capped.expires_at(), at(180));
        assert_eq!(
            capped.continuation_deadline(at(170), at(170)),
            Some(at(180))
        );

        // Mọi trạng thái cuối đều không ân hạn.
        let mut revoked = issue_ok(snapshot());
        assert!(revoked.revoke(RevocationReason::Explicit));
        assert_eq!(revoked.continuation_deadline(at(100), at(100)), None);
        let mut ended = issue_ok(snapshot());
        assert!(ended.end());
        assert_eq!(ended.continuation_deadline(at(100), at(100)), None);
        let mut superseded = issue_ok(snapshot());
        let _renewed = superseded
            .renew(lease_id(2), snapshot(), policy(), at(240))
            .unwrap();
        assert_eq!(superseded.continuation_deadline(at(240), at(240)), None);
        let mut expired = issue_ok(snapshot());
        assert!(expired.observe_expiry(at(300)));
        assert_eq!(expired.continuation_deadline(at(500), at(500)), None);
    }

    #[test]
    fn public_code_is_generic_for_every_error() {
        let issue_errors = [
            LeaseIssueError::EntryAuthenticationNotSatisfied,
            LeaseIssueError::EntryAuthenticationUnknown,
            LeaseIssueError::EntryAuthenticationMismatch,
            LeaseIssueError::EntryAuthenticationStale,
            LeaseIssueError::Denied(LeaseDenial::NotMember),
            LeaseIssueError::Denied(LeaseDenial::PresenceUnknown),
            LeaseIssueError::Denied(LeaseDenial::TimestampOutOfRange),
        ];
        for error in issue_errors {
            assert_eq!(error.public_code(), "lease.not_available");
        }
        let renew_errors = [
            LeaseRenewError::SubjectMismatch,
            LeaseRenewError::DuplicateLeaseId,
            LeaseRenewError::AlreadyTerminated(LeaseState::Superseded),
            LeaseRenewError::NotYetValid,
            LeaseRenewError::Expired,
            LeaseRenewError::TooEarly {
                renew_after: at(240),
            },
            LeaseRenewError::GenerationExhausted,
            LeaseRenewError::Denied(LeaseDenial::DeviceRevoked),
        ];
        for error in renew_errors {
            assert_eq!(error.public_code(), "lease.not_available");
        }
        let request_errors = [
            LeaseRequestError::SubjectMismatch,
            LeaseRequestError::SessionMismatch,
            LeaseRequestError::AlreadyTerminated(LeaseState::Expired),
            LeaseRequestError::NotYetValid,
            LeaseRequestError::Expired,
            LeaseRequestError::FenceChanged,
            LeaseRequestError::Denied(LeaseDenial::ConfigurationDrift),
        ];
        for error in request_errors {
            assert_eq!(error.public_code(), "lease.not_available");
        }
        // Mọi kiểu lỗi còn lại trong module cũng chỉ có mã generic đó.
        assert_eq!(
            LeaseDenial::EpochRollback.public_code(),
            "lease.not_available"
        );
        assert_eq!(
            LeasePolicyError::NonPositiveTtl.public_code(),
            "lease.not_available"
        );
        assert_eq!(
            LeaseRehydrateError::InvalidRecord.public_code(),
            "lease.not_available"
        );
    }

    #[test]
    fn generation_increments_on_every_write() {
        // Cấp: 1. Làm mới: lease mới 2, lease cũ bị thay cũng tăng lên 2.
        let mut lease = issue_ok(snapshot());
        assert_eq!(lease.generation(), 1);
        let mut renewed = lease
            .renew(lease_id(2), snapshot(), policy(), at(240))
            .unwrap();
        assert_eq!(lease.state(), LeaseState::Superseded);
        assert_eq!(lease.generation(), 2);
        assert_eq!(renewed.generation(), 2);
        assert_eq!(renewed.previous_lease_ids(), &[lease_id(1)]);
        // Làm mới tiếp: 3, lineage nối dài theo thứ tự.
        let renewed2 = renewed
            .renew(lease_id(3), snapshot(), policy(), at(480))
            .unwrap();
        assert_eq!(renewed.generation(), 3);
        assert_eq!(renewed2.generation(), 3);
        assert_eq!(renewed2.previous_lease_ids(), &[lease_id(1), lease_id(2)]);

        // Thu hồi/kết thúc/hết hạn quan sát được: tăng đúng một lần, lần
        // gọi idempotent sau đó không tăng nữa.
        let mut revoked = issue_ok(snapshot());
        assert!(revoked.revoke(RevocationReason::Explicit));
        assert_eq!(revoked.generation(), 2);
        assert!(!revoked.revoke(RevocationReason::Explicit));
        assert!(!revoked.end());
        assert_eq!(revoked.generation(), 2);

        let mut ended = issue_ok(snapshot());
        assert!(ended.end());
        assert_eq!(ended.generation(), 2);

        let mut expired = issue_ok(snapshot());
        assert!(!expired.observe_expiry(at(299)));
        assert_eq!(expired.generation(), 1);
        assert!(expired.observe_expiry(at(300)));
        assert_eq!(expired.state(), LeaseState::Expired);
        assert_eq!(expired.generation(), 2);
        assert!(!expired.observe_expiry(at(700)));
        assert_eq!(expired.generation(), 2);

        // Denial khi làm mới kết thúc lease cũ và tăng generation; quá sớm
        // với ảnh chụp đạt thì không ghi gì.
        let mut denied = issue_ok(snapshot());
        let mut bad = snapshot();
        bad.account = AccountState::Inactive;
        assert!(denied.renew(lease_id(2), bad, policy(), at(100)).is_err());
        assert_eq!(denied.generation(), 2);
        let mut early = issue_ok(snapshot());
        assert_eq!(
            early.renew(lease_id(2), snapshot(), policy(), at(100)),
            Err(LeaseRenewError::TooEarly {
                renew_after: at(240)
            })
        );
        assert_eq!(early.generation(), 1);
        assert!(early.is_usable_at(at(100)));
    }

    #[test]
    fn absolute_deadline_caps_issue_and_renew() {
        // Phiên tối đa bằng ttl: hạn lease đầu tiên chạm hạn tuyệt đối.
        let tight = LeasePolicy::new(300, 60, 300).unwrap();
        let mut lease = issue_with(snapshot(), tight, T0).unwrap();
        assert_eq!(lease.absolute_deadline(), at(300));
        assert_eq!(lease.expires_at(), at(300));
        // Làm mới trong cửa sổ với chính sách nới hơn vẫn bị hạn tuyệt đối
        // của phiên chặn, không kéo dài được.
        let renewed = lease
            .renew(lease_id(2), snapshot(), policy(), at(240))
            .unwrap();
        assert_eq!(renewed.absolute_deadline(), at(300));
        assert_eq!(renewed.expires_at(), at(300));
        assert_eq!(renewed.renew_after(), at(240));

        // Tới hạn tuyệt đối: denial kết thúc lease, không làm mới thêm.
        let mut lease =
            issue_with(snapshot(), LeasePolicy::new(300, 299, 450).unwrap(), T0).unwrap();
        assert_eq!(lease.absolute_deadline(), at(450));
        let mut renewed = lease
            .renew(lease_id(2), snapshot(), policy(), at(250))
            .unwrap();
        assert_eq!(renewed.expires_at(), at(450));
        // Giây cuối trước hạn tuyệt đối vẫn làm mới được nhưng hạn lease
        // mới vẫn bị trần tuyệt đối chặn; chạm trần là hết hạn tường minh.
        let mut renewed2 = renewed
            .renew(lease_id(3), snapshot(), policy(), at(449))
            .unwrap();
        assert_eq!(renewed2.expires_at(), at(450));
        assert_eq!(
            renewed2.renew(lease_id(4), snapshot(), policy(), at(450)),
            Err(LeaseRenewError::Denied(LeaseDenial::SessionDeadlineReached))
        );
        assert_eq!(
            renewed2.state(),
            LeaseState::Ended(EndReason::SessionDeadlineReached)
        );
    }

    #[test]
    fn renew_at_absolute_deadline_is_denied_and_ends_lease() {
        // Cửa sổ làm mới mở (renew_after bị kéo về lúc cấp bởi trần hạn
        // tuyệt đối gần), làm mới đúng hạn tuyệt đối bị denial.
        let mut lease =
            issue_with(snapshot(), LeasePolicy::new(300, 299, 300).unwrap(), T0).unwrap();
        assert_eq!(lease.renew_after(), at(1));
        let mut renewed = lease
            .renew(lease_id(2), snapshot(), policy(), at(100))
            .unwrap();
        assert_eq!(renewed.expires_at(), at(300));
        assert_eq!(renewed.renew_after(), at(240));
        // Tại hạn tuyệt đối: denial kết thúc phiên tường minh.
        assert_eq!(
            renewed.renew(lease_id(3), snapshot(), policy(), at(300)),
            Err(LeaseRenewError::Denied(LeaseDenial::SessionDeadlineReached))
        );
        assert_eq!(
            renewed.state(),
            LeaseState::Ended(EndReason::SessionDeadlineReached)
        );
        assert_eq!(renewed.generation(), 3);
    }

    #[test]
    fn presence_evidence_binding_and_window_enforced() {
        let co_online = |presence: PresenceEvidence| LeaseAuthorizationSnapshot {
            access_mode: AccessMode::CoOnline(CoOnlineRequirement::BothInSpace),
            presence,
            ..snapshot()
        };
        let evidence = |account: AccountId,
                        device: DeviceId,
                        space: SpaceId,
                        counterpart_account: AccountId,
                        counterpart_device: DeviceId,
                        observed: UnixSeconds,
                        valid: UnixSeconds| {
            PresenceEvidence::BothInSpace(CoPresenceEvidence::new(
                account,
                device,
                space,
                counterpart_account,
                counterpart_device,
                observed,
                valid,
            ))
        };
        let other_account = AccountId::from_uuid(Uuid::from_u128(41)).unwrap();
        let other_device = DeviceId::from_uuid(Uuid::from_u128(42)).unwrap();
        let other_space = SpaceId::from_uuid(Uuid::from_u128(43)).unwrap();
        // Gắn sai người xem/thiết bị/space, phía kia trùng người xem.
        for presence in [
            evidence(
                other_account,
                device_id(),
                space_id(),
                counterpart_account_id(),
                counterpart_device_id(),
                at(-60),
                at(1800),
            ),
            evidence(
                account_id(),
                other_device,
                space_id(),
                counterpart_account_id(),
                counterpart_device_id(),
                at(-60),
                at(1800),
            ),
            evidence(
                account_id(),
                device_id(),
                other_space,
                counterpart_account_id(),
                counterpart_device_id(),
                at(-60),
                at(1800),
            ),
            evidence(
                account_id(),
                device_id(),
                space_id(),
                account_id(),
                counterpart_device_id(),
                at(-60),
                at(1800),
            ),
            evidence(
                account_id(),
                device_id(),
                space_id(),
                counterpart_account_id(),
                device_id(),
                at(-60),
                at(1800),
            ),
        ] {
            assert_issue_denied(co_online(presence), LeaseDenial::PresenceEvidenceMismatch);
        }
        // Ngoài cửa sổ: quan sát trong tương lai, hết hiệu lực đúng now.
        for presence in [
            evidence(
                account_id(),
                device_id(),
                space_id(),
                counterpart_account_id(),
                counterpart_device_id(),
                at(1),
                at(1800),
            ),
            evidence(
                account_id(),
                device_id(),
                space_id(),
                counterpart_account_id(),
                counterpart_device_id(),
                at(-60),
                T0,
            ),
        ] {
            assert_issue_denied(co_online(presence), LeaseDenial::PresenceEvidenceStale);
        }
        // Biên hợp lệ: observed đúng now; valid_until chặn hạn lease.
        let lease = issue_ok(co_online(evidence(
            account_id(),
            device_id(),
            space_id(),
            counterpart_account_id(),
            counterpart_device_id(),
            T0,
            at(60),
        )));
        assert_eq!(lease.expires_at(), at(60));
        assert_eq!(lease.renew_after(), T0);
    }

    #[test]
    fn owner_approval_binding_and_approver_enforced() {
        let approved = |evidence: OwnerApprovalEvidence| LeaseAuthorizationSnapshot {
            access_mode: AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession),
            presence: PresenceEvidence::OwnerApproved(evidence),
            ..snapshot()
        };
        let evidence = |session: SessionId,
                        space: SpaceId,
                        account: AccountId,
                        device: DeviceId,
                        approver: AccountId,
                        observed: UnixSeconds,
                        valid: UnixSeconds| {
            OwnerApprovalEvidence::new(
                approval_id(),
                session,
                space,
                account,
                device,
                approver,
                observed,
                valid,
            )
        };
        let other_session = SessionId::from_uuid(Uuid::from_u128(44)).unwrap();
        let other_account = AccountId::from_uuid(Uuid::from_u128(45)).unwrap();
        // Sai phiên/chủ thể, người phê duyệt trùng người xem.
        for ev in [
            evidence(
                other_session,
                space_id(),
                account_id(),
                device_id(),
                approver_account_id(),
                at(-60),
                at(1800),
            ),
            evidence(
                session_id(),
                space_id(),
                other_account,
                device_id(),
                approver_account_id(),
                at(-60),
                at(1800),
            ),
            evidence(
                session_id(),
                space_id(),
                account_id(),
                device_id(),
                account_id(),
                at(-60),
                at(1800),
            ),
        ] {
            assert_issue_denied(approved(ev), LeaseDenial::OwnerApprovalMismatch);
        }
        // Quan sát trong tương lai: bằng chứng cũ/không dùng được.
        assert_issue_denied(
            approved(evidence(
                session_id(),
                space_id(),
                account_id(),
                device_id(),
                approver_account_id(),
                at(1),
                at(1800),
            )),
            LeaseDenial::PresenceEvidenceStale,
        );
        // Làm mới cùng phiên dùng tiếp cùng phê duyệt tới valid_until.
        let mut lease = issue_ok(approved(evidence(
            session_id(),
            space_id(),
            account_id(),
            device_id(),
            approver_account_id(),
            at(0),
            at(300),
        )));
        let renewed = lease
            .renew(
                lease_id(2),
                approved(evidence(
                    session_id(),
                    space_id(),
                    account_id(),
                    device_id(),
                    approver_account_id(),
                    at(0),
                    at(300),
                )),
                policy(),
                at(240),
            )
            .unwrap();
        // Cửa sổ phê duyệt tối đa 300 giây: hạn lease mới bị chặn đúng
        // valid_until của phê duyệt dùng tiếp.
        assert_eq!(renewed.expires_at(), at(300));
    }

    #[test]
    fn entry_authentication_binding_and_window_enforced() {
        let issue_entry = |entry: EntryAuthentication| {
            Lease::issue(lease_id(1), session_id(), snapshot(), entry, policy(), T0)
        };
        let evidence = |account: AccountId,
                        device: DeviceId,
                        space: SpaceId,
                        session: SessionId,
                        observed: UnixSeconds,
                        valid: UnixSeconds| {
            EntryAuthentication::Satisfied(EntryAuthenticationEvidence::new(
                account, device, space, session, observed, valid,
            ))
        };
        let other_session = SessionId::from_uuid(Uuid::from_u128(46)).unwrap();
        let other_account = AccountId::from_uuid(Uuid::from_u128(47)).unwrap();
        for entry in [
            evidence(
                other_account,
                device_id(),
                space_id(),
                session_id(),
                at(-60),
                at(1800),
            ),
            evidence(
                account_id(),
                device_id(),
                space_id(),
                other_session,
                at(-60),
                at(1800),
            ),
        ] {
            assert_eq!(
                issue_entry(entry),
                Err(LeaseIssueError::EntryAuthenticationMismatch)
            );
        }
        for entry in [
            evidence(
                account_id(),
                device_id(),
                space_id(),
                session_id(),
                at(1),
                at(1800),
            ),
            evidence(
                account_id(),
                device_id(),
                space_id(),
                session_id(),
                at(-60),
                T0,
            ),
        ] {
            assert_eq!(
                issue_entry(entry),
                Err(LeaseIssueError::EntryAuthenticationStale)
            );
        }
        // Biên hợp lệ: observed đúng now < valid_until.
        assert!(
            issue_entry(evidence(
                account_id(),
                device_id(),
                space_id(),
                session_id(),
                T0,
                at(1),
            ))
            .is_ok()
        );
    }

    #[test]
    fn drift_and_rollback_deny_and_terminate() {
        // Hạn space trôi lệch khi hàng rào không đổi (thêm/bỏ/đổi hạn).
        for deadline in [Some(at(5000)), Some(at(4000))] {
            let mut lease = issue_ok(LeaseAuthorizationSnapshot {
                space_deadline: Some(at(5000)),
                ..snapshot()
            });
            let snap = LeaseAuthorizationSnapshot {
                space_deadline: deadline,
                ..snapshot()
            };
            if deadline == Some(at(5000)) {
                assert!(lease.renew(lease_id(2), snap, policy(), at(240)).is_ok());
            } else {
                assert_eq!(
                    lease.renew(lease_id(2), snap, policy(), at(240)),
                    Err(LeaseRenewError::Denied(LeaseDenial::ConfigurationDrift))
                );
                assert_eq!(
                    lease.state(),
                    LeaseState::Revoked(RevocationReason::AuthorizationWithdrawn)
                );
                assert!(!lease.is_usable_at(at(240)));
            }
        }
        // Đổi chế độ kèm hàng rào tiến thì hợp lệ; không tiến thì trôi lệch
        // (PoC mode downgrade), kể cả nâng cấp chế độ.
        let mut lease = issue_ok(snapshot());
        let mut upgraded = snapshot();
        upgraded.access_mode = AccessMode::CoOnline(CoOnlineRequirement::BothInSpace);
        upgraded.presence = PresenceEvidence::BothInSpace(co_presence_evidence_at(at(240)));
        assert_eq!(
            lease.renew(lease_id(2), upgraded, policy(), at(240)),
            Err(LeaseRenewError::Denied(LeaseDenial::ConfigurationDrift))
        );
        assert!(!lease.is_usable_at(at(240)));

        // policy_version rollback: denial + kết thúc, không mở làm mới sớm.
        let mut issued = snapshot();
        issued.policy_version = PolicyVersion::new(2);
        let mut lease = issue_ok(issued);
        assert_eq!(
            lease.renew(lease_id(2), snapshot(), policy(), at(100)),
            Err(LeaseRenewError::Denied(LeaseDenial::PolicyVersionRollback))
        );
        assert!(!lease.is_usable_at(at(100)));
        assert_eq!(lease.generation(), 2);

        // Phê duyệt đổi định danh/người phê duyệt dưới cùng hàng rào: trôi
        // lệch. Phê duyệt mới kèm policy_version tiến thì hợp lệ.
        let approved_snap =
            |approval: OwnerApprovalId, approver: AccountId| LeaseAuthorizationSnapshot {
                access_mode: AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession),
                presence: PresenceEvidence::OwnerApproved(OwnerApprovalEvidence::new(
                    approval,
                    session_id(),
                    space_id(),
                    account_id(),
                    device_id(),
                    approver,
                    at(0),
                    at(300),
                )),
                ..snapshot()
            };
        let other_approval = OwnerApprovalId::from_uuid(Uuid::from_u128(48)).unwrap();
        let other_approver = AccountId::from_uuid(Uuid::from_u128(49)).unwrap();
        for snap in [
            approved_snap(other_approval, approver_account_id()),
            approved_snap(approval_id(), other_approver),
        ] {
            let mut lease = issue_ok(approved_snap(approval_id(), approver_account_id()));
            assert_eq!(
                lease.renew(lease_id(2), snap, policy(), at(240)),
                Err(LeaseRenewError::Denied(LeaseDenial::ConfigurationDrift))
            );
            assert!(!lease.is_usable_at(at(240)));
        }
        let mut lease = issue_ok(approved_snap(approval_id(), approver_account_id()));
        let mut snap = approved_snap(other_approval, approver_account_id());
        snap.policy_version = PolicyVersion::new(2);
        assert!(lease.renew(lease_id(2), snap, policy(), at(240)).is_ok());
    }

    #[test]
    fn authorize_lease_request_fr11() {
        // Đạt: ảnh chụp đầy đủ khớp chủ thể/phiên/hàng rào, lease dùng được.
        let mut lease = issue_ok(snapshot());
        assert_eq!(
            authorize_lease_request(&mut lease, &snapshot(), session_id(), at(100)),
            Ok(())
        );
        assert_eq!(lease.state(), LeaseState::Active);
        assert_eq!(lease.generation(), 1);

        // Lệch chủ thể/phiên: từ chối generic, lease không bị đụng.
        let mut other_subject = snapshot();
        other_subject.account_id = AccountId::from_uuid(Uuid::from_u128(51)).unwrap();
        assert_eq!(
            authorize_lease_request(&mut lease, &other_subject, session_id(), at(100)),
            Err(LeaseRequestError::SubjectMismatch)
        );
        let other_session = SessionId::from_uuid(Uuid::from_u128(52)).unwrap();
        assert_eq!(
            authorize_lease_request(&mut lease, &snapshot(), other_session, at(100)),
            Err(LeaseRequestError::SessionMismatch)
        );
        assert!(lease.is_usable_at(at(100)));
        assert_eq!(lease.generation(), 1);

        // Hàng rào tiến: chặn request tới khi làm mới, lease giữ nguyên;
        // làm mới sớm xong thì request đạt với hàng rào mới.
        let mut advanced = snapshot();
        advanced.policy_version = PolicyVersion::new(2);
        assert_eq!(
            authorize_lease_request(&mut lease, &advanced, session_id(), at(100)),
            Err(LeaseRequestError::FenceChanged)
        );
        assert!(lease.is_usable_at(at(100)));
        let mut renewed = lease
            .renew(lease_id(2), advanced, policy(), at(100))
            .unwrap();
        assert_eq!(
            authorize_lease_request(&mut renewed, &advanced, session_id(), at(100)),
            Ok(())
        );

        // Denial thẩm quyền ở request kết thúc lease ngay.
        let mut lease = issue_ok(snapshot());
        let mut revoked_member = snapshot();
        revoked_member.membership = MembershipState::NotMember;
        assert_eq!(
            authorize_lease_request(&mut lease, &revoked_member, session_id(), at(100)),
            Err(LeaseRequestError::Denied(LeaseDenial::NotMember))
        );
        assert_eq!(
            lease.state(),
            LeaseState::Revoked(RevocationReason::MembershipUnavailable)
        );
        assert_eq!(lease.generation(), 2);
        assert_eq!(
            authorize_lease_request(&mut lease, &snapshot(), session_id(), at(100)),
            Err(LeaseRequestError::AlreadyTerminated(LeaseState::Revoked(
                RevocationReason::MembershipUnavailable
            )))
        );

        // Hiện diện mất ở request chế độ Cùng online: kết thúc lease.
        let co_online = LeaseAuthorizationSnapshot {
            access_mode: AccessMode::CoOnline(CoOnlineRequirement::BothInSpace),
            presence: both_in_space_presence(),
            ..snapshot()
        };
        let mut lease = issue_ok(co_online);
        let mut gone = co_online;
        gone.presence = PresenceEvidence::NotSatisfied;
        assert_eq!(
            authorize_lease_request(&mut lease, &gone, session_id(), at(30)),
            Err(LeaseRequestError::Denied(LeaseDenial::PresenceNotSatisfied))
        );
        assert_eq!(
            lease.state(),
            LeaseState::Ended(EndReason::PresenceUnavailable)
        );

        // Trôi lệch chế độ khi hàng rào không đổi, và rollback: kết thúc.
        let mut lease = issue_ok(co_online);
        assert_eq!(
            authorize_lease_request(&mut lease, &snapshot(), session_id(), at(30)),
            Err(LeaseRequestError::Denied(LeaseDenial::ConfigurationDrift))
        );
        assert!(!lease.is_usable_at(at(30)));

        let mut issued = snapshot();
        issued.epoch = Epoch::INITIAL.next().unwrap();
        let mut lease = issue_ok(issued);
        assert_eq!(
            authorize_lease_request(&mut lease, &snapshot(), session_id(), at(100)),
            Err(LeaseRequestError::Denied(LeaseDenial::EpochRollback))
        );
        assert!(!lease.is_usable_at(at(100)));

        // Quá hạn ở request: ghi Expired tường minh, đồng hồ lùi không
        // hồi sinh; trước lúc cấp: không đụng lease.
        let mut lease = issue_ok(snapshot());
        assert_eq!(
            authorize_lease_request(&mut lease, &snapshot(), session_id(), at(-1)),
            Err(LeaseRequestError::NotYetValid)
        );
        assert_eq!(lease.state(), LeaseState::Active);
        assert_eq!(
            authorize_lease_request(&mut lease, &snapshot(), session_id(), at(300)),
            Err(LeaseRequestError::Expired)
        );
        assert_eq!(lease.state(), LeaseState::Expired);
        assert_eq!(lease.generation(), 2);
        assert!(!lease.is_usable_at(at(500)));
    }

    #[test]
    fn rehydrate_expected_binding_policy_and_now() {
        // Lệch chủ thể/phiên kỳ vọng: từ chối dù bản ghi tự nhất quán.
        for mutate in [
            |expected: &mut ExpectedLeaseBinding| {
                expected.session_id = SessionId::from_uuid(Uuid::from_u128(61)).unwrap();
            },
            |expected: &mut ExpectedLeaseBinding| {
                expected.space_id = SpaceId::from_uuid(Uuid::from_u128(62)).unwrap();
            },
            |expected: &mut ExpectedLeaseBinding| {
                expected.account_id = AccountId::from_uuid(Uuid::from_u128(63)).unwrap();
            },
            |expected: &mut ExpectedLeaseBinding| {
                expected.device_id = DeviceId::from_uuid(Uuid::from_u128(64)).unwrap();
            },
        ] {
            let mut expected = expected_binding();
            mutate(&mut expected);
            assert_eq!(
                Lease::rehydrate(base_record(), &expected, policy(), T0),
                Err(LeaseRehydrateError::InvalidRecord)
            );
        }
        // Hàng rào bản ghi lớn hơn hàng rào hiện tại (từ tương lai): từ
        // chối. Hàng rào hiện tại đã tiến: chấp nhận để làm mới xử lý.
        let mut future = base_record();
        future.epoch = Epoch::INITIAL.next().unwrap();
        assert_eq!(
            rehydrate_default(future),
            Err(LeaseRehydrateError::InvalidRecord)
        );
        let mut advanced = expected_binding();
        advanced.epoch = Epoch::INITIAL.next().unwrap();
        advanced.policy_version = PolicyVersion::new(2);
        assert!(Lease::rehydrate(base_record(), &advanced, policy(), T0).is_ok());

        // Bản ghi tương lai, thời lượng vượt ttl, renew_after lệch công
        // thức, hạn tuyệt đối quá xa/quá sớm: từ chối.
        assert_eq!(
            Lease::rehydrate(base_record(), &expected_binding(), policy(), at(-1)),
            Err(LeaseRehydrateError::InvalidRecord)
        );
        let mut long = base_record();
        long.expires_at = at(301);
        long.renew_after = at(241);
        assert_eq!(
            rehydrate_default(long),
            Err(LeaseRehydrateError::InvalidRecord)
        );
        let mut wrong_renew = base_record();
        wrong_renew.renew_after = at(239);
        assert_eq!(
            rehydrate_default(wrong_renew),
            Err(LeaseRehydrateError::InvalidRecord)
        );
        let mut far_absolute = base_record();
        far_absolute.absolute_deadline = at(1801);
        assert_eq!(
            rehydrate_default(far_absolute),
            Err(LeaseRehydrateError::InvalidRecord)
        );
        let mut early_absolute = base_record();
        early_absolute.absolute_deadline = at(299);
        assert_eq!(
            rehydrate_default(early_absolute),
            Err(LeaseRehydrateError::InvalidRecord)
        );

        // Lineage/generation không nhất quán: từ chối.
        let mut dup_lineage = base_record();
        dup_lineage.previous_lease_ids = vec![lease_id(9), lease_id(9)];
        dup_lineage.generation = 3;
        assert_eq!(
            rehydrate_default(dup_lineage),
            Err(LeaseRehydrateError::InvalidRecord)
        );
        let mut self_lineage = base_record();
        self_lineage.previous_lease_ids = vec![lease_id(1)];
        self_lineage.generation = 2;
        assert_eq!(
            rehydrate_default(self_lineage),
            Err(LeaseRehydrateError::InvalidRecord)
        );
        let mut wrong_generation = base_record();
        wrong_generation.generation = 2;
        assert_eq!(
            rehydrate_default(wrong_generation),
            Err(LeaseRehydrateError::InvalidRecord)
        );
        let mut zero_generation = base_record();
        zero_generation.generation = 0;
        assert_eq!(
            rehydrate_default(zero_generation),
            Err(LeaseRehydrateError::InvalidRecord)
        );

        // Bằng chứng trong bản ghi gắn sai chủ thể/quan sát sau lúc cấp/hết
        // hiệu lực trước hạn lease: từ chối.
        let co_online_record = || {
            issue_ok(LeaseAuthorizationSnapshot {
                access_mode: AccessMode::CoOnline(CoOnlineRequirement::BothInSpace),
                presence: both_in_space_presence(),
                ..snapshot()
            })
            .to_record()
        };
        let mut record = co_online_record();
        record.presence = PresenceEvidence::BothInSpace(CoPresenceEvidence::new(
            AccountId::from_uuid(Uuid::from_u128(65)).unwrap(),
            device_id(),
            space_id(),
            counterpart_account_id(),
            counterpart_device_id(),
            at(-60),
            at(100_000),
        ));
        assert_eq!(
            rehydrate_default(record),
            Err(LeaseRehydrateError::InvalidRecord)
        );
        let mut record = co_online_record();
        record.presence = PresenceEvidence::BothInSpace(CoPresenceEvidence::new(
            account_id(),
            device_id(),
            space_id(),
            counterpart_account_id(),
            counterpart_device_id(),
            at(1),
            at(100_000),
        ));
        assert_eq!(
            rehydrate_default(record),
            Err(LeaseRehydrateError::InvalidRecord)
        );
        let mut record = co_online_record();
        record.presence = PresenceEvidence::BothInSpace(CoPresenceEvidence::new(
            account_id(),
            device_id(),
            space_id(),
            counterpart_account_id(),
            counterpart_device_id(),
            at(-60),
            at(299),
        ));
        assert_eq!(
            rehydrate_default(record),
            Err(LeaseRehydrateError::InvalidRecord)
        );

        // Lease Active đã quá hạn dựng lại được, không dùng được, quan sát
        // hết hạn ghi tường minh; Expired dựng lại khi đồng hồ lùi vẫn là
        // trạng thái cuối.
        let mut lease =
            Lease::rehydrate(base_record(), &expected_binding(), policy(), at(700)).unwrap();
        assert!(!lease.is_usable_at(at(700)));
        assert!(lease.observe_expiry(at(700)));
        assert_eq!(lease.state(), LeaseState::Expired);
        let record = lease.to_record();
        let revived = Lease::rehydrate(record, &expected_binding(), policy(), at(500)).unwrap();
        assert_eq!(revived.state(), LeaseState::Expired);
        assert!(!revived.is_usable_at(at(500)));
    }

    #[test]
    fn record_getters_and_from_storage_round_trip() {
        let lease = issue_ok(snapshot());
        let record = lease.to_record();
        assert_eq!(record.id(), lease_id(1));
        assert_eq!(record.session_id(), session_id());
        assert_eq!(record.space_id(), space_id());
        assert_eq!(record.account_id(), account_id());
        assert_eq!(record.device_id(), device_id());
        assert_eq!(record.issued_at(), T0);
        assert_eq!(record.expires_at(), at(300));
        assert_eq!(record.renew_after(), at(240));
        assert_eq!(record.absolute_deadline(), at(1800));
        assert_eq!(record.epoch(), Epoch::INITIAL);
        assert_eq!(record.policy_version(), PolicyVersion::new(1));
        assert_eq!(record.access_mode(), AccessMode::Free);
        assert_eq!(record.space_deadline(), None);
        assert_eq!(record.presence(), PresenceEvidence::NotRequired);
        assert_eq!(record.state(), LeaseState::Active);
        assert_eq!(record.generation(), 1);
        assert!(record.previous_lease_ids().is_empty());

        // Đường tầng lưu trữ: dựng bản ghi từ hàng CSDL rồi rehydrate.
        let stored = LeaseRecord::from_storage(
            record.id(),
            record.session_id(),
            record.space_id(),
            record.account_id(),
            record.device_id(),
            record.issued_at(),
            record.expires_at(),
            record.renew_after(),
            record.absolute_deadline(),
            record.epoch(),
            record.policy_version(),
            record.access_mode(),
            record.space_deadline(),
            record.presence(),
            record.state(),
            record.generation(),
            record.previous_lease_ids().to_vec(),
        );
        assert_eq!(rehydrate_default(stored).unwrap(), lease);
    }

    #[test]
    fn debug_redacts_lease_record_snapshot_evidence_and_errors() {
        let lease = issue_ok(LeaseAuthorizationSnapshot {
            access_mode: AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession),
            presence: owner_approved_presence(at(300)),
            ..snapshot()
        });
        let secrets = [
            account_id().to_string(),
            space_id().to_string(),
            device_id().to_string(),
            session_id().to_string(),
            lease_id(1).to_string(),
            approval_id().to_string(),
            approver_account_id().to_string(),
        ];
        let rendered = [
            format!("{lease:?}"),
            format!("{:?}", lease.to_record()),
            format!("{:?}", snapshot()),
            format!("{:?}", owner_approved_presence(at(300))),
            format!("{:?}", both_in_space_presence()),
            format!("{:?}", entry_auth_at(T0)),
            format!("{:?}", LeaseDenial::NotMember),
            format!("{:?}", LeaseIssueError::Denied(LeaseDenial::NotMember)),
            format!(
                "{:?}",
                LeaseRenewError::TooEarly {
                    renew_after: at(240)
                }
            ),
            format!("{:?}", LeaseRequestError::FenceChanged),
            format!("{:?}", LeasePolicyError::NonPositiveTtl),
            format!("{:?}", LeaseRehydrateError::InvalidRecord),
            format!("{:?}", expected_binding()),
        ];
        for text in rendered {
            for secret in &secrets {
                assert!(!text.contains(secret.as_str()), "{text} lộ {secret}");
            }
        }
        assert_eq!(format!("{lease:?}"), "Lease(..)");
    }

    // ---- Security PoC: mỗi test khẳng định hành vi an toàn kỳ vọng của
    // security review; nay chúng phải XANH trên API đã sửa, giữ nguyên ý
    // nghĩa lỗ hổng gốc.

    #[test]
    fn security_poc_too_early_renew_masks_presence_denial() {
        // Hiện diện mất ở at(100), trước cửa sổ làm mới at(240), hàng rào
        // không đổi: lần xét đã biết denial thì lease cũ phải kết thúc
        // ngay, không được sống tiếp tới hạn nhờ TooEarly.
        let mut lease = issue_ok(LeaseAuthorizationSnapshot {
            access_mode: AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession),
            presence: owner_approved_presence(at(300)),
            ..snapshot()
        });
        let mut denied = snapshot();
        denied.access_mode = AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession);
        denied.presence = PresenceEvidence::NotSatisfied;
        assert_eq!(
            lease.renew(lease_id(2), denied, policy(), at(100)),
            Err(LeaseRenewError::Denied(LeaseDenial::PresenceNotSatisfied))
        );
        assert!(!lease.is_usable_at(at(100)));
        assert_eq!(
            lease.state(),
            LeaseState::Ended(EndReason::PresenceUnavailable)
        );
        assert_eq!(lease.generation(), 2);
    }

    #[test]
    fn security_poc_duplicate_id_renew_masks_denial() {
        // Trùng định danh không được che denial thẩm quyền đã biết trong
        // cửa sổ làm mới.
        let mut lease = issue_ok(snapshot());
        let mut denied = snapshot();
        denied.membership = MembershipState::NotMember;
        assert_eq!(
            lease.renew(lease_id(1), denied, policy(), at(240)),
            Err(LeaseRenewError::Denied(LeaseDenial::NotMember))
        );
        assert!(!lease.is_usable_at(at(240)));
        assert_eq!(lease.generation(), 2);
    }

    #[test]
    fn security_poc_continuation_deadline_grants_grace_after_revoke() {
        // Lease đã thu hồi thì không còn ân hạn xem tiếp nào sau mốc thu
        // hồi/mất kết nối at(100): continuation là method trên lease, xét
        // trạng thái, không phải hàm trần timestamp.
        let mut lease = issue_ok(snapshot());
        assert!(lease.revoke(RevocationReason::Explicit));
        assert_eq!(lease.continuation_deadline(at(100), at(100)), None);
    }

    #[test]
    fn security_poc_continuation_deadline_accepts_future_disconnect() {
        // Tại at(100), mốc mất kết nối khai trong tương lai at(500) không
        // được tạo ân hạn tới at(530): method nhận cả `now` và từ chối mốc
        // mất kết nối sau `now`.
        let lease = issue_ok(snapshot());
        assert_eq!(lease.continuation_deadline(at(100), at(500)), None);
        assert_eq!(lease.continuation_deadline(at(100), at(100)), Some(at(130)));
    }

    #[test]
    fn security_poc_owner_approval_reused_across_session_and_subject() {
        // Một phê duyệt cho một phiên/chủ thể/space không được cấp lease
        // cho phiên, tài khoản, thiết bị và space khác: bằng chứng gắn chặt
        // phiên/chủ thể/space/thiết bị, dùng lại nguyên văn bị từ chối kể
        // cả khi xác thực vào phiên của chủ thể kia đạt.
        let approval = owner_approved_presence(at(300));
        let first = LeaseAuthorizationSnapshot {
            access_mode: AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession),
            presence: approval,
            ..snapshot()
        };
        assert!(issue_with(first, policy(), T0).is_ok());
        let other_space = SpaceId::from_uuid(Uuid::from_u128(21)).unwrap();
        let other_account = AccountId::from_uuid(Uuid::from_u128(22)).unwrap();
        let other_device = DeviceId::from_uuid(Uuid::from_u128(23)).unwrap();
        let other_session = SessionId::from_uuid(Uuid::from_u128(24)).unwrap();
        let other = LeaseAuthorizationSnapshot {
            space_id: other_space,
            account_id: other_account,
            device_id: other_device,
            access_mode: AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession),
            presence: approval,
            ..snapshot()
        };
        let other_entry = EntryAuthentication::Satisfied(EntryAuthenticationEvidence::new(
            other_account,
            other_device,
            other_space,
            other_session,
            T0,
            at(300),
        ));
        assert_eq!(
            Lease::issue(lease_id(2), other_session, other, other_entry, policy(), T0,),
            Err(LeaseIssueError::Denied(LeaseDenial::OwnerApprovalMismatch))
        );
    }

    #[test]
    fn security_poc_owner_approval_valid_until_extended_under_same_id() {
        // Cùng approval_id nhưng valid_until bị kéo dài và hàng rào không
        // đổi: trôi lệch cấu hình, denial + kết thúc lease cũ, hạn lease
        // mới không vượt hạn phê duyệt gốc at(200).
        let mut lease = issue_ok(LeaseAuthorizationSnapshot {
            access_mode: AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession),
            presence: owner_approved_presence(at(200)),
            ..snapshot()
        });
        let extended = LeaseAuthorizationSnapshot {
            access_mode: AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession),
            presence: owner_approved_presence(at(300)),
            ..snapshot()
        };
        assert_eq!(
            lease.renew(lease_id(2), extended, policy(), at(140)),
            Err(LeaseRenewError::Denied(LeaseDenial::ConfigurationDrift))
        );
        assert!(!lease.is_usable_at(at(140)));
    }

    #[test]
    fn security_poc_stale_record_clone_parallel_renew_replay() {
        // Hai bản dựng lại từ cùng một bản ghi không được cùng ghi thành
        // hai lease song song của cùng một phiên. Domain thuần không tự
        // nguyên tử được: cả hai lần làm mới đều xuất phát từ generation 1
        // và ghi generation 2, nên CAS bắt buộc trên (id, generation) +
        // ràng buộc một lease Active/phiên ở CSDL chỉ cho đúng một lần
        // ghi thắng — mô phỏng kho CAS đó ở đây.
        let lease = issue_ok(snapshot());
        let mut copy_a = rehydrate_default(lease.to_record()).unwrap();
        let mut copy_b = rehydrate_default(lease.to_record()).unwrap();
        let renewed_a = copy_a
            .renew(lease_id(2), snapshot(), policy(), at(240))
            .unwrap();
        let renewed_b = copy_b
            .renew(lease_id(3), snapshot(), policy(), at(240))
            .unwrap();
        assert_eq!(copy_a.generation(), 2);
        assert_eq!(copy_b.generation(), 2);
        assert_eq!(renewed_a.generation(), 2);
        assert_eq!(renewed_b.generation(), 2);

        // Kho giả lập: hàng phiên hiện tại (generation, lease Active).
        // Ghi làm mới chỉ thắng khi generation kỳ vọng khớp hàng hiện tại.
        let mut stored_generation = 1_u64;
        let mut stored_active = lease_id(1);
        let mut cas_renew = |expected_generation: u64, new_active: LeaseId| {
            if stored_generation == expected_generation {
                stored_generation += 1;
                stored_active = new_active;
                true
            } else {
                false
            }
        };
        assert!(cas_renew(1, renewed_a.id()));
        assert!(!cas_renew(1, renewed_b.id()));
        assert_eq!(stored_active, lease_id(2));
        assert_eq!(stored_generation, 2);
    }

    #[test]
    fn security_poc_rehydrate_forged_long_lease() {
        // Bản ghi giả mạo hạn 10 năm, làm mới ngay được, không được dựng
        // lại thành lease dùng được: rehydrate đối chiếu policy/now/chủ
        // thể kỳ vọng, thời lượng vượt ttl bị từ chối.
        let mut record = base_record();
        record.expires_at = at(315_360_000);
        record.renew_after = T0;
        assert_eq!(
            rehydrate_default(record),
            Err(LeaseRehydrateError::InvalidRecord)
        );
    }

    /// QA S10: `absolute_deadline` kỳ vọng/bản ghi lệch ±1 giây
    /// đều bị từ chối, khớp exact mới rehydrate được.
    #[test]
    fn qa_rehydrate_absolute_deadline_plus_minus_one_second() {
        let lease = issue_ok(snapshot());
        assert_eq!(lease.absolute_deadline(), at(1800));
        assert!(Lease::rehydrate(lease.to_record(), &expected_binding(), policy(), T0).is_ok());
        for delta in [-1_i64, 1] {
            let mut expected = expected_binding();
            expected.absolute_deadline = at(1800 + delta);
            assert_eq!(
                Lease::rehydrate(lease.to_record(), &expected, policy(), T0),
                Err(LeaseRehydrateError::InvalidRecord),
                "expected delta {delta}"
            );
            let mut record = lease.to_record();
            record.absolute_deadline = at(1800 + delta);
            assert_eq!(
                Lease::rehydrate(record, &expected_binding(), policy(), T0),
                Err(LeaseRehydrateError::InvalidRecord),
                "record delta {delta}"
            );
        }
    }

    #[test]
    fn security_poc_rehydrate_renewed_absolute_deadline_tampered() {
        // PoC Security S10: lease đã làm mới tại at(240), hạn tuyệt
        // đối thật at(1800). Sửa bản ghi thành at(240 + 1800) vẫn
        // thỏa span tính từ issued_at của lease hiện tại, nhưng kéo
        // phiên quá max_session tính từ đầu phiên: rehydrate phải
        // đối chiếu hạn tuyệt đối kỳ vọng độc lập từ hàng phiên.
        let mut lease = issue_ok(snapshot());
        let renewed = lease
            .renew(lease_id(2), snapshot(), policy(), at(240))
            .unwrap();
        assert_eq!(renewed.absolute_deadline(), at(1800));
        let mut record = renewed.to_record();
        record.absolute_deadline = at(240 + 1800);
        assert_eq!(
            Lease::rehydrate(record, &expected_binding(), policy(), at(240)),
            Err(LeaseRehydrateError::InvalidRecord)
        );
    }

    #[test]
    fn security_poc_mode_downgrade_without_fence_change() {
        // Chế độ Cùng online hạ xuống Tự do trong khi epoch/policy_version
        // không đổi là ảnh chụp không nhất quán: fail-closed, kết thúc
        // lease, không bỏ điều kiện hiện diện.
        let mut lease = issue_ok(LeaseAuthorizationSnapshot {
            access_mode: AccessMode::CoOnline(CoOnlineRequirement::BothInSpace),
            presence: both_in_space_presence(),
            ..snapshot()
        });
        assert_eq!(
            lease.renew(lease_id(2), snapshot(), policy(), at(30)),
            Err(LeaseRenewError::Denied(LeaseDenial::ConfigurationDrift))
        );
        assert!(!lease.is_usable_at(at(30)));
    }

    #[test]
    fn security_poc_epoch_rollback_early_renew() {
        // Epoch là bộ đếm tăng đơn điệu: ảnh chụp epoch cũ hơn lease
        // (rollback/replica cũ) không được mở cửa làm mới sớm hay cấp
        // lease mang epoch cũ; denial kết thúc lease.
        let mut issued_snapshot = snapshot();
        issued_snapshot.epoch = Epoch::INITIAL.next().unwrap();
        let mut lease = issue_ok(issued_snapshot);
        assert_eq!(
            lease.renew(lease_id(2), snapshot(), policy(), at(100)),
            Err(LeaseRenewError::Denied(LeaseDenial::EpochRollback))
        );
        assert!(!lease.is_usable_at(at(100)));
    }

    #[test]
    fn security_poc_lease_id_reused_in_renew_chain() {
        // Định danh lease đã dùng trong chuỗi phiên không được tái dùng
        // (A -> B -> A) làm audit/idempotency không phân biệt được. Ảnh
        // chụp đạt nên lease hiện tại giữ nguyên.
        let mut lease = issue_ok(snapshot());
        let mut renewed = lease
            .renew(lease_id(2), snapshot(), policy(), at(240))
            .unwrap();
        assert_eq!(
            renewed.renew(lease_id(1), snapshot(), policy(), at(480)),
            Err(LeaseRenewError::DuplicateLeaseId)
        );
        assert!(renewed.is_usable_at(at(480)));
        assert_eq!(renewed.generation(), 2);
    }

    #[test]
    fn security_poc_expired_lease_revives_on_clock_rollback() {
        // Lease đã bị xét hết hạn ở at(300) không được sống lại nếu đồng
        // hồ lùi về at(500): hết hạn ghi tường minh + tăng generation.
        let mut lease = issue_ok(snapshot());
        assert_eq!(
            lease.renew(lease_id(2), snapshot(), policy(), at(300)),
            Err(LeaseRenewError::Expired)
        );
        assert_eq!(lease.state(), LeaseState::Expired);
        assert_eq!(lease.generation(), 2);
        assert!(!lease.is_usable_at(at(500)));
        assert_eq!(
            lease.renew(lease_id(2), snapshot(), policy(), at(250)),
            Err(LeaseRenewError::AlreadyTerminated(LeaseState::Expired))
        );
    }

    #[test]
    fn security_poc_debug_leaks_lease_metadata() {
        // Debug của lease không được lộ định danh tài khoản/space/thiết
        // bị/phiên vào log.
        let lease = issue_ok(snapshot());
        let debug = format!("{lease:?}");
        assert!(!debug.contains(&account_id().to_string()));
        assert!(!debug.contains(&space_id().to_string()));
        assert!(!debug.contains(&device_id().to_string()));
        assert!(!debug.contains(&session_id().to_string()));
        assert_eq!(debug, "Lease(..)");
    }
    // ---- QA độc lập (qa_*): test biên bổ sung cho khoảng trống chưa phủ
    // bởi test hiện có/security_poc. Dữ liệu giả, không sửa logic.

    fn qa_approved_snapshot(
        approval: OwnerApprovalId,
        approver: AccountId,
        observed: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> LeaseAuthorizationSnapshot {
        LeaseAuthorizationSnapshot {
            access_mode: AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession),
            presence: PresenceEvidence::OwnerApproved(OwnerApprovalEvidence::new(
                approval,
                session_id(),
                space_id(),
                account_id(),
                device_id(),
                approver,
                observed,
                valid_until,
            )),
            ..snapshot()
        }
    }

    fn qa_co_snapshot(
        requirement: CoOnlineRequirement,
        counterpart_account: AccountId,
        counterpart_device: DeviceId,
        observed: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> LeaseAuthorizationSnapshot {
        let evidence = CoPresenceEvidence::new(
            account_id(),
            device_id(),
            space_id(),
            counterpart_account,
            counterpart_device,
            observed,
            valid_until,
        );
        LeaseAuthorizationSnapshot {
            access_mode: AccessMode::CoOnline(requirement),
            presence: match requirement {
                CoOnlineRequirement::BothAppsOnline => PresenceEvidence::BothAppsOnline(evidence),
                CoOnlineRequirement::BothInSpace => PresenceEvidence::BothInSpace(evidence),
                CoOnlineRequirement::OwnerApprovedSession => PresenceEvidence::NotRequired,
            },
            ..snapshot()
        }
    }

    #[test]
    fn qa_evidence_valid_until_one_second_caps_lease_and_renew_after() {
        // Biên valid_until == now + 1 (observed == now): cấp được, hạn
        // lease bị chặn đúng valid_until, renew_after kéo về issued_at.
        let co = issue_ok(qa_co_snapshot(
            CoOnlineRequirement::BothAppsOnline,
            counterpart_account_id(),
            counterpart_device_id(),
            T0,
            at(1),
        ));
        assert_eq!(co.expires_at(), at(1));
        assert_eq!(co.renew_after(), T0);
        assert!(co.is_usable_at(T0));
        assert!(!co.is_usable_at(at(1)));

        let approved = issue_ok(qa_approved_snapshot(
            approval_id(),
            approver_account_id(),
            T0,
            at(1),
        ));
        assert_eq!(approved.expires_at(), at(1));
        assert_eq!(approved.renew_after(), T0);

        // Xác thực vào phiên chỉ là cửa sổ tươi khi cấp, không chặn hạn
        // lease (các trần hạn là ttl/hạn space/hạn hiện diện/hạn tuyệt đối).
        let entry = EntryAuthentication::Satisfied(EntryAuthenticationEvidence::new(
            account_id(),
            device_id(),
            space_id(),
            session_id(),
            T0,
            at(1),
        ));
        let lease =
            Lease::issue(lease_id(1), session_id(), snapshot(), entry, policy(), T0).unwrap();
        assert_eq!(lease.expires_at(), at(300));
    }

    #[test]
    fn qa_evidence_inverted_window_is_stale_for_presence_approval_entry() {
        // Cửa sổ đảo ngược observed_at > valid_until không bao giờ thỏa,
        // dù cả hai mốc ở tương lai hay quá khứ.
        for (observed, valid) in [(at(10), at(5)), (at(-5), at(-10))] {
            assert_issue_denied(
                qa_co_snapshot(
                    CoOnlineRequirement::BothInSpace,
                    counterpart_account_id(),
                    counterpart_device_id(),
                    observed,
                    valid,
                ),
                LeaseDenial::PresenceEvidenceStale,
            );
            let entry = EntryAuthentication::Satisfied(EntryAuthenticationEvidence::new(
                account_id(),
                device_id(),
                space_id(),
                session_id(),
                observed,
                valid,
            ));
            assert_eq!(
                Lease::issue(lease_id(1), session_id(), snapshot(), entry, policy(), T0),
                Err(LeaseIssueError::EntryAuthenticationStale)
            );
        }
        // Phê duyệt: observed tương lai là stale; observed đã qua mà
        // valid_until cũng đã qua là approval expired.
        assert_issue_denied(
            qa_approved_snapshot(approval_id(), approver_account_id(), at(10), at(5)),
            LeaseDenial::PresenceEvidenceStale,
        );
        assert_issue_denied(
            qa_approved_snapshot(approval_id(), approver_account_id(), at(-5), at(-10)),
            LeaseDenial::OwnerApprovalExpired,
        );
    }

    #[test]
    fn qa_counterpart_and_approver_binding_all_fields() {
        // Biến thể BothAppsOnline (test hiện có chỉ gắn sai ở BothInSpace):
        // phía kia trùng người xem ở tài khoản hoặc thiết bị đều bị chối.
        for (counterpart_account, counterpart_device) in [
            (account_id(), counterpart_device_id()),
            (counterpart_account_id(), device_id()),
        ] {
            assert_issue_denied(
                qa_co_snapshot(
                    CoOnlineRequirement::BothAppsOnline,
                    counterpart_account,
                    counterpart_device,
                    at(-60),
                    at(1800),
                ),
                LeaseDenial::PresenceEvidenceMismatch,
            );
        }
        // Phê duyệt gắn sai space/thiết bị (test hiện có: sai phiên/tài
        // khoản, approver trùng người xem).
        let other_space = SpaceId::from_uuid(Uuid::from_u128(71)).unwrap();
        let other_device = DeviceId::from_uuid(Uuid::from_u128(72)).unwrap();
        for (space, device) in [(other_space, device_id()), (space_id(), other_device)] {
            let snap = LeaseAuthorizationSnapshot {
                access_mode: AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession),
                presence: PresenceEvidence::OwnerApproved(OwnerApprovalEvidence::new(
                    approval_id(),
                    session_id(),
                    space,
                    account_id(),
                    device,
                    approver_account_id(),
                    at(-60),
                    at(1800),
                )),
                ..snapshot()
            };
            assert_issue_denied(snap, LeaseDenial::OwnerApprovalMismatch);
        }
        // Xác thực vào phiên gắn sai thiết bị/space (hiện có: tài khoản/phiên).
        for (device, space) in [(other_device, space_id()), (device_id(), other_space)] {
            let entry = EntryAuthentication::Satisfied(EntryAuthenticationEvidence::new(
                account_id(),
                device,
                space,
                session_id(),
                T0,
                at(1800),
            ));
            assert_eq!(
                Lease::issue(lease_id(1), session_id(), snapshot(), entry, policy(), T0),
                Err(LeaseIssueError::EntryAuthenticationMismatch)
            );
        }
        // Getter của bằng chứng và valid_until() của mọi biến thể hiện diện.
        let co = CoPresenceEvidence::new(
            account_id(),
            device_id(),
            space_id(),
            counterpart_account_id(),
            counterpart_device_id(),
            at(-60),
            at(1800),
        );
        assert_eq!(co.account_id(), account_id());
        assert_eq!(co.device_id(), device_id());
        assert_eq!(co.space_id(), space_id());
        assert_eq!(co.counterpart_account_id(), counterpart_account_id());
        assert_eq!(co.counterpart_device_id(), counterpart_device_id());
        assert_eq!(co.observed_at(), at(-60));
        assert_eq!(co.valid_until(), at(1800));
        let approval = OwnerApprovalEvidence::new(
            approval_id(),
            session_id(),
            space_id(),
            account_id(),
            device_id(),
            approver_account_id(),
            at(-60),
            at(1800),
        );
        assert_eq!(approval.approval_id(), approval_id());
        assert_eq!(approval.session_id(), session_id());
        assert_eq!(approval.space_id(), space_id());
        assert_eq!(approval.account_id(), account_id());
        assert_eq!(approval.device_id(), device_id());
        assert_eq!(approval.approver_account_id(), approver_account_id());
        assert_eq!(approval.observed_at(), at(-60));
        assert_eq!(approval.valid_until(), at(1800));
        let entry = EntryAuthenticationEvidence::new(
            account_id(),
            device_id(),
            space_id(),
            session_id(),
            T0,
            at(60),
        );
        assert_eq!(entry.account_id(), account_id());
        assert_eq!(entry.device_id(), device_id());
        assert_eq!(entry.space_id(), space_id());
        assert_eq!(entry.session_id(), session_id());
        assert_eq!(entry.observed_at(), T0);
        assert_eq!(entry.valid_until(), at(60));
        assert_eq!(
            PresenceEvidence::BothAppsOnline(co).valid_until(),
            Some(at(1800))
        );
        assert_eq!(
            PresenceEvidence::BothInSpace(co).valid_until(),
            Some(at(1800))
        );
        assert_eq!(
            PresenceEvidence::OwnerApproved(approval).valid_until(),
            Some(at(1800))
        );
        assert_eq!(PresenceEvidence::NotRequired.valid_until(), None);
        assert_eq!(PresenceEvidence::NotSatisfied.valid_until(), None);
        assert_eq!(PresenceEvidence::Unknown.valid_until(), None);
    }

    #[test]
    fn qa_validation_precedence_binding_before_deadline_and_expiry() {
        // Gắn sai được báo trước hạn space/hết hạn phê duyệt: thứ tự xét
        // cố định, không lộ thêm trạng thái qua thứ tự lỗi.
        let mut snap = qa_approved_snapshot(approval_id(), account_id(), at(-60), at(-5));
        assert_issue_denied(snap, LeaseDenial::OwnerApprovalMismatch);
        snap = qa_co_snapshot(
            CoOnlineRequirement::BothInSpace,
            account_id(),
            counterpart_device_id(),
            at(-60),
            at(1800),
        );
        snap.space_deadline = Some(at(-5));
        assert_issue_denied(snap, LeaseDenial::PresenceEvidenceMismatch);
        // Xác thực vào phiên gắn sai được báo trước stale.
        let entry = EntryAuthentication::Satisfied(EntryAuthenticationEvidence::new(
            AccountId::from_uuid(Uuid::from_u128(73)).unwrap(),
            device_id(),
            space_id(),
            session_id(),
            at(10),
            at(5),
        ));
        assert_eq!(
            Lease::issue(lease_id(1), session_id(), snapshot(), entry, policy(), T0),
            Err(LeaseIssueError::EntryAuthenticationMismatch)
        );
    }

    #[test]
    fn qa_authorize_request_evidence_boundaries_terminate_or_pass() {
        let co_snapshot = qa_co_snapshot(
            CoOnlineRequirement::BothInSpace,
            counterpart_account_id(),
            counterpart_device_id(),
            at(0),
            at(60),
        );
        // Bằng chứng tươi observed == now, valid_until == now + 1: đạt,
        // lease không bị đụng (generation giữ nguyên).
        let mut lease = issue_ok(co_snapshot);
        let fresh = qa_co_snapshot(
            CoOnlineRequirement::BothInSpace,
            counterpart_account_id(),
            counterpart_device_id(),
            at(30),
            at(31),
        );
        assert_eq!(
            authorize_lease_request(&mut lease, &fresh, session_id(), at(30)),
            Ok(())
        );
        assert_eq!(lease.generation(), 1);
        // valid_until == now: stale, kết thúc lease ngay tại request.
        let stale = qa_co_snapshot(
            CoOnlineRequirement::BothInSpace,
            counterpart_account_id(),
            counterpart_device_id(),
            at(0),
            at(30),
        );
        assert_eq!(
            authorize_lease_request(&mut lease, &stale, session_id(), at(30)),
            Err(LeaseRequestError::Denied(
                LeaseDenial::PresenceEvidenceStale
            ))
        );
        assert_eq!(
            lease.state(),
            LeaseState::Ended(EndReason::PresenceUnavailable)
        );
        assert_eq!(lease.generation(), 2);

        // observed trong tương lai tại request: stale + kết thúc.
        let mut lease = issue_ok(co_snapshot);
        let future = qa_co_snapshot(
            CoOnlineRequirement::BothInSpace,
            counterpart_account_id(),
            counterpart_device_id(),
            at(31),
            at(60),
        );
        assert_eq!(
            authorize_lease_request(&mut lease, &future, session_id(), at(30)),
            Err(LeaseRequestError::Denied(
                LeaseDenial::PresenceEvidenceStale
            ))
        );
        assert!(!lease.is_usable_at(at(30)));

        // Phê duyệt hết hạn đúng now tại request: Ended(OwnerApprovalExpired).
        let approved = qa_approved_snapshot(approval_id(), approver_account_id(), at(0), at(300));
        let mut lease = issue_ok(approved);
        let expired_approval =
            qa_approved_snapshot(approval_id(), approver_account_id(), at(0), at(100));
        assert_eq!(
            authorize_lease_request(&mut lease, &expired_approval, session_id(), at(100)),
            Err(LeaseRequestError::Denied(LeaseDenial::OwnerApprovalExpired))
        );
        assert_eq!(
            lease.state(),
            LeaseState::Ended(EndReason::OwnerApprovalExpired)
        );

        // Hạn space chạm đúng now tại request: kết thúc, không chờ hết hạn lease.
        let mut lease = issue_ok(snapshot());
        let mut deadline_now = snapshot();
        deadline_now.space_deadline = Some(at(100));
        assert_eq!(
            authorize_lease_request(&mut lease, &deadline_now, session_id(), at(100)),
            Err(LeaseRequestError::Denied(LeaseDenial::SpaceDeadlineReached))
        );
        assert_eq!(
            lease.state(),
            LeaseState::Ended(EndReason::SpaceDeadlineUnavailable)
        );
    }

    #[test]
    fn qa_authorize_request_fence_combinations() {
        // Epoch tiến một mình / cả hai tiến: FenceChanged, lease nguyên trạng.
        for (epoch, version) in [
            (Epoch::INITIAL.next().unwrap(), PolicyVersion::new(1)),
            (Epoch::INITIAL.next().unwrap(), PolicyVersion::new(2)),
        ] {
            let mut lease = issue_ok(snapshot());
            let mut advanced = snapshot();
            advanced.epoch = epoch;
            advanced.policy_version = version;
            assert_eq!(
                authorize_lease_request(&mut lease, &advanced, session_id(), at(100)),
                Err(LeaseRequestError::FenceChanged)
            );
            assert_eq!(lease.state(), LeaseState::Active);
            assert_eq!(lease.generation(), 1);
            assert!(lease.is_usable_at(at(100)));
        }
        // Một hàng rào tiến, hàng rào kia lùi: rollback thắng, kết thúc lease.
        let mut issued = snapshot();
        issued.policy_version = PolicyVersion::new(2);
        let mut lease = issue_ok(issued);
        let mut mixed = snapshot();
        mixed.epoch = Epoch::INITIAL.next().unwrap();
        assert_eq!(
            authorize_lease_request(&mut lease, &mixed, session_id(), at(100)),
            Err(LeaseRequestError::Denied(
                LeaseDenial::PolicyVersionRollback
            ))
        );
        assert_eq!(
            lease.state(),
            LeaseState::Revoked(RevocationReason::AuthorizationWithdrawn)
        );
        let mut issued = snapshot();
        issued.epoch = Epoch::INITIAL.next().unwrap();
        let mut lease = issue_ok(issued);
        let mut mixed = snapshot();
        mixed.policy_version = PolicyVersion::new(2);
        assert_eq!(
            authorize_lease_request(&mut lease, &mixed, session_id(), at(100)),
            Err(LeaseRequestError::Denied(LeaseDenial::EpochRollback))
        );
        assert!(!lease.is_usable_at(at(100)));

        // Hàng rào tiến kèm đổi chế độ/hạn: request chỉ bị FenceChanged
        // (không kết thúc), làm mới sớm với cấu hình mới thì đạt.
        let mut lease = issue_ok(snapshot());
        let mut changed = qa_co_snapshot(
            CoOnlineRequirement::BothInSpace,
            counterpart_account_id(),
            counterpart_device_id(),
            at(100),
            at(160),
        );
        changed.epoch = Epoch::INITIAL.next().unwrap();
        changed.space_deadline = Some(at(5000));
        assert_eq!(
            authorize_lease_request(&mut lease, &changed, session_id(), at(100)),
            Err(LeaseRequestError::FenceChanged)
        );
        assert_eq!(lease.generation(), 1);
        let renewed = lease
            .renew(lease_id(2), changed, policy(), at(100))
            .unwrap();
        assert_eq!(
            renewed.access_mode(),
            AccessMode::CoOnline(CoOnlineRequirement::BothInSpace)
        );
        assert_eq!(renewed.space_deadline(), Some(at(5000)));

        // Hàng rào tiến nhưng ảnh chụp bị từ chối thẩm quyền: denial thắng
        // FenceChanged và kết thúc lease ngay.
        let mut lease = issue_ok(snapshot());
        let mut denied = snapshot();
        denied.policy_version = PolicyVersion::new(2);
        denied.membership = MembershipState::NotMember;
        assert_eq!(
            authorize_lease_request(&mut lease, &denied, session_id(), at(100)),
            Err(LeaseRequestError::Denied(LeaseDenial::NotMember))
        );
        assert_eq!(
            lease.state(),
            LeaseState::Revoked(RevocationReason::MembershipUnavailable)
        );
        assert_eq!(lease.generation(), 2);
    }

    #[test]
    fn qa_authorize_request_drift_variants_terminate() {
        // Hạn space thêm/bỏ/đổi khi hàng rào không đổi tại request: trôi lệch.
        for (held, fresh) in [
            (None, Some(at(5000))),
            (Some(at(5000)), None),
            (Some(at(5000)), Some(at(4000))),
        ] {
            let mut lease = issue_ok(LeaseAuthorizationSnapshot {
                space_deadline: held,
                ..snapshot()
            });
            let snap = LeaseAuthorizationSnapshot {
                space_deadline: fresh,
                ..snapshot()
            };
            assert_eq!(
                authorize_lease_request(&mut lease, &snap, session_id(), at(100)),
                Err(LeaseRequestError::Denied(LeaseDenial::ConfigurationDrift))
            );
            assert_eq!(
                lease.state(),
                LeaseState::Revoked(RevocationReason::AuthorizationWithdrawn)
            );
            assert_eq!(lease.generation(), 2);
        }
        // Phê duyệt đổi định danh/valid_until/người phê duyệt khi hàng rào
        // không đổi tại request: trôi lệch + kết thúc.
        let held = qa_approved_snapshot(approval_id(), approver_account_id(), at(0), at(300));
        let other_approval = OwnerApprovalId::from_uuid(Uuid::from_u128(74)).unwrap();
        let other_approver = AccountId::from_uuid(Uuid::from_u128(75)).unwrap();
        for fresh in [
            qa_approved_snapshot(other_approval, approver_account_id(), at(0), at(300)),
            qa_approved_snapshot(approval_id(), approver_account_id(), at(1), at(301)),
            qa_approved_snapshot(approval_id(), approver_account_id(), at(0), at(299)),
            qa_approved_snapshot(approval_id(), other_approver, at(0), at(300)),
        ] {
            let mut lease = issue_ok(held);
            assert_eq!(
                authorize_lease_request(&mut lease, &fresh, session_id(), at(100)),
                Err(LeaseRequestError::Denied(LeaseDenial::ConfigurationDrift))
            );
            assert!(!lease.is_usable_at(at(100)));
        }
        // Cùng phê duyệt, observed tươi hơn: không trôi lệch, request đạt.
        let mut lease = issue_ok(held);
        let fresh_observed =
            qa_approved_snapshot(approval_id(), approver_account_id(), at(50), at(300));
        assert_eq!(
            authorize_lease_request(&mut lease, &fresh_observed, session_id(), at(100)),
            Ok(())
        );
        assert_eq!(lease.generation(), 1);
        // Phía kia đổi thiết bị (bằng chứng tươi): không trôi lệch.
        let co = qa_co_snapshot(
            CoOnlineRequirement::BothInSpace,
            counterpart_account_id(),
            counterpart_device_id(),
            at(0),
            at(60),
        );
        let mut lease = issue_ok(co);
        let new_device = DeviceId::from_uuid(Uuid::from_u128(76)).unwrap();
        let fresh = qa_co_snapshot(
            CoOnlineRequirement::BothInSpace,
            counterpart_account_id(),
            new_device,
            at(50),
            at(110),
        );
        assert_eq!(
            authorize_lease_request(&mut lease, &fresh, session_id(), at(55)),
            Ok(())
        );
    }

    #[test]
    fn qa_renew_fence_combinations_and_rollback_precedence() {
        // Một hàng rào tiến, một lùi khi làm mới sớm: rollback thắng, kết thúc.
        let mut issued = snapshot();
        issued.policy_version = PolicyVersion::new(2);
        let mut lease = issue_ok(issued);
        let mut mixed = snapshot();
        mixed.epoch = Epoch::INITIAL.next().unwrap();
        assert_eq!(
            lease.renew(lease_id(2), mixed, policy(), at(100)),
            Err(LeaseRenewError::Denied(LeaseDenial::PolicyVersionRollback))
        );
        assert_eq!(lease.generation(), 2);
        assert!(!lease.is_usable_at(at(100)));

        let mut issued = snapshot();
        issued.epoch = Epoch::INITIAL.next().unwrap();
        let mut lease = issue_ok(issued);
        let mut mixed = snapshot();
        mixed.policy_version = PolicyVersion::new(2);
        assert_eq!(
            lease.renew(lease_id(2), mixed, policy(), at(100)),
            Err(LeaseRenewError::Denied(LeaseDenial::EpochRollback))
        );
        assert!(!lease.is_usable_at(at(100)));

        // Cả hai hàng rào tiến kèm đổi chế độ: làm mới sớm hợp lệ.
        let mut lease = issue_ok(snapshot());
        let mut changed = qa_co_snapshot(
            CoOnlineRequirement::BothAppsOnline,
            counterpart_account_id(),
            counterpart_device_id(),
            at(100),
            at(160),
        );
        changed.epoch = Epoch::INITIAL.next().unwrap();
        changed.policy_version = PolicyVersion::new(2);
        let renewed = lease
            .renew(lease_id(2), changed, policy(), at(100))
            .unwrap();
        assert_eq!(renewed.epoch(), Epoch::INITIAL.next().unwrap());
        assert_eq!(renewed.policy_version(), PolicyVersion::new(2));

        // Epoch tiến một mình kèm đổi hạn space: làm mới sớm hợp lệ.
        let mut lease = issue_ok(snapshot());
        let mut changed = snapshot();
        changed.epoch = Epoch::INITIAL.next().unwrap();
        changed.space_deadline = Some(at(5000));
        assert!(lease.renew(lease_id(2), changed, policy(), at(100)).is_ok());

        // policy_version tiến kèm phê duyệt mới: hợp lệ (đúng bất biến
        // "phê duyệt mới đi kèm tăng policy_version").
        let held = qa_approved_snapshot(approval_id(), approver_account_id(), at(0), at(300));
        let mut lease = issue_ok(held);
        let other_approval = OwnerApprovalId::from_uuid(Uuid::from_u128(77)).unwrap();
        let mut fresh =
            qa_approved_snapshot(other_approval, approver_account_id(), at(100), at(400));
        fresh.policy_version = PolicyVersion::new(2);
        let renewed = lease.renew(lease_id(2), fresh, policy(), at(100)).unwrap();
        assert_eq!(renewed.policy_version(), PolicyVersion::new(2));
    }

    #[test]
    fn qa_renew_approval_change_requires_policy_version_advance() {
        // Cùng approval_id kéo dài valid_until khi epoch tiến (hàng rào đã
        // đổi): hợp lệ theo quy tắc trôi lệch chung.
        let held = qa_approved_snapshot(approval_id(), approver_account_id(), at(0), at(200));
        let mut lease = issue_ok(held);
        let mut extended =
            qa_approved_snapshot(approval_id(), approver_account_id(), at(0), at(300));
        extended.epoch = Epoch::INITIAL.next().unwrap();
        assert!(
            lease
                .renew(lease_id(2), extended, policy(), at(140))
                .is_ok()
        );

        // Bất biến đầu module: "phê duyệt mới phải đi kèm tăng
        // policy_version". Phê duyệt mới (approval_id khác) chỉ kèm epoch
        // tiến, policy_version không đổi, phải bị coi là trôi lệch và kết
        // thúc lease cũ.
        let mut lease = issue_ok(held);
        let other_approval = OwnerApprovalId::from_uuid(Uuid::from_u128(78)).unwrap();
        let mut fresh =
            qa_approved_snapshot(other_approval, approver_account_id(), at(140), at(440));
        fresh.epoch = Epoch::INITIAL.next().unwrap();
        assert_eq!(
            lease.renew(lease_id(2), fresh, policy(), at(140)),
            Err(LeaseRenewError::Denied(LeaseDenial::ConfigurationDrift))
        );
        assert_eq!(
            lease.state(),
            LeaseState::Revoked(RevocationReason::AuthorizationWithdrawn)
        );
        assert!(!lease.is_usable_at(at(140)));
    }

    #[test]
    fn d2_new_approval_after_free_requires_policy_advance() {
        // CoOnline A -> Free (epoch 2, policy 1) -> CoOnline B
        // (epoch 3, policy 1) must not bypass the policy fence.
        let epoch2 = Epoch::INITIAL.next().unwrap();
        let epoch3 = epoch2.next().unwrap();
        let held = qa_approved_snapshot(approval_id(), approver_account_id(), at(0), at(300));
        let other_approval = OwnerApprovalId::from_uuid(Uuid::from_u128(91)).unwrap();
        let free = LeaseAuthorizationSnapshot {
            epoch: epoch2,
            ..snapshot()
        };
        let mut fresh =
            qa_approved_snapshot(other_approval, approver_account_id(), at(120), at(420));
        fresh.epoch = epoch3;
        let mut first = issue_ok(held);
        let mut middle = first.renew(lease_id(2), free, policy(), at(100)).unwrap();
        assert_eq!(middle.policy_version(), PolicyVersion::new(1));
        assert_eq!(middle.epoch(), epoch2);
        assert_eq!(middle.access_mode(), AccessMode::Free);
        assert_eq!(
            middle.renew(lease_id(3), fresh, policy(), at(120)),
            Err(LeaseRenewError::Denied(LeaseDenial::ConfigurationDrift))
        );
        assert_eq!(
            middle.state(),
            LeaseState::Revoked(RevocationReason::AuthorizationWithdrawn)
        );
        assert!(!middle.is_usable_at(at(120)));

        // Request uses the same drift check, cannot leave lease Active
        // awaiting a renewal in the invalid None -> Some transition.
        let mut first = issue_ok(held);
        let mut middle = first.renew(lease_id(2), free, policy(), at(100)).unwrap();
        assert_eq!(
            authorize_lease_request(&mut middle, &fresh, session_id(), at(120)),
            Err(LeaseRequestError::Denied(LeaseDenial::ConfigurationDrift))
        );
        assert_eq!(
            middle.state(),
            LeaseState::Revoked(RevocationReason::AuthorizationWithdrawn)
        );
        assert_eq!(middle.generation(), 3);
        assert!(!middle.is_usable_at(at(120)));

        // Control: policy_version progresses independently of epoch.
        let mut first = issue_ok(held);
        let mut middle = first.renew(lease_id(2), free, policy(), at(100)).unwrap();
        fresh.policy_version = PolicyVersion::new(2);
        assert_eq!(
            authorize_lease_request(&mut middle, &fresh, session_id(), at(120)),
            Err(LeaseRequestError::FenceChanged)
        );
        assert_eq!(middle.state(), LeaseState::Active);
        let mut last = middle.renew(lease_id(3), fresh, policy(), at(120)).unwrap();
        assert_eq!(last.policy_version(), PolicyVersion::new(2));
        assert_eq!(
            authorize_lease_request(&mut last, &fresh, session_id(), at(120)),
            Ok(())
        );
    }

    #[test]
    fn approval_change_without_policy_version_advance_drifts_on_request() {
        // Cùng quy tắc phê duyệt mới ở request: approval_id đổi + epoch
        // tiến nhưng policy_version không đổi là trôi lệch kết thúc lease,
        // không phải FenceChanged chờ làm mới.
        let held = qa_approved_snapshot(approval_id(), approver_account_id(), at(0), at(300));
        let other_approval = OwnerApprovalId::from_uuid(Uuid::from_u128(90)).unwrap();
        let mut lease = issue_ok(held);
        let mut fresh =
            qa_approved_snapshot(other_approval, approver_account_id(), at(100), at(400));
        fresh.epoch = Epoch::INITIAL.next().unwrap();
        assert_eq!(
            authorize_lease_request(&mut lease, &fresh, session_id(), at(100)),
            Err(LeaseRequestError::Denied(LeaseDenial::ConfigurationDrift))
        );
        assert_eq!(
            lease.state(),
            LeaseState::Revoked(RevocationReason::AuthorizationWithdrawn)
        );
        assert_eq!(lease.generation(), 2);
        assert!(!lease.is_usable_at(at(100)));

        // policy_version tiến kèm phê duyệt mới: request chỉ bị chặn chờ
        // làm mới, lease giữ nguyên; làm mới xong request đạt.
        let mut lease = issue_ok(held);
        let mut fresh =
            qa_approved_snapshot(other_approval, approver_account_id(), at(100), at(400));
        fresh.policy_version = PolicyVersion::new(2);
        assert_eq!(
            authorize_lease_request(&mut lease, &fresh, session_id(), at(100)),
            Err(LeaseRequestError::FenceChanged)
        );
        assert_eq!(lease.state(), LeaseState::Active);
        assert_eq!(lease.generation(), 1);
        assert!(lease.is_usable_at(at(100)));
        let mut renewed = lease.renew(lease_id(2), fresh, policy(), at(100)).unwrap();
        assert_eq!(
            authorize_lease_request(&mut renewed, &fresh, session_id(), at(100)),
            Ok(())
        );
    }

    #[test]
    fn counterpart_account_change_without_fence_change_is_drift_device_change_ok() {
        let other_counterpart_account = AccountId::from_uuid(Uuid::from_u128(88)).unwrap();
        let other_counterpart_device = DeviceId::from_uuid(Uuid::from_u128(89)).unwrap();
        let held = qa_co_snapshot(
            CoOnlineRequirement::BothAppsOnline,
            counterpart_account_id(),
            counterpart_device_id(),
            at(0),
            at(60),
        );
        let changed_account = qa_co_snapshot(
            CoOnlineRequirement::BothAppsOnline,
            other_counterpart_account,
            counterpart_device_id(),
            at(30),
            at(90),
        );

        // Đổi tài khoản phía kia, hàng rào không đổi: trôi lệch + kết thúc
        // ở cả làm mới lẫn request.
        let mut lease = issue_ok(held);
        assert_eq!(
            lease.renew(lease_id(2), changed_account, policy(), at(30)),
            Err(LeaseRenewError::Denied(LeaseDenial::ConfigurationDrift))
        );
        assert_eq!(
            lease.state(),
            LeaseState::Revoked(RevocationReason::AuthorizationWithdrawn)
        );
        assert_eq!(lease.generation(), 2);
        assert!(!lease.is_usable_at(at(30)));

        let mut lease = issue_ok(held);
        assert_eq!(
            authorize_lease_request(&mut lease, &changed_account, session_id(), at(30)),
            Err(LeaseRequestError::Denied(LeaseDenial::ConfigurationDrift))
        );
        assert_eq!(
            lease.state(),
            LeaseState::Revoked(RevocationReason::AuthorizationWithdrawn)
        );
        assert!(!lease.is_usable_at(at(30)));

        // Đổi thiết bị phía kia (cùng tài khoản), hàng rào không đổi: hợp
        // lệ ở cả request lẫn làm mới.
        let changed_device = qa_co_snapshot(
            CoOnlineRequirement::BothAppsOnline,
            counterpart_account_id(),
            other_counterpart_device,
            at(30),
            at(90),
        );
        let mut lease = issue_ok(held);
        assert_eq!(
            authorize_lease_request(&mut lease, &changed_device, session_id(), at(30)),
            Ok(())
        );
        assert_eq!(lease.state(), LeaseState::Active);
        let renewed = lease
            .renew(lease_id(2), changed_device, policy(), at(30))
            .unwrap();
        match renewed.presence() {
            PresenceEvidence::BothAppsOnline(evidence) => {
                assert_eq!(evidence.counterpart_account_id(), counterpart_account_id());
                assert_eq!(evidence.counterpart_device_id(), other_counterpart_device);
            }
            _ => panic!("renewed lease must keep co-presence evidence"),
        }

        // Đổi tài khoản phía kia kèm hàng rào tiến: hợp lệ (làm mới sớm
        // được; request chỉ bị chặn chờ làm mới, lease giữ nguyên).
        let mut lease = issue_ok(held);
        let mut advanced = changed_account;
        advanced.epoch = Epoch::INITIAL.next().unwrap();
        assert_eq!(
            authorize_lease_request(&mut lease, &advanced, session_id(), at(30)),
            Err(LeaseRequestError::FenceChanged)
        );
        assert_eq!(lease.state(), LeaseState::Active);
        assert!(lease.renew(lease_id(2), advanced, policy(), at(30)).is_ok());
    }

    #[test]
    fn qa_renew_drift_deadline_added_removed_and_approval_shortened() {
        for (held, fresh) in [(None, Some(at(5000))), (Some(at(5000)), None)] {
            let mut lease = issue_ok(LeaseAuthorizationSnapshot {
                space_deadline: held,
                ..snapshot()
            });
            let snap = LeaseAuthorizationSnapshot {
                space_deadline: fresh,
                ..snapshot()
            };
            assert_eq!(
                lease.renew(lease_id(2), snap, policy(), at(240)),
                Err(LeaseRenewError::Denied(LeaseDenial::ConfigurationDrift))
            );
            assert!(!lease.is_usable_at(at(240)));
        }
        // Cùng approval_id rút ngắn valid_until khi hàng rào không đổi
        // cũng là trôi lệch (không chỉ kéo dài như PoC hiện có).
        let held = qa_approved_snapshot(approval_id(), approver_account_id(), at(0), at(300));
        let mut lease = issue_ok(held);
        let shortened = qa_approved_snapshot(approval_id(), approver_account_id(), at(0), at(200));
        assert_eq!(
            lease.renew(lease_id(2), shortened, policy(), at(150)),
            Err(LeaseRenewError::Denied(LeaseDenial::ConfigurationDrift))
        );
        assert!(!lease.is_usable_at(at(150)));

        // Bằng chứng cùng online tươi (observed/valid_until mới) không
        // trôi lệch; valid_until mới chặn hạn lease mới.
        let co = qa_co_snapshot(
            CoOnlineRequirement::BothAppsOnline,
            counterpart_account_id(),
            counterpart_device_id(),
            at(0),
            at(60),
        );
        let mut lease = issue_ok(co);
        let fresh = qa_co_snapshot(
            CoOnlineRequirement::BothAppsOnline,
            counterpart_account_id(),
            counterpart_device_id(),
            at(30),
            at(90),
        );
        let renewed = lease.renew(lease_id(2), fresh, policy(), at(30)).unwrap();
        assert_eq!(renewed.expires_at(), at(90));
        assert_eq!(renewed.renew_after(), at(30));
    }

    #[test]
    fn qa_generation_nonterminating_errors_do_not_consume_generation() {
        let mut lease = issue_ok(snapshot());
        // Lệch chủ thể, đồng hồ lùi, quá sớm, trùng định danh: không ghi
        // gì, generation/lineage nguyên vẹn, lease vẫn dùng/làm mới được.
        let mut other = snapshot();
        other.account_id = AccountId::from_uuid(Uuid::from_u128(81)).unwrap();
        assert_eq!(
            lease.renew(lease_id(2), other, policy(), at(240)),
            Err(LeaseRenewError::SubjectMismatch)
        );
        assert_eq!(
            lease.renew(lease_id(2), snapshot(), policy(), at(-1)),
            Err(LeaseRenewError::NotYetValid)
        );
        assert_eq!(
            lease.renew(lease_id(2), snapshot(), policy(), at(239)),
            Err(LeaseRenewError::TooEarly {
                renew_after: at(240)
            })
        );
        assert_eq!(
            lease.renew(lease_id(1), snapshot(), policy(), at(240)),
            Err(LeaseRenewError::DuplicateLeaseId)
        );
        assert_eq!(lease.state(), LeaseState::Active);
        assert_eq!(lease.generation(), 1);
        assert!(lease.previous_lease_ids().is_empty());
        assert!(lease.is_usable_at(at(240)));

        let mut renewed = lease
            .renew(lease_id(2), snapshot(), policy(), at(240))
            .unwrap();
        assert_eq!(renewed.generation(), 2);
        // Denial kết thúc tăng đúng một; lần làm mới sau đó không tăng nữa.
        let mut denied = snapshot();
        denied.account = AccountState::Inactive;
        assert_eq!(
            renewed.renew(lease_id(3), denied, policy(), at(480)),
            Err(LeaseRenewError::Denied(LeaseDenial::AccountNotActive))
        );
        assert_eq!(renewed.generation(), 3);
        assert_eq!(
            renewed.renew(lease_id(3), snapshot(), policy(), at(480)),
            Err(LeaseRenewError::AlreadyTerminated(LeaseState::Revoked(
                RevocationReason::AccountUnavailable
            )))
        );
        assert_eq!(renewed.generation(), 3);
    }

    #[test]
    fn qa_generation_exhausted_and_saturating_transition() {
        // generation == u64::MAX không dựng được qua rehydrate (lineage
        // hữu hạn), nhưng transition bão hòa và GenerationExhausted vẫn
        // phải đúng nếu bản ghi chạm trần: đặt trực tiếp trong module.
        let mut lease = issue_ok(snapshot());
        lease.generation = u64::MAX;
        // Quá sớm và trùng định danh được xét trước cạn generation.
        assert_eq!(
            lease.renew(lease_id(2), snapshot(), policy(), at(100)),
            Err(LeaseRenewError::TooEarly {
                renew_after: at(240)
            })
        );
        assert_eq!(
            lease.renew(lease_id(1), snapshot(), policy(), at(240)),
            Err(LeaseRenewError::DuplicateLeaseId)
        );
        assert_eq!(
            lease.renew(lease_id(2), snapshot(), policy(), at(240)),
            Err(LeaseRenewError::GenerationExhausted)
        );
        assert_eq!(lease.state(), LeaseState::Active);
        assert_eq!(lease.generation(), u64::MAX);
        assert!(lease.is_usable_at(at(240)));
        // Thu hồi vẫn ghi được, generation bão hòa không tràn/quay vòng.
        assert!(lease.revoke(RevocationReason::Explicit));
        assert_eq!(lease.generation(), u64::MAX);
        assert!(!lease.revoke(RevocationReason::Explicit));
        assert_eq!(lease.generation(), u64::MAX);

        // Denial khi làm mới ở trần generation cũng kết thúc được.
        let mut lease = issue_ok(snapshot());
        lease.generation = u64::MAX;
        let mut denied = snapshot();
        denied.membership = MembershipState::NotMember;
        assert_eq!(
            lease.renew(lease_id(2), denied, policy(), at(240)),
            Err(LeaseRenewError::Denied(LeaseDenial::NotMember))
        );
        assert_eq!(
            lease.state(),
            LeaseState::Revoked(RevocationReason::MembershipUnavailable)
        );
        assert_eq!(lease.generation(), u64::MAX);
    }

    #[test]
    fn qa_generation_long_chain_lineage_and_idempotent_terminal_ops() {
        let mut lease = issue_ok(snapshot());
        let mut now = 240;
        for n in 2..=5_u128 {
            let renewed = lease
                .renew(lease_id(n), snapshot(), policy(), at(now))
                .unwrap();
            assert_eq!(lease.state(), LeaseState::Superseded);
            assert_eq!(lease.generation(), n as u64);
            // Thao tác cuối trên lease đã bị thay: idempotent, không tăng.
            assert!(!lease.revoke(RevocationReason::Explicit));
            assert!(!lease.end());
            assert!(!lease.observe_expiry(at(now + 10_000)));
            assert_eq!(lease.state(), LeaseState::Superseded);
            assert_eq!(lease.generation(), n as u64);
            lease = renewed;
            now += 240;
        }
        assert_eq!(lease.generation(), 5);
        assert_eq!(
            lease.previous_lease_ids(),
            &[lease_id(1), lease_id(2), lease_id(3), lease_id(4)]
        );
        // Mọi định danh tiền nhiệm đều cấm tái dùng, lease giữ nguyên.
        for n in 1..=5_u128 {
            assert_eq!(
                lease.renew(lease_id(n), snapshot(), policy(), at(now)),
                Err(LeaseRenewError::DuplicateLeaseId)
            );
        }
        assert_eq!(lease.generation(), 5);
        assert!(lease.is_usable_at(at(now)));

        // observe_expiry/end lặp lại không tăng generation.
        let mut expired = issue_ok(snapshot());
        assert!(expired.observe_expiry(at(300)));
        assert!(!expired.observe_expiry(at(300)));
        assert!(!expired.end());
        assert!(!expired.revoke(RevocationReason::Explicit));
        assert_eq!(expired.state(), LeaseState::Expired);
        assert_eq!(expired.generation(), 2);
        let mut ended = issue_ok(snapshot());
        assert!(ended.end());
        assert!(!ended.end());
        assert!(!ended.observe_expiry(at(300)));
        assert_eq!(ended.generation(), 2);
    }

    #[test]
    fn qa_absolute_deadline_boundaries_across_operations() {
        let tight = LeasePolicy::new(300, 60, 300).unwrap();
        // Giây cuối trước hạn tuyệt đối: request đạt; đúng hạn tuyệt đối
        // (== expires_at) request ghi Expired.
        let mut lease = issue_with(snapshot(), tight, T0).unwrap();
        assert_eq!(lease.absolute_deadline(), at(300));
        assert_eq!(
            authorize_lease_request(&mut lease, &snapshot(), session_id(), at(299)),
            Ok(())
        );
        assert_eq!(lease.continuation_deadline(at(299), at(299)), Some(at(300)));
        assert_eq!(
            authorize_lease_request(&mut lease, &snapshot(), session_id(), at(300)),
            Err(LeaseRequestError::Expired)
        );
        assert_eq!(lease.state(), LeaseState::Expired);
        assert_eq!(lease.generation(), 2);

        // Làm mới ở giây cuối trước hạn tuyệt đối: hạn mới chạm trần,
        // renew_after kéo về đúng now.
        let mut lease =
            issue_with(snapshot(), LeasePolicy::new(300, 299, 450).unwrap(), T0).unwrap();
        let mut renewed = lease
            .renew(lease_id(2), snapshot(), policy(), at(250))
            .unwrap();
        assert_eq!(renewed.expires_at(), at(450));
        let renewed2 = renewed
            .renew(lease_id(3), snapshot(), policy(), at(449))
            .unwrap();
        assert_eq!(renewed2.expires_at(), at(450));
        assert_eq!(renewed2.renew_after(), at(449));

        // Tại/sau hạn tuyệt đối, SessionDeadlineReached thắng cả denial
        // thẩm quyền trong ảnh chụp (phiên đã dừng cứng).
        let mut lease = issue_with(snapshot(), tight, T0).unwrap();
        let mut denied = snapshot();
        denied.membership = MembershipState::NotMember;
        assert_eq!(
            lease.renew(lease_id(2), denied, policy(), at(301)),
            Err(LeaseRenewError::Denied(LeaseDenial::SessionDeadlineReached))
        );
        assert_eq!(
            lease.state(),
            LeaseState::Ended(EndReason::SessionDeadlineReached)
        );

        // Lệch chủ thể tại hạn tuyệt đối: không đụng lease cũ.
        let mut lease = issue_with(snapshot(), tight, T0).unwrap();
        let mut other = snapshot();
        other.device_id = DeviceId::from_uuid(Uuid::from_u128(82)).unwrap();
        assert_eq!(
            lease.renew(lease_id(2), other, policy(), at(300)),
            Err(LeaseRenewError::SubjectMismatch)
        );
        assert_eq!(lease.state(), LeaseState::Active);
        assert_eq!(lease.generation(), 1);

        // Đã ở trạng thái cuối trước hạn tuyệt đối: AlreadyTerminated
        // thắng, trạng thái cuối đầu tiên giữ nguyên.
        let mut lease = issue_with(snapshot(), tight, T0).unwrap();
        assert!(lease.end());
        assert_eq!(
            lease.renew(lease_id(2), snapshot(), policy(), at(300)),
            Err(LeaseRenewError::AlreadyTerminated(LeaseState::Ended(
                EndReason::SessionEnded
            )))
        );
        assert_eq!(lease.generation(), 2);
    }

    #[test]
    fn qa_renew_policy_change_ttl_renew_before_and_max() {
        // Cửa sổ làm mới thuộc lease cũ: chính sách mới có renew_before
        // lớn không mở cửa sổ sớm khi hàng rào không đổi.
        let mut lease = issue_ok(snapshot());
        let eager = LeasePolicy::new(300, 299, 1800).unwrap();
        assert_eq!(
            lease.renew(lease_id(2), snapshot(), eager, at(100)),
            Err(LeaseRenewError::TooEarly {
                renew_after: at(240)
            })
        );
        assert_eq!(lease.generation(), 1);

        // Trong cửa sổ, ttl/renew_before mới áp cho lease mới; hạn tuyệt
        // đối của phiên không đổi dù max_session mới ngắn hơn phần còn lại
        // (max_session chỉ chốt lúc cấp phiên mới).
        let short = LeasePolicy::new(60, 59, 60).unwrap();
        let renewed = lease
            .renew(lease_id(2), snapshot(), short, at(240))
            .unwrap();
        assert_eq!(renewed.expires_at(), at(300));
        assert_eq!(renewed.renew_after(), at(241));
        assert_eq!(renewed.absolute_deadline(), at(1800));

        // Chính sách nới max khi làm mới cũng không kéo dài hạn tuyệt
        // đối đã chốt lúc cấp (ttl trần CTO nên hạn mới chạm trần
        // tuyệt đối 500 trước ttl 250 + 300).
        let mut lease =
            issue_with(snapshot(), LeasePolicy::new(300, 299, 500).unwrap(), T0).unwrap();
        let loose = LeasePolicy::new(300, 60, 3_600).unwrap();
        let renewed = lease
            .renew(lease_id(2), snapshot(), loose, at(250))
            .unwrap();
        assert_eq!(renewed.expires_at(), at(500));
        assert_eq!(renewed.absolute_deadline(), at(500));

        // Nhưng bản ghi cũ dựng lại dưới chính sách max_session đã siết
        // ngắn hơn khoảng issued->absolute thì fail-closed ngay ở
        // rehydrate, trước khi tới renew.
        let tightened = LeasePolicy::new(300, 60, 300).unwrap();
        assert_eq!(
            Lease::rehydrate(base_record(), &expected_binding(), tightened, T0),
            Err(LeaseRehydrateError::InvalidRecord)
        );
    }

    #[test]
    fn qa_continuation_grace_elapsed_boundaries_and_overflow() {
        assert_eq!(CONTINUATION_GRACE_SECS, 30);
        let lease = issue_ok(snapshot());
        // Ân hạn tính từ mốc mất kết nối: còn 1 giây, vừa chạm, đã qua
        // (hạn trả về có thể <= now, tầng gọi so sánh với now).
        assert_eq!(lease.continuation_deadline(at(129), at(100)), Some(at(130)));
        assert_eq!(lease.continuation_deadline(at(130), at(100)), Some(at(130)));
        assert_eq!(lease.continuation_deadline(at(131), at(100)), Some(at(130)));
        // Mất kết nối ở giây cuối của lease; now trước lúc cấp: không ân hạn.
        assert_eq!(lease.continuation_deadline(at(299), at(299)), Some(at(300)));
        assert_eq!(lease.continuation_deadline(at(-1), at(-1)), None);
        assert_eq!(lease.continuation_deadline(T0, at(-1)), None);

        // disconnected + 30 tràn miền thời gian: trần hạn lease thắng.
        let issued = UnixSeconds::new(i64::MAX - 300);
        let lease = issue_with(snapshot(), LeasePolicy::new(300, 0, 300).unwrap(), issued).unwrap();
        assert_eq!(lease.expires_at(), UnixSeconds::new(i64::MAX));
        let near_max = UnixSeconds::new(i64::MAX - 10);
        assert_eq!(
            lease.continuation_deadline(near_max, near_max),
            Some(UnixSeconds::new(i64::MAX))
        );
        let earlier = UnixSeconds::new(i64::MAX - 40);
        assert_eq!(
            lease.continuation_deadline(near_max, earlier),
            Some(UnixSeconds::new(i64::MAX - 10))
        );
    }

    #[test]
    fn qa_rehydrate_generation_lineage_matrix() {
        // Active: generation == lineage + 1; trạng thái cuối: + 2.
        for (state, lineage, generation, ok) in [
            (LeaseState::Active, vec![], 1, true),
            (LeaseState::Active, vec![], 2, false),
            (LeaseState::Active, vec![lease_id(9)], 1, false),
            (LeaseState::Active, vec![lease_id(9)], 2, true),
            (LeaseState::Active, vec![lease_id(9), lease_id(10)], 3, true),
            (LeaseState::Superseded, vec![], 1, false),
            (LeaseState::Superseded, vec![], 2, true),
            (LeaseState::Superseded, vec![lease_id(9)], 3, true),
            (LeaseState::Expired, vec![lease_id(9)], 2, false),
            (
                LeaseState::Revoked(RevocationReason::Explicit),
                vec![lease_id(9), lease_id(10)],
                4,
                true,
            ),
            (
                LeaseState::Ended(EndReason::SessionEnded),
                vec![lease_id(9)],
                4,
                false,
            ),
        ] {
            let mut record = base_record();
            record.state = state;
            record.previous_lease_ids = lineage.clone();
            record.generation = generation;
            let result = rehydrate_default(record);
            assert_eq!(
                result.is_ok(),
                ok,
                "{state:?} lineage={lineage:?} gen={generation}"
            );
            if ok {
                let lease = result.unwrap();
                assert_eq!(lease.previous_lease_ids(), lineage.as_slice());
                assert_eq!(lease.generation(), generation);
            }
        }
        // Lineage trùng không kề nhau, hoặc chứa chính mình ở cuối: từ chối.
        for lineage in [
            vec![lease_id(9), lease_id(10), lease_id(9)],
            vec![lease_id(9), lease_id(1)],
        ] {
            let mut record = base_record();
            record.generation = lineage.len() as u64 + 1;
            record.previous_lease_ids = lineage;
            assert_eq!(
                rehydrate_default(record),
                Err(LeaseRehydrateError::InvalidRecord)
            );
        }
        // Bản ghi lease đã làm mới vòng qua rehydrate giữ lineage/generation.
        let mut lease = issue_ok(snapshot());
        let renewed = lease
            .renew(lease_id(2), snapshot(), policy(), at(240))
            .unwrap();
        let restored =
            Lease::rehydrate(renewed.to_record(), &expected_binding(), policy(), at(240)).unwrap();
        assert_eq!(restored, renewed);
    }

    #[test]
    fn qa_rehydrate_fence_policy_and_time_boundaries() {
        // policy_version của bản ghi lớn hơn kỳ vọng: từ chối (epoch đã có
        // test); kỳ vọng tiến một hàng rào: chấp nhận.
        let mut future = base_record();
        future.policy_version = PolicyVersion::new(2);
        assert_eq!(
            rehydrate_default(future),
            Err(LeaseRehydrateError::InvalidRecord)
        );
        let mut expected = expected_binding();
        expected.policy_version = PolicyVersion::new(2);
        assert!(Lease::rehydrate(base_record(), &expected, policy(), T0).is_ok());
        let mut expected = expected_binding();
        expected.epoch = Epoch::INITIAL.next().unwrap();
        assert!(Lease::rehydrate(base_record(), &expected, policy(), T0).is_ok());

        // now đúng issued/expires/sau hạn tuyệt đối: dựng lại được, chỉ
        // không dùng được ngoài [issued, expires).
        for now in [T0, at(300), at(1800), at(1801)] {
            let lease =
                Lease::rehydrate(base_record(), &expected_binding(), policy(), now).unwrap();
            assert_eq!(lease.is_usable_at(now), now == T0, "now={now:?}");
        }

        // Biên đúng bằng: duration == ttl, span == max, absolute == expires.
        let tight = LeasePolicy::new(300, 60, 300).unwrap();
        let lease = issue_with(snapshot(), tight, T0).unwrap();
        let mut expected = expected_binding();
        expected.absolute_deadline = at(300);
        assert_eq!(
            Lease::rehydrate(lease.to_record(), &expected, tight, T0).unwrap(),
            lease
        );
        // renew_after bị kéo về issued khi hạn bị chặn ngắn: đúng công
        // thức thì đạt, lệch một giây thì từ chối.
        let mut record = base_record();
        record.expires_at = at(30);
        record.renew_after = T0;
        assert!(rehydrate_default(record).is_ok());
        let mut record = base_record();
        record.expires_at = at(30);
        record.renew_after = at(1);
        assert_eq!(
            rehydrate_default(record),
            Err(LeaseRehydrateError::InvalidRecord)
        );

        // Chính sách đổi khi dựng lại: ttl ngắn hơn duration, renew_before
        // lệch công thức (cả hai phía), max ngắn hơn span đều fail-closed;
        // ttl/max nới hơn mà renew_before giữ nguyên thì đạt.
        for changed in [
            LeasePolicy::new(299, 60, 1800).unwrap(),
            LeasePolicy::new(300, 59, 1800).unwrap(),
            LeasePolicy::new(300, 61, 1800).unwrap(),
            LeasePolicy::new(300, 60, 1799).unwrap(),
        ] {
            assert_eq!(
                Lease::rehydrate(base_record(), &expected_binding(), changed, T0),
                Err(LeaseRehydrateError::InvalidRecord),
                "{changed:?}"
            );
        }
        let looser = LeasePolicy::new(300, 60, 1801).unwrap();
        assert!(Lease::rehydrate(base_record(), &expected_binding(), looser, T0).is_ok());
    }

    #[test]
    fn qa_rehydrate_evidence_binding_matrix() {
        // Phê duyệt trong bản ghi: biên observed == issued,
        // valid_until == expires đạt; gắn sai mọi trường đều từ chối.
        let approved_record = |evidence: OwnerApprovalEvidence| {
            let mut record = base_record();
            record.access_mode = AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession);
            record.presence = PresenceEvidence::OwnerApproved(evidence);
            record
        };
        let evidence = |session: SessionId,
                        space: SpaceId,
                        device: DeviceId,
                        approver: AccountId,
                        observed: UnixSeconds,
                        valid: UnixSeconds| {
            OwnerApprovalEvidence::new(
                approval_id(),
                session,
                space,
                account_id(),
                device,
                approver,
                observed,
                valid,
            )
        };
        assert!(
            rehydrate_default(approved_record(evidence(
                session_id(),
                space_id(),
                device_id(),
                approver_account_id(),
                T0,
                at(300),
            )))
            .is_ok()
        );
        let other_session = SessionId::from_uuid(Uuid::from_u128(83)).unwrap();
        let other_space = SpaceId::from_uuid(Uuid::from_u128(84)).unwrap();
        let other_device = DeviceId::from_uuid(Uuid::from_u128(85)).unwrap();
        for ev in [
            evidence(
                other_session,
                space_id(),
                device_id(),
                approver_account_id(),
                at(-60),
                at(1800),
            ),
            evidence(
                session_id(),
                other_space,
                device_id(),
                approver_account_id(),
                at(-60),
                at(1800),
            ),
            evidence(
                session_id(),
                space_id(),
                other_device,
                approver_account_id(),
                at(-60),
                at(1800),
            ),
            evidence(
                session_id(),
                space_id(),
                device_id(),
                account_id(),
                at(-60),
                at(1800),
            ),
            evidence(
                session_id(),
                space_id(),
                device_id(),
                approver_account_id(),
                at(1),
                at(1800),
            ),
            evidence(
                session_id(),
                space_id(),
                device_id(),
                approver_account_id(),
                at(-60),
                at(299),
            ),
        ] {
            assert_eq!(
                rehydrate_default(approved_record(ev)),
                Err(LeaseRehydrateError::InvalidRecord)
            );
        }

        // Cùng online trong bản ghi: phía kia trùng người xem (tài khoản
        // hoặc thiết bị), gắn sai thiết bị/space đều từ chối.
        let co_record = |evidence: CoPresenceEvidence| {
            let mut record = base_record();
            record.access_mode = AccessMode::CoOnline(CoOnlineRequirement::BothAppsOnline);
            // Cửa sổ đồng hiện diện tối đa 60 giây: hạn lease trong bản
            // ghi co lại đúng valid_until của bằng chứng.
            record.expires_at = at(60);
            record.renew_after = T0;
            record.presence = PresenceEvidence::BothAppsOnline(evidence);
            record
        };
        let co_evidence = |device: DeviceId,
                           space: SpaceId,
                           counterpart_account: AccountId,
                           counterpart_device: DeviceId| {
            CoPresenceEvidence::new(
                account_id(),
                device,
                space,
                counterpart_account,
                counterpart_device,
                T0,
                at(60),
            )
        };
        assert!(
            rehydrate_default(co_record(co_evidence(
                device_id(),
                space_id(),
                counterpart_account_id(),
                counterpart_device_id(),
            )))
            .is_ok()
        );
        for ev in [
            co_evidence(
                device_id(),
                space_id(),
                account_id(),
                counterpart_device_id(),
            ),
            co_evidence(
                device_id(),
                space_id(),
                counterpart_account_id(),
                device_id(),
            ),
            co_evidence(
                other_device,
                space_id(),
                counterpart_account_id(),
                counterpart_device_id(),
            ),
            co_evidence(
                device_id(),
                other_space,
                counterpart_account_id(),
                counterpart_device_id(),
            ),
        ] {
            assert_eq!(
                rehydrate_default(co_record(ev)),
                Err(LeaseRehydrateError::InvalidRecord)
            );
        }

        // Hạn space đúng bằng hạn lease ở chế độ giới hạn thời gian: đạt.
        let mut record = base_record();
        record.access_mode = AccessMode::TimeLimited;
        record.space_deadline = Some(at(300));
        assert!(rehydrate_default(record).is_ok());
    }

    #[test]
    fn qa_clock_rollback_precedence_and_no_revive() {
        // Trước issued_at: trạng thái lưu trữ Active nhưng không dùng
        // được, không ân hạn, observe_expiry không chuyển trạng thái.
        let mut lease = issue_ok(snapshot());
        assert_eq!(lease.state_at(at(-1)), LeaseState::Active);
        assert!(!lease.is_usable_at(at(-1)));
        assert!(!lease.observe_expiry(at(-1)));
        assert_eq!(lease.generation(), 1);
        // Denial trong ảnh chụp không thắng NotYetValid: lease không bị đụng.
        let mut denied = snapshot();
        denied.membership = MembershipState::NotMember;
        denied.policy_version = PolicyVersion::new(2);
        assert_eq!(
            authorize_lease_request(&mut lease, &denied, session_id(), at(-1)),
            Err(LeaseRequestError::NotYetValid)
        );
        assert_eq!(
            lease.renew(lease_id(2), denied, policy(), at(-1)),
            Err(LeaseRenewError::NotYetValid)
        );
        assert_eq!(lease.state(), LeaseState::Active);
        assert_eq!(lease.generation(), 1);

        // Đã ghi Expired rồi đồng hồ lùi: request/làm mới đều
        // AlreadyTerminated, không hồi sinh, generation không tăng.
        let mut lease = issue_ok(snapshot());
        assert!(lease.observe_expiry(at(300)));
        assert_eq!(
            authorize_lease_request(&mut lease, &snapshot(), session_id(), at(500)),
            Err(LeaseRequestError::AlreadyTerminated(LeaseState::Expired))
        );
        assert_eq!(lease.generation(), 2);
        assert!(!lease.is_usable_at(at(500)));

        // Lệch chủ thể/phiên được xét trước trạng thái cuối: ảnh chụp của
        // chủ thể khác không lộ/đụng trạng thái lease này.
        let mut lease = issue_ok(snapshot());
        assert!(lease.revoke(RevocationReason::Explicit));
        let mut other = snapshot();
        other.account_id = AccountId::from_uuid(Uuid::from_u128(86)).unwrap();
        assert_eq!(
            lease.renew(lease_id(2), other, policy(), at(100)),
            Err(LeaseRenewError::SubjectMismatch)
        );
        let other_session = SessionId::from_uuid(Uuid::from_u128(87)).unwrap();
        assert_eq!(
            authorize_lease_request(&mut lease, &snapshot(), other_session, at(100)),
            Err(LeaseRequestError::SessionMismatch)
        );
        assert_eq!(
            lease.state(),
            LeaseState::Revoked(RevocationReason::Explicit)
        );
        assert_eq!(lease.generation(), 2);

        // Bản ghi trạng thái cuối với now trước issued vẫn bị từ chối.
        let mut record = base_record();
        record.state = LeaseState::Expired;
        record.generation = 2;
        assert_eq!(
            Lease::rehydrate(record, &expected_binding(), policy(), at(-1)),
            Err(LeaseRehydrateError::InvalidRecord)
        );
    }

    #[test]
    fn qa_renew_order_precedence_combos() {
        // Đã quá hạn + ảnh chụp bị từ chối: Expired thắng, trạng thái ghi
        // là Expired chứ không phải thu hồi theo denial.
        let mut lease = issue_ok(snapshot());
        let mut denied = snapshot();
        denied.membership = MembershipState::NotMember;
        assert_eq!(
            lease.renew(lease_id(2), denied, policy(), at(300)),
            Err(LeaseRenewError::Expired)
        );
        assert_eq!(lease.state(), LeaseState::Expired);
        assert_eq!(lease.generation(), 2);

        // Quá sớm + trùng định danh với ảnh chụp đạt: TooEarly thắng,
        // lease giữ nguyên.
        let mut lease = issue_ok(snapshot());
        assert_eq!(
            lease.renew(lease_id(1), snapshot(), policy(), at(100)),
            Err(LeaseRenewError::TooEarly {
                renew_after: at(240)
            })
        );
        assert_eq!(lease.state(), LeaseState::Active);
        assert_eq!(lease.generation(), 1);

        // Request đã quá hạn + hàng rào tiến: Expired thắng FenceChanged.
        let mut lease = issue_ok(snapshot());
        let mut advanced = snapshot();
        advanced.policy_version = PolicyVersion::new(2);
        assert_eq!(
            authorize_lease_request(&mut lease, &advanced, session_id(), at(300)),
            Err(LeaseRequestError::Expired)
        );
        assert_eq!(lease.state(), LeaseState::Expired);
    }

    #[test]
    fn qa_minimal_policy_and_policy_version_zero() {
        // Chính sách tối thiểu ttl = max_session = 1, renew_before = 0.
        let minimal = LeasePolicy::new(1, 0, 1).unwrap();
        let mut lease = issue_with(snapshot(), minimal, T0).unwrap();
        assert_eq!(lease.expires_at(), at(1));
        assert_eq!(lease.renew_after(), at(1));
        assert_eq!(lease.absolute_deadline(), at(1));
        assert_eq!(
            authorize_lease_request(&mut lease, &snapshot(), session_id(), T0),
            Ok(())
        );
        assert_eq!(lease.continuation_deadline(T0, T0), Some(at(1)));
        assert_eq!(
            lease.renew(lease_id(2), snapshot(), minimal, T0),
            Err(LeaseRenewError::TooEarly { renew_after: at(1) })
        );
        // Hàng rào tiến mở làm mới ngay tại issued, hạn vẫn chạm trần tuyệt đối.
        let mut advanced = snapshot();
        advanced.policy_version = PolicyVersion::new(2);
        let mut renewed = lease.renew(lease_id(2), advanced, minimal, T0).unwrap();
        assert_eq!(renewed.expires_at(), at(1));
        assert_eq!(renewed.absolute_deadline(), at(1));
        assert_eq!(
            renewed.renew(lease_id(3), advanced, minimal, at(1)),
            Err(LeaseRenewError::Denied(LeaseDenial::SessionDeadlineReached))
        );

        // policy_version 0 là giá trị hợp lệ của bộ đếm, không bị coi là thiếu.
        let mut zero_version = snapshot();
        zero_version.policy_version = PolicyVersion::new(0);
        let mut lease = issue_ok(zero_version);
        assert_eq!(lease.policy_version().get(), 0);
        let mut expected = expected_binding();
        expected.policy_version = PolicyVersion::new(0);
        assert_eq!(
            Lease::rehydrate(lease.to_record(), &expected, policy(), T0).unwrap(),
            lease
        );
        assert_eq!(
            authorize_lease_request(&mut lease, &zero_version, session_id(), at(100)),
            Ok(())
        );
        assert!(
            lease
                .renew(lease_id(2), zero_version, policy(), at(240))
                .is_ok()
        );
    }

    #[test]
    fn qa_public_code_exhaustive_all_variants() {
        let denials = [
            LeaseDenial::AccountNotActive,
            LeaseDenial::AccountStateUnknown,
            LeaseDenial::NotMember,
            LeaseDenial::MembershipStateUnknown,
            LeaseDenial::DeviceRevoked,
            LeaseDenial::DeviceStateUnknown,
            LeaseDenial::StatusUnavailable,
            LeaseDenial::ViewNotAuthorized,
            LeaseDenial::PresenceNotSatisfied,
            LeaseDenial::PresenceUnknown,
            LeaseDenial::PresenceModeMismatch,
            LeaseDenial::PresenceEvidenceMismatch,
            LeaseDenial::PresenceEvidenceStale,
            LeaseDenial::OwnerApprovalMismatch,
            LeaseDenial::MissingSpaceDeadline,
            LeaseDenial::SpaceDeadlineReached,
            LeaseDenial::OwnerApprovalExpired,
            LeaseDenial::SessionDeadlineReached,
            LeaseDenial::ConfigurationDrift,
            LeaseDenial::EpochRollback,
            LeaseDenial::PolicyVersionRollback,
            LeaseDenial::TimestampOutOfRange,
        ];
        for denial in denials {
            assert_eq!(denial.public_code(), "lease.not_available");
            assert_eq!(
                LeaseIssueError::Denied(denial).public_code(),
                "lease.not_available"
            );
            assert_eq!(
                LeaseRenewError::Denied(denial).public_code(),
                "lease.not_available"
            );
            assert_eq!(
                LeaseRequestError::Denied(denial).public_code(),
                "lease.not_available"
            );
        }
        for error in [
            LeasePolicyError::NonPositiveTtl,
            LeasePolicyError::NegativeRenewBefore,
            LeasePolicyError::RenewBeforeNotLessThanTtl,
            LeasePolicyError::NonPositiveMaxSession,
            LeasePolicyError::MaxSessionLessThanTtl,
        ] {
            assert_eq!(error.public_code(), "lease.not_available");
        }
        // Mọi biến thể còn lại, gồm payload trạng thái cuối khác nhau.
        for state in [
            LeaseState::Superseded,
            LeaseState::Revoked(RevocationReason::Explicit),
            LeaseState::Ended(EndReason::SessionEnded),
            LeaseState::Expired,
        ] {
            assert_eq!(
                LeaseRenewError::AlreadyTerminated(state).public_code(),
                "lease.not_available"
            );
            assert_eq!(
                LeaseRequestError::AlreadyTerminated(state).public_code(),
                "lease.not_available"
            );
        }
        assert_eq!(
            LeaseRenewError::GenerationExhausted.public_code(),
            "lease.not_available"
        );
        assert_eq!(
            LeaseRequestError::SessionMismatch.public_code(),
            "lease.not_available"
        );
        assert_eq!(
            LeaseRehydrateError::InvalidRecord.public_code(),
            "lease.not_available"
        );
    }

    #[test]
    fn qa_debug_redaction_exact_for_all_types() {
        let co = CoPresenceEvidence::new(
            account_id(),
            device_id(),
            space_id(),
            counterpart_account_id(),
            counterpart_device_id(),
            at(-60),
            at(1800),
        );
        let approval = OwnerApprovalEvidence::new(
            approval_id(),
            session_id(),
            space_id(),
            account_id(),
            device_id(),
            approver_account_id(),
            at(-60),
            at(1800),
        );
        let entry = EntryAuthenticationEvidence::new(
            account_id(),
            device_id(),
            space_id(),
            session_id(),
            T0,
            at(60),
        );
        let lease = issue_ok(snapshot());
        // Debug che toàn bộ, đúng một dạng duy nhất cho mỗi kiểu: không
        // định danh, mốc thời gian, chế độ hay lý do nào lọt qua {:?}.
        assert_eq!(format!("{co:?}"), "CoPresenceEvidence(..)");
        assert_eq!(format!("{approval:?}"), "OwnerApprovalEvidence(..)");
        assert_eq!(
            format!("{:?}", PresenceEvidence::BothInSpace(co)),
            "PresenceEvidence(..)"
        );
        assert_eq!(
            format!("{:?}", PresenceEvidence::OwnerApproved(approval)),
            "PresenceEvidence(..)"
        );
        assert_eq!(
            format!("{:?}", PresenceEvidence::Unknown),
            "PresenceEvidence(..)"
        );
        assert_eq!(format!("{entry:?}"), "EntryAuthenticationEvidence(..)");
        assert_eq!(
            format!("{:?}", EntryAuthentication::Satisfied(entry)),
            "EntryAuthentication(..)"
        );
        assert_eq!(
            format!("{:?}", EntryAuthentication::Unknown),
            "EntryAuthentication(..)"
        );
        assert_eq!(
            format!("{:?}", snapshot()),
            "LeaseAuthorizationSnapshot(..)"
        );
        assert_eq!(format!("{:?}", lease.to_record()), "LeaseRecord(..)");
        assert_eq!(
            format!("{:?}", expected_binding()),
            "ExpectedLeaseBinding(..)"
        );
        assert_eq!(format!("{lease:?}"), "Lease(..)");
        assert_eq!(
            format!("{:?}", LeaseDenial::ConfigurationDrift),
            "LeaseDenial(..)"
        );
        assert_eq!(
            format!(
                "{:?}",
                LeaseIssueError::Denied(LeaseDenial::ConfigurationDrift)
            ),
            "LeaseIssueError(..)"
        );
        assert_eq!(
            format!(
                "{:?}",
                LeaseRenewError::TooEarly {
                    renew_after: at(240)
                }
            ),
            "LeaseRenewError(..)"
        );
        assert_eq!(
            format!(
                "{:?}",
                LeaseRenewError::AlreadyTerminated(LeaseState::Expired)
            ),
            "LeaseRenewError(..)"
        );
        assert_eq!(
            format!("{:?}", LeaseRequestError::FenceChanged),
            "LeaseRequestError(..)"
        );
        assert_eq!(
            format!("{:?}", LeasePolicyError::MaxSessionLessThanTtl),
            "LeasePolicyError(..)"
        );
        assert_eq!(
            format!("{:?}", LeaseRehydrateError::InvalidRecord),
            "LeaseRehydrateError(..)"
        );
    }

    #[test]
    fn evidence_window_caps_lease_issue_renew_request_rehydrate() {
        // Đồng hiện diện trần F9 60: đúng trần cấp được, 61 bị từ chối
        // tại domain; cửa sổ rỗng/ngược báo stale trước (thứ tự như
        // caller_guard), cực trị i64 còn tươi thì quá dài.
        let co_snapshot =
            |observed: UnixSeconds, valid_until: UnixSeconds| LeaseAuthorizationSnapshot {
                access_mode: AccessMode::CoOnline(CoOnlineRequirement::BothAppsOnline),
                presence: PresenceEvidence::BothAppsOnline(CoPresenceEvidence::new(
                    account_id(),
                    device_id(),
                    space_id(),
                    counterpart_account_id(),
                    counterpart_device_id(),
                    observed,
                    valid_until,
                )),
                ..snapshot()
            };
        assert!(issue_with(co_snapshot(at(0), at(60)), policy(), T0).is_ok());
        assert_issue_denied(
            co_snapshot(at(0), at(61)),
            LeaseDenial::PresenceEvidenceWindowTooLong,
        );
        assert_issue_denied(
            co_snapshot(at(0), at(0)),
            LeaseDenial::PresenceEvidenceStale,
        );
        assert_issue_denied(
            co_snapshot(at(0), at(-1)),
            LeaseDenial::PresenceEvidenceStale,
        );
        assert_issue_denied(
            co_snapshot(UnixSeconds::new(i64::MIN), UnixSeconds::new(i64::MAX)),
            LeaseDenial::PresenceEvidenceWindowTooLong,
        );
        // Binding mismatch + cửa sổ 61 vẫn mismatch.
        let mut mismatched = co_snapshot(at(0), at(61));
        mismatched.presence = PresenceEvidence::BothAppsOnline(CoPresenceEvidence::new(
            counterpart_account_id(),
            device_id(),
            space_id(),
            counterpart_account_id(),
            counterpart_device_id(),
            at(0),
            at(61),
        ));
        assert_issue_denied(mismatched, LeaseDenial::PresenceEvidenceMismatch);
        // Phê duyệt chủ trần F9 300: trong trần qua, 301 bị từ chối,
        // rỗng/ngược báo hết hạn trước, cực trị quá dài, mismatch trước.
        let approved_snapshot =
            |observed: UnixSeconds, valid_until: UnixSeconds| LeaseAuthorizationSnapshot {
                access_mode: AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession),
                presence: PresenceEvidence::OwnerApproved(OwnerApprovalEvidence::new(
                    approval_id(),
                    session_id(),
                    space_id(),
                    account_id(),
                    device_id(),
                    approver_account_id(),
                    observed,
                    valid_until,
                )),
                ..snapshot()
            };
        assert!(issue_with(approved_snapshot(at(0), at(300)), policy(), T0).is_ok());
        assert_issue_denied(
            approved_snapshot(at(0), at(301)),
            LeaseDenial::OwnerApprovalWindowTooLong,
        );
        assert_issue_denied(
            approved_snapshot(at(0), at(0)),
            LeaseDenial::OwnerApprovalExpired,
        );
        assert_issue_denied(
            approved_snapshot(at(0), at(-1)),
            LeaseDenial::OwnerApprovalExpired,
        );
        assert_issue_denied(
            approved_snapshot(UnixSeconds::new(i64::MIN), UnixSeconds::new(i64::MAX)),
            LeaseDenial::OwnerApprovalWindowTooLong,
        );
        let mut mismatched = approved_snapshot(at(0), at(301));
        mismatched.presence = PresenceEvidence::OwnerApproved(OwnerApprovalEvidence::new(
            approval_id(),
            SessionId::from_uuid(Uuid::from_u128(999)).unwrap(),
            space_id(),
            account_id(),
            device_id(),
            approver_account_id(),
            at(0),
            at(301),
        ));
        assert_issue_denied(mismatched, LeaseDenial::OwnerApprovalMismatch);
        // Xác thực vào phiên trần 300 chỉ khi cấp: 301 bị từ chối,
        // rỗng/ngược báo stale, cực trị quá dài, mismatch trước độ dài.
        let entry_issue = |observed: UnixSeconds, valid_until: UnixSeconds| {
            Lease::issue(
                lease_id(1),
                session_id(),
                snapshot(),
                EntryAuthentication::Satisfied(EntryAuthenticationEvidence::new(
                    account_id(),
                    device_id(),
                    space_id(),
                    session_id(),
                    observed,
                    valid_until,
                )),
                policy(),
                T0,
            )
        };
        assert!(entry_issue(at(0), at(300)).is_ok());
        assert_eq!(
            entry_issue(at(0), at(301)).err(),
            Some(LeaseIssueError::EntryAuthenticationWindowTooLong)
        );
        assert_eq!(
            entry_issue(at(0), at(0)).err(),
            Some(LeaseIssueError::EntryAuthenticationStale)
        );
        assert_eq!(
            entry_issue(at(0), at(-1)).err(),
            Some(LeaseIssueError::EntryAuthenticationStale)
        );
        assert_eq!(
            entry_issue(UnixSeconds::new(i64::MIN), UnixSeconds::new(i64::MAX)).err(),
            Some(LeaseIssueError::EntryAuthenticationWindowTooLong)
        );
        assert_eq!(
            Lease::issue(
                lease_id(1),
                session_id(),
                snapshot(),
                EntryAuthentication::Satisfied(EntryAuthenticationEvidence::new(
                    counterpart_account_id(),
                    device_id(),
                    space_id(),
                    session_id(),
                    at(0),
                    at(301),
                )),
                policy(),
                T0,
            )
            .err(),
            Some(LeaseIssueError::EntryAuthenticationMismatch)
        );
        // Renew/request đồng hiện diện quá dài: denial đúng và lease
        // kết thúc PresenceUnavailable.
        let mut lease = issue_ok(co_snapshot(at(0), at(60)));
        assert_eq!(
            lease.renew(lease_id(2), co_snapshot(at(30), at(91)), policy(), at(30)),
            Err(LeaseRenewError::Denied(
                LeaseDenial::PresenceEvidenceWindowTooLong
            ))
        );
        assert_eq!(
            lease.state(),
            LeaseState::Ended(EndReason::PresenceUnavailable)
        );
        assert!(!lease.is_usable_at(at(30)));
        let mut lease = issue_ok(co_snapshot(at(0), at(60)));
        assert_eq!(
            authorize_lease_request(
                &mut lease,
                &co_snapshot(at(30), at(91)),
                session_id(),
                at(30)
            ),
            Err(LeaseRequestError::Denied(
                LeaseDenial::PresenceEvidenceWindowTooLong
            ))
        );
        assert_eq!(
            lease.state(),
            LeaseState::Ended(EndReason::PresenceUnavailable)
        );
        // Renew/request phê duyệt quá dài: OwnerApprovalExpired.
        let mut lease = issue_ok(approved_snapshot(at(0), at(300)));
        assert_eq!(
            lease.renew(
                lease_id(2),
                approved_snapshot(at(0), at(301)),
                policy(),
                at(240)
            ),
            Err(LeaseRenewError::Denied(
                LeaseDenial::OwnerApprovalWindowTooLong
            ))
        );
        assert_eq!(
            lease.state(),
            LeaseState::Ended(EndReason::OwnerApprovalExpired)
        );
        let mut lease = issue_ok(approved_snapshot(at(0), at(300)));
        assert_eq!(
            authorize_lease_request(
                &mut lease,
                &approved_snapshot(at(0), at(301)),
                session_id(),
                at(100)
            ),
            Err(LeaseRequestError::Denied(
                LeaseDenial::OwnerApprovalWindowTooLong
            ))
        );
        assert_eq!(
            lease.state(),
            LeaseState::Ended(EndReason::OwnerApprovalExpired)
        );
        // Rehydrate presence quá dài: InvalidRecord (cả hai loại).
        let mut record = issue_ok(co_snapshot(at(0), at(60))).to_record();
        record.presence = PresenceEvidence::BothAppsOnline(CoPresenceEvidence::new(
            account_id(),
            device_id(),
            space_id(),
            counterpart_account_id(),
            counterpart_device_id(),
            at(0),
            at(61),
        ));
        assert_eq!(
            rehydrate_default(record).err(),
            Some(LeaseRehydrateError::InvalidRecord)
        );
        let mut record = issue_ok(approved_snapshot(at(0), at(300))).to_record();
        record.presence = PresenceEvidence::OwnerApproved(OwnerApprovalEvidence::new(
            approval_id(),
            session_id(),
            space_id(),
            account_id(),
            device_id(),
            approver_account_id(),
            at(0),
            at(301),
        ));
        assert_eq!(
            rehydrate_default(record).err(),
            Some(LeaseRehydrateError::InvalidRecord)
        );
        // Mã công khai vẫn generic duy nhất cho lỗi mới.
        assert_eq!(
            LeaseDenial::PresenceEvidenceWindowTooLong.public_code(),
            LeaseDenial::OwnerApprovalWindowTooLong.public_code()
        );
        assert_eq!(
            LeaseIssueError::EntryAuthenticationWindowTooLong.public_code(),
            LeaseDenial::PresenceEvidenceWindowTooLong.public_code()
        );
    }

    #[test]
    fn security_poc_evidence_window_mode_widening_and_denial_precedence() {
        // Nới qua mode: phê duyệt chủ cửa sổ 300 (hợp lệ ở mode của nó)
        // trình ở mode đồng hiện diện/tự do, và đồng hiện diện trình ở
        // mode phê duyệt chủ, đều là mode mismatch — không mượn trần
        // của mode khác. Cả hai dạng đồng hiện diện cùng trần 60.
        assert_issue_denied(
            LeaseAuthorizationSnapshot {
                access_mode: AccessMode::CoOnline(CoOnlineRequirement::BothAppsOnline),
                presence: owner_approved_presence(at(300)),
                ..snapshot()
            },
            LeaseDenial::PresenceModeMismatch,
        );
        assert_issue_denied(
            LeaseAuthorizationSnapshot {
                access_mode: AccessMode::Free,
                presence: owner_approved_presence(at(100_000)),
                ..snapshot()
            },
            LeaseDenial::PresenceModeMismatch,
        );
        assert_issue_denied(
            LeaseAuthorizationSnapshot {
                access_mode: AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession),
                presence: both_apps_presence(),
                ..snapshot()
            },
            LeaseDenial::PresenceModeMismatch,
        );
        assert_issue_denied(
            LeaseAuthorizationSnapshot {
                access_mode: AccessMode::CoOnline(CoOnlineRequirement::BothInSpace),
                presence: PresenceEvidence::BothInSpace(CoPresenceEvidence::new(
                    account_id(),
                    device_id(),
                    space_id(),
                    counterpart_account_id(),
                    counterpart_device_id(),
                    at(0),
                    at(61),
                )),
                ..snapshot()
            },
            LeaseDenial::PresenceEvidenceWindowTooLong,
        );
        // Renew quá sớm + phê duyệt quá dài: denial đã biết thắng
        // TooEarly, lease cũ kết thúc ngay thay vì sống tiếp tới hạn.
        let mut lease = issue_ok(LeaseAuthorizationSnapshot {
            access_mode: AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession),
            presence: owner_approved_presence(at(300)),
            ..snapshot()
        });
        assert_eq!(lease.renew_after(), at(240));
        assert_eq!(
            lease.renew(
                lease_id(2),
                LeaseAuthorizationSnapshot {
                    access_mode: AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession),
                    presence: owner_approved_presence(at(301)),
                    ..snapshot()
                },
                policy(),
                at(100),
            ),
            Err(LeaseRenewError::Denied(
                LeaseDenial::OwnerApprovalWindowTooLong
            ))
        );
        assert_eq!(
            lease.state(),
            LeaseState::Ended(EndReason::OwnerApprovalExpired)
        );
        assert_eq!(lease.generation(), 2);
        // Request với fence đã tiến + đồng hiện diện quá dài: denial
        // thắng FenceChanged (đường giữ lease sống chờ làm mới).
        let mut lease = issue_ok(LeaseAuthorizationSnapshot {
            access_mode: AccessMode::CoOnline(CoOnlineRequirement::BothAppsOnline),
            presence: both_apps_presence(),
            ..snapshot()
        });
        let mut fenced = LeaseAuthorizationSnapshot {
            access_mode: AccessMode::CoOnline(CoOnlineRequirement::BothAppsOnline),
            presence: PresenceEvidence::BothAppsOnline(CoPresenceEvidence::new(
                account_id(),
                device_id(),
                space_id(),
                counterpart_account_id(),
                counterpart_device_id(),
                at(30),
                at(91),
            )),
            ..snapshot()
        };
        fenced.epoch = Epoch::INITIAL.next().unwrap();
        assert_eq!(
            authorize_lease_request(&mut lease, &fenced, session_id(), at(30)),
            Err(LeaseRequestError::Denied(
                LeaseDenial::PresenceEvidenceWindowTooLong
            ))
        );
        assert_eq!(
            lease.state(),
            LeaseState::Ended(EndReason::PresenceUnavailable)
        );
        // Rehydrate bản ghi presence cực trị i64 (trừ tràn miền):
        // InvalidRecord, không panic/wrap thành cửa sổ nhỏ.
        let mut record = issue_ok(LeaseAuthorizationSnapshot {
            access_mode: AccessMode::CoOnline(CoOnlineRequirement::BothAppsOnline),
            presence: both_apps_presence(),
            ..snapshot()
        })
        .to_record();
        record.presence = PresenceEvidence::BothAppsOnline(CoPresenceEvidence::new(
            account_id(),
            device_id(),
            space_id(),
            counterpart_account_id(),
            counterpart_device_id(),
            UnixSeconds::new(i64::MIN),
            UnixSeconds::new(i64::MAX),
        ));
        assert_eq!(
            rehydrate_default(record).err(),
            Some(LeaseRehydrateError::InvalidRecord)
        );
    }

    /// QA độc lập: cap-1 và biên tuổi bằng chứng (quan sát cách `now`
    /// đúng cap-1 còn tươi, đúng cap thì `valid_until == now` đã cũ),
    /// cực trị i64 với cửa sổ đúng trần nhưng ngoài miền tươi, deadline
    /// nghiệp vụ xa không bị trần cửa sổ, thứ tự entry/deadline/binding,
    /// và rehydrate bản ghi đã ở trạng thái cuối.
    #[test]
    fn qa_evidence_window_age_edges_business_deadline_terminal_rehydrate() {
        let co = |observed: UnixSeconds, valid_until: UnixSeconds| LeaseAuthorizationSnapshot {
            access_mode: AccessMode::CoOnline(CoOnlineRequirement::BothAppsOnline),
            presence: PresenceEvidence::BothAppsOnline(CoPresenceEvidence::new(
                account_id(),
                device_id(),
                space_id(),
                counterpart_account_id(),
                counterpart_device_id(),
                observed,
                valid_until,
            )),
            ..snapshot()
        };
        let approved =
            |observed: UnixSeconds, valid_until: UnixSeconds| LeaseAuthorizationSnapshot {
                access_mode: AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession),
                presence: PresenceEvidence::OwnerApproved(OwnerApprovalEvidence::new(
                    approval_id(),
                    session_id(),
                    space_id(),
                    account_id(),
                    device_id(),
                    approver_account_id(),
                    observed,
                    valid_until,
                )),
                ..snapshot()
            };
        // Cap-1 qua; tuổi cap-1 (cửa sổ đúng trần, còn 1 giây) qua và
        // hạn lease bị cắt đúng valid_until; tuổi đúng cap là stale/hết hạn.
        assert_eq!(issue_ok(co(at(0), at(59))).expires_at(), at(59));
        assert_eq!(issue_ok(co(at(-59), at(1))).expires_at(), at(1));
        assert_issue_denied(co(at(-60), at(0)), LeaseDenial::PresenceEvidenceStale);
        assert_eq!(issue_ok(approved(at(0), at(299))).expires_at(), at(299));
        assert_eq!(issue_ok(approved(at(-299), at(1))).expires_at(), at(1));
        assert_issue_denied(approved(at(-300), at(0)), LeaseDenial::OwnerApprovalExpired);
        // Cửa sổ đúng trần ở cực trị i64 nhưng ngoài miền tươi: stale,
        // không phải quá dài, không panic/wrap.
        assert_issue_denied(
            co(UnixSeconds::new(i64::MAX - 60), UnixSeconds::new(i64::MAX)),
            LeaseDenial::PresenceEvidenceStale,
        );
        assert_issue_denied(
            co(UnixSeconds::new(i64::MIN), UnixSeconds::new(i64::MIN + 60)),
            LeaseDenial::PresenceEvidenceStale,
        );
        // Entry cap-1 và tuổi cap-1 qua; tuổi đúng cap là stale.
        let entry_issue = |observed: UnixSeconds, valid_until: UnixSeconds| {
            Lease::issue(
                lease_id(1),
                session_id(),
                snapshot(),
                EntryAuthentication::Satisfied(EntryAuthenticationEvidence::new(
                    account_id(),
                    device_id(),
                    space_id(),
                    session_id(),
                    observed,
                    valid_until,
                )),
                policy(),
                T0,
            )
        };
        assert!(entry_issue(at(0), at(299)).is_ok());
        assert!(entry_issue(at(-299), at(1)).is_ok());
        assert_eq!(
            entry_issue(at(-300), at(0)).err(),
            Some(LeaseIssueError::EntryAuthenticationStale)
        );
        // Deadline nghiệp vụ xa (hạn space) không bị trần cửa sổ:
        // lease đồng hiện diện vẫn hết hạn theo bằng chứng 60 giây và
        // giữ nguyên hạn space; TimeLimited hạn xa hết hạn theo TTL.
        let mut far_deadline = co(at(0), at(60));
        far_deadline.space_deadline = Some(at(100_000));
        let lease = issue_ok(far_deadline);
        assert_eq!(lease.expires_at(), at(60));
        assert_eq!(lease.space_deadline(), Some(at(100_000)));
        let lease = issue_ok(LeaseAuthorizationSnapshot {
            access_mode: AccessMode::TimeLimited,
            space_deadline: Some(at(100_000)),
            ..snapshot()
        });
        assert_eq!(lease.expires_at(), at(300));
        assert_eq!(lease.space_deadline(), Some(at(100_000)));
        // Hạn space đã tới xét trước độ dài cửa sổ, nhưng binding lệch
        // xét trước hạn space.
        let mut reached = co(at(0), at(61));
        reached.space_deadline = Some(T0);
        assert_issue_denied(reached, LeaseDenial::SpaceDeadlineReached);
        let mut mismatched_reached = co(at(0), at(61));
        mismatched_reached.space_deadline = Some(T0);
        mismatched_reached.presence = PresenceEvidence::BothAppsOnline(CoPresenceEvidence::new(
            counterpart_account_id(),
            device_id(),
            space_id(),
            counterpart_account_id(),
            counterpart_device_id(),
            at(0),
            at(61),
        ));
        assert_issue_denied(mismatched_reached, LeaseDenial::PresenceEvidenceMismatch);
        // Entry xét trọn trước ảnh chụp: entry quá dài thắng presence
        // lệch; entry lệch thắng presence quá dài.
        assert_eq!(
            Lease::issue(
                lease_id(1),
                session_id(),
                mismatched_reached,
                EntryAuthentication::Satisfied(EntryAuthenticationEvidence::new(
                    account_id(),
                    device_id(),
                    space_id(),
                    session_id(),
                    at(0),
                    at(301),
                )),
                policy(),
                T0,
            )
            .err(),
            Some(LeaseIssueError::EntryAuthenticationWindowTooLong)
        );
        assert_eq!(
            Lease::issue(
                lease_id(1),
                session_id(),
                co(at(0), at(61)),
                EntryAuthentication::Satisfied(EntryAuthenticationEvidence::new(
                    counterpart_account_id(),
                    device_id(),
                    space_id(),
                    session_id(),
                    at(0),
                    at(300),
                )),
                policy(),
                T0,
            )
            .err(),
            Some(LeaseIssueError::EntryAuthenticationMismatch)
        );
        // Rehydrate trạng thái cuối: cap-1 nhất quán qua, cap+1 bị từ
        // chối cả khi lease đã thu hồi (bất biến mọi trạng thái).
        let mut lease = issue_ok(co(at(0), at(59)));
        assert!(lease.revoke(RevocationReason::MembershipUnavailable));
        assert!(rehydrate_default(lease.to_record()).is_ok());
        let mut lease = issue_ok(approved(at(0), at(300)));
        assert!(lease.revoke(RevocationReason::MembershipUnavailable));
        let mut record = lease.to_record();
        record.presence = PresenceEvidence::OwnerApproved(OwnerApprovalEvidence::new(
            approval_id(),
            session_id(),
            space_id(),
            account_id(),
            device_id(),
            approver_account_id(),
            at(0),
            at(301),
        ));
        assert_eq!(
            rehydrate_default(record).err(),
            Some(LeaseRehydrateError::InvalidRecord)
        );
    }
}
