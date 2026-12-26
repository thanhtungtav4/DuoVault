//! Composite trình mã/link mời fake: nối rate-limit
//! tiền-resolver ([`InviteConsumeRateLimiter`]) đứng trước
//! seam resolve và [`InviteEndpoint::consume_invite`] bind
//! exact vào đúng một call-site, mirror composite login
//! [`crate::login_attempt_endpoint`]. Chưa
//! router/`main`/HTTP/DTO, chưa mã/link/hash/resolver thật,
//! chưa suy digest khóa thật; **BLOCK expose HTTP lời mời vẫn
//! nguyên** tới khi có xác thực thật, mã/link thật kèm
//! hash, resolver thật nối admission này, chống lạm dụng
//! tầng HTTP và persistence limiter. Cấm diễn đạt composite này là
//! "rate-limit lời mời đầy đủ" hay "chống đoán mã": nó chỉ
//! đóng thứ tự scope tươi → admission → resolve-seam →
//! consume trong fake/in-memory.
//!
//! # Hợp đồng (thứ tự đóng cứng)
//!
//! - [`InvitePresentationEndpoint`] mượn **bắt buộc**
//!   `&InviteConsumeRateLimiter` + `&InviteEndpoint` (cấm
//!   `Option`/`Default`/limiter tươi mỗi request — limiter
//!   tươi là reset/chia quota như đa instance; một limiter
//!   dùng chung cho mọi lần trình của tiến trình là kỷ luật
//!   wiring) và `max_scope_age_secs` tường minh lúc dựng
//!   (không `Default`, không hằng chính sách bịa). Cấm thêm
//!   limiter vào `InviteEndpoint`/`consume_invite`:
//!   `consume_invite` giữ nguyên chữ ký/thứ tự cổng, chỉ
//!   composite này gác trình mã/link.
//! - Một thao tác duy nhất
//!   [`InvitePresentationEndpoint::present_invite`], thứ tự
//!   cố định, không lookup/probe/store/hash-compare nào trước
//!   admission (lookup trước admission là oracle liệt kê +
//!   tải không gác): (1) `require_fresh` scope theo
//!   `server_now` — scope stale/tương lai chối generic
//!   **không đốt quota**, không gọi `resolve`, không chạm
//!   probe/store; (2) `admit_invite_consume(device_key,
//!   ip_key, server_now)` đúng một lần — limiter chối là
//!   dừng ngay, không gọi `resolve`, không chạm
//!   probe/store/fence, lời mời không bị ăn, lỗi generic;
//!   (3) admission cấp thì quota **đã tiêu hao, không hoàn,
//!   không reset khi thành công, không bypass** ở mọi kết
//!   cục phía sau (outcome-blind, dưới), khóa limiter đã nhả
//!   trước khi `resolve` chạy; (4) `resolve(server_now)`
//!   đúng một lần, không giữ khóa limiter/store nào trong
//!   lúc chạy; (5) `None` (mã/link sai/unknown/đã
//!   consumed/hết hạn/không resolve được — không phân biệt)
//!   là lỗi generic, không gọi endpoint; (6) `Some(assertion)`
//!   thì `consume_invite(scope, assertion, server_now)` đúng
//!   một lần, ngữ nghĩa recipient-bind/probe presenter
//!   `Active`/exact-id/eligibility/exact-retry `Retry` giữ
//!   nguyên của endpoint (xem doc
//!   [`crate::invite_endpoint`]). Cùng một `server_now` phía
//!   server cho mọi bước, không bao giờ từ request;
//!   known/unknown/`None` tiêu quota như nhau vì admission
//!   đứng trước mọi phân biệt.
//! - Trục đúng hai trục nguồn sẵn có của limiter: digest
//!   thiết bị trình diện tối đa
//!   `INVITE_CONSUME_MAX_PER_DEVICE_PER_HOUR` (10/giờ) + IP
//!   nguồn tối đa `INVITE_CONSUME_MAX_PER_IP_PER_HOUR`
//!   (30/giờ), cửa sổ trượt nửa mở một giờ, hằng
//!   `INVITE_CONSUME_*` CTO-AUTH-01 riêng — cấm alias hằng
//!   phát hành/đọc fence/login, cấm trục khác
//!   (recipient/space/invite/code-hash/owner/email/session/
//!   toàn cục: khóa-nạn-nhân + oracle tồn tại, doc
//!   [`crate::invite_consume_rate_limiter`]). Đây là **trần
//!   nguồn** chống lạm dụng/CPU, không phải ngân sách đoán
//!   theo lời mời: mã ngắn entropy thấp phải chốt lại
//!   entropy/ngân sách đoán theo đích trước khi nối dây
//!   thật. Chạm trần không phải lockout
//!   tài khoản/space/lời mời.
//! - Khóa trục là hai newtype digest mờ riêng
//!   ([`InviteConsumeDeviceKey`]/[`InviteConsumeIpKey`], mint
//!   `pub(crate)` sealed ngoài crate) do caller suy ra trước
//!   khi gọi; composite không nhận ID/IP/digest trần, không
//!   tự suy HMAC/digest, không mint assertion.
//! - **Exact-retry không bypass, không probe-ack trước
//!   admission**: mỗi lần trình mã/link, kể cả exact-retry
//!   cùng join intent/attempt lẽ ra trả `Retry`, đếm thêm
//!   một mốc như lần trình mới — cấm retry mù ở caller. Cạn
//!   quota là generic `Invalid` kể cả kết cục lẽ ra `Retry`
//!   hay `JoinLimitReached` (quota cạn che cả hai). Resolver
//!   thật phải giữ `attempt` **ổn định theo join intent**
//!   (cùng một ý định tham gia trình lại cùng attempt, intent
//!   mới mint attempt mới) và resolve được cả lời mời **đã
//!   consumed** cho exact-retry cùng attempt, không chỉ lời
//!   mời còn hiệu lực, để exact-retry trả `Retry`; mint
//!   attempt mới mỗi lần trình là exact-retry mất `Retry`
//!   thành generic `Invalid` (khác attempt sau khi đã tiêu
//!   hao) trong khi quota vẫn đốt như thường (hợp đồng
//!   attempt ở doc [`crate::invite_endpoint`]).
//! - **Outcome-blind**: quota không hoàn/reset ở mọi kết cục
//!   sau admission, gồm `resolve` trả `None`, recipient
//!   trong assertion lệch scope, probe presenter `Revoked`/
//!   bundle hỏng, store/domain từ chối, thành công, và
//!   `resolve` panic (không `catch_unwind`: panic lan ra
//!   caller, quota vẫn tiêu, lời mời không bị ăn, limiter
//!   không poison vì khóa limiter đã nhả trước `resolve`).
//!   Một admission = đúng một lần `resolve` = đúng một ứng
//!   viên mã/link: cấm batch/vòng lặp resolve nhiều ứng
//!   viên trong một closure dưới một quota; mỗi ứng viên
//!   thêm là một `present_invite` mới qua admission mới.
//!   Closure `resolve` **chỉ được resolve** ứng viên đó
//!   (lookup + so hash + mint assertion trả về ở wiring
//!   thật): cấm mọi side-effect trong closure — không đệ
//!   quy/lồng `present_invite`/`consume_invite` hay thao
//!   tác lời mời khác, không admission lồng vào limiter,
//!   không ghi store/audit, không gửi mail/thông báo, không
//!   mutate trạng thái ngoài assertion trả về. Composite
//!   không ép được điều này bằng kiểu (closure seam fake,
//!   residual dưới); đó là kỷ luật wiring thật trong crate,
//!   và quota chỉ đếm một mốc bất kể closure làm gì thêm.
//! - Mọi lỗi chối — scope stale, limiter chối, `resolve`
//!   `None`, recipient lệch, probe/store từ chối — là
//!   [`InviteConsumeEndpointError::Invalid`] duy nhất sẵn có,
//!   `public_code` generic `invite.invalid`, không error
//!   type/mã/literal mới, không `source()`, không
//!   `retry_after`, không phân biệt trục/lý do từ ngoài.
//!   [`InviteConsumeEndpointError::JoinLimitReached`] chỉ
//!   pass-through từ `consume_invite` sau admission +
//!   resolve + recipient-bind + eligibility thật sự chạm
//!   kiểm trần join; cạn quota/stale/`None` không bao giờ lộ
//!   thành join-limit.
//! - Cấm trong phần này: bịa resolver/HMAC/format mã mời,
//!   HTTP/router/DTO/`main`, gác `cancel_invite`/
//!   `reject_join`/`complete_join` bằng limiter trình mã này
//!   (hủy là thu hồi fail-safe, từ chối/hoàn tất là quyết
//!   định của chủ), sửa chữ ký/thứ tự `consume_invite`,
//!   audit kind mới.
//!
//! # Giới hạn trung thực / residual G1
//!
//! - `resolve` là **closure seam fake**, không phải resolver
//!   thật: composite chỉ chứng minh thứ tự gọi trong một lần
//!   `present_invite`, không chứng minh caller không resolve
//!   eager/lookup/hash-compare/mint assertion sẵn trước khi
//!   gọi rồi trả assertion có sẵn từ closure (khi đó mã/link
//!   đã bị kiểm ngoài admission và quota chỉ đếm hình thức),
//!   không chứng minh assertion trong `Some` đến từ mã/link
//!   đúng — mint assertion vẫn là kỷ luật call-site trong
//!   crate. Quota đếm lần gọi closure, không đếm số lần
//!   lookup/hash-compare bên trong closure (cấm batch, trên).
//!   Wiring thật phải lookup + so hash constant-time + mint
//!   assertion **bên trong** bước sau admission, trong lib
//!   crate này. Cấm diễn đạt "mã/link đã xác thực".
//! - Gọi thẳng `consume_invite` trong crate **bypass**
//!   admission hoàn toàn (endpoint không tự gác trình mã):
//!   chỉ composite này gác. Ngoài crate không mint assertion
//!   trực tiếp được hôm nay, nhưng kỷ luật call-site trong
//!   crate không được chứng minh bởi composite.
//! - Khóa thiết bị **không đối chiếu** `scope.device_id`:
//!   composite không biết digest khóa ứng với máy nào, nên
//!   trình định danh nạn nhân đốt quota thiết bị nạn nhân
//!   được, xoay định danh thiết bị giả mạo chỉ còn trục IP
//!   là trục cứng, và scope của máy này vẫn trình được dưới
//!   quota khóa của máy khác. Đối chiếu khóa↔máy
//!   (attestation/suy digest bind máy) chưa chốt G1. IP dùng
//!   chung NAT/CGNAT chạm trần chặn người thật cùng IP trình
//!   mã hợp lệ; IP thật chỉ sau proxy tin cậy + gộp biểu
//!   diễn tương đương là kỷ luật call-site.
//! - `max_scope_age_secs` nhận riêng ở composite để cổng
//!   tươi đứng trước admission (stale không đốt quota) có
//!   thể **lệch cấu hình** với trần tuổi scope trong
//!   `InviteEndpoint` mượn: composite chặt hơn thì chối sớm
//!   không đốt quota; composite lỏng hơn thì scope qua cổng
//!   composite, đốt quota, rồi `consume_invite` chối stale
//!   generic (outcome-blind, không hoàn). Hai giá trị phải
//!   bằng nhau là kỷ luật cấu hình server, composite không
//!   đối chiếu được trần trong endpoint.
//! - Spam `cancel_invite`/`reject_join`/`complete_join` chưa
//!   đóng: ba thao tác đó cố ý không gác bằng limiter này
//!   (trên) và chưa có hàng rào tần suất riêng đang chạy;
//!   probe derivation đầy đủ mỗi lần gọi vẫn là chi phí
//!   khuếch đại, contention guard bundles chưa đóng.
//! - Timing/activity oracle còn nguyên: chối-limiter nhanh
//!   hơn resolve/consume, và ngay trong nhánh **đã qua
//!   admission** thời gian cũng lệch theo kết cục —
//!   `resolve` trả `None` dừng ngay sau resolve (không gọi
//!   endpoint), recipient trong assertion lệch scope chối ở
//!   cổng bind trước probe/store, cả hai nhanh hơn đường
//!   recipient khớp phải chạy probe presenter + store/domain
//!   (kể cả khi store cuối cùng từ chối); lỗi generic giống
//!   hệt nhau nhưng timing vẫn phân biệt được unknown/
//!   recipient-lệch với đường khớp, composite không san
//!   bằng thời gian (không dummy work/constant-time ở fake
//!   này, wiring thật phải tự chốt). Quét toàn trục lúc đầy
//!   trần khóa là oracle mạnh hơn, trạng thái chạm trần/
//!   timing dò được mức hoạt động trình mã của một khóa
//!   thiết bị/IP (xem doc limiter). Fake/in-memory một
//!   tiến trình: restart
//!   mất bộ đếm, đa instance chia quota, chưa persistence
//!   limiter, nhỏ giọt 10/giờ/thiết bị + 30/giờ/IP không
//!   trần ngày, trần số khóa đầy do xoay khóa (Sybil) chối
//!   người thật tới khi mốc hết cửa sổ, Sybil xoay cả thiết
//!   bị lẫn IP nhân trần nguồn. Không tick gate/nâng
//!   AC/khóa crypto, không phải bằng chứng G1/production.
//!
//! Tripwire `compile_fail` dưới đây: hoán đổi hai khóa,
//! truyền `[u8; 32]` trần thay khóa (từng trục một block
//! riêng) và `Default` đều không biên dịch được từ crate
//! ngoài. Disclaimer blindness: block xanh chỉ chứng minh
//! chữ ký hôm nay không nhận khóa hoán đổi/digest trần và
//! không có `Default`; không chứng minh caller không resolve
//! eager/mint sẵn, không chứng minh khóa ứng đúng máy trong
//! scope, một limiter dùng chung, hai trần tuổi scope bằng
//! nhau, hay không bypass qua `consume_invite` trực tiếp
//! trong crate/endpoint/store `pub` khác. Wiring tương lai
//! (router/resolver/suy digest HMAC/hash mã mời) phải nằm
//! trong lib crate này, `main.rs` chỉ `build_router`; cấm
//! nới mint khóa/assertion lại `pub`, cấm shim/wrapper/
//! `pub use` lách, cấm facade `pub` nhận ID/digest trần rồi
//! mint hộ.
//!
//! ```compile_fail
//! use duovault_app::auth_scope::AuthenticatedScope;
//! use duovault_app::invite_consume_rate_limiter::{
//!     InviteConsumeDeviceKey, InviteConsumeIpKey,
//! };
//! use duovault_app::invite_presentation_endpoint::InvitePresentationEndpoint;
//! use duovault_domain::invite::UnixSeconds;
//! fn swapped(
//!     endpoint: &InvitePresentationEndpoint<'_>,
//!     scope: &AuthenticatedScope,
//!     device: InviteConsumeDeviceKey,
//!     ip: InviteConsumeIpKey,
//! ) {
//!     let _ = endpoint.present_invite(scope, ip, device, UnixSeconds::new(0), |_| None);
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::auth_scope::AuthenticatedScope;
//! use duovault_app::invite_consume_rate_limiter::InviteConsumeIpKey;
//! use duovault_app::invite_presentation_endpoint::InvitePresentationEndpoint;
//! use duovault_domain::invite::UnixSeconds;
//! fn raw_device_digest(
//!     endpoint: &InvitePresentationEndpoint<'_>,
//!     scope: &AuthenticatedScope,
//!     ip: InviteConsumeIpKey,
//! ) {
//!     let _ = endpoint.present_invite(scope, [0u8; 32], ip, UnixSeconds::new(0), |_| None);
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::auth_scope::AuthenticatedScope;
//! use duovault_app::invite_consume_rate_limiter::InviteConsumeDeviceKey;
//! use duovault_app::invite_presentation_endpoint::InvitePresentationEndpoint;
//! use duovault_domain::invite::UnixSeconds;
//! fn raw_ip_digest(
//!     endpoint: &InvitePresentationEndpoint<'_>,
//!     scope: &AuthenticatedScope,
//!     device: InviteConsumeDeviceKey,
//! ) {
//!     let _ = endpoint.present_invite(scope, device, [0u8; 32], UnixSeconds::new(0), |_| None);
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_presentation_endpoint::InvitePresentationEndpoint;
//! fn defaults<'a>() -> InvitePresentationEndpoint<'a> {
//!     InvitePresentationEndpoint::default()
//! }
//! ```

use std::fmt;

use duovault_domain::invite::UnixSeconds;

use crate::auth_scope::AuthenticatedScope;
use crate::invite_consume_rate_limiter::{
    InviteConsumeDeviceKey, InviteConsumeIpKey, InviteConsumeRateLimiter,
};
use crate::invite_endpoint::{
    InviteConsumeEndpointError, InviteConsumeOutcome, InviteEndpoint,
    ServerResolvedInviteConsumeAssertion,
};

/// Composite trình mã/link mời fake: cổng scope tươi →
/// admission rate-limit tiền-resolver → seam `resolve` →
/// `consume_invite` bind exact (hợp đồng + residual ở doc
/// module). Mượn limiter + endpoint bắt buộc; không
/// `Default`, không limiter tươi tự dựng.
pub struct InvitePresentationEndpoint<'a> {
    rate_limiter: &'a InviteConsumeRateLimiter,
    invite_endpoint: &'a InviteEndpoint<'a>,
    max_scope_age_secs: u64,
}

impl fmt::Debug for InvitePresentationEndpoint<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InvitePresentationEndpoint(..)")
    }
}

impl<'a> InvitePresentationEndpoint<'a> {
    /// Dựng composite từ limiter trình mã dùng chung bắt
    /// buộc, endpoint lời mời mượn và trần tuổi scope (giây)
    /// do cấu hình server chốt — phải bằng trần trong
    /// `invite_endpoint`, lệch là residual cấu hình (doc
    /// module).
    #[must_use]
    pub const fn new(
        rate_limiter: &'a InviteConsumeRateLimiter,
        invite_endpoint: &'a InviteEndpoint<'a>,
        max_scope_age_secs: u64,
    ) -> Self {
        Self {
            rate_limiter,
            invite_endpoint,
            max_scope_age_secs,
        }
    }

    /// Một lần trình mã/link mời: scope tươi trước admission
    /// (stale không đốt quota), admission đúng một lần, cấp
    /// rồi mới gọi `resolve(server_now)` đúng một lần không
    /// giữ khóa, `Some` mới `consume_invite` đúng một lần
    /// nguyên trạng (thứ tự đóng cứng + quota tiêu hao không
    /// hoàn/reset/bypass mọi kết cục kể cả `resolve` panic và
    /// exact-retry: doc module). Wiring thật: một admission =
    /// đúng một ứng viên mã/link, cấm batch nhiều ứng viên
    /// trong một closure (doc module). Trình lại là lần trình
    /// mới, qua admission mới và đếm thêm. Closure `resolve`
    /// chỉ được resolve đúng ứng viên đó: cấm side-effect/
    /// đệ quy/lồng admission trong closure (doc module).
    ///
    /// # Errors
    /// [`InviteConsumeEndpointError::Invalid`] generic cho
    /// mọi nguyên nhân chối (scope stale, limiter chối,
    /// `resolve` `None`, recipient lệch, probe/store từ
    /// chối), hoặc
    /// [`InviteConsumeEndpointError::JoinLimitReached`]
    /// pass-through duy nhất sau admission + resolve + bind
    /// + eligibility (doc module).
    pub fn present_invite<F>(
        &self,
        scope: &AuthenticatedScope,
        device_key: InviteConsumeDeviceKey,
        ip_key: InviteConsumeIpKey,
        server_now: UnixSeconds,
        resolve: F,
    ) -> Result<InviteConsumeOutcome, InviteConsumeEndpointError>
    where
        F: FnOnce(UnixSeconds) -> Option<ServerResolvedInviteConsumeAssertion>,
    {
        // (1) Cổng scope tươi rẻ, không lookup lời mời: stale
        // chối generic không đốt quota, không gọi resolve,
        // không chạm probe/store.
        scope
            .require_fresh(server_now, self.max_scope_age_secs)
            .map_err(|_| InviteConsumeEndpointError::Invalid)?;
        // (2) Admission đúng một lần, trước mọi
        // lookup/probe/store/hash-compare: chối là không gọi
        // resolve, không chạm store/fence, lời mời nguyên.
        self.rate_limiter
            .admit_invite_consume(device_key, ip_key, server_now)
            .map_err(|_| InviteConsumeEndpointError::Invalid)?;
        // (3) Quota đã tiêu hao từ đây, không hoàn/reset/
        // bypass mọi kết cục gồm panic (không catch_unwind).
        // Khóa limiter đã nhả trong admit; resolve chạy không
        // giữ khóa.
        let assertion = resolve(server_now).ok_or(InviteConsumeEndpointError::Invalid)?;
        // (4) Đúng một lần consume bind exact qua endpoint
        // sẵn có nguyên trạng; JoinLimitReached chỉ
        // pass-through từ đây.
        self.invite_endpoint
            .consume_invite(scope, assertion, server_now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth_scope::{AuthSessionId, VerifiedSpaceOwnershipAssertion};
    use crate::device_registry_bundle::{
        DeviceEntryRow, DeviceRegistryBundle, DeviceRegistryBundleStore,
        DeviceRegistryBundleStoreLimits, DeviceRegistryHeadRow, DeviceStatusRow,
        LastOperationKindRow, LastOperationRow, PendingBeginRefRow, PendingSlotRow,
        PendingStatusRow, ReauthMethodRow,
    };
    use crate::in_memory_dev_store::{
        DevStoreLimits, InMemoryDevStore, fake_space_config_for_test,
    };
    use crate::invite_consume_rate_limiter::InviteConsumeRateLimiterLimits;
    use crate::invite_endpoint::{
        InviteEndpointError, ServerResolvedInviteCancelAssertion, ServerResolvedInviteSpace,
    };
    use crate::invite_generation_rate_limiter::{
        InviteGenerationRateLimiter, InviteGenerationRateLimiterLimits,
    };
    use crate::invite_issue_rate_limiter::{InviteIssueRateLimiter, InviteIssueRateLimiterLimits};
    use crate::session_registry::SessionLedger;
    use duovault_domain::account_audit_log::AccountAuditLogPolicy;
    use duovault_domain::account_creation::{
        AccountCreationPolicy, AccountCreationRequest, RecoverySetup,
        VerifiedAccountEmailOtpAssertion, VerifiedVaultGenesisAssertion,
    };
    use duovault_domain::device_directive::DeviceDirectivePolicy;
    use duovault_domain::email_change::EmailIdentityAvailability;
    use duovault_domain::ids::{
        AccountCreationOperationId, AccountId, DeviceId, DeviceOperationId, EmailIdentityId,
        InviteId, JoinAttemptId, PendingDeviceEnrollmentId, SpaceId, VaultBackupOperationId,
    };
    use duovault_domain::invite::{
        CancelOutcome, ConsumeOutcome, InviteDeadlineMode, JoinEligibility, JoinOutcome,
        SpaceJoinContext,
    };
    use duovault_domain::lifecycle::DeleteMode;
    use duovault_domain::operation_ledger::{
        AccountOperationLedgerPolicy, OperationIntentFingerprint,
    };
    use duovault_domain::quota_ledger::AccountQuotaLedgerPolicy;
    use duovault_domain::status::SpaceStatus;
    use duovault_domain::vault_backup::VaultBackupPolicy;
    use std::cell::Cell;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use uuid::Uuid;

    const T0: i64 = 1_700_000_000;
    const MAX_AGE: u64 = 3_600;
    // Trần CTO-AUTH-01 trình mã/link, pin literal như test
    // limiter: đổi hằng là test này phải xem lại có chủ đích.
    const DEVICE_CAP: usize = 10;
    const IP_CAP: usize = 30;

    fn at(offset_secs: i64) -> UnixSeconds {
        UnixSeconds::new(T0 + offset_secs)
    }

    fn new_session() -> AuthSessionId {
        AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap()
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

    fn presentation_limiter() -> InviteConsumeRateLimiter {
        InviteConsumeRateLimiter::new(InviteConsumeRateLimiterLimits::new(4096, 4096).unwrap())
    }

    struct Fx {
        owner: AccountId,
        device: DeviceId,
        session: AuthSessionId,
        space: SpaceId,
    }

    fn fx() -> Fx {
        Fx {
            owner: AccountId::new(),
            device: DeviceId::new(),
            session: new_session(),
            space: SpaceId::new(),
        }
    }

    /// Kho dev + bundle thiết bị dùng chung một sổ phiên duy
    /// nhất (clone cùng handle), đúng wiring production fake.
    fn stores() -> (InMemoryDevStore, DeviceRegistryBundleStore) {
        let sessions = SessionLedger::new(64).unwrap();
        let grant_ledger = crate::atomic_grant::AtomicGrantLedger::new(4096).unwrap();
        let bundle_store = DeviceRegistryBundleStore::new(
            DeviceRegistryBundleStoreLimits {
                max_bundles: 32,
                max_entries_per_bundle: 32,
                max_refs_per_bundle: 64,
                max_operation_refs_per_bundle: 64,
            },
            sessions.clone(),
            grant_ledger.clone(),
        )
        .unwrap();
        let store = InMemoryDevStore::new(
            DevStoreLimits::new(32, 32, 32).unwrap(),
            sessions,
            grant_ledger,
        );
        (store, bundle_store)
    }

    /// Genesis phía bundle với `primary` là thiết bị chính
    /// `Active`; không tự register phiên nào.
    fn genesis_bundle(
        bundle_store: &DeviceRegistryBundleStore,
        account: AccountId,
        primary: DeviceId,
    ) {
        let operation = AccountCreationOperationId::new();
        let email = EmailIdentityId::new();
        let request = AccountCreationRequest {
            operation_id: operation,
            account_id: account,
            email_identity: email,
            device_id: primary,
            backup_operation_id: VaultBackupOperationId::new(),
            availability: EmailIdentityAvailability::Available,
            policy: AccountCreationPolicy {
                max_assertion_window_seconds: 600,
            },
            backup_policy: VaultBackupPolicy {
                max_assertion_window_seconds: 300,
                min_retained_complete: 2,
                max_tracked_snapshots: 6,
                restore_pin_ttl_seconds: 3600,
            },
            audit_policy: AccountAuditLogPolicy {
                max_tracked_entries: 100,
                retention_seconds: 90 * 24 * 60 * 60,
            },
            quota_policy: AccountQuotaLedgerPolicy {
                max_tracked_entries: 1000,
                terminal_retention_seconds: 90 * 24 * 60 * 60,
            },
            operation_ledger_policy: AccountOperationLedgerPolicy {
                max_tracked_entries: 10_000,
            },
            operation_ledger_fingerprint: OperationIntentFingerprint::from_bytes([0x5A; 32]),
            directive_policy: DeviceDirectivePolicy {
                max_tracked_entries: 100,
                terminal_retention_seconds: 90 * 24 * 60 * 60,
                max_assertion_window_seconds: 600,
            },
            now: at(0),
        };
        let otp = VerifiedAccountEmailOtpAssertion::from_server_verification(
            account,
            operation,
            email,
            at(-60),
            at(240),
        );
        let vault = VerifiedVaultGenesisAssertion::from_server_verification(
            account,
            operation,
            primary,
            RecoverySetup::File,
            at(-60),
            at(240),
        );
        assert_eq!(
            bundle_store
                .create_genesis_registry(request, otp, vault)
                .unwrap()
                .generation(),
            1
        );
    }

    fn device_entry(
        account: AccountId,
        device: DeviceId,
        enrolled_offset: i64,
        revoked_offset: Option<i64>,
    ) -> DeviceEntryRow {
        DeviceEntryRow {
            account_id: account,
            device_id: device,
            status: if revoked_offset.is_some() {
                DeviceStatusRow::Revoked
            } else {
                DeviceStatusRow::Active
            },
            enrolled_at: at(enrolled_offset),
            revoked_at: revoked_offset.map(at),
        }
    }

    /// Bundle generation 4: begin at(100), enroll `secondary`
    /// at(200), revoke `revoked` at(300) bởi máy còn lại.
    fn revoked_device_bundle(
        account: AccountId,
        primary: DeviceId,
        secondary: DeviceId,
        revoked: DeviceId,
    ) -> DeviceRegistryBundle {
        let pending_id = PendingDeviceEnrollmentId::new();
        let actor = if revoked == primary {
            secondary
        } else {
            primary
        };
        let mut entries = vec![
            device_entry(account, primary, 0, (revoked == primary).then_some(300)),
            device_entry(
                account,
                secondary,
                200,
                (revoked == secondary).then_some(300),
            ),
        ];
        entries.sort_by_key(|entry| entry.device_id);
        DeviceRegistryBundle {
            head: DeviceRegistryHeadRow {
                account_id: account,
                primary_device_id: primary,
                generation: 4,
                created_at: at(0),
                last_event_at: at(300),
                last_operation: LastOperationRow {
                    id: Some(DeviceOperationId::new()),
                    kind: Some(LastOperationKindRow::Revoke),
                    recorded_at: Some(at(300)),
                    resulting_primary_device_id: Some(primary),
                    target_device_id: Some(revoked),
                    actor_device_id: Some(actor),
                    reauth_method: Some(ReauthMethodRow::VaultPassword),
                    was_primary: Some(revoked == primary),
                    ..LastOperationRow::empty()
                },
                pending_slot: PendingSlotRow {
                    pending_id: Some(pending_id),
                    candidate_device_id: Some(secondary),
                    fingerprint_digest: Some([7; 32]),
                    platform_digest: Some([9; 32]),
                    digest_version: Some(1),
                    status: Some(PendingStatusRow::Consumed),
                    created_at: Some(at(100)),
                    expires_at: Some(at(1_000)),
                    terminal_at: Some(at(200)),
                    cancelled_by_device_id: None,
                },
            },
            entries,
            refs: vec![PendingBeginRefRow {
                account_id: account,
                pending_id,
                begun_at: at(100),
                resulting_generation: 2,
            }],
        }
    }

    fn scope_at(f: &Fx, verified_offset: i64) -> AuthenticatedScope {
        AuthenticatedScope::from_server_verification(
            f.owner,
            f.device,
            f.session,
            at(verified_offset),
        )
    }

    /// Genesis sổ + register phiên cửa sổ rộng (fixture đóng
    /// vai tài khoản đã tạo + login phía server).
    fn ensure_presenter(
        store: &InMemoryDevStore,
        account: AccountId,
        device: DeviceId,
        session: AuthSessionId,
    ) {
        store
            .insert_account_operation_ledger_genesis(
                &AuthenticatedScope::from_server_verification(account, device, session, at(0)),
                AccountOperationLedgerPolicy {
                    max_tracked_entries: 10,
                },
                Uuid::new_v4(),
                OperationIntentFingerprint::from_bytes([0x11; 32]),
                at(0),
            )
            .unwrap();
        store
            .register_session(account, device, session, at(-1_000), at(1_000_000))
            .unwrap();
    }

    fn setup(store: &InMemoryDevStore, bundle_store: &DeviceRegistryBundleStore, f: &Fx) {
        genesis_bundle(bundle_store, f.owner, f.device);
        ensure_presenter(store, f.owner, f.device, f.session);
        assert_eq!(
            store
                .insert_space_slot(
                    &scope_at(f, 0),
                    VerifiedSpaceOwnershipAssertion::from_server_verification(f.space, f.owner),
                    fake_space_config_for_test(),
                    DeleteMode::Recovery24h,
                    at(0)
                )
                .unwrap(),
            0
        );
    }

    fn recipient(store: &InMemoryDevStore, bundle_store: &DeviceRegistryBundleStore) -> Fx {
        let recipient = fx();
        genesis_bundle(bundle_store, recipient.owner, recipient.device);
        ensure_presenter(store, recipient.owner, recipient.device, recipient.session);
        recipient
    }

    fn invitable() -> SpaceJoinContext {
        SpaceJoinContext {
            status: SpaceStatus::DraftOrInvited,
            participant_count: 1,
        }
    }

    fn space_bundle(f: &Fx) -> ServerResolvedInviteSpace {
        ServerResolvedInviteSpace::from_server_resolved_space(
            f.space,
            f.owner,
            invitable(),
            InviteDeadlineMode::FromJoin,
        )
    }

    fn assertion_for(
        space: SpaceId,
        invite_id: InviteId,
        recipient_account: AccountId,
        attempt: JoinAttemptId,
        eligibility: JoinEligibility,
    ) -> ServerResolvedInviteConsumeAssertion {
        ServerResolvedInviteConsumeAssertion::from_server_resolved_invite_consume(
            space,
            invite_id,
            recipient_account,
            attempt,
            eligibility,
            invitable(),
        )
    }

    fn assertion(
        space: SpaceId,
        invite_id: InviteId,
        recipient_fx: &Fx,
        attempt: JoinAttemptId,
    ) -> ServerResolvedInviteConsumeAssertion {
        assertion_for(
            space,
            invite_id,
            recipient_fx.owner,
            attempt,
            JoinEligibility::Eligible,
        )
    }

    /// Chủ + người nhận + endpoint + composite + một lời mời
    /// đã phát hành ở at(100) (fence 1), trình ở at(300).
    struct World {
        store: InMemoryDevStore,
        bundle_store: DeviceRegistryBundleStore,
        owner: Fx,
        recipient_fx: Fx,
        issue_limiter: InviteIssueRateLimiter,
        generation_limiter: InviteGenerationRateLimiter,
        limiter: InviteConsumeRateLimiter,
        invite_id: InviteId,
    }

    fn world() -> World {
        let (store, bundle_store) = stores();
        let owner = fx();
        setup(&store, &bundle_store, &owner);
        let recipient_fx = recipient(&store, &bundle_store);
        let issue_limiter =
            InviteIssueRateLimiter::new(InviteIssueRateLimiterLimits::new(4096).unwrap());
        let generation_limiter =
            InviteGenerationRateLimiter::new(InviteGenerationRateLimiterLimits::new(4096).unwrap());
        let invite_id = {
            let endpoint = InviteEndpoint::new(
                &store,
                &bundle_store,
                &issue_limiter,
                &generation_limiter,
                MAX_AGE,
            );
            endpoint
                .issue_invite(&scope_at(&owner, 0), space_bundle(&owner), 0, at(100))
                .unwrap()
                .invite_id()
        };
        World {
            store,
            bundle_store,
            owner,
            recipient_fx,
            issue_limiter,
            generation_limiter,
            limiter: presentation_limiter(),
            invite_id,
        }
    }

    impl World {
        fn endpoint(&self) -> InviteEndpoint<'_> {
            InviteEndpoint::new(
                &self.store,
                &self.bundle_store,
                &self.issue_limiter,
                &self.generation_limiter,
                MAX_AGE,
            )
        }

        fn composite<'a>(
            &'a self,
            endpoint: &'a InviteEndpoint<'a>,
        ) -> InvitePresentationEndpoint<'a> {
            InvitePresentationEndpoint::new(&self.limiter, endpoint, MAX_AGE)
        }

        fn fence(&self, endpoint: &InviteEndpoint<'_>, now: i64) -> u64 {
            endpoint
                .generation(
                    &scope_at(&self.owner, 0),
                    space_bundle(&self.owner),
                    at(now),
                )
                .unwrap()
        }
    }

    fn assert_invalid(error: InviteConsumeEndpointError) {
        assert_eq!(error, InviteConsumeEndpointError::Invalid);
        assert_eq!(error.public_code(), "invite.invalid");
        assert_eq!(error.public_code(), duovault_contracts::INVITE_INVALID);
        assert_ne!(
            error.public_code(),
            duovault_contracts::INVITE_JOIN_LIMIT_REACHED
        );
        assert_eq!(format!("{error:?}"), "InviteConsumeEndpointError::Invalid");
        assert_eq!(format!("{error:#?}"), "InviteConsumeEndpointError::Invalid");
        assert_eq!(error.to_string(), "invite invalid");
        assert!(std::error::Error::source(&error).is_none());
    }

    fn assert_join_limit(error: InviteConsumeEndpointError) {
        assert_eq!(error, InviteConsumeEndpointError::JoinLimitReached);
        assert_eq!(error.public_code(), "invite.join_limit_reached");
        assert_eq!(
            error.public_code(),
            duovault_contracts::INVITE_JOIN_LIMIT_REACHED
        );
        assert!(std::error::Error::source(&error).is_none());
    }

    /// Trình `resolve` trả `None` (mã unknown), đếm số lần
    /// closure được gọi.
    fn present_none(
        composite: &InvitePresentationEndpoint<'_>,
        scope: &AuthenticatedScope,
        device: u32,
        ip: u32,
        now: i64,
        resolve_calls: &Cell<usize>,
    ) -> Result<InviteConsumeOutcome, InviteConsumeEndpointError> {
        composite.present_invite(scope, device_key(device), ip_key(ip), at(now), |_| {
            resolve_calls.set(resolve_calls.get() + 1);
            None
        })
    }

    /// Sau đúng một quota đã tiêu trên khóa thiết bị `device`
    /// (IP xoay), còn đúng `DEVICE_CAP - 1` admission rồi chối
    /// và `resolve` không được gọi ở lần chối.
    fn assert_one_device_quota_consumed(
        composite: &InvitePresentationEndpoint<'_>,
        scope: &AuthenticatedScope,
        device: u32,
        now: i64,
    ) {
        let calls = Cell::new(0);
        for i in 0..(DEVICE_CAP - 1) as u32 {
            assert_invalid(
                present_none(composite, scope, device, 500 + i, now, &calls).unwrap_err(),
            );
        }
        assert_eq!(calls.get(), DEVICE_CAP - 1);
        assert_invalid(present_none(composite, scope, device, 999, now, &calls).unwrap_err());
        assert_eq!(
            calls.get(),
            DEVICE_CAP - 1,
            "limiter chối thì resolve không gọi"
        );
    }

    #[test]
    fn happy_path_consumed_closure_once_exact_now() {
        let w = world();
        let endpoint = w.endpoint();
        let composite = w.composite(&endpoint);
        let scope = scope_at(&w.recipient_fx, 0);
        let attempt = JoinAttemptId::new();
        let calls = Cell::new(0);
        let closure_now = Cell::new(None);
        assert!(
            composite
                .present_invite(
                    &scope.otp_only_for_test(),
                    device_key(1),
                    ip_key(1),
                    at(300),
                    |_| panic!("OTP-only must not reach resolver")
                )
                .is_err(),
            "otp_only present_invite"
        );
        let outcome = composite
            .present_invite(&scope, device_key(1), ip_key(1), at(300), |server_now| {
                calls.set(calls.get() + 1);
                closure_now.set(Some(server_now));
                Some(assertion(
                    w.owner.space,
                    w.invite_id,
                    &w.recipient_fx,
                    attempt,
                ))
            })
            .unwrap();
        assert_eq!(calls.get(), 1);
        assert_eq!(
            closure_now.get(),
            Some(at(300)),
            "closure nhận exact server_now"
        );
        assert_eq!(outcome.generation(), 2);
        assert_eq!(outcome.outcome(), ConsumeOutcome::Consumed);
        assert_eq!(w.fence(&endpoint, 300), 2);
    }

    #[test]
    fn limiter_reject_closure_not_called_fence_intact_invite_not_eaten() {
        let w = world();
        let endpoint = w.endpoint();
        let composite = w.composite(&endpoint);
        let scope = scope_at(&w.recipient_fx, 0);
        let calls = Cell::new(0);
        for i in 0..DEVICE_CAP as u32 {
            assert_invalid(present_none(&composite, &scope, 1, 100 + i, 300, &calls).unwrap_err());
        }
        assert_eq!(calls.get(), DEVICE_CAP);
        // Lần 11 cùng thiết bị, mã đúng: limiter chối,
        // closure không gọi, store/fence không chạm.
        let rejected_calls = Cell::new(0);
        assert_invalid(
            composite
                .present_invite(&scope, device_key(1), ip_key(999), at(300), |_| {
                    rejected_calls.set(rejected_calls.get() + 1);
                    Some(assertion(
                        w.owner.space,
                        w.invite_id,
                        &w.recipient_fx,
                        JoinAttemptId::new(),
                    ))
                })
                .unwrap_err(),
        );
        assert_eq!(rejected_calls.get(), 0);
        assert_eq!(
            w.fence(&endpoint, 300),
            1,
            "fence nguyên, lời mời chưa bị ăn"
        );
        // Khóa thiết bị tươi trình mã đúng: tiêu hao được,
        // chứng minh lời mời không bị ăn ở lần chối.
        let outcome = composite
            .present_invite(&scope, device_key(2), ip_key(999), at(300), |_| {
                Some(assertion(
                    w.owner.space,
                    w.invite_id,
                    &w.recipient_fx,
                    JoinAttemptId::new(),
                ))
            })
            .unwrap();
        assert_eq!(outcome.outcome(), ConsumeOutcome::Consumed);
        assert_eq!(outcome.generation(), 2);
    }

    #[test]
    fn ip_cap_thirty_rotating_devices_then_closure_not_called() {
        let w = world();
        let endpoint = w.endpoint();
        let composite = w.composite(&endpoint);
        let scope = scope_at(&w.recipient_fx, 0);
        let calls = Cell::new(0);
        for i in 0..IP_CAP as u32 {
            assert_invalid(present_none(&composite, &scope, 100 + i, 7, 300, &calls).unwrap_err());
        }
        assert_eq!(calls.get(), IP_CAP);
        assert_invalid(present_none(&composite, &scope, 999, 7, 300, &calls).unwrap_err());
        assert_eq!(calls.get(), IP_CAP);
        assert_eq!(w.fence(&endpoint, 300), 1);
    }

    #[test]
    fn known_unknown_none_burn_same_eleventh_correct_rejected() {
        // known (assertion sai invite_id, store từ chối),
        // recipient lệch và unknown/None đốt quota như nhau:
        // 3 + 3 + 4 = chạm trần thiết bị, lần 11 mã đúng vẫn
        // chối generic, closure không gọi, lời mời nguyên.
        let w = world();
        let endpoint = w.endpoint();
        let composite = w.composite(&endpoint);
        let scope = scope_at(&w.recipient_fx, 0);
        let calls = Cell::new(0);
        for i in 0..3u32 {
            assert_invalid(
                composite
                    .present_invite(&scope, device_key(1), ip_key(100 + i), at(300), |_| {
                        calls.set(calls.get() + 1);
                        Some(assertion(
                            w.owner.space,
                            InviteId::new(),
                            &w.recipient_fx,
                            JoinAttemptId::new(),
                        ))
                    })
                    .unwrap_err(),
            );
        }
        for i in 0..3u32 {
            assert_invalid(
                composite
                    .present_invite(&scope, device_key(1), ip_key(200 + i), at(300), |_| {
                        calls.set(calls.get() + 1);
                        Some(assertion_for(
                            w.owner.space,
                            w.invite_id,
                            w.owner.owner,
                            JoinAttemptId::new(),
                            JoinEligibility::Eligible,
                        ))
                    })
                    .unwrap_err(),
            );
        }
        for i in 0..4u32 {
            assert_invalid(present_none(&composite, &scope, 1, 300 + i, 300, &calls).unwrap_err());
        }
        assert_eq!(calls.get(), DEVICE_CAP);
        assert_eq!(w.fence(&endpoint, 300), 1);
        assert_invalid(
            composite
                .present_invite(&scope, device_key(1), ip_key(999), at(300), |_| {
                    calls.set(calls.get() + 1);
                    Some(assertion(
                        w.owner.space,
                        w.invite_id,
                        &w.recipient_fx,
                        JoinAttemptId::new(),
                    ))
                })
                .unwrap_err(),
        );
        assert_eq!(calls.get(), DEVICE_CAP, "lần 11 closure không gọi");
        assert_eq!(w.fence(&endpoint, 300), 1);
    }

    #[test]
    fn success_does_not_reset_and_exact_retry_counts_each_presentation() {
        let w = world();
        let endpoint = w.endpoint();
        let composite = w.composite(&endpoint);
        let scope = scope_at(&w.recipient_fx, 0);
        let attempt = JoinAttemptId::new();
        // Tiêu hao thật (mốc 1), exact-retry cùng attempt trả
        // Retry nhưng vẫn đếm mốc 2 — không bypass/probe-ack.
        let consumed = composite
            .present_invite(&scope, device_key(1), ip_key(1), at(300), |_| {
                Some(assertion(
                    w.owner.space,
                    w.invite_id,
                    &w.recipient_fx,
                    attempt,
                ))
            })
            .unwrap();
        assert_eq!(consumed.outcome(), ConsumeOutcome::Consumed);
        let retry = composite
            .present_invite(&scope, device_key(1), ip_key(2), at(300), |_| {
                Some(assertion(
                    w.owner.space,
                    w.invite_id,
                    &w.recipient_fx,
                    attempt,
                ))
            })
            .unwrap();
        assert_eq!(retry.generation(), 2);
        assert_eq!(
            retry.outcome(),
            ConsumeOutcome::Retry {
                outcome: JoinOutcome::Pending
            }
        );
        // 8 lần None nữa chạm trần 10: thành công + Retry
        // không reset/hoàn quota.
        let calls = Cell::new(0);
        for i in 0..(DEVICE_CAP - 2) as u32 {
            assert_invalid(present_none(&composite, &scope, 1, 100 + i, 300, &calls).unwrap_err());
        }
        assert_eq!(calls.get(), DEVICE_CAP - 2);
        // Cạn quota: exact-retry lẽ ra Retry vẫn generic
        // Invalid, closure không gọi, fence nguyên.
        assert_invalid(
            composite
                .present_invite(&scope, device_key(1), ip_key(999), at(300), |_| {
                    calls.set(calls.get() + 1);
                    Some(assertion(
                        w.owner.space,
                        w.invite_id,
                        &w.recipient_fx,
                        attempt,
                    ))
                })
                .unwrap_err(),
        );
        assert_eq!(calls.get(), DEVICE_CAP - 2);
        assert_eq!(w.fence(&endpoint, 300), 2);
    }

    #[test]
    fn stale_scope_does_not_burn_quota_closure_not_called() {
        let w = world();
        let endpoint = w.endpoint();
        let composite = w.composite(&endpoint);
        // Scope verified at(-3_301): tuổi 3_601 > MAX_AGE ở
        // at(300) — stale chối trước admission.
        let stale_scope = scope_at(&w.recipient_fx, -3_301);
        let calls = Cell::new(0);
        assert_invalid(
            composite
                .present_invite(&stale_scope, device_key(1), ip_key(1), at(300), |_| {
                    calls.set(calls.get() + 1);
                    Some(assertion(
                        w.owner.space,
                        w.invite_id,
                        &w.recipient_fx,
                        JoinAttemptId::new(),
                    ))
                })
                .unwrap_err(),
        );
        assert_eq!(calls.get(), 0, "stale thì resolve không gọi");
        assert_eq!(w.fence(&endpoint, 300), 1);
        // Quota nguyên vẹn: đủ DEVICE_CAP admission cho scope
        // tươi cùng khóa, lần kế mới chối.
        let scope = scope_at(&w.recipient_fx, 0);
        for i in 0..DEVICE_CAP as u32 {
            assert_invalid(present_none(&composite, &scope, 1, 100 + i, 300, &calls).unwrap_err());
        }
        assert_eq!(calls.get(), DEVICE_CAP);
        assert_invalid(present_none(&composite, &scope, 1, 999, 300, &calls).unwrap_err());
        assert_eq!(calls.get(), DEVICE_CAP);
    }

    #[test]
    fn recipient_mismatch_and_store_reject_each_burn_one() {
        let w = world();
        let endpoint = w.endpoint();
        let composite = w.composite(&endpoint);
        let scope = scope_at(&w.recipient_fx, 0);
        // Recipient lệch scope: Invalid sau admission, đốt
        // đúng một mốc, fence nguyên.
        assert_invalid(
            composite
                .present_invite(&scope, device_key(1), ip_key(1), at(300), |_| {
                    Some(assertion_for(
                        w.owner.space,
                        w.invite_id,
                        w.owner.owner,
                        JoinAttemptId::new(),
                        JoinEligibility::Eligible,
                    ))
                })
                .unwrap_err(),
        );
        assert_eq!(w.fence(&endpoint, 300), 1);
        assert_one_device_quota_consumed(&composite, &scope, 1, 300);
        // Store từ chối (invite_id sai): Invalid, đốt đúng
        // một mốc trên khóa khác, lời mời thật nguyên.
        assert_invalid(
            composite
                .present_invite(&scope, device_key(2), ip_key(2), at(300), |_| {
                    Some(assertion(
                        w.owner.space,
                        InviteId::new(),
                        &w.recipient_fx,
                        JoinAttemptId::new(),
                    ))
                })
                .unwrap_err(),
        );
        assert_eq!(w.fence(&endpoint, 300), 1);
        assert_one_device_quota_consumed(&composite, &scope, 2, 300);
    }

    #[test]
    fn probe_revoked_burns_one_invalid_store_untouched() {
        // Người nhận máy Revoked: admission cấp, resolve trả
        // assertion đúng, probe chối Invalid — đốt đúng một
        // mốc, kho không chạm, lời mời không bị ăn.
        let (store, bundle_store) = stores();
        let owner = fx();
        setup(&store, &bundle_store, &owner);
        let revoked = fx();
        bundle_store
            .seed_bundle_for_test(revoked_device_bundle(
                revoked.owner,
                DeviceId::new(),
                revoked.device,
                revoked.device,
            ))
            .unwrap();
        ensure_presenter(&store, revoked.owner, revoked.device, revoked.session);
        let issue_limiter =
            InviteIssueRateLimiter::new(InviteIssueRateLimiterLimits::new(4096).unwrap());
        let generation_limiter =
            InviteGenerationRateLimiter::new(InviteGenerationRateLimiterLimits::new(4096).unwrap());
        let endpoint = InviteEndpoint::new(
            &store,
            &bundle_store,
            &issue_limiter,
            &generation_limiter,
            MAX_AGE,
        );
        let invite_id = endpoint
            .issue_invite(&scope_at(&owner, 0), space_bundle(&owner), 0, at(100))
            .unwrap()
            .invite_id();
        let limiter = presentation_limiter();
        let composite = InvitePresentationEndpoint::new(&limiter, &endpoint, MAX_AGE);
        let scope = scope_at(&revoked, 0);
        let calls = Cell::new(0);
        assert_invalid(
            composite
                .present_invite(&scope, device_key(1), ip_key(1), at(300), |_| {
                    calls.set(calls.get() + 1);
                    Some(assertion(
                        owner.space,
                        invite_id,
                        &revoked,
                        JoinAttemptId::new(),
                    ))
                })
                .unwrap_err(),
        );
        assert_eq!(calls.get(), 1, "resolve đúng một lần sau admission");
        assert_eq!(
            endpoint
                .generation(&scope_at(&owner, 0), space_bundle(&owner), at(300))
                .unwrap(),
            1,
            "fence nguyên, kho không chạm"
        );
        assert_one_device_quota_consumed(&composite, &scope, 1, 300);
        // Lời mời chưa bị ăn: người nhận Active khác tiêu hao
        // trực tiếp qua endpoint (bypass composite, residual
        // doc module).
        let other = recipient(&store, &bundle_store);
        let outcome = endpoint
            .consume_invite(
                &scope_at(&other, 0),
                assertion(owner.space, invite_id, &other, JoinAttemptId::new()),
                at(300),
            )
            .unwrap();
        assert_eq!(outcome.outcome(), ConsumeOutcome::Consumed);
    }

    #[test]
    fn join_limit_pass_through_after_admission_exhausted_masks_it() {
        let w = world();
        let endpoint = w.endpoint();
        let composite = w.composite(&endpoint);
        let scope = scope_at(&w.recipient_fx, 0);
        let attempt = JoinAttemptId::new();
        // Sau admission + resolve + bind + eligibility:
        // JoinLimitReached pass-through, không tiêu hao,
        // fence nguyên, quota đốt một mốc.
        assert_join_limit(
            composite
                .present_invite(&scope, device_key(1), ip_key(1), at(300), |_| {
                    Some(assertion_for(
                        w.owner.space,
                        w.invite_id,
                        w.recipient_fx.owner,
                        attempt,
                        JoinEligibility::JoinLimitReached,
                    ))
                })
                .unwrap_err(),
        );
        assert_eq!(w.fence(&endpoint, 300), 1);
        // Đốt nốt quota thiết bị: cạn quota che join-limit —
        // generic Invalid, closure không gọi.
        let calls = Cell::new(0);
        for i in 0..(DEVICE_CAP - 1) as u32 {
            assert_invalid(present_none(&composite, &scope, 1, 100 + i, 300, &calls).unwrap_err());
        }
        assert_invalid(
            composite
                .present_invite(&scope, device_key(1), ip_key(999), at(300), |_| {
                    calls.set(calls.get() + 1);
                    Some(assertion_for(
                        w.owner.space,
                        w.invite_id,
                        w.recipient_fx.owner,
                        attempt,
                        JoinEligibility::JoinLimitReached,
                    ))
                })
                .unwrap_err(),
        );
        assert_eq!(calls.get(), DEVICE_CAP - 1);
        assert_eq!(w.fence(&endpoint, 300), 1);
        // Khóa tươi + eligible cùng attempt: tiêu hao được.
        let outcome = composite
            .present_invite(&scope, device_key(2), ip_key(999), at(300), |_| {
                Some(assertion(
                    w.owner.space,
                    w.invite_id,
                    &w.recipient_fx,
                    attempt,
                ))
            })
            .unwrap();
        assert_eq!(outcome.outcome(), ConsumeOutcome::Consumed);
    }

    #[test]
    fn quota_exhausted_cancel_still_works_generation_issue_buckets_independent() {
        let w = world();
        let endpoint = w.endpoint();
        let composite = w.composite(&endpoint);
        let scope = scope_at(&w.recipient_fx, 0);
        let calls = Cell::new(0);
        for i in 0..DEVICE_CAP as u32 {
            assert_invalid(present_none(&composite, &scope, 1, 100 + i, 300, &calls).unwrap_err());
        }
        assert_invalid(present_none(&composite, &scope, 1, 999, 300, &calls).unwrap_err());
        assert_eq!(calls.get(), DEVICE_CAP);
        // Cạn quota trình mã: bucket đọc fence độc lập vẫn
        // đọc được, hủy vẫn qua (cấm gác cancel bằng limiter
        // trình mã), bucket phát hành độc lập vẫn phát hành.
        assert_eq!(w.fence(&endpoint, 300), 1);
        let cancelled = endpoint
            .cancel_invite(
                &scope_at(&w.owner, 0),
                ServerResolvedInviteCancelAssertion::from_server_resolved_invite_cancel(
                    w.owner.space,
                    w.invite_id,
                    w.owner.owner,
                ),
                at(300),
            )
            .unwrap();
        assert_eq!(cancelled.generation(), 2);
        assert_eq!(cancelled.outcome(), CancelOutcome::Cancelled);
        let issued = endpoint
            .issue_invite(&scope_at(&w.owner, 0), space_bundle(&w.owner), 2, at(300))
            .unwrap();
        assert_eq!(issued.generation(), 3);
        assert_ne!(issued.invite_id(), w.invite_id);
    }

    #[test]
    fn panic_in_resolve_consumes_quota_invite_intact_limiter_not_poisoned() {
        let w = world();
        let endpoint = w.endpoint();
        let composite = w.composite(&endpoint);
        let scope = scope_at(&w.recipient_fx, 0);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            composite.present_invite(&scope, device_key(1), ip_key(1), at(300), |_| {
                panic!("resolve panic fixture");
            })
        }));
        assert!(panicked.is_err(), "panic lan ra caller, không catch_unwind");
        assert_eq!(w.fence(&endpoint, 300), 1, "lời mời không bị ăn");
        // Quota đã tiêu và limiter không poison: còn đúng
        // DEVICE_CAP - 1 admission qua resolve rồi mới chối.
        assert_one_device_quota_consumed(&composite, &scope, 1, 300);
        // Lời mời còn nguyên: khóa tươi trình đúng tiêu hao.
        let outcome = composite
            .present_invite(&scope, device_key(2), ip_key(999), at(300), |_| {
                Some(assertion(
                    w.owner.space,
                    w.invite_id,
                    &w.recipient_fx,
                    JoinAttemptId::new(),
                ))
            })
            .unwrap();
        assert_eq!(outcome.outcome(), ConsumeOutcome::Consumed);
    }

    #[test]
    fn stale_none_limiter_errors_indistinguishable() {
        let w = world();
        let endpoint = w.endpoint();
        let composite = w.composite(&endpoint);
        let scope = scope_at(&w.recipient_fx, 0);
        let stale_scope = scope_at(&w.recipient_fx, -3_301);
        let calls = Cell::new(0);
        let stale_error = composite
            .present_invite(&stale_scope, device_key(1), ip_key(1), at(300), |_| None)
            .unwrap_err();
        let none_error = present_none(&composite, &scope, 1, 1, 300, &calls).unwrap_err();
        for i in 0..DEVICE_CAP as u32 {
            let _ = present_none(&composite, &scope, 2, 100 + i, 300, &calls);
        }
        let limiter_error = present_none(&composite, &scope, 2, 999, 300, &calls).unwrap_err();
        for error in [stale_error, none_error, limiter_error] {
            assert_invalid(error);
        }
        assert_eq!(stale_error, none_error);
        assert_eq!(none_error, limiter_error);
        assert_eq!(stale_error.public_code(), limiter_error.public_code());
        assert_eq!(format!("{stale_error:?}"), format!("{limiter_error:?}"));
        assert_eq!(stale_error.to_string(), limiter_error.to_string());
        assert!(std::error::Error::source(&stale_error).is_none());
        assert!(std::error::Error::source(&limiter_error).is_none());
        // Lỗi endpoint phía chủ cũng cùng mã generic, không
        // bao giờ join-limit.
        assert_eq!(
            InviteEndpointError.public_code(),
            InviteConsumeEndpointError::Invalid.public_code()
        );
    }

    #[test]
    fn concurrency_twenty_threads_same_device_exactly_ten_resolve() {
        let w = world();
        let endpoint = w.endpoint();
        let composite = w.composite(&endpoint);
        let scope = scope_at(&w.recipient_fx, 0);
        let resolve_calls = AtomicUsize::new(0);
        let errors = AtomicUsize::new(0);
        std::thread::scope(|threads| {
            for i in 0..20u32 {
                let composite = &composite;
                let scope = &scope;
                let resolve_calls = &resolve_calls;
                let errors = &errors;
                threads.spawn(move || {
                    let result = composite.present_invite(
                        scope,
                        device_key(1),
                        ip_key(100 + i),
                        at(300),
                        |_| {
                            resolve_calls.fetch_add(1, Ordering::SeqCst);
                            None
                        },
                    );
                    assert_invalid(result.unwrap_err());
                    errors.fetch_add(1, Ordering::SeqCst);
                });
            }
        });
        assert_eq!(errors.load(Ordering::SeqCst), 20);
        assert_eq!(
            resolve_calls.load(Ordering::SeqCst),
            DEVICE_CAP,
            "đúng trần thiết bị được admission tới resolve"
        );
        assert_eq!(w.fence(&endpoint, 300), 1);
    }

    #[test]
    fn resolve_reenters_limiter_lock_already_released() {
        // Pin khóa limiter đã nhả trước resolve: admission
        // thô re-enter ngay trong closure phải qua được (giữ
        // Mutex qua resolve là deadlock, test treo). Fixture
        // cố ý vi phạm kỷ luật "closure chỉ resolve" của doc
        // module chỉ để pin thứ tự nhả khóa — không phải
        // wiring được phép, cấm đệ quy/side-effect thật.
        let w = world();
        let endpoint = w.endpoint();
        let composite = w.composite(&endpoint);
        let scope = scope_at(&w.recipient_fx, 0);
        let limiter = &w.limiter;
        assert_invalid(
            composite
                .present_invite(&scope, device_key(1), ip_key(1), at(300), |server_now| {
                    limiter
                        .admit_invite_consume(device_key(2), ip_key(2), server_now)
                        .unwrap();
                    None
                })
                .unwrap_err(),
        );
        assert_eq!(w.fence(&endpoint, 300), 1, "lời mời không bị ăn");
        // Mốc của lần trình ngoài vẫn tiêu đúng một trên
        // khóa thiết bị 1 (re-enter đốt khóa 2 riêng).
        assert_one_device_quota_consumed(&composite, &scope, 1, 300);
    }

    #[test]
    fn debug_redacted() {
        let w = world();
        let endpoint = w.endpoint();
        let composite = w.composite(&endpoint);
        assert_eq!(format!("{composite:?}"), "InvitePresentationEndpoint(..)");
        assert_eq!(format!("{composite:#?}"), "InvitePresentationEndpoint(..)");
    }
}
