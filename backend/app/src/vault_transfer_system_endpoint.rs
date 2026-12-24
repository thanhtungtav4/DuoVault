//! Endpoint hệ thống fake sessionless cho đúng một thao tác
//! chuyển két: [`VaultTransferSystemEndpoint::confirm_relay_cleanup`]
//! xác nhận relay đã xóa vật lý qua hai khẳng định tươi riêng
//! biệt. Đây là đường worker/scheduler dọn dẹp, cố ý **không**
//! bind phiên người dùng: bind phiên user sẽ brick dọn dẹp khi
//! phiên đã chết, và khẳng định dọn relay của domain cũng cố ý
//! không bind phiên.
//!
//! # Hợp đồng
//!
//! - [`VaultTransferSystemEndpoint`] stateless: không store,
//!   không sổ phiên, không scope, không `Default`, không cấu
//!   hình; aggregate [`VaultTransfer`] do tầng gọi giữ và truyền
//!   `&mut`, ảnh chụp thẩm quyền `server_snapshot` do server cấp
//!   độc lập từ hàng tài khoản/sổ thiết bị cùng giao dịch (cấm
//!   chép từ aggregate/request), `server_now` chỉ từ đồng hồ
//!   server (kỷ luật call-site, fake không dựng clock trait),
//!   không bao giờ từ request. Không HTTP/DTO/credential thật,
//!   không nối router/`main`/binary, không persistence aggregate,
//!   không tự thực thi effects: caller thực thi đúng một lần sau
//!   CAS thành công cùng audit/outbox/khử trùng lặp, như endpoint
//!   presenter. Outcome/effects trả nguyên của domain; effects
//!   chứa định danh nên không serialize ra client/DTO/log.
//! - Hai khẳng định riêng, đều theo giá trị và cháy trên mọi
//!   đường kể cả bị chối (thử lại — kể cả exact-retry — luôn cần
//!   hai khẳng định tươi mới): [`VerifiedRelayCleanupWorkerAssertion`]
//!   tầng app (worker/scheduler đã được tầng gọi xác thực nội bộ
//!   và được phép xác nhận dọn đúng thao tác này) và
//!   [`VerifiedRelayCleanupAssertion`] domain (relay đã xóa vật
//!   lý gồm versions/delete markers/partial). Mỗi khẳng định
//!   bind exact `account_id` + `transfer_id` + `operation_id` +
//!   `channel` + `observed_at`/`valid_until`, trường private,
//!   không `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che
//!   toàn bộ. Chữ ký không có ID trần, không
//!   `AuthenticatedScope`/phiên/`Option` bypass (cấm dummy
//!   UUID/`Option` cho scheduler không phiên):
//!   `operation_id` trình domain suy từ khẳng định, không nhận
//!   riêng từ caller, hai khẳng định không ghép chéo được giữa
//!   các tài khoản/chuyển/thao tác/kênh.
//! - Thứ tự kiểm cố định. Tiền-domain, mọi lệch là lỗi generic
//!   duy nhất, không gọi domain, không đổi aggregate và
//!   `operation_id` không bị ghi vào aggregate (thử lại cùng
//!   `operation_id` bằng hai khẳng định tươi được phép; hai
//!   khẳng định đã nộp vẫn cháy): (1) `actor_device_id` của ảnh
//!   chụp phải đúng `None` — `Some` bất kỳ (kể cả máy nguồn/đích
//!   mà domain tự nó chấp nhận cho actor hệ thống, hay thiết bị
//!   thứ ba) đều chối, vì đường này là hệ thống sessionless,
//!   không phải presenter người dùng; (2) đối chiếu chéo exact
//!   worker ↔ cleanup ↔ aggregate ↔ ảnh chụp trên mọi trục đọc
//!   được: tài khoản (bốn phía), chuyển và kênh (hai khẳng định
//!   cùng aggregate), thao tác (hai khẳng định); (3) cửa sổ khẳng
//!   định worker `0 < valid_until - observed_at <=
//!   SYSTEM_EVIDENCE_WINDOW_SECS` (900 giây, hằng CTO domain,
//!   không alias trần 300 của grant/khẳng định xác thực, không
//!   hằng mới) tính checked — tràn là lỗi generic, không panic —
//!   `observed_at <= server_now < valid_until` và sàn
//!   `observed_at >= transfer.last_event_at()`: khẳng định
//!   worker mint trước mốc sự kiện cuối (trước khi cleanup tồn
//!   tại) bị chối tiền-domain dù cửa sổ còn chứa `server_now`,
//!   cùng sàn domain áp cho khẳng định dọn relay. Sau đó đúng
//!   một lần gọi domain `confirm_relay_cleanup` với chính sách
//!   cố định [`VaultTransferPolicy::cto`] (không nhận policy từ
//!   caller: truyền policy là cho phép nới cửa sổ/TTL); không
//!   retry, không gọi lại khi lỗi. Cửa sổ của khẳng định dọn
//!   relay (độ dài không vượt trần chính sách, chứa `server_now`,
//!   không quan sát trước mốc sự kiện cuối) do domain kiểm trong
//!   lần gọi duy nhất đó; khẳng định domain không expose getter
//!   hai mốc nên endpoint không đối chiếu hai cửa sổ bằng nhau
//!   từng mốc — mỗi cửa sổ tự bị chặn trần 900 và chứa
//!   `server_now`, và đó là giới hạn ghi rõ, không diễn đạt quá.
//! - Ngữ nghĩa domain giữ nguyên, không siết không nới ngoài
//!   actor `None` ở trên: `Pending -> Confirmed` ở pha
//!   terminal/`Completed` và `ReceivedVerified`/`PromotePending`,
//!   chỉ audit `RelayCleanupConfirmed`, `generation` tăng một;
//!   exact-retry còn là thao tác cuối nhận `AlreadyApplied`
//!   (vẫn cần hai khẳng định tươi + actor `None`), lặp bằng thao
//!   tác mới khi đã `Confirmed` là `NoChange` không ghi; dọn dẹp
//!   vẫn chạy khi tài khoản `Inactive`/chờ đổi email/khóa phòng
//!   thủ theo đường cleanup của domain; chỉ `Unknown` ở trạng
//!   thái tài khoản/hạn chế là fail-closed — trust nguồn/đích,
//!   con trỏ máy chính và trục chuyển-khác-đang-hoạt không được
//!   xét ở đường cleanup này (nhất quán `actor_trust` của ảnh
//!   chụp vẫn do domain kiểm). Ack chéo đường domain trực tiếp
//!   actor `Some` với đường hệ thống actor `None` có fingerprint
//!   khác nên cùng `operation_id` chối generic: đối soát bằng
//!   operation mới nhận `NoChange`, tránh retry vô hạn cùng
//!   operation. Mọi lỗi — lệch tiền-domain và toàn
//!   bộ lỗi domain (pha/`NotRequired`, ảnh chụp stale, đồng hồ
//!   lùi, cửa sổ khẳng định dọn, thẩm quyền, xung đột thao tác)
//!   — ánh xạ vào một [`VaultTransferEndpointError`] duy nhất,
//!   `public_code` generic `vault.transfer_not_available` khớp
//!   hằng contracts, không `source()` lộ lỗi trong,
//!   `Debug`/`Display` một nhãn che, không ID/mốc thời gian:
//!   không phân biệt được từ ngoài tài khoản/chuyển/pha có tồn
//!   tại hay không.
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_system_endpoint::VerifiedRelayCleanupWorkerAssertion;
//! fn clone_assertion(assertion: VerifiedRelayCleanupWorkerAssertion) {
//!     let _ = assertion.clone();
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_system_endpoint::VerifiedRelayCleanupWorkerAssertion;
//! let _assertion = VerifiedRelayCleanupWorkerAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_system_endpoint::VaultTransferSystemEndpoint;
//! let _endpoint = VaultTransferSystemEndpoint::default();
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_system_endpoint::VaultTransferSystemEndpoint;
//! use duovault_domain::ids::AccountId;
//! fn raw_id(endpoint: &VaultTransferSystemEndpoint, account: AccountId) {
//!     let _ = endpoint.confirm_relay_cleanup(todo!(), account, todo!(), todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::AuthenticatedScope;
//! use duovault_app::vault_transfer_system_endpoint::VaultTransferSystemEndpoint;
//! fn scoped(endpoint: &VaultTransferSystemEndpoint, scope: AuthenticatedScope) {
//!     let _ = endpoint.confirm_relay_cleanup(todo!(), scope, todo!(), todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::vault_transfer_system_endpoint::VaultTransferSystemEndpoint;
//! fn option_bypass(endpoint: &VaultTransferSystemEndpoint) {
//!     let _ = endpoint.confirm_relay_cleanup(todo!(), None, todo!(), todo!(), todo!());
//! }
//! ```
//!
//! # Giới hạn trung thực / residual G1
//!
//! - Fake: mint cả hai khẳng định vẫn là kỷ luật call-site phía
//!   server — bất kỳ mã server nào cũng mint được, endpoint
//!   không tự xác thực worker/scheduler nào và không tự xác
//!   minh relay đã xóa; cấm diễn đạt "worker đã xác thực thật"
//!   hay "relay đã xóa thật" từ phần này. Ảnh chụp thẩm quyền
//!   fake là server-asserted; G1 thật suy từ hàng tài khoản/sổ
//!   thiết bị trong cùng transaction/CAS với aggregate. Caller
//!   giữ aggregate và vẫn gọi thẳng domain công khai được ngoài
//!   endpoint (kể cả với actor máy nguồn/đích mà endpoint này
//!   chối): endpoint là kỷ luật call-site, không phải hàng rào
//!   duy nhất. CAS/audit/outbox/khử trùng lặp vĩnh viễn
//!   `(account_id, operation UUID)` là nghĩa vụ caller, fake này
//!   không làm; timing side-channel/rate-limit chưa xử lý.
//! - BLOCK sub-scope chưa đóng: xác thực nội bộ worker/scheduler
//!   sessionless thật (G1), xác minh xóa relay thật, và
//!   effectuate sessionless vẫn là BLOCK riêng (cấm dummy
//!   UUID/`Option` bypass); các thao tác hệ thống còn lại
//!   (observe/fail/invalidate) cố ý hoãn, chưa có endpoint hệ
//!   thống, không suy ra từ phần này. Không tick gate/nâng
//!   AC/khóa crypto, không phải bằng chứng G1/production.

use std::fmt;

use duovault_domain::cto_policy::SYSTEM_EVIDENCE_WINDOW_SECS;
use duovault_domain::ids::{AccountId, VaultTransferId, VaultTransferOperationId};
use duovault_domain::invite::UnixSeconds;
use duovault_domain::vault_transfer::{
    VaultTransfer, VaultTransferChannel, VaultTransferOutcome, VaultTransferPolicy,
    VaultTransferSnapshot, VerifiedRelayCleanupAssertion,
};

use crate::vault_transfer_endpoint::VaultTransferEndpointError;

/// Khẳng định phía server rằng worker/scheduler dọn dẹp nội bộ
/// đã được xác thực và được phép xác nhận dọn relay cho đúng bộ
/// tài khoản/chuyển/thao tác/kênh trong cửa sổ
/// `[observed_at, valid_until)`. Trường private, không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che toàn bộ,
/// tiêu hao theo giá trị kể cả khi bị chối; đường dựng duy nhất
/// [`VerifiedRelayCleanupWorkerAssertion::from_server_verification`].
/// Không bind phiên người dùng/`AuthenticatedScope` (sessionless
/// cố ý), không chứa credential/token/IP/danh tính worker.
///
/// Khẳng định tự thân **không phải bằng chứng mật mã** và không
/// chứng minh worker nào đã xác thực thật: bất kỳ mã phía server
/// nào cũng mint được. Chỉ mint sau xác thực nội bộ
/// worker/scheduler thật ở tầng gọi tương lai, không mint từ
/// ID/mốc máy khách hay request tự khai; hôm nay là fake, cấm
/// diễn đạt "worker đã xác thực thật". Nó cũng không thay
/// [`VerifiedRelayCleanupAssertion`]: khẳng định worker nói
/// *ai được phép xác nhận*, khẳng định dọn relay nói *relay đã
/// xóa vật lý* — endpoint đòi cả hai, bind exact cùng bộ trục.
pub struct VerifiedRelayCleanupWorkerAssertion {
    account_id: AccountId,
    transfer_id: VaultTransferId,
    operation_id: VaultTransferOperationId,
    channel: VaultTransferChannel,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedRelayCleanupWorkerAssertion {
    /// Mint khẳng định sau khi tầng gọi đã xác thực nội bộ
    /// worker/scheduler dọn dẹp phía server và chốt đúng
    /// tài khoản/chuyển/thao tác/kênh nó được phép xác nhận,
    /// với `observed_at` là giờ server xác thực.
    #[must_use]
    pub const fn from_server_verification(
        account_id: AccountId,
        transfer_id: VaultTransferId,
        operation_id: VaultTransferOperationId,
        channel: VaultTransferChannel,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            transfer_id,
            operation_id,
            channel,
            observed_at,
            valid_until,
        }
    }
}

impl fmt::Debug for VerifiedRelayCleanupWorkerAssertion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifiedRelayCleanupWorkerAssertion(..)")
    }
}

/// Endpoint hệ thống fake sessionless cho
/// `confirm_relay_cleanup` (hợp đồng ở doc module). Stateless:
/// không store/phiên/scope/cấu hình, không `Default`.
pub struct VaultTransferSystemEndpoint;

impl fmt::Debug for VaultTransferSystemEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultTransferSystemEndpoint(..)")
    }
}

impl VaultTransferSystemEndpoint {
    /// Dựng endpoint stateless; không `Default` để việc dựng
    /// luôn tường minh như các endpoint fake khác.
    #[must_use]
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self
    }

    /// Xác nhận relay đã xóa vật lý qua hai khẳng định tươi bind
    /// exact cùng tài khoản/chuyển/thao tác/kênh, ảnh chụp actor
    /// `None`, chính sách CTO cố định, đúng một lần gọi domain.
    /// Hai khẳng định cháy theo giá trị trên mọi đường, kể cả
    /// exact-retry (thử lại cần khẳng định tươi mới).
    ///
    /// # Errors
    ///
    /// [`VaultTransferEndpointError`] generic duy nhất cho mọi
    /// nguyên nhân (doc module): lệch tiền-domain không gọi
    /// domain/không đổi aggregate/`operation_id` không bị ghi,
    /// lỗi domain ánh xạ generic không source/ID/mốc.
    pub fn confirm_relay_cleanup(
        &self,
        transfer: &mut VaultTransfer,
        worker_assertion: VerifiedRelayCleanupWorkerAssertion,
        cleanup_assertion: VerifiedRelayCleanupAssertion,
        server_snapshot: &VaultTransferSnapshot,
        server_now: UnixSeconds,
    ) -> Result<VaultTransferOutcome, VaultTransferEndpointError> {
        // Tiền-domain (1)+(2): actor hệ thống đúng None và đối
        // chiếu chéo exact worker ↔ cleanup ↔ aggregate ↔ ảnh
        // chụp. Chỉ đọc aggregate; mọi lệch generic, không gọi
        // domain nên operation_id chưa bị ghi/cháy trong
        // aggregate, thử lại cùng operation_id bằng khẳng định
        // tươi được phép.
        if server_snapshot.actor_device_id().is_some()
            || worker_assertion.account_id != cleanup_assertion.account_id()
            || worker_assertion.account_id != transfer.account_id()
            || worker_assertion.account_id != server_snapshot.account_id()
            || worker_assertion.transfer_id != cleanup_assertion.transfer_id()
            || worker_assertion.transfer_id != transfer.transfer_id()
            || worker_assertion.operation_id != cleanup_assertion.operation_id()
            || worker_assertion.channel != cleanup_assertion.channel()
            || worker_assertion.channel != transfer.channel()
        {
            return Err(VaultTransferEndpointError);
        }
        // Tiền-domain (3): cửa sổ khẳng định worker đúng trần
        // bằng chứng hệ thống CTO, chứa server_now và quan sát
        // không trước mốc sự kiện cuối của aggregate (khẳng định
        // mint trước khi cleanup tồn tại không qua được dù cửa
        // sổ còn chứa server_now), checked không panic. Cửa sổ
        // khẳng định dọn relay do domain kiểm trong lần gọi duy
        // nhất dưới đây, với cùng sàn mốc sự kiện cuối.
        let window = worker_assertion
            .valid_until
            .get()
            .checked_sub(worker_assertion.observed_at.get())
            .ok_or(VaultTransferEndpointError)?;
        if window <= 0 || window > SYSTEM_EVIDENCE_WINDOW_SECS {
            return Err(VaultTransferEndpointError);
        }
        if worker_assertion.observed_at < transfer.last_event_at()
            || server_now < worker_assertion.observed_at
            || server_now >= worker_assertion.valid_until
        {
            return Err(VaultTransferEndpointError);
        }
        // Đúng một lần gọi domain: operation_id suy từ khẳng
        // định (đã đối chiếu hai khẳng định khớp nhau), policy
        // CTO cố định trong endpoint, mọi lỗi domain generic.
        transfer
            .confirm_relay_cleanup(
                worker_assertion.operation_id,
                cleanup_assertion,
                server_snapshot,
                VaultTransferPolicy::cto(),
                server_now,
            )
            .map_err(|_| VaultTransferEndpointError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use duovault_domain::ids::{DeviceId, SensitiveOperationId, VaultSnapshotId};
    use duovault_domain::lease::AccountState;
    use duovault_domain::sensitive_action::{
        AccountRestriction, DeviceTrustState, GrantSessionBinding, ReauthenticationMethod,
        SensitiveAction, SensitiveActionContext, SensitiveActionPolicy, SensitiveGrantBinding,
        SessionAuthentication, VerifiedReauthentication, authorize_sensitive_action,
    };
    use duovault_domain::vault_transfer::{
        OtherActiveVaultTransfer, RelayCleanupState, VaultTransferAuditKind,
        VaultTransferCancelReason, VaultTransferEffect, VaultTransferPhase,
        VerifiedRelayStoredAssertion, VerifiedVaultPairingAssertion,
        VerifiedVaultReceiptIntegrityAssertion,
    };
    use uuid::Uuid;

    const T0: i64 = 1_700_000_000;
    const TOTAL: u64 = 100;

    fn at(offset: i64) -> UnixSeconds {
        UnixSeconds::new(T0 + offset)
    }

    #[derive(Clone, Copy)]
    struct Fx {
        account: AccountId,
        other_account: AccountId,
        source: DeviceId,
        destination: DeviceId,
        third: DeviceId,
        transfer_id: VaultTransferId,
        vault_snapshot: VaultSnapshotId,
    }

    fn fx() -> Fx {
        Fx {
            account: AccountId::new(),
            other_account: AccountId::new(),
            source: DeviceId::new(),
            destination: DeviceId::new(),
            third: DeviceId::new(),
            transfer_id: VaultTransferId::new(),
            vault_snapshot: VaultSnapshotId::new(),
        }
    }

    fn source_binding() -> GrantSessionBinding {
        GrantSessionBinding::from_server_session(Uuid::from_u128(0x534f_5552_4345_0001)).unwrap()
    }

    fn destination_binding() -> GrantSessionBinding {
        GrantSessionBinding::from_server_session(Uuid::from_u128(0x4445_5354_0000_0001)).unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    fn snap_custom(
        f: &Fx,
        account: AccountId,
        state: AccountState,
        restriction: AccountRestriction,
        actor: Option<DeviceId>,
        actor_trust_override: Option<DeviceTrustState>,
        other: OtherActiveVaultTransfer,
    ) -> VaultTransferSnapshot {
        // actor_trust suy như server: None là Untrusted, nguồn/
        // đích đúng trục của cặp máy, thiết bị thứ ba tin cậy phụ.
        let actor_trust = actor_trust_override.unwrap_or(match actor {
            None => DeviceTrustState::Untrusted,
            Some(device) if device == f.source => DeviceTrustState::TrustedPrimary,
            Some(_) => DeviceTrustState::TrustedSecondary,
        });
        VaultTransferSnapshot::new(
            account,
            state,
            restriction,
            f.source,
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            actor,
            actor_trust,
            other,
        )
    }

    fn snap(f: &Fx, actor: Option<DeviceId>) -> VaultTransferSnapshot {
        snap_custom(
            f,
            f.account,
            AccountState::Active,
            AccountRestriction::None,
            actor,
            None,
            OtherActiveVaultTransfer::ThisTransfer,
        )
    }

    fn snap_system(f: &Fx) -> VaultTransferSnapshot {
        snap(f, None)
    }

    /// Grant qua cổng nhạy cảm thật của domain, bind exact phiên
    /// presenter cho trước, cửa sổ 300 giây từ `now`.
    #[allow(clippy::too_many_arguments)]
    fn grant(
        f: &Fx,
        actor: DeviceId,
        trust: DeviceTrustState,
        action: SensitiveAction,
        operation: VaultTransferOperationId,
        binding: GrantSessionBinding,
        now: i64,
    ) -> duovault_domain::sensitive_action::SensitiveActionGrant {
        authorize_sensitive_action(
            SensitiveActionContext {
                account_id: f.account,
                account_state: AccountState::Active,
                device_id: Some(actor),
                device_trust: trust,
                session_authentication: SessionAuthentication::TrustedDevice,
                restriction: AccountRestriction::None,
            },
            action,
            Some(
                VerifiedReauthentication::from_server_verification_with_binding_and_session(
                    f.account,
                    Some(actor),
                    SensitiveOperationId::from_uuid(operation.as_uuid()).unwrap(),
                    action,
                    ReauthenticationMethod::VaultPassword,
                    at(now),
                    at(now + 300),
                    SensitiveGrantBinding {
                        param_digest: [1; 32],
                        fence_digest: [2; 32],
                        audience_digest: [3; 32],
                        digest_version: 1,
                    },
                    Some(binding),
                ),
            ),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            at(now),
        )
        .unwrap()
    }

    fn create(f: &Fx, channel: VaultTransferChannel) -> VaultTransfer {
        let operation = VaultTransferOperationId::new();
        let pairing = VerifiedVaultPairingAssertion::from_server_verification_with_session(
            f.account,
            f.transfer_id,
            operation,
            f.source,
            f.destination,
            channel,
            f.vault_snapshot,
            TOTAL,
            TOTAL,
            [9; 32],
            channel != VaultTransferChannel::Local,
            false,
            at(100),
            at(400),
            source_binding(),
        );
        let snapshot = snap_custom(
            f,
            f.account,
            AccountState::Active,
            AccountRestriction::None,
            Some(f.source),
            None,
            OtherActiveVaultTransfer::None,
        );
        VaultTransfer::create(
            f.transfer_id,
            operation,
            grant(
                f,
                f.source,
                DeviceTrustState::TrustedPrimary,
                SensitiveAction::TransferVault {
                    destination_device: f.destination,
                },
                operation,
                source_binding(),
                100,
            ),
            pairing,
            &snapshot,
            source_binding(),
            VaultTransferPolicy::cto(),
            at(100),
        )
        .unwrap()
        .transfer
    }

    fn begin_progress(t: &mut VaultTransfer, f: &Fx, sent: u64) {
        t.begin_transfer(
            VaultTransferOperationId::new(),
            &snap(f, Some(f.source)),
            VaultTransferPolicy::cto(),
            at(110),
        )
        .unwrap();
        t.report_progress(
            VaultTransferOperationId::new(),
            &snap(f, Some(f.source)),
            sent,
            VaultTransferPolicy::cto(),
            at(120),
        )
        .unwrap();
    }

    /// Kênh relay thời gian thực đã gửi byte rồi hủy: terminal
    /// `Cancelled`, cleanup `Pending`, mốc sự kiện cuối 130.
    fn cancelled_pending() -> (Fx, VaultTransfer) {
        let f = fx();
        let mut t = create(&f, VaultTransferChannel::RealtimeRelay);
        begin_progress(&mut t, &f, 40);
        t.cancel(
            VaultTransferOperationId::new(),
            VaultTransferCancelReason::UserCancelled,
            &snap(&f, Some(f.source)),
            VaultTransferPolicy::cto(),
            at(130),
        )
        .unwrap();
        assert_eq!(t.phase(), VaultTransferPhase::Cancelled);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
        (f, t)
    }

    /// Lưu tạm đã nhận đủ xác minh: `ReceivedVerified`, cleanup
    /// `Pending` phát xóa từ confirm, mốc sự kiện cuối 160.
    fn received_verified() -> (Fx, VaultTransfer) {
        let f = fx();
        let mut t = create(&f, VaultTransferChannel::StoreAndForward);
        begin_progress(&mut t, &f, TOTAL);
        let stored_operation = VaultTransferOperationId::new();
        t.mark_stored(
            stored_operation,
            VerifiedRelayStoredAssertion::from_server_verification_with_session(
                f.account,
                f.transfer_id,
                stored_operation,
                f.vault_snapshot,
                TOTAL,
                at(130),
                at(430),
                source_binding(),
            ),
            &snap(&f, Some(f.source)),
            source_binding(),
            VaultTransferPolicy::cto(),
            at(130),
        )
        .unwrap();
        t.begin_receipt(
            VaultTransferOperationId::new(),
            &snap(&f, Some(f.destination)),
            VaultTransferPolicy::cto(),
            at(140),
        )
        .unwrap();
        t.report_progress(
            VaultTransferOperationId::new(),
            &snap(&f, Some(f.destination)),
            TOTAL,
            VaultTransferPolicy::cto(),
            at(150),
        )
        .unwrap();
        let confirm_operation = VaultTransferOperationId::new();
        t.confirm_receipt(
            confirm_operation,
            VerifiedVaultReceiptIntegrityAssertion::from_server_verification_with_session(
                f.account,
                f.transfer_id,
                confirm_operation,
                f.destination,
                f.vault_snapshot,
                TOTAL,
                at(160),
                at(460),
                destination_binding(),
            ),
            &snap(&f, Some(f.destination)),
            destination_binding(),
            VaultTransferPolicy::cto(),
            at(160),
        )
        .unwrap();
        assert_eq!(t.phase(), VaultTransferPhase::ReceivedVerified);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
        (f, t)
    }

    fn promote_pending() -> (Fx, VaultTransfer) {
        let (f, mut t) = received_verified();
        let operation = VaultTransferOperationId::new();
        t.initiate_promotion(
            operation,
            grant(
                &f,
                f.destination,
                DeviceTrustState::TrustedSecondary,
                SensitiveAction::PromoteVaultTransfer {
                    destination_device: f.destination,
                },
                operation,
                destination_binding(),
                161,
            ),
            &snap(&f, Some(f.destination)),
            destination_binding(),
            VaultTransferPolicy::cto(),
            at(161),
        )
        .unwrap();
        assert_eq!(t.phase(), VaultTransferPhase::PromotePending);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Pending);
        (f, t)
    }

    fn worker(
        account: AccountId,
        transfer_id: VaultTransferId,
        operation: VaultTransferOperationId,
        channel: VaultTransferChannel,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> VerifiedRelayCleanupWorkerAssertion {
        VerifiedRelayCleanupWorkerAssertion::from_server_verification(
            account,
            transfer_id,
            operation,
            channel,
            observed_at,
            valid_until,
        )
    }

    fn cleanup(
        account: AccountId,
        transfer_id: VaultTransferId,
        operation: VaultTransferOperationId,
        channel: VaultTransferChannel,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> VerifiedRelayCleanupAssertion {
        VerifiedRelayCleanupAssertion::from_server_verification(
            account,
            transfer_id,
            operation,
            channel,
            observed_at,
            valid_until,
        )
    }

    fn fresh_worker(
        f: &Fx,
        operation: VaultTransferOperationId,
        channel: VaultTransferChannel,
        now: i64,
    ) -> VerifiedRelayCleanupWorkerAssertion {
        worker(
            f.account,
            f.transfer_id,
            operation,
            channel,
            at(now),
            at(now + 300),
        )
    }

    fn fresh_cleanup(
        f: &Fx,
        operation: VaultTransferOperationId,
        channel: VaultTransferChannel,
        now: i64,
    ) -> VerifiedRelayCleanupAssertion {
        cleanup(
            f.account,
            f.transfer_id,
            operation,
            channel,
            at(now),
            at(now + 300),
        )
    }

    fn confirm_fresh(
        endpoint: &VaultTransferSystemEndpoint,
        t: &mut VaultTransfer,
        f: &Fx,
        operation: VaultTransferOperationId,
        channel: VaultTransferChannel,
        now: i64,
    ) -> Result<VaultTransferOutcome, VaultTransferEndpointError> {
        endpoint.confirm_relay_cleanup(
            t,
            fresh_worker(f, operation, channel, now),
            fresh_cleanup(f, operation, channel, now),
            &snap_system(f),
            at(now),
        )
    }

    fn state(
        t: &VaultTransfer,
    ) -> (
        VaultTransferPhase,
        RelayCleanupState,
        u64,
        VaultTransferOperationId,
    ) {
        (
            t.phase(),
            t.relay_cleanup_state(),
            t.generation(),
            t.last_operation().id,
        )
    }

    fn assert_generic(error: VaultTransferEndpointError, f: &Fx) {
        assert_eq!(error, VaultTransferEndpointError);
        assert_eq!(error.public_code(), "vault.transfer_not_available");
        assert_eq!(
            error.public_code(),
            duovault_contracts::VAULT_TRANSFER_NOT_AVAILABLE
        );
        assert_eq!(format!("{error:?}"), "VaultTransferEndpointError");
        assert_eq!(format!("{error:#?}"), "VaultTransferEndpointError");
        assert_eq!(error.to_string(), "vault transfer not available");
        for rendered in [format!("{error:?}"), error.to_string()] {
            assert!(!rendered.contains(&f.account.to_string()));
            assert!(!rendered.contains(&f.transfer_id.to_string()));
            assert!(!rendered.contains(&T0.to_string()));
        }
        assert!(std::error::Error::source(&error).is_none());
    }

    fn assert_applied_cleanup(outcome: VaultTransferOutcome) {
        assert_eq!(
            outcome,
            VaultTransferOutcome::Applied {
                effects: vec![VaultTransferEffect::RecordAudit {
                    kind: VaultTransferAuditKind::RelayCleanupConfirmed,
                }],
            }
        );
    }

    #[test]
    fn happy_terminal_pending_to_confirmed_audit_generation_plus_one() {
        let endpoint = VaultTransferSystemEndpoint::new();
        let (f, mut t) = cancelled_pending();
        let generation = t.generation();
        let operation = VaultTransferOperationId::new();
        let outcome = confirm_fresh(
            &endpoint,
            &mut t,
            &f,
            operation,
            VaultTransferChannel::RealtimeRelay,
            200,
        )
        .unwrap();
        assert_applied_cleanup(outcome);
        assert_eq!(t.phase(), VaultTransferPhase::Cancelled);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Confirmed);
        assert_eq!(t.generation(), generation + 1);
        assert_eq!(t.last_operation().id, operation);
    }

    #[test]
    fn happy_received_verified_and_promote_pending_audit_generation_plus_one() {
        let endpoint = VaultTransferSystemEndpoint::new();
        for (f, mut t, phase) in [
            {
                let (f, t) = received_verified();
                (f, t, VaultTransferPhase::ReceivedVerified)
            },
            {
                let (f, t) = promote_pending();
                (f, t, VaultTransferPhase::PromotePending)
            },
        ] {
            let generation = t.generation();
            let outcome = confirm_fresh(
                &endpoint,
                &mut t,
                &f,
                VaultTransferOperationId::new(),
                VaultTransferChannel::StoreAndForward,
                200,
            )
            .unwrap();
            assert_applied_cleanup(outcome);
            assert_eq!(t.phase(), phase);
            assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Confirmed);
            assert_eq!(t.generation(), generation + 1);
        }
    }

    #[test]
    fn inactive_account_cleanup_still_applies_sessionless() {
        // Đường cleanup của domain chấp nhận Inactive: phiên
        // người dùng đã chết/tài khoản không hoạt động không
        // brick dọn dẹp, endpoint không tự siết thêm.
        let endpoint = VaultTransferSystemEndpoint::new();
        let (f, mut t) = cancelled_pending();
        let operation = VaultTransferOperationId::new();
        let snapshot = snap_custom(
            &f,
            f.account,
            AccountState::Inactive,
            AccountRestriction::None,
            None,
            None,
            OtherActiveVaultTransfer::ThisTransfer,
        );
        let outcome = endpoint
            .confirm_relay_cleanup(
                &mut t,
                fresh_worker(&f, operation, VaultTransferChannel::RealtimeRelay, 200),
                fresh_cleanup(&f, operation, VaultTransferChannel::RealtimeRelay, 200),
                &snapshot,
                at(200),
            )
            .unwrap();
        assert_applied_cleanup(outcome);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Confirmed);
    }

    #[test]
    fn actor_some_source_destination_third_rejected_then_fresh_retry_actor_none_succeeds() {
        let endpoint = VaultTransferSystemEndpoint::new();
        let (f, mut t) = cancelled_pending();
        let before = state(&t);
        let operation = VaultTransferOperationId::new();
        for actor in [f.source, f.destination, f.third] {
            let error = endpoint
                .confirm_relay_cleanup(
                    &mut t,
                    fresh_worker(&f, operation, VaultTransferChannel::RealtimeRelay, 200),
                    fresh_cleanup(&f, operation, VaultTransferChannel::RealtimeRelay, 200),
                    &snap(&f, Some(actor)),
                    at(200),
                )
                .unwrap_err();
            assert_generic(error, &f);
            assert_eq!(state(&t), before);
        }
        // Cùng operation_id, hai khẳng định tươi, actor None:
        // operation chưa cháy ở các lượt chối tiền-domain.
        let outcome = confirm_fresh(
            &endpoint,
            &mut t,
            &f,
            operation,
            VaultTransferChannel::RealtimeRelay,
            200,
        )
        .unwrap();
        assert_applied_cleanup(outcome);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Confirmed);
    }

    #[test]
    fn cross_mismatch_each_axis_rejected_generic_state_unchanged() {
        let endpoint = VaultTransferSystemEndpoint::new();
        let (f, mut t) = cancelled_pending();
        let before = state(&t);
        let operation = VaultTransferOperationId::new();
        let other_operation = VaultTransferOperationId::new();
        let other_transfer = VaultTransferId::new();
        let channel = VaultTransferChannel::RealtimeRelay;
        let wrong_channel = VaultTransferChannel::StoreAndForward;
        // (worker, cleanup, snapshot) lệch đúng một trục mỗi ca.
        let cases: Vec<(
            VerifiedRelayCleanupWorkerAssertion,
            VerifiedRelayCleanupAssertion,
            VaultTransferSnapshot,
        )> = vec![
            (
                worker(
                    f.other_account,
                    f.transfer_id,
                    operation,
                    channel,
                    at(200),
                    at(500),
                ),
                fresh_cleanup(&f, operation, channel, 200),
                snap_system(&f),
            ),
            (
                fresh_worker(&f, operation, channel, 200),
                cleanup(
                    f.other_account,
                    f.transfer_id,
                    operation,
                    channel,
                    at(200),
                    at(500),
                ),
                snap_system(&f),
            ),
            (
                worker(
                    f.other_account,
                    f.transfer_id,
                    operation,
                    channel,
                    at(200),
                    at(500),
                ),
                cleanup(
                    f.other_account,
                    f.transfer_id,
                    operation,
                    channel,
                    at(200),
                    at(500),
                ),
                snap_system(&f),
            ),
            (
                fresh_worker(&f, operation, channel, 200),
                fresh_cleanup(&f, operation, channel, 200),
                snap_custom(
                    &f,
                    f.other_account,
                    AccountState::Active,
                    AccountRestriction::None,
                    None,
                    None,
                    OtherActiveVaultTransfer::ThisTransfer,
                ),
            ),
            (
                worker(
                    f.account,
                    other_transfer,
                    operation,
                    channel,
                    at(200),
                    at(500),
                ),
                fresh_cleanup(&f, operation, channel, 200),
                snap_system(&f),
            ),
            (
                fresh_worker(&f, operation, channel, 200),
                cleanup(
                    f.account,
                    other_transfer,
                    operation,
                    channel,
                    at(200),
                    at(500),
                ),
                snap_system(&f),
            ),
            (
                worker(
                    f.account,
                    f.transfer_id,
                    other_operation,
                    channel,
                    at(200),
                    at(500),
                ),
                fresh_cleanup(&f, operation, channel, 200),
                snap_system(&f),
            ),
            (
                fresh_worker(&f, operation, channel, 200),
                cleanup(
                    f.account,
                    f.transfer_id,
                    other_operation,
                    channel,
                    at(200),
                    at(500),
                ),
                snap_system(&f),
            ),
            (
                worker(
                    f.account,
                    f.transfer_id,
                    operation,
                    wrong_channel,
                    at(200),
                    at(500),
                ),
                fresh_cleanup(&f, operation, channel, 200),
                snap_system(&f),
            ),
            (
                fresh_worker(&f, operation, channel, 200),
                cleanup(
                    f.account,
                    f.transfer_id,
                    operation,
                    wrong_channel,
                    at(200),
                    at(500),
                ),
                snap_system(&f),
            ),
            (
                worker(
                    f.account,
                    f.transfer_id,
                    operation,
                    wrong_channel,
                    at(200),
                    at(500),
                ),
                cleanup(
                    f.account,
                    f.transfer_id,
                    operation,
                    wrong_channel,
                    at(200),
                    at(500),
                ),
                snap_system(&f),
            ),
            (
                worker(
                    f.account,
                    f.transfer_id,
                    operation,
                    VaultTransferChannel::Local,
                    at(200),
                    at(500),
                ),
                cleanup(
                    f.account,
                    f.transfer_id,
                    operation,
                    VaultTransferChannel::Local,
                    at(200),
                    at(500),
                ),
                snap_system(&f),
            ),
        ];
        for (worker_assertion, cleanup_assertion, snapshot) in cases {
            let error = endpoint
                .confirm_relay_cleanup(
                    &mut t,
                    worker_assertion,
                    cleanup_assertion,
                    &snapshot,
                    at(200),
                )
                .unwrap_err();
            assert_generic(error, &f);
            assert_eq!(state(&t), before);
        }
        // Không ca lệch nào ghi operation vào aggregate: cùng
        // operation_id với hai khẳng định tươi đúng trục thành công.
        let outcome = confirm_fresh(&endpoint, &mut t, &f, operation, channel, 200).unwrap();
        assert_applied_cleanup(outcome);
    }

    #[test]
    fn worker_window_boundaries_and_overflow_rejected_generic() {
        let endpoint = VaultTransferSystemEndpoint::new();
        let (f, mut t) = cancelled_pending();
        let before = state(&t);
        let operation = VaultTransferOperationId::new();
        let channel = VaultTransferChannel::RealtimeRelay;
        // (observed_at, valid_until, server_now) đều phải chối:
        // cửa sổ 0, cửa sổ 901, cửa sổ âm, observed tương lai,
        // now == valid_until, tràn checked_sub.
        let rejected = [
            (at(200), at(200), at(200)),
            (at(200), at(1_101), at(200)),
            (at(300), at(200), at(200)),
            (at(201), at(501), at(200)),
            (at(100), at(200), at(200)),
            (
                UnixSeconds::new(i64::MIN),
                UnixSeconds::new(i64::MAX),
                at(200),
            ),
            (at(-10_000), at(200), at(200)),
        ];
        for (observed_at, valid_until, now) in rejected {
            let error = endpoint
                .confirm_relay_cleanup(
                    &mut t,
                    worker(
                        f.account,
                        f.transfer_id,
                        operation,
                        channel,
                        observed_at,
                        valid_until,
                    ),
                    fresh_cleanup(&f, operation, channel, 200),
                    &snap_system(&f),
                    now,
                )
                .unwrap_err();
            assert_generic(error, &f);
            assert_eq!(state(&t), before);
        }
        // Biên trên đúng 900 và now == observed_at được chấp nhận.
        let outcome = endpoint
            .confirm_relay_cleanup(
                &mut t,
                worker(
                    f.account,
                    f.transfer_id,
                    operation,
                    channel,
                    at(200),
                    at(1_100),
                ),
                fresh_cleanup(&f, operation, channel, 200),
                &snap_system(&f),
                at(200),
            )
            .unwrap();
        assert_applied_cleanup(outcome);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Confirmed);
    }

    #[test]
    fn worker_observed_before_last_event_rejected_then_fresh_retry_same_operation_applies() {
        // PoC: worker mint ở 120, trước khi cleanup tồn tại
        // (hủy ở 130 đặt cleanup Pending, mốc sự kiện cuối 130);
        // cửa sổ [120, 420) vẫn chứa now 200 và khẳng định dọn
        // relay tươi, nhưng observed_at dưới sàn last_event_at
        // nên chối generic tiền-domain, không đổi trạng thái,
        // operation không cháy.
        let endpoint = VaultTransferSystemEndpoint::new();
        let (f, mut t) = cancelled_pending();
        assert_eq!(t.last_event_at(), at(130));
        let before = state(&t);
        let operation = VaultTransferOperationId::new();
        let channel = VaultTransferChannel::RealtimeRelay;
        let error = endpoint
            .confirm_relay_cleanup(
                &mut t,
                worker(
                    f.account,
                    f.transfer_id,
                    operation,
                    channel,
                    at(120),
                    at(420),
                ),
                fresh_cleanup(&f, operation, channel, 200),
                &snap_system(&f),
                at(200),
            )
            .unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&t), before);
        assert_eq!(t.last_event_at(), at(130));

        // Retry tươi cùng operation_id: thành công, rồi
        // exact-retry tươi cùng operation vẫn AlreadyApplied.
        let outcome = confirm_fresh(&endpoint, &mut t, &f, operation, channel, 200).unwrap();
        assert_applied_cleanup(outcome);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Confirmed);
        let confirmed = state(&t);
        let outcome = confirm_fresh(&endpoint, &mut t, &f, operation, channel, 210).unwrap();
        assert_eq!(outcome, VaultTransferOutcome::AlreadyApplied);
        assert_eq!(state(&t), confirmed);

        // Biên sàn: observed_at đúng bằng last_event_at qua.
        let (f, mut t) = cancelled_pending();
        let operation = VaultTransferOperationId::new();
        let outcome = endpoint
            .confirm_relay_cleanup(
                &mut t,
                worker(
                    f.account,
                    f.transfer_id,
                    operation,
                    channel,
                    at(130),
                    at(430),
                ),
                fresh_cleanup(&f, operation, channel, 200),
                &snap_system(&f),
                at(200),
            )
            .unwrap();
        assert_applied_cleanup(outcome);
        assert_eq!(t.relay_cleanup_state(), RelayCleanupState::Confirmed);
    }

    #[test]
    fn cleanup_assertion_window_enforced_by_domain_generic() {
        // Endpoint không đọc được hai mốc của khẳng định dọn
        // relay; domain kiểm cửa sổ của nó trong lần gọi duy
        // nhất: quá dài 901, quan sát trước mốc sự kiện cuối,
        // now == valid_until đều generic, không đổi trạng thái.
        let endpoint = VaultTransferSystemEndpoint::new();
        let (f, mut t) = cancelled_pending();
        let before = state(&t);
        let operation = VaultTransferOperationId::new();
        let channel = VaultTransferChannel::RealtimeRelay;
        for (observed_at, valid_until) in
            [(at(200), at(1_101)), (at(100), at(400)), (at(50), at(200))]
        {
            let error = endpoint
                .confirm_relay_cleanup(
                    &mut t,
                    fresh_worker(&f, operation, channel, 200),
                    cleanup(
                        f.account,
                        f.transfer_id,
                        operation,
                        channel,
                        observed_at,
                        valid_until,
                    ),
                    &snap_system(&f),
                    at(200),
                )
                .unwrap_err();
            assert_generic(error, &f);
            assert_eq!(state(&t), before);
        }
        let outcome = confirm_fresh(&endpoint, &mut t, &f, operation, channel, 200).unwrap();
        assert_applied_cleanup(outcome);
    }

    #[test]
    fn domain_errors_generic_not_required_phase_restriction_unknown_snapshot_stale() {
        let endpoint = VaultTransferSystemEndpoint::new();
        let channel = VaultTransferChannel::RealtimeRelay;

        // NotRequired ở pha terminal kênh Local: không có gì
        // phải dọn, domain chối generic.
        let f = fx();
        let mut local = create(&f, VaultTransferChannel::Local);
        begin_progress(&mut local, &f, 40);
        local
            .cancel(
                VaultTransferOperationId::new(),
                VaultTransferCancelReason::UserCancelled,
                &snap(&f, Some(f.source)),
                VaultTransferPolicy::cto(),
                at(130),
            )
            .unwrap();
        assert_eq!(local.relay_cleanup_state(), RelayCleanupState::NotRequired);
        let before = state(&local);
        let error = confirm_fresh(
            &endpoint,
            &mut local,
            &f,
            VaultTransferOperationId::new(),
            VaultTransferChannel::Local,
            200,
        )
        .unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&local), before);

        // Pha trước nhận (Paired) cleanup NotRequired: generic.
        let f = fx();
        let mut paired = create(&f, channel);
        let before = state(&paired);
        let error = confirm_fresh(
            &endpoint,
            &mut paired,
            &f,
            VaultTransferOperationId::new(),
            channel,
            200,
        )
        .unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&paired), before);

        // Hạn chế Unknown và ảnh chụp stale tự mâu thuẫn
        // (actor None nhưng actor_trust không Untrusted): domain
        // chối generic. Đồng hồ lùi trước mốc sự kiện cuối bị
        // sàn worker tiền-domain chặn trước domain, cùng generic.
        // Mọi ca operation không cháy, thử lại tươi cùng
        // operation thành công.
        let (f, mut t) = cancelled_pending();
        let before = state(&t);
        let operation = VaultTransferOperationId::new();
        let restriction_unknown = snap_custom(
            &f,
            f.account,
            AccountState::Active,
            AccountRestriction::Unknown,
            None,
            None,
            OtherActiveVaultTransfer::ThisTransfer,
        );
        let stale_snapshot = snap_custom(
            &f,
            f.account,
            AccountState::Active,
            AccountRestriction::None,
            None,
            Some(DeviceTrustState::TrustedPrimary),
            OtherActiveVaultTransfer::ThisTransfer,
        );
        for snapshot in [&restriction_unknown, &stale_snapshot] {
            let error = endpoint
                .confirm_relay_cleanup(
                    &mut t,
                    fresh_worker(&f, operation, channel, 200),
                    fresh_cleanup(&f, operation, channel, 200),
                    snapshot,
                    at(200),
                )
                .unwrap_err();
            assert_generic(error, &f);
            assert_eq!(state(&t), before);
        }
        let error = endpoint
            .confirm_relay_cleanup(
                &mut t,
                worker(
                    f.account,
                    f.transfer_id,
                    operation,
                    channel,
                    at(120),
                    at(420),
                ),
                cleanup(
                    f.account,
                    f.transfer_id,
                    operation,
                    channel,
                    at(120),
                    at(420),
                ),
                &snap_system(&f),
                at(120),
            )
            .unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&t), before);

        let outcome = confirm_fresh(&endpoint, &mut t, &f, operation, channel, 200).unwrap();
        assert_applied_cleanup(outcome);
    }

    #[test]
    fn retry_fresh_already_applied_new_operation_no_change_stale_retry_rejected() {
        let endpoint = VaultTransferSystemEndpoint::new();
        let (f, mut t) = cancelled_pending();
        let channel = VaultTransferChannel::RealtimeRelay;
        let operation = VaultTransferOperationId::new();
        let outcome = confirm_fresh(&endpoint, &mut t, &f, operation, channel, 200).unwrap();
        assert_applied_cleanup(outcome);
        let confirmed = state(&t);

        // Exact-retry bằng khẳng định stale (một trong hai cửa
        // sổ không chứa now) vẫn chối generic, không ack.
        let error = endpoint
            .confirm_relay_cleanup(
                &mut t,
                worker(
                    f.account,
                    f.transfer_id,
                    operation,
                    channel,
                    at(200),
                    at(500),
                ),
                fresh_cleanup(&f, operation, channel, 600),
                &snap_system(&f),
                at(600),
            )
            .unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&t), confirmed);
        let error = endpoint
            .confirm_relay_cleanup(
                &mut t,
                fresh_worker(&f, operation, channel, 600),
                cleanup(
                    f.account,
                    f.transfer_id,
                    operation,
                    channel,
                    at(200),
                    at(500),
                ),
                &snap_system(&f),
                at(600),
            )
            .unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&t), confirmed);

        // Exact-retry hai khẳng định tươi: AlreadyApplied,
        // không hiệu ứng, generation/thao tác cuối không đổi.
        let outcome = confirm_fresh(&endpoint, &mut t, &f, operation, channel, 210).unwrap();
        assert_eq!(outcome, VaultTransferOutcome::AlreadyApplied);
        assert_eq!(state(&t), confirmed);

        // Thao tác mới khi đã Confirmed: NoChange không ghi,
        // thao tác cuối vẫn là operation gốc nên exact-retry
        // gốc sau đó vẫn AlreadyApplied.
        let outcome = confirm_fresh(
            &endpoint,
            &mut t,
            &f,
            VaultTransferOperationId::new(),
            channel,
            220,
        )
        .unwrap();
        assert_eq!(outcome, VaultTransferOutcome::NoChange);
        assert_eq!(state(&t), confirmed);
        let outcome = confirm_fresh(&endpoint, &mut t, &f, operation, channel, 230).unwrap();
        assert_eq!(outcome, VaultTransferOutcome::AlreadyApplied);
        assert_eq!(state(&t), confirmed);

        // Retry gốc với actor Some hoặc kênh lệch: generic,
        // không ack AlreadyApplied.
        let error = endpoint
            .confirm_relay_cleanup(
                &mut t,
                fresh_worker(&f, operation, channel, 240),
                fresh_cleanup(&f, operation, channel, 240),
                &snap(&f, Some(f.source)),
                at(240),
            )
            .unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&t), confirmed);
        let error = confirm_fresh(
            &endpoint,
            &mut t,
            &f,
            operation,
            VaultTransferChannel::StoreAndForward,
            240,
        )
        .unwrap_err();
        assert_generic(error, &f);
        assert_eq!(state(&t), confirmed);
    }

    #[test]
    fn debug_redacted_and_public_code_matches_contracts() {
        let endpoint = VaultTransferSystemEndpoint::new();
        assert_eq!(format!("{endpoint:?}"), "VaultTransferSystemEndpoint(..)");
        let f = fx();
        let assertion = fresh_worker(
            &f,
            VaultTransferOperationId::new(),
            VaultTransferChannel::RealtimeRelay,
            200,
        );
        let rendered = format!("{assertion:?}");
        assert_eq!(rendered, "VerifiedRelayCleanupWorkerAssertion(..)");
        assert_eq!(
            format!("{assertion:#?}"),
            "VerifiedRelayCleanupWorkerAssertion(..)"
        );
        for secret in [
            f.account.to_string(),
            f.transfer_id.to_string(),
            T0.to_string(),
        ] {
            assert!(!rendered.contains(&secret));
        }
        assert_generic(VaultTransferEndpointError, &f);
    }
}
