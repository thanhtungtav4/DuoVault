//! Endpoint lời mời fake, hẹp đúng hai thao tác phía chủ space:
//! [`InviteEndpoint::generation`] (đọc fence CAS của ô) và
//! [`InviteEndpoint::issue_invite`] (phát hành lời mời mới, lời mời
//! cũ còn hiệu lực tự bị thay theo ngữ nghĩa `issue_new` của
//! domain). Dữ liệu giả/in-memory qua [`InMemoryDevStore`], chưa
//! nối binary/router/`main`, không phải bằng chứng
//! G1/production/AC nào, không tick gate/nâng AC/khóa crypto.
//!
//! # BLOCK tường minh (không thuộc phần này)
//!
//! Không tiêu hao lời mời (consume), không `replace`, không hủy,
//! không ghi kết cục tham gia, không tạo ô lời mời (insert) ở
//! endpoint; không HTTP/router/DTO, không mã/link mời, không băm
//! mã mời, không eligibility/`join_limit_reached`. Bốn method ô
//! lời mời của kho dev (`insert_invite_slot`,
//! `invite_slot_generation`, `issue_invite`, `consume_invite`) đã
//! thu `pub(crate)`: ngoài crate chỉ còn hai thao tác endpoint
//! này, insert/consume vẫn là đường nội bộ chưa có endpoint.
//! **BLOCK expose HTTP** hai thao tác này khi chưa có xác thực
//! thật, DTO, và rate-limit thật đứng trước: phần fake này
//! **không bịa rate-limit** nào, nên dò fence/phát hành spam
//! (supersede liên tục làm chết lời mời đang hiệu lực) chưa có
//! hàng rào tần suất. Consume tương lai còn bắt buộc bind
//! token/mã mời đã xác thực + eligibility thật trong cùng giao
//! dịch trước khi mở (xem doc [`crate::auth_scope`]).
//!
//! # Hợp đồng
//!
//! - [`InviteEndpoint`] mượn `&`[`InMemoryDevStore`] và
//!   `max_scope_age_secs` tường minh lúc dựng (không `Default`,
//!   không hằng chính sách bịa trong module; trần do cấu hình
//!   server chốt). Chữ ký không có `AccountId` trần: tài khoản
//!   đích suy từ [`AuthenticatedScope`], space/chủ/ngữ cảnh/
//!   deadline suy từ [`ServerResolvedInviteSpace`].
//! - [`ServerResolvedInviteSpace`] là bundle server-resolved:
//!   trường private, `Debug` che, không
//!   `Clone`/`Copy`/`Default`/`Serialize`, constructor
//!   server-named duy nhất
//!   [`ServerResolvedInviteSpace::from_server_resolved_space`],
//!   chứa `space_id` + chủ space + [`SpaceJoinContext`] +
//!   [`InviteDeadlineMode`], tiêu hao theo giá trị trên **mọi**
//!   đường kể cả scope stale/bundle lệch/store từ chối (thử lại
//!   phải resolve bundle tươi). `generation` cũng tiêu hao cả
//!   bundle dù chỉ dùng space/chủ: không có đường đọc fence
//!   bằng `SpaceId` trần.
//! - Một `server_now` duy nhất cho mỗi thao tác, chỉ từ đồng hồ
//!   server, không bao giờ từ máy khách (fake không dựng clock
//!   trait: kỷ luật call-site). Phát hành truyền
//!   `created_at = now = server_now` xuống kho: không giờ
//!   client, không hai mốc lệch nhau, nên `NotYetValid` do
//!   `created_at` tương lai không xảy ra ở đường này. Đồng hồ
//!   server lùi xuống trước `created_at` của lời mời hiện tại
//!   thì domain từ chối `StaleInvite`, ánh xạ generic như mọi
//!   lỗi (dưới); phát hành lại đúng cùng mốc `created_at` thì
//!   không stale và supersede bình thường. Đồng hồ đơn điệu/
//!   NTP là residual vận hành phía server.
//! - Thứ tự cổng cố định mọi thao tác: (1)
//!   `scope.require_fresh(server_now, max_scope_age_secs)`
//!   **trước** mọi lần gọi store; (2) chủ trong bundle phải
//!   bằng `scope.account_id()`, lệch là lỗi generic **không
//!   chạm store**; (3) đúng **một** lần gọi store (kho tự kiểm
//!   phiên presenter theo bộ ba tài khoản/`session_id`/thiết
//!   bị trong critical section của nó theo cùng `server_now`).
//!   Cấm auto-retry, cấm tự refresh `expected_generation` khi
//!   CAS lệch: `expected_generation` là token đồng thời do
//!   caller trình (đọc từ [`InviteEndpoint::generation`] của
//!   chính chủ), không phải authority, và thử lại là quyết
//!   định tường minh của caller với bundle/scope tươi.
//! - Endpoint tự mint `InviteId::new()` **sau** hai cổng trên,
//!   ngay trước lần gọi store duy nhất; caller/máy khách không
//!   trình ID lời mời. Store từ chối thì ID đó cháy, không tái
//!   dùng, không outcome. `InviteId` là định danh nội bộ,
//!   **không phải mã/link mời bí mật**: cấm trả nó ra client
//!   như mã mời, cấm serialize/log outcome; sinh mã mời + lưu
//!   bản băm là phần riêng chưa làm (BLOCK trên).
//! - Thành công phát hành trả [`InviteIssueOutcome`]: trường
//!   private, getter `#[must_use]`, không
//!   `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che, gồm ID
//!   lời mời mới, fence mới sau phát hành và ID lời mời vừa bị
//!   supersede (nếu có) để tầng server tương lai thu hồi
//!   mã/link cũ. Residual idempotency: **không** khóa
//!   idempotency nào ở đây — thử lại một lần phát hành đã
//!   thành công nhưng mất phản hồi sẽ mint ID mới, supersede
//!   lời mời của lần trước và tăng fence thêm 1; caller phải
//!   coi mỗi lần gọi thành công là một lời mời mới thay lời
//!   mời cũ, không phải exact-retry.
//! - Mọi nguyên nhân từ chối gộp một
//!   [`InviteEndpointError`] unit duy nhất, `public_code` đúng
//!   hằng contracts `INVITE_INVALID` (`invite.invalid`): scope
//!   stale/tương lai, bundle lệch chủ, phiên presenter chưa
//!   register/đã thu hồi/hết hạn/sai thiết bị/chưa genesis,
//!   ô không tồn tại, CAS lệch, mọi lỗi domain (không phải
//!   chủ, space không mời được, deadline đã qua, stale do đồng
//!   hồ lùi, tràn mốc thời gian), poison. Cấm pass-through
//!   `StoreError::public_code`/biến thể nào, cấm
//!   `join_limit_reached` ở đường này (không eligibility,
//!   không consume), không mã lỗi mới, không `source()`/ID/mốc
//!   trong lỗi, `Debug`/`Display` một nhãn che.
//!
//! # Giới hạn trung thực / residual
//!
//! - Mint scope/bundle vẫn là kỷ luật call-site phía server:
//!   bất kỳ mã server nào cũng gọi được constructor
//!   server-named, endpoint không tự chứng minh xác thực thật
//!   đã xảy ra hay bundle resolve đúng space/chủ/context/
//!   deadline từ trạng thái server (tương lai: resolve trong
//!   cùng giao dịch với kiểm chủ space, cấm nhận các trường
//!   này từ máy khách). Hàng rào cứng còn lại: bundle lệch
//!   chủ so với scope bị chặn trước store, và domain từ chối
//!   actor không phải chủ ô khi phát hành. Riêng `generation`:
//!   kho không đối chiếu chủ ô với bundle, nên bundle mint sai
//!   (khai chủ là scope nhưng `space_id` của người khác) vẫn
//!   đọc được fence ô đó — chỉ mint discipline chặn, lỗi
//!   generic không xóa oracle này nếu call-site resolve sai.
//! - Phiên presenter được kho kiểm trên sổ phiên dùng chung,
//!   nhưng endpoint/kho dev **không** đối chiếu thiết bị
//!   `Revoked` trong sổ thiết bị: máy đã `Revoked` mà phiên
//!   còn sống trên sổ dùng chung (miswiring hai sổ, thu hồi
//!   thiết bị không kèm thu hồi phiên) vẫn qua được hai thao
//!   tác này. Login thật bắt buộc qua facade bundle (kiểm
//!   `Revoked`, cùng một sổ phiên inject vào cả hai store);
//!   residual ở doc [`crate::in_memory_dev_store`] và
//!   [`crate::auth_scope`].
//! - Fake/in-memory một tiến trình: mất dữ liệu khi restart,
//!   không persistence/đa instance/audit, timing quét phiên
//!   tuyến tính inherited từ sổ phiên, trần toàn cục của kho
//!   dev vẫn là điểm DoS nếu tạo tài khoản không rate-limit.
//!
//! Tripwire `compile_fail` dưới đây chỉ gác đúng các hình
//! dạng đã xét với crate ngoài (clone/default/serialize/dựng
//! trực tiếp bundle/outcome theo đúng bộ trường hiện tại,
//! `consume_invite` arity 4 và `issue_invite(AccountId, ..)`
//! arity 4 trên endpoint, không tính `&self`). Disclaimer
//! blindness, gồm **arity-blindness tường minh**: mỗi block
//! chỉ đỏ khi đúng tên + arity + receiver + hình dạng đó tái
//! xuất hiện gọi được từ ngoài crate; chúng không chặn
//! rename/tên khác (kể cả thao tác thêm dưới tên khác như
//! replace/cancel/insert), arity khác, vị trí/kiểu tham số
//! khác, free function, trait method/impl, `From` hay wrapper
//! ở nơi khác — chữ ký đổi arity thì lời gọi trong block vẫn
//! không biên dịch nên block vẫn xanh, tức tripwire không pin
//! chữ ký hiện tại. Doctest từ crate ngoài cũng không phân
//! biệt vắng mặt/private/`pub(crate)`/`cfg(test)`: mọi dạng
//! đều không gọi được từ ngoài nên xanh như nhau, không pin
//! visibility nội bộ; "đúng hai op" dựa vào visibility +
//! review + grep inventory, không dựa riêng doctest. Chúng
//! cũng **không** chứng minh call-site mint scope/bundle
//! đúng, `server_now` là giờ server thật, context/deadline
//! resolve đúng, hay mã server không remint bundle tương
//! đương qua constructor server-named; cũng không chứng minh
//! HTTP tương lai an toàn khi chưa rate-limit/xác thực thật.
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::ServerResolvedInviteSpace;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<ServerResolvedInviteSpace>();
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::ServerResolvedInviteSpace;
//! let _bundle = ServerResolvedInviteSpace::default();
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::ServerResolvedInviteSpace;
//! fn serialize(bundle: &ServerResolvedInviteSpace) {
//!     let _ = serde_json::to_string(bundle);
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::ServerResolvedInviteSpace;
//! use duovault_domain::ids::{AccountId, SpaceId};
//! use duovault_domain::invite::{InviteDeadlineMode, SpaceJoinContext};
//! use duovault_domain::status::SpaceStatus;
//! let _bundle = ServerResolvedInviteSpace {
//!     space_id: SpaceId::new(),
//!     owner_account_id: AccountId::new(),
//!     context: SpaceJoinContext {
//!         status: SpaceStatus::DraftOrInvited,
//!         participant_count: 1,
//!     },
//!     deadline_mode: InviteDeadlineMode::FromJoin,
//! };
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteIssueOutcome;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<InviteIssueOutcome>();
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteIssueOutcome;
//! let _outcome = InviteIssueOutcome::default();
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteIssueOutcome;
//! fn serialize(outcome: &InviteIssueOutcome) {
//!     let _ = serde_json::to_string(outcome);
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteIssueOutcome;
//! use duovault_domain::ids::InviteId;
//! let _outcome = InviteIssueOutcome {
//!     invite_id: InviteId::new(),
//!     generation: 1,
//!     superseded_invite_id: None,
//! };
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteEndpoint;
//! fn consume(endpoint: &InviteEndpoint<'_>) {
//!     let _ = endpoint.consume_invite(todo!(), todo!(), todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_app::invite_endpoint::InviteEndpoint;
//! use duovault_domain::ids::AccountId;
//! fn raw_account(endpoint: &InviteEndpoint<'_>, account: AccountId) {
//!     let _ = endpoint.issue_invite(account, todo!(), 0, todo!());
//! }
//! ```

use std::fmt;

use duovault_domain::ids::{AccountId, InviteId, SpaceId};
use duovault_domain::invite::{InviteDeadlineMode, SpaceJoinContext, UnixSeconds};

use crate::auth_scope::AuthenticatedScope;
use crate::in_memory_dev_store::InMemoryDevStore;

/// Lỗi endpoint lời mời duy nhất, generic không chi tiết: mọi
/// nguyên nhân từ chối (doc module) đều là lỗi unit này.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InviteEndpointError;

impl InviteEndpointError {
    /// Mã công khai generic duy nhất, đúng hằng contracts
    /// `INVITE_INVALID`; không pass-through mã kho/domain,
    /// không `join_limit_reached` ở đường phát hành/đọc fence.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        duovault_contracts::INVITE_INVALID
    }
}

impl fmt::Debug for InviteEndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteEndpointError")
    }
}

impl fmt::Display for InviteEndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invite invalid")
    }
}

impl std::error::Error for InviteEndpointError {}

/// Bundle space server-resolved cho một thao tác lời mời của
/// chủ: space, chủ space, ngữ cảnh join và chế độ deadline do
/// server tự cấp từ trạng thái/chính sách phía server, không
/// nhận từ máy khách. Trường private, `Debug` che, không
/// `Clone`/`Copy`/`Default`/`Serialize`, tiêu hao theo giá trị
/// trên mọi đường của endpoint kể cả bị từ chối.
pub struct ServerResolvedInviteSpace {
    space_id: SpaceId,
    owner_account_id: AccountId,
    context: SpaceJoinContext,
    deadline_mode: InviteDeadlineMode,
}

impl ServerResolvedInviteSpace {
    /// Dựng từ kết quả server đã resolve space này thuộc đúng
    /// chủ này, kèm ngữ cảnh join + deadline mode hiện hành
    /// phía server; kỷ luật call-site, không phải bằng chứng
    /// mật mã (doc module). Chỉ mint theo từng thao tác, không
    /// cache qua request.
    #[must_use]
    pub const fn from_server_resolved_space(
        space_id: SpaceId,
        owner_account_id: AccountId,
        context: SpaceJoinContext,
        deadline_mode: InviteDeadlineMode,
    ) -> Self {
        Self {
            space_id,
            owner_account_id,
            context,
            deadline_mode,
        }
    }
}

impl fmt::Debug for ServerResolvedInviteSpace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServerResolvedInviteSpace(..)")
    }
}

/// Kết cục phát hành lời mời thành công, nội bộ phía server:
/// ID lời mời mới, fence mới của ô và ID lời mời vừa bị
/// supersede (nếu có). Trường private, `Debug` che, không
/// `Clone`/`Copy`/`Default`/`Serialize`; cấm serialize/log
/// hay trả `invite_id` ra client như mã mời (doc module).
#[must_use]
pub struct InviteIssueOutcome {
    invite_id: InviteId,
    generation: u64,
    superseded_invite_id: Option<InviteId>,
}

impl InviteIssueOutcome {
    /// ID nội bộ của lời mời vừa phát hành (không phải mã/link
    /// mời bí mật).
    #[must_use]
    pub const fn invite_id(&self) -> InviteId {
        self.invite_id
    }

    /// Fence mới của ô sau phát hành, cho lần CAS kế tiếp.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// ID lời mời cũ vừa bị thay bởi lần phát hành này, nếu
    /// lời mời cũ còn hiệu lực tại `server_now`.
    #[must_use]
    pub const fn superseded_invite_id(&self) -> Option<InviteId> {
        self.superseded_invite_id
    }
}

impl fmt::Debug for InviteIssueOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteIssueOutcome(..)")
    }
}

/// Endpoint lời mời fake hai thao tác phía chủ (hợp đồng ở doc
/// module). Mượn kho dev, trần tuổi scope là cấu hình server.
pub struct InviteEndpoint<'a> {
    store: &'a InMemoryDevStore,
    max_scope_age_secs: u64,
}

impl fmt::Debug for InviteEndpoint<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteEndpoint(..)")
    }
}

impl<'a> InviteEndpoint<'a> {
    /// Dựng endpoint với trần tuổi scope (giây) do cấu hình
    /// server chốt; không `Default`, không hằng trong module.
    #[must_use]
    pub const fn new(store: &'a InMemoryDevStore, max_scope_age_secs: u64) -> Self {
        Self {
            store,
            max_scope_age_secs,
        }
    }

    /// Hai cổng trước store, thứ tự cố định: scope tươi theo
    /// `server_now`, rồi chủ bundle bằng tài khoản scope. Mọi
    /// lệch là lỗi generic duy nhất và store không bị chạm.
    fn gate(
        &self,
        scope: &AuthenticatedScope,
        space: &ServerResolvedInviteSpace,
        server_now: UnixSeconds,
    ) -> Result<(), InviteEndpointError> {
        scope
            .require_fresh(server_now, self.max_scope_age_secs)
            .map_err(|_| InviteEndpointError)?;
        if space.owner_account_id != scope.account_id() {
            return Err(InviteEndpointError);
        }
        Ok(())
    }

    /// Fence hiện tại của ô lời mời trong bundle, cho giao
    /// thức CAS phát hành của chính chủ. Bundle tiêu hao theo
    /// giá trị kể cả khi bị từ chối; đúng một lần gọi store
    /// sau hai cổng, không tự refresh/retry.
    ///
    /// # Errors
    /// [`InviteEndpointError`] generic duy nhất cho mọi nguyên
    /// nhân (doc module).
    pub fn generation(
        &self,
        scope: &AuthenticatedScope,
        space: ServerResolvedInviteSpace,
        server_now: UnixSeconds,
    ) -> Result<u64, InviteEndpointError> {
        self.gate(scope, &space, server_now)?;
        self.store
            .invite_slot_generation(scope, space.space_id, server_now)
            .map_err(|_| InviteEndpointError)
    }

    /// Phát hành lời mời mới trong ô của bundle bằng CAS trên
    /// `expected_generation`; lời mời cũ còn hiệu lực tự bị
    /// supersede. `created_at = now = server_now` duy nhất,
    /// `InviteId` do endpoint mint sau hai cổng, đúng một lần
    /// gọi store, không auto-retry/refresh fence. Bundle tiêu
    /// hao theo giá trị kể cả khi bị từ chối.
    ///
    /// # Errors
    /// [`InviteEndpointError`] generic duy nhất cho mọi nguyên
    /// nhân (doc module).
    pub fn issue_invite(
        &self,
        scope: &AuthenticatedScope,
        space: ServerResolvedInviteSpace,
        expected_generation: u64,
        server_now: UnixSeconds,
    ) -> Result<InviteIssueOutcome, InviteEndpointError> {
        self.gate(scope, &space, server_now)?;
        let invite_id = InviteId::new();
        let (generation, superseded_invite_id) = self
            .store
            .issue_invite(
                scope,
                space.space_id,
                expected_generation,
                invite_id,
                server_now,
                space.deadline_mode,
                space.context,
                server_now,
            )
            .map_err(|_| InviteEndpointError)?;
        Ok(InviteIssueOutcome {
            invite_id,
            generation,
            superseded_invite_id,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth_scope::{AuthSessionId, VerifiedSpaceOwnershipAssertion};
    use crate::in_memory_dev_store::{DevStoreLimits, StoreError};
    use crate::session_registry::SessionLedger;
    use duovault_domain::ids::{DeviceId, JoinAttemptId};
    use duovault_domain::invite::{ConsumeOutcome, INVITE_TTL_SECS, InviteError, JoinEligibility};
    use duovault_domain::operation_ledger::{
        AccountOperationLedgerPolicy, OperationIntentFingerprint,
    };
    use duovault_domain::status::SpaceStatus;
    use uuid::Uuid;

    const T0: i64 = 1_700_000_000;
    const MAX_AGE: u64 = 3_600;

    fn at(offset_secs: i64) -> UnixSeconds {
        UnixSeconds::new(T0 + offset_secs)
    }

    fn new_session() -> AuthSessionId {
        AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap()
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

    fn store() -> InMemoryDevStore {
        InMemoryDevStore::new(
            DevStoreLimits::new(32, 32, 32).unwrap(),
            SessionLedger::new(16).unwrap(),
        )
    }

    fn scope_at(f: &Fx, verified_offset: i64) -> AuthenticatedScope {
        AuthenticatedScope::from_server_verification(
            f.owner,
            f.device,
            f.session,
            at(verified_offset),
        )
    }

    fn scope_with(
        account: AccountId,
        device: DeviceId,
        session: AuthSessionId,
        verified_offset: i64,
    ) -> AuthenticatedScope {
        AuthenticatedScope::from_server_verification(account, device, session, at(verified_offset))
    }

    /// Genesis sổ + register phiên cửa sổ rộng bao cả hạn 72h
    /// (fixture đóng vai tài khoản đã tạo + login phía server).
    fn ensure_presenter(
        store: &InMemoryDevStore,
        account: AccountId,
        device: DeviceId,
        session: AuthSessionId,
    ) {
        let scope = scope_with(account, device, session, 0);
        store
            .insert_account_operation_ledger_genesis(
                &scope,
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

    fn insert_slot(store: &InMemoryDevStore, f: &Fx, space: SpaceId) {
        assert_eq!(
            store
                .insert_invite_slot(
                    &scope_at(f, 0),
                    VerifiedSpaceOwnershipAssertion::from_server_verification(space, f.owner),
                    at(0),
                )
                .unwrap(),
            0
        );
    }

    fn setup(store: &InMemoryDevStore, f: &Fx) {
        ensure_presenter(store, f.owner, f.device, f.session);
        insert_slot(store, f, f.space);
    }

    fn invitable() -> SpaceJoinContext {
        SpaceJoinContext {
            status: SpaceStatus::DraftOrInvited,
            participant_count: 1,
        }
    }

    fn bundle(f: &Fx) -> ServerResolvedInviteSpace {
        bundle_for(f.space, f.owner, invitable(), InviteDeadlineMode::FromJoin)
    }

    fn bundle_for(
        space: SpaceId,
        owner: AccountId,
        context: SpaceJoinContext,
        deadline_mode: InviteDeadlineMode,
    ) -> ServerResolvedInviteSpace {
        ServerResolvedInviteSpace::from_server_resolved_space(space, owner, context, deadline_mode)
    }

    fn endpoint(store: &InMemoryDevStore) -> InviteEndpoint<'_> {
        InviteEndpoint::new(store, MAX_AGE)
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
        assert_eq!(format!("{error:#?}"), "InviteEndpointError");
        assert_eq!(error.to_string(), "invite invalid");
        assert!(std::error::Error::source(&error).is_none());
    }

    /// Tiêu hao trực tiếp qua kho `pub(crate)` (endpoint không
    /// có consume — BLOCK): chỉ để chứng minh `created_at` của
    /// lời mời endpoint phát hành và lời mời gốc còn sống.
    fn consume_via_store(
        store: &InMemoryDevStore,
        recipient: &Fx,
        space: SpaceId,
        expected_generation: u64,
        now_offset: i64,
    ) -> Result<(u64, ConsumeOutcome), StoreError> {
        store.consume_invite(
            &scope_at(recipient, 0),
            space,
            expected_generation,
            JoinAttemptId::new(),
            JoinEligibility::Eligible,
            invitable(),
            at(now_offset),
        )
    }

    #[test]
    fn generation_issue_supersede_fence_and_ids() {
        let store = store();
        let f = fx();
        setup(&store, &f);
        let endpoint = endpoint(&store);

        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(10))
                .unwrap(),
            0
        );
        let first = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
            .unwrap();
        assert_eq!(first.generation(), 1);
        assert_eq!(first.superseded_invite_id(), None);

        let second = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 1, at(200))
            .unwrap();
        assert_eq!(second.generation(), 2);
        assert_eq!(second.superseded_invite_id(), Some(first.invite_id()));
        assert_ne!(second.invite_id(), first.invite_id());
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(200))
                .unwrap(),
            2
        );

        // Debug che toàn bộ: không ID/mốc nào rò ra.
        for rendered in [
            format!("{:?}", bundle(&f)),
            format!("{first:?}"),
            format!("{second:#?}"),
            format!("{endpoint:?}"),
        ] {
            for identifier in [
                f.space.to_string(),
                f.owner.to_string(),
                first.invite_id().to_string(),
                second.invite_id().to_string(),
            ] {
                assert!(
                    !rendered.contains(&identifier),
                    "{rendered} lộ {identifier}"
                );
            }
        }
        assert_eq!(format!("{:?}", bundle(&f)), "ServerResolvedInviteSpace(..)");
        assert_eq!(format!("{first:?}"), "InviteIssueOutcome(..)");
        assert_eq!(format!("{endpoint:?}"), "InviteEndpoint(..)");
    }

    #[test]
    fn stale_and_bundle_mismatch_generic_no_touch() {
        let store = store();
        let f = fx();
        setup(&store, &f);
        let endpoint = endpoint(&store);
        let first = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
            .unwrap();
        assert_eq!(first.generation(), 1);

        // Đúng biên tuổi == trần qua; vượt trần và verified_at
        // tương lai đều generic, fence không đổi.
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(MAX_AGE as i64))
                .unwrap(),
            1
        );
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 0), bundle(&f), 1, at(MAX_AGE as i64 + 1))
                .unwrap_err(),
        );
        assert_generic(
            endpoint
                .generation(&scope_at(&f, 500), bundle(&f), at(400))
                .unwrap_err(),
        );

        // Bundle chủ khác scope: generic cả hai op, không chạm
        // store (fence giữ nguyên, lời mời gốc chưa bị thay).
        let other_owner = AccountId::new();
        assert_generic(
            endpoint
                .issue_invite(
                    &scope_at(&f, 0),
                    bundle_for(
                        f.space,
                        other_owner,
                        invitable(),
                        InviteDeadlineMode::FromJoin,
                    ),
                    1,
                    at(200),
                )
                .unwrap_err(),
        );
        assert_generic(
            endpoint
                .generation(
                    &scope_at(&f, 0),
                    bundle_for(
                        f.space,
                        other_owner,
                        invitable(),
                        InviteDeadlineMode::FromJoin,
                    ),
                    at(200),
                )
                .unwrap_err(),
        );
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(200))
                .unwrap(),
            1
        );

        // Lời mời gốc còn tiêu hao được: các lần bị chặn trên
        // không supersede nó.
        let recipient = fx();
        ensure_presenter(&store, recipient.owner, recipient.device, recipient.session);
        let (fence, outcome) = consume_via_store(&store, &recipient, f.space, 1, 300).unwrap();
        assert_eq!((fence, outcome), (2, ConsumeOutcome::Consumed));
    }

    #[test]
    fn all_causes_one_generic_code_fence_unchanged() {
        let store = store();
        let f = fx();
        setup(&store, &f);
        let endpoint = endpoint(&store);
        let _outcome = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
            .unwrap();

        // Ô không tồn tại (bundle khai đúng chủ, space lạ).
        assert_generic(
            endpoint
                .generation(
                    &scope_at(&f, 0),
                    bundle_for(
                        SpaceId::new(),
                        f.owner,
                        invitable(),
                        InviteDeadlineMode::FromJoin,
                    ),
                    at(200),
                )
                .unwrap_err(),
        );
        // CAS lệch.
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 0), bundle(&f), 99, at(200))
                .unwrap_err(),
        );
        // Space không mời được (đã đủ hai người).
        assert_generic(
            endpoint
                .issue_invite(
                    &scope_at(&f, 0),
                    bundle_for(
                        f.space,
                        f.owner,
                        SpaceJoinContext {
                            status: SpaceStatus::DraftOrInvited,
                            participant_count: 2,
                        },
                        InviteDeadlineMode::FromJoin,
                    ),
                    1,
                    at(200),
                )
                .unwrap_err(),
        );
        // FromCreation deadline đã qua tại server_now.
        assert_generic(
            endpoint
                .issue_invite(
                    &scope_at(&f, 0),
                    bundle_for(
                        f.space,
                        f.owner,
                        invitable(),
                        InviteDeadlineMode::FromCreation {
                            space_deadline: at(200),
                        },
                    ),
                    1,
                    at(200),
                )
                .unwrap_err(),
        );
        // Presenter chưa genesis/chưa register.
        let ghost = fx();
        assert_generic(
            endpoint
                .generation(
                    &scope_at(&ghost, 0),
                    bundle_for(
                        ghost.space,
                        ghost.owner,
                        invitable(),
                        InviteDeadlineMode::FromJoin,
                    ),
                    at(200),
                )
                .unwrap_err(),
        );

        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(200))
                .unwrap(),
            1
        );
    }

    #[test]
    fn created_at_equals_server_now_ttl_and_from_creation() {
        let store = store();
        let f = fx();
        setup(&store, &f);
        let endpoint = endpoint(&store);
        let issued_at = 1_000_i64;

        // FromJoin: còn tiêu hao ở server_now + 72h - 1.
        let _outcome = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(issued_at))
            .unwrap();
        let recipient = fx();
        ensure_presenter(&store, recipient.owner, recipient.device, recipient.session);
        let (_, outcome) = consume_via_store(
            &store,
            &recipient,
            f.space,
            1,
            issued_at + INVITE_TTL_SECS - 1,
        )
        .unwrap();
        assert_eq!(outcome, ConsumeOutcome::Consumed);

        // FromJoin ô thứ hai: đúng server_now + 72h đã hết hạn
        // (created_at neo đúng server_now, không sớm/muộn hơn).
        let space_b = SpaceId::new();
        insert_slot(&store, &f, space_b);
        let _outcome = endpoint
            .issue_invite(
                &scope_at(&f, 0),
                bundle_for(space_b, f.owner, invitable(), InviteDeadlineMode::FromJoin),
                0,
                at(issued_at),
            )
            .unwrap();
        let recipient_b = fx();
        ensure_presenter(
            &store,
            recipient_b.owner,
            recipient_b.device,
            recipient_b.session,
        );
        assert_eq!(
            consume_via_store(
                &store,
                &recipient_b,
                space_b,
                1,
                issued_at + INVITE_TTL_SECS
            )
            .unwrap_err(),
            StoreError::Invite(InviteError::Expired)
        );

        // FromCreation deadline sớm hơn 72h: tiêu hao được ở
        // deadline - 1, hết hạn đúng deadline.
        for (consume_offset, should_consume) in [(3_599, true), (3_600, false)] {
            let space = SpaceId::new();
            insert_slot(&store, &f, space);
            let _outcome = endpoint
                .issue_invite(
                    &scope_at(&f, 0),
                    bundle_for(
                        space,
                        f.owner,
                        invitable(),
                        InviteDeadlineMode::FromCreation {
                            space_deadline: at(issued_at + 3_600),
                        },
                    ),
                    0,
                    at(issued_at),
                )
                .unwrap();
            let recipient = fx();
            ensure_presenter(&store, recipient.owner, recipient.device, recipient.session);
            let result =
                consume_via_store(&store, &recipient, space, 1, issued_at + consume_offset);
            if should_consume {
                assert_eq!(result.unwrap().1, ConsumeOutcome::Consumed);
            } else {
                assert_eq!(
                    result.unwrap_err(),
                    StoreError::Invite(InviteError::Expired)
                );
            }
        }
    }

    #[test]
    fn cas_stale_and_clock_backwards_generic_original_survives() {
        let store = store();
        let f = fx();
        setup(&store, &f);
        let endpoint = endpoint(&store);
        let first = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(1_000))
            .unwrap();

        // CAS stale: không auto-retry/refresh, fence giữ nguyên.
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(1_100))
                .unwrap_err(),
        );
        // Đồng hồ lùi trước created_at hiện tại: StaleInvite
        // domain gộp generic, không supersede.
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 900), bundle(&f), 1, at(900))
                .unwrap_err(),
        );
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(1_100))
                .unwrap(),
            1
        );

        // Phát hành lại đúng cùng mốc created_at: không stale,
        // supersede lời mời gốc.
        let second = endpoint
            .issue_invite(&scope_at(&f, 1_000), bundle(&f), 1, at(1_000))
            .unwrap();
        assert_eq!(second.generation(), 2);
        assert_eq!(second.superseded_invite_id(), Some(first.invite_id()));
    }

    #[test]
    fn session_revoked_expired_wrong_device_and_generation_wrong_owner() {
        let store = store();
        let f = fx();
        setup(&store, &f);
        let endpoint = endpoint(&store);
        let _outcome = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
            .unwrap();

        // Generation lệch chủ cả hai chiều: bundle khai chủ
        // khác scope, và scope tài khoản khác trình bundle của
        // chủ thật (tài khoản kia có phiên sống riêng).
        let other = fx();
        ensure_presenter(&store, other.owner, other.device, other.session);
        assert_generic(
            endpoint
                .generation(
                    &scope_at(&f, 0),
                    bundle_for(
                        f.space,
                        other.owner,
                        invitable(),
                        InviteDeadlineMode::FromJoin,
                    ),
                    at(200),
                )
                .unwrap_err(),
        );
        assert_generic(
            endpoint
                .generation(&scope_at(&other, 0), bundle(&f), at(200))
                .unwrap_err(),
        );

        // Sai thiết bị trình diện (cùng session_id).
        let wrong_device = scope_with(f.owner, DeviceId::new(), f.session, 0);
        assert_generic(
            endpoint
                .generation(&wrong_device, bundle(&f), at(200))
                .unwrap_err(),
        );
        assert_generic(
            endpoint
                .issue_invite(&wrong_device, bundle(&f), 1, at(200))
                .unwrap_err(),
        );

        // Phiên hết hạn: scope còn tươi nhưng bản ghi phiên đã
        // qua expires_at tại server_now.
        let short_session = new_session();
        store
            .register_session(f.owner, f.device, short_session, at(0), at(500))
            .unwrap();
        let expired_scope = scope_with(f.owner, f.device, short_session, 400);
        assert_generic(
            endpoint
                .generation(&expired_scope, bundle(&f), at(600))
                .unwrap_err(),
        );
        assert_generic(
            endpoint
                .issue_invite(&expired_scope, bundle(&f), 1, at(600))
                .unwrap_err(),
        );

        // Phiên bị thu hồi: cả hai op generic; phiên mới cùng
        // tài khoản/thiết bị đọc lại fence chứng minh không
        // lần nào trên chạm trạng thái.
        store.revoke_session(f.owner, f.session).unwrap();
        assert_generic(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(200))
                .unwrap_err(),
        );
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 0), bundle(&f), 1, at(200))
                .unwrap_err(),
        );
        let fresh_session = new_session();
        store
            .register_session(f.owner, f.device, fresh_session, at(0), at(1_000_000))
            .unwrap();
        let fresh_scope = scope_with(f.owner, f.device, fresh_session, 200);
        assert_eq!(
            endpoint
                .generation(&fresh_scope, bundle(&f), at(200))
                .unwrap(),
            1
        );
    }

    #[test]
    fn slot_owner_differs_from_scope_issue_generic_generation_oracle_residual() {
        // Trục khác bundle-lệch-scope đã test ở trên: bundle khai
        // chủ ĐÚNG scope (cổng endpoint qua) nhưng chủ ô thật
        // trong kho là người khác — bundle mint sai space của
        // người khác. Scope tươi, phiên sống, CAS đúng fence,
        // context mời được: trục duy nhất sai là chủ ô.
        let store = store();
        let f = fx();
        setup(&store, &f);
        let endpoint = endpoint(&store);
        let _first = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
            .unwrap();

        let other = fx();
        ensure_presenter(&store, other.owner, other.device, other.session);
        let mis_minted = |endpoint_space: SpaceId| {
            bundle_for(
                endpoint_space,
                other.owner,
                invitable(),
                InviteDeadlineMode::FromJoin,
            )
        };

        // Residual oracle đã ghi ở doc module, pin tường minh:
        // kho không đối chiếu chủ ô khi đọc fence nên bundle
        // mint sai vẫn đọc được fence ô người khác; chỉ kỷ luật
        // mint chặn. Đổi hành vi này phải chủ đích + sửa doc.
        assert_eq!(
            endpoint
                .generation(&scope_at(&other, 0), mis_minted(f.space), at(200))
                .unwrap(),
            1
        );

        // Phát hành thì domain từ chối actor không phải chủ ô:
        // generic duy nhất, fence giữ nguyên, lời mời gốc chưa
        // bị supersede (còn tiêu hao được ở dưới).
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&other, 0), mis_minted(f.space), 1, at(200))
                .unwrap_err(),
        );
        assert_eq!(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(200))
                .unwrap(),
            1
        );
        let recipient = fx();
        ensure_presenter(&store, recipient.owner, recipient.device, recipient.session);
        let (fence, outcome) = consume_via_store(&store, &recipient, f.space, 1, 300).unwrap();
        assert_eq!((fence, outcome), (2, ConsumeOutcome::Consumed));
    }

    #[test]
    fn poisoned_invite_slot_generic_both_ops_no_recovery_other_slot_ok() {
        // Poison chính ô lời mời (khác poison sổ phiên ở test
        // dưới): Active(None) ngoài critical section, lần
        // issue kế tiếp take phải poison ô vĩnh viễn.
        let store = store();
        let f = fx();
        setup(&store, &f);
        let endpoint = endpoint(&store);
        let _first = endpoint
            .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
            .unwrap();
        let other_space = SpaceId::new();
        insert_slot(&store, &f, other_space);

        store.set_invite_slot_active_none_for_test(f.space);
        // Issue đúng CAS: generic, và ô nay đã poison.
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 0), bundle(&f), 1, at(200))
                .unwrap_err(),
        );
        // Cả hai op generic sau poison, không hồi phục.
        assert_generic(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(200))
                .unwrap_err(),
        );
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 0), bundle(&f), 1, at(300))
                .unwrap_err(),
        );

        // Poison theo ô, không toàn kho: ô khác của cùng chủ
        // vẫn đọc fence + phát hành bình thường qua endpoint.
        assert_eq!(
            endpoint
                .generation(
                    &scope_at(&f, 0),
                    bundle_for(
                        other_space,
                        f.owner,
                        invitable(),
                        InviteDeadlineMode::FromJoin
                    ),
                    at(300),
                )
                .unwrap(),
            0
        );
        let outcome = endpoint
            .issue_invite(
                &scope_at(&f, 0),
                bundle_for(
                    other_space,
                    f.owner,
                    invitable(),
                    InviteDeadlineMode::FromJoin,
                ),
                0,
                at(300),
            )
            .unwrap();
        assert_eq!(outcome.generation(), 1);
    }

    #[test]
    fn poisoned_session_ledger_generic() {
        let sessions = SessionLedger::new(16).unwrap();
        let store =
            InMemoryDevStore::new(DevStoreLimits::new(32, 32, 32).unwrap(), sessions.clone());
        let f = fx();
        setup(&store, &f);
        assert!(
            std::thread::spawn(move || {
                let _guard = sessions.lock().unwrap();
                panic!("poison session ledger for test");
            })
            .join()
            .is_err()
        );
        let endpoint = endpoint(&store);
        assert_generic(
            endpoint
                .generation(&scope_at(&f, 0), bundle(&f), at(100))
                .unwrap_err(),
        );
        assert_generic(
            endpoint
                .issue_invite(&scope_at(&f, 0), bundle(&f), 0, at(100))
                .unwrap_err(),
        );
    }
}
