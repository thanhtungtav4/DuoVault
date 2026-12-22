//! Thế giới giả lập xác định cho một kịch bản S10: một space hai người,
//! một người xem (thành viên) + một thiết bị, lease hiện hành và
//! aggregate vé của tài khoản người xem.
//!
//! Mọi định danh/digest là dữ liệu giả sinh xác định từ bộ đếm (không
//! CSPRNG, không dữ liệu thật) để kịch bản lặp lại được từng giây. Các
//! thao tác ở đây gọi thẳng API domain/proxy hiện có; harness chỉ đóng
//! vai tầng gọi (ảnh chụp thẩm quyền phía server, đánh dấu thu hồi cùng
//! "giao dịch" với thu hồi lease, mint khẳng định sau xác minh fake).
//! Tính nguyên tử/CAS/DB thật **không** được mô phỏng — đó là residual
//! tầng gọi ghi trong doc domain, ngoài phạm vi logic thuần.

use duovault_domain::access_ticket::{
    AccessTicketError, AccessTicketOutcome, AccessTicketPolicy, AccountAccessTickets,
    AudienceDigest, BodyDigest, ByteRange, ChallengeDigest, CiphertextDigest, DestructiveCheckKind,
    ManifestVersion, MembershipVersion, ObjectVersion, RevocationScope, SpaceFence, StateVersion,
    TicketBinding, TicketIssueSnapshot, TicketMethod, TicketObjectKind, TicketOperation,
    TicketPresentation, TicketPurpose, TicketSessionSnapshot, TicketSessionState,
    VerifiedDestructiveExecutionAssertion, VerifiedProofOfPossessionAssertion,
};
use duovault_domain::cto_policy::{
    AUTH_ASSERTION_WINDOW_SECS, CLOCK_SKEW_TOLERANCE_SECS, CO_PRESENCE_EVIDENCE_MAX_WINDOW_SECS,
    MAX_SESSION_SECS, OWNER_APPROVAL_EVIDENCE_MAX_WINDOW_SECS, TICKET_MAX_RANGE_BYTES,
};
use duovault_domain::ids::{
    AccountId, DeviceId, ItemId, LeaseId, OwnerApprovalId, SessionId, SpaceId, TicketId,
    TicketOperationId,
};
use duovault_domain::invite::UnixSeconds;
use duovault_domain::lease::{
    AccessMode, AccountState, CoOnlineRequirement, CoPresenceEvidence, DeviceState,
    EntryAuthentication, EntryAuthenticationEvidence, Lease, LeaseAuthorizationSnapshot,
    LeaseIssueError, LeasePolicy, LeaseRenewError, LeaseRequestError, MembershipState,
    OwnerApprovalEvidence, PolicyVersion, PresenceEvidence, authorize_lease_request,
};
use duovault_domain::lifecycle::{DeleteMode, LifecycleSnapshot, SpaceLifecycle};
use duovault_domain::permission::{DeviceContext, MemberPermissions};
use duovault_domain::quota::ByteCount;
use duovault_domain::sensitive_action::AccountRestriction;
use duovault_domain::space::{Epoch, Role};
use duovault_domain::status::SpaceStatus;
use duovault_proxy::transfer_guard::{TransferSession, VerifiedTransferAuthorization};
use uuid::Uuid;

use crate::clock::FakeClock;
use crate::pop::{CanonicalPop, FakeExactPopVerifier, PopVerifier};

/// Mốc bắt đầu giả lập của mọi kịch bản (giây Unix giả, không phải giờ
/// thật của lần chạy).
pub const T0_SECS: i64 = 1_700_000_000;

/// Đầu vào giả lập cho tham số kịch bản. Hằng số đã chốt (TTL
/// lease/vé, trần outstanding/range/byte hậu thu hồi, phiên tối
/// đa 3.600 giây và dung sai đồng hồ ±120 giây từ bổ sung CTO
/// đóng F2) nằm ở `cto_policy`; harness nhận hai giá trị dưới
/// làm đầu vào tường minh để ca biên xét được giá trị ngắn hơn
/// trần, giá trị mặc định trùng hằng CTO.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScenarioInputs {
    /// Thời lượng phiên tối đa truyền cho `LeasePolicy::cto_with`,
    /// không vượt trần CTO `MAX_SESSION_SECS`; ca xét riêng hạn
    /// tuyệt đối dùng giá trị ngắn hơn trần.
    pub max_session_secs: i64,
    /// Dung sai lệch đồng hồ máy (giây), trùng hằng CTO
    /// `CLOCK_SKEW_TOLERANCE_SECS` (±2 phút, chỉ hiển thị/cảnh
    /// báo).
    pub clock_tolerance_secs: i64,
}

impl ScenarioInputs {
    /// Đầu vào mặc định của harness: phiên tối đa 3.600 giây và
    /// dung sai ±120 giây, trùng hằng CTO trong `cto_policy`.
    #[must_use]
    pub const fn simulated() -> Self {
        Self {
            max_session_secs: MAX_SESSION_SECS,
            clock_tolerance_secs: CLOCK_SKEW_TOLERANCE_SECS,
        }
    }
}

fn fake_uuid(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

macro_rules! fake_id {
    ($name:ident, $n:expr) => {
        $name::from_uuid(fake_uuid($n)).expect("định danh giả khác nil")
    };
}

fn audience() -> AudienceDigest {
    AudienceDigest::from_parts(1, [9; 32]).expect("digest giả hợp lệ")
}

fn ciphertext() -> CiphertextDigest {
    CiphertextDigest::from_parts(1, [7; 32]).expect("digest giả hợp lệ")
}

fn body() -> BodyDigest {
    BodyDigest::from_parts(1, [3; 32]).expect("digest giả hợp lệ")
}

/// Quyền thành viên mặc định của kịch bản (xem/thêm/xóa của mình,
/// không xóa space), dùng chung cho ảnh chụp lease và ảnh chụp cấp vé.
const fn member_permissions() -> MemberPermissions {
    MemberPermissions {
        can_view: true,
        can_add: true,
        can_delete_own_items: true,
        can_delete_space: false,
    }
}

/// Lấy giá trị bộ đếm định danh giả hiện tại rồi tiến bộ đếm.
fn take_next(counter: &mut u128) -> u128 {
    let next = *counter;
    *counter += 1;
    next
}

/// Digest challenge giả từ một byte phân biệt; challenge thật do server
/// sinh CSPRNG mỗi lần trình (ADR G1/G2), ở đây chỉ cần phân biệt được
/// để xét replay.
#[must_use]
pub fn challenge(byte: u8) -> ChallengeDigest {
    ChallengeDigest::from_parts(1, [byte; 32]).expect("digest giả hợp lệ")
}

/// Canh prefetch phía **tầng gọi** (mô phỏng): domain chỉ chặn
/// `Prefetch` ngoài `Read` và tính vào trần; việc chốt "đối tượng đang
/// xem + đoạn kế tiếp" là residual tầng gọi theo doc
/// `access_ticket`. Guard này mô phỏng tầng gọi đó để kịch bản xét
/// được ca âm, nhưng kết quả của nó **không** phải bằng chứng domain tự
/// thực thi giới hạn đối tượng/đoạn — báo cáo ghi rõ điểm này.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrefetchGuard {
    /// Đối tượng đang xem.
    pub current_item: ItemId,
    /// Đoạn kế tiếp được phép prefetch (khoảng byte của đoạn kế).
    pub next_segment: ByteRange,
}

/// Lý do guard prefetch tầng gọi từ chối.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrefetchRejection {
    /// Vé không phải `Read` + `Prefetch`.
    NotReadPrefetch,
    /// Đối tượng khác đối tượng đang xem.
    WrongItem,
    /// Khoảng byte ngoài đoạn kế tiếp (kể cả đoạn sau nữa hoặc tràn
    /// qua biên đoạn kế).
    OutsideNextSegment,
}

impl PrefetchGuard {
    /// Kiểm một binding prefetch trước khi xin cấp vé ở domain.
    ///
    /// # Errors
    ///
    /// [`PrefetchRejection`] khi binding ngoài đối tượng đang xem +
    /// đoạn kế tiếp.
    pub fn check(&self, binding: &TicketBinding) -> Result<(), PrefetchRejection> {
        if binding.operation != TicketOperation::Read || binding.purpose != TicketPurpose::Prefetch
        {
            return Err(PrefetchRejection::NotReadPrefetch);
        }
        if binding.item_id != self.current_item {
            return Err(PrefetchRejection::WrongItem);
        }
        match binding.range {
            Some(range)
                if range.start() >= self.next_segment.start()
                    && range.end() <= self.next_segment.end() =>
            {
                Ok(())
            }
            _ => Err(PrefetchRejection::OutsideNextSegment),
        }
    }
}

/// Một kịch bản giả lập. Xem doc module về giới hạn.
pub struct World {
    pub inputs: ScenarioInputs,
    pub clock: FakeClock,
    pub access_mode: AccessMode,
    pub viewer: AccountId,
    pub owner: AccountId,
    pub device: DeviceId,
    pub other_device: DeviceId,
    pub space: SpaceId,
    pub other_space: SpaceId,
    pub session: SessionId,
    pub item: ItemId,
    pub other_item: ItemId,
    pub fence: SpaceFence,
    pub lifecycle: SpaceLifecycle,
    pub tickets: AccountAccessTickets,
    lease: Option<Lease>,
    next_lease_id: u128,
    next_ticket_id: u128,
    next_operation_id: u128,
    next_challenge_byte: u8,
}

impl World {
    /// Kịch bản mặc định: Cùng online (cả hai app online) tại `T0`.
    #[must_use]
    pub fn new(inputs: ScenarioInputs) -> Self {
        Self::with_mode(
            inputs,
            AccessMode::CoOnline(CoOnlineRequirement::BothAppsOnline),
        )
    }

    /// Kịch bản với chế độ truy cập cho trước, tại `T0`, chưa có lease.
    #[must_use]
    pub fn with_mode(inputs: ScenarioInputs, access_mode: AccessMode) -> Self {
        let viewer = fake_id!(AccountId, 2);
        let owner = fake_id!(AccountId, 31);
        let device = fake_id!(DeviceId, 3);
        let space = fake_id!(SpaceId, 1);
        let fence = SpaceFence {
            epoch: Epoch::INITIAL,
            policy_version: PolicyVersion::new(1),
            membership_version: MembershipVersion::INITIAL,
            manifest_version: ManifestVersion::INITIAL,
            state_version: StateVersion::INITIAL,
        };
        let lifecycle = SpaceLifecycle::new(
            space,
            owner,
            Some(viewer),
            DeleteMode::Immediate,
            fence.epoch,
            fence.policy_version,
            UnixSeconds::new(T0_SECS),
        )
        .expect("vòng đời giả hợp lệ");
        let tickets = AccountAccessTickets::create(
            viewer,
            AccessTicketPolicy::cto(),
            UnixSeconds::new(T0_SECS),
        )
        .expect("chính sách vé CTO hợp lệ");
        Self {
            inputs,
            clock: FakeClock::new(UnixSeconds::new(T0_SECS)),
            access_mode,
            viewer,
            owner,
            device,
            other_device: fake_id!(DeviceId, 32),
            space,
            other_space: fake_id!(SpaceId, 41),
            session: fake_id!(SessionId, 4),
            item: fake_id!(ItemId, 51),
            other_item: fake_id!(ItemId, 52),
            fence,
            lifecycle,
            tickets,
            lease: None,
            next_lease_id: 30_000,
            next_ticket_id: 20_000,
            next_operation_id: 10_000,
            next_challenge_byte: 1,
        }
    }

    /// Giờ server giả hiện tại.
    #[must_use]
    pub const fn now(&self) -> UnixSeconds {
        self.clock.now()
    }

    /// Mốc tuyệt đối cách `T0` đúng `offset_secs` giây.
    #[must_use]
    pub const fn at(&self, offset_secs: i64) -> UnixSeconds {
        UnixSeconds::new(T0_SECS + offset_secs)
    }

    /// Tiến đồng hồ server tới mốc cách `T0` đúng `offset_secs` giây.
    pub fn advance_to_offset(&mut self, offset_secs: i64) {
        let target = self.at(offset_secs);
        self.clock.advance_to(target);
    }

    /// Chính sách lease CTO với `max_session_secs` của đầu vào giả lập.
    #[must_use]
    pub fn lease_policy(&self) -> LeasePolicy {
        LeasePolicy::cto_with(self.inputs.max_session_secs).expect("max_session giả lập hợp lệ")
    }

    fn fresh_lease_id(&mut self) -> LeaseId {
        fake_id!(LeaseId, take_next(&mut self.next_lease_id))
    }

    fn fresh_ticket_id(&mut self) -> TicketId {
        fake_id!(TicketId, take_next(&mut self.next_ticket_id))
    }

    /// Định danh thao tác vé mới (xác định theo bộ đếm kịch bản).
    pub fn fresh_operation_id(&mut self) -> TicketOperationId {
        fake_id!(TicketOperationId, take_next(&mut self.next_operation_id))
    }

    /// Byte challenge mới chưa dùng trong kịch bản này.
    pub fn fresh_challenge_byte(&mut self) -> u8 {
        let byte = self.next_challenge_byte;
        self.next_challenge_byte = self.next_challenge_byte.wrapping_add(1).max(1);
        byte
    }

    /// Bằng chứng hiện diện hợp lệ cho chế độ hiện tại, quan sát tại
    /// `now`, cửa sổ đúng trần F9 của chế độ (đồng hiện diện 60 giây,
    /// phê duyệt chủ 300 giây; trừ ca xét riêng dùng
    /// [`World::presence_until`]).
    #[must_use]
    pub fn presence(&self) -> PresenceEvidence {
        let window = match self.access_mode {
            AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession) => {
                OWNER_APPROVAL_EVIDENCE_MAX_WINDOW_SECS
            }
            _ => CO_PRESENCE_EVIDENCE_MAX_WINDOW_SECS,
        };
        self.presence_until(UnixSeconds::new(self.now().get() + window))
    }

    /// Bằng chứng hiện diện hợp lệ cho chế độ hiện tại với hạn cho trước.
    #[must_use]
    pub fn presence_until(&self, valid_until: UnixSeconds) -> PresenceEvidence {
        let observed_at = self.now();
        match self.access_mode {
            AccessMode::Free | AccessMode::TimeLimited => PresenceEvidence::NotRequired,
            AccessMode::CoOnline(CoOnlineRequirement::BothAppsOnline) => {
                PresenceEvidence::BothAppsOnline(self.co_presence(observed_at, valid_until))
            }
            AccessMode::CoOnline(CoOnlineRequirement::BothInSpace) => {
                PresenceEvidence::BothInSpace(self.co_presence(observed_at, valid_until))
            }
            AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession) => {
                PresenceEvidence::OwnerApproved(OwnerApprovalEvidence::new(
                    fake_id!(OwnerApprovalId, 5),
                    self.session,
                    self.space,
                    self.viewer,
                    self.device,
                    self.owner,
                    observed_at,
                    valid_until,
                ))
            }
        }
    }

    fn co_presence(
        &self,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> CoPresenceEvidence {
        CoPresenceEvidence::new(
            self.viewer,
            self.device,
            self.space,
            self.owner,
            self.other_device,
            observed_at,
            valid_until,
        )
    }

    /// Ảnh chụp thẩm quyền hợp lệ mặc định tại `now` (thành viên còn
    /// quyền xem, thiết bị chính, space Active, hiện diện thỏa). Ca âm
    /// sửa từng trường trên bản sao này.
    #[must_use]
    pub fn snapshot(&self) -> LeaseAuthorizationSnapshot {
        LeaseAuthorizationSnapshot {
            space_id: self.space,
            account_id: self.viewer,
            device_id: self.device,
            account: AccountState::Active,
            membership: MembershipState::Active(Role::Member),
            member_permissions: member_permissions(),
            device: DeviceState::Active(DeviceContext::Primary),
            status: Some(SpaceStatus::Active),
            epoch: self.fence.epoch,
            policy_version: self.fence.policy_version,
            access_mode: self.access_mode,
            space_deadline: None,
            presence: self.presence(),
        }
    }

    fn entry_authentication(&self) -> EntryAuthentication {
        EntryAuthentication::Satisfied(EntryAuthenticationEvidence::new(
            self.viewer,
            self.device,
            self.space,
            self.session,
            self.now(),
            UnixSeconds::new(self.now().get() + AUTH_ASSERTION_WINDOW_SECS),
        ))
    }

    /// Cấp lease với ảnh chụp mặc định tại `now`.
    ///
    /// # Errors
    ///
    /// [`LeaseIssueError`] từ domain.
    pub fn issue_lease(&mut self) -> Result<(), LeaseIssueError> {
        let snapshot = self.snapshot();
        self.issue_lease_with(snapshot)
    }

    /// Cấp lease với ảnh chụp cho trước tại `now`.
    ///
    /// # Errors
    ///
    /// [`LeaseIssueError`] từ domain.
    pub fn issue_lease_with(
        &mut self,
        snapshot: LeaseAuthorizationSnapshot,
    ) -> Result<(), LeaseIssueError> {
        let id = self.fresh_lease_id();
        let lease = Lease::issue(
            id,
            self.session,
            snapshot,
            self.entry_authentication(),
            self.lease_policy(),
            self.now(),
        )?;
        self.lease = Some(lease);
        Ok(())
    }

    /// Lease hiện hành của kịch bản.
    ///
    /// # Panics
    ///
    /// Panic khi kịch bản chưa cấp lease — lỗi kịch bản.
    #[must_use]
    pub fn lease(&self) -> &Lease {
        self.lease.as_ref().expect("kịch bản đã cấp lease")
    }

    /// Lease hiện hành (mutable, cho thu hồi/kết thúc tường minh).
    ///
    /// # Panics
    ///
    /// Panic khi kịch bản chưa cấp lease — lỗi kịch bản.
    pub fn lease_mut(&mut self) -> &mut Lease {
        self.lease.as_mut().expect("kịch bản đã cấp lease")
    }

    /// Làm mới lease với ảnh chụp mặc định tại `now`.
    ///
    /// # Errors
    ///
    /// [`LeaseRenewError`] từ domain; lease cũ (có thể đã bị kết thúc
    /// bởi denial) vẫn giữ trong kịch bản để xét trạng thái sau đó.
    pub fn renew_lease(&mut self) -> Result<(), LeaseRenewError> {
        let snapshot = self.snapshot();
        self.renew_lease_with(snapshot)
    }

    /// Làm mới lease với ảnh chụp cho trước tại `now`, định danh mới
    /// xác định theo bộ đếm.
    ///
    /// # Errors
    ///
    /// Như [`World::renew_lease`].
    pub fn renew_lease_with(
        &mut self,
        snapshot: LeaseAuthorizationSnapshot,
    ) -> Result<(), LeaseRenewError> {
        let new_id = self.fresh_lease_id();
        self.renew_lease_with_id(new_id, snapshot)
    }

    /// Làm mới lease với định danh cho trước (ca trùng định danh).
    ///
    /// # Errors
    ///
    /// Như [`World::renew_lease`].
    pub fn renew_lease_with_id(
        &mut self,
        new_id: LeaseId,
        snapshot: LeaseAuthorizationSnapshot,
    ) -> Result<(), LeaseRenewError> {
        let policy = self.lease_policy();
        let now = self.now();
        let mut old = self.lease.take().expect("kịch bản đã cấp lease");
        match old.renew(new_id, snapshot, policy, now) {
            Ok(renewed) => {
                self.lease = Some(renewed);
                Ok(())
            }
            Err(error) => {
                self.lease = Some(old);
                Err(error)
            }
        }
    }

    /// Kiểm tra lease cho một request nội dung (FR-11) với ảnh chụp cho
    /// trước tại `now`.
    ///
    /// # Errors
    ///
    /// [`LeaseRequestError`] từ domain.
    pub fn authorize_request(
        &mut self,
        snapshot: &LeaseAuthorizationSnapshot,
    ) -> Result<(), LeaseRequestError> {
        let now = self.now();
        let session = self.session;
        authorize_lease_request(self.lease_mut(), snapshot, session, now)
    }

    /// Binding vé giả: đối tượng ciphertext giả đủ lớn cho mọi khoảng
    /// trong kịch bản, fence hiện tại, vé gắn lease hiện hành.
    pub fn binding(
        &mut self,
        operation: TicketOperation,
        purpose: TicketPurpose,
        item_id: ItemId,
        range: Option<ByteRange>,
    ) -> TicketBinding {
        TicketBinding {
            ticket_id: self.fresh_ticket_id(),
            account_id: self.viewer,
            device_id: self.device,
            lease_id: self.lease().id(),
            space_id: self.space,
            item_id,
            object_kind: TicketObjectKind::Original,
            object_version: ObjectVersion::INITIAL,
            ciphertext_digest: ciphertext(),
            // Đối tượng giả 8 đoạn tối đa: đủ chứa mọi khoảng kịch bản
            // kể cả khoảng vượt trần 64 MiB của ca âm (để ca âm chạm
            // đúng trần range, không chạm biên đối tượng).
            object_ciphertext_size: ByteCount::new(8 * TICKET_MAX_RANGE_BYTES),
            operation,
            purpose,
            method: operation.method(),
            range,
            audience_digest: audience(),
            fence: self.fence,
        }
    }

    fn issue_snapshot(&self, binding: &TicketBinding) -> TicketIssueSnapshot {
        TicketIssueSnapshot {
            lifecycle: LifecycleSnapshot {
                space_id: binding.space_id,
                actor: self.viewer,
                device_id: binding.device_id,
                account: AccountState::Active,
                membership: MembershipState::Active(Role::Member),
                member_permissions: member_permissions(),
                device: DeviceState::Active(DeviceContext::Primary),
                expected_owner: self.owner,
                expected_member: Some(self.viewer),
                epoch: binding.fence.epoch,
                policy_version: binding.fence.policy_version,
                restriction: AccountRestriction::None,
            },
            added_by_actor: true,
        }
    }

    fn session_snapshot(
        &self,
        binding: &TicketBinding,
        state: TicketSessionState,
    ) -> TicketSessionSnapshot {
        TicketSessionSnapshot {
            lease_id: binding.lease_id,
            account_id: binding.account_id,
            device_id: binding.device_id,
            space_id: binding.space_id,
            state,
        }
    }

    /// Xin cấp vé với ảnh chụp/phiên hợp lệ mặc định tại `now`.
    ///
    /// # Errors
    ///
    /// [`AccessTicketError`] từ domain.
    pub fn issue_ticket(
        &mut self,
        binding: TicketBinding,
    ) -> Result<AccessTicketOutcome, AccessTicketError> {
        self.issue_ticket_with_session(binding, TicketSessionState::Active)
    }

    /// Xin cấp vé với trạng thái phiên cho trước (ca phiên hết hạn/thu
    /// hồi/không rõ).
    ///
    /// # Errors
    ///
    /// [`AccessTicketError`] từ domain.
    pub fn issue_ticket_with_session(
        &mut self,
        binding: TicketBinding,
        session_state: TicketSessionState,
    ) -> Result<AccessTicketOutcome, AccessTicketError> {
        let snapshot = self.issue_snapshot(&binding);
        let session = self.session_snapshot(&binding, session_state);
        let operation_id = self.fresh_operation_id();
        let now = self.now();
        self.tickets.issue(
            &self.lifecycle,
            &snapshot,
            &session,
            operation_id,
            binding,
            now,
        )
    }

    /// Payload canonical PoP kỳ vọng cho binding này với challenge cho
    /// trước, quan sát tại `now`, cửa sổ 10 giây giả lập.
    #[must_use]
    pub fn canonical_pop(&self, binding: &TicketBinding, challenge_byte: u8) -> CanonicalPop {
        CanonicalPop {
            ticket_id: binding.ticket_id,
            account_id: binding.account_id,
            device_id: binding.device_id,
            space_id: binding.space_id,
            item_id: binding.item_id,
            operation: binding.operation,
            method: binding.method,
            range: binding.range,
            body_digest: body(),
            audience_digest: binding.audience_digest,
            membership_version: binding.fence.membership_version,
            epoch: binding.fence.epoch,
            policy_version: binding.fence.policy_version,
            object_version: binding.object_version,
            ciphertext_digest: binding.ciphertext_digest,
            challenge_digest: challenge(challenge_byte),
            observed_at: self.now(),
            valid_until: UnixSeconds::new(self.now().get() + 10),
        }
    }

    /// Phần trình vé khớp binding tại proxy/broker giả lập.
    #[must_use]
    pub fn presentation(&self, binding: &TicketBinding) -> TicketPresentation {
        TicketPresentation {
            ticket_id: binding.ticket_id,
            method: binding.method,
            range: binding.range,
            body_digest: body(),
            audience_digest: binding.audience_digest,
        }
    }

    /// Khẳng định phá hủy hợp lệ cho binding tại `now` (kiểm online,
    /// fence hiện tại của binding, mọi trạng thái Active).
    #[must_use]
    pub fn destructive_assertion(
        &self,
        binding: &TicketBinding,
    ) -> VerifiedDestructiveExecutionAssertion {
        self.destructive_assertion_with_fence(binding, binding.fence)
    }

    /// Khẳng định phá hủy với fence hiện tại cho trước (ca đổi epoch/
    /// fence sau khi cấp vé).
    #[must_use]
    pub fn destructive_assertion_with_fence(
        &self,
        binding: &TicketBinding,
        current_fence: SpaceFence,
    ) -> VerifiedDestructiveExecutionAssertion {
        VerifiedDestructiveExecutionAssertion::from_server_verification(
            binding.ticket_id,
            binding.operation,
            binding.account_id,
            binding.device_id,
            binding.space_id,
            binding.item_id,
            DestructiveCheckKind::OnlineCheck,
            current_fence,
            AccountState::Active,
            MembershipState::Active(Role::Member),
            DeviceState::Active(DeviceContext::Primary),
            TicketSessionState::Active,
            self.now(),
            UnixSeconds::new(self.now().get() + 10),
        )
    }

    /// Tiêu thụ vé qua đường hợp lệ đầy đủ: fake PoP khớp exact +
    /// khẳng định phá hủy khi thao tác phá hủy, tại `now`.
    ///
    /// # Errors
    ///
    /// [`AccessTicketError`] từ domain.
    pub fn consume_ticket(
        &mut self,
        binding: &TicketBinding,
        challenge_byte: u8,
    ) -> Result<AccessTicketOutcome, AccessTicketError> {
        let expected = self.canonical_pop(binding, challenge_byte);
        let assertion = FakeExactPopVerifier
            .verify(&expected, &expected)
            .expect("fake PoP khớp exact chính nó");
        let destructive = matches!(
            binding.operation,
            TicketOperation::Overwrite | TicketOperation::Delete
        )
        .then(|| self.destructive_assertion(binding));
        let presentation = self.presentation(binding);
        self.consume_raw(presentation, assertion, destructive)
    }

    /// Tiêu thụ vé với phần trình/khẳng định tường minh (ca âm đột biến
    /// từng trường), định danh thao tác mới, tại `now`.
    ///
    /// # Errors
    ///
    /// [`AccessTicketError`] từ domain.
    pub fn consume_raw(
        &mut self,
        presentation: TicketPresentation,
        pop: VerifiedProofOfPossessionAssertion,
        destructive: Option<VerifiedDestructiveExecutionAssertion>,
    ) -> Result<AccessTicketOutcome, AccessTicketError> {
        let operation_id = self.fresh_operation_id();
        self.consume_raw_with_operation(operation_id, presentation, pop, destructive)
    }

    /// Tiêu thụ vé với định danh thao tác cho trước (ca thử lại exact /
    /// replay cùng thao tác).
    ///
    /// # Errors
    ///
    /// [`AccessTicketError`] từ domain.
    pub fn consume_raw_with_operation(
        &mut self,
        operation_id: TicketOperationId,
        presentation: TicketPresentation,
        pop: VerifiedProofOfPossessionAssertion,
        destructive: Option<VerifiedDestructiveExecutionAssertion>,
    ) -> Result<AccessTicketOutcome, AccessTicketError> {
        let now = self.now();
        self.tickets
            .consume(operation_id, presentation, pop, destructive, now)
    }

    /// Fence sau thu hồi thành viên giả lập: epoch + membership_version
    /// tiến (giao dịch nguồn bump trước khi mở lại cấp vé, theo hợp
    /// đồng domain).
    #[must_use]
    pub fn fence_after_member_revocation(&self) -> SpaceFence {
        SpaceFence {
            epoch: self.fence.epoch.next().expect("epoch giả chưa chạm trần"),
            membership_version: MembershipVersion::from_raw(
                self.fence.membership_version.get() + 1,
            )
            .expect("phiên bản giả hợp lệ"),
            ..self.fence
        }
    }

    /// Đánh dấu thu hồi tại `now` (`committed_at == now`, cùng bước với
    /// thu hồi ở nguồn trong giả lập).
    ///
    /// # Errors
    ///
    /// [`AccessTicketError`] từ domain.
    pub fn mark_revocation(
        &mut self,
        scope: RevocationScope,
        fence_at_revocation: SpaceFence,
        served: &[(TicketId, ByteCount)],
    ) -> Result<AccessTicketOutcome, AccessTicketError> {
        let operation_id = self.fresh_operation_id();
        let now = self.now();
        self.tickets
            .mark_revocation(operation_id, scope, fence_at_revocation, now, served, now)
    }

    /// Mở phiên truyền proxy từ vé **đã tiêu thụ thành công** (hợp đồng
    /// tầng gọi của `transfer_guard`); hạn vé lấy từ tóm tắt domain.
    ///
    /// # Panics
    ///
    /// Panic khi vé không còn được domain theo dõi hoặc khẳng định
    /// truyền bị guard từ chối — lỗi kịch bản.
    #[must_use]
    pub fn transfer_session(&self, binding: &TicketBinding) -> TransferSession {
        let summary = self
            .tickets
            .ticket_summary(binding.ticket_id)
            .expect("vé còn được domain theo dõi");
        let authorization = VerifiedTransferAuthorization::from_domain_consume(
            binding.ticket_id,
            binding.account_id,
            binding.device_id,
            binding.space_id,
            binding.operation,
            binding.range,
            summary.issued_at(),
            summary.deadline(),
        )
        .expect("khẳng định truyền giả hợp lệ");
        TransferSession::new(authorization)
    }

    /// Method trình cho một thao tác (tiện cho ca đột biến PoP).
    #[must_use]
    pub const fn method_of(operation: TicketOperation) -> TicketMethod {
        operation.method()
    }
}
