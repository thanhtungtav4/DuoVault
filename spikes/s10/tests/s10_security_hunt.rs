//! Vòng Security Bug Hunter cho spike S10 (giả lập xác định, dữ liệu
//! giả, không mạng): tấn công các biên mà `s10_scenarios.rs` chưa phủ
//! theo danh sách âm B-S4 đã đăng ký cho S10 trong
//! `docs/process/spike-backlog.md` (trần 20 vé/tài khoản, cấp
//! 60/phút/tài khoản, thu hồi thiết bị khi đang xem/prefetch, PoP sai
//! từng trường trình, vé phá hủy khi kiểm online không đạt) cộng các
//! race/biên logic liên quan (khóa tài khoản cắt in-flight, dấu thu
//! hồi ghi muộn, chéo chủ thể lease, hạn tuyệt đối phiên, đồng hồ máy
//! đổi chiều giữa lease).
//!
//! Bốn test ghi nhận residual tầng gọi theo đúng tiền lệ F1 (test
//! xanh ghi nhận hành vi, không sửa chính sách để test xanh), ghi
//! trong báo cáo spike là F6–F10: cấp vé mới sau mất hiện diện phụ
//! thuộc ảnh chụp phiên tầng gọi suy ra (F6); nhãn `purpose`/đối
//! tượng vé do tầng gọi chốt nên relabel prefetch→interactive và đối
//! tượng lạ qua được domain (F7, siết F3); body digest kỳ vọng thuộc
//! tầng xác minh (F8, siết F4); permit trọn range
//! tại deadline − 1 giây — "0 byte tại/sau deadline" của guard là
//! thời điểm cấp phép, việc cắt socket khi giao byte thật thuộc tầng
//! gọi (F10). Mọi số là số **giả lập** trên logic thuần.

use duovault_domain::access_ticket::{
    AccessTicketError, AccessTicketOutcome, AccessTicketPolicy, AccountAccessTickets,
    AudienceDigest, BodyDigest, ByteRange, DestructiveCheckKind, RevocationScope, TicketBinding,
    TicketFinishEnd, TicketMethod, TicketOperation, TicketPurpose, TicketSessionState, TicketState,
    VerifiedDestructiveExecutionAssertion,
};
use duovault_domain::cto_policy::{
    LEASE_TTL_SECS, TICKET_MAX_ISSUED_PER_MINUTE_PER_ACCOUNT, TICKET_MAX_OUTSTANDING_PER_ACCOUNT,
    TICKET_MAX_RANGE_BYTES, TICKET_TTL_SECS,
};
use duovault_domain::invite::UnixSeconds;
use duovault_domain::lease::{
    AccessMode, AccountState, CoPresenceEvidence, DeviceState, EndReason, LeaseDenial,
    LeaseIssueError, LeaseRenewError, LeaseRequestError, LeaseState, MembershipState,
    PresenceEvidence,
};
use duovault_domain::permission::DeviceContext;
use duovault_spike_s10::clock::assess_clock_skew;
use duovault_spike_s10::pop::{FakeExactPopVerifier, PopVerifier};
use duovault_spike_s10::world::{PrefetchGuard, PrefetchRejection, ScenarioInputs, World};
mod common;

use common::{
    MIB, device_id, issue_prefetch_max, issue_prefetch_max_for, issue_prefetch_max_other,
    new_world, range, ticket_state,
};

// ---------------------------------------------------------------------
// Trần tài khoản B-S4: 20 outstanding + 60 cấp/phút (báo cáo S10 chưa
// phủ hai trần này; chỉ phủ 4/thiết bị/space)
// ---------------------------------------------------------------------

#[test]
fn hunt_account_outstanding_cap_20_across_devices() {
    // 5 thiết bị × 4 vé/thiết bị/space = đúng trần 20/tài khoản; vé
    // thứ 21 trên thiết bị thứ sáu (slot thiết bị/space còn trống) vẫn
    // bị trần tài khoản chặn — không lách trần bằng cách nhân thiết bị.
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    for device_index in 0..5_u128 {
        let device = device_id(40_000 + device_index);
        for slot in 0..4_u64 {
            issue_prefetch_max_for(&mut world, device, slot * TICKET_MAX_RANGE_BYTES);
        }
    }
    assert_eq!(
        world.tickets.outstanding_at(
            world.now(),
            duovault_domain::access_ticket::TicketOutstandingScope::Account,
        ),
        TICKET_MAX_OUTSTANDING_PER_ACCOUNT
    );
    let sixth_device = device_id(40_100);
    let item = world.item;
    let mut twenty_first = world.binding(
        TicketOperation::Read,
        TicketPurpose::Prefetch,
        item,
        range(0, MIB),
    );
    twenty_first.device_id = sixth_device;
    assert_eq!(
        world.issue_ticket(twenty_first).map(|_| ()),
        Err(AccessTicketError::OutstandingLimit)
    );
}

#[test]
fn hunt_issue_rate_limit_60_per_minute_window_boundary() {
    // Cấp + tiêu thụ + hoàn tất 60 vé trong cùng giây: vé thứ 61 bị
    // trần tần suất chặn dù outstanding đã giải phóng hết. Cửa sổ trượt
    // nửa mở (now − 60, now]: tại +59 giây vẫn chặn, tại +60 giây cấp
    // lại được.
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    for _ in 0..TICKET_MAX_ISSUED_PER_MINUTE_PER_ACCOUNT {
        let item = world.item;
        let binding = world.binding(
            TicketOperation::Read,
            TicketPurpose::Interactive,
            item,
            range(0, MIB),
        );
        world
            .issue_ticket(binding)
            .expect("cấp trong trần tần suất");
        let challenge_byte = world.fresh_challenge_byte();
        world
            .consume_ticket(&binding, challenge_byte)
            .expect("tiêu thụ");
        let finish_op = world.fresh_operation_id();
        world
            .tickets
            .finish(
                finish_op,
                binding.ticket_id,
                TicketFinishEnd::Completed,
                world.now(),
            )
            .expect("hoàn tất giải phóng slot");
    }
    let issue_one = |world: &mut World| {
        let item = world.item;
        let binding = world.binding(
            TicketOperation::Read,
            TicketPurpose::Interactive,
            item,
            range(0, MIB),
        );
        world.issue_ticket(binding).map(|_| ())
    };
    assert_eq!(
        issue_one(&mut world),
        Err(AccessTicketError::IssueRateLimit),
        "vé thứ 61 trong một phút phải bị chặn"
    );
    world.advance_to_offset(59);
    assert_eq!(
        issue_one(&mut world),
        Err(AccessTicketError::IssueRateLimit),
        "tại +59 giây cửa sổ trượt vẫn chứa 60 vé đầu"
    );
    world.advance_to_offset(60);
    issue_one(&mut world).expect("tại +60 giây cửa sổ đã trượt qua");
}

// ---------------------------------------------------------------------
// Thu hồi thiết bị / khóa tài khoản (B-S4 mục 1: thu hồi thành
// viên/thiết bị khi đang xem và đã prefetch)
// ---------------------------------------------------------------------

#[test]
fn hunt_device_revocation_grace_isolation_and_no_new_issue() {
    // Thu hồi thiết bị: vé đọc cấp trước còn ân hạn kèm đặt chỗ H1,
    // vé thiết bị khác không bị ảnh hưởng, cấp mới cho thiết bị bị thu
    // hồi bị chặn, thiết bị khác cấp tiếp được.
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    let own = issue_prefetch_max(&mut world, 0);
    let other = issue_prefetch_max_other(&mut world, 0);
    let fence = world.fence;
    world
        .mark_revocation(
            RevocationScope::Device {
                device_id: world.device,
            },
            fence,
            &[],
        )
        .expect("dấu thu hồi thiết bị");

    let challenge_byte = world.fresh_challenge_byte();
    world
        .consume_ticket(&own, challenge_byte)
        .expect("vé đọc thiết bị bị thu hồi còn ân hạn");
    assert_eq!(
        world.tickets.post_revocation_reserved().get(),
        TICKET_MAX_RANGE_BYTES,
        "ân hạn thiết bị phải đặt chỗ toàn khoảng"
    );
    let challenge_byte = world.fresh_challenge_byte();
    world
        .consume_ticket(&other, challenge_byte)
        .expect("vé thiết bị khác không bị dấu thiết bị này chạm");
    assert_eq!(
        world.tickets.post_revocation_reserved().get(),
        TICKET_MAX_RANGE_BYTES,
        "tiêu thụ vé thiết bị khác không đặt chỗ hậu-thu-hồi"
    );

    let item = world.item;
    let fresh_own = world.binding(
        TicketOperation::Read,
        TicketPurpose::Interactive,
        item,
        range(0, MIB),
    );
    assert_eq!(
        world.issue_ticket(fresh_own).map(|_| ()),
        Err(AccessTicketError::RevocationBlocked),
        "thiết bị bị thu hồi không cấp vé mới được"
    );
    issue_prefetch_max_other(&mut world, TICKET_MAX_RANGE_BYTES);

    // Vé phá hủy của thiết bị bị thu hồi: ân hạn chỉ cho Read.
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    let item = world.item;
    let delete = world.binding(
        TicketOperation::Delete,
        TicketPurpose::Interactive,
        item,
        None,
    );
    world.issue_ticket(delete).expect("cấp vé xóa");
    let fence = world.fence;
    world
        .mark_revocation(
            RevocationScope::Device {
                device_id: world.device,
            },
            fence,
            &[],
        )
        .expect("dấu thu hồi thiết bị");
    let challenge_byte = world.fresh_challenge_byte();
    assert_eq!(
        world.consume_ticket(&delete, challenge_byte).map(|_| ()),
        Err(AccessTicketError::RevocationBlocked)
    );
}

#[test]
fn hunt_account_lock_immediate_cut_inflight_unlock_no_revive() {
    // Khóa tài khoản (H5) cắt ngay: vé in-flight bị abort, vé Issued bị
    // thu hồi, không ân hạn đọc. Mở khóa không hồi sinh vé đã cắt,
    // nhưng cấp vé mới lại được.
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    let inflight = issue_prefetch_max(&mut world, 0);
    let issued = issue_prefetch_max(&mut world, TICKET_MAX_RANGE_BYTES);
    let challenge_byte = world.fresh_challenge_byte();
    world
        .consume_ticket(&inflight, challenge_byte)
        .expect("tiêu thụ vé in-flight");
    let fence = world.fence;
    world
        .mark_revocation(RevocationScope::Account, fence, &[])
        .expect("dấu khóa tài khoản");
    assert!(matches!(
        ticket_state(&world, &inflight),
        TicketState::Aborted { .. }
    ));
    assert!(matches!(
        ticket_state(&world, &issued),
        TicketState::Revoked { .. }
    ));
    let challenge_byte = world.fresh_challenge_byte();
    assert_eq!(
        world.consume_ticket(&issued, challenge_byte).map(|_| ()),
        Err(AccessTicketError::TicketNotAvailable),
        "khóa tài khoản không có ân hạn đọc"
    );
    let item = world.item;
    let fresh = world.binding(
        TicketOperation::Read,
        TicketPurpose::Interactive,
        item,
        range(0, MIB),
    );
    assert_eq!(
        world.issue_ticket(fresh).map(|_| ()),
        Err(AccessTicketError::RevocationBlocked)
    );

    let fence = world.fence;
    world
        .mark_revocation(RevocationScope::AccountUnlock, fence, &[])
        .expect("dấu mở khóa tài khoản");
    let challenge_byte = world.fresh_challenge_byte();
    assert_eq!(
        world.consume_ticket(&issued, challenge_byte).map(|_| ()),
        Err(AccessTicketError::TicketNotAvailable),
        "mở khóa không hồi sinh vé đã cắt"
    );
    issue_prefetch_max(&mut world, 0);
}

#[test]
fn hunt_late_revocation_mark_backdate_rejected() {
    // Dấu thu hồi ghi muộn (commit nguồn trước giờ ghi dấu) bị từ chối
    // fail-closed thay vì âm thầm thiếu đặt chỗ byte đã phục vụ trong
    // khoảng trễ; không dấu nào được ghi, vé giữ nguyên. Ghi đúng giờ
    // (committed_at == now) thì đạt.
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    let binding = issue_prefetch_max(&mut world, 0);
    world.advance_to_offset(10);
    let operation_id = world.fresh_operation_id();
    let fence_after = world.fence_after_member_revocation();
    let space = world.space;
    assert_eq!(
        world
            .tickets
            .mark_revocation(
                operation_id,
                RevocationScope::Member { space_id: space },
                fence_after,
                world.at(5),
                &[],
                world.now(),
            )
            .map(|_| ()),
        Err(AccessTicketError::InvalidBinding)
    );
    assert_eq!(world.tickets.revocation_mark_count(), 0);
    assert_eq!(ticket_state(&world, &binding), TicketState::Issued);
    world
        .mark_revocation(
            RevocationScope::Member { space_id: space },
            fence_after,
            &[],
        )
        .expect("dấu ghi đúng giờ đạt");
    assert_eq!(world.tickets.revocation_mark_count(), 1);
}

// ---------------------------------------------------------------------
// Đột biến phần trình / khẳng định phá hủy / chéo tài khoản
// ---------------------------------------------------------------------

#[test]
fn hunt_presentation_field_mutations_rejected() {
    // Phần trình tại proxy/broker lệch binding từng trường (kể cả khi
    // PoP khớp phần trình đã đột biến, mô phỏng chữ ký trên request đã
    // sửa) đều bị domain từ chối; vé giữ Issued và dùng được sau đó.
    for field in [0, 1, 3] {
        let mut world = new_world();
        world.issue_lease().expect("cấp lease");
        let item = world.item;
        let binding = world.binding(
            TicketOperation::Read,
            TicketPurpose::Interactive,
            item,
            range(0, MIB),
        );
        world.issue_ticket(binding).expect("cấp vé đọc");
        let mut presentation = world.presentation(&binding);
        let mut pop = world.canonical_pop(&binding, 83);
        match field {
            0 => {
                presentation.range = range(0, 2 * MIB);
                pop.range = presentation.range;
            }
            1 => {
                presentation.method = TicketMethod::Put;
                pop.method = TicketMethod::Put;
            }
            _ => {
                presentation.audience_digest =
                    AudienceDigest::from_parts(1, [10; 32]).expect("digest");
                pop.audience_digest = presentation.audience_digest;
            }
        }
        assert_eq!(
            world
                .consume_raw(presentation, pop.into_assertion(), None)
                .map(|_| ()),
            Err(AccessTicketError::AssertionMismatch),
            "đột biến trường trình {field} phải bị từ chối"
        );
        assert_eq!(ticket_state(&world, &binding), TicketState::Issued);
        world
            .consume_ticket(&binding, 84)
            .expect("vé còn dùng được sau lần trình đột biến");
    }
}

fn destructive_with_states(
    world: &World,
    binding: &TicketBinding,
    account: AccountState,
    membership: MembershipState,
    device: DeviceState,
    session: TicketSessionState,
) -> VerifiedDestructiveExecutionAssertion {
    VerifiedDestructiveExecutionAssertion::from_server_verification(
        binding.ticket_id,
        binding.operation,
        binding.account_id,
        binding.device_id,
        binding.space_id,
        binding.item_id,
        DestructiveCheckKind::OnlineCheck,
        binding.fence,
        account,
        membership,
        device,
        session,
        world.now(),
        UnixSeconds::new(world.now().get() + 10),
    )
}

#[test]
fn hunt_destructive_assertion_non_active_states_rejected() {
    // Kiểm online phá hủy không đạt ở bất kỳ trục nào (tài khoản/thành
    // viên/thiết bị/phiên không Active, kể cả Unknown) đều fail-closed
    // dù fence khớp exact; vé giữ Issued.
    let variants: [(
        AccountState,
        MembershipState,
        DeviceState,
        TicketSessionState,
    ); 8] = [
        (
            AccountState::Inactive,
            MembershipState::Active(duovault_domain::space::Role::Member),
            DeviceState::Active(DeviceContext::Primary),
            TicketSessionState::Active,
        ),
        (
            AccountState::Unknown,
            MembershipState::Active(duovault_domain::space::Role::Member),
            DeviceState::Active(DeviceContext::Primary),
            TicketSessionState::Active,
        ),
        (
            AccountState::Active,
            MembershipState::NotMember,
            DeviceState::Active(DeviceContext::Primary),
            TicketSessionState::Active,
        ),
        (
            AccountState::Active,
            MembershipState::Unknown,
            DeviceState::Active(DeviceContext::Primary),
            TicketSessionState::Active,
        ),
        (
            AccountState::Active,
            MembershipState::Active(duovault_domain::space::Role::Member),
            DeviceState::Revoked,
            TicketSessionState::Active,
        ),
        (
            AccountState::Active,
            MembershipState::Active(duovault_domain::space::Role::Member),
            DeviceState::Unknown,
            TicketSessionState::Active,
        ),
        (
            AccountState::Active,
            MembershipState::Active(duovault_domain::space::Role::Member),
            DeviceState::Active(DeviceContext::Primary),
            TicketSessionState::Revoked,
        ),
        (
            AccountState::Active,
            MembershipState::Active(duovault_domain::space::Role::Member),
            DeviceState::Active(DeviceContext::Primary),
            TicketSessionState::Unknown,
        ),
    ];
    for (index, (account, membership, device, session)) in variants.into_iter().enumerate() {
        let mut world = new_world();
        world.issue_lease().expect("cấp lease");
        let item = world.item;
        let delete = world.binding(
            TicketOperation::Delete,
            TicketPurpose::Interactive,
            item,
            None,
        );
        world.issue_ticket(delete).expect("cấp vé xóa");
        let presentation = world.presentation(&delete);
        let pop = world.canonical_pop(&delete, 85).into_assertion();
        let destructive =
            destructive_with_states(&world, &delete, account, membership, device, session);
        assert_eq!(
            world
                .consume_raw(presentation, pop, Some(destructive))
                .map(|_| ()),
            Err(AccessTicketError::AssertionMismatch),
            "biến thể trạng thái {index} phải fail-closed"
        );
        assert_eq!(ticket_state(&world, &delete), TicketState::Issued);
    }
}

#[test]
fn hunt_cross_account_ticket_issue_and_consume_rejected() {
    // Vé của tài khoản này không cấp/tiêu thụ được trong aggregate tài
    // khoản khác; binding mang tài khoản khác bị từ chối ngay khi cấp.
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    let item = world.item;
    let mut foreign = world.binding(
        TicketOperation::Read,
        TicketPurpose::Interactive,
        item,
        range(0, MIB),
    );
    foreign.account_id = world.owner;
    assert_eq!(
        world.issue_ticket(foreign).map(|_| ()),
        Err(AccessTicketError::SnapshotMismatch)
    );

    let binding = world.binding(
        TicketOperation::Read,
        TicketPurpose::Interactive,
        item,
        range(0, MIB),
    );
    world.issue_ticket(binding).expect("cấp vé đúng tài khoản");
    let mut other_aggregate =
        AccountAccessTickets::create(world.owner, AccessTicketPolicy::cto(), world.now())
            .expect("aggregate tài khoản khác");
    let operation_id = world.fresh_operation_id();
    let presentation = world.presentation(&binding);
    let pop = world.canonical_pop(&binding, 86).into_assertion();
    assert_eq!(
        other_aggregate
            .consume(operation_id, presentation, pop, None, world.now())
            .map(|_| ()),
        Err(AccessTicketError::TicketNotAvailable),
        "sao chép vé sang aggregate tài khoản khác không tiêu thụ được"
    );
    // Vé gốc vẫn dùng được đúng tài khoản.
    world.consume_ticket(&binding, 87).expect("đúng tài khoản");
}

// ---------------------------------------------------------------------
// Lease: chéo chủ thể, hạn tuyệt đối phiên, đồng hồ máy đổi chiều
// ---------------------------------------------------------------------

#[test]
fn hunt_lease_subject_mismatch_cross_device_account_space() {
    // Sao chép lease sang thiết bị/tài khoản/space khác: làm mới và
    // request đều bị từ chối, lease gốc giữ nguyên không bị kết thúc
    // bởi lần trình sai (không tự DoS phiên hợp lệ).
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    let mut snapshot = world.snapshot();
    snapshot.device_id = world.other_device;
    assert_eq!(
        world.renew_lease_with(snapshot),
        Err(LeaseRenewError::SubjectMismatch)
    );
    let mut snapshot = world.snapshot();
    snapshot.account_id = world.owner;
    assert_eq!(
        world.renew_lease_with(snapshot),
        Err(LeaseRenewError::SubjectMismatch)
    );
    let mut snapshot = world.snapshot();
    snapshot.space_id = world.other_space;
    assert_eq!(
        world.renew_lease_with(snapshot),
        Err(LeaseRenewError::SubjectMismatch)
    );
    let mut snapshot = world.snapshot();
    snapshot.device_id = world.other_device;
    assert_eq!(
        world.authorize_request(&snapshot),
        Err(LeaseRequestError::SubjectMismatch)
    );
    assert_eq!(world.lease().state(), LeaseState::Active);
    world.advance_to_offset(30);
    world.renew_lease().expect("lease gốc vẫn làm mới được");
}

#[test]
fn hunt_max_session_absolute_deadline_caps_renewal_chain() {
    // Hạn tuyệt đối phiên (đầu vào giả lập 300 giây) chặn trên mọi lần
    // làm mới: hạn lease không vượt hạn tuyệt đối, nới max_session ở
    // chính sách lúc làm mới không kéo dài được, chạm hạn tuyệt đối thì
    // phiên kết thúc cứng.
    let inputs = ScenarioInputs {
        max_session_secs: LEASE_TTL_SECS,
        ..ScenarioInputs::simulated()
    };
    let mut world = World::with_mode(inputs, AccessMode::Free);
    world.issue_lease().expect("cấp lease");
    assert_eq!(world.lease().absolute_deadline(), world.at(LEASE_TTL_SECS));
    world.advance_to_offset(LEASE_TTL_SECS / 2);
    world.renew_lease().expect("làm mới tại mốc 50%");
    assert_eq!(
        world.lease().expires_at(),
        world.at(LEASE_TTL_SECS),
        "hạn lease bị cắt bởi hạn tuyệt đối, không đủ TTL mới"
    );
    // Nới chính sách phiên tối đa lúc làm mới (tới trần CTO
    // 3.600 giây; nới hơn trần bị LeasePolicy từ chối) không kéo
    // dài hạn tuyệt đối đã chốt lúc cấp.
    world.inputs.max_session_secs = 3_600;
    world.advance_to_offset(LEASE_TTL_SECS - 1);
    world.renew_lease().expect("làm mới sát hạn tuyệt đối");
    assert_eq!(world.lease().expires_at(), world.at(LEASE_TTL_SECS));
    assert_eq!(world.lease().absolute_deadline(), world.at(LEASE_TTL_SECS));
    world.advance_to_offset(LEASE_TTL_SECS);
    assert_eq!(
        world.renew_lease(),
        Err(LeaseRenewError::Denied(LeaseDenial::SessionDeadlineReached))
    );
    assert_eq!(
        world.lease().state(),
        LeaseState::Ended(EndReason::SessionDeadlineReached)
    );
}

#[test]
fn hunt_clock_skew_flip_mid_lease_and_tolerance_boundary() {
    // Biên dung sai: ±120 giây trong dung sai, ±121 giây gắn cờ.
    // Đồng hồ máy đổi chiều giữa lease (−10 phút → +10 phút → −10
    // phút) không đổi mốc làm mới/hạn theo giờ server.
    let tolerance = ScenarioInputs::simulated().clock_tolerance_secs;
    // Chế độ tự do: đo timeline TTL server không bị hiện diện cắt.
    let mut world = World::with_mode(ScenarioInputs::simulated(), AccessMode::Free);
    for (skew, flagged) in [(-121_i64, true), (-120, false), (120, false), (121, true)] {
        let assessment = assess_clock_skew(
            world.now(),
            UnixSeconds::new(world.now().get() + skew),
            tolerance,
        );
        assert_eq!(assessment.is_flagged(), flagged, "lệch {skew} giây");
    }
    world.issue_lease().expect("cấp lease");
    // Máy chậm −10 phút lúc cấp, nhảy nhanh +10 phút trước mốc làm mới:
    // làm mới sớm theo giờ server vẫn bị từ chối.
    world.advance_to_offset(LEASE_TTL_SECS / 2 - 1);
    assert!(matches!(
        world.renew_lease(),
        Err(LeaseRenewError::TooEarly { .. })
    ));
    world.advance_to_offset(LEASE_TTL_SECS / 2);
    world.renew_lease().expect("làm mới đúng mốc server");
    assert_eq!(
        world.lease().expires_at(),
        world.at(LEASE_TTL_SECS / 2 + LEASE_TTL_SECS)
    );
    // Máy lại chậm −10 phút: request tại hạn server − 1 được, tại hạn
    // server bị từ chối — lệch máy không kéo dài quyền xem.
    let expiry = LEASE_TTL_SECS / 2 + LEASE_TTL_SECS;
    world.advance_to_offset(expiry - 1);
    let snapshot = world.snapshot();
    world
        .authorize_request(&snapshot)
        .expect("request trước hạn server");
    world.advance_to_offset(expiry);
    let snapshot = world.snapshot();
    assert_eq!(
        world.authorize_request(&snapshot),
        Err(LeaseRequestError::Expired)
    );
}

#[test]
fn hunt_preissued_ticket_after_lease_expiry_bounded_by_ticket_deadline() {
    // Cùng lớp F1 nhưng lease hết hạn tự nhiên: vé cấp tại hạn lease
    // − 1 giây còn tiêu thụ được tới hạn vé của nó (≤ 90 giây từ lúc
    // cấp), không hơn — dù lease đã Expired.
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    world.advance_to_offset(LEASE_TTL_SECS - 1);
    let binding = issue_prefetch_max(&mut world, 0);
    world.advance_to_offset(LEASE_TTL_SECS);
    let snapshot = world.snapshot();
    assert_eq!(
        world.authorize_request(&snapshot),
        Err(LeaseRequestError::Expired)
    );
    world.advance_to_offset(LEASE_TTL_SECS - 1 + TICKET_TTL_SECS - 1);
    let challenge_byte = world.fresh_challenge_byte();
    world
        .consume_ticket(&binding, challenge_byte)
        .expect("vé còn dùng tại hạn vé − 1 dù lease đã hết hạn");

    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    world.advance_to_offset(LEASE_TTL_SECS - 1);
    let binding = issue_prefetch_max(&mut world, 0);
    world.advance_to_offset(LEASE_TTL_SECS - 1 + TICKET_TTL_SECS);
    let challenge_byte = world.fresh_challenge_byte();
    assert_eq!(
        world.consume_ticket(&binding, challenge_byte).map(|_| ()),
        Err(AccessTicketError::TicketNotAvailable),
        "không quá hạn vé dù lease hết hạn sau lúc cấp"
    );
}

// ---------------------------------------------------------------------
// Ghi nhận residual tầng gọi (tiền lệ F1: test xanh ghi nhận, không
// sửa chính sách/domain để test xanh)
// ---------------------------------------------------------------------

#[test]
fn hunt_record_new_ticket_after_presence_loss_depends_on_caller_session_snapshot() {
    // GHI NHẬN PHÁT HIỆN F6 của báo cáo spike: F1 chỉ ghi
    // vé cấp trước mất hiện diện còn dùng ≤ 90 giây. Việc chặn cấp vé
    // MỚI sau mất hiện diện không nằm trong aggregate vé: domain chỉ
    // xét ảnh chụp phiên tầng gọi truyền. Tầng gọi suy đúng trạng thái
    // phiên từ lease đã kết thúc (kèm authorize_lease_request theo hợp
    // đồng domain) thì bị chặn; ảnh chụp phiên còn "Active" cũ thì
    // domain vẫn cấp vé mới sau khi lease đã kết thúc vì mất hiện diện.
    let mut world = new_world();
    world.issue_lease().expect("cấp lease Cùng online");
    world.advance_to_offset(10);
    let mut snapshot = world.snapshot();
    snapshot.presence = PresenceEvidence::NotSatisfied;
    assert!(world.authorize_request(&snapshot).is_err());
    assert_eq!(
        world.lease().state(),
        LeaseState::Ended(EndReason::PresenceUnavailable)
    );

    // Ảnh chụp phiên suy đúng từ lease đã kết thúc: chặn cấp mới.
    let item = world.item;
    let binding = world.binding(
        TicketOperation::Read,
        TicketPurpose::Interactive,
        item,
        range(0, MIB),
    );
    assert_eq!(
        world
            .issue_ticket_with_session(binding, TicketSessionState::Revoked)
            .map(|_| ()),
        Err(AccessTicketError::NotAuthorized)
    );
    // Ảnh chụp phiên cũ còn Active: domain cấp được — chặn cấp mới là
    // residual tầng gọi, không phải bất biến domain tự thực thi.
    let binding = world.binding(
        TicketOperation::Read,
        TicketPurpose::Interactive,
        item,
        range(0, MIB),
    );
    let outcome = world
        .issue_ticket_with_session(binding, TicketSessionState::Active)
        .expect("domain cấp vé khi ảnh chụp phiên còn Active");
    assert!(matches!(outcome, AccessTicketOutcome::Applied { .. }));
}

#[test]
fn hunt_record_prefetch_relabel_interactive_and_foreign_item_domain_issues() {
    // GHI NHẬN PHÁT HIỆN F7 của báo cáo spike (siết F3): giới hạn
    // prefetch theo đối tượng + đoạn kế chỉ có nghĩa nếu tầng gọi tự suy `purpose`/đối tượng đang
    // xem phía server. Cùng một khoảng ngoài đoạn kế, nhãn Prefetch bị
    // guard tầng gọi chặn nhưng nhãn Interactive được domain cấp và
    // tiêu thụ; đối tượng khác đối tượng đang xem cũng vậy. Domain
    // không biết đối tượng nào thuộc space/đang xem — broker/tầng gọi
    // phải chốt, không tin nhãn máy khách khai.
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    let guard = PrefetchGuard {
        current_item: world.item,
        next_segment: ByteRange::new(TICKET_MAX_RANGE_BYTES, TICKET_MAX_RANGE_BYTES)
            .expect("đoạn kế"),
    };
    let far_prefetch = world.binding(
        TicketOperation::Read,
        TicketPurpose::Prefetch,
        world.item,
        range(2 * TICKET_MAX_RANGE_BYTES, TICKET_MAX_RANGE_BYTES),
    );
    assert_eq!(
        guard.check(&far_prefetch),
        Err(PrefetchRejection::OutsideNextSegment)
    );
    let far_interactive = world.binding(
        TicketOperation::Read,
        TicketPurpose::Interactive,
        world.item,
        range(2 * TICKET_MAX_RANGE_BYTES, TICKET_MAX_RANGE_BYTES),
    );
    assert_eq!(
        guard.check(&far_interactive),
        Err(PrefetchRejection::NotReadPrefetch)
    );
    world
        .issue_ticket(far_interactive)
        .expect("domain cấp vé Interactive ngoài đoạn kế");
    let challenge_byte = world.fresh_challenge_byte();
    world
        .consume_ticket(&far_interactive, challenge_byte)
        .expect("tiêu thụ vé Interactive ngoài đoạn kế");

    let foreign_item = world.binding(
        TicketOperation::Read,
        TicketPurpose::Interactive,
        world.other_item,
        range(0, TICKET_MAX_RANGE_BYTES),
    );
    world
        .issue_ticket(foreign_item)
        .expect("domain cấp vé đối tượng khác đối tượng đang xem");
}

#[test]
fn hunt_co_presence_evidence_window_capped_f9() {
    // F9 đã đóng ở domain: cửa sổ đồng hiện diện quá 60 giây bị từ
    // chối tại cấp/làm mới/request dù còn tươi, lease kết thúc
    // PresenceUnavailable ở làm mới/request.
    let mut world = new_world();
    let long_presence = PresenceEvidence::BothAppsOnline(CoPresenceEvidence::new(
        world.viewer,
        world.device,
        world.space,
        world.owner,
        world.other_device,
        world.at(0),
        world.at(100_000),
    ));
    let mut snapshot = world.snapshot();
    snapshot.presence = long_presence;
    assert_eq!(
        world.issue_lease_with(snapshot),
        Err(LeaseIssueError::Denied(
            LeaseDenial::PresenceEvidenceWindowTooLong
        ))
    );
    world.issue_lease().expect("cấp lease cửa sổ đúng trần");
    world.advance_to_offset(30);
    let mut snapshot = world.snapshot();
    snapshot.presence = PresenceEvidence::BothAppsOnline(CoPresenceEvidence::new(
        world.viewer,
        world.device,
        world.space,
        world.owner,
        world.other_device,
        world.now(),
        UnixSeconds::new(world.now().get() + 61),
    ));
    assert_eq!(
        world.renew_lease_with(snapshot),
        Err(LeaseRenewError::Denied(
            LeaseDenial::PresenceEvidenceWindowTooLong
        ))
    );
    assert_eq!(
        world.lease().state(),
        LeaseState::Ended(EndReason::PresenceUnavailable)
    );
}

#[test]
fn hunt_record_serve_permit_full_range_at_deadline_minus_one() {
    // GHI NHẬN PHÁT HIỆN F10 của báo cáo spike (siết tuyên bố
    // slow-stream): guard cấp phép trọn range 64 MiB tại deadline − 1 giây và phiên terminal
    // Completed ngay. "0 byte tại/sau deadline" là thời điểm cấp phép;
    // byte thật giao qua socket sau deadline hay không phụ thuộc tầng
    // gọi cắt socket/chọn kích thước chunk — guard không còn tham gia
    // sau permit cuối.
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    let binding = issue_prefetch_max(&mut world, 0);
    let challenge_byte = world.fresh_challenge_byte();
    world
        .consume_ticket(&binding, challenge_byte)
        .expect("tiêu thụ");
    let mut session = world.transfer_session(&binding);
    let permit = session
        .serve_chunk(world.at(TICKET_TTL_SECS - 1), TICKET_MAX_RANGE_BYTES)
        .expect("permit tại deadline − 1");
    assert_eq!(permit.len(), TICKET_MAX_RANGE_BYTES);
    assert!(permit.completes_range());
    assert!(session.is_terminal());
}

#[test]
fn hunt_record_body_digest_expected_value_is_verifier_layer() {
    // GHI NHẬN PHÁT HIỆN F8 của báo cáo spike (siết F4): F4 ghi
    // challenge đúng-đã-cấp thuộc tầng xác minh; body digest cũng vậy. Binding vé không chứa body
    // digest kỳ vọng nên domain chỉ kiểm presentation khớp PoP: đột
    // biến nhất quán cả hai được domain chấp nhận. Fake verifier so
    // với payload kỳ vọng của server thì từ chối — giá trị kỳ vọng
    // (challenge + body digest) là residual tầng xác minh, domain
    // không tự thực thi.
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    let item = world.item;
    let binding = world.binding(
        TicketOperation::Read,
        TicketPurpose::Interactive,
        item,
        range(0, MIB),
    );
    world.issue_ticket(binding).expect("cấp vé đọc");
    let expected = world.canonical_pop(&binding, 88);
    let mut presented = expected;
    presented.body_digest = BodyDigest::from_parts(1, [4; 32]).expect("digest");
    assert!(
        FakeExactPopVerifier.verify(&presented, &expected).is_none(),
        "fake verifier từ chối body digest lệch kỳ vọng"
    );
    let mut presentation = world.presentation(&binding);
    presentation.body_digest = presented.body_digest;
    world
        .consume_raw(presentation, presented.into_assertion(), None)
        .expect("domain chấp nhận body digest nhất quán presentation/PoP");
}
