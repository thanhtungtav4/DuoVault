//! Kịch bản spike S10 (giả lập xác định, dữ liệu giả, không mạng).
//!
//! Năm nhóm ca theo brief Tech Lead: (1) timeline thu hồi xấu nhất,
//! (2) lệch đồng hồ máy, (3) ca âm B-S4 mức logic, (4) slow-stream qua
//! deadline vé, (5) Cùng online mất hiện diện. Mọi số là số **giả lập**
//! trên logic thuần; kết quả từng ca ghi trong
//! `docs/spikes/s10-lease-clock.md`.

use duovault_domain::access_ticket::{
    AccessTicketEffect, AccessTicketError, AccessTicketOutcome, ByteRange, ManifestVersion,
    MembershipVersion, ObjectVersion, RevocationScope, SpaceLockCause, StateVersion, TicketBinding,
    TicketMethod, TicketOperation, TicketOutstandingScope, TicketPurpose, TicketSessionState,
    TicketState,
};
use duovault_domain::cto_policy::{
    LEASE_RENEW_BEFORE_EXPIRY_SECS, LEASE_TTL_SECS, TICKET_MAX_OUTSTANDING_PER_DEVICE_SPACE,
    TICKET_MAX_RANGE_BYTES, TICKET_POST_REVOCATION_MAX_BYTES_PER_DEVICE_SPACE, TICKET_TTL_SECS,
};
use duovault_domain::ids::{AccountId, TicketId};
use duovault_domain::invite::UnixSeconds;
use duovault_domain::lease::{
    AccessMode, CoOnlineRequirement, EndReason, LeaseDenial, LeaseRenewError, LeaseRequestError,
    LeaseState, PolicyVersion, PresenceEvidence, RevocationReason,
};
use duovault_domain::space::Epoch;
use duovault_proxy::transfer_guard::TransferGuardError;
use duovault_spike_s10::clock::assess_clock_skew;
use duovault_spike_s10::pop::{CanonicalPop, FakeExactPopVerifier, PopVerifier};
use duovault_spike_s10::world::{
    PrefetchGuard, PrefetchRejection, ScenarioInputs, World, challenge,
};
use uuid::Uuid;

mod common;

use common::{MIB, issue_prefetch_max, new_world, range, ticket_state};

// ---------------------------------------------------------------------
// Nhóm 1 — Timeline thu hồi xấu nhất (giả lập)
// ---------------------------------------------------------------------

/// Dựng timeline xấu nhất: lease tại t0, làm mới tại mốc 50%, prefetch
/// đủ trần outstanding cùng giây, thu hồi thành viên ngay sau đó (cùng
/// giây, thứ tự sequence sau cấp vé). Trả về world + 4 binding + mốc
/// thu hồi (offset giây từ t0).
fn worst_case_revocation() -> (World, Vec<TicketBinding>, i64) {
    // Chế độ tự do: hiện diện không cắt hạn lease, timeline TTL
    // 300/150 đo được nguyên vẹn (đồng hiện diện trần 60 cắt hạn
    // lease tại 60, xét riêng ở nhóm 5).
    let mut world = World::with_mode(ScenarioInputs::simulated(), AccessMode::Free);
    world.issue_lease().expect("cấp lease t0");
    assert_eq!(world.lease().issued_at(), world.at(0));
    assert_eq!(world.lease().expires_at(), world.at(LEASE_TTL_SECS));
    // Mốc làm mới = còn 50% thời lượng (150/300 giây CTO-BS2-01).
    assert_eq!(
        world.lease().renew_after(),
        world.at(LEASE_TTL_SECS - LEASE_RENEW_BEFORE_EXPIRY_SECS)
    );
    assert_eq!(LEASE_RENEW_BEFORE_EXPIRY_SECS * 2, LEASE_TTL_SECS);

    // Làm mới đúng mốc 50%.
    let renew_offset = LEASE_TTL_SECS - LEASE_RENEW_BEFORE_EXPIRY_SECS;
    world.advance_to_offset(renew_offset);
    world.renew_lease().expect("làm mới tại mốc 50%");
    assert_eq!(world.lease().issued_at(), world.at(renew_offset));
    assert_eq!(
        world.lease().expires_at(),
        world.at(renew_offset + LEASE_TTL_SECS)
    );

    // Prefetch đủ trần outstanding, mỗi vé một đoạn tối đa, cùng giây.
    let mut bindings = Vec::new();
    for index in 0..u64::from(TICKET_MAX_OUTSTANDING_PER_DEVICE_SPACE) {
        bindings.push(issue_prefetch_max(
            &mut world,
            index * TICKET_MAX_RANGE_BYTES,
        ));
    }
    assert_eq!(
        world.tickets.outstanding_at(
            world.now(),
            TicketOutstandingScope::DeviceSpace {
                device_id: world.device,
                space_id: world.space,
            },
        ),
        TICKET_MAX_OUTSTANDING_PER_DEVICE_SPACE
    );

    // Thu hồi ngay sau prefetch, cùng giây (trường hợp xấu nhất theo
    // độ phân giải giây của domain): lease thu hồi + dấu thu hồi vé
    // trong cùng bước giả lập, đúng hợp đồng tầng gọi của domain.
    let revoke_offset = renew_offset;
    assert!(
        world
            .lease_mut()
            .revoke(RevocationReason::MembershipUnavailable)
    );
    let fence_after = world.fence_after_member_revocation();
    let space = world.space;
    world
        .mark_revocation(
            RevocationScope::Member { space_id: space },
            fence_after,
            &[],
        )
        .expect("đánh dấu thu hồi thành viên");
    (world, bindings, revoke_offset)
}

#[test]
fn g1_worst_case_revocation_timeline_bounds() {
    let (mut world, bindings, revoke_offset) = worst_case_revocation();

    // Phiên khóa ngay tại thu hồi (0 giây giả lập, vì harness thu hồi
    // lease cùng bước với dấu vé theo hợp đồng tầng gọi); trần cấu trúc
    // nếu chỉ phát hiện qua hết hạn là TTL lease 300 giây = 5 phút.
    assert_eq!(
        world.lease().state(),
        LeaseState::Revoked(RevocationReason::MembershipUnavailable)
    );
    assert!(!world.lease().is_usable_at(world.now()));
    // Trần cấu trúc khóa phiên = TTL lease CTO = 300 giây (5 phút).
    assert_eq!(LEASE_TTL_SECS, 300);
    let snapshot = world.snapshot();
    assert_eq!(
        world.authorize_request(&snapshot),
        Err(LeaseRequestError::AlreadyTerminated(LeaseState::Revoked(
            RevocationReason::MembershipUnavailable
        )))
    );
    // Không cấp vé mới sau dấu thu hồi, kể cả ảnh chụp còn "đẹp".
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

    // Vé cuối hết dùng ≤ 90 giây sau thu hồi: hạn vé = thu hồi + 90.
    for binding in &bindings {
        let summary = world
            .tickets
            .ticket_summary(binding.ticket_id)
            .expect("vé còn được theo dõi");
        assert_eq!(summary.issued_at(), world.at(revoke_offset));
        assert_eq!(
            summary.expires_at(),
            world.at(revoke_offset + TICKET_TTL_SECS)
        );
        assert!(summary.expires_at().get() - world.at(revoke_offset).get() <= 90);
    }

    // Ân hạn đọc: tiêu thụ cả 4 vé sau thu hồi, đặt chỗ hậu-thu-hồi
    // đúng trần 256 MiB/thiết bị/space, không vượt.
    world.advance_to_offset(revoke_offset + 1);
    let mut reserved_effect_bytes = 0_u64;
    for binding in &bindings {
        let challenge_byte = world.fresh_challenge_byte();
        let outcome = world
            .consume_ticket(binding, challenge_byte)
            .expect("tiêu thụ vé ân hạn sau thu hồi");
        let AccessTicketOutcome::Applied { effects, .. } = outcome else {
            panic!("tiêu thụ phải Applied");
        };
        for effect in effects {
            if let AccessTicketEffect::PostRevocationBytesReserved { bytes, .. } = effect {
                reserved_effect_bytes += bytes.get();
            }
        }
    }
    assert_eq!(
        reserved_effect_bytes,
        TICKET_POST_REVOCATION_MAX_BYTES_PER_DEVICE_SPACE
    );
    assert_eq!(
        world.tickets.post_revocation_reserved().get(),
        TICKET_POST_REVOCATION_MAX_BYTES_PER_DEVICE_SPACE
    );
    assert!(world.tickets.post_revocation_reserved().get() <= 256 * MIB);

    // Byte phục vụ thật qua transfer_guard không vượt đặt chỗ: phục vụ
    // trọn 3 vé, vé thứ tư một phần rồi chạm deadline.
    let deadline = revoke_offset + TICKET_TTL_SECS;
    let mut served_total = 0_u64;
    for binding in &bindings[..3] {
        let mut session = world.transfer_session(binding);
        let permit = session
            .serve_chunk(world.now(), TICKET_MAX_RANGE_BYTES)
            .expect("phục vụ trong hạn vé");
        assert!(permit.completes_range());
        served_total += permit.len();
    }
    let mut last = world.transfer_session(&bindings[3]);
    let permit = last
        .serve_chunk(world.at(deadline - 1), MIB)
        .expect("phục vụ tại deadline - 1");
    served_total += permit.len();
    // Tại deadline: 0 byte.
    assert_eq!(
        last.serve_chunk(world.at(deadline), MIB).map(|_| ()),
        Err(TransferGuardError::DeadlineReached)
    );
    assert!(served_total <= TICKET_POST_REVOCATION_MAX_BYTES_PER_DEVICE_SPACE);

    // Sau deadline mọi vé hết outstanding; quan sát thời gian chuyển
    // in-flight còn lại thành abort deadline.
    world.advance_to_offset(deadline);
    assert_eq!(
        world
            .tickets
            .outstanding_at(world.now(), TicketOutstandingScope::Account),
        0
    );
    world.tickets.observe_time(world.now()).expect("quan sát");
    assert!(matches!(
        ticket_state(&world, &bindings[3]),
        TicketState::Aborted { .. }
    ));
}

#[test]
fn g1_last_ticket_usable_until_deadline_minus_one_not_at_deadline() {
    // Vé cuối: tiêu thụ tại hạn - 1 giây được (ân hạn), tại đúng hạn bị
    // từ chối — độ trễ thu hồi của vé cuối là 90 giây giả lập, không hơn.
    let (mut world, bindings, revoke_offset) = worst_case_revocation();
    let deadline = revoke_offset + TICKET_TTL_SECS;
    world.advance_to_offset(deadline - 1);
    let challenge_byte = world.fresh_challenge_byte();
    world
        .consume_ticket(&bindings[3], challenge_byte)
        .expect("vé cuối còn dùng tại deadline - 1");

    let (mut world, bindings, revoke_offset) = worst_case_revocation();
    let deadline = revoke_offset + TICKET_TTL_SECS;
    world.advance_to_offset(deadline);
    let challenge_byte = world.fresh_challenge_byte();
    assert_eq!(
        world
            .consume_ticket(&bindings[3], challenge_byte)
            .map(|_| ()),
        Err(AccessTicketError::TicketNotAvailable)
    );
}

#[test]
fn g1_revocation_detected_at_renewal_terminates_lease() {
    // Đường phát hiện qua làm mới (không thu hồi tường minh trước):
    // ảnh chụp mất tư cách thành viên tại mốc làm mới làm lease cũ kết
    // thúc ngay trong lần xét đó, không sống tới hạn lease.
    let mut world = World::with_mode(ScenarioInputs::simulated(), AccessMode::Free);
    world.issue_lease().expect("cấp lease");
    world.advance_to_offset(LEASE_TTL_SECS - LEASE_RENEW_BEFORE_EXPIRY_SECS);
    let mut snapshot = world.snapshot();
    snapshot.membership = duovault_domain::lease::MembershipState::NotMember;
    assert_eq!(
        world.renew_lease_with(snapshot),
        Err(LeaseRenewError::Denied(LeaseDenial::NotMember))
    );
    assert_eq!(
        world.lease().state(),
        LeaseState::Revoked(RevocationReason::MembershipUnavailable)
    );
    assert!(!world.lease().is_usable_at(world.now()));
}

// ---------------------------------------------------------------------
// Nhóm 2 — Lệch đồng hồ máy −10/−2/0/+2/+10 phút (giả lập)
// ---------------------------------------------------------------------

#[test]
fn g2_clock_skew_never_changes_server_deadlines() {
    let tolerance = ScenarioInputs::simulated().clock_tolerance_secs;
    for skew_secs in [-600_i64, -120, 0, 120, 600] {
        // Chế độ tự do để đo timeline TTL server không bị hiện diện cắt.
        let mut world = World::with_mode(ScenarioInputs::simulated(), AccessMode::Free);
        // Đồng hồ máy lệch skew_secs so với server tại mọi mốc; domain
        // chỉ nhận giờ server nên hạn không đổi theo lệch.
        let assessment = assess_clock_skew(
            world.now(),
            UnixSeconds::new(world.now().get() + skew_secs),
            tolerance,
        );
        assert_eq!(assessment.skew_secs(), skew_secs);
        if skew_secs.unsigned_abs() <= tolerance.unsigned_abs() {
            assert!(!assessment.is_flagged(), "trong dung sai không gắn cờ");
        } else {
            assert!(assessment.is_flagged(), "ngoài dung sai phải gắn cờ");
        }

        world.issue_lease().expect("cấp lease");
        assert_eq!(world.lease().expires_at(), world.at(LEASE_TTL_SECS));
        assert_eq!(
            world.lease().renew_after(),
            world.at(LEASE_TTL_SECS - LEASE_RENEW_BEFORE_EXPIRY_SECS)
        );

        // Làm mới quá sớm theo giờ server bị từ chối kể cả khi đồng hồ
        // máy chạy nhanh +10 phút tưởng đã tới mốc làm mới.
        world.advance_to_offset(LEASE_TTL_SECS - LEASE_RENEW_BEFORE_EXPIRY_SECS - 1);
        assert!(matches!(
            world.renew_lease(),
            Err(LeaseRenewError::TooEarly { .. })
        ));
        // Đúng mốc server thì làm mới được kể cả khi đồng hồ máy chậm
        // −10 phút (không khóa nhầm trong/ngoài dung sai).
        world.advance_to_offset(LEASE_TTL_SECS - LEASE_RENEW_BEFORE_EXPIRY_SECS);
        world.renew_lease().expect("làm mới đúng mốc server");
        let renewed_expiry = LEASE_TTL_SECS - LEASE_RENEW_BEFORE_EXPIRY_SECS + LEASE_TTL_SECS;
        assert_eq!(world.lease().expires_at(), world.at(renewed_expiry));

        // Request tại hạn server − 1 được, tại đúng hạn server bị từ
        // chối — kể cả khi đồng hồ máy chậm tưởng còn hạn (không kéo
        // dài) hay nhanh tưởng đã hết (không khóa nhầm trước hạn).
        world.advance_to_offset(renewed_expiry - 1);
        let snapshot = world.snapshot();
        world
            .authorize_request(&snapshot)
            .expect("request trước hạn server");
        world.advance_to_offset(renewed_expiry);
        let snapshot = world.snapshot();
        assert_eq!(
            world.authorize_request(&snapshot),
            Err(LeaseRequestError::Expired)
        );
        assert_eq!(world.lease().state(), LeaseState::Expired);
    }
}

#[test]
fn g2_ticket_deadline_is_server_time_under_skew() {
    // Hạn vé 90 giây theo giờ server ở mọi mức lệch máy: tiêu thụ tại
    // hạn server − 1 được, tại hạn server bị từ chối.
    for skew_secs in [-600_i64, -120, 0, 120, 600] {
        let tolerance = ScenarioInputs::simulated().clock_tolerance_secs;
        let mut world = new_world();
        world.issue_lease().expect("cấp lease");
        let binding = issue_prefetch_max(&mut world, 0);
        let summary = world.tickets.ticket_summary(binding.ticket_id).expect("vé");
        assert_eq!(summary.expires_at(), world.at(TICKET_TTL_SECS));
        assert_eq!(
            assess_clock_skew(
                world.now(),
                UnixSeconds::new(world.now().get() + skew_secs),
                tolerance,
            )
            .is_flagged(),
            skew_secs.unsigned_abs() > tolerance.unsigned_abs(),
            "gắn cờ đúng biên dung sai ở lệch {skew_secs} giây"
        );
        world.advance_to_offset(TICKET_TTL_SECS - 1);
        let challenge_byte = world.fresh_challenge_byte();
        world
            .consume_ticket(&binding, challenge_byte)
            .expect("tiêu thụ trước hạn server");
    }
    // Tại đúng hạn server: từ chối dù đồng hồ máy chậm −10 phút.
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    let binding = issue_prefetch_max(&mut world, 0);
    world.advance_to_offset(TICKET_TTL_SECS);
    let challenge_byte = world.fresh_challenge_byte();
    assert_eq!(
        world.consume_ticket(&binding, challenge_byte).map(|_| ()),
        Err(AccessTicketError::TicketNotAvailable)
    );
}

// ---------------------------------------------------------------------
// Nhóm 3 — Ca âm B-S4 mức logic (giả lập)
// ---------------------------------------------------------------------

/// World đã cấp lease + một vé đọc tương tác 1 MiB, sẵn sàng tiêu thụ.
fn world_with_read_ticket() -> (World, TicketBinding) {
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
    (world, binding)
}

#[test]
fn g3_replay_and_second_use_rejected_exact_retry_idempotent() {
    let (mut world, binding) = world_with_read_ticket();
    let operation_id = world.fresh_operation_id();
    let presentation = world.presentation(&binding);
    let pop = world.canonical_pop(&binding, 77).into_assertion();
    let outcome = world
        .consume_raw_with_operation(operation_id, presentation, pop, None)
        .expect("tiêu thụ lần đầu");
    assert!(matches!(outcome, AccessTicketOutcome::Applied { .. }));

    // Thử lại exact cùng thao tác: AlreadyApplied, không hiệu ứng byte
    // mới (không phải truy cập thêm).
    let presentation = world.presentation(&binding);
    let pop = world.canonical_pop(&binding, 77).into_assertion();
    let outcome = world
        .consume_raw_with_operation(operation_id, presentation, pop, None)
        .expect("thử lại exact");
    assert!(matches!(
        outcome,
        AccessTicketOutcome::AlreadyApplied { .. }
    ));

    // Replay cùng payload dưới thao tác khác: bị từ chối.
    let presentation = world.presentation(&binding);
    let pop = world.canonical_pop(&binding, 77).into_assertion();
    assert_eq!(
        world.consume_raw(presentation, pop, None).map(|_| ()),
        Err(AccessTicketError::AlreadyConsumed)
    );

    // Dùng lần hai sau khi hoàn tất: bị từ chối.
    let finish_op = world.fresh_operation_id();
    world
        .tickets
        .finish(
            finish_op,
            binding.ticket_id,
            duovault_domain::access_ticket::TicketFinishEnd::Completed,
            world.now(),
        )
        .expect("hoàn tất vé");
    let challenge_byte = world.fresh_challenge_byte();
    assert_eq!(
        world.consume_ticket(&binding, challenge_byte).map(|_| ()),
        Err(AccessTicketError::AlreadyConsumed)
    );
}

#[test]
fn g3_challenge_replay_across_tickets_same_device_rejected() {
    let (mut world, first) = world_with_read_ticket();
    let item = world.item;
    let second = world.binding(
        TicketOperation::Read,
        TicketPurpose::Interactive,
        item,
        range(MIB, MIB),
    );
    world.issue_ticket(second).expect("cấp vé thứ hai");
    world.consume_ticket(&first, 55).expect("tiêu thụ vé một");
    // Cùng challenge trên vé khác, cùng thiết bị: replay.
    assert_eq!(
        world.consume_ticket(&second, 55).map(|_| ()),
        Err(AccessTicketError::ChallengeReplay)
    );
    // Challenge mới thì vé thứ hai dùng được (chặn đúng replay, không
    // khóa nhầm vé hợp lệ).
    world.consume_ticket(&second, 56).expect("challenge mới");
}

#[test]
fn g3_cross_device_ticket_use_rejected() {
    let (mut world, binding) = world_with_read_ticket();
    // PoP của thiết bị khác trình vé của thiết bị này.
    let mut pop = world.canonical_pop(&binding, 61);
    pop.device_id = world.other_device;
    let presentation = world.presentation(&binding);
    assert_eq!(
        world
            .consume_raw(presentation, pop.into_assertion(), None)
            .map(|_| ()),
        Err(AccessTicketError::AssertionMismatch)
    );
    // Vé vẫn còn dùng được bởi đúng thiết bị sau lần trình sai.
    world.consume_ticket(&binding, 62).expect("đúng thiết bị");
}

#[test]
fn g3_expired_lease_and_ticket_rejected() {
    // Lease hết hạn: request + làm mới đều bị từ chối, lease ghi Expired.
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    world.advance_to_offset(LEASE_TTL_SECS);
    let snapshot = world.snapshot();
    assert_eq!(
        world.authorize_request(&snapshot),
        Err(LeaseRequestError::Expired)
    );
    assert_eq!(world.lease().state(), LeaseState::Expired);
    // Lease đã ghi Expired tường minh: làm mới sau đó là trạng thái cuối.
    assert_eq!(
        world.renew_lease(),
        Err(LeaseRenewError::AlreadyTerminated(LeaseState::Expired))
    );
    // Làm mới là lần đầu chạm lease quá hạn: ghi Expired + lỗi Expired.
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    world.advance_to_offset(LEASE_TTL_SECS);
    assert_eq!(world.renew_lease(), Err(LeaseRenewError::Expired));
    assert_eq!(world.lease().state(), LeaseState::Expired);

    // Cấp vé khi phiên đã hết hạn/thu hồi/không rõ: fail-closed.
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    for state in [
        TicketSessionState::Expired,
        TicketSessionState::Revoked,
        TicketSessionState::Unknown,
    ] {
        let item = world.item;
        let binding = world.binding(
            TicketOperation::Read,
            TicketPurpose::Interactive,
            item,
            range(0, MIB),
        );
        assert_eq!(
            world.issue_ticket_with_session(binding, state).map(|_| ()),
            Err(AccessTicketError::NotAuthorized)
        );
    }
}

#[test]
fn g3_fifth_outstanding_ticket_rejected_inflight_holds_slot() {
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    let mut bindings = Vec::new();
    for index in 0..u64::from(TICKET_MAX_OUTSTANDING_PER_DEVICE_SPACE) {
        bindings.push(issue_prefetch_max(
            &mut world,
            index * TICKET_MAX_RANGE_BYTES,
        ));
    }
    // Vé outstanding thứ 5: bị từ chối.
    let item = world.item;
    let fifth = world.binding(
        TicketOperation::Read,
        TicketPurpose::Prefetch,
        item,
        range(4 * TICKET_MAX_RANGE_BYTES, MIB),
    );
    assert_eq!(
        world.issue_ticket(fifth).map(|_| ()),
        Err(AccessTicketError::OutstandingLimit)
    );
    // Tiêu thụ một vé (in-flight) không giải phóng slot.
    let challenge_byte = world.fresh_challenge_byte();
    world
        .consume_ticket(&bindings[0], challenge_byte)
        .expect("tiêu thụ vé một");
    let item = world.item;
    let fifth = world.binding(
        TicketOperation::Read,
        TicketPurpose::Prefetch,
        item,
        range(4 * TICKET_MAX_RANGE_BYTES, MIB),
    );
    assert_eq!(
        world.issue_ticket(fifth).map(|_| ()),
        Err(AccessTicketError::OutstandingLimit)
    );
    // Hoàn tất vé in-flight mới giải phóng slot.
    let finish_op = world.fresh_operation_id();
    world
        .tickets
        .finish(
            finish_op,
            bindings[0].ticket_id,
            duovault_domain::access_ticket::TicketFinishEnd::Completed,
            world.now(),
        )
        .expect("hoàn tất");
    let item = world.item;
    let fifth = world.binding(
        TicketOperation::Read,
        TicketPurpose::Prefetch,
        item,
        range(4 * TICKET_MAX_RANGE_BYTES, MIB),
    );
    world
        .issue_ticket(fifth)
        .expect("cấp sau khi giải phóng slot");
}

#[test]
fn g3_range_over_64mib_rejected() {
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    let item = world.item;
    let binding = world.binding(
        TicketOperation::Read,
        TicketPurpose::Interactive,
        item,
        range(0, TICKET_MAX_RANGE_BYTES + 1),
    );
    assert_eq!(
        world.issue_ticket(binding).map(|_| ()),
        Err(AccessTicketError::InvalidBinding)
    );
    // Đúng trần thì được cấp (chặn đúng biên, không khóa nhầm).
    let binding = issue_prefetch_max(&mut world, 0);
    assert_eq!(ticket_state(&world, &binding), TicketState::Issued);
}

#[test]
fn g3_prefetch_outside_current_object_and_next_segment() {
    // Giới hạn đối tượng/đoạn là residual tầng gọi: guard harness mô
    // phỏng tầng gọi; domain một mình chỉ chặn Prefetch ngoài Read.
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    let guard = PrefetchGuard {
        current_item: world.item,
        next_segment: ByteRange::new(TICKET_MAX_RANGE_BYTES, TICKET_MAX_RANGE_BYTES)
            .expect("đoạn kế"),
    };

    // Đúng đối tượng + đoạn kế: qua guard và cấp được ở domain.
    let ok = world.binding(
        TicketOperation::Read,
        TicketPurpose::Prefetch,
        world.item,
        range(TICKET_MAX_RANGE_BYTES, MIB),
    );
    assert_eq!(guard.check(&ok), Ok(()));
    world.issue_ticket(ok).expect("prefetch hợp lệ");

    // Đối tượng khác: guard tầng gọi từ chối trước khi xin cấp.
    let wrong_item = world.binding(
        TicketOperation::Read,
        TicketPurpose::Prefetch,
        world.other_item,
        range(TICKET_MAX_RANGE_BYTES, MIB),
    );
    assert_eq!(guard.check(&wrong_item), Err(PrefetchRejection::WrongItem));

    // Đoạn sau đoạn kế: guard từ chối.
    let far_segment = world.binding(
        TicketOperation::Read,
        TicketPurpose::Prefetch,
        world.item,
        range(2 * TICKET_MAX_RANGE_BYTES, MIB),
    );
    assert_eq!(
        guard.check(&far_segment),
        Err(PrefetchRejection::OutsideNextSegment)
    );

    // Tràn qua biên đoạn kế: guard từ chối.
    let straddling = world.binding(
        TicketOperation::Read,
        TicketPurpose::Prefetch,
        world.item,
        range(2 * TICKET_MAX_RANGE_BYTES - MIB, 2 * MIB),
    );
    assert_eq!(
        guard.check(&straddling),
        Err(PrefetchRejection::OutsideNextSegment)
    );

    // Domain tự chặn Prefetch cho thao tác ghi.
    let write_prefetch = world.binding(
        TicketOperation::Write,
        TicketPurpose::Prefetch,
        world.item,
        range(TICKET_MAX_RANGE_BYTES, MIB),
    );
    assert_eq!(
        world.issue_ticket(write_prefetch).map(|_| ()),
        Err(AccessTicketError::InvalidBinding)
    );
}

#[test]
fn g3_destructive_ticket_issued_before_revocation_or_epoch_change_fails_closed() {
    // Vé xóa cấp trước thu hồi thành viên: tiêu thụ sau dấu bị chặn
    // (ân hạn chỉ cho Read), kể cả khẳng định phá hủy "đẹp".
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
    let fence_after = world.fence_after_member_revocation();
    let space = world.space;
    world
        .mark_revocation(
            RevocationScope::Member { space_id: space },
            fence_after,
            &[],
        )
        .expect("dấu thu hồi");
    let challenge_byte = world.fresh_challenge_byte();
    assert_eq!(
        world.consume_ticket(&delete, challenge_byte).map(|_| ()),
        Err(AccessTicketError::RevocationBlocked)
    );

    // Vé ghi đè cấp trước thu hồi: cùng kết quả fail-closed.
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    let item = world.item;
    let overwrite = world.binding(
        TicketOperation::Overwrite,
        TicketPurpose::Interactive,
        item,
        range(0, MIB),
    );
    world.issue_ticket(overwrite).expect("cấp vé ghi đè");
    let fence_after = world.fence_after_member_revocation();
    let space = world.space;
    world
        .mark_revocation(
            RevocationScope::Member { space_id: space },
            fence_after,
            &[],
        )
        .expect("dấu thu hồi");
    let challenge_byte = world.fresh_challenge_byte();
    assert_eq!(
        world.consume_ticket(&overwrite, challenge_byte).map(|_| ()),
        Err(AccessTicketError::RevocationBlocked)
    );

    // Đổi epoch sau khi cấp vé phá hủy: khẳng định với fence hiện tại
    // (epoch mới) lệch fence của vé -> từ chối.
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
    let mut new_fence = delete.fence;
    new_fence.epoch = Epoch::from_raw(delete.fence.epoch.get() + 1).expect("epoch mới");
    let presentation = world.presentation(&delete);
    let pop = world.canonical_pop(&delete, 71).into_assertion();
    let destructive = world.destructive_assertion_with_fence(&delete, new_fence);
    assert_eq!(
        world
            .consume_raw(presentation, pop, Some(destructive))
            .map(|_| ()),
        Err(AccessTicketError::AssertionMismatch)
    );

    // Khóa space (cắt ngay) sau khi cấp vé xóa: vé bị thu hồi ngay,
    // tiêu thụ sau đó không còn vé để dùng.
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
    let space = world.space;
    world
        .mark_revocation(
            RevocationScope::SpaceLocked {
                space_id: space,
                cause: SpaceLockCause::SecurityLock,
            },
            fence,
            &[],
        )
        .expect("dấu khóa space");
    assert!(matches!(
        ticket_state(&world, &delete),
        TicketState::Revoked { .. }
    ));
    let challenge_byte = world.fresh_challenge_byte();
    assert_eq!(
        world.consume_ticket(&delete, challenge_byte).map(|_| ()),
        Err(AccessTicketError::TicketNotAvailable)
    );

    // Thiếu khẳng định phá hủy cho Delete, và trình khẳng định phá hủy
    // cho Read: đều từ chối.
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
    let pop = world.canonical_pop(&delete, 72).into_assertion();
    assert_eq!(
        world.consume_raw(presentation, pop, None).map(|_| ()),
        Err(AccessTicketError::AssertionMismatch)
    );
    let (mut world, read) = world_with_read_ticket();
    let presentation = world.presentation(&read);
    let pop = world.canonical_pop(&read, 73).into_assertion();
    let destructive = world.destructive_assertion(&read);
    assert_eq!(
        world
            .consume_raw(presentation, pop, Some(destructive))
            .map(|_| ()),
        Err(AccessTicketError::AssertionMismatch)
    );
}

/// Đột biến một trường canonical PoP ở tầng domain: khẳng định mang
/// trường đã đột biến (mô phỏng xác minh sai/khẳng định của request
/// khác) phải bị domain từ chối, vé giữ nguyên dùng được sau đó.
fn pop_mutation_rejected(mutate: impl Fn(&World, &mut CanonicalPop)) {
    let (mut world, binding) = world_with_read_ticket();
    let mut pop = world.canonical_pop(&binding, 81);
    mutate(&world, &mut pop);
    let presentation = world.presentation(&binding);
    assert_eq!(
        world
            .consume_raw(presentation, pop.into_assertion(), None)
            .map(|_| ()),
        Err(AccessTicketError::AssertionMismatch)
    );
    assert_eq!(ticket_state(&world, &binding), TicketState::Issued);
    // Vé hợp lệ vẫn tiêu thụ được sau lần trình đột biến.
    world
        .consume_ticket(&binding, 82)
        .expect("vé còn dùng được");
}

macro_rules! pop_mutation_test {
    ($name:ident, $mutate:expr) => {
        #[test]
        fn $name() {
            pop_mutation_rejected($mutate);
        }
    };
}

pop_mutation_test!(g3_pop_mutation_ticket_id, |_world, pop| {
    pop.ticket_id = TicketId::from_uuid(Uuid::from_u128(99_001)).expect("id giả");
});
pop_mutation_test!(g3_pop_mutation_account_id, |world, pop| {
    pop.account_id = world.owner;
});
pop_mutation_test!(g3_pop_mutation_device_id, |world, pop| {
    pop.device_id = world.other_device;
});
pop_mutation_test!(g3_pop_mutation_space_id, |world, pop| {
    pop.space_id = world.other_space;
});
pop_mutation_test!(g3_pop_mutation_item_id, |world, pop| {
    pop.item_id = world.other_item;
});
pop_mutation_test!(g3_pop_mutation_operation, |_world, pop| {
    pop.operation = TicketOperation::Write;
});
pop_mutation_test!(g3_pop_mutation_method, |_world, pop| {
    pop.method = TicketMethod::Put;
});
pop_mutation_test!(g3_pop_mutation_range, |_world, pop| {
    pop.range = range(MIB, MIB);
});
pop_mutation_test!(g3_pop_mutation_body_digest, |_world, pop| {
    pop.body_digest =
        duovault_domain::access_ticket::BodyDigest::from_parts(1, [4; 32]).expect("digest");
});
pop_mutation_test!(g3_pop_mutation_audience_digest, |_world, pop| {
    pop.audience_digest =
        duovault_domain::access_ticket::AudienceDigest::from_parts(1, [10; 32]).expect("digest");
});
pop_mutation_test!(g3_pop_mutation_membership_version, |_world, pop| {
    pop.membership_version = MembershipVersion::from_raw(2).expect("phiên bản");
});
pop_mutation_test!(g3_pop_mutation_epoch, |_world, pop| {
    pop.epoch = Epoch::from_raw(2).expect("epoch");
});
pop_mutation_test!(g3_pop_mutation_policy_version, |_world, pop| {
    pop.policy_version = PolicyVersion::new(2);
});
pop_mutation_test!(g3_pop_mutation_object_version, |_world, pop| {
    pop.object_version = ObjectVersion::from_raw(2).expect("phiên bản");
});
pop_mutation_test!(g3_pop_mutation_ciphertext_digest, |_world, pop| {
    pop.ciphertext_digest =
        duovault_domain::access_ticket::CiphertextDigest::from_parts(1, [8; 32]).expect("digest");
});
pop_mutation_test!(g3_pop_mutation_observed_at_before_issue, |world, pop| {
    pop.observed_at = UnixSeconds::new(world.now().get() - 1);
});
pop_mutation_test!(g3_pop_mutation_valid_until_not_after_now, |world, pop| {
    pop.valid_until = world.now();
});
pop_mutation_test!(g3_pop_mutation_window_over_ticket_ttl, |_world, pop| {
    pop.valid_until = UnixSeconds::new(pop.observed_at.get() + TICKET_TTL_SECS + 1);
});

#[test]
fn g3_pop_fake_verifier_rejects_every_field_mutation_including_challenge() {
    // Tầng xác minh (fake khớp exact): đột biến bất kỳ trường nào —
    // gồm challenge khác challenge server đã cấp — đều không mint
    // khẳng định. Đây là mô phỏng tính chất chữ ký trên payload
    // canonical, không phải mật mã thật.
    let (world, binding) = world_with_read_ticket();
    let expected = world.canonical_pop(&binding, 91);
    assert!(FakeExactPopVerifier.verify(&expected, &expected).is_some());

    let mutations: Vec<(&str, CanonicalPop)> = {
        let mut list: Vec<(&str, CanonicalPop)> = Vec::new();
        let mut push = |name: &'static str, mutate: &dyn Fn(&mut CanonicalPop)| {
            let mut presented = expected;
            mutate(&mut presented);
            list.push((name, presented));
        };
        push("ticket_id", &|pop| {
            pop.ticket_id = TicketId::from_uuid(Uuid::from_u128(99_002)).expect("id");
        });
        push("account_id", &|pop| pop.account_id = world.owner);
        push("device_id", &|pop| pop.device_id = world.other_device);
        push("space_id", &|pop| pop.space_id = world.other_space);
        push("item_id", &|pop| pop.item_id = world.other_item);
        push("operation", &|pop| pop.operation = TicketOperation::Delete);
        push("method", &|pop| pop.method = TicketMethod::Delete);
        push("range", &|pop| pop.range = range(0, 2 * MIB));
        push("body_digest", &|pop| {
            pop.body_digest =
                duovault_domain::access_ticket::BodyDigest::from_parts(1, [5; 32]).expect("d");
        });
        push("audience_digest", &|pop| {
            pop.audience_digest =
                duovault_domain::access_ticket::AudienceDigest::from_parts(1, [11; 32]).expect("d");
        });
        push("membership_version", &|pop| {
            pop.membership_version = MembershipVersion::from_raw(2).expect("v");
        });
        push("epoch", &|pop| pop.epoch = Epoch::from_raw(2).expect("e"));
        push("policy_version", &|pop| {
            pop.policy_version = PolicyVersion::new(2)
        });
        push("object_version", &|pop| {
            pop.object_version = ObjectVersion::from_raw(2).expect("v");
        });
        push("ciphertext_digest", &|pop| {
            pop.ciphertext_digest =
                duovault_domain::access_ticket::CiphertextDigest::from_parts(1, [12; 32])
                    .expect("d");
        });
        push("challenge_digest", &|pop| {
            pop.challenge_digest = challenge(92)
        });
        push("observed_at", &|pop| {
            pop.observed_at = UnixSeconds::new(pop.observed_at.get() + 1);
        });
        push("valid_until", &|pop| {
            pop.valid_until = UnixSeconds::new(pop.valid_until.get() + 1);
        });
        list
    };
    assert_eq!(mutations.len(), 18);
    for (field, presented) in mutations {
        assert!(
            FakeExactPopVerifier.verify(&presented, &expected).is_none(),
            "đột biến {field} phải bị fake verifier từ chối"
        );
    }
}

#[test]
fn g3_pop_challenge_freshness_is_caller_issuance_domain_checks_replay_only() {
    // Ghi nhận ranh giới: domain không biết challenge nào server đã cấp
    // nên một challenge mới chưa dùng là hợp lệ ở tầng domain; tính
    // "đúng challenge đã cấp" thuộc tầng xác minh phía server (fake ở
    // ca trên), domain chỉ chặn replay challenge đã tiêu thụ.
    let (mut world, binding) = world_with_read_ticket();
    world
        .consume_ticket(&binding, 93)
        .expect("challenge mới chưa dùng được domain chấp nhận");
}

#[test]
fn g3_destructive_fence_each_component_mutation_rejected() {
    // Fence phá hủy đủ 5 thành phần: lệch từng thành phần đều từ chối.
    for component in 0..5 {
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
        let mut fence = delete.fence;
        match component {
            0 => fence.epoch = Epoch::from_raw(2).expect("epoch"),
            1 => fence.policy_version = PolicyVersion::new(2),
            2 => fence.membership_version = MembershipVersion::from_raw(2).expect("v"),
            3 => fence.manifest_version = ManifestVersion::from_raw(2).expect("v"),
            _ => fence.state_version = StateVersion::from_raw(2).expect("v"),
        }
        let presentation = world.presentation(&delete);
        let pop = world.canonical_pop(&delete, 95).into_assertion();
        let destructive = world.destructive_assertion_with_fence(&delete, fence);
        assert_eq!(
            world
                .consume_raw(presentation, pop, Some(destructive))
                .map(|_| ()),
            Err(AccessTicketError::AssertionMismatch),
            "lệch thành phần fence {component} phải bị từ chối"
        );
    }
}

// ---------------------------------------------------------------------
// Nhóm 4 — Slow-stream qua deadline vé (giả lập)
// ---------------------------------------------------------------------

#[test]
fn g4_slow_stream_zero_bytes_at_and_after_deadline() {
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    let binding = issue_prefetch_max(&mut world, 0);
    let challenge_byte = world.fresh_challenge_byte();
    world
        .consume_ticket(&binding, challenge_byte)
        .expect("tiêu thụ vé");
    let mut session = world.transfer_session(&binding);

    // Stream chậm: từng chunk nhỏ trước deadline được cấp phép.
    let mut served = 0_u64;
    for offset in [30_i64, 60, TICKET_TTL_SECS - 1] {
        let permit = session
            .serve_chunk(world.at(offset), MIB)
            .expect("chunk trước deadline");
        assert_eq!(permit.len(), MIB);
        served += permit.len();
    }
    assert_eq!(served, 3 * MIB);
    assert!(!session.is_terminal());

    // Tại deadline: 0 byte, phiên terminal; sau deadline cũng 0 byte.
    assert_eq!(
        session
            .serve_chunk(world.at(TICKET_TTL_SECS), MIB)
            .map(|_| ()),
        Err(TransferGuardError::DeadlineReached)
    );
    assert!(session.is_terminal());
    assert_eq!(
        session
            .serve_chunk(world.at(TICKET_TTL_SECS + 30), MIB)
            .map(|_| ()),
        Err(TransferGuardError::AlreadyTerminal)
    );
    // Chunk 0 tại/sau deadline cũng không giữ phiên sống (đã terminal).
    assert_eq!(
        session
            .serve_chunk(world.at(TICKET_TTL_SECS + 31), 0)
            .map(|_| ()),
        Err(TransferGuardError::AlreadyTerminal)
    );

    // Báo domain finish sau deadline: ghi abort deadline, không
    // Completed dù tầng gọi báo Completed.
    world.advance_to_offset(TICKET_TTL_SECS);
    let finish_op = world.fresh_operation_id();
    let outcome = world
        .tickets
        .finish(
            finish_op,
            binding.ticket_id,
            duovault_domain::access_ticket::TicketFinishEnd::Completed,
            world.now(),
        )
        .expect("finish sau deadline");
    let AccessTicketOutcome::Applied { effects, .. } = outcome else {
        panic!("finish phải Applied");
    };
    assert!(effects.contains(&AccessTicketEffect::AbortTransfer {
        ticket_id: binding.ticket_id
    }));
    assert!(matches!(
        ticket_state(&world, &binding),
        TicketState::Aborted {
            cause: duovault_domain::access_ticket::TicketAbortCause::Deadline,
            ..
        }
    ));
}

#[test]
fn g4_inflight_counts_toward_outstanding_cap_until_deadline() {
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    let slow = issue_prefetch_max(&mut world, 0);
    let challenge_byte = world.fresh_challenge_byte();
    world
        .consume_ticket(&slow, challenge_byte)
        .expect("tiêu thụ");
    let mut session = world.transfer_session(&slow);
    session
        .serve_chunk(world.at(10), MIB)
        .expect("chunk chậm đầu tiên");

    // In-flight vẫn giữ slot: cấp thêm 3 vé là đủ trần, vé thứ 5 bị
    // từ chối dù vé chậm mới phục vụ 1 MiB.
    for index in 1..u64::from(TICKET_MAX_OUTSTANDING_PER_DEVICE_SPACE) {
        issue_prefetch_max(&mut world, index * TICKET_MAX_RANGE_BYTES);
    }
    assert_eq!(
        world
            .tickets
            .outstanding_at(world.at(10), TicketOutstandingScope::Account),
        TICKET_MAX_OUTSTANDING_PER_DEVICE_SPACE
    );
    world.advance_to_offset(10);
    let item = world.item;
    let fifth = world.binding(
        TicketOperation::Read,
        TicketPurpose::Prefetch,
        item,
        range(4 * TICKET_MAX_RANGE_BYTES, MIB),
    );
    assert_eq!(
        world.issue_ticket(fifth).map(|_| ()),
        Err(AccessTicketError::OutstandingLimit)
    );

    // Qua deadline vé chậm: slot tự hết theo thời gian, quan sát thời
    // gian abort in-flight.
    world.advance_to_offset(TICKET_TTL_SECS);
    assert_eq!(
        session.serve_chunk(world.now(), MIB).map(|_| ()),
        Err(TransferGuardError::DeadlineReached)
    );
    world.tickets.observe_time(world.now()).expect("quan sát");
    assert!(matches!(
        ticket_state(&world, &slow),
        TicketState::Aborted {
            cause: duovault_domain::access_ticket::TicketAbortCause::Deadline,
            ..
        }
    ));
    assert_eq!(
        world
            .tickets
            .outstanding_at(world.now(), TicketOutstandingScope::Account),
        0
    );
}

#[test]
fn g4_serve_permit_capped_at_remaining_range_and_clock_rollback_rejected() {
    let (mut world, binding) = world_with_read_ticket();
    let challenge_byte = world.fresh_challenge_byte();
    world
        .consume_ticket(&binding, challenge_byte)
        .expect("tiêu thụ");
    let mut session = world.transfer_session(&binding);
    // Xin quá range: permit cắt đúng phần còn lại của range vé.
    let permit = session
        .serve_chunk(world.at(5), 100 * MIB)
        .expect("chunk vượt range bị cắt trần");
    assert_eq!(permit.len(), MIB);
    assert!(permit.completes_range());
    assert!(session.is_terminal());

    // Đồng hồ server lùi trong phiên truyền: fail-closed.
    let (mut world, binding) = world_with_read_ticket();
    let challenge_byte = world.fresh_challenge_byte();
    world
        .consume_ticket(&binding, challenge_byte)
        .expect("tiêu thụ");
    let mut session = world.transfer_session(&binding);
    session.serve_chunk(world.at(10), 1).expect("chunk đầu");
    assert_eq!(
        session.serve_chunk(world.at(9), 1).map(|_| ()),
        Err(TransferGuardError::ClockRollback)
    );
}

// ---------------------------------------------------------------------
// Nhóm 5 — Cùng online: một bên thoát/mất hiện diện (giả lập)
// ---------------------------------------------------------------------

#[test]
fn g5_presence_loss_at_renewal_rejected_lease_ends_no_new_tickets() {
    for requirement in [
        CoOnlineRequirement::BothAppsOnline,
        CoOnlineRequirement::BothInSpace,
        CoOnlineRequirement::OwnerApprovedSession,
    ] {
        for presence in [PresenceEvidence::NotSatisfied, PresenceEvidence::Unknown] {
            let mut world = World::with_mode(
                ScenarioInputs::simulated(),
                AccessMode::CoOnline(requirement),
            );
            world.issue_lease().expect("cấp lease Cùng online");
            // Đồng hiện diện trần 60 cắt hạn lease tại 60 (làm mới
            // tại 30); phê duyệt chủ 300 giữ mốc làm mới 150.
            let renew_offset = match requirement {
                CoOnlineRequirement::OwnerApprovedSession => {
                    LEASE_TTL_SECS - LEASE_RENEW_BEFORE_EXPIRY_SECS
                }
                _ => 30,
            };
            world.advance_to_offset(renew_offset);
            let mut snapshot = world.snapshot();
            snapshot.presence = presence;
            let expected_denial = match presence {
                PresenceEvidence::NotSatisfied => LeaseDenial::PresenceNotSatisfied,
                _ => LeaseDenial::PresenceUnknown,
            };
            assert_eq!(
                world.renew_lease_with(snapshot),
                Err(LeaseRenewError::Denied(expected_denial)),
                "{requirement:?} + {presence:?}"
            );
            // Lease cũ kết thúc ngay, không hồi sinh bằng lần làm mới
            // sau dù hiện diện trở lại.
            assert_eq!(
                world.lease().state(),
                LeaseState::Ended(EndReason::PresenceUnavailable)
            );
            assert!(!world.lease().is_usable_at(world.now()));
            assert!(matches!(
                world.renew_lease(),
                Err(LeaseRenewError::AlreadyTerminated(_))
            ));
            // Không cấp vé mới: phiên đã kết thúc nên ảnh chụp phiên
            // không còn Active (tầng gọi suy từ lease đã kết thúc).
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
        }
    }
}

#[test]
fn g5_presence_loss_at_request_terminates_lease() {
    // Mất hiện diện phát hiện ở request (FR-11), không chờ làm mới:
    // request bị từ chối và lease kết thúc ngay.
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    world.advance_to_offset(30);
    let mut snapshot = world.snapshot();
    snapshot.presence = PresenceEvidence::NotSatisfied;
    assert_eq!(
        world.authorize_request(&snapshot),
        Err(LeaseRequestError::Denied(LeaseDenial::PresenceNotSatisfied))
    );
    assert_eq!(
        world.lease().state(),
        LeaseState::Ended(EndReason::PresenceUnavailable)
    );
}

#[test]
fn g5_owner_approval_caps_lease_and_expiry_ends_renewal() {
    let mut world = World::with_mode(
        ScenarioInputs::simulated(),
        AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession),
    );
    // Phê duyệt của chủ chỉ còn 120 giây: hạn lease bị cắt theo phê
    // duyệt, không đủ 300 giây.
    let mut snapshot = world.snapshot();
    snapshot.presence = world.presence_until(world.at(120));
    world
        .issue_lease_with(snapshot)
        .expect("cấp lease phê duyệt");
    assert_eq!(world.lease().expires_at(), world.at(120));

    // Làm mới sau khi phê duyệt hết hiệu lực: bị từ chối, lease kết thúc.
    world.advance_to_offset(119);
    let mut snapshot = world.snapshot();
    snapshot.presence = world.presence_until(world.at(120));
    // Tại 119 phê duyệt còn hiệu lực nhưng hạn lease mới vẫn bị cắt 120;
    // mốc làm mới của lease ngắn này là lúc cấp (renew_after = issued)
    // nên làm mới được, hạn vẫn 120.
    world
        .renew_lease_with(snapshot)
        .expect("làm mới trong phê duyệt");
    assert_eq!(world.lease().expires_at(), world.at(120));
    world.advance_to_offset(120);
    assert_eq!(world.renew_lease(), Err(LeaseRenewError::Expired));
    assert_eq!(world.lease().state(), LeaseState::Expired);
}

#[test]
fn g5_counterpart_account_change_is_drift_device_change_ok() {
    // Phía kia đổi thiết bị khi hàng rào không đổi: làm mới được.
    // Phía kia đổi tài khoản khi hàng rào không đổi: trôi lệch cấu
    // hình, lease kết thúc.
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    world.advance_to_offset(30);
    let mut snapshot = world.snapshot();
    let counterpart_new_device =
        duovault_domain::ids::DeviceId::from_uuid(Uuid::from_u128(33_001)).expect("id giả");
    snapshot.presence =
        PresenceEvidence::BothAppsOnline(duovault_domain::lease::CoPresenceEvidence::new(
            world.viewer,
            world.device,
            world.space,
            world.owner,
            counterpart_new_device,
            world.now(),
            UnixSeconds::new(world.now().get() + 60),
        ));
    world
        .renew_lease_with(snapshot)
        .expect("phía kia đổi thiết bị vẫn làm mới được");

    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    world.advance_to_offset(30);
    let mut snapshot = world.snapshot();
    let stranger = AccountId::from_uuid(Uuid::from_u128(77_001)).expect("id giả");
    snapshot.presence =
        PresenceEvidence::BothAppsOnline(duovault_domain::lease::CoPresenceEvidence::new(
            world.viewer,
            world.device,
            world.space,
            stranger,
            world.other_device,
            world.now(),
            UnixSeconds::new(world.now().get() + 60),
        ));
    assert_eq!(
        world.renew_lease_with(snapshot),
        Err(LeaseRenewError::Denied(LeaseDenial::ConfigurationDrift))
    );
    assert_eq!(
        world.lease().state(),
        LeaseState::Revoked(RevocationReason::AuthorizationWithdrawn)
    );
}

#[test]
fn g5_preissued_ticket_survives_presence_loss_until_ticket_deadline() {
    // GHI NHẬN PHÁT HIỆN (không tự sửa chính sách): mất hiện diện kết
    // thúc lease và chặn cấp vé mới, nhưng vé đọc đã cấp trước đó vẫn
    // tiêu thụ được tới hạn vé (≤ 90 giây) nếu tầng gọi không đánh dấu
    // thu hồi. Domain không có dấu thu hồi riêng cho "thoát Cùng
    // online"; có đánh dấu Member/Device khi thoát hay không là quyết
    // định CTO còn mở — báo cáo spike ghi phát hiện này.
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    let binding = issue_prefetch_max(&mut world, 0);
    world.advance_to_offset(10);
    let mut snapshot = world.snapshot();
    snapshot.presence = PresenceEvidence::NotSatisfied;
    assert!(world.authorize_request(&snapshot).is_err());
    assert_eq!(
        world.lease().state(),
        LeaseState::Ended(EndReason::PresenceUnavailable)
    );
    // Vé cũ vẫn dùng được trong hạn vé của nó.
    let challenge_byte = world.fresh_challenge_byte();
    world
        .consume_ticket(&binding, challenge_byte)
        .expect("vé cấp trước mất hiện diện còn dùng tới hạn vé");
    // Nhưng không quá hạn vé.
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    let binding = issue_prefetch_max(&mut world, 0);
    world.advance_to_offset(TICKET_TTL_SECS);
    let challenge_byte = world.fresh_challenge_byte();
    assert_eq!(
        world.consume_ticket(&binding, challenge_byte).map(|_| ()),
        Err(AccessTicketError::TicketNotAvailable)
    );
}
