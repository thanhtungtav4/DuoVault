//! Vòng Tester/QA cho spike S10 (giả lập xác định, dữ liệu giả,
//! không mạng): các biên kịch bản mà `s10_scenarios.rs` (42 test) và
//! `s10_security_hunt.rs` (17 test) chưa phủ — trần byte hậu-thu-hồi
//! ở phạm vi tài khoản (không chỉ thiết bị/space), giải phóng slot
//! outstanding phạm vi tài khoản, biên cửa sổ `valid_until` của bằng
//! chứng hiện diện (bổ trợ F9: domain trần cửa sổ đồng hiện diện
//! 60 giây và thực thi đầu cuối cửa sổ), và chunk 0 byte / phục
//! vụ sau khi phiên truyền đã hoàn tất. Mọi số là số **giả lập** trên
//! logic thuần.

use duovault_domain::access_ticket::{
    AccessTicketError, RevocationScope, TicketFinishEnd, TicketOperation, TicketPurpose,
};
use duovault_domain::cto_policy::{
    CLOCK_SKEW_TOLERANCE_SECS, MAX_SESSION_SECS, TICKET_MAX_OUTSTANDING_PER_ACCOUNT,
    TICKET_MAX_RANGE_BYTES, TICKET_POST_REVOCATION_MAX_BYTES_PER_ACCOUNT,
    TICKET_POST_REVOCATION_MAX_BYTES_PER_DEVICE_SPACE,
};
use duovault_domain::lease::{LeaseDenial, LeaseRenewError};
use duovault_domain::quota::ByteCount;
use duovault_proxy::transfer_guard::TransferGuardError;
use duovault_spike_s10::world::{ScenarioInputs, World};

mod common;

use common::{MIB, device_id, issue_prefetch_max_for, new_world, range};

/// QA F2: mặc định kịch bản trùng hằng CTO trong cto_policy
/// (phiên tối đa/dung sai đồng hồ), không literal lệch lặng.
#[test]
fn qa_scenario_defaults_match_cto_constants() {
    let inputs = ScenarioInputs::simulated();
    assert_eq!(inputs.max_session_secs, MAX_SESSION_SECS);
    assert_eq!(inputs.max_session_secs, 3_600);
    assert_eq!(inputs.clock_tolerance_secs, CLOCK_SKEW_TOLERANCE_SECS);
    assert_eq!(inputs.clock_tolerance_secs, 120);
}

#[test]
fn qa_account_post_revocation_reserved_caps_at_20_max_ranges() {
    // Xấu nhất phạm vi tài khoản: 5 thiết bị × 4 vé tối đa = 20 vé
    // outstanding, thu hồi thành viên ngay sau prefetch, tiêu thụ cả
    // 20 vé trong ân hạn đọc. Đặt chỗ hậu-thu-hồi chạm đúng trần tài
    // khoản (20 × 64 MiB) và mỗi khóa thiết bị/space đúng trần
    // 256 MiB — không vượt ở phạm vi nào.
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    let mut bindings = Vec::new();
    for device_index in 0..5_u128 {
        let device = device_id(50_000 + device_index);
        for slot in 0..4_u64 {
            bindings.push(issue_prefetch_max_for(
                &mut world,
                device,
                slot * TICKET_MAX_RANGE_BYTES,
            ));
        }
    }
    assert_eq!(
        bindings.len(),
        usize::try_from(TICKET_MAX_OUTSTANDING_PER_ACCOUNT).expect("trần tài khoản vừa usize")
    );
    let fence_after = world.fence_after_member_revocation();
    let space = world.space;
    world
        .mark_revocation(
            RevocationScope::Member { space_id: space },
            fence_after,
            &[],
        )
        .expect("dấu thu hồi thành viên");
    for binding in &bindings {
        let challenge_byte = world.fresh_challenge_byte();
        world
            .consume_ticket(binding, challenge_byte)
            .expect("ân hạn đọc vé cấp trước thu hồi");
    }
    assert_eq!(
        world.tickets.post_revocation_reserved(),
        ByteCount::new(TICKET_POST_REVOCATION_MAX_BYTES_PER_ACCOUNT),
        "đặt chỗ hậu-thu-hồi đúng trần tài khoản, không vượt"
    );
    assert_eq!(
        world.tickets.post_revocation_reserved_for_key(
            device_id(50_000),
            space,
            world.fence.membership_version,
            world.fence.epoch,
        ),
        ByteCount::new(TICKET_POST_REVOCATION_MAX_BYTES_PER_DEVICE_SPACE),
        "mỗi khóa thiết bị/space đúng trần 256 MiB"
    );
}

#[test]
fn qa_account_outstanding_slot_released_by_finish_not_consume() {
    // Trần 20/tài khoản: tiêu thụ một vé (in-flight) chưa giải phóng
    // slot tài khoản, hoàn tất mới giải phóng — vé thứ 21 chỉ cấp
    // được sau `finish`, không phải sau `consume`.
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    let mut first = None;
    for device_index in 0..5_u128 {
        let device = device_id(51_000 + device_index);
        for slot in 0..4_u64 {
            let binding = issue_prefetch_max_for(&mut world, device, slot * TICKET_MAX_RANGE_BYTES);
            if first.is_none() {
                first = Some(binding);
            }
        }
    }
    let first = first.expect("vé đầu tiên");
    let issue_twenty_first = |world: &mut World| {
        let item = world.item;
        let mut binding = world.binding(
            TicketOperation::Read,
            TicketPurpose::Interactive,
            item,
            range(0, MIB),
        );
        binding.device_id = device_id(51_100);
        world.issue_ticket(binding).map(|_| ())
    };
    assert_eq!(
        issue_twenty_first(&mut world),
        Err(AccessTicketError::OutstandingLimit)
    );
    let challenge_byte = world.fresh_challenge_byte();
    world
        .consume_ticket(&first, challenge_byte)
        .expect("tiêu thụ vé đầu tiên");
    assert_eq!(
        issue_twenty_first(&mut world),
        Err(AccessTicketError::OutstandingLimit),
        "in-flight vẫn giữ slot tài khoản"
    );
    let finish_op = world.fresh_operation_id();
    world
        .tickets
        .finish(
            finish_op,
            first.ticket_id,
            TicketFinishEnd::Completed,
            world.now(),
        )
        .expect("hoàn tất giải phóng slot");
    issue_twenty_first(&mut world).expect("vé thứ 21 cấp được sau hoàn tất");
}

#[test]
fn qa_presence_evidence_valid_until_boundary_at_renewal() {
    // Bổ trợ F9 (domain trần cửa sổ đồng hiện diện 60 giây nên lease
    // cấp tại 0 hết hạn tại 60): đầu cuối cửa sổ vẫn bị thực thi —
    // `valid_until == now` khi làm mới bị từ chối
    // `PresenceEvidenceStale`; `valid_until == now + 1` làm mới được
    // nhưng hạn lease bị cắt đúng `valid_until`.
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    world.advance_to_offset(30);
    let mut snapshot = world.snapshot();
    snapshot.presence = world.presence_until(world.now());
    assert_eq!(
        world.renew_lease_with(snapshot),
        Err(LeaseRenewError::Denied(LeaseDenial::PresenceEvidenceStale)),
        "valid_until == now là ngoài cửa sổ observed_at <= now < valid_until"
    );

    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    world.advance_to_offset(30);
    let valid_until = world.at(31);
    let mut snapshot = world.snapshot();
    snapshot.presence = world.presence_until(valid_until);
    world
        .renew_lease_with(snapshot)
        .expect("valid_until == now + 1 còn trong cửa sổ");
    assert_eq!(
        world.lease().expires_at(),
        valid_until,
        "hạn lease bị cắt bởi valid_until của bằng chứng"
    );
    world.advance_to_offset(31);
    let snapshot = world.snapshot();
    assert!(
        world.authorize_request(&snapshot).is_err(),
        "qua valid_until/hạn lease thì request bị từ chối"
    );
}

#[test]
fn qa_transfer_zero_chunk_rejected_and_serve_after_complete_terminal() {
    // Chunk 0 byte trước deadline bị từ chối `InvalidChunk` và không
    // kết thúc phiên (chunk hợp lệ sau đó vẫn phục vụ được); phục vụ
    // trọn range thì phiên terminal `Completed`, chunk tiếp theo bị
    // `AlreadyTerminal` kể cả trước deadline vé.
    let mut world = new_world();
    world.issue_lease().expect("cấp lease");
    let item = world.item;
    let binding = world.binding(
        TicketOperation::Read,
        TicketPurpose::Interactive,
        item,
        range(0, 2 * MIB),
    );
    world.issue_ticket(binding).expect("cấp vé đọc");
    let challenge_byte = world.fresh_challenge_byte();
    world
        .consume_ticket(&binding, challenge_byte)
        .expect("tiêu thụ");
    let mut session = world.transfer_session(&binding);
    assert_eq!(
        session.serve_chunk(world.at(1), 0).map(|_| ()),
        Err(TransferGuardError::InvalidChunk)
    );
    assert!(!session.is_terminal(), "chunk 0 không kết thúc phiên");
    let permit = session
        .serve_chunk(world.at(2), 2 * MIB)
        .expect("phục vụ trọn range sau chunk 0 bị từ chối");
    assert!(permit.completes_range());
    assert!(session.is_terminal());
    assert_eq!(
        session.serve_chunk(world.at(3), MIB).map(|_| ()),
        Err(TransferGuardError::AlreadyTerminal),
        "phiên đã hoàn tất không phục vụ thêm dù chưa tới deadline"
    );
}

#[test]
fn qa_co_presence_heartbeat_chain_and_mode_timelines() {
    // Trần 60 là trần cửa sổ bằng chứng, không phải trần phiên:
    // heartbeat tươi mỗi 30 giây làm mới nối tiếp qua mốc 60/120,
    // hạn lease luôn cắt đúng valid_until của bằng chứng hiện hành.
    let mut world = new_world();
    world.issue_lease().expect("cấp lease đồng hiện diện");
    assert_eq!(world.lease().expires_at(), world.at(60));
    assert_eq!(world.lease().renew_after(), world.at(0));
    world.advance_to_offset(30);
    world.renew_lease().expect("heartbeat tại 30");
    assert_eq!(world.lease().expires_at(), world.at(90));
    world.advance_to_offset(80);
    world.renew_lease().expect("heartbeat tại 80");
    assert_eq!(world.lease().expires_at(), world.at(140));
    world.advance_to_offset(139);
    let snapshot = world.snapshot();
    world
        .authorize_request(&snapshot)
        .expect("request tại 139 với bằng chứng tươi");
    // Phê duyệt chủ cửa sổ 300 giữ timeline TTL/renew 300/150;
    // chế độ tự do cũng vậy (timeline worst-case không bị rút ngắn).
    let mut world = World::with_mode(
        ScenarioInputs::simulated(),
        duovault_domain::lease::AccessMode::CoOnline(
            duovault_domain::lease::CoOnlineRequirement::OwnerApprovedSession,
        ),
    );
    world.issue_lease().expect("cấp lease phê duyệt chủ");
    assert_eq!(world.lease().expires_at(), world.at(300));
    assert_eq!(world.lease().renew_after(), world.at(150));
    let mut world = World::with_mode(
        ScenarioInputs::simulated(),
        duovault_domain::lease::AccessMode::Free,
    );
    world.issue_lease().expect("cấp lease tự do");
    assert_eq!(world.lease().expires_at(), world.at(300));
    assert_eq!(world.lease().renew_after(), world.at(150));
}
