//! Helper dùng chung cho ba file test S10 (scenarios / security hunt /
//! QA boundaries). Chỉ là tiện ích dựng kịch bản giả lập; không chứa
//! test nào và không đổi hành vi/API của harness.

#![allow(dead_code)]

use duovault_domain::access_ticket::{
    AccessTicketOutcome, ByteRange, TicketBinding, TicketOperation, TicketPurpose, TicketState,
};
use duovault_domain::cto_policy::TICKET_MAX_RANGE_BYTES;
use duovault_domain::ids::DeviceId;
use duovault_spike_s10::world::{ScenarioInputs, World};
use uuid::Uuid;

pub const MIB: u64 = 1024 * 1024;

pub fn new_world() -> World {
    World::new(ScenarioInputs::simulated())
}

pub fn range(start: u64, len: u64) -> Option<ByteRange> {
    ByteRange::new(start, len)
}

pub fn device_id(n: u128) -> DeviceId {
    DeviceId::from_uuid(Uuid::from_u128(n)).expect("định danh thiết bị giả")
}

/// Cấp một vé đọc prefetch một đoạn tối đa cho `device`, khẳng định đạt.
pub fn issue_prefetch_max_for(world: &mut World, device: DeviceId, start: u64) -> TicketBinding {
    let item = world.item;
    let mut binding = world.binding(
        TicketOperation::Read,
        TicketPurpose::Prefetch,
        item,
        range(start, TICKET_MAX_RANGE_BYTES),
    );
    binding.device_id = device;
    let outcome = world.issue_ticket(binding).expect("cấp vé prefetch");
    assert!(matches!(outcome, AccessTicketOutcome::Applied { .. }));
    binding
}

/// Cấp một vé đọc prefetch một đoạn tối đa cho thiết bị của world.
pub fn issue_prefetch_max(world: &mut World, start: u64) -> TicketBinding {
    let device = world.device;
    issue_prefetch_max_for(world, device, start)
}

pub fn issue_prefetch_max_other(world: &mut World, start: u64) -> TicketBinding {
    let device = world.other_device;
    issue_prefetch_max_for(world, device, start)
}

pub fn ticket_state(world: &World, binding: &TicketBinding) -> TicketState {
    world
        .tickets
        .ticket_summary(binding.ticket_id)
        .expect("vé còn được theo dõi")
        .state()
}
