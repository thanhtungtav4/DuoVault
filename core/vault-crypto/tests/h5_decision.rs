//! H5/F3 decision model only, not the server/app unlock implementation.
//! All evidence bits denote already independently verified facts. Missing,
//! unknown or out-of-order proof never confers access. No time transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Material {
    DeviceSigning,
    DeviceKem,
    DeviceWrap,
    LostDevice,
    SpaceEpoch,
    FileDek,
    Vmk,
    Password,
    Recovery,
    BackupWrap,
    Qr,
    PairSession,
}
const MATERIALS: [Material; 12] = [
    Material::DeviceSigning,
    Material::DeviceKem,
    Material::DeviceWrap,
    Material::LostDevice,
    Material::SpaceEpoch,
    Material::FileDek,
    Material::Vmk,
    Material::Password,
    Material::Recovery,
    Material::BackupWrap,
    Material::Qr,
    Material::PairSession,
];
const MATERIAL_MASK: u16 = (1 << MATERIALS.len()) - 1;
const NEW_SESSION: u16 = 1;
const NEW_EPOCH: u16 = 2;
const NEW_DEK: u16 = 4;
const NEW_VMK: u16 = 8;
const REENCRYPT: u16 = 16;
const TRUSTED_ROTATOR: u16 = 32;
const ROTATION_MASK: u16 = 63;
const CONTENT_RISK: u16 = NEW_SESSION | NEW_EPOCH | NEW_DEK | REENCRYPT | TRUSTED_ROTATOR;
const FULL_RISK: u16 = CONTENT_RISK | NEW_VMK;
// Default conservative policy. Knowing a signing seed was exposed is not
// independently verified proof that the rest of a lost device was safe.
fn required_rotation(mask: u16) -> u16 {
    MATERIALS
        .iter()
        .copied()
        .filter(|m| mask & (1 << (*m as u8)) != 0)
        .fold(0, |r, m| {
            r | match m {
                Material::Qr => NEW_SESSION | TRUSTED_ROTATOR,
                Material::DeviceSigning
                | Material::DeviceKem
                | Material::SpaceEpoch
                | Material::FileDek => CONTENT_RISK,
                Material::DeviceWrap
                | Material::LostDevice
                | Material::Vmk
                | Material::Password
                | Material::Recovery
                | Material::BackupWrap
                | Material::PairSession => FULL_RISK,
            }
        })
}
// Lock: durable case/audit + fence + online zero-new-byte proxy/relay.
const LOCK_MASK: u16 = 0b1111;
// Revoke: verified scope/device/session/grant cut + no fresh distribution.
const REVOKE_MASK: u16 = 0b1_1111;
// Purge: verified versions, marker, multipart, quarantine, backup, thumbnail,
// optimized, and backup floor gap notice if applicable. Verified absence
// qualifies; an unavailable provider or requested deletion alone does not.
const PURGE_MASK: u16 = 0b1111_1111;
// Confirmation: independent head/fence/sequence crosscheck, fresh authority,
// no unresolved debt, audited evidence. No release approval is implemented.
const CONFIRM_MASK: u16 = 0b1111;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Suspected,
    Locked,
    Revoked,
    Rotated,
    Purged,
    ReadyForPolicyReview,
}
const PHASES: [Phase; 6] = [
    Phase::Suspected,
    Phase::Locked,
    Phase::Revoked,
    Phase::Rotated,
    Phase::Purged,
    Phase::ReadyForPolicyReview,
];
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Incident {
    materials: u16,
    phase: Phase,
}
#[derive(Clone, Copy, Debug)]
enum Event {
    Suspect(Material),
    Lock(u16),
    Revoke(u16),
    Rotate(u16),
    Purge(u16),
    Confirm(u16),
    RewrapOnly,
    TimeElapsed,
    Distribute,
    Unlock,
}
fn covers(provided: u16, required: u16, known: u16) -> bool {
    provided & required == required && provided & !known == 0
}
impl Incident {
    const fn new(materials: u16) -> Self {
        Self {
            materials,
            phase: Phase::Suspected,
        }
    }
    const fn may_read(self) -> bool {
        false
    }
    const fn may_write(self) -> bool {
        false
    }
    const fn may_distribute(self) -> bool {
        false
    }
    fn step(mut self, event: Event) -> Self {
        match (self.phase, event) {
            (_, Event::Suspect(m)) => {
                self.materials |= 1 << (m as u8);
                self.phase = Phase::Suspected;
            }
            (Phase::Suspected, Event::Lock(bits)) if covers(bits, LOCK_MASK, LOCK_MASK) => {
                self.phase = Phase::Locked
            }
            (Phase::Locked, Event::Revoke(bits)) if covers(bits, REVOKE_MASK, REVOKE_MASK) => {
                self.phase = Phase::Revoked
            }
            (Phase::Revoked, Event::Rotate(bits))
                if covers(bits, required_rotation(self.materials), ROTATION_MASK) =>
            {
                self.phase = Phase::Rotated
            }
            (Phase::Rotated, Event::Purge(bits)) if covers(bits, PURGE_MASK, PURGE_MASK) => {
                self.phase = Phase::Purged
            }
            (Phase::Purged, Event::Confirm(bits)) if covers(bits, CONFIRM_MASK, CONFIRM_MASK) => {
                self.phase = Phase::ReadyForPolicyReview
            }
            _ => {}
        }
        self
    }
}
// Independent handwritten material oracle, by closed enum order. These exact
// numeric masks encode the expected obligations, not derived from model code.
const EXPECTED: [u16; 12] = [55, 55, 63, 63, 55, 55, 63, 63, 63, 63, 33, 63];
fn oracle_rotation(mask: u16) -> u16 {
    (0..12)
        .filter(|i| mask & (1 << i) != 0)
        .fold(0, |r, i| r | EXPECTED[i])
}
fn bit_oracle(provided: u16, required: u16, width: u16) -> bool {
    (0..16).all(|i| {
        let bit = 1u16 << i;
        let present = provided & bit != 0;
        if required & bit != 0 {
            present
        } else if bit > width {
            !present
        } else {
            true
        }
    })
}
fn oracle_step(state: Incident, event: Event) -> Incident {
    use Phase::{Locked, Purged, ReadyForPolicyReview, Revoked, Rotated, Suspected};
    if let Event::Suspect(m) = event {
        return Incident {
            materials: state.materials | (1 << (m as u8)),
            phase: Suspected,
        };
    }
    let phase = match (state.phase, event) {
        (Suspected, Event::Lock(15)) => Locked,
        (Locked, Event::Revoke(31)) => Revoked,
        (Revoked, Event::Rotate(b)) if bit_oracle(b, oracle_rotation(state.materials), 32) => {
            Rotated
        }
        (Rotated, Event::Purge(255)) => Purged,
        (Purged, Event::Confirm(15)) => ReadyForPolicyReview,
        _ => state.phase,
    };
    Incident {
        materials: state.materials,
        phase,
    }
}
fn assert_locked(s: Incident) {
    assert!(!s.may_read());
    assert!(!s.may_write());
    assert!(!s.may_distribute());
}
#[test]
fn h5_f3_exhaustive_state_material_event_evidence() {
    // All 4,095 nonempty subsets; all six phases; every subset of every
    // proof vocabulary including a representative unknown high bit.
    let mut events = Vec::new();
    for m in MATERIALS {
        events.push(Event::Suspect(m));
    }
    for bit in 0..=31 {
        events.push(Event::Lock(bit));
        events.push(Event::Confirm(bit));
    }
    for bit in 0..=63 {
        events.push(Event::Revoke(bit));
    }
    for bit in 0..=127 {
        events.push(Event::Rotate(bit));
    }
    for bit in 0..=511 {
        events.push(Event::Purge(bit));
    }
    events.extend([
        Event::RewrapOnly,
        Event::TimeElapsed,
        Event::Distribute,
        Event::Unlock,
    ]);
    let mut cases = 0u64;
    for mask in 1..=MATERIAL_MASK {
        assert_eq!(required_rotation(mask), oracle_rotation(mask));
        for phase in PHASES {
            let state = Incident {
                materials: mask,
                phase,
            };
            assert_locked(state);
            for &event in &events {
                let next = state.step(event);
                assert_eq!(
                    next,
                    oracle_step(state, event),
                    "{mask}/{phase:?}/{event:?}"
                );
                assert_locked(next);
                cases += 1;
            }
        }
    }
    assert_eq!(cases, u64::from(MATERIAL_MASK) * 6 * events.len() as u64);
    println!("H5 F3 exhaustive masks/phases/evidence: {cases} cases");
    // Because the state/event space above closes under step, the invariant
    // applies inductively to arbitrary finite orderings, not just a happy path.
}
fn permutations(seq: &mut [Event], i: usize, visit: &mut impl FnMut(&[Event])) {
    if i == seq.len() {
        visit(seq);
        return;
    }
    for j in i..seq.len() {
        seq.swap(i, j);
        permutations(seq, i + 1, visit);
        seq.swap(i, j);
    }
}
#[test]
fn h5_f3_every_order_and_no_timer_or_rewrap_unlock() {
    let mut count = 0u64;
    for mask in 1..=MATERIAL_MASK {
        let mut events = [
            Event::Lock(15),
            Event::Revoke(31),
            Event::Rotate(oracle_rotation(mask)),
            Event::Purge(255),
            Event::Confirm(15),
        ];
        let mut reached = 0;
        permutations(&mut events, 0, &mut |order| {
            let mut incident = Incident::new(mask);
            for &e in order {
                incident = incident.step(e);
                assert_locked(incident);
                assert_eq!(incident.step(Event::TimeElapsed), incident);
                assert_eq!(incident.step(Event::RewrapOnly), incident);
            }
            if incident.phase == Phase::ReadyForPolicyReview {
                reached += 1;
            }
            assert_eq!(incident.step(Event::Unlock), incident);
            assert_eq!(incident.step(Event::Distribute), incident);
            count += 1;
        });
        assert_eq!(
            reached, 1,
            "only exact ordered evidence completes review readiness: {mask}"
        );
    }
    assert_eq!(count, u64::from(MATERIAL_MASK) * 120);
    println!("H5 F3 all orders: {count} permutations; no unlock lane");
}
