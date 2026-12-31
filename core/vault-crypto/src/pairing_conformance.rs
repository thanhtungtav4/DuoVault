//! Real API adversarial schedule runner; reference was committed first.
use super::conformance_model::{Action, Outcome, Packet, Reference};
use super::tests::Owner;
use super::*;
use crate::DeviceId;

struct Devices {
    owner: Owner,
    phone: DeviceIdentity,
    other: DeviceIdentity,
}
impl Devices {
    fn new() -> Self {
        Self {
            owner: Owner::new(),
            phone: DeviceIdentity::generate(DeviceId::new([62; 16]).unwrap()).unwrap(),
            other: DeviceIdentity::generate(DeviceId::new([63; 16]).unwrap()).unwrap(),
        }
    }
}
struct Real<'a> {
    devices: &'a Devices,
    offer: [Option<PairingOffer>; 2],
    source: [Option<SourcePairing>; 2],
    destination: [Option<DestinationPairing>; 2],
    verified: [Option<VerifiedDestination>; 2],
    unconfirmed: [Option<UnconfirmedTransfer>; 2],
    source_display: [Option<ConfirmationCode>; 2],
    send_tokens: [Option<SendConsent>; 2],
    receive_tokens: [Option<ReceiveConsent>; 2],
    accepted: [bool; 2],
    // Adversarial network retains immutable copies of all sent packets.
    packets: [[Option<Vec<u8>>; 2]; 3],
    outgoing: [Option<OutgoingTransfer>; 2],
    now: u64,
}
impl<'a> Real<'a> {
    fn new(devices: &'a Devices, same_id: bool) -> Self {
        let transfer = |i: u8| TransferId::new([if same_id { 11 } else { 11 + i }; 16]).unwrap();
        let [offer0, offer1] =
            [0, 1].map(|i| PairingOffer::create(&devices.phone, transfer(i), 0).unwrap());
        let (source0, first0) = SourcePairing::scan(&offer0.qr(), offer0.offer(), 0).unwrap();
        let (source1, first1) = SourcePairing::scan(&offer1.qr(), offer1.offer(), 0).unwrap();
        Self {
            devices,
            offer: [Some(offer0), Some(offer1)],
            source: [Some(source0), Some(source1)],
            destination: [None, None],
            verified: [None, None],
            unconfirmed: [None, None],
            source_display: [None, None],
            send_tokens: [None, None],
            receive_tokens: [None, None],
            accepted: [false; 2],
            packets: [[Some(first0), Some(first1)], [None, None], [None, None]],
            outgoing: [None, None],
            now: 0,
        }
    }
    fn observed(&self) -> Reference {
        Reference {
            offer: self.offer.each_ref().map(Option::is_some),
            source: self.source.each_ref().map(Option::is_some),
            destination: self.destination.each_ref().map(Option::is_some),
            verified: self.verified.each_ref().map(Option::is_some),
            unconfirmed: self.unconfirmed.each_ref().map(Option::is_some),
            source_display: self.source_display.each_ref().map(Option::is_some),
            source_confirmed: self
                .verified
                .each_ref()
                .map(|v| v.as_ref().is_some_and(|s| s.screen_confirmed)),
            receive_confirmed: self
                .unconfirmed
                .each_ref()
                .map(|v| v.as_ref().is_some_and(|s| s.screen_confirmed)),
            send_token: self.send_tokens.each_ref().map(|v| {
                v.as_ref().map(|t| {
                    t.binding.context.source == self.devices.owner.identity.public().fingerprint()
                })
            }),
            receive_token: self.receive_tokens.each_ref().map(Option::is_some),
            accepted: self.accepted,
            available: self
                .packets
                .each_ref()
                .map(|p| p.each_ref().map(Option::is_some)),
            expired: self.now >= PAIRING_SECONDS,
        }
    }
    fn deliver(&mut self, packet: Packet, from: usize, to: usize, tamper: bool) -> Outcome {
        use Outcome::*;
        let Some(mut bytes) = self.packets[packet as usize][from].clone() else {
            return Missing;
        };
        if tamper {
            *bytes.last_mut().unwrap() ^= 1;
        }
        match packet {
            Packet::First => {
                let Some(state) = self.offer[to].take() else {
                    return Missing;
                };
                let Ok((dest, reply)) = state.respond(&bytes, self.now) else {
                    return Rejected;
                };
                self.destination[to] = Some(dest);
                self.packets[Packet::Reply as usize][to] = Some(reply);
            }
            Packet::Reply => {
                let Some(state) = self.source[to].take() else {
                    return Missing;
                };
                let Ok(verified) = state.read_reply(&bytes, self.now) else {
                    return Rejected;
                };
                self.source_display[to] = Some(verified.code().clone());
                self.verified[to] = Some(verified);
            }
            Packet::Final => {
                let Some(state) = self.destination[to].take() else {
                    return Missing;
                };
                let Ok(unconfirmed) = state.receive(&bytes, &self.devices.phone, self.now) else {
                    return Rejected;
                };
                self.unconfirmed[to] = Some(unconfirmed);
            }
        }
        Progress
    }
    #[expect(
        clippy::too_many_lines,
        reason = "Keep the complete action table together for review"
    )]
    fn step(&mut self, action: Action) -> Outcome {
        use Outcome::*;
        match action {
            Action::Deliver {
                packet,
                from,
                to,
                tamper,
            } => self.deliver(packet, from, to, tamper),
            Action::Block(packet, from) => {
                if self.packets[packet as usize][from].is_some() {
                    Blocked
                } else {
                    Missing
                }
            }
            Action::Expire => {
                self.now = PAIRING_SECONDS;
                Progress
            }
            Action::CompareSource {
                source,
                receiver,
                wrong_code,
                wrong_source,
            } => {
                let (Some(s), Some(d)) = (&mut self.verified[source], &self.destination[receiver])
                else {
                    return Missing;
                };
                let code = if wrong_code {
                    "not the displayed code"
                } else {
                    d.code().as_str()
                };
                let selected = if wrong_source {
                    self.devices.other.public()
                } else {
                    self.devices.owner.identity.public()
                };
                let Ok(token) = s.confirm_screen(code, selected, self.now) else {
                    return Rejected;
                };
                assert!(self.send_tokens[source].is_none());
                self.send_tokens[source] = Some(token);
                Progress
            }
            Action::CompareReceive {
                source,
                receiver,
                wrong_code,
                wrong_source,
            } => {
                let (Some(code), Some(u)) = (
                    &self.source_display[source],
                    &mut self.unconfirmed[receiver],
                ) else {
                    return Missing;
                };
                let compared = if wrong_code {
                    "not the displayed code"
                } else {
                    code.as_str()
                };
                let selected = if wrong_source {
                    self.devices.other.public()
                } else {
                    self.devices.owner.identity.public()
                };
                let Ok(token) = u.confirm_screen(compared, selected, self.now) else {
                    return Rejected;
                };
                assert!(self.receive_tokens[receiver].is_none());
                self.receive_tokens[receiver] = Some(token);
                Progress
            }
            Action::Send { session: i, token } => {
                if self.verified[i].is_none() {
                    return Missing;
                }
                // No token is a type-level denial (cannot invoke send).
                // A wrong/unrelated token does invoke the real API.
                let Some(consent) = self.send_tokens[token].take() else {
                    return Rejected;
                };
                let state = self.verified[i].take().unwrap();
                let Ok(out) = state.send(
                    &self.devices.owner.identity,
                    &self.devices.owner.source(),
                    &[self.devices.phone.public().clone()],
                    consent,
                    self.now,
                ) else {
                    return Rejected;
                };
                self.packets[Packet::Final as usize][i] = Some(out.message.clone());
                self.outgoing[i] = Some(out);
                Progress
            }
            Action::Confirm { session: i, token } => {
                if self.unconfirmed[i].is_none() {
                    return Missing;
                }
                let Some(consent) = self.receive_tokens[token].take() else {
                    return Rejected;
                };
                let state = self.unconfirmed[i].take().unwrap();
                let Ok(incoming) = state.confirm(
                    &[self.devices.owner.identity.public().clone()],
                    consent,
                    self.now,
                ) else {
                    return Rejected;
                };
                // Check actual selected source, exact terms, decrypted package
                // and destination-signed receipt, not merely a boolean gate.
                let outgoing = self.outgoing[i].as_ref().unwrap();
                assert_eq!(incoming.source(), self.devices.owner.identity.public());
                assert_eq!(incoming.terms(), &outgoing.terms);
                let received = incoming.open_package(&outgoing.package).unwrap();
                let (_, receipt) = received.finish(&self.devices.phone).unwrap();
                outgoing
                    .terms
                    .verify_receipt(&receipt, self.devices.phone.public())
                    .unwrap();
                self.accepted[i] = true;
                Accepted
            }
        }
    }
}

const fn deliver(packet: Packet, from: usize, to: usize) -> Action {
    Action::Deliver {
        packet,
        from,
        to,
        tamper: false,
    }
}
const fn corrupt(packet: Packet, i: usize) -> Action {
    Action::Deliver {
        packet,
        from: i,
        to: i,
        tamper: true,
    }
}
const fn source_compare(
    source: usize,
    receiver: usize,
    wrong_code: bool,
    wrong_source: bool,
) -> Action {
    Action::CompareSource {
        source,
        receiver,
        wrong_code,
        wrong_source,
    }
}
const fn receive_compare(
    source: usize,
    receiver: usize,
    wrong_code: bool,
    wrong_source: bool,
) -> Action {
    Action::CompareReceive {
        source,
        receiver,
        wrong_code,
        wrong_source,
    }
}
const fn send(session: usize, token: usize) -> Action {
    Action::Send { session, token }
}
const fn confirm(session: usize, token: usize) -> Action {
    Action::Confirm { session, token }
}
const PREFIX: [Action; 14] = [
    deliver(Packet::First, 0, 0),
    deliver(Packet::First, 1, 1),
    deliver(Packet::Reply, 0, 0),
    deliver(Packet::Reply, 1, 1),
    source_compare(0, 0, false, false),
    source_compare(1, 1, false, false),
    send(0, 0),
    send(1, 1),
    deliver(Packet::Final, 0, 0),
    deliver(Packet::Final, 1, 1),
    receive_compare(0, 0, false, false),
    receive_compare(1, 1, false, false),
    confirm(0, 0),
    confirm(1, 1),
];
const ALPHABET: [Action; 33] = [
    deliver(Packet::First, 0, 0),
    deliver(Packet::First, 1, 1),
    deliver(Packet::First, 0, 1),
    corrupt(Packet::First, 0),
    deliver(Packet::Reply, 0, 0),
    deliver(Packet::Reply, 1, 1),
    deliver(Packet::Reply, 1, 0),
    corrupt(Packet::Reply, 1),
    source_compare(0, 0, false, false),
    source_compare(1, 1, false, false),
    source_compare(0, 1, false, false),
    source_compare(0, 0, true, false),
    source_compare(0, 0, false, true),
    send(0, 0),
    send(1, 1),
    send(0, 1),
    send(1, 0),
    deliver(Packet::Final, 0, 0),
    deliver(Packet::Final, 1, 1),
    deliver(Packet::Final, 1, 0),
    corrupt(Packet::Final, 0),
    receive_compare(0, 0, false, false),
    receive_compare(1, 1, false, false),
    receive_compare(1, 0, false, false),
    receive_compare(0, 0, true, false),
    receive_compare(0, 0, false, true),
    confirm(0, 0),
    confirm(1, 1),
    confirm(0, 1),
    confirm(1, 0),
    Action::Expire,
    Action::Block(Packet::First, 0),
    Action::Block(Packet::Final, 1),
];
const SMALL: [Action; 8] = [
    ALPHABET[0],
    ALPHABET[4],
    ALPHABET[8],
    ALPHABET[13],
    ALPHABET[17],
    ALPHABET[21],
    ALPHABET[26],
    ALPHABET[30],
];
const LONG: [Action; 15] = [
    ALPHABET[0],
    ALPHABET[2],
    ALPHABET[4],
    ALPHABET[6],
    Action::Block(Packet::Reply, 0),
    ALPHABET[8],
    ALPHABET[10],
    ALPHABET[13],
    ALPHABET[17],
    ALPHABET[19],
    ALPHABET[26],
    ALPHABET[30],
    ALPHABET[21],
    ALPHABET[15],
    ALPHABET[28],
];

fn run(devices: &Devices, trace: &[Action], same_id: bool) -> (usize, usize) {
    let mut expected = Reference::new();
    let mut actual = Real::new(devices, same_id);
    assert_eq!(actual.observed(), expected);
    for (index, action) in trace.iter().copied().enumerate() {
        let want = expected.step(action);
        let got = actual.step(action);
        assert_eq!(got, want, "action {index} of {trace:?} same_id={same_id}");
        assert_eq!(actual.observed(), expected, "state {index} of {trace:?}");
    }
    (
        trace.len(),
        expected.accepted.iter().filter(|x| **x).count(),
    )
}

#[test]
fn v2_pairing_conformance_daily() {
    let started = std::time::Instant::now();
    let devices = Devices::new();
    let mut schedules = 0;
    let mut steps = 0;
    let mut accepts = 0;
    // Every length-2 word over the small alphabet from each specified prefix;
    // includes replay (same action twice) and out-of-order delivery.
    for prefix in [0, 2, 4, 6, 8, 10, 12, 14] {
        for a in SMALL {
            for b in SMALL {
                let mut trace = PREFIX[..prefix].to_vec();
                trace.extend([a, b]);
                let (n, accepted) = run(&devices, &trace, schedules % 2 == 0);
                schedules += 1;
                steps += n;
                accepts += accepted;
            }
        }
        // One-step complete broader alphabet from each phase.
        for a in ALPHABET {
            let mut trace = PREFIX[..prefix].to_vec();
            trace.push(a);
            let (n, accepted) = run(&devices, &trace, schedules % 2 == 0);
            schedules += 1;
            steps += n;
            accepts += accepted;
        }
    }
    for same in [false, true] {
        let mut trace = PREFIX.to_vec();
        trace.extend([
            confirm(0, 0),
            deliver(Packet::Final, 0, 0),
            Action::Block(Packet::First, 0),
            Action::Block(Packet::Reply, 1),
        ]);
        let (n, accepted) = run(&devices, &trace, same);
        assert_eq!(accepted, 2);
        schedules += 1;
        steps += n;
        accepts += accepted;
    }
    // Deterministic seeded schedule selection, OS-generated cryptographic
    // randomness remains real. Block holds a copy; repeated deliver replays it.
    let mut seed = 0x613b_9d72_aa31_f410_u64;
    for i in 0..32 {
        let mut trace = PREFIX[..[0, 2, 4, 6, 8, 10, 12, 14][i % 8]].to_vec();
        for _ in 0..24 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let idx = usize::try_from(seed % ALPHABET.len() as u64).unwrap();
            trace.push(ALPHABET[idx]);
        }
        let (n, accepted) = run(&devices, &trace, i % 2 == 0);
        schedules += 1;
        steps += n;
        accepts += accepted;
    }
    assert_eq!(schedules, 810);
    assert!(accepts >= 4);
    println!(
        "V6 daily {schedules} schedules; {steps} compared steps; {accepts} actual accepts; {:?}",
        started.elapsed()
    );
}

#[test]
fn v6_pairing_independent_screen_actions() {
    let devices = Devices::new();
    let cases: &[(usize, &[Action], usize)] = &[
        (
            4,
            &[
                send(0, 0),
                source_compare(0, 0, true, false),
                send(0, 0),
                source_compare(0, 0, false, false),
                source_compare(0, 0, false, false),
                send(0, 0),
                send(0, 0),
            ],
            0,
        ),
        (4, &[source_compare(0, 0, false, true), send(0, 0)], 0),
        (4, &[source_compare(0, 1, false, false), send(0, 0)], 0),
        (
            4,
            &[
                Action::Expire,
                source_compare(0, 0, false, false),
                send(0, 0),
            ],
            0,
        ),
        (6, &[send(0, 1), send(1, 1), send(1, 0)], 0),
        (6, &[Action::Expire, send(0, 0)], 0),
        (
            10,
            &[
                confirm(0, 0),
                receive_compare(0, 0, true, false),
                receive_compare(0, 0, false, true),
                receive_compare(1, 0, false, false),
                confirm(0, 0),
                receive_compare(0, 0, false, false),
                receive_compare(0, 0, false, false),
                confirm(0, 0),
                confirm(0, 0),
            ],
            1,
        ),
        (
            10,
            &[
                Action::Expire,
                receive_compare(0, 0, false, false),
                confirm(0, 0),
            ],
            0,
        ),
        (12, &[confirm(0, 1), confirm(1, 1), confirm(1, 0)], 0),
        (12, &[Action::Expire, confirm(0, 0)], 0),
    ];
    for same in [false, true] {
        for &(prefix, tail, accepts) in cases {
            let mut trace = PREFIX[..prefix].to_vec();
            trace.extend(tail);
            assert_eq!(run(&devices, &trace, same).1, accepts, "{trace:?}");
        }
    }
}

fn long_shard(shard: usize) {
    let started = std::time::Instant::now();
    let devices = Devices::new();
    let mut attempted = 0;
    let mut steps = 0;
    let mut accepts = 0;
    // Include final already received: exhaustive words can confirm, then
    // replay confirm/final, not just reach the unconfirmed state.
    for (phase, prefix) in [0, 4, 8, 10].into_iter().enumerate() {
        for (i, a) in LONG.iter().copied().enumerate() {
            for (j, b) in LONG.iter().copied().enumerate() {
                for (k, c) in LONG.iter().copied().enumerate() {
                    let ordinal = ((phase * LONG.len() + i) * LONG.len() + j) * LONG.len() + k;
                    if ordinal % 4 != shard {
                        continue;
                    }
                    let mut trace = PREFIX[..prefix].to_vec();
                    trace.extend([a, b, c]);
                    let (n, accepted) = run(&devices, &trace, ordinal.is_multiple_of(2));
                    steps += n;
                    accepts += accepted;
                    attempted += 1;
                }
            }
        }
    }
    assert_eq!(attempted, 3375);
    assert!(accepts > 0);
    println!(
        "V6 long shard {shard}: {attempted} schedules, {steps} steps, {accepts} accepts, {:?}",
        started.elapsed()
    );
}
#[test]
#[ignore = "bounded exhaustive extended suite; run four shards explicitly"]
fn v2_pairing_long_shard_0() {
    long_shard(0);
}
#[test]
#[ignore = "bounded exhaustive extended suite; run four shards explicitly"]
fn v2_pairing_long_shard_1() {
    long_shard(1);
}
#[test]
#[ignore = "bounded exhaustive extended suite; run four shards explicitly"]
fn v2_pairing_long_shard_2() {
    long_shard(2);
}
#[test]
#[ignore = "bounded exhaustive extended suite; run four shards explicitly"]
fn v2_pairing_long_shard_3() {
    long_shard(3);
}
