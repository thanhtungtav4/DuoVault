//! Hand-written bounded reference transition system for V2 (model first).
//! Correspondence: pairing-noise-psk linear offer/source, pairing-sas-consent
//! display/compare/send/unconfirmed/accept, modular-pair-lifecycle expiration.
//! The network retains copies; block is nondelivery, not erasure. A missing
//! packet never calls the receiver. An actual delivery consumes the target
//! typed state even if malformed. Comparison is an external caller premise.
//! Two live sessions; symbolic session equality, no collision/forgery oracle.
//!
//! This is a finite schedule oracle, not a Tamarin interpreter or refinement
//! proof. Secret derivation, real account membership, UI consent, and clocks
//! remain independent interfaces that the runner must not fabricate as proofs.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Packet {
    First = 0,
    Reply = 1,
    Final = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Action {
    Deliver {
        packet: Packet,
        from: usize,
        to: usize,
        tamper: bool,
    },
    Block(Packet, usize),
    Compare {
        source: usize,
        receiver: usize,
    },
    Send(usize),
    Confirm(usize),
    Expire,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    Missing,
    Blocked,
    Rejected,
    Progress,
    Accepted,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Reference {
    pub(super) offer: [bool; 2],
    pub(super) source: [bool; 2],
    pub(super) destination: [bool; 2],
    pub(super) verified: [bool; 2],
    pub(super) unconfirmed: [bool; 2],
    pub(super) compared: [bool; 2],
    pub(super) accepted: [bool; 2],
    pub(super) available: [[bool; 2]; 3],
    pub(super) expired: bool,
}

impl Reference {
    pub(super) const fn new() -> Self {
        Self {
            offer: [true; 2],
            source: [true; 2],
            destination: [false; 2],
            verified: [false; 2],
            unconfirmed: [false; 2],
            compared: [false; 2],
            accepted: [false; 2],
            available: [[true; 2], [false; 2], [false; 2]],
            expired: false,
        }
    }

    pub(super) fn step(&mut self, action: Action) -> Outcome {
        use Outcome::*;
        match action {
            Action::Block(packet, from) => {
                if self.available[packet as usize][from] {
                    Blocked
                } else {
                    Missing
                }
            }
            Action::Expire => {
                self.expired = true;
                Progress
            }
            Action::Compare { source, receiver } => {
                if !self.verified[source] || !self.destination[receiver] {
                    return Missing;
                }
                if source != receiver {
                    return Rejected;
                }
                self.compared[receiver] = true;
                Progress
            }
            Action::Send(i) => {
                if !self.verified[i] {
                    return Missing;
                }
                if !self.compared[i] {
                    return Blocked;
                }
                self.verified[i] = false;
                if self.expired {
                    return Rejected;
                }
                self.available[Packet::Final as usize][i] = true;
                Progress
            }
            Action::Confirm(i) => {
                if !self.unconfirmed[i] {
                    return Missing;
                }
                if !self.compared[i] {
                    return Blocked;
                }
                self.unconfirmed[i] = false;
                if self.expired {
                    return Rejected;
                }
                self.accepted[i] = true;
                Accepted
            }
            Action::Deliver {
                packet,
                from,
                to,
                tamper,
            } => {
                if !self.available[packet as usize][from] {
                    return Missing;
                }
                let pending = match packet {
                    Packet::First => &mut self.offer[to],
                    Packet::Reply => &mut self.source[to],
                    Packet::Final => &mut self.destination[to],
                };
                if !*pending {
                    return Missing;
                }
                *pending = false;
                if tamper || from != to || self.expired {
                    return Rejected;
                }
                match packet {
                    Packet::First => {
                        self.destination[to] = true;
                        self.available[Packet::Reply as usize][to] = true;
                    }
                    Packet::Reply => self.verified[to] = true,
                    Packet::Final => self.unconfirmed[to] = true,
                }
                Progress
            }
        }
    }
}
