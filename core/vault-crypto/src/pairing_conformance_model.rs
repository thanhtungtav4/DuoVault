//! Hand-written bounded reference transition system (V2, extended V6 model-first).
//! Network copies survive blocking; actual packet delivery consumes a target
//! slot, even if rejected. Each side has its own explicit screen action and
//! one-use session token. Missing token means the typed API cannot be called;
//! wrong-session token consumes the submitted state/token and is rejected.
//! The sender can name the wrong device when minting; actual send must reject
//! that binding. Receiver rejects a wrongly selected source at minting.
//!
//! Symbolic equal session codes are assumed collision-free for this bounded
//! oracle. A retained display is only a harness observation, not proof that
//! a human looked, or that account membership is current. No Tamarin proof.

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
    CompareSource {
        source: usize,
        receiver: usize,
        wrong_code: bool,
        wrong_source: bool,
    },
    CompareReceive {
        source: usize,
        receiver: usize,
        wrong_code: bool,
        wrong_source: bool,
    },
    Send {
        session: usize,
        token: usize,
    },
    Confirm {
        session: usize,
        token: usize,
    },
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
    pub(super) source_display: [bool; 2],
    pub(super) source_confirmed: [bool; 2],
    pub(super) receive_confirmed: [bool; 2],
    // Some(correct selected source), separately from whether minted.
    pub(super) send_token: [Option<bool>; 2],
    pub(super) receive_token: [bool; 2],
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
            source_display: [false; 2],
            source_confirmed: [false; 2],
            receive_confirmed: [false; 2],
            send_token: [None; 2],
            receive_token: [false; 2],
            accepted: [false; 2],
            available: [[true; 2], [false; 2], [false; 2]],
            expired: false,
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Keep the complete action table together for review"
    )]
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
            Action::CompareSource {
                source,
                receiver,
                wrong_code,
                wrong_source,
            } => {
                if !self.verified[source] || !self.destination[receiver] {
                    return Missing;
                }
                if self.expired || self.source_confirmed[source] || wrong_code || source != receiver
                {
                    return Rejected;
                }
                self.source_confirmed[source] = true;
                self.send_token[source] = Some(!wrong_source);
                Progress
            }
            Action::CompareReceive {
                source,
                receiver,
                wrong_code,
                wrong_source,
            } => {
                if !self.source_display[source] || !self.unconfirmed[receiver] {
                    return Missing;
                }
                if self.expired
                    || self.receive_confirmed[receiver]
                    || wrong_code
                    || wrong_source
                    || source != receiver
                {
                    return Rejected;
                }
                self.receive_confirmed[receiver] = true;
                self.receive_token[receiver] = true;
                Progress
            }
            Action::Send { session, token } => {
                if !self.verified[session] {
                    return Missing;
                }
                let Some(correct_source) = self.send_token[token].take() else {
                    return Rejected;
                };
                self.verified[session] = false;
                let confirmed = std::mem::take(&mut self.source_confirmed[session]);
                if self.expired || token != session || !confirmed || !correct_source {
                    return Rejected;
                }
                self.available[Packet::Final as usize][session] = true;
                Progress
            }
            Action::Confirm { session, token } => {
                if !self.unconfirmed[session] {
                    return Missing;
                }
                if !std::mem::take(&mut self.receive_token[token]) {
                    return Rejected;
                }
                self.unconfirmed[session] = false;
                let confirmed = std::mem::take(&mut self.receive_confirmed[session]);
                if self.expired || token != session || !confirmed {
                    return Rejected;
                }
                self.accepted[session] = true;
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
                    Packet::Reply => {
                        self.verified[to] = true;
                        self.source_display[to] = true;
                    }
                    Packet::Final => self.unconfirmed[to] = true,
                }
                Progress
            }
        }
    }
}
