//! Q: test-only authoritative receipt/state contract. The J3 probe is
//! historical evidence, not a fallback verifier. All bytes are model bytes.
use super::*;
use std::collections::BTreeSet;

const SIGN: &[u8] = b"duetvault/test-only/receipt-v2/sign\0";
const CONTENT: &[u8] = b"duetvault/test-only/receipt-v2/content\0";
const RAW: &[u8] = b"duetvault/test-only/receipt-v2/raw\0";
const CHECKPOINT: &[u8] = b"duetvault/test-only/receipt-v2/peer\0";
const RECONCILE: &[u8] = b"duetvault/test-only/receipt-v2/reconcile\0";
const POLICY: &[u8] = b"duetvault/test-only/receipt-v2/policy\0";
const MEMBERSHIP: &[u8] = b"duetvault/test-only/receipt-v2/membership\0";
const STATE: &[u8] = b"duetvault/test-only/receipt-v2/state\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Event {
    Genesis,
    LegacyBootstrap,
    Manifest,
    StateOnly,
    Invalidate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActorRule {
    System,
    Owner,
    Party,
    Recipient,
    Member,
    OwnerOrSystem,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Actor {
    System,
    Device { account: [u8; 16], device: DeviceId },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rule {
    event: Option<Event>,
    // Epoch, policy, membership, MV, Space generation, upload_state_version.
    delta: [u8; 6],
    actor: ActorRule,
    owner_change: bool,
}

macro_rules! operations {
    ($($op:ident => ($event:expr, $delta:expr, $actor:ident, $owner:expr)),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(u8)]
        enum Operation { $($op),+ }
        const OPERATIONS: &[Operation] = &[$(Operation::$op),+];
        impl Operation {
            const fn rule(self) -> Rule {
                match self {
                    $(Self::$op => Rule {
                        event: $event, delta: $delta, actor: ActorRule::$actor,
                        owner_change: $owner,
                    }),+
                }
            }
        }
    };
}

const Z: [u8; 6] = [0; 6];
const P: [u8; 6] = [0, 1, 0, 0, 1, 1];
const S: [u8; 6] = [0, 0, 0, 0, 1, 1];
const M: [u8; 6] = [0, 0, 0, 1, 1, 0];
const ROTATE: [u8; 6] = [1, 1, 0, 1, 1, 1];
const REMOVE: [u8; 6] = [1, 1, 1, 1, 1, 1];
use Event::{Genesis, Invalidate, LegacyBootstrap, Manifest as ManifestEvent, StateOnly};

operations! {
    Create => (Some(Genesis), Z, Owner, false),
    UpgradeLegacy => (Some(LegacyBootstrap), [0,0,0,1,1,1], System, false),
    UploadCommit => (Some(ManifestEvent), M, Party, false),
    ManifestReconcile => (Some(ManifestEvent), M, Party, false),
    RequestDelete => (Some(StateOnly), P, Party, false),
    RecoverKeep => (Some(Invalidate), ROTATE, Owner, false),
    RecoverRemove => (Some(Invalidate), REMOVE, Owner, false),
    RequestTransfer => (Some(StateOnly), S, Owner, false),
    CancelWaitingTransfer => (Some(StateOnly), S, Owner, false),
    CancelCopyingTransfer => (Some(StateOnly), P, Owner, false),
    BeginTransferCopy => (Some(StateOnly), P, Recipient, false),
    CommitTransfer => (Some(Invalidate), REMOVE, Recipient, true),
    BeginAccountClosureTransfer => (Some(StateOnly), P, Owner, false),
    CloseAccountDeleteSpace => (Some(StateOnly), P, Owner, false),
    ObserveSpaceExpiry => (Some(StateOnly), P, System, false),
    ExtendSpace => (Some(StateOnly), P, Owner, false),
    ResolveOverLimit => (Some(StateOnly), P, Owner, false),
    SetSecurityLock => (Some(StateOnly), P, System, false),
    ClearSecurityLock => (Some(StateOnly), P, Owner, false),
    SetCloudLock => (Some(StateOnly), P, System, false),
    ClearCloudLock => (Some(StateOnly), P, OwnerOrSystem, false),
    MemberJoined => (Some(StateOnly), [0,1,1,0,1,1], System, false),
    MemberDeparted => (Some(Invalidate), REMOVE, System, false),
    ChangeDeleteMode => (Some(StateOnly), P, Owner, false),
    ObserveTimePhaseChange => (Some(StateOnly), P, System, false),
    ObserveTimeProgress => (None, Z, System, false),
    ConfirmProviderDeletionComplete => (Some(Invalidate), [0,1,0,1,1,1], System, false),
    ConfirmProviderDeletionProgress => (None, Z, System, false),
    ConfirmSourceDeletion => (None, Z, System, false),
    ItemRequestDeletion => (Some(Invalidate), M, Party, false),
    ItemWithdrawOnLeave => (Some(Invalidate), M, Member, false),
    ItemRestore => (Some(Invalidate), M, Owner, false),
    ItemObserveTime => (None, Z, System, false),
    ItemConfirmProviderDeletion => (None, Z, System, false),
    UploadReserve => (None, Z, Party, false),
    UploadCancel => (None, Z, Party, false),
    UploadAbort => (None, Z, System, false),
    UploadObserveTime => (None, Z, System, false),
    UploadConfirmCleanup => (None, Z, System, false),
    ConfigGenesis => (None, Z, Owner, false),
    ConfigChange => (Some(StateOnly), P, Owner, false),
    StorageGenesis => (None, Z, Owner, false),
    CloudBeginManual => (Some(StateOnly), S, Owner, false),
    CloudBeginAutomatic => (Some(StateOnly), S, System, false),
    CloudProgress => (None, Z, System, false),
    CloudVerify => (Some(StateOnly), S, System, false),
    CloudAbortOwner => (Some(StateOnly), S, Owner, false),
    CloudAbortSystem => (Some(StateOnly), S, System, false),
    CloudCommit => (Some(StateOnly), S, OwnerOrSystem, false),
    CloudConfirmCleanup => (Some(StateOnly), S, System, false),
    CloudAuthorizationLost => (Some(StateOnly), S, System, false),
    CloudCopyExemptionExpiry => (Some(StateOnly), S, System, false),
    CloudObserveOwnershipTransfer => (None, Z, System, false),
    SystemDepartureAccountClosed => (Some(Invalidate), REMOVE, System, false),
    SystemDepartureBeforeDelete => (Some(Invalidate), REMOVE, System, false),
    SystemDeparturePairedRecover => (None, Z, System, false),
    SystemDeparturePairedTransfer => (None, Z, System, false),
    AuditPurge => (None, Z, System, false),
    ExternalDeviceFence => (Some(StateOnly), P, System, false),
    // Supporting aggregates are not independent authority/content events.
    InviteSlot => (None, Z, OwnerOrSystem, false),
    QuotaAccounting => (None, Z, System, false),
    AccessTicket => (None, Z, System, false),
    WorkerProgress => (None, Z, System, false),
    AccountAuthorityCut => (Some(StateOnly), S, System, false),
    ExternalDeviceRegistryChange => (Some(StateOnly), S, System, false),
    AccountAuthorityRestore => (None, Z, System, false),
    AccountRevocationDebt => (None, Z, System, false),
    NoChange => (None, Z, System, false),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Intent {
    operation: Operation,
    id: [u8; 16],
    actor: Actor,
}

// Typed projection of a root-authenticated historical row. This deliberately
// models only a bounded subset of the proposed canonical snapshot fields.
#[derive(Clone)]
struct DeviceFact<'a> {
    account: [u8; 16],
    key: &'a DevicePublicKeys,
    primary: bool,
}

// Independently authenticated historical transition facts, not proposed flags
// and not the receipt's untrusted issuance clock. Test-only authority model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExpiryOrigin {
    Creation,
    Join,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ExpiryTerm {
    origin: ExpiryOrigin,
    seconds: u64,
}
#[derive(Clone, Copy)]
struct ConfigEvidence {
    now: u64,
    created_at: u64,
    joined_at: Option<u64>,
    prior: Option<ExpiryTerm>,
    proposed: Option<ExpiryTerm>,
}
impl ConfigEvidence {
    fn deadline(self, term: Option<ExpiryTerm>) -> Result<Option<u64>, Error> {
        let Some(term) = term else {
            return Ok(None);
        };
        if term.seconds == 0 {
            return Err(Error::Malformed);
        }
        let base = match term.origin {
            ExpiryOrigin::Creation => Some(self.created_at),
            ExpiryOrigin::Join => self.joined_at,
        };
        match base {
            Some(b) => b
                .checked_add(term.seconds)
                .map(Some)
                .ok_or(Error::LimitExceeded),
            None => Ok(None),
        }
    }
    fn permits(self, before: &SnapshotV2<'_>, after: &SnapshotV2<'_>) -> bool {
        let effective = |term, extension: Option<u64>| {
            self.deadline(term).map(|deadline| extension.or(deadline))
        };
        self.created_at == before.expiry_created_at
            && self.prior == before.expiry_term
            && self.proposed == after.expiry_term
            && before.expiry_known()
            && after.expiry_known()
            && before.expiry_departure_deadline.is_none()
            && (before.expiry_extension_deadline.is_none() || self.prior == self.proposed)
            && self.joined_at == before.member.and(before.expiry_joined_at)
            && self.created_at <= self.now
            && self.joined_at.is_some() == before.member.is_some()
            && self
                .joined_at
                .is_none_or(|t| self.created_at <= t && t <= self.now)
            && effective(self.prior, before.expiry_extension_deadline) == Ok(before.policy_deadline)
            && effective(self.proposed, after.expiry_extension_deadline)
                == Ok(after.policy_deadline)
            && !before.expired
            && before.policy_deadline.is_none_or(|d| d > self.now)
            && after.policy_deadline.is_none_or(|d| d > self.now)
            && (self.joined_at.is_none()
                || self.proposed.is_none_or(|next| {
                    self.prior.map_or(next.origin == ExpiryOrigin::Join, |old| {
                        old.origin == next.origin
                    })
                }))
    }
}
#[derive(Clone, Copy)]
struct JoinEvidence {
    member: [u8; 16],
    created_at: u64,
    joined_at: u64,
    now: u64,
}
impl JoinEvidence {
    fn deadline(self, before: &SnapshotV2<'_>, member: [u8; 16]) -> Result<Option<u64>, Error> {
        if before.expiry_departure_deadline.is_some()
            || before.policy_deadline.is_some_and(|d| d <= self.now)
            || self.member != member
            || self.created_at != before.expiry_created_at
            || self.joined_at < self.created_at
            || self.joined_at > self.now
            || before
                .expiry_departed_at
                .is_some_and(|old| self.joined_at < old)
            || before
                .expiry_joined_at
                .is_some_and(|old| self.joined_at < old)
        {
            return Err(Error::ContextMismatch);
        }
        let deadline = match before.expiry_term {
            Some(ExpiryTerm {
                origin: ExpiryOrigin::Join,
                seconds,
            }) => {
                if before.member.is_some() || seconds == 0 {
                    return Err(Error::ContextMismatch);
                }
                let current = self
                    .joined_at
                    .checked_add(seconds)
                    .ok_or(Error::LimitExceeded)?;
                before.expiry_extension_deadline.or(Some(current))
            }
            _ => before.policy_deadline,
        };
        if deadline.is_some_and(|d| d <= self.now) {
            return Err(Error::Expired);
        }
        Ok(deadline)
    }
}
#[derive(Clone, Copy)]
struct TransferEvidence {
    former_owner: [u8; 16],
    source: [u8; 16],
    recipient: [u8; 16],
    destination: [u8; 16],
    verified_copy: bool,
    authorized_storage: bool,
    required_bytes: u64,
    verified_bytes: u64,
    observed_at: u64,
    valid_until: u64,
    now: u64,
    // None is explicit unlimited, not missing evidence (outer Option).
    deadline: Option<u64>,
    used_after: u64,
    limit: u64,
    owned_before: u32,
    max_owned: u32,
}
impl TransferEvidence {
    fn over_limit(self) -> bool {
        self.used_after > self.limit || self.owned_before >= self.max_owned
    }
    fn permits(self, prior: &SnapshotV2<'_>, recipient: [u8; 16]) -> bool {
        self.former_owner == prior.owner
            && self.source == prior.storage
            && self.recipient == recipient
            && self.destination != [0; 16]
            && self.verified_copy
            && self.authorized_storage
            && self.verified_bytes == self.required_bytes
            && self.used_after >= self.verified_bytes
            && self.observed_at <= self.now
            && self.now < self.valid_until
            && self
                .valid_until
                .checked_sub(self.observed_at)
                .is_some_and(|w| w <= 900)
            && prior.expiry_known()
            && self.deadline == prior.policy_deadline
            && self.deadline.is_none_or(|d| d > self.now)
    }
}
#[derive(Clone, Copy)]
enum TransitionEvidence {
    Configuration(ConfigEvidence),
    Transfer(TransferEvidence),
    Join(JoinEvidence),
    Departure { now: u64 },
}
impl TransitionEvidence {
    fn bind(self, w: &mut Writer) {
        match self {
            Self::Configuration(e) => {
                w.u8(1)
                    .u64(e.now)
                    .u64(e.created_at)
                    .u8(u8::from(e.joined_at.is_some()));
                if let Some(t) = e.joined_at {
                    w.u64(t);
                }
                for term in [e.prior, e.proposed] {
                    match term {
                        None => {
                            w.u8(0);
                        }
                        Some(t) => {
                            w.u8(match t.origin {
                                ExpiryOrigin::Creation => 1,
                                ExpiryOrigin::Join => 2,
                            })
                            .u64(t.seconds);
                        }
                    }
                }
            }
            Self::Join(e) => {
                w.u8(3)
                    .bytes(&e.member)
                    .u64(e.created_at)
                    .u64(e.joined_at)
                    .u64(e.now);
            }
            Self::Departure { now } => {
                w.u8(4).u64(now);
            }
            Self::Transfer(e) => {
                w.u8(2)
                    .bytes(&e.former_owner)
                    .bytes(&e.source)
                    .bytes(&e.recipient)
                    .bytes(&e.destination)
                    .u8(u8::from(e.verified_copy))
                    .u8(u8::from(e.authorized_storage))
                    .u64(e.required_bytes)
                    .u64(e.verified_bytes)
                    .u64(e.observed_at)
                    .u64(e.valid_until)
                    .u64(e.now)
                    .u8(u8::from(e.deadline.is_some()));
                if let Some(d) = e.deadline {
                    w.u64(d);
                }
                w.u64(e.used_after)
                    .u64(e.limit)
                    .u32(e.owned_before)
                    .u32(e.max_owned);
            }
        }
    }
}

// Independent authoritative flags, not interchangeable states.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone)]
struct SnapshotV2<'a> {
    fence: Fence,
    owner: [u8; 16],
    member: Option<[u8; 16]>,
    policy_deadline: Option<u64>,
    // Persist the configured term even before a FromJoin deadline exists.
    expiry_term: Option<ExpiryTerm>,
    expiry_created_at: u64,
    // Keep the historical join fact across departure, never manufacture a new origin.
    expiry_joined_at: Option<u64>,
    // Preserve history without treating a live departure as a running clock.
    expiry_ever_departed: bool,
    // Deadline already reached at departure; only explicit extension may clear it.
    expiry_departure_deadline: Option<u64>,
    // Last typed departure time prevents a rejoin from preceding that event.
    expiry_departed_at: Option<u64>,
    // ExtendSpace is an absolute override, not a mutation of configured duration.
    expiry_extension_deadline: Option<u64>,
    delete_mode: u8,
    phase: u8,
    security_lock: bool,
    cloud_lock: bool,
    expired: bool,
    over_limit: bool,
    cloud_phase: u8,
    account_cuts: BTreeSet<[u8; 16]>,
    device_fences: BTreeSet<([u8; 16], [u8; 16])>,
    config_root: Hash,
    member_add_allowed: bool,
    closure_delete: bool,
    storage: [u8; 16],
    item_root: Hash,
    devices: Vec<DeviceFact<'a>>,
    intent: Intent,
    evidence: Option<TransitionEvidence>,
}

impl SnapshotV2<'_> {
    fn expiry_known(&self) -> bool {
        self.expiry_consistent()
    }

    fn is_from_join(&self) -> bool {
        self.expiry_term
            .is_some_and(|term| term.origin == ExpiryOrigin::Join)
    }

    fn project_departure_expiry(&mut self, now: u64) -> bool {
        if !self.is_from_join() {
            return true;
        }
        if self.expiry_joined_at.is_none_or(|joined| joined > now) {
            return false;
        }
        self.expiry_departed_at = Some(now);
        if let Some(deadline) = self.policy_deadline {
            if self.expired || deadline <= now {
                self.expiry_departure_deadline = Some(deadline);
            } else if self.expiry_extension_deadline.is_none() {
                self.policy_deadline = None;
            }
        }
        true
    }

    fn expiry_consistent(&self) -> bool {
        if (self.member.is_some() || self.expiry_ever_departed) && self.expiry_joined_at.is_none()
            || (self.member.is_none()
                && self.expiry_joined_at.is_some()
                && !self.expiry_ever_departed)
            || self
                .expiry_joined_at
                .is_some_and(|j| j < self.expiry_created_at)
        {
            return false;
        }
        if self.expiry_departed_at.is_some_and(|departed| {
            !self.expiry_ever_departed
                || departed < self.expiry_created_at
                || self.expiry_joined_at.is_none_or(|joined| {
                    if self.member.is_some() {
                        joined < departed
                    } else {
                        joined > departed
                    }
                })
        }) {
            return false;
        }
        if let Some(latched) = self.expiry_departure_deadline
            && (!self.is_from_join()
                || self.member.is_some()
                || !self.expiry_ever_departed
                || self.expiry_extension_deadline.or_else(|| {
                    self.expiry_joined_at
                        .and_then(|j| j.checked_add(self.expiry_term.unwrap().seconds))
                }) != Some(latched))
        {
            return false;
        }
        let base = match self.expiry_term {
            None => None,
            Some(term) => {
                if term.seconds == 0 {
                    return false;
                }
                let origin = match term.origin {
                    ExpiryOrigin::Creation => Some(self.expiry_created_at),
                    ExpiryOrigin::Join => self.member.and(self.expiry_joined_at),
                };
                match origin {
                    Some(at) => match at.checked_add(term.seconds) {
                        Some(deadline) => Some(deadline),
                        None => return false,
                    },
                    None => None,
                }
            }
        };
        if let Some(extension) = self.expiry_extension_deadline
            && (self.expiry_term.is_none()
                || (!self.expiry_ever_departed && base.is_none_or(|d| extension <= d)))
        {
            return false;
        }
        self.policy_deadline
            == self
                .expiry_extension_deadline
                .or(self.expiry_departure_deadline)
                .or(base)
    }

    fn device(&self, account: [u8; 16], device: DeviceId) -> Option<&DeviceFact<'_>> {
        self.devices
            .iter()
            .find(|d| d.account == account && d.key.device() == device)
    }

    fn policy_hash(&self) -> Hash {
        let mut p = Writer::default();
        p.u64(self.fence.policy)
            .u8(u8::from(self.policy_deadline.is_some()));
        if let Some(deadline) = self.policy_deadline {
            p.u64(deadline);
        }
        match self.expiry_term {
            None => {
                p.u8(0);
            }
            Some(t) => {
                p.u8(match t.origin {
                    ExpiryOrigin::Creation => 1,
                    ExpiryOrigin::Join => 2,
                })
                .u64(t.seconds);
            }
        }
        p.u64(self.expiry_created_at);
        for time in [
            self.expiry_joined_at,
            self.expiry_extension_deadline,
            self.expiry_departure_deadline,
            self.expiry_departed_at,
        ] {
            p.u8(u8::from(time.is_some()));
            if let Some(time) = time {
                p.u64(time);
            }
        }
        p.u8(u8::from(self.expiry_ever_departed))
            .u8(self.delete_mode);
        hash(POLICY, &p.finish())
    }

    fn hashes(&self) -> Result<(Hash, Hash, Hash), Error> {
        if !self.fence.representable()
            || self.owner == [0; 16]
            || self.member.is_some_and(|m| m == [0; 16] || m == self.owner)
            || self.devices.len() > 20
            || self.delete_mode > 1
            || self.phase > 7
            || self.cloud_phase > 5
        {
            return Err(Error::Malformed);
        }
        let mut m = Writer::default();
        m.u64(self.fence.membership)
            .bytes(&self.owner)
            .u8(u8::from(self.member.is_some()));
        if let Some(member) = self.member {
            m.bytes(&member);
        }
        let policy = self.policy_hash();
        let member = hash(MEMBERSHIP, &m.finish());
        let mut devices: Vec<_> = self.devices.iter().collect();
        devices.sort_unstable_by_key(|d| *d.key.device().as_bytes());
        let mut seen = BTreeSet::new();
        let mut counts = BTreeMap::new();
        let mut primaries = BTreeSet::new();
        let mut s = Writer::default();
        for value in axes(self.fence) {
            s.u64(value);
        }
        s.bytes(&policy)
            .bytes(&member)
            .u8(self.phase)
            .u8(u8::from(self.security_lock))
            .u8(u8::from(self.cloud_lock))
            .u8(u8::from(self.expired))
            .u8(u8::from(self.over_limit))
            .u8(self.cloud_phase)
            .bytes(&self.config_root)
            .u8(u8::from(self.member_add_allowed))
            .u8(u8::from(self.closure_delete))
            .bytes(&self.storage)
            .bytes(&self.item_root)
            .u32(u32::try_from(devices.len()).map_err(|_| Error::LimitExceeded)?);
        for d in devices {
            let DeviceFact {
                account: _,
                key: _,
                primary: _,
            } = d;
            if (d.account != self.owner && Some(d.account) != self.member)
                || !seen.insert(*d.key.device().as_bytes())
                || (d.primary && !primaries.insert(d.account))
                || {
                    let n = counts.entry(d.account).or_insert(0u8);
                    *n += 1;
                    *n > 10
                }
            {
                return Err(Error::Malformed);
            }
            s.bytes(&d.account)
                .bytes(d.key.device().as_bytes())
                .bytes(&d.key.fingerprint())
                .u8(u8::from(d.primary));
        }
        s.u32(u32::try_from(self.account_cuts.len()).map_err(|_| Error::LimitExceeded)?);
        for account in &self.account_cuts {
            s.bytes(account);
        }
        s.u32(u32::try_from(self.device_fences.len()).map_err(|_| Error::LimitExceeded)?);
        for (account, device) in &self.device_fences {
            s.bytes(account).bytes(device);
        }
        if let Some(evidence) = self.evidence {
            evidence.bind(&mut s);
        } else {
            s.u8(0);
        }
        Ok((policy, member, hash(STATE, &s.finish())))
    }

    fn ordinary_unblocked(&self, account: [u8; 16], device: DeviceId) -> bool {
        matches!(self.phase, OPEN | WAITING)
            && self.expiry_known()
            && self.expiry_consistent()
            && !self.security_lock
            && !self.cloud_lock
            && !self.expired
            && self.expiry_departure_deadline.is_none()
            && !self.over_limit
            && self.cloud_phase == 0
            && !self.account_cuts.contains(&self.owner)
            && !self.account_cuts.contains(&account)
            && !self.device_fences.contains(&(account, *device.as_bytes()))
            && self.device(account, device).is_some_and(|d| d.primary)
    }
    fn can_write(&self, account: [u8; 16], device: DeviceId) -> bool {
        self.ordinary_unblocked(account, device)
            && (account == self.owner || self.member_add_allowed)
    }
}

fn axes(f: Fence) -> [u64; 6] {
    [
        f.epoch,
        f.policy,
        f.membership,
        f.manifest_version,
        f.state_version,
        f.upload_state_version,
    ]
}
fn delta_matches(old: Fence, new: Fence, rule: Rule) -> bool {
    axes(old)
        .iter()
        .zip(axes(new))
        .zip(rule.delta)
        .all(|((a, b), d)| a.checked_add(u64::from(d)) == Some(b))
}

fn actor_matches(intent: Intent, before: &SnapshotV2<'_>, rule: Rule) -> bool {
    if intent.id == [0; 16] {
        return false;
    }
    match intent.actor {
        Actor::System => matches!(rule.actor, ActorRule::System | ActorRule::OwnerOrSystem),
        Actor::Device { account, device } => {
            let Some(d) = before.device(account, device) else {
                return false;
            };
            let party = account == before.owner || Some(account) == before.member;
            let permitted = match rule.actor {
                ActorRule::System => false,
                ActorRule::Owner | ActorRule::OwnerOrSystem => account == before.owner,
                ActorRule::Party => party,
                ActorRule::Recipient | ActorRule::Member => Some(account) == before.member,
            };
            permitted
                && d.primary
                && !before.account_cuts.contains(&account)
                // Only the already-established closure recipient copy/commit survives an owner cut.
                && (!before.account_cuts.contains(&before.owner)
                    || (account != before.owner
                        && matches!((intent.operation, before.phase),
                            (Operation::BeginTransferCopy, CLOSURE)
                            | (Operation::CommitTransfer, CLOSURE_COPY))))
                && !before
                    .device_fences
                    .contains(&(account, *device.as_bytes()))
                && (!matches!(
                    intent.operation,
                    Operation::UploadCommit | Operation::ManifestReconcile
                ) || before.can_write(account, device))
                && (!matches!(
                    intent.operation,
                    Operation::ItemRequestDeletion
                        | Operation::ItemRestore
                        | Operation::ItemWithdrawOnLeave
                ) || before.ordinary_unblocked(account, device))
        }
    }
}

#[derive(Clone, Debug)]
struct ReceiptV2 {
    chain: ChainIdentity,
    sequence: u64,
    event: Event,
    intent: Intent,
    fence: Fence,
    owner: [u8; 16],
    hashes: (Hash, Hash, Hash),
    position: Option<ManifestPosition>,
    prior_commit: Hash,
    prior_receipt: Hash,
    observed_at: u64,
    kid: u32,
    sig: [u8; 64],
}

impl ReceiptV2 {
    fn content(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.bytes(&self.chain.deployment)
            .bytes(&self.chain.chain_account)
            .u8(ContainerKind::Space as u8)
            .bytes(self.chain.space.as_bytes())
            .u64(self.sequence)
            .u8(self.event as u8)
            .u8(self.intent.operation as u8);
        for v in axes(self.fence) {
            w.u64(v);
        }
        w.bytes(&self.owner)
            .bytes(&self.hashes.0)
            .bytes(&self.hashes.1)
            .bytes(&self.hashes.2)
            .bytes(&self.prior_commit)
            .u8(u8::from(self.position.is_some()));
        if let Some(p) = self.position {
            w.u64(p.sequence)
                .u64(p.manifest_version)
                .bytes(&p.head)
                .bytes(&p.entries)
                .bytes(&p.prior_head);
        }
        w.finish()
    }
    fn committed_hash(&self) -> Hash {
        hash(CONTENT, &self.content())
    }
    fn body(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.bytes(&self.content())
            .bytes(&self.prior_receipt)
            .bytes(&self.intent.id);
        match self.intent.actor {
            Actor::System => {
                w.u8(0);
            }
            Actor::Device { account, device } => {
                w.u8(1).bytes(&account).bytes(device.as_bytes());
            }
        }
        w.u64(self.observed_at).u32(self.kid);
        w.finish()
    }
    fn digest(&self) -> Hash {
        hash(RAW, &[self.body().as_slice(), &self.sig].concat())
    }
    fn sign(&mut self, key: &SigningKey) {
        self.sig = key.sign(&[SIGN, &self.body()].concat()).to_bytes();
    }
}

fn snapshot_matches(r: &ReceiptV2, s: &SnapshotV2<'_>) -> Result<(), Error> {
    if !s.expiry_consistent() {
        return Err(Error::ContextMismatch);
    }
    if r.fence != s.fence || r.owner != s.owner || r.hashes != s.hashes()? {
        return Err(Error::ContextMismatch);
    }
    if r.intent != s.intent || r.intent.id == [0; 16] {
        return Err(Error::UnauthorizedSigner);
    }
    Ok(())
}

fn raw_verify(keys: &KeyHistory, r: &ReceiptV2) -> Result<(), Error> {
    if keys.list_version < keys.minimum_list_version
        || r.sequence == 0
        || !r.fence.representable()
        || r.chain.deployment == [0; 16]
        || r.chain.chain_account == [0; 16]
        || r.owner == [0; 16]
        || r.intent.id == [0; 16]
    {
        return Err(Error::Malformed);
    }
    if r.intent.operation.rule().event != Some(r.event) {
        return Err(Error::ContextMismatch);
    }
    let root = matches!(r.event, Genesis | LegacyBootstrap);
    if root != (r.sequence == 1)
        || root != (r.prior_commit == [0; 32])
        || root != (r.prior_receipt == [0; 32])
        || (r.event == Genesis && r.position.is_some())
        || (matches!(r.event, ManifestEvent | LegacyBootstrap) && r.position.is_none())
    {
        return Err(Error::Malformed);
    }
    if let Some(p) = r.position
        && (p.sequence == 0
            || p.manifest_version == 0
            || p.manifest_version > r.fence.manifest_version
            || ((p.sequence == 1) != (p.prior_head == [0; 32]))
            || (r.event == ManifestEvent && p.manifest_version != r.fence.manifest_version)
            || (matches!(r.event, Invalidate | LegacyBootstrap)
                && p.manifest_version >= r.fence.manifest_version))
    {
        return Err(Error::Malformed);
    }
    let key = keys.keys.get(&r.kid).ok_or(Error::UnauthorizedSigner)?;
    if key
        .compromised_at_list
        .is_some_and(|v| v == 0 || v > keys.list_version)
    {
        return Err(Error::UnauthorizedSigner);
    }
    if !(key.first..=key.last).contains(&r.sequence) {
        return Err(Error::UnauthorizedSigner);
    }
    key.public
        .verify_strict(&[SIGN, &r.body()].concat(), &Signature::from_bytes(&r.sig))
        .map_err(|_| Error::Authentication)
}

// Propagate observation only backwards across the exact raw/content links.
// The timestamps are authenticated list versions stored independently.
fn provenance(
    keys: &KeyHistory,
    chain: ChainIdentity,
    proof: &[ReceiptV2],
) -> Result<(), AdvanceError> {
    if proof.is_empty() {
        return Err(Error::MissingLinks.into());
    }
    for r in proof {
        raw_verify(keys, r)?;
        if r.chain != chain {
            return Err(Error::ContextMismatch.into());
        }
    }
    for pair in proof.windows(2) {
        let (a, b) = (&pair[0], &pair[1]);
        if a.sequence.checked_add(1) != Some(b.sequence) {
            return Err(Error::MissingLinks.into());
        }
        if b.prior_commit != a.committed_hash() {
            return Err(Error::Forked.into());
        }
        if b.prior_receipt != a.digest() {
            return Err(AdvanceError::IssuanceMismatch);
        }
    }
    let mut observed: Option<u64> = None;
    for r in proof.iter().rev() {
        if let Some(v) = keys.previously_observed.get(&r.digest()).copied() {
            if v == 0 || v > keys.list_version {
                return Err(Error::UnauthorizedSigner.into());
            }
            observed = Some(observed.map_or(v, |old| old.min(v)));
        }
        let key = &keys.keys[&r.kid];
        if let Some(cut) = key.compromised_at_list
            && observed.is_none_or(|v| v >= cut)
        {
            return Err(Error::UnauthorizedSigner.into());
        }
    }
    Ok(())
}

fn classify_pair(
    keys: &KeyHistory,
    scope: ChainIdentity,
    a: &ReceiptV2,
    b: &ReceiptV2,
) -> ForkVerdict {
    if a.chain != scope
        || b.chain != scope
        || provenance(keys, scope, std::slice::from_ref(a)).is_err()
        || provenance(keys, scope, std::slice::from_ref(b)).is_err()
    {
        return ForkVerdict::Invalid;
    }
    if a.sequence != b.sequence {
        return ForkVerdict::NotFork;
    }
    if a.content() != b.content() {
        return ForkVerdict::Fork;
    }
    if a.digest() != b.digest() {
        return ForkVerdict::IssuanceMismatch;
    }
    ForkVerdict::NotFork
}

// Lifecycle projection: separate copying origins are essential: cancellation
// cannot turn an account-closure copy into an open Space.
const OPEN: u8 = 0;
const WAITING: u8 = 1;
const COPYING: u8 = 2;
const CLOSURE: u8 = 3;
const CLOSURE_COPY: u8 = 4;
const RECOVERY: u8 = 5;
const PENDING_DELETE: u8 = 6;
const DELETED: u8 = 7;

fn devices(s: &SnapshotV2<'_>) -> BTreeSet<([u8; 16], [u8; 16], Hash, bool)> {
    s.devices
        .iter()
        .map(|d| {
            (
                d.account,
                *d.key.device().as_bytes(),
                d.key.fingerprint(),
                d.primary,
            )
        })
        .collect()
}

// Exhaustive named destructure, deliberately no rest pattern. Every new
// snapshot field must enter this comparison (also used by legacy bootstrap).
fn same_payload(a: &SnapshotV2<'_>, b: &SnapshotV2<'_>) -> bool {
    let SnapshotV2 {
        fence: _,
        owner,
        member,
        policy_deadline,
        expiry_term,
        expiry_created_at,
        expiry_joined_at,
        expiry_ever_departed,
        expiry_departure_deadline,
        expiry_departed_at,
        expiry_extension_deadline,
        delete_mode,
        phase,
        security_lock,
        cloud_lock,
        expired,
        over_limit,
        cloud_phase,
        account_cuts,
        device_fences,
        config_root,
        member_add_allowed,
        closure_delete,
        storage,
        item_root,
        devices: _,
        intent: _,
        evidence: _, // per-transition witness is not durable payload
    } = a;
    *owner == b.owner
        && *member == b.member
        && *policy_deadline == b.policy_deadline
        && *expiry_term == b.expiry_term
        && *expiry_created_at == b.expiry_created_at
        && *expiry_joined_at == b.expiry_joined_at
        && *expiry_ever_departed == b.expiry_ever_departed
        && *expiry_departure_deadline == b.expiry_departure_deadline
        && *expiry_departed_at == b.expiry_departed_at
        && *expiry_extension_deadline == b.expiry_extension_deadline
        && *delete_mode == b.delete_mode
        && *phase == b.phase
        && *security_lock == b.security_lock
        && *cloud_lock == b.cloud_lock
        && *expired == b.expired
        && *over_limit == b.over_limit
        && *cloud_phase == b.cloud_phase
        && *config_root == b.config_root
        && *member_add_allowed == b.member_add_allowed
        && *closure_delete == b.closure_delete
        && *account_cuts == b.account_cuts
        && *device_fences == b.device_fences
        && *storage == b.storage
        && *item_root == b.item_root
        && devices(a) == devices(b)
}

fn phase_edge(op: Operation, from: u8, to: u8) -> bool {
    use Operation::*;
    match op {
        RequestDelete => {
            matches!(from, OPEN | WAITING | COPYING) && matches!(to, RECOVERY | PENDING_DELETE)
        }
        RecoverKeep | RecoverRemove => (from, to) == (RECOVERY, OPEN),
        RequestTransfer => (from, to) == (OPEN, WAITING),
        CancelWaitingTransfer => (from, to) == (WAITING, OPEN),
        CancelCopyingTransfer => (from, to) == (COPYING, OPEN),
        BeginTransferCopy => matches!((from, to), (WAITING, COPYING) | (CLOSURE, CLOSURE_COPY)),
        CommitTransfer => matches!(from, COPYING | CLOSURE_COPY) && to == OPEN,
        BeginAccountClosureTransfer => (from, to) == (OPEN, CLOSURE),
        CloseAccountDeleteSpace => {
            matches!(from, OPEN | WAITING | COPYING | RECOVERY | PENDING_DELETE)
                && to == PENDING_DELETE
        }
        ObserveSpaceExpiry => {
            matches!(from, OPEN | WAITING | COPYING)
                && (from == to || matches!(to, RECOVERY | PENDING_DELETE))
        }
        ObserveTimePhaseChange => {
            matches!(from, RECOVERY | CLOSURE | CLOSURE_COPY) && to == PENDING_DELETE
        }
        ConfirmProviderDeletionComplete => (from, to) == (PENDING_DELETE, DELETED),
        MemberDeparted | SystemDepartureAccountClosed | SystemDepartureBeforeDelete => match from {
            WAITING | COPYING => to == OPEN,
            DELETED => false,
            _ => from == to,
        },
        ExtendSpace => matches!(from, OPEN | WAITING | COPYING) && from == to,
        MemberJoined | CloudBeginManual | CloudBeginAutomatic | CloudCommit => {
            from == OPEN && to == OPEN
        }
        SetSecurityLock | ClearSecurityLock | SetCloudLock | ClearCloudLock | ResolveOverLimit => {
            !matches!(from, PENDING_DELETE | DELETED) && from == to
        }
        ChangeDeleteMode | ConfigChange | UploadCommit | ManifestReconcile
        | ItemRequestDeletion | ItemWithdrawOnLeave | ItemRestore => {
            matches!(from, OPEN | WAITING) && from == to
        }
        CloudVerify
        | CloudAbortOwner
        | CloudAbortSystem
        | CloudConfirmCleanup
        | CloudAuthorizationLost
        | CloudCopyExemptionExpiry
        | ExternalDeviceFence
        | AccountAuthorityCut
        | ExternalDeviceRegistryChange => from == to,
        Create
        | UpgradeLegacy
        | ObserveTimeProgress
        | ConfirmProviderDeletionProgress
        | ConfirmSourceDeletion
        | ItemObserveTime
        | ItemConfirmProviderDeletion
        | UploadReserve
        | UploadCancel
        | UploadAbort
        | UploadObserveTime
        | UploadConfirmCleanup
        | ConfigGenesis
        | StorageGenesis
        | CloudProgress
        | CloudObserveOwnershipTransfer
        | SystemDeparturePairedRecover
        | SystemDeparturePairedTransfer
        | AuditPurge
        | InviteSlot
        | QuotaAccounting
        | AccessTicket
        | WorkerProgress
        | AccountAuthorityRestore
        | AccountRevocationDebt
        | NoChange => false,
    }
}

// For each event the expected state starts as the prior state. Copy only the
// explicitly authorized projection; every other field must hold. A missing
// canonical component cannot justify a receipt from a version bump alone.
#[allow(clippy::too_many_lines)]
fn payload_transition(before: &SnapshotV2<'_>, after: &SnapshotV2<'_>, op: Operation) -> bool {
    use Operation::*;
    if !phase_edge(op, before.phase, after.phase)
        || !before.expiry_consistent()
        || !after.expiry_consistent()
    {
        return false;
    }
    let mut expected = before.clone();
    if after.evidence.is_some()
        && !matches!(
            op,
            ConfigChange
                | CommitTransfer
                | MemberJoined
                | MemberDeparted
                | SystemDepartureAccountClosed
                | SystemDepartureBeforeDelete
                | RecoverRemove
        )
    {
        return false;
    }
    expected.phase = after.phase;
    let mut effect = true;
    match op {
        UploadCommit | ManifestReconcile => {
            expected.item_root = after.item_root;
            // Manifest position itself is the mandatory change, checked below.
        }
        RequestDelete
        | RequestTransfer
        | CancelWaitingTransfer
        | CancelCopyingTransfer
        | BeginTransferCopy
        | ObserveTimePhaseChange => {
            if matches!(op, RequestTransfer | BeginTransferCopy) && before.member.is_none() {
                return false;
            }
            if op == BeginTransferCopy
                && (before.security_lock
                    || before.cloud_lock
                    || (before.phase == WAITING && before.expired))
            {
                return false;
            }
            if op == RequestTransfer
                && (before.security_lock || before.cloud_lock || before.over_limit)
            {
                return false;
            }
            if op == RequestDelete
                && after.phase
                    != if before.delete_mode == 0 {
                        RECOVERY
                    } else {
                        PENDING_DELETE
                    }
            {
                return false;
            }
        }
        BeginAccountClosureTransfer => {
            if before.member.is_none() {
                return false;
            }
            expected.account_cuts.insert(before.owner);
        }
        CloseAccountDeleteSpace => {
            if before.closure_delete {
                return false;
            }
            expected.closure_delete = true;
            expected.account_cuts.insert(before.owner);
        }
        RecoverKeep => {}
        RecoverRemove
        | MemberDeparted
        | SystemDepartureAccountClosed
        | SystemDepartureBeforeDelete => {
            let Some(member) = before.member else {
                return false;
            };
            expected.member = None;
            expected.expiry_ever_departed = true;
            if before.is_from_join() {
                let Some(TransitionEvidence::Departure { now }) = after.evidence else {
                    return false;
                };
                if !expected.project_departure_expiry(now) {
                    return false;
                }
            } else if after.evidence.is_some() {
                return false;
            }
            expected.devices.retain(|d| d.account != member);
        }
        CommitTransfer => {
            let Some(new_owner) = before.member else {
                return false;
            };
            expected.owner = new_owner;
            expected.member = None;
            expected.expiry_ever_departed = true;
            expected.devices.retain(|d| d.account == new_owner);
            let Some(TransitionEvidence::Transfer(e)) = after.evidence else {
                return false;
            };
            if !e.permits(before, new_owner) {
                return false;
            }
            expected.storage = e.destination;
            if !expected.project_departure_expiry(e.now) {
                return false;
            }
            expected.cloud_lock = false;
            expected.expired = false;
            expected.over_limit = e.over_limit();
            // Authority tombstones stay even if their account/device leaves.
            if before.storage == after.storage
                || before.security_lock
                || (before.phase == COPYING && before.expired)
                || before.cloud_phase != 0
            {
                return false;
            }
        }
        ObserveSpaceExpiry => {
            if !before.expiry_known() || before.policy_deadline.is_none() {
                return false;
            }
            if before.phase != after.phase
                && after.phase
                    != if before.delete_mode == 0 {
                        RECOVERY
                    } else {
                        PENDING_DELETE
                    }
            {
                return false;
            }
            if before.phase == after.phase && before.expired {
                return false;
            }
            // Recovery changes phase, not the independently expired deadline.
            expected.expired = true;
        }
        ExtendSpace => {
            if !before.expired
                || !before.expiry_known()
                || before.policy_deadline.is_none()
                || after.policy_deadline <= before.policy_deadline
            {
                return false;
            }
            expected.policy_deadline = after.policy_deadline;
            expected.expiry_extension_deadline = after.policy_deadline;
            expected.expiry_departure_deadline = None;
            expected.expired = false;
        }
        ResolveOverLimit => {
            if !before.over_limit {
                return false;
            }
            expected.over_limit = false;
        }
        SetSecurityLock => {
            if before.security_lock {
                return false;
            }
            expected.security_lock = true;
        }
        ClearSecurityLock => {
            if !before.security_lock {
                return false;
            }
            expected.security_lock = false;
        }
        SetCloudLock => {
            if before.cloud_lock {
                return false;
            }
            expected.cloud_lock = true;
        }
        ClearCloudLock => {
            if !before.cloud_lock {
                return false;
            }
            expected.cloud_lock = false;
        }
        MemberJoined => {
            let Some(member) = after.member else {
                return false;
            };
            if before.member.is_some()
                || !before.member_add_allowed
                || before.cloud_phase != 0
                || before.account_cuts.contains(&before.owner)
                || before.account_cuts.contains(&member)
                || before.security_lock
                || before.cloud_lock
                || before.expired
                || before.over_limit
            {
                return false;
            }
            let Some(TransitionEvidence::Join(e)) = after.evidence else {
                return false;
            };
            let Ok(deadline) = e.deadline(before, member) else {
                return false;
            };
            expected.policy_deadline = deadline;
            expected.expiry_joined_at = Some(e.joined_at);
            expected.member = Some(member);
            expected.devices.extend(
                after
                    .devices
                    .iter()
                    .filter(|d| d.account == member)
                    .cloned(),
            );
        }
        ChangeDeleteMode => {
            expected.delete_mode = after.delete_mode;
            effect = before.delete_mode != after.delete_mode;
        }
        ConfirmProviderDeletionComplete => {
            expected.security_lock = false;
            expected.cloud_lock = false;
            expected.expired = false;
            expected.over_limit = false;
        }
        ItemRequestDeletion | ItemWithdrawOnLeave | ItemRestore => {
            expected.item_root = after.item_root;
            effect = before.item_root != after.item_root;
        }
        ConfigChange => {
            let Some(TransitionEvidence::Configuration(e)) = after.evidence else {
                return false;
            };
            if !e.permits(before, after) {
                return false;
            }
            expected.config_root = after.config_root;
            expected.expiry_term = e.proposed;
            expected.policy_deadline = after.policy_deadline;
            expected.member_add_allowed = after.member_add_allowed;
            effect = before.config_root != after.config_root
                || before.expiry_term != after.expiry_term
                || before.policy_deadline != after.policy_deadline
                || before.member_add_allowed != after.member_add_allowed;
        }
        CloudBeginManual | CloudBeginAutomatic => {
            if before.cloud_phase != 0
                || before.security_lock
                || before.over_limit
                || before.expired
            {
                return false;
            }
            expected.cloud_phase = 1;
        }
        CloudVerify => {
            if before.cloud_phase != 1 {
                return false;
            }
            expected.cloud_phase = 2;
        }
        CloudAbortOwner | CloudAbortSystem => {
            if !matches!(before.cloud_phase, 1 | 2) {
                return false;
            }
            expected.cloud_phase = 4;
        }
        CloudAuthorizationLost => {
            if !matches!(before.cloud_phase, 1 | 2) {
                return false;
            }
            expected.cloud_phase = 3;
        }
        CloudCopyExemptionExpiry => {
            if !matches!(before.cloud_phase, 1 | 2) {
                return false;
            }
            expected.cloud_phase = 3;
        }
        CloudCommit => {
            if before.cloud_phase != 2
                || before.storage == after.storage
                || before.security_lock
                || before.over_limit
                || before.expired
            {
                return false;
            }
            expected.cloud_phase = 5;
            expected.storage = after.storage;
        }
        CloudConfirmCleanup => {
            if !matches!(before.cloud_phase, 3..=5) {
                return false;
            }
            expected.cloud_phase = 0;
        }
        AccountAuthorityCut => {
            if !before.account_cuts.is_subset(&after.account_cuts)
                || after.account_cuts.len() != before.account_cuts.len() + 1
                || !after
                    .account_cuts
                    .difference(&before.account_cuts)
                    .all(|a| *a == before.owner || Some(*a) == before.member)
            {
                return false;
            }
            expected.account_cuts = after.account_cuts.clone();
        }
        ExternalDeviceFence => {
            if !before.device_fences.is_subset(&after.device_fences)
                || after.device_fences.len() != before.device_fences.len() + 1
                || !after
                    .device_fences
                    .difference(&before.device_fences)
                    .all(|(a, d)| {
                        before
                            .devices
                            .iter()
                            .any(|row| row.account == *a && row.key.device().as_bytes() == d)
                    })
            {
                return false;
            }
            expected.device_fences = after.device_fences.clone();
        }
        ExternalDeviceRegistryChange => {
            // Narrow cut-only projection: exactly one existing primary is demoted.
            // Promotion, addition, removal, account/key mutation need their own authority event.
            let mut changed = 0;
            for d in &mut expected.devices {
                if d.primary
                    && after
                        .device(d.account, d.key.device())
                        .is_some_and(|a| !a.primary)
                {
                    d.primary = false;
                    expected
                        .device_fences
                        .insert((d.account, *d.key.device().as_bytes()));
                    changed += 1;
                }
            }
            effect = changed == 1;
        }
        Create
        | UpgradeLegacy
        | ObserveTimeProgress
        | ConfirmProviderDeletionProgress
        | ConfirmSourceDeletion
        | ItemObserveTime
        | ItemConfirmProviderDeletion
        | UploadReserve
        | UploadCancel
        | UploadAbort
        | UploadObserveTime
        | UploadConfirmCleanup
        | ConfigGenesis
        | StorageGenesis
        | CloudProgress
        | CloudObserveOwnershipTransfer
        | SystemDeparturePairedRecover
        | SystemDeparturePairedTransfer
        | AuditPurge
        | InviteSlot
        | QuotaAccounting
        | AccessTicket
        | WorkerProgress
        | AccountAuthorityRestore
        | AccountRevocationDebt
        | NoChange => return false,
    }
    effect
        && same_payload(&expected, after)
        && (matches!(op, UploadCommit | ManifestReconcile) || !same_payload(before, after))
}

fn check_transition(
    before: &SnapshotV2<'_>,
    after: &SnapshotV2<'_>,
    prior: &ReceiptV2,
    r: &ReceiptV2,
) -> Result<(), Error> {
    let rule = r.intent.operation.rule();
    if rule.event != Some(r.event)
        || !delta_matches(before.fence, after.fence, rule)
        || !actor_matches(r.intent, before, rule)
        || !payload_transition(before, after, r.intent.operation)
        || (rule.delta[1] == 0 && prior.hashes.0 != r.hashes.0)
        || (rule.delta[2] == 0 && prior.hashes.1 != r.hashes.1)
        || prior.hashes.2 == r.hashes.2
        || (rule.owner_change
            && (r.event != Invalidate || after.fence.epoch != before.fence.epoch + 1))
        || (r.event != ManifestEvent && r.position != prior.position)
        || (r.event == ManifestEvent && r.position == prior.position)
    {
        return Err(Error::ContextMismatch);
    }
    Ok(())
}

enum Bootstrap<'a> {
    Fresh,
    // Independently confirmed pre-receipt Space head; no reset of ordinal.
    Legacy(Box<LegacyProof<'a>>),
    LegacyUnanchored,
}
struct LegacyProof<'a> {
    snapshot: SnapshotV2<'a>,
    position: ManifestPosition,
    anchor: Anchor,
}

struct Step<'a> {
    receipt: &'a ReceiptV2,
    manifest: Option<&'a [u8]>,
}

fn check_bootstrap(
    bootstrap: &Bootstrap<'_>,
    snap: &SnapshotV2<'_>,
    r: &ReceiptV2,
) -> Result<Option<Anchor>, Error> {
    if r.sequence != 1
        || r.prior_commit != [0; 32]
        || r.prior_receipt != [0; 32]
        || snap.evidence.is_some()
        || !snap.expiry_consistent()
    {
        return Err(Error::ContextMismatch);
    }
    match bootstrap {
        Bootstrap::Fresh => {
            if r.event != Genesis
                || r.intent.operation != Operation::Create
                || axes(r.fence) != [1; 6]
                || r.position.is_some()
                || snap.member.is_some()
                || snap.expiry_joined_at.is_some()
                || snap.expiry_ever_departed
                || snap.expiry_departure_deadline.is_some()
                || snap.expiry_departed_at.is_some()
                || snap.expiry_extension_deadline.is_some()
                || snap.phase != OPEN
                || snap.cloud_phase != 0
                || snap.security_lock
                || snap.cloud_lock
                || snap.expired
                || snap.over_limit
                || snap.closure_delete
                || !snap.account_cuts.is_empty()
                || !snap.device_fences.is_empty()
                || r.owner != r.chain.chain_account
                || !actor_matches(r.intent, snap, r.intent.operation.rule())
            {
                return Err(Error::ContextMismatch);
            }
            Ok(None)
        }
        Bootstrap::LegacyUnanchored => Err(Error::ContextMismatch),
        Bootstrap::Legacy(proof) => {
            let LegacyProof {
                snapshot,
                position,
                anchor,
            } = proof.as_ref();
            if r.event != LegacyBootstrap
                || r.intent.operation != Operation::UpgradeLegacy
                || !actor_matches(r.intent, snapshot, r.intent.operation.rule())
                || !delta_matches(snapshot.fence, snap.fence, r.intent.operation.rule())
                || !same_payload(snapshot, snap)
                || r.position != Some(*position)
                || position.sequence != anchor.sequence()
                || position.head != anchor.head_hash()
                || anchor.scope().id() != r.chain.space
                || anchor.scope().epoch() != snapshot.fence.epoch
                || position.manifest_version != snapshot.fence.manifest_version
                || snapshot.hashes()?.0 != snap.hashes()?.0
                || snapshot.hashes()?.1 != snap.hashes()?.1
            {
                return Err(Error::ContextMismatch);
            }
            Ok(Some(*anchor))
        }
    }
}

// Model of atomic one-time registration by the actual Space row. No receipt
// minted for an arbitrary candidate; no second genesis even with a new ID.
#[derive(Default)]
struct BootstrapRegistry(
    Vec<(ChainIdentity, Hash)>,
    std::sync::Mutex<BTreeSet<[u8; 16]>>,
);
impl BootstrapRegistry {
    fn register(
        &mut self,
        bootstrap: &Bootstrap<'_>,
        snap: &SnapshotV2<'_>,
        keys: &KeyHistory,
        expected: ChainIdentity,
        r: &ReceiptV2,
    ) -> Result<bool, Error> {
        if r.chain != expected {
            return Err(Error::ContextMismatch);
        }
        raw_verify(keys, r)?;
        provenance(keys, r.chain, std::slice::from_ref(r))
            .map_err(|_| Error::UnauthorizedSigner)?;
        snapshot_matches(r, snap)?;
        check_bootstrap(bootstrap, snap, r)?;
        if let Some((_, existing)) = self.0.iter().find(|(scope, _)| {
            scope.deployment == r.chain.deployment && scope.space == r.chain.space
        }) {
            return if *existing == r.digest() {
                Ok(false)
            } else {
                Err(Error::ContextMismatch)
            };
        }
        self.0.push((r.chain, r.digest()));
        Ok(true)
    }
    fn contains(&self, r: &ReceiptV2) -> bool {
        self.0.contains(&(r.chain, r.digest()))
    }
    // Shared authority ledger, not per-client trust marker.
    fn consume_resolution(&self, request: [u8; 16]) -> bool {
        self.1.lock().is_ok_and(|mut used| used.insert(request))
    }
}

// A checkpoint is independently signed; this is not a receipt-signing-key
// assertion or a production trust bootstrap implementation.
fn peer_sign(key: &SigningKey, r: &ReceiptV2) -> Signature {
    key.sign(&[CHECKPOINT, r.digest().as_slice()].concat())
}

mod closed {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    pub(super) struct VerifierV2<'a> {
        pub(super) chain: ChainIdentity,
        pub(super) keys: &'a KeyHistory,
        pub(super) peer: VerifyingKey,
        pub(super) history: &'a BTreeMap<u64, SnapshotV2<'a>>,
        pub(super) bootstrap: &'a Bootstrap<'a>,
        pub(super) registry: &'a BootstrapRegistry,
    }

    struct Checked {
        proof: Vec<ReceiptV2>,
        anchor: Option<Anchor>,
        manifest_owner: Option<[u8; 16]>,
        manifest_membership: Option<u64>,
    }
    impl Checked {
        fn latest(&self) -> &ReceiptV2 {
            self.proof.last().expect("validated nonempty")
        }
    }

    pub(super) struct LocalTrust {
        id: u64,
        // Model persisted independent marker. There is no public reset or
        // transition from read-only reconciliation straight to write.
        status: LocalStatus,
    }
    #[derive(Default)]
    enum LocalStatus {
        #[default]
        Empty,
        Anchored(Hash),
        Hold {
            old: Hash,
            selected: Hash,
        },
        ReconciledReadOnly,
    }
    impl Default for LocalTrust {
        fn default() -> Self {
            Self {
                id: TX_ID
                    .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
                    .expect("local marker id"),
                status: LocalStatus::Empty,
            }
        }
    }
    impl LocalTrust {
        fn permits_digest(&self, digest: Hash) -> bool {
            matches!(self.status,LocalStatus::Anchored(h) if h==digest)
        }
        fn permits(&self, r: &ReceiptV2) -> bool {
            self.permits_digest(r.digest())
        }
    }

    pub(super) struct VerifiedContext(Checked);
    impl VerifiedContext {
        pub(super) fn latest(&self) -> &ReceiptV2 {
            self.0.latest()
        }
        pub(super) fn anchor(&self) -> Option<Anchor> {
            self.0.anchor
        }
    }

    // Issuance reconciliation is explicitly a read-only outcome. No conversion
    // to VerifiedContext or WriteBase. Production policy is not approved.
    pub(super) struct ReconciliationHold<'a> {
        old: &'a VerifiedContext,
        selected: ReceiptV2,
    }
    pub(super) struct ReconciledReadOnly(Checked);
    impl ReconciledReadOnly {
        pub(super) fn latest(&self) -> &ReceiptV2 {
            self.0.latest()
        }
    }
    // Independently checked actor and fresh reauthentication for policy option A.
    pub(super) struct Reauth {
        account: [u8; 16],
        device: DeviceId,
        request: [u8; 16],
        old: Hash,
        selected: Hash,
    }
    pub(super) struct ResolutionAuthority {
        // Explicit simulation of the trusted transaction's reauth validation.
        account: [u8; 16],
        device: DeviceId,
        request: [u8; 16],
        old: Hash,
        selected: Hash,
    }
    impl ResolutionAuthority {
        #[allow(clippy::needless_pass_by_value)] // consume one verified reauth assertion
        pub(super) fn from_fixture_checked_reauth(reauth: Reauth) -> Self {
            Self {
                account: reauth.account,
                device: reauth.device,
                request: reauth.request,
                old: reauth.old,
                selected: reauth.selected,
            }
        }
    }
    impl Reauth {
        pub(super) fn fixture(
            account: [u8; 16],
            device: DeviceId,
            request: [u8; 16],
            old: &ReceiptV2,
            selected: &ReceiptV2,
        ) -> Self {
            Self {
                account,
                device,
                request,
                old: old.digest(),
                selected: selected.digest(),
            }
        }
    }
    fn resolution_message(
        old: &ReceiptV2,
        selected: &ReceiptV2,
        auth: &ResolutionAuthority,
    ) -> Vec<u8> {
        let mut w = Writer::default();
        w.bytes(RECONCILE)
            .bytes(&old.digest())
            .bytes(&selected.digest())
            .bytes(&old.committed_hash())
            .bytes(&auth.account)
            .bytes(auth.device.as_bytes())
            .bytes(&auth.request);
        w.finish()
    }
    pub(super) fn fixture_approve(
        peer: &SigningKey,
        old: &ReceiptV2,
        selected: &ReceiptV2,
        auth: &ResolutionAuthority,
    ) -> Signature {
        peer.sign(&resolution_message(old, selected, auth))
    }

    impl VerifierV2<'_> {
        fn check(&self, steps: &[Step<'_>]) -> Result<Checked, AdvanceError> {
            let first = steps.first().ok_or(Error::MissingLinks)?;
            let proof: Vec<_> = steps.iter().map(|step| step.receipt.clone()).collect();
            provenance(self.keys, self.chain, &proof)?;
            if !self.registry.contains(first.receipt) {
                return Err(Error::ContextMismatch.into());
            }
            let mut operations = BTreeSet::new();
            let snap = self.history.get(&1).ok_or(Error::ContextMismatch)?;
            snapshot_matches(first.receipt, snap)?;
            if first.manifest.is_some() {
                return Err(Error::ContextMismatch.into());
            }
            let mut anchor = check_bootstrap(self.bootstrap, snap, first.receipt)?;
            let mut manifest_owner = None;
            let mut manifest_membership = None;
            operations.insert(first.receipt.intent.id);
            for pair in steps.windows(2) {
                let prior = pair[0].receipt;
                let step = &pair[1];
                let r = step.receipt;
                let before = self
                    .history
                    .get(&prior.sequence)
                    .ok_or(Error::ContextMismatch)?;
                let after = self
                    .history
                    .get(&r.sequence)
                    .ok_or(Error::ContextMismatch)?;
                snapshot_matches(r, after)?;
                if !operations.insert(r.intent.id) {
                    return Err(Error::ContextMismatch.into());
                }
                // Genesis/upgrade are accepted only as step 1 by the registry.
                if matches!(r.event, Genesis | LegacyBootstrap) {
                    return Err(Error::ContextMismatch.into());
                }
                check_transition(before, after, prior, r)?;
                if r.event == ManifestEvent {
                    let Actor::Device { account, device } = r.intent.actor else {
                        return Err(Error::UnauthorizedSigner.into());
                    };
                    let signer = after
                        .device(account, device)
                        .ok_or(Error::UnauthorizedSigner)?;
                    if !after.can_write(account, device)
                        || (account != after.owner
                            && manifest_membership != Some(after.fence.membership))
                    {
                        return Err(Error::UnauthorizedSigner.into());
                    }
                    let raw = step.manifest.ok_or(Error::MissingLinks)?;
                    let scope = Scope::new(ContainerKind::Space, self.chain.space, r.fence.epoch)?;
                    let (manifest, new_anchor, _) =
                        super::Manifest::open(raw, &scope, anchor.as_ref(), &[], |h| {
                            (h.scope == scope
                                && h.policy_version == r.fence.policy
                                && h.membership_version == r.fence.membership
                                && h.signer == device)
                                .then_some(signer.key)
                        })?;
                    let wanted = match anchor {
                        Some(old) => old.sequence().checked_add(1).ok_or(Error::LimitExceeded)?,
                        None => 1,
                    };
                    if new_anchor.sequence() != wanted
                        || r.position
                            != Some(ManifestPosition::from_signed(
                                &manifest.signed,
                                r.fence.manifest_version,
                            ))
                    {
                        return Err(Error::ContextMismatch.into());
                    }
                    anchor = Some(new_anchor);
                    manifest_owner = Some(r.owner);
                    manifest_membership = Some(r.fence.membership);
                } else if step.manifest.is_some() {
                    return Err(Error::ContextMismatch.into());
                }
            }
            Ok(Checked {
                proof,
                anchor,
                manifest_owner,
                manifest_membership,
            })
        }

        pub(super) fn checkpoint(
            &self,
            local: &mut LocalTrust,
            steps: &[Step<'_>],
            witness: &Signature,
        ) -> Result<VerifiedContext, AdvanceError> {
            if !matches!(local.status, LocalStatus::Empty) {
                return Err(Error::RolledBack.into());
            }
            let checked = self.check(steps)?;
            self.peer
                .verify_strict(
                    &[CHECKPOINT, checked.latest().digest().as_slice()].concat(),
                    witness,
                )
                .map_err(|_| Error::Authentication)?;
            local.status = LocalStatus::Anchored(checked.latest().digest());
            Ok(VerifiedContext(checked))
        }

        pub(super) fn advance(
            &self,
            local: &mut LocalTrust,
            old: &VerifiedContext,
            steps: &[Step<'_>],
        ) -> Result<VerifiedContext, AdvanceError> {
            if !local.permits(old.latest()) {
                return Err(Error::RolledBack.into());
            }
            // Match exact prefix, never silently switch issuance variant.
            let checked = self.check(steps)?;
            if checked.proof.len() < old.0.proof.len() {
                return Err(Error::RolledBack.into());
            }
            let aligned = &checked.proof[..old.0.proof.len()];
            if old
                .0
                .proof
                .iter()
                .zip(aligned)
                .any(|(a, b)| a.committed_hash() != b.committed_hash())
            {
                return Err(Error::Forked.into());
            }
            if old
                .0
                .proof
                .iter()
                .zip(aligned)
                .any(|(a, b)| a.digest() != b.digest())
            {
                // Only a fully verified alternate chain with identical committed
                // content pins a hold. Malformed network input cannot do so.
                local.status = LocalStatus::Hold {
                    old: old.latest().digest(),
                    selected: aligned.last().expect("nonempty").digest(),
                };
                return Err(AdvanceError::IssuanceMismatch);
            }
            local.status = LocalStatus::Anchored(checked.latest().digest());
            Ok(VerifiedContext(checked))
        }

        pub(super) fn begin_reconciliation<'a>(
            &self,
            local: &mut LocalTrust,
            old: &'a VerifiedContext,
            selected: &ReceiptV2,
        ) -> Result<ReconciliationHold<'a>, Error> {
            let retry = matches!(local.status,LocalStatus::Hold{old:a,selected:b}
                if a==old.latest().digest() && b==selected.digest());
            if (!local.permits(old.latest()) && !retry)
                || classify_pair(self.keys, self.chain, old.latest(), selected)
                    != ForkVerdict::IssuanceMismatch
            {
                return Err(Error::ContextMismatch);
            }
            local.status = LocalStatus::Hold {
                old: old.latest().digest(),
                selected: selected.digest(),
            };
            Ok(ReconciliationHold {
                old,
                selected: selected.clone(),
            })
        }

        #[allow(clippy::needless_pass_by_value)] // consume hold and approval capability even on reject
        pub(super) fn reconcile(
            &self,
            local: &mut LocalTrust,
            hold: ReconciliationHold<'_>,
            steps: &[Step<'_>],
            auth: ResolutionAuthority,
            approval: &Signature,
        ) -> Result<ReconciledReadOnly, AdvanceError> {
            let old = hold.old.latest();
            let selected = &hold.selected;
            if !matches!(local.status,LocalStatus::Hold{old:a,selected:b} if a==old.digest() && b==selected.digest())
                || auth.request == [0; 16]
                || auth.old != old.digest()
                || auth.selected != selected.digest()
            {
                return Err(Error::UnauthorizedSigner.into());
            }
            // Reauthentication is for the currently authoritative owner,
            // never merely the historical owner at the mismatch.
            let (_, snap) = self
                .history
                .last_key_value()
                .ok_or(Error::ContextMismatch)?;
            if auth.account != snap.owner
                || snap.account_cuts.contains(&auth.account)
                || snap
                    .device_fences
                    .contains(&(auth.account, *auth.device.as_bytes()))
                || !snap
                    .device(auth.account, auth.device)
                    .is_some_and(|d| d.primary)
            {
                return Err(Error::UnauthorizedSigner.into());
            }
            self.peer
                .verify_strict(&resolution_message(old, selected, &auth), approval)
                .map_err(|_| Error::Authentication)?;
            let checked = self.check(steps)?;
            // A changed earlier issuance can change every later raw link.
            // Revalidate the entire aligned chain; not a single committed
            // content difference or length change may be reconciled.
            if checked.proof.len() != hold.old.0.proof.len()
                || checked
                    .proof
                    .iter()
                    .zip(&hold.old.0.proof)
                    .any(|(a, b)| a.committed_hash() != b.committed_hash())
                || checked.latest().digest() != selected.digest()
            {
                return Err(Error::ContextMismatch.into());
            }
            if !self.registry.consume_resolution(auth.request) {
                return Err(Error::UnauthorizedSigner.into());
            }
            local.status = LocalStatus::ReconciledReadOnly;
            Ok(ReconciledReadOnly(checked))
        }

        pub(super) fn write_base(
            &self,
            local: &LocalTrust,
            ctx: &VerifiedContext,
            live: LiveWriteAuthority,
        ) -> Result<VerifiedWriteBase, AdvanceError> {
            if !local.permits(ctx.latest()) {
                return Err(Error::RolledBack.into());
            }
            provenance(self.keys, self.chain, &ctx.0.proof)?;
            let latest = ctx.latest();
            let anchor = ctx.anchor().ok_or(Error::ContextMismatch)?;
            let pos = latest.position.ok_or(Error::ContextMismatch)?;
            let snap = self
                .history
                .get(&latest.sequence)
                .ok_or(Error::ContextMismatch)?;
            snapshot_matches(latest, snap)?;
            if pos.manifest_version != latest.fence.manifest_version
                || anchor.scope().epoch() != latest.fence.epoch
                || ctx.0.manifest_owner != Some(latest.owner)
                || (live.row.account != latest.owner
                    && ctx.0.manifest_membership != Some(latest.fence.membership))
                || !snap.can_write(live.row.account, live.row.actor)
            {
                return Err(Error::ContextMismatch.into());
            }
            if !live.row.matches(latest, self.keys.list_version)
                || !live.row.may_write
                || !snap
                    .device(live.row.account, live.row.actor)
                    .is_some_and(|d| d.primary && d.key.fingerprint() == live.row.actor_key)
            {
                return Err(Error::UnauthorizedSigner.into());
            }
            Ok(VerifiedWriteBase {
                live,
                anchor,
                local_id: local.id,
            })
        }
    }

    // Plain internal row fixture; NOT the capability. Real code must build
    // these values from locked authenticated DB/domain/account/device rows.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(super) struct Row {
        pub(super) chain: ChainIdentity,
        pub(super) sequence: u64,
        pub(super) fence: Fence,
        pub(super) owner: [u8; 16],
        pub(super) content_hash: Hash,
        pub(super) receipt_hash: Hash,
        pub(super) key_list: u64,
        pub(super) account: [u8; 16],
        pub(super) actor: DeviceId,
        pub(super) actor_key: Hash,
        pub(super) key_scope: Scope,
        pub(super) may_write: bool,
    }
    impl Row {
        fn matches(&self, r: &ReceiptV2, list: u64) -> bool {
            self.chain == r.chain
                && self.sequence == r.sequence
                && self.fence == r.fence
                && self.owner == r.owner
                && self.content_hash == r.committed_hash()
                && self.receipt_hash == r.digest()
                && self.key_list == list
                && self.key_scope.kind() == ContainerKind::Space
                && self.key_scope.id() == r.chain.space
                && self.key_scope.epoch() == r.fence.epoch
        }
    }
    static TX_ID: AtomicU64 = AtomicU64::new(1);
    pub(super) struct Transaction<'a> {
        id: u64,
        row: &'a mut Option<Row>,
    }
    impl<'a> Transaction<'a> {
        pub(super) fn fixture_begin(row: &'a mut Option<Row>) -> Self {
            let id = TX_ID
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
                .expect("fixture tx id");
            Self { id, row }
        }
        pub(super) fn fixture_replace_row(&mut self, row: Row) {
            *self.row = Some(row);
        }
        pub(super) fn mint(&self, actor: &DevicePublicKeys) -> Result<LiveWriteAuthority, Error> {
            let row = self.row.as_ref().ok_or(Error::ContextMismatch)?;
            if !row.may_write || row.actor != actor.device() || row.actor_key != actor.fingerprint()
            {
                return Err(Error::UnauthorizedSigner);
            }
            Ok(LiveWriteAuthority {
                tx: self.id,
                row: row.clone(),
            })
        }
    }
    // Opaque, non-Clone, non-Copy; only Transaction::mint can construct.
    pub(super) struct LiveWriteAuthority {
        tx: u64,
        row: Row,
    }
    pub(super) struct VerifiedWriteBase {
        live: LiveWriteAuthority,
        anchor: Anchor,
        local_id: u64,
    }
    #[derive(Debug, PartialEq, Eq)]
    pub(super) struct Committed {
        pub(super) sequence: u64,
        pub(super) fence: Fence,
        pub(super) position: ManifestPosition,
    }
    impl VerifiedWriteBase {
        // Move consumes even on rejection. A retry needs a fresh transaction
        // capability; no reliance on Option<Row> as the only replay guard.
        pub(super) fn cas(
            self,
            local: &LocalTrust,
            tx: &mut Transaction<'_>,
            actor: &DevicePublicKeys,
            bytes: &[u8],
        ) -> Result<Committed, Error> {
            if local.id != self.local_id
                || !local.permits_digest(self.live.row.receipt_hash)
                || tx.id != self.live.tx
                || tx.row.as_ref() != Some(&self.live.row)
            {
                return Err(Error::ContextMismatch);
            }
            let row = &self.live.row;
            if actor.fingerprint() != row.actor_key || actor.device() != row.actor {
                return Err(Error::UnauthorizedSigner);
            }
            let (manifest, anchor, _) =
                super::Manifest::open(bytes, &row.key_scope, Some(&self.anchor), &[], |h| {
                    (h.signer == row.actor
                        && h.policy_version == row.fence.policy
                        && h.membership_version == row.fence.membership)
                        .then_some(actor)
                })?;
            if self.anchor.sequence().checked_add(1) != Some(anchor.sequence()) {
                return Err(Error::ContextMismatch);
            }
            let f = row.fence;
            let next = Fence {
                manifest_version: f
                    .manifest_version
                    .checked_add(1)
                    .ok_or(Error::LimitExceeded)?,
                state_version: f.state_version.checked_add(1).ok_or(Error::LimitExceeded)?,
                ..f
            };
            if !next.representable() {
                return Err(Error::LimitExceeded);
            }
            let result = Committed {
                sequence: row.sequence.checked_add(1).ok_or(Error::LimitExceeded)?,
                fence: next,
                position: ManifestPosition::from_signed(&manifest.signed, next.manifest_version),
            };
            *tx.row = None;
            Ok(result)
        }
    }
}

const MEMBER_ACCOUNT: [u8; 16] = [42; 16];

fn owner_actor(f: &Fixture) -> Actor {
    Actor::Device {
        account: f.chain.chain_account,
        device: f.owner.public().device(),
    }
}
fn member_actor(f: &Fixture) -> Actor {
    Actor::Device {
        account: MEMBER_ACCOUNT,
        device: f.member.public().device(),
    }
}
fn intent(operation: Operation, seq: u64, actor: Actor) -> Intent {
    Intent {
        operation,
        id: u128::from(seq).to_be_bytes(),
        actor,
    }
}
fn owner_fact(f: &Fixture) -> DeviceFact<'_> {
    DeviceFact {
        account: f.chain.chain_account,
        key: f.owner.public(),
        primary: true,
    }
}
fn member_fact(f: &Fixture) -> DeviceFact<'_> {
    DeviceFact {
        account: MEMBER_ACCOUNT,
        key: f.member.public(),
        primary: true,
    }
}

fn fresh_snapshot(f: &Fixture) -> SnapshotV2<'_> {
    SnapshotV2 {
        fence: Fence {
            epoch: 1,
            policy: 1,
            membership: 1,
            manifest_version: 1,
            state_version: 1,
            upload_state_version: 1,
        },
        owner: f.chain.chain_account,
        member: None,
        policy_deadline: Some(10_000),
        expiry_term: Some(ExpiryTerm {
            origin: ExpiryOrigin::Creation,
            seconds: 10_000,
        }),
        expiry_created_at: 0,
        expiry_joined_at: None,
        expiry_ever_departed: false,
        expiry_departure_deadline: None,
        expiry_departed_at: None,
        expiry_extension_deadline: None,
        delete_mode: 0,
        phase: 0,
        security_lock: false,
        cloud_lock: false,
        expired: false,
        over_limit: false,
        cloud_phase: 0,
        account_cuts: BTreeSet::new(),
        device_fences: BTreeSet::new(),
        config_root: [21; 32],
        member_add_allowed: true,
        closure_delete: false,
        storage: [19; 16],
        item_root: [20; 32],
        devices: vec![owner_fact(f)],
        intent: intent(Operation::Create, 1, owner_actor(f)),
        evidence: None,
    }
}
fn bumped(f: Fence, d: [u8; 6]) -> Fence {
    let a = axes(f);
    let x = std::array::from_fn::<_, 6, _>(|i| a[i] + u64::from(d[i]));
    Fence {
        epoch: x[0],
        policy: x[1],
        membership: x[2],
        manifest_version: x[3],
        state_version: x[4],
        upload_state_version: x[5],
    }
}
fn signed_receipt(
    f: &Fixture,
    seq: u64,
    s: &SnapshotV2<'_>,
    event: Event,
    pos: Option<ManifestPosition>,
    prior: Option<&ReceiptV2>,
) -> ReceiptV2 {
    let mut r = ReceiptV2 {
        chain: f.chain,
        sequence: seq,
        event,
        intent: s.intent,
        fence: s.fence,
        owner: s.owner,
        hashes: s.hashes().unwrap(),
        position: pos,
        prior_commit: prior.map_or([0; 32], ReceiptV2::committed_hash),
        prior_receipt: prior.map_or([0; 32], ReceiptV2::digest),
        observed_at: seq,
        kid: if seq <= 20 { 1 } else { 2 },
        sig: [0; 64],
    };
    resign_v2(f, &mut r);
    r
}
fn resign_v2(f: &Fixture, r: &mut ReceiptV2) {
    r.sign(if r.kid == 1 { &f.signing } else { &f.next_key });
}

struct Journey<'a> {
    f: &'a Fixture,
    history: BTreeMap<u64, SnapshotV2<'a>>,
    receipts: Vec<ReceiptV2>,
    bytes: Vec<Option<Vec<u8>>>,
}
impl<'a> Journey<'a> {
    fn new(f: &'a Fixture) -> Self {
        let s = fresh_snapshot(f);
        let r = signed_receipt(f, 1, &s, Genesis, None, None);
        Self {
            f,
            history: BTreeMap::from([(1, s)]),
            receipts: vec![r],
            bytes: vec![None],
        }
    }
    fn last(&self) -> &ReceiptV2 {
        self.receipts.last().unwrap()
    }
    fn snap(&self) -> &SnapshotV2<'a> {
        &self.history[&self.last().sequence]
    }
    fn latest_manifest(&self) -> Anchor {
        self.bytes
            .iter()
            .rev()
            .find_map(|o| o.as_ref())
            .map(|b| Anchor::at(&self.f.proposal(b)))
            .unwrap()
    }
    fn push_state(&mut self, op: Operation, actor: Actor, edit: impl FnOnce(&mut SnapshotV2<'a>)) {
        let seq = self.last().sequence + 1;
        let mut s = self.snap().clone();
        s.fence = bumped(s.fence, op.rule().delta);
        s.intent = intent(op, seq, actor);
        s.evidence = None;
        edit(&mut s);
        let r = signed_receipt(
            self.f,
            seq,
            &s,
            op.rule().event.unwrap(),
            self.last().position,
            Some(self.last()),
        );
        self.history.insert(seq, s);
        self.receipts.push(r);
        self.bytes.push(None);
    }
    fn join(&mut self) {
        let f = self.f;
        self.push_state(Operation::MemberJoined, Actor::System, |s| {
            s.member = Some(MEMBER_ACCOUNT);
            s.expiry_joined_at = Some(10);
            s.evidence = Some(u_join_evidence());
            s.devices.push(member_fact(f));
        });
    }
    fn manifest(&mut self, author: &DeviceIdentity, actor: Actor) {
        let seq = self.last().sequence + 1;
        let mut s = self.snap().clone();
        s.fence = bumped(s.fence, M);
        s.intent = intent(Operation::ManifestReconcile, seq, actor);
        s.evidence = None;
        let old = self
            .bytes
            .iter()
            .rev()
            .find_map(|o| o.as_ref())
            .map(|b| Anchor::at(&self.f.proposal(b)));
        let bytes = self.f.make_manifest(author, old.as_ref(), s.fence);
        let p = ManifestPosition::from_signed(&self.f.proposal(&bytes), s.fence.manifest_version);
        let r = signed_receipt(self.f, seq, &s, ManifestEvent, Some(p), Some(self.last()));
        self.history.insert(seq, s);
        self.receipts.push(r);
        self.bytes.push(Some(bytes));
    }
    fn base(f: &'a Fixture) -> Self {
        let mut j = Self::new(f);
        j.join();
        j.manifest(&f.owner, owner_actor(f));
        j
    }
    fn steps(&self) -> Vec<Step<'_>> {
        self.receipts
            .iter()
            .zip(&self.bytes)
            .map(|(r, b)| Step {
                receipt: r,
                manifest: b.as_deref(),
            })
            .collect()
    }
    fn registry(&self, keys: &KeyHistory, bootstrap: &Bootstrap<'_>) -> BootstrapRegistry {
        let mut registry = BootstrapRegistry::default();
        assert!(
            registry
                .register(
                    bootstrap,
                    &self.history[&1],
                    keys,
                    self.f.chain,
                    &self.receipts[0]
                )
                .unwrap()
        );
        registry
    }
    fn verifier<'b>(
        &'b self,
        keys: &'b KeyHistory,
        bootstrap: &'b Bootstrap<'b>,
        registry: &'b BootstrapRegistry,
    ) -> closed::VerifierV2<'b> {
        closed::VerifierV2 {
            chain: self.f.chain,
            keys,
            peer: self.f.peer.verifying_key(),
            history: &self.history,
            bootstrap,
            registry,
        }
    }
}

fn row_for(r: &ReceiptV2, actor: &DevicePublicKeys, account: [u8; 16], list: u64) -> closed::Row {
    closed::Row {
        chain: r.chain,
        sequence: r.sequence,
        fence: r.fence,
        owner: r.owner,
        content_hash: r.committed_hash(),
        receipt_hash: r.digest(),
        key_list: list,
        account,
        actor: actor.device(),
        actor_key: actor.fingerprint(),
        key_scope: Scope::new(ContainerKind::Space, r.chain.space, r.fence.epoch).unwrap(),
        may_write: true,
    }
}

#[test]
#[allow(clippy::too_many_lines)] // independent literal inventory, not generated from rules
fn q_matrix_inventory_closed() {
    use Operation::*;
    // Independent inventory of every source family/split outcome. Exact
    // required deltas (not inferred from the candidate receipt) are checked.
    let groups: &[(Option<Event>, [u8; 6], &[Operation])] = &[
        (Some(Genesis), Z, &[Create]),
        (Some(LegacyBootstrap), [0, 0, 0, 1, 1, 1], &[UpgradeLegacy]),
        (Some(ManifestEvent), M, &[UploadCommit, ManifestReconcile]),
        (
            Some(StateOnly),
            P,
            &[
                RequestDelete,
                CancelCopyingTransfer,
                BeginTransferCopy,
                BeginAccountClosureTransfer,
                CloseAccountDeleteSpace,
                ObserveSpaceExpiry,
                ExtendSpace,
                ResolveOverLimit,
                SetSecurityLock,
                ClearSecurityLock,
                SetCloudLock,
                ClearCloudLock,
                ChangeDeleteMode,
                ObserveTimePhaseChange,
                ConfigChange,
                ExternalDeviceFence,
            ],
        ),
        (
            Some(StateOnly),
            S,
            &[
                RequestTransfer,
                CancelWaitingTransfer,
                CloudBeginManual,
                CloudBeginAutomatic,
                CloudVerify,
                CloudAbortOwner,
                CloudAbortSystem,
                CloudCommit,
                CloudConfirmCleanup,
                CloudAuthorizationLost,
                CloudCopyExemptionExpiry,
                AccountAuthorityCut,
                ExternalDeviceRegistryChange,
            ],
        ),
        (Some(StateOnly), [0, 1, 1, 0, 1, 1], &[MemberJoined]),
        (Some(Invalidate), ROTATE, &[RecoverKeep]),
        (
            Some(Invalidate),
            REMOVE,
            &[
                RecoverRemove,
                CommitTransfer,
                MemberDeparted,
                SystemDepartureAccountClosed,
                SystemDepartureBeforeDelete,
            ],
        ),
        (
            Some(Invalidate),
            [0, 1, 0, 1, 1, 1],
            &[ConfirmProviderDeletionComplete],
        ),
        (
            Some(Invalidate),
            M,
            &[ItemRequestDeletion, ItemWithdrawOnLeave, ItemRestore],
        ),
        (
            None,
            Z,
            &[
                ObserveTimeProgress,
                ConfirmProviderDeletionProgress,
                ConfirmSourceDeletion,
                ItemObserveTime,
                ItemConfirmProviderDeletion,
                UploadReserve,
                UploadCancel,
                UploadAbort,
                UploadObserveTime,
                UploadConfirmCleanup,
                ConfigGenesis,
                StorageGenesis,
                CloudProgress,
                CloudObserveOwnershipTransfer,
                SystemDeparturePairedRecover,
                SystemDeparturePairedTransfer,
                AuditPurge,
                InviteSlot,
                QuotaAccounting,
                AccessTicket,
                WorkerProgress,
                AccountAuthorityRestore,
                AccountRevocationDebt,
                NoChange,
            ],
        ),
    ];
    let f = Fixture::new();
    let base = fresh_snapshot(&f).fence;
    let mut seen = BTreeSet::new();
    for (event, delta, ops) in groups {
        for op in *ops {
            assert!(seen.insert(*op as u8));
            let rule = op.rule();
            assert_eq!(rule.event, *event, "{op:?}");
            assert_eq!(rule.delta, *delta, "{op:?}");
            assert_eq!(rule.owner_change, *op == CommitTransfer);
            let ok = bumped(base, *delta);
            assert!(delta_matches(base, ok, rule));
            for axis in 0..6 {
                let mut bad = axes(ok);
                bad[axis] += 1;
                let wrong = Fence {
                    epoch: bad[0],
                    policy: bad[1],
                    membership: bad[2],
                    manifest_version: bad[3],
                    state_version: bad[4],
                    upload_state_version: bad[5],
                };
                assert!(!delta_matches(base, wrong, rule), "{op:?} axis {axis}");
            }
            if event.is_none() {
                let mut s = fresh_snapshot(&f);
                s.intent = intent(*op, 2, Actor::System);
                let j = Journey::new(&f);
                let r = signed_receipt(&f, 2, &s, StateOnly, None, Some(j.last()));
                assert!(
                    raw_verify(&f.keys(), &r).is_err(),
                    "no independent receipt {op:?}"
                );
            }
        }
    }
    assert_eq!(seen.len(), OPERATIONS.len());
}

#[test]
#[allow(clippy::too_many_lines)] // one complete before/after authority journey
fn q_owner_transfer_invalidates_and_blocks_old_base() {
    let f = Fixture::new();
    let keys = f.keys();
    let boot = Bootstrap::Fresh;
    let mut j = Journey::base(&f);
    let registry = j.registry(&keys, &boot);
    let mut local = closed::LocalTrust::default();
    let old = j
        .verifier(&keys, &boot, &registry)
        .checkpoint(&mut local, &j.steps(), &peer_sign(&f.peer, j.last()))
        .unwrap();
    j.push_state(Operation::RequestTransfer, owner_actor(&f), |s| {
        s.phase = WAITING;
    });
    j.push_state(Operation::BeginTransferCopy, member_actor(&f), |s| {
        s.phase = COPYING;
    });
    let prior = j.last().clone();
    let before = j.snap().clone();
    j.push_state(Operation::CommitTransfer, member_actor(&f), |s| {
        s.phase = OPEN;
        s.storage = [98; 16];
        s.evidence = Some(u_transfer_evidence([98; 16]));
        s.owner = MEMBER_ACCOUNT;
        s.member = None;
        s.expiry_ever_departed = true;
        s.devices = vec![member_fact(&f)];
    });
    let actual = j.last().clone();
    let after = j.snap().clone();
    assert_eq!(actual.event, Invalidate);
    assert_eq!(axes(actual.fence), axes(bumped(prior.fence, REMOVE)));
    assert_eq!(actual.position, prior.position);
    let v = j.verifier(&keys, &boot, &registry);
    // Direct negatives even when the artificial fixture's signed snapshot
    // agrees with the wrong proposal; transition rule, not signature, rejects.
    let mut wrong = actual.clone();
    wrong.event = StateOnly;
    assert!(check_transition(&before, &after, &prior, &wrong).is_err());
    for axis in 0..6 {
        let mut bad = after.clone();
        let mut a = axes(bad.fence);
        a[axis] -= 1;
        bad.fence = Fence {
            epoch: a[0],
            policy: a[1],
            membership: a[2],
            manifest_version: a[3],
            state_version: a[4],
            upload_state_version: a[5],
        };
        let fake = signed_receipt(
            &f,
            actual.sequence,
            &bad,
            Invalidate,
            prior.position,
            Some(&prior),
        );
        assert!(
            check_transition(&before, &bad, &prior, &fake).is_err(),
            "transfer axis {axis}"
        );
    }
    let mut smuggled = before.clone();
    smuggled.owner = MEMBER_ACCOUNT;
    smuggled.member = None;
    smuggled.devices = vec![member_fact(&f)];
    smuggled.fence = bumped(before.fence, P);
    smuggled.intent = intent(Operation::ExtendSpace, actual.sequence, owner_actor(&f));
    let bad = signed_receipt(
        &f,
        actual.sequence,
        &smuggled,
        StateOnly,
        prior.position,
        Some(&prior),
    );
    assert!(check_transition(&before, &smuggled, &prior, &bad).is_err());
    let state = v.advance(&mut local, &old, &j.steps()).unwrap();
    let mut row = Some(row_for(
        state.latest(),
        f.member.public(),
        MEMBER_ACCOUNT,
        2,
    ));
    let tx = closed::Transaction::fixture_begin(&mut row);
    assert!(
        v.write_base(&local, &state, tx.mint(f.member.public()).unwrap())
            .is_err()
    );
    j.manifest(&f.member, member_actor(&f));
    let v = j.verifier(&keys, &boot, &registry);
    let fresh = v.advance(&mut local, &state, &j.steps()).unwrap();
    assert_eq!(fresh.anchor().unwrap().scope().epoch(), 2);
    let mut row = Some(row_for(
        fresh.latest(),
        f.member.public(),
        MEMBER_ACCOUNT,
        2,
    ));
    let tx = closed::Transaction::fixture_begin(&mut row);
    assert!(
        v.write_base(&local, &fresh, tx.mint(f.member.public()).unwrap())
            .is_ok()
    );
}

#[test]
fn q_actor_id_scope_and_snapshot_are_exact() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let boot = Bootstrap::Fresh;
    let mut journey = Journey::base(&fixture);
    journey.push_state(Operation::ObserveSpaceExpiry, Actor::System, |snapshot| {
        snapshot.expired = true;
    });
    journey.push_state(Operation::ExtendSpace, owner_actor(&fixture), |snapshot| {
        snapshot.policy_deadline = Some(snapshot.policy_deadline.unwrap() + 1);
        snapshot.expiry_extension_deadline = snapshot.policy_deadline;
        snapshot.expired = false;
    });
    let receipt = journey.last().clone();
    let snapshot = journey.snap().clone();
    let prev = journey.history[&(receipt.sequence - 1)].clone();
    let prior_receipt = &journey.receipts[journey.receipts.len() - 2];
    let mut wrong = receipt.clone();
    wrong.intent.actor = member_actor(&fixture);
    resign_v2(&fixture, &mut wrong);
    assert!(snapshot_matches(&wrong, &snapshot).is_err());
    let mut wrong_actor = snapshot.clone();
    wrong_actor.intent.actor = member_actor(&fixture);
    assert!(check_transition(&prev, &wrong_actor, prior_receipt, &wrong).is_err());
    wrong = receipt.clone();
    wrong.intent.id = [88; 16];
    resign_v2(&fixture, &mut wrong);
    assert!(snapshot_matches(&wrong, &snapshot).is_err());
    wrong = receipt.clone();
    wrong.hashes.2[0] ^= 1;
    resign_v2(&fixture, &mut wrong);
    assert!(snapshot_matches(&wrong, &snapshot).is_err());
    let mut outside = receipt.clone();
    outside.chain.space = ContainerId::new([99; 16]).unwrap();
    resign_v2(&fixture, &mut outside);
    let mut before_snapshot = outside.clone();
    before_snapshot.hashes.2[0] ^= 1;
    resign_v2(&fixture, &mut before_snapshot);
    assert_eq!(
        classify_pair(&keys, fixture.chain, &outside, &before_snapshot),
        ForkVerdict::Invalid
    );
    assert_eq!(
        classify_pair(&keys, outside.chain, &outside, &before_snapshot),
        ForkVerdict::Fork
    );
    let registry = journey.registry(&keys, &boot);
    let id = journey.receipts[1].intent.id;
    let seq = journey.last().sequence;
    journey.receipts.last_mut().unwrap().intent.id = id;
    resign_v2(&fixture, journey.receipts.last_mut().unwrap());
    journey.history.get_mut(&seq).unwrap().intent.id = id;
    let verifier = journey.verifier(&keys, &boot, &registry);
    assert!(
        verifier
            .checkpoint(
                &mut closed::LocalTrust::default(),
                &journey.steps(),
                &peer_sign(&fixture.peer, journey.last())
            )
            .is_err()
    );
}

#[test]
fn q_compromise_backward_only_exact_provenance() {
    let f = Fixture::new();
    let j = Journey::base(&f);
    let mut keys = f.keys();
    keys.list_version = 3;
    keys.minimum_list_version = 3;
    keys.keys.get_mut(&1).unwrap().compromised_at_list = Some(3);
    keys.previously_observed.insert(j.last().digest(), 2);
    assert!(provenance(&keys, f.chain, &j.receipts).is_ok());
    let mut changed = j.receipts.clone();
    changed[0].observed_at += 1;
    resign_v2(&f, &mut changed[0]);
    assert_eq!(
        provenance(&keys, f.chain, &changed),
        Err(AdvanceError::IssuanceMismatch)
    );
    changed = j.receipts.clone();
    changed[0].hashes.2[0] ^= 1;
    resign_v2(&f, &mut changed[0]);
    assert_eq!(
        provenance(&keys, f.chain, &changed),
        Err(Error::Forked.into())
    );
    assert_eq!(
        provenance(
            &keys,
            f.chain,
            &[j.receipts[0].clone(), j.receipts[2].clone()]
        ),
        Err(Error::MissingLinks.into())
    );
    keys.previously_observed.clear();
    keys.previously_observed.insert(j.receipts[0].digest(), 2);
    assert!(
        provenance(&keys, f.chain, &j.receipts).is_err(),
        "not forward"
    );
    keys.previously_observed.clear();
    keys.previously_observed.insert(j.last().digest(), 3);
    assert!(
        provenance(&keys, f.chain, &j.receipts).is_err(),
        "not before disclosure"
    );
    keys.previously_observed.insert(j.last().digest(), 4);
    assert!(
        provenance(&keys, f.chain, &j.receipts).is_err(),
        "future observation"
    );
    keys.previously_observed.insert(j.last().digest(), 2);
    keys.keys.get_mut(&1).unwrap().first = 2;
    assert!(
        provenance(&keys, f.chain, &j.receipts).is_err(),
        "valid interval required for predecessor"
    );
}

#[test]
fn q_reconciliation_explicit_read_only_and_hold() {
    let f = Fixture::new();
    let keys = f.keys();
    let boot = Bootstrap::Fresh;
    let j = Journey::base(&f);
    let registry = j.registry(&keys, &boot);
    let v = j.verifier(&keys, &boot, &registry);
    let mut local = closed::LocalTrust::default();
    let old = v
        .checkpoint(&mut local, &j.steps(), &peer_sign(&f.peer, j.last()))
        .unwrap();
    let mut selected = j.last().clone();
    selected.observed_at += 1;
    resign_v2(&f, &mut selected);
    let mut steps = j.steps();
    steps.last_mut().unwrap().receipt = &selected;
    assert_eq!(
        classify_pair(&keys, f.chain, j.last(), &selected),
        ForkVerdict::IssuanceMismatch
    );
    assert!(matches!(
        v.advance(&mut local, &old, &steps),
        Err(AdvanceError::IssuanceMismatch)
    ));
    let hold = v.begin_reconciliation(&mut local, &old, &selected).unwrap();
    let mut row = Some(row_for(
        old.latest(),
        f.owner.public(),
        f.chain.chain_account,
        2,
    ));
    let tx = closed::Transaction::fixture_begin(&mut row);
    assert!(
        v.write_base(&local, &old, tx.mint(f.owner.public()).unwrap())
            .is_err()
    );
    assert!(
        v.checkpoint(&mut local, &steps, &peer_sign(&f.peer, &selected))
            .is_err()
    );
    let wrong = closed::ResolutionAuthority::from_fixture_checked_reauth(closed::Reauth::fixture(
        MEMBER_ACCOUNT,
        f.member.public().device(),
        [88; 16],
        old.latest(),
        &selected,
    ));
    let approval = closed::fixture_approve(&f.peer, old.latest(), &selected, &wrong);
    assert!(
        v.reconcile(&mut local, hold, &steps, wrong, &approval)
            .is_err()
    );
    let hold = v.begin_reconciliation(&mut local, &old, &selected).unwrap();
    let auth = closed::ResolutionAuthority::from_fixture_checked_reauth(closed::Reauth::fixture(
        f.chain.chain_account,
        f.owner.public().device(),
        [88; 16],
        old.latest(),
        &selected,
    ));
    let fake = closed::fixture_approve(&f.signing, old.latest(), &selected, &auth);
    assert!(v.reconcile(&mut local, hold, &steps, auth, &fake).is_err());
    let hold = v.begin_reconciliation(&mut local, &old, &selected).unwrap();
    let auth = closed::ResolutionAuthority::from_fixture_checked_reauth(closed::Reauth::fixture(
        f.chain.chain_account,
        f.owner.public().device(),
        [88; 16],
        old.latest(),
        &selected,
    ));
    let approval = closed::fixture_approve(&f.peer, old.latest(), &selected, &auth);
    let outcome = v
        .reconcile(&mut local, hold, &steps, auth, &approval)
        .unwrap();
    assert_eq!(outcome.latest().digest(), selected.digest());
    assert!(v.begin_reconciliation(&mut local, &old, &selected).is_err());
    assert!(
        v.checkpoint(&mut local, &steps, &peer_sign(&f.peer, &selected))
            .is_err()
    );
    assert!(
        v.write_base(&local, &old, tx.mint(f.owner.public()).unwrap())
            .is_err()
    );
}

#[test]
fn q_genesis_one_time_legacy_upgrade_is_not_write_base() {
    let f = Fixture::new();
    let keys = f.keys();
    let boot = Bootstrap::Fresh;
    let j = Journey::base(&f);
    let mut registry = j.registry(&keys, &boot);
    assert!(
        !registry
            .register(&boot, &j.history[&1], &keys, f.chain, &j.receipts[0])
            .unwrap()
    );
    let mut other = j.receipts[0].clone();
    other.observed_at += 1;
    resign_v2(&f, &mut other);
    assert!(
        registry
            .register(&boot, &j.history[&1], &keys, f.chain, &other)
            .is_err()
    );
    let mut wrong = j.receipts[0].clone();
    wrong.sequence = 2;
    resign_v2(&f, &mut wrong);
    assert!(
        registry
            .register(&boot, &j.history[&1], &keys, f.chain, &wrong)
            .is_err()
    );

    // Independently authenticated existing Space with a historical manifest.
    let before = j.snap().clone();
    let pos = j.last().position.unwrap();
    let anchor = j.latest_manifest();
    let mut after = before.clone();
    after.fence = bumped(before.fence, Operation::UpgradeLegacy.rule().delta);
    after.intent = intent(Operation::UpgradeLegacy, 1, Actor::System);
    let legacy = Bootstrap::Legacy(Box::new(LegacyProof {
        snapshot: before,
        position: pos,
        anchor,
    }));
    let legacy_receipt = signed_receipt(&f, 1, &after, LegacyBootstrap, Some(pos), None);
    let mut registry = BootstrapRegistry::default();
    assert!(
        registry
            .register(&legacy, &after, &keys, f.chain, &legacy_receipt)
            .unwrap()
    );
    let history = BTreeMap::from([(1, after)]);
    let v = closed::VerifierV2 {
        chain: f.chain,
        keys: &keys,
        peer: f.peer.verifying_key(),
        history: &history,
        bootstrap: &legacy,
        registry: &registry,
    };
    let mut local = closed::LocalTrust::default();
    let ctx = v
        .checkpoint(
            &mut local,
            &[Step {
                receipt: &legacy_receipt,
                manifest: None,
            }],
            &peer_sign(&f.peer, &legacy_receipt),
        )
        .unwrap();
    assert_eq!(ctx.anchor().unwrap(), anchor);
    let mut row = Some(row_for(
        ctx.latest(),
        f.owner.public(),
        f.chain.chain_account,
        2,
    ));
    let tx = closed::Transaction::fixture_begin(&mut row);
    assert!(
        v.write_base(&local, &ctx, tx.mint(f.owner.public()).unwrap())
            .is_err()
    );
}

#[test]
fn q_capability_tx_move_and_exact_cas() {
    let f = Fixture::new();
    let keys = f.keys();
    let boot = Bootstrap::Fresh;
    let j = Journey::base(&f);
    let registry = j.registry(&keys, &boot);
    let v = j.verifier(&keys, &boot, &registry);
    let mut local = closed::LocalTrust::default();
    let ctx = v
        .checkpoint(&mut local, &j.steps(), &peer_sign(&f.peer, j.last()))
        .unwrap();
    let live = row_for(ctx.latest(), f.owner.public(), f.chain.chain_account, 2);
    let proposal = f.make_manifest(&f.owner, ctx.anchor().as_ref(), live.fence);
    let mut row = Some(live.clone());
    let tx = closed::Transaction::fixture_begin(&mut row);
    let base = v
        .write_base(&local, &ctx, tx.mint(f.owner.public()).unwrap())
        .unwrap();
    let mut duplicate = Some(live.clone());
    let mut other = closed::Transaction::fixture_begin(&mut duplicate);
    assert!(
        base.cas(&local, &mut other, f.owner.public(), &proposal)
            .is_err(),
        "wrong transaction even exact row"
    );
    let mut row = Some(live.clone());
    let mut tx = closed::Transaction::fixture_begin(&mut row);
    let base = v
        .write_base(&local, &ctx, tx.mint(f.owner.public()).unwrap())
        .unwrap();
    let result = base
        .cas(&local, &mut tx, f.owner.public(), &proposal)
        .unwrap();
    assert_eq!(
        result.fence.upload_state_version, live.fence.upload_state_version,
        "pure manifest CAS preserves upload fence"
    );
    assert_eq!(
        result.fence.manifest_version,
        live.fence.manifest_version + 1
    );
    assert!(tx.mint(f.owner.public()).is_err());
    let mut wrong = live;
    wrong.receipt_hash[0] ^= 1;
    let mut row = Some(wrong);
    let tx = closed::Transaction::fixture_begin(&mut row);
    assert!(
        v.write_base(&local, &ctx, tx.mint(f.owner.public()).unwrap())
            .is_err()
    );
}

#[test]
fn q_canonical_snapshot_order_bounds() {
    let f = Fixture::new();
    let j = Journey::base(&f);
    let s = j.snap().clone();
    let mut changed = s.clone();
    changed.devices.reverse();
    assert_eq!(s.hashes().unwrap(), changed.hashes().unwrap());
    changed.devices.push(changed.devices[0].clone());
    assert!(changed.hashes().is_err());
    changed = s.clone();
    changed.devices[0].account = [90; 16];
    assert!(changed.hashes().is_err());
    changed = s.clone();
    changed.phase = 99;
    assert!(changed.hashes().is_err());
    changed = s.clone();
    changed.fence.policy += 1;
    assert_ne!(s.hashes().unwrap().0, changed.hashes().unwrap().0);
    assert_ne!(s.hashes().unwrap().2, changed.hashes().unwrap().2);
    assert_ne!(s.hashes().unwrap().0, s.hashes().unwrap().1);
}

#[test]
fn q_state_event_field_matrix_and_actor_roles() {
    let f = Fixture::new();
    let mut j = Journey::base(&f);
    j.push_state(Operation::ObserveSpaceExpiry, Actor::System, |s| {
        s.expired = true;
    });
    let before = j.snap();
    let prior = j.last();
    let seq = prior.sequence + 1;
    let mut s = before.clone();
    s.fence = bumped(before.fence, P);
    s.intent = intent(Operation::ExtendSpace, seq, owner_actor(&f));
    s.policy_deadline = Some(s.policy_deadline.unwrap() + 1);
    s.expiry_extension_deadline = s.policy_deadline;
    s.expired = false;
    let r = signed_receipt(&f, seq, &s, StateOnly, prior.position, Some(prior));
    assert!(check_transition(before, &s, prior, &r).is_ok());
    for axis in 0..10 {
        let mut bad = s.clone();
        match axis {
            0 => bad.policy_deadline = before.policy_deadline,
            1 => bad.delete_mode ^= 1,
            2 => bad.storage[0] ^= 1,
            3 => bad.item_root[0] ^= 1,
            4 => bad.security_lock = true,
            5 => bad.cloud_lock = true,
            6 => bad.expired = true,
            7 => bad.phase = 1,
            8 => bad.devices[0].primary = false,
            _ => {
                bad.member = None;
                bad.devices.retain(|d| d.account != MEMBER_ACCOUNT);
            }
        }
        let candidate = signed_receipt(&f, seq, &bad, StateOnly, prior.position, Some(prior));
        assert!(
            check_transition(before, &bad, prior, &candidate).is_err(),
            "field {axis}"
        );
    }
    let invalid_id = intent(Operation::ExtendSpace, 0, owner_actor(&f));
    assert!(!actor_matches(
        invalid_id,
        before,
        Operation::ExtendSpace.rule()
    ));
    for actor in [Actor::System, member_actor(&f)] {
        assert!(!actor_matches(
            intent(Operation::ExtendSpace, seq, actor),
            before,
            Operation::ExtendSpace.rule()
        ));
    }
    assert!(actor_matches(
        intent(Operation::CloudCommit, seq, Actor::System),
        before,
        Operation::CloudCommit.rule()
    ));
    assert!(actor_matches(
        intent(Operation::CloudCommit, seq, owner_actor(&f)),
        before,
        Operation::CloudCommit.rule()
    ));
    assert!(!actor_matches(
        intent(Operation::ItemWithdrawOnLeave, seq, owner_actor(&f)),
        before,
        Operation::ItemWithdrawOnLeave.rule()
    ));
    assert!(!actor_matches(
        intent(Operation::ItemWithdrawOnLeave, seq, member_actor(&f)),
        before,
        Operation::ItemWithdrawOnLeave.rule()
    ));
    // Same role can withdraw when not expired (domain lifecycle.rs:1601).
    let mut unexpired = before.clone();
    unexpired.expired = false;
    assert!(actor_matches(
        intent(Operation::ItemWithdrawOnLeave, seq, member_actor(&f)),
        &unexpired,
        Operation::ItemWithdrawOnLeave.rule()
    ));
    let mut cut = s.clone();
    cut.fence = bumped(s.fence, S);
    cut.intent = intent(Operation::AccountAuthorityCut, seq + 1, Actor::System);
    let invalid = signed_receipt(&f, seq + 1, &cut, StateOnly, r.position, Some(&r));
    assert!(check_transition(&s, &cut, &r, &invalid).is_err());
    cut.account_cuts.insert(cut.owner);
    let valid = signed_receipt(&f, seq + 1, &cut, StateOnly, r.position, Some(&r));
    assert!(check_transition(&s, &cut, &r, &valid).is_ok());
}

#[test]
fn q_middle_issuance_mismatch_holds_even_previously_minted_base() {
    let f = Fixture::new();
    let keys = f.keys();
    let boot = Bootstrap::Fresh;
    let mut j = Journey::base(&f);
    j.push_state(Operation::ObserveSpaceExpiry, Actor::System, |s| {
        s.expired = true;
    });
    j.push_state(Operation::ExtendSpace, owner_actor(&f), |s| {
        s.policy_deadline = Some(s.policy_deadline.unwrap() + 1);
        s.expiry_extension_deadline = s.policy_deadline;
        s.expired = false;
    });
    let registry = j.registry(&keys, &boot);
    let v = j.verifier(&keys, &boot, &registry);
    let mut local = closed::LocalTrust::default();
    let old = v
        .checkpoint(&mut local, &j.steps(), &peer_sign(&f.peer, j.last()))
        .unwrap();
    let mut row = Some(row_for(
        old.latest(),
        f.owner.public(),
        f.chain.chain_account,
        2,
    ));
    let mut tx = closed::Transaction::fixture_begin(&mut row);
    let base = v
        .write_base(&local, &old, tx.mint(f.owner.public()).unwrap())
        .unwrap();
    let bytes = f.make_manifest(&f.owner, old.anchor().as_ref(), old.latest().fence);
    // All content hashes identical, only raw links reissued through tail.
    let mut alt = j.receipts.clone();
    alt[1].observed_at += 17;
    resign_v2(&f, &mut alt[1]);
    for i in 2..alt.len() {
        alt[i].prior_receipt = alt[i - 1].digest();
        resign_v2(&f, &mut alt[i]);
    }
    assert!(
        alt.iter()
            .zip(&j.receipts)
            .all(|(a, b)| a.committed_hash() == b.committed_hash())
    );
    let steps: Vec<_> = alt
        .iter()
        .zip(&j.bytes)
        .map(|(r, b)| Step {
            receipt: r,
            manifest: b.as_deref(),
        })
        .collect();
    let selected = alt.last().unwrap();
    assert!(matches!(
        v.advance(&mut local, &old, &steps),
        Err(AdvanceError::IssuanceMismatch)
    ));
    assert!(
        base.cas(&local, &mut tx, f.owner.public(), &bytes).is_err(),
        "hold must cut pre-minted base"
    );
    // Before explicit reconciliation begins, hold is already effective.
    assert!(
        v.write_base(&local, &old, tx.mint(f.owner.public()).unwrap())
            .is_err()
    );
    let hold = v.begin_reconciliation(&mut local, &old, selected).unwrap();
    let auth = closed::ResolutionAuthority::from_fixture_checked_reauth(closed::Reauth::fixture(
        f.chain.chain_account,
        f.owner.public().device(),
        [89; 16],
        old.latest(),
        selected,
    ));
    let approval = closed::fixture_approve(&f.peer, old.latest(), selected, &auth);
    let r = v
        .reconcile(&mut local, hold, &steps, auth, &approval)
        .unwrap();
    assert_eq!(r.latest().digest(), selected.digest());
}

#[test]
fn q_bootstrap_scope_and_signed_shape() {
    let f = Fixture::new();
    let j = Journey::base(&f);
    let keys = f.keys();
    let boot = Bootstrap::Fresh;
    let mut registry = j.registry(&keys, &boot);
    let mut changed = j.receipts[0].clone();
    changed.chain.chain_account = [77; 16];
    changed.owner = [77; 16];
    resign_v2(&f, &mut changed);
    assert!(
        registry
            .register(&boot, &j.history[&1], &keys, f.chain, &changed)
            .is_err()
    );
    let mut r = j.last().clone();
    r.position = None;
    resign_v2(&f, &mut r);
    assert!(raw_verify(&keys, &r).is_err());
    assert_eq!(
        classify_pair(&keys, f.chain, j.last(), &r),
        ForkVerdict::Invalid
    );
    r = j.last().clone();
    r.prior_commit = [0; 32];
    resign_v2(&f, &mut r);
    assert!(raw_verify(&keys, &r).is_err());
    r = j.last().clone();
    r.position.as_mut().unwrap().sequence = 0;
    resign_v2(&f, &mut r);
    assert!(raw_verify(&keys, &r).is_err());
    r = j.last().clone();
    r.position.as_mut().unwrap().manifest_version -= 1;
    resign_v2(&f, &mut r);
    assert!(raw_verify(&keys, &r).is_err());
    r = j.last().clone();
    r.prior_receipt = [0; 32];
    resign_v2(&f, &mut r);
    assert!(raw_verify(&keys, &r).is_err());
}

#[test]
fn q_provenance_signature_scope_and_key_history() {
    let f = Fixture::new();
    let j = Journey::base(&f);
    let mut keys = f.keys();
    let mut bad = j.receipts.clone();
    bad[0].sig[0] ^= 1;
    assert!(provenance(&keys, f.chain, &bad).is_err());
    bad = j.receipts.clone();
    bad[0].chain.space = ContainerId::new([99; 16]).unwrap();
    resign_v2(&f, &mut bad[0]);
    assert!(provenance(&keys, f.chain, &bad).is_err());
    keys.minimum_list_version = 3;
    assert!(provenance(&keys, f.chain, &j.receipts).is_err());
    keys.minimum_list_version = 2;
    keys.list_version = 3;
    keys.minimum_list_version = 3;
    // No previously observed evidence despite an uncompromised descendant:
    // that alone is not retrospective observation for the predecessor.
    keys.keys.get_mut(&1).unwrap().compromised_at_list = Some(3);
    keys.keys.get_mut(&2).unwrap().first = 3;
    let mut good = j.receipts.clone();
    good[2].kid = 2;
    resign_v2(&f, &mut good[2]);
    assert!(provenance(&keys, f.chain, &good).is_err());
    keys.previously_observed.insert(good[2].digest(), 2);
    assert!(provenance(&keys, f.chain, &good).is_ok());
}

#[test]
fn q_each_transition_discriminator_and_signed_scope() {
    let f = Fixture::new();
    let mut j = Journey::base(&f);
    j.push_state(Operation::ObserveSpaceExpiry, Actor::System, |s| {
        s.expired = true;
    });
    let keys = f.keys();
    let before = j.snap();
    let prior = j.last();
    let seq = prior.sequence + 1;
    let mut s = before.clone();
    s.fence = bumped(before.fence, P);
    s.intent = intent(Operation::ExtendSpace, seq, owner_actor(&f));
    s.policy_deadline = Some(s.policy_deadline.unwrap() + 1);
    s.expiry_extension_deadline = s.policy_deadline;
    s.expired = false;
    let valid = signed_receipt(&f, seq, &s, StateOnly, prior.position, Some(prior));
    let mut bad = valid.clone();
    bad.event = ManifestEvent;
    resign_v2(&f, &mut bad);
    assert!(check_transition(before, &s, prior, &bad).is_err());
    assert!(raw_verify(&keys, &bad).is_err());
    bad = valid.clone();
    bad.position.as_mut().unwrap().head[0] ^= 1;
    resign_v2(&f, &mut bad);
    assert!(check_transition(before, &s, prior, &bad).is_err());
    let mut other = valid.clone();
    other.chain.deployment[0] ^= 1;
    resign_v2(&f, &mut other);
    assert!(provenance(&keys, f.chain, &[other.clone()]).is_err());
    assert_eq!(
        classify_pair(&keys, f.chain, &other, &other),
        ForkVerdict::Invalid
    );
    let mut noid = valid.clone();
    noid.intent.id = [0; 16];
    resign_v2(&f, &mut noid);
    assert!(raw_verify(&keys, &noid).is_err());
    let mut noactor = s.clone();
    noactor.intent.actor = Actor::System;
    let r = signed_receipt(&f, seq, &noactor, StateOnly, prior.position, Some(prior));
    assert!(check_transition(before, &noactor, prior, &r).is_err());
    let mut nochange = s.clone();
    nochange.intent = intent(Operation::ChangeDeleteMode, seq, owner_actor(&f));
    nochange.policy_deadline = before.policy_deadline;
    nochange.expired = before.expired;
    let r = signed_receipt(&f, seq, &nochange, StateOnly, prior.position, Some(prior));
    assert!(check_transition(before, &nochange, prior, &r).is_err());
    // Unknown/cross-account device, secondary for sensitive state op.
    let unknown = DeviceIdentity::generate(DeviceId::new([99; 16]).unwrap()).unwrap();
    let bad_actor = Actor::Device {
        account: f.chain.chain_account,
        device: unknown.public().device(),
    };
    assert!(!actor_matches(
        intent(Operation::ExtendSpace, seq, bad_actor),
        before,
        Operation::ExtendSpace.rule()
    ));
    let mut secondary = before.clone();
    secondary.devices[0].primary = false;
    assert!(!actor_matches(
        intent(Operation::ExtendSpace, seq, owner_actor(&f)),
        &secondary,
        Operation::ExtendSpace.rule()
    ));
    secondary.devices[0].primary = true;
    secondary.device_fences.insert((
        secondary.owner,
        *secondary.devices[0].key.device().as_bytes(),
    ));
    assert!(!actor_matches(
        intent(Operation::UploadCommit, seq, owner_actor(&f)),
        &secondary,
        Operation::UploadCommit.rule()
    ));
}

#[test]
fn q_registry_uses_independent_space_identity() {
    let f = Fixture::new();
    let keys = f.keys();
    let boot = Bootstrap::Fresh;
    let j = Journey::new(&f);
    let mut registry = j.registry(&keys, &boot);
    let mut other = j.receipts[0].clone();
    other.chain.deployment[0] ^= 1;
    resign_v2(&f, &mut other);
    assert!(
        registry
            .register(&boot, &j.history[&1], &keys, f.chain, &other)
            .is_err()
    );
    // Same physical Space with a different purported chain-account root.
    let mut s = fresh_snapshot(&f);
    let next_owner = [77; 16];
    s.owner = next_owner;
    s.devices[0].account = next_owner;
    s.intent.actor = Actor::Device {
        account: next_owner,
        device: f.owner.public().device(),
    };
    let mut receipt = signed_receipt(&f, 1, &s, Genesis, None, None);
    receipt.chain.chain_account = next_owner;
    resign_v2(&f, &mut receipt);
    assert!(check_bootstrap(&boot, &s, &receipt).is_ok());
    assert!(
        registry
            .register(&boot, &s, &keys, receipt.chain, &receipt)
            .is_err()
    );
}

#[test]
fn q_every_live_row_axis_and_cas_binding() {
    let f = Fixture::new();
    let keys = f.keys();
    let boot = Bootstrap::Fresh;
    let j = Journey::base(&f);
    let registry = j.registry(&keys, &boot);
    let v = j.verifier(&keys, &boot, &registry);
    let mut local = closed::LocalTrust::default();
    let ctx = v
        .checkpoint(&mut local, &j.steps(), &peer_sign(&f.peer, j.last()))
        .unwrap();
    let live = row_for(ctx.latest(), f.owner.public(), f.chain.chain_account, 2);
    let proposal = f.make_manifest(&f.owner, ctx.anchor().as_ref(), live.fence);
    let imposter = DeviceIdentity::generate(f.owner.public().device()).unwrap();
    let forged = f.make_manifest(&imposter, ctx.anchor().as_ref(), live.fence);
    for axis in 0..19 {
        let mut wrong = live.clone();
        match axis {
            0 => wrong.chain.deployment[0] ^= 1,
            1 => wrong.chain.chain_account[0] ^= 1,
            2 => wrong.chain.space = ContainerId::new([99; 16]).unwrap(),
            3 => wrong.sequence += 1,
            4 => wrong.fence.epoch += 1,
            5 => wrong.fence.policy += 1,
            6 => wrong.fence.membership += 1,
            7 => wrong.fence.manifest_version += 1,
            8 => wrong.fence.state_version += 1,
            9 => wrong.fence.upload_state_version += 1,
            10 => wrong.owner[0] ^= 1,
            11 => wrong.content_hash[0] ^= 1,
            12 => wrong.receipt_hash[0] ^= 1,
            13 => wrong.key_list += 1,
            14 => wrong.account = MEMBER_ACCOUNT,
            15 => wrong.actor = f.member.public().device(),
            16 => wrong.actor_key[0] ^= 1,
            17 => wrong.key_scope = Scope::new(ContainerKind::Space, f.chain.space, 2).unwrap(),
            _ => {
                wrong.key_scope =
                    Scope::new(ContainerKind::Space, ContainerId::new([99; 16]).unwrap(), 1)
                        .unwrap();
            }
        }
        let mut row = Some(wrong.clone());
        let tx = closed::Transaction::fixture_begin(&mut row);
        assert!(
            tx.mint(f.owner.public())
                .map_or(true, |cap| v.write_base(&local, &ctx, cap).is_err()),
            "derive {axis}"
        );
        let mut row = Some(live.clone());
        let mut tx = closed::Transaction::fixture_begin(&mut row);
        let base = v
            .write_base(&local, &ctx, tx.mint(f.owner.public()).unwrap())
            .unwrap();
        tx.fixture_replace_row(wrong);
        assert!(
            base.cas(&local, &mut tx, f.owner.public(), &proposal)
                .is_err(),
            "CAS {axis}"
        );
    }
    let mut row = Some(live.clone());
    let mut tx = closed::Transaction::fixture_begin(&mut row);
    let base = v
        .write_base(&local, &ctx, tx.mint(f.owner.public()).unwrap())
        .unwrap();
    assert!(
        base.cas(&local, &mut tx, imposter.public(), &forged)
            .is_err()
    );
    let mut row = Some(live.clone());
    let mut tx = closed::Transaction::fixture_begin(&mut row);
    let base = v
        .write_base(&local, &ctx, tx.mint(f.owner.public()).unwrap())
        .unwrap();
    let mut other_local = closed::LocalTrust::default();
    let _ = v
        .checkpoint(&mut other_local, &j.steps(), &peer_sign(&f.peer, j.last()))
        .unwrap();
    assert!(
        base.cas(&other_local, &mut tx, f.owner.public(), &proposal)
            .is_err()
    );
    let mut no = live;
    no.may_write = false;
    let mut row = Some(no);
    let tx = closed::Transaction::fixture_begin(&mut row);
    assert!(tx.mint(f.owner.public()).is_err());
}

#[test]
fn q_membership_transfer_owner_and_direction_checks() {
    let fixture = Fixture::new();
    let journey = Journey::base(&fixture);
    let before = journey.snap();
    let prior_receipt = journey.last();
    let seq = prior_receipt.sequence + 1;
    let mut wrong = before.clone();
    wrong.fence = bumped(before.fence, REMOVE);
    wrong.intent = intent(Operation::CommitTransfer, seq, member_actor(&fixture));
    wrong.owner = [77; 16];
    wrong.member = None;
    let mut device_fact = member_fact(&fixture);
    device_fact.account = wrong.owner;
    wrong.devices = vec![device_fact];
    let receipt = signed_receipt(
        &fixture,
        seq,
        &wrong,
        Invalidate,
        prior_receipt.position,
        Some(prior_receipt),
    );
    assert!(check_transition(before, &wrong, prior_receipt, &receipt).is_err());
    let fresh = Journey::new(&fixture);
    let before_snapshot = fresh.snap();
    let old = fresh.last();
    let mut joined = before_snapshot.clone();
    joined.fence = bumped(before_snapshot.fence, [0, 1, 1, 0, 1, 1]);
    joined.intent = intent(Operation::MemberJoined, 2, Actor::System);
    let receipt = signed_receipt(&fixture, 2, &joined, StateOnly, None, Some(old));
    assert!(
        check_transition(before_snapshot, &joined, old, &receipt).is_err(),
        "join requires new member"
    );
    joined.member = Some(MEMBER_ACCOUNT);
    joined.devices.push(member_fact(&fixture));
    joined.owner = [77; 16];
    joined.devices[0].account = joined.owner;
    let receipt = signed_receipt(&fixture, 2, &joined, StateOnly, None, Some(old));
    assert!(
        check_transition(before_snapshot, &joined, old, &receipt).is_err(),
        "join cannot change owner"
    );
    for op in [Operation::SetSecurityLock, Operation::SetCloudLock] {
        let mut after_snapshot = before.clone();
        after_snapshot.fence = bumped(after_snapshot.fence, P);
        after_snapshot.intent = intent(op, seq, Actor::System);
        after_snapshot.account_cuts.insert(after_snapshot.owner);
        let receipt = signed_receipt(
            &fixture,
            seq,
            &after_snapshot,
            StateOnly,
            prior_receipt.position,
            Some(prior_receipt),
        );
        assert!(
            check_transition(before, &after_snapshot, prior_receipt, &receipt).is_err(),
            "{op:?} wrong lock direction"
        );
    }
    for op in [Operation::ClearSecurityLock, Operation::ClearCloudLock] {
        let mut before_snapshot = before.clone();
        if op == Operation::ClearCloudLock {
            before_snapshot.cloud_lock = true;
        } else {
            before_snapshot.security_lock = true;
        }
        let prior_receipt = signed_receipt(
            &fixture,
            seq,
            &before_snapshot,
            StateOnly,
            prior_position(&journey),
            Some(journey.last()),
        );
        let mut after_snapshot = before_snapshot.clone();
        after_snapshot.fence = bumped(after_snapshot.fence, P);
        after_snapshot.intent = intent(op, seq + 1, owner_actor(&fixture));
        let receipt = signed_receipt(
            &fixture,
            seq + 1,
            &after_snapshot,
            StateOnly,
            prior_receipt.position,
            Some(&prior_receipt),
        );
        assert!(
            check_transition(&before_snapshot, &after_snapshot, &prior_receipt, &receipt).is_err(),
            "{op:?} wrong clear direction"
        );
    }
}
fn prior_position(journey: &Journey<'_>) -> Option<ManifestPosition> {
    journey.last().position
}

#[test]
fn q_reconciliation_receipt_pair_approval_bound() {
    let f = Fixture::new();
    let keys = f.keys();
    let boot = Bootstrap::Fresh;
    let j = Journey::base(&f);
    let registry = j.registry(&keys, &boot);
    let v = j.verifier(&keys, &boot, &registry);
    let mut local = closed::LocalTrust::default();
    let fake = peer_sign(&f.signing, j.last());
    assert!(v.checkpoint(&mut local, &j.steps(), &fake).is_err());
    let old = v
        .checkpoint(&mut local, &j.steps(), &peer_sign(&f.peer, j.last()))
        .unwrap();
    let mut selected = j.last().clone();
    selected.observed_at += 1;
    resign_v2(&f, &mut selected);
    let mut different = selected.clone();
    different.observed_at += 1;
    resign_v2(&f, &mut different);
    let mut steps = j.steps();
    steps.last_mut().unwrap().receipt = &selected;
    let mut other = j.steps();
    other.last_mut().unwrap().receipt = &different;
    for axis in 0..4 {
        let hold = v.begin_reconciliation(&mut local, &old, &selected).unwrap();
        let req = if axis == 0 { [0; 16] } else { [89; 16] };
        let auth =
            closed::ResolutionAuthority::from_fixture_checked_reauth(closed::Reauth::fixture(
                f.chain.chain_account,
                f.owner.public().device(),
                req,
                if axis == 1 { &different } else { old.latest() },
                if axis == 2 { &different } else { &selected },
            ));
        let approval = closed::fixture_approve(&f.peer, old.latest(), &selected, &auth);
        let chosen = if axis == 3 { &other } else { &steps };
        assert!(
            v.reconcile(&mut local, hold, chosen, auth, &approval)
                .is_err(),
            "binding axis {axis}"
        );
    }
}

#[test]
fn q_canonical_device_count_primary_and_policy_hash() {
    let f = Fixture::new();
    let j = Journey::base(&f);
    let extra: Vec<_> = (20..31)
        .map(|i| DeviceIdentity::generate(DeviceId::new([i; 16]).unwrap()).unwrap())
        .collect();
    let mut s = j.snap().clone();
    for x in &extra[..9] {
        s.devices.push(DeviceFact {
            account: s.owner,
            key: x.public(),
            primary: false,
        });
    }
    assert!(s.hashes().is_ok(), "ten owner devices and one member");
    let mut two_primary = s.clone();
    two_primary.devices[2].primary = true;
    assert!(two_primary.hashes().is_err());
    s.devices.push(DeviceFact {
        account: s.owner,
        key: extra[9].public(),
        primary: false,
    });
    assert!(s.hashes().is_err(), "eleventh owner device");
    let mut s = j.snap().clone();
    s.delete_mode = 2;
    assert!(s.hashes().is_err());
    let mut s = j.snap().clone();
    s.owner = [0; 16];
    assert!(s.hashes().is_err());
}

#[test]
fn q_additional_guard_controls() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let journey = Journey::base(&fixture);
    let before = journey.snap();
    let prior_receipt = journey.last();
    let seq = prior_receipt.sequence + 1;
    let mut snapshot = before.clone();
    snapshot.fence = bumped(snapshot.fence, P);
    snapshot.intent = intent(Operation::SetSecurityLock, seq, Actor::System);
    snapshot.security_lock = true;
    let valid = signed_receipt(
        &fixture,
        seq,
        &snapshot,
        StateOnly,
        prior_receipt.position,
        Some(prior_receipt),
    );
    assert!(check_transition(before, &snapshot, prior_receipt, &valid).is_ok());
    let mut bad = snapshot.clone();
    bad.policy_deadline = Some(bad.policy_deadline.unwrap() + 1);
    let receipt = signed_receipt(
        &fixture,
        seq,
        &bad,
        StateOnly,
        prior_receipt.position,
        Some(prior_receipt),
    );
    assert!(check_transition(before, &bad, prior_receipt, &receipt).is_err());
    bad = snapshot.clone();
    bad.expired = true;
    let receipt = signed_receipt(
        &fixture,
        seq,
        &bad,
        StateOnly,
        prior_receipt.position,
        Some(prior_receipt),
    );
    assert!(check_transition(before, &bad, prior_receipt, &receipt).is_err());
    let mut bad = prior_receipt.clone();
    bad.sig[0] ^= 1;
    assert!(
        raw_verify(&keys, &bad).is_err(),
        "isolated signature, no link to mask it"
    );
    bad = prior_receipt.clone();
    let pos = bad.position.as_mut().unwrap();
    pos.sequence = 0;
    pos.prior_head = [7; 32];
    resign_v2(&fixture, &mut bad);
    assert!(
        raw_verify(&keys, &bad).is_err(),
        "zero ordinal with nonzero parent"
    );
    let mut keys = fixture.keys();
    keys.list_version = 3;
    keys.minimum_list_version = 3;
    keys.keys.get_mut(&1).unwrap().compromised_at_list = Some(2);
    keys.previously_observed.insert(prior_receipt.digest(), 0);
    assert!(
        provenance(&keys, fixture.chain, &journey.receipts).is_err(),
        "zero observed version"
    );
    keys.previously_observed.insert(prior_receipt.digest(), 1);
    keys.previously_observed
        .insert(journey.receipts[1].digest(), 2);
    assert!(
        provenance(&keys, fixture.chain, &journey.receipts).is_ok(),
        "earlier descendant observation beats later direct one"
    );
}

#[test]
fn q_resolution_readonly_is_not_writable_by_other_verified_context() {
    let f = Fixture::new();
    let keys = f.keys();
    let boot = Bootstrap::Fresh;
    let j = Journey::base(&f);
    let registry = j.registry(&keys, &boot);
    let v = j.verifier(&keys, &boot, &registry);
    let mut local = closed::LocalTrust::default();
    let old = v
        .checkpoint(&mut local, &j.steps(), &peer_sign(&f.peer, j.last()))
        .unwrap();
    let mut alt = j.last().clone();
    alt.observed_at += 1;
    resign_v2(&f, &mut alt);
    let mut steps = j.steps();
    steps.last_mut().unwrap().receipt = &alt;
    let mut other = closed::LocalTrust::default();
    let alt_ctx = v
        .checkpoint(&mut other, &steps, &peer_sign(&f.peer, &alt))
        .unwrap();
    let hold = v.begin_reconciliation(&mut local, &old, &alt).unwrap();
    let auth = closed::ResolutionAuthority::from_fixture_checked_reauth(closed::Reauth::fixture(
        f.chain.chain_account,
        f.owner.public().device(),
        [89; 16],
        old.latest(),
        &alt,
    ));
    let approval = closed::fixture_approve(&f.peer, old.latest(), &alt, &auth);
    let _ = v
        .reconcile(&mut local, hold, &steps, auth, &approval)
        .unwrap();
    let mut row = Some(row_for(&alt, f.owner.public(), f.chain.chain_account, 2));
    let tx = closed::Transaction::fixture_begin(&mut row);
    assert!(
        v.write_base(&local, &alt_ctx, tx.mint(f.owner.public()).unwrap())
            .is_err()
    );
}

#[test]
fn q_reconciliation_requires_current_owner_after_transfer() {
    let f = Fixture::new();
    let keys = f.keys();
    let boot = Bootstrap::Fresh;
    let mut j = Journey::base(&f);
    let registry = j.registry(&keys, &boot);
    let old_len = j.receipts.len();
    j.push_state(Operation::RequestTransfer, owner_actor(&f), |s| {
        s.phase = WAITING;
    });
    j.push_state(Operation::BeginTransferCopy, member_actor(&f), |s| {
        s.phase = COPYING;
    });
    j.push_state(Operation::CommitTransfer, member_actor(&f), |s| {
        s.phase = OPEN;
        s.storage = [98; 16];
        s.evidence = Some(u_transfer_evidence([98; 16]));
        s.owner = MEMBER_ACCOUNT;
        s.member = None;
        s.expiry_ever_departed = true;
        s.devices = vec![member_fact(&f)];
    });
    let v = j.verifier(&keys, &boot, &registry);
    let old_steps = j.steps();
    let mut local = closed::LocalTrust::default();
    let old_receipt = &j.receipts[old_len - 1];
    let old = v
        .checkpoint(
            &mut local,
            &old_steps[..old_len],
            &peer_sign(&f.peer, old_receipt),
        )
        .unwrap();
    let mut selected = old_receipt.clone();
    selected.observed_at += 1;
    resign_v2(&f, &mut selected);
    let mut selected_steps = j.steps();
    selected_steps.truncate(old_len);
    selected_steps.last_mut().unwrap().receipt = &selected;
    let hold = v.begin_reconciliation(&mut local, &old, &selected).unwrap();
    let old_actor =
        closed::ResolutionAuthority::from_fixture_checked_reauth(closed::Reauth::fixture(
            f.chain.chain_account,
            f.owner.public().device(),
            [91; 16],
            old.latest(),
            &selected,
        ));
    let sig = closed::fixture_approve(&f.peer, old.latest(), &selected, &old_actor);
    assert!(
        v.reconcile(&mut local, hold, &selected_steps, old_actor, &sig)
            .is_err(),
        "former owner cannot authorize"
    );
    let hold = v.begin_reconciliation(&mut local, &old, &selected).unwrap();
    let current =
        closed::ResolutionAuthority::from_fixture_checked_reauth(closed::Reauth::fixture(
            MEMBER_ACCOUNT,
            f.member.public().device(),
            [92; 16],
            old.latest(),
            &selected,
        ));
    let sig = closed::fixture_approve(&f.peer, old.latest(), &selected, &current);
    assert!(
        v.reconcile(&mut local, hold, &selected_steps, current, &sig)
            .is_ok()
    );
}

#[test]
fn q_legacy_continuation_preserves_ordinal_and_reopens_only_after_manifest() {
    let f = Fixture::new();
    let keys = f.keys();
    let j = Journey::base(&f);
    let before = j.snap().clone();
    let position = j.last().position.unwrap();
    let anchor = j.latest_manifest();
    let mut after = before.clone();
    after.fence = bumped(before.fence, Operation::UpgradeLegacy.rule().delta);
    after.intent = intent(Operation::UpgradeLegacy, 1, Actor::System);
    let boot = Bootstrap::Legacy(Box::new(LegacyProof {
        snapshot: before,
        position,
        anchor,
    }));
    let first = signed_receipt(&f, 1, &after, LegacyBootstrap, Some(position), None);
    let mut registry = BootstrapRegistry::default();
    assert!(
        registry
            .register(&boot, &after, &keys, f.chain, &first)
            .unwrap()
    );
    let mut new = after.clone();
    new.fence = bumped(after.fence, M);
    new.intent = intent(Operation::ManifestReconcile, 2, owner_actor(&f));
    let bytes = f.make_manifest(&f.owner, Some(&anchor), new.fence);
    let pos = ManifestPosition::from_signed(&f.proposal(&bytes), new.fence.manifest_version);
    let second = signed_receipt(&f, 2, &new, ManifestEvent, Some(pos), Some(&first));
    let history = BTreeMap::from([(1, after), (2, new)]);
    let v = closed::VerifierV2 {
        chain: f.chain,
        keys: &keys,
        peer: f.peer.verifying_key(),
        history: &history,
        bootstrap: &boot,
        registry: &registry,
    };
    let mut local = closed::LocalTrust::default();
    let one = Step {
        receipt: &first,
        manifest: None,
    };
    let ctx = v
        .checkpoint(&mut local, &[one], &peer_sign(&f.peer, &first))
        .unwrap();
    let ctx = v
        .advance(
            &mut local,
            &ctx,
            &[
                Step {
                    receipt: &first,
                    manifest: None,
                },
                Step {
                    receipt: &second,
                    manifest: Some(&bytes),
                },
            ],
        )
        .unwrap();
    assert_eq!(ctx.anchor().unwrap().sequence(), anchor.sequence() + 1);
    let mut row = Some(row_for(
        ctx.latest(),
        f.owner.public(),
        f.chain.chain_account,
        2,
    ));
    let tx = closed::Transaction::fixture_begin(&mut row);
    assert!(
        v.write_base(&local, &ctx, tx.mint(f.owner.public()).unwrap())
            .is_ok()
    );
}

#[test]
fn q_item_invalidation_blocks_old_mapping_without_epoch_change() {
    let f = Fixture::new();
    let keys = f.keys();
    let boot = Bootstrap::Fresh;
    let mut j = Journey::base(&f);
    let registry = j.registry(&keys, &boot);
    let mut local = closed::LocalTrust::default();
    let old = j
        .verifier(&keys, &boot, &registry)
        .checkpoint(&mut local, &j.steps(), &peer_sign(&f.peer, j.last()))
        .unwrap();
    j.push_state(Operation::ItemRequestDeletion, owner_actor(&f), |s| {
        s.item_root[0] ^= 1;
    });
    let v = j.verifier(&keys, &boot, &registry);
    let current = v.advance(&mut local, &old, &j.steps()).unwrap();
    assert_eq!(current.anchor(), old.anchor());
    assert_eq!(current.latest().fence.epoch, old.latest().fence.epoch);
    let mut row = Some(row_for(
        current.latest(),
        f.owner.public(),
        f.chain.chain_account,
        2,
    ));
    let tx = closed::Transaction::fixture_begin(&mut row);
    assert!(
        v.write_base(&local, &current, tx.mint(f.owner.public()).unwrap())
            .is_err()
    );
}

#[test]
fn q_legacy_bridge_rejects_wrong_position() {
    let f = Fixture::new();
    let keys = f.keys();
    let j = Journey::base(&f);
    let snap = j.snap().clone();
    let pos = j.last().position.unwrap();
    let a = j.latest_manifest();
    let mut after = snap.clone();
    after.fence = bumped(after.fence, Operation::UpgradeLegacy.rule().delta);
    after.intent = intent(Operation::UpgradeLegacy, 1, Actor::System);
    for axis in 0..3 {
        let mut bad = pos;
        match axis {
            0 => bad.head[0] ^= 1,
            1 => {
                bad.sequence += 1;
                bad.prior_head = [9; 32];
            }
            _ => bad.manifest_version -= 1,
        }
        let bootstrap = Bootstrap::Legacy(Box::new(LegacyProof {
            snapshot: snap.clone(),
            position: bad,
            anchor: a,
        }));
        let r = signed_receipt(&f, 1, &after, LegacyBootstrap, Some(bad), None);
        assert!(
            BootstrapRegistry::default()
                .register(&bootstrap, &after, &keys, f.chain, &r)
                .is_err()
        );
    }
}

#[test]
fn q_observation_corruption_and_primary_role() {
    let f = Fixture::new();
    let j = Journey::base(&f);
    let mut keys = f.keys();
    // Even for a still-valid key, corrupted local provenance is not ignored.
    keys.previously_observed.insert(j.last().digest(), 3);
    assert!(provenance(&keys, f.chain, &j.receipts).is_err());
    keys.previously_observed.insert(j.last().digest(), 0);
    assert!(provenance(&keys, f.chain, &j.receipts).is_err());
    let mut s = j.snap().clone();
    s.devices[0].primary = false; // even inconsistent may_write cannot authorize secondary
    assert!(!actor_matches(
        intent(Operation::ManifestReconcile, 9, owner_actor(&f)),
        &s,
        Operation::ManifestReconcile.rule()
    ));
    assert!(!actor_matches(
        intent(Operation::ItemRestore, 9, member_actor(&f)),
        &s,
        Operation::ItemRestore.rule()
    ));
}

#[test]
fn q_extend_requires_expired_and_known_deadline() {
    let f = Fixture::new();
    let j = Journey::base(&f);
    let before = j.snap();
    let prior = j.last();
    let seq = prior.sequence + 1;
    let mut after = before.clone();
    after.fence = bumped(before.fence, P);
    after.intent = intent(Operation::ExtendSpace, seq, owner_actor(&f));
    after.policy_deadline = Some(before.policy_deadline.unwrap() + 1);
    let r = signed_receipt(&f, seq, &after, StateOnly, prior.position, Some(prior));
    assert!(check_transition(before, &after, prior, &r).is_err());
    let mut unknown = before.clone();
    unknown.expired = true;
    unknown.policy_deadline = None;
    assert!(check_transition(&unknown, &after, prior, &r).is_err());
}

#[test]
fn q_registry_primary_cut_denies_even_if_fixture_write_bit_true() {
    let f = Fixture::new();
    let keys = f.keys();
    let boot = Bootstrap::Fresh;
    let mut j = Journey::base(&f);
    let registry = j.registry(&keys, &boot);
    let mut local = closed::LocalTrust::default();
    let old = j
        .verifier(&keys, &boot, &registry)
        .checkpoint(&mut local, &j.steps(), &peer_sign(&f.peer, j.last()))
        .unwrap();
    j.push_state(
        Operation::ExternalDeviceRegistryChange,
        Actor::System,
        |s| {
            s.devices[0].primary = false;
            s.device_fences
                .insert((s.owner, *s.devices[0].key.device().as_bytes()));
        },
    );
    let v = j.verifier(&keys, &boot, &registry);
    let ctx = v.advance(&mut local, &old, &j.steps()).unwrap();
    let mut row = Some(row_for(
        ctx.latest(),
        f.owner.public(),
        f.chain.chain_account,
        2,
    ));
    let tx = closed::Transaction::fixture_begin(&mut row);
    assert!(
        v.write_base(&local, &ctx, tx.mint(f.owner.public()).unwrap())
            .is_err()
    );
}

// Individually constructed legal transitions. This is a separate test oracle,
// not a call to payload_transition, phase_edge, or the production domain.
fn u_transfer_evidence(destination: [u8; 16]) -> TransitionEvidence {
    TransitionEvidence::Transfer(TransferEvidence {
        former_owner: [12; 16],
        source: [19; 16],
        recipient: MEMBER_ACCOUNT,
        destination,
        verified_copy: true,
        authorized_storage: true,
        required_bytes: 100,
        verified_bytes: 100,
        observed_at: 90,
        valid_until: 200,
        now: 100,
        deadline: Some(10_000),
        used_after: 100,
        limit: 1000,
        owned_before: 0,
        max_owned: 1,
    })
}
fn u_join_evidence() -> TransitionEvidence {
    TransitionEvidence::Join(JoinEvidence {
        member: MEMBER_ACCOUNT,
        created_at: 0,
        joined_at: 10,
        now: 100,
    })
}
fn u_config_evidence() -> TransitionEvidence {
    let term = ExpiryTerm {
        origin: ExpiryOrigin::Creation,
        seconds: 10_000,
    };
    TransitionEvidence::Configuration(ConfigEvidence {
        now: 100,
        created_at: 0,
        joined_at: Some(10),
        prior: Some(term),
        proposed: Some(term),
    })
}
#[allow(clippy::too_many_lines)]
fn r_example(f: &Fixture, op: Operation) -> Option<(SnapshotV2<'_>, SnapshotV2<'_>)> {
    use Operation::*;
    let j = Journey::base(f);
    let mut b = j.snap().clone();
    match op {
        RecoverKeep | RecoverRemove | ObserveTimePhaseChange => b.phase = 5,
        CancelWaitingTransfer | BeginTransferCopy => b.phase = 1,
        CancelCopyingTransfer | CommitTransfer => b.phase = 2,
        ConfirmProviderDeletionComplete => b.phase = 6,
        ExtendSpace => b.expired = true,
        ResolveOverLimit => b.over_limit = true,
        ClearSecurityLock => b.security_lock = true,
        ClearCloudLock => b.cloud_lock = true,
        MemberJoined => {
            b.member = None;
            b.expiry_joined_at = None;
            b.devices.truncate(1);
        }
        CloudVerify
        | CloudAbortOwner
        | CloudAbortSystem
        | CloudAuthorizationLost
        | CloudCopyExemptionExpiry => b.cloud_phase = 1,
        CloudCommit => b.cloud_phase = 2,
        CloudConfirmCleanup => b.cloud_phase = 3,
        _ => {}
    }
    let mut a = b.clone();
    match op {
        UploadCommit | ManifestReconcile | ItemRequestDeletion | ItemWithdrawOnLeave
        | ItemRestore => a.item_root = [71; 32],
        RequestDelete => a.phase = 5,
        RecoverKeep | CancelWaitingTransfer | CancelCopyingTransfer => a.phase = 0,
        RecoverRemove => {
            a.phase = 0;
            a.member = None;
            a.expiry_ever_departed = true;
            a.devices.truncate(1);
        }
        RequestTransfer => a.phase = 1,
        BeginTransferCopy => a.phase = 2,
        CommitTransfer => {
            a.phase = 0;
            a.owner = MEMBER_ACCOUNT;
            a.member = None;
            a.expiry_ever_departed = true;
            a.devices = vec![member_fact(f)];
            a.storage = [49; 16];
            a.evidence = Some(u_transfer_evidence([49; 16]));
        }
        BeginAccountClosureTransfer => {
            a.phase = 3;
            a.account_cuts.insert(a.owner);
        }
        CloseAccountDeleteSpace => {
            a.phase = 6;
            a.closure_delete = true;
            a.account_cuts.insert(a.owner);
        }
        ObserveSpaceExpiry => a.expired = true,
        ObserveTimePhaseChange => a.phase = 6,
        ConfirmProviderDeletionComplete => a.phase = 7,
        ExtendSpace => {
            a.expired = false;
            a.policy_deadline = Some(12_000);
            a.expiry_extension_deadline = a.policy_deadline;
        }
        ResolveOverLimit => a.over_limit = false,
        SetSecurityLock => a.security_lock = true,
        ClearSecurityLock => a.security_lock = false,
        SetCloudLock => a.cloud_lock = true,
        ClearCloudLock => a.cloud_lock = false,
        MemberJoined => {
            a.member = Some(MEMBER_ACCOUNT);
            a.expiry_joined_at = Some(10);
            a.evidence = Some(u_join_evidence());
            a.devices.push(member_fact(f));
        }
        MemberDeparted | SystemDepartureAccountClosed | SystemDepartureBeforeDelete => {
            a.member = None;
            a.expiry_ever_departed = true;
            a.devices.truncate(1);
        }
        ChangeDeleteMode => a.delete_mode = 1,
        ConfigChange => {
            a.config_root = [66; 32];
            a.evidence = Some(u_config_evidence());
        }
        CloudBeginManual | CloudBeginAutomatic => a.cloud_phase = 1,
        CloudVerify => a.cloud_phase = 2,
        CloudAbortOwner | CloudAbortSystem => a.cloud_phase = 4,
        CloudAuthorizationLost | CloudCopyExemptionExpiry => a.cloud_phase = 3,
        CloudCommit => {
            a.cloud_phase = 5;
            a.storage = [50; 16];
        }
        CloudConfirmCleanup => a.cloud_phase = 0,
        AccountAuthorityCut => {
            a.account_cuts.insert(a.owner);
        }
        ExternalDeviceFence => {
            a.device_fences
                .insert((a.owner, *a.devices[0].key.device().as_bytes()));
        }
        ExternalDeviceRegistryChange => {
            a.devices[0].primary = false;
            a.device_fences
                .insert((a.owner, *a.devices[0].key.device().as_bytes()));
        }
        _ => return None,
    }
    Some((b, a))
}

fn r_actor_expected(op: Operation, actor: usize) -> bool {
    use Operation::*;
    // 0 system, 1 owner, 2 member, 3 outsider, 4 secondary.
    match op {
        UploadCommit | ManifestReconcile | RequestDelete | ItemRequestDeletion => {
            matches!(actor, 1 | 2)
        }
        RecoverKeep
        | RecoverRemove
        | RequestTransfer
        | CancelWaitingTransfer
        | CancelCopyingTransfer
        | BeginAccountClosureTransfer
        | CloseAccountDeleteSpace
        | ExtendSpace
        | ResolveOverLimit
        | ClearSecurityLock
        | ChangeDeleteMode
        | ItemRestore
        | ConfigChange
        | CloudBeginManual
        | CloudAbortOwner => actor == 1,
        BeginTransferCopy | CommitTransfer | ItemWithdrawOnLeave => actor == 2,
        ClearCloudLock | CloudCommit => matches!(actor, 0 | 1),
        ObserveSpaceExpiry
        | SetSecurityLock
        | SetCloudLock
        | MemberJoined
        | MemberDeparted
        | ObserveTimePhaseChange
        | ConfirmProviderDeletionComplete
        | CloudBeginAutomatic
        | CloudVerify
        | CloudAbortSystem
        | CloudConfirmCleanup
        | CloudAuthorizationLost
        | CloudCopyExemptionExpiry
        | SystemDepartureAccountClosed
        | SystemDepartureBeforeDelete
        | ExternalDeviceFence
        | AccountAuthorityCut
        | ExternalDeviceRegistryChange => actor == 0,
        _ => false,
    }
}

fn r_check(
    f: &Fixture,
    b: &SnapshotV2<'_>,
    a: &SnapshotV2<'_>,
    op: Operation,
    actor: Actor,
) -> bool {
    let mut after = a.clone();
    let rule = op.rule();
    after.fence = bumped(b.fence, rule.delta);
    after.intent = intent(op, 4, actor);
    let prior = signed_receipt(f, 3, b, StateOnly, None, None);
    let event = rule.event.unwrap_or(StateOnly);
    if after.hashes().is_err() {
        return false;
    }
    let position = if event == ManifestEvent {
        Some(ManifestPosition {
            sequence: 1,
            manifest_version: after.fence.manifest_version,
            head: [55; 32],
            entries: [56; 32],
            prior_head: [0; 32],
        })
    } else {
        None
    };
    let r = signed_receipt(f, 4, &after, event, position, Some(&prior));
    check_transition(b, &after, &prior, &r).is_ok()
}

const R_FIELDS: &[&str] = &[
    "owner",
    "member",
    "deadline",
    "delete_mode",
    "phase",
    "security",
    "cloud",
    "expired",
    "over_limit",
    "cloud_phase",
    "account_cuts",
    "device_fences",
    "config",
    "member_add",
    "closure",
    "storage",
    "item",
    "device_primary",
    "device_key",
    "device_account",
    "device_add",
    "expiry_term",
    "expiry_created_at",
    "expiry_joined_at",
    "expiry_extension_deadline",
    "expiry_ever_departed",
    "expiry_departure_deadline",
    "expiry_departed_at",
];

fn r_edit<'a>(a: &mut SnapshotV2<'a>, field: usize, other: &'a DevicePublicKeys) {
    match field {
        0 => a.owner = [99; 16],
        1 => {
            a.member = if a.member.is_some() {
                None
            } else {
                Some(MEMBER_ACCOUNT)
            }
        }
        2 => {
            a.policy_deadline = Some(a.policy_deadline.unwrap_or(12000) + 1);
            if a.expiry_extension_deadline.is_some() {
                a.expiry_extension_deadline = a.policy_deadline;
            }
        }
        3 => a.delete_mode ^= 1,
        4 => a.phase = (a.phase + 1) % 8,
        5 => a.security_lock = !a.security_lock,
        6 => a.cloud_lock = !a.cloud_lock,
        7 => a.expired = !a.expired,
        8 => a.over_limit = !a.over_limit,
        9 => a.cloud_phase = (a.cloud_phase + 1) % 6,
        10 => {
            a.account_cuts.insert([98; 16]);
        }
        11 => {
            a.device_fences.insert(([98; 16], [99; 16]));
        }
        12 => a.config_root[0] ^= 1,
        13 => a.member_add_allowed = !a.member_add_allowed,
        14 => a.closure_delete = !a.closure_delete,
        15 => a.storage[0] ^= 1,
        16 => a.item_root[0] ^= 1,
        17 => a.devices[0].primary = !a.devices[0].primary,
        18 => a.devices[0].key = other,
        19 => a.devices[0].account = [98; 16],
        20 => a.devices.push(DeviceFact {
            account: a.owner,
            key: other,
            primary: false,
        }),
        21 => {
            a.expiry_term = Some(ExpiryTerm {
                origin: ExpiryOrigin::Join,
                seconds: 9_999,
            });
        }
        22 => a.expiry_created_at += 1,
        23 => a.expiry_joined_at = Some(a.expiry_joined_at.unwrap_or(10) + 1),
        24 => a.expiry_extension_deadline = Some(a.policy_deadline.unwrap_or(12_000) + 1),
        25 => a.expiry_ever_departed = !a.expiry_ever_departed,
        26 => a.expiry_departure_deadline = Some(123),
        27 => a.expiry_departed_at = Some(123),
        _ => unreachable!(),
    }
}

#[test]
fn r_operation_actor_field_cross_product() {
    use Operation::*;
    let f = Fixture::new();
    let other = DeviceIdentity::generate(DeviceId::new([99; 16]).unwrap()).unwrap();
    let secondary = DeviceIdentity::generate(DeviceId::new([97; 16]).unwrap()).unwrap();
    let outsiders = Actor::Device {
        account: [99; 16],
        device: other.public().device(),
    };
    let secondary_actor = Actor::Device {
        account: f.chain.chain_account,
        device: secondary.public().device(),
    };
    let actors = [
        Actor::System,
        owner_actor(&f),
        member_actor(&f),
        outsiders,
        secondary_actor,
    ];
    let mut count = 0;
    let mut positive = 0;
    for &op in OPERATIONS {
        if matches!(op, Create | UpgradeLegacy) {
            continue;
        }
        let explicit = r_example(&f, op);
        let (mut b, mut a) = explicit.clone().unwrap_or_else(|| {
            let j = Journey::base(&f);
            (j.snap().clone(), j.snap().clone())
        });
        b.devices.push(DeviceFact {
            account: b.owner,
            key: secondary.public(),
            primary: false,
        });
        if a.owner == b.owner {
            a.devices.push(DeviceFact {
                account: a.owner,
                key: secondary.public(),
                primary: false,
            });
        }
        for (i, actor) in actors.iter().copied().enumerate() {
            let admitted = explicit.is_some() && r_actor_expected(op, i);
            // No independent receipt cases are passed to check_transition with
            // an attempted StateOnly event, not skipped by the helper.
            assert_eq!(
                r_check(&f, &b, &a, op, actor),
                admitted,
                "baseline {op:?}/{i}"
            );
            positive += usize::from(admitted);
            for (field, name) in R_FIELDS.iter().enumerate() {
                let mut bad = a.clone();
                r_edit(&mut bad, field, other.public());
                // Only alternate values of declared variable projections are
                // accepted; all unrelated changes and invalid directions deny.
                let allowed = match field {
                    2 => op == ExtendSpace,
                    12 | 13 => op == ConfigChange,
                    15 => op == CloudCommit,
                    16 => matches!(
                        op,
                        UploadCommit
                            | ManifestReconcile
                            | ItemRequestDeletion
                            | ItemWithdrawOnLeave
                            | ItemRestore
                    ),
                    _ => false,
                };
                assert_eq!(
                    r_check(&f, &b, &bad, op, actor),
                    admitted && allowed,
                    "{op:?}/{i}/{name}"
                );
                count += 1;
            }
        }
    }
    println!("R matrix {count} altered-field cases, {positive} allowed baselines");
}

#[test]
fn r_legacy_preserves_every_field() {
    let f = Fixture::new();
    let other = DeviceIdentity::generate(DeviceId::new([99; 16]).unwrap()).unwrap();
    let j = Journey::base(&f);
    let old = j.snap().clone();
    let pos = j.last().position.unwrap();
    let boot = Bootstrap::Legacy(Box::new(LegacyProof {
        snapshot: old.clone(),
        position: pos,
        anchor: j.latest_manifest(),
    }));
    let mut a = old;
    a.fence = bumped(a.fence, Operation::UpgradeLegacy.rule().delta);
    a.intent = intent(Operation::UpgradeLegacy, 1, Actor::System);
    let r = signed_receipt(&f, 1, &a, LegacyBootstrap, Some(pos), None);
    assert!(check_bootstrap(&boot, &a, &r).is_ok());
    for (i, name) in R_FIELDS.iter().enumerate() {
        let mut bad = a.clone();
        r_edit(&mut bad, i, other.public());
        if bad.hashes().is_err() {
            assert!(snapshot_matches(&r, &bad).is_err());
            continue;
        }
        let r = signed_receipt(&f, 1, &bad, LegacyBootstrap, Some(pos), None);
        assert!(check_bootstrap(&boot, &bad, &r).is_err(), "legacy {name}");
    }
}

#[test]
fn r_no_cut_or_fence_restore_via_any_event() {
    let f = Fixture::new();
    for &op in OPERATIONS {
        let Some((mut b, mut a)) = r_example(&f, op) else {
            continue;
        };
        let owner = b.owner;
        let key = (owner, *f.owner.public().device().as_bytes());
        b.account_cuts.insert(owner);
        b.device_fences.insert(key);
        // Even with a correct operation-specific edit and a valid signer
        // (where its actor is independent), no event can remove a tombstone.
        for actor in [Actor::System, owner_actor(&f), member_actor(&f)] {
            let mut candidate = a.clone();
            candidate
                .account_cuts
                .extend(b.account_cuts.iter().copied());
            candidate
                .device_fences
                .extend(b.device_fences.iter().copied());
            candidate.account_cuts.remove(&owner);
            assert!(!r_check(&f, &b, &candidate, op, actor), "{op:?} account");
            candidate.account_cuts.insert(owner);
            candidate.device_fences.remove(&key);
            assert!(!r_check(&f, &b, &candidate, op, actor), "{op:?} device");
        }
        a.account_cuts.insert(owner);
        a.device_fences.insert(key);
        assert!(!a.can_write(owner, f.owner.public().device()));
    }
}

#[test]
fn r_noop_and_unrelated_state_changes_refused() {
    use Operation::*;
    let f = Fixture::new();
    for &op in OPERATIONS {
        let Some((b, _)) = r_example(&f, op) else {
            continue;
        };
        if matches!(op, UploadCommit | ManifestReconcile) {
            continue;
        }
        for actor in [Actor::System, owner_actor(&f), member_actor(&f)] {
            assert!(!r_check(&f, &b, &b, op, actor), "{op:?} noop");
        }
    }
}

#[test]
fn r_phase_matrix_all_pairs() {
    use Operation::*;
    // independent oracle as literal directed edges; numbers are model phase IDs.
    let open_wait = &[(0, 0), (1, 1)];
    let same_all = &[
        (0, 0),
        (1, 1),
        (2, 2),
        (3, 3),
        (4, 4),
        (5, 5),
        (6, 6),
        (7, 7),
    ];
    let lock = &[(0, 0), (1, 1), (2, 2), (3, 3), (4, 4), (5, 5)];
    let mut count = 0;
    for &op in OPERATIONS {
        let edges: &[(u8, u8)] = match op {
            RequestDelete => &[(0, 5), (1, 5), (2, 5), (0, 6), (1, 6), (2, 6)],
            RecoverKeep | RecoverRemove => &[(5, 0)],
            RequestTransfer => &[(0, 1)],
            CancelWaitingTransfer => &[(1, 0)],
            CancelCopyingTransfer => &[(2, 0)],
            BeginTransferCopy => &[(1, 2), (3, 4)],
            CommitTransfer => &[(2, 0), (4, 0)],
            BeginAccountClosureTransfer => &[(0, 3)],
            CloseAccountDeleteSpace => &[(0, 6), (1, 6), (2, 6), (5, 6), (6, 6)],
            ObserveSpaceExpiry => &[
                (0, 0),
                (1, 1),
                (2, 2),
                (0, 5),
                (1, 5),
                (2, 5),
                (0, 6),
                (1, 6),
                (2, 6),
            ],
            ObserveTimePhaseChange => &[(5, 6), (3, 6), (4, 6)],
            ConfirmProviderDeletionComplete => &[(6, 7)],
            MemberDeparted | SystemDepartureAccountClosed | SystemDepartureBeforeDelete => {
                &[(0, 0), (1, 0), (2, 0), (3, 3), (4, 4), (5, 5), (6, 6)]
            }
            ExtendSpace => &[(0, 0), (1, 1), (2, 2)],
            MemberJoined | CloudBeginManual | CloudBeginAutomatic | CloudCommit => &[(0, 0)],
            SetSecurityLock | ClearSecurityLock | SetCloudLock | ClearCloudLock
            | ResolveOverLimit => lock,
            UploadCommit | ManifestReconcile | ItemRequestDeletion | ItemWithdrawOnLeave
            | ItemRestore | ConfigChange | ChangeDeleteMode => open_wait,
            CloudVerify
            | CloudAbortOwner
            | CloudAbortSystem
            | CloudConfirmCleanup
            | CloudAuthorizationLost
            | CloudCopyExemptionExpiry
            | ExternalDeviceFence
            | AccountAuthorityCut
            | ExternalDeviceRegistryChange => same_all,
            _ => &[],
        };
        for from in 0..8 {
            for to in 0..8 {
                assert_eq!(
                    phase_edge(op, from, to),
                    edges.contains(&(from, to)),
                    "{op:?} {from}->{to}"
                );
                count += 1;
            }
        }
    }
    println!("R phase {count} pairs");
}

#[test]
fn r_each_write_blocker_and_both_parties() {
    let f = Fixture::new();
    let j = Journey::base(&f);
    let owner = f.chain.chain_account;
    let member = MEMBER_ACCOUNT;
    let owner_id = f.owner.public().device();
    let member_id = f.member.public().device();
    // Exhaust all combinations including multiple simultaneous blockers.
    for flags in 0u16..1024 {
        let mut s = j.snap().clone();
        s.security_lock = flags & 1 != 0;
        s.cloud_lock = flags & 2 != 0;
        s.expired = flags & 4 != 0;
        s.over_limit = flags & 8 != 0;
        s.phase = if flags & 16 != 0 { 2 } else { 0 };
        s.cloud_phase = u8::from(flags & 32 != 0);
        if flags & 64 != 0 {
            s.account_cuts.insert(owner);
        }
        if flags & 128 != 0 {
            s.account_cuts.insert(member);
        }
        if flags & 256 != 0 {
            s.device_fences.insert((owner, *owner_id.as_bytes()));
        }
        if flags & 512 != 0 {
            s.device_fences.insert((member, *member_id.as_bytes()));
        }
        assert_eq!(
            s.can_write(owner, owner_id),
            flags & (1 | 2 | 4 | 8 | 16 | 32 | 64 | 256) == 0,
            "owner {flags}"
        );
        assert_eq!(
            s.can_write(member, member_id),
            flags & (1 | 2 | 4 | 8 | 16 | 32 | 64 | 128 | 512) == 0,
            "member {flags}"
        );
    }
    let mut s = j.snap().clone();
    s.member_add_allowed = false;
    assert!(s.can_write(owner, owner_id));
    assert!(!s.can_write(member, member_id));
    assert!(!s.can_write(owner, member_id));
    s.devices[0].primary = false;
    assert!(!s.can_write(owner, owner_id));
}

#[test]
fn r_cut_device_narrowing_and_rejoin_tombstones() {
    use Operation::*;
    let f = Fixture::new();
    let j = Journey::base(&f);
    let b = j.snap().clone();
    let own = (b.owner, *f.owner.public().device().as_bytes());
    let mem = (MEMBER_ACCOUNT, *f.member.public().device().as_bytes());
    let mut a = b.clone();
    a.account_cuts.insert(b.owner);
    assert!(r_check(&f, &b, &a, AccountAuthorityCut, Actor::System));
    a.account_cuts.insert(MEMBER_ACCOUNT);
    assert!(!r_check(&f, &b, &a, AccountAuthorityCut, Actor::System));
    let mut cut = b.clone();
    cut.account_cuts.insert(MEMBER_ACCOUNT);
    cut.device_fences.insert(mem);
    let mut dropped = cut.clone();
    dropped.member = None;
    dropped.expiry_ever_departed = true;
    dropped.devices.truncate(1);
    assert!(r_check(&f, &cut, &dropped, MemberDeparted, Actor::System));
    let mut rejoin = cut.clone();
    rejoin.expiry_ever_departed = true;
    rejoin.expiry_joined_at = Some(20);
    rejoin.evidence = Some(TransitionEvidence::Join(JoinEvidence {
        member: MEMBER_ACCOUNT,
        created_at: 0,
        joined_at: 20,
        now: 100,
    }));
    assert!(!r_check(&f, &dropped, &rejoin, MemberJoined, Actor::System));
    assert!(!rejoin.can_write(MEMBER_ACCOUNT, f.member.public().device()));
    rejoin.account_cuts.clear();
    assert!(!r_check(&f, &dropped, &rejoin, MemberJoined, Actor::System));
    rejoin.account_cuts.insert(MEMBER_ACCOUNT);
    rejoin.device_fences.clear();
    assert!(!r_check(&f, &dropped, &rejoin, MemberJoined, Actor::System));
    let mut fence = b.clone();
    fence.device_fences.insert(own);
    assert!(r_check(&f, &b, &fence, ExternalDeviceFence, Actor::System));
    fence.device_fences.insert(mem);
    assert!(!r_check(&f, &b, &fence, ExternalDeviceFence, Actor::System));
    let mut demote = b.clone();
    demote.devices[1].primary = false;
    assert!(!r_check(
        &f,
        &b,
        &demote,
        ExternalDeviceRegistryChange,
        Actor::System
    ));
    demote.device_fences.insert(mem);
    assert!(r_check(
        &f,
        &b,
        &demote,
        ExternalDeviceRegistryChange,
        Actor::System
    ));
    assert!(!r_check(
        &f,
        &demote,
        &b,
        ExternalDeviceRegistryChange,
        Actor::System
    ));
    demote.devices[0].primary = false;
    demote.device_fences.insert(own);
    assert!(!r_check(
        &f,
        &b,
        &demote,
        ExternalDeviceRegistryChange,
        Actor::System
    ));
}

#[test]
fn r_legal_phase_alternatives_and_no_cross_cause_reset() {
    use Operation::*;
    let f = Fixture::new();
    let j = Journey::base(&f);
    let mut b = j.snap().clone();
    b.delete_mode = 1;
    let mut a = b.clone();
    a.phase = 6;
    assert!(r_check(&f, &b, &a, RequestDelete, owner_actor(&f)));
    assert!(!r_check(&f, &b, &a, ObserveSpaceExpiry, Actor::System));
    a.expired = true;
    assert!(r_check(&f, &b, &a, ObserveSpaceExpiry, Actor::System));
    a.expired = false;
    a.phase = 5;
    assert!(!r_check(&f, &b, &a, RequestDelete, owner_actor(&f)));
    assert!(!r_check(&f, &b, &a, ObserveSpaceExpiry, Actor::System));
    b.phase = 3;
    b.account_cuts.insert(b.owner);
    a = b.clone();
    a.phase = 4;
    assert!(r_check(&f, &b, &a, BeginTransferCopy, member_actor(&f)));
    a.phase = 2;
    assert!(!r_check(&f, &b, &a, BeginTransferCopy, member_actor(&f)));
    b.phase = 4;
    a = b.clone();
    a.phase = 0;
    assert!(!r_check(&f, &b, &a, CancelCopyingTransfer, owner_actor(&f)));
    a.phase = 6;
    assert!(r_check(&f, &b, &a, ObserveTimePhaseChange, Actor::System));
    b.phase = 6;
    a = b.clone();
    a.closure_delete = true;
    assert!(!r_check(
        &f,
        &b,
        &a,
        CloseAccountDeleteSpace,
        owner_actor(&f)
    ));
    // Exact terminal transition may erase obsolete Space-local lock reasons,
    // never account or device fences. Independent provider evidence assumed.
    b.security_lock = true;
    b.cloud_lock = true;
    b.expired = true;
    b.over_limit = true;
    b.device_fences
        .insert((b.owner, *f.owner.public().device().as_bytes()));
    a = b.clone();
    a.phase = 7;
    a.security_lock = false;
    a.cloud_lock = false;
    a.expired = false;
    a.over_limit = false;
    assert!(r_check(
        &f,
        &b,
        &a,
        ConfirmProviderDeletionComplete,
        Actor::System
    ));
    a.account_cuts.clear();
    assert!(!r_check(
        &f,
        &b,
        &a,
        ConfirmProviderDeletionComplete,
        Actor::System
    ));
    a.account_cuts = b.account_cuts.clone();
    a.device_fences.clear();
    assert!(!r_check(
        &f,
        &b,
        &a,
        ConfirmProviderDeletionComplete,
        Actor::System
    ));
}

#[test]
fn r_transfer_source_restrictions_match_domain_projection() {
    use Operation::*;
    let f = Fixture::new();
    let (mut b, mut a) = r_example(&f, CommitTransfer).unwrap();
    // Domain permits old-owner cloud lock placed during copy; commit changes
    // ownership and destination and clears that OLD owner's cloud lock.
    b.cloud_lock = true;
    assert!(r_check(&f, &b, &a, CommitTransfer, member_actor(&f)));
    b.security_lock = true;
    assert!(!r_check(&f, &b, &a, CommitTransfer, member_actor(&f)));
    b.security_lock = false;
    b.expired = true;
    assert!(!r_check(&f, &b, &a, CommitTransfer, member_actor(&f)));
    b.phase = 4;
    b.account_cuts.insert(b.owner);
    a.account_cuts = b.account_cuts.clone();
    assert!(r_check(&f, &b, &a, CommitTransfer, member_actor(&f)));
    assert!(a.can_write(MEMBER_ACCOUNT, f.member.public().device()));
    let (b, a) = r_example(&f, BeginTransferCopy).unwrap();
    for flag in 0..3 {
        let mut b = b.clone();
        match flag {
            0 => b.security_lock = true,
            1 => b.cloud_lock = true,
            _ => b.expired = true,
        }
        let mut a = a.clone();
        a.security_lock = b.security_lock;
        a.cloud_lock = b.cloud_lock;
        a.expired = b.expired;
        assert!(!r_check(&f, &b, &a, BeginTransferCopy, member_actor(&f)));
    }
}

#[test]
fn r_digest_and_genesis_do_not_omit_new_state() {
    let f = Fixture::new();
    let other = DeviceIdentity::generate(DeviceId::new([99; 16]).unwrap()).unwrap();
    let j = Journey::base(&f);
    let original = j.snap().clone();
    for (i, name) in R_FIELDS.iter().enumerate() {
        let mut bad = original.clone();
        r_edit(&mut bad, i, other.public());
        assert!(!same_payload(&original, &bad), "{name} payload");
        if let Ok(h) = bad.hashes() {
            assert_ne!(h, original.hashes().unwrap(), "{name} commitment");
        }
    }
    let genesis = Journey::new(&f);
    let base = genesis.snap();
    let r = genesis.last();
    for field in [4, 5, 6, 7, 8, 9, 10, 11, 14] {
        let mut bad = base.clone();
        r_edit(&mut bad, field, other.public());
        let candidate = signed_receipt(&f, 1, &bad, Genesis, None, None);
        assert!(
            check_bootstrap(&Bootstrap::Fresh, &bad, &candidate).is_err(),
            "genesis {field}"
        );
    }
    assert!(check_bootstrap(&Bootstrap::Fresh, base, r).is_ok());
}

#[test]
#[allow(clippy::too_many_lines)] // one isolated negative for each source predicate
fn r_source_preconditions_independent_of_delta() {
    use Operation::*;
    let f = Fixture::new();
    // Existence of recipient is required independently of phase.
    for op in [
        RequestTransfer,
        BeginTransferCopy,
        BeginAccountClosureTransfer,
    ] {
        let (mut b, mut a) = r_example(&f, op).unwrap();
        b.member = None;
        b.devices.truncate(1);
        a.member = None;
        a.devices.truncate(1);
        // Begin copy actor can't be member when none; test the projection
        // separately so actor rejection does not mask missing phase condition.
        assert!(!payload_transition(&b, &a, op), "{op:?} no recipient");
    }
    for flag in 0..3 {
        let (mut b, mut a) = r_example(&f, RequestTransfer).unwrap();
        match flag {
            0 => {
                b.security_lock = true;
                a.security_lock = true;
            }
            1 => {
                b.cloud_lock = true;
                a.cloud_lock = true;
            }
            _ => {
                b.over_limit = true;
                a.over_limit = true;
            }
        }
        assert!(!r_check(&f, &b, &a, RequestTransfer, owner_actor(&f)));
    }
    let (mut b, a) = r_example(&f, CloseAccountDeleteSpace).unwrap();
    b.closure_delete = true;
    b.account_cuts.insert(b.owner);
    assert!(!r_check(
        &f,
        &b,
        &a,
        CloseAccountDeleteSpace,
        owner_actor(&f)
    ));
    let (mut b, mut a) = r_example(&f, CommitTransfer).unwrap();
    a.storage = b.storage;
    assert!(!r_check(&f, &b, &a, CommitTransfer, member_actor(&f)));
    a.storage = [49; 16];
    b.cloud_phase = 1;
    a.cloud_phase = 1;
    assert!(!r_check(&f, &b, &a, CommitTransfer, member_actor(&f)));
    for flag in 0..4 {
        let (mut b, mut a) = r_example(&f, MemberJoined).unwrap();
        match flag {
            0 => {
                b.security_lock = true;
                a.security_lock = true;
            }
            1 => {
                b.cloud_lock = true;
                a.cloud_lock = true;
            }
            2 => {
                b.expired = true;
                a.expired = true;
            }
            _ => {
                b.over_limit = true;
                a.over_limit = true;
            }
        }
        assert!(!r_check(&f, &b, &a, MemberJoined, Actor::System));
    }
    for op in [
        CloudBeginManual,
        CloudBeginAutomatic,
        CloudVerify,
        CloudAbortOwner,
        CloudAbortSystem,
        CloudAuthorizationLost,
        CloudCopyExemptionExpiry,
        CloudCommit,
        CloudConfirmCleanup,
    ] {
        let (mut b, a) = r_example(&f, op).unwrap();
        let actor = if matches!(op, CloudBeginManual | CloudAbortOwner) {
            owner_actor(&f)
        } else {
            Actor::System
        };
        b.cloud_phase = if b.cloud_phase == 0 { 2 } else { 0 };
        assert!(!r_check(&f, &b, &a, op, actor), "{op:?} wrong cloud phase");
    }
    for op in [CloudBeginManual, CloudBeginAutomatic, CloudCommit] {
        for flag in 0..3 {
            let (mut b, mut a) = r_example(&f, op).unwrap();
            match flag {
                0 => {
                    b.security_lock = true;
                    a.security_lock = true;
                }
                1 => {
                    b.over_limit = true;
                    a.over_limit = true;
                }
                _ => {
                    b.expired = true;
                    a.expired = true;
                }
            }
            let actor = if op == CloudBeginManual {
                owner_actor(&f)
            } else {
                Actor::System
            };
            assert!(!r_check(&f, &b, &a, op, actor), "{op:?} restriction {flag}");
        }
    }
    let (b, mut a) = r_example(&f, CloudCommit).unwrap();
    a.storage = b.storage;
    assert!(!r_check(&f, &b, &a, CloudCommit, Actor::System));
}

#[test]
fn r_tombstones_cannot_swap_with_new_ones() {
    use Operation::*;
    let f = Fixture::new();
    let j = Journey::base(&f);
    let mut b = j.snap().clone();
    let mut old = [93; 16];
    b.account_cuts.insert(old);
    let mut a = b.clone();
    a.account_cuts.remove(&old);
    a.account_cuts.insert(b.owner);
    a.account_cuts.insert(MEMBER_ACCOUNT);
    assert!(!r_check(&f, &b, &a, AccountAuthorityCut, Actor::System));
    old[0] ^= 1;
    b.device_fences.insert((old, [91; 16]));
    let mut a = b.clone();
    a.device_fences.clear();
    a.device_fences
        .insert((b.owner, *f.owner.public().device().as_bytes()));
    a.device_fences
        .insert((MEMBER_ACCOUNT, *f.member.public().device().as_bytes()));
    assert!(!r_check(&f, &b, &a, ExternalDeviceFence, Actor::System));
}

#[test]
#[allow(clippy::many_single_char_names)] // paired before/after fixtures
fn r_genesis_member_and_manifest_noop() {
    let f = Fixture::new();
    let j = Journey::base(&f);
    let fresh = Journey::new(&f);
    let mut b = fresh.snap().clone();
    b.member = Some(MEMBER_ACCOUNT);
    b.devices.push(member_fact(&f));
    let r = signed_receipt(&f, 1, &b, Genesis, None, None);
    assert!(check_bootstrap(&Bootstrap::Fresh, &b, &r).is_err());
    let b = j.snap();
    let mut a = b.clone();
    a.fence = bumped(b.fence, M);
    a.intent = intent(Operation::ManifestReconcile, 4, owner_actor(&f));
    let r = signed_receipt(&f, 4, &a, ManifestEvent, j.last().position, Some(j.last()));
    assert!(check_transition(b, &a, j.last(), &r).is_err());
}

#[test]
fn r_join_is_not_replacement_and_terminal_leftovers_hold() {
    use Operation::*;
    let f = Fixture::new();
    let j = Journey::base(&f);
    let mut b = j.snap().clone();
    // Even a current member with no represented device cannot be silently
    // replaced by a MemberJoined event; detach and join are separate events.
    b.devices.truncate(1);
    let mut a = b.clone();
    a.member = Some([78; 16]);
    assert!(!r_check(&f, &b, &a, MemberJoined, Actor::System));
    let mut b = j.snap().clone();
    b.phase = 6;
    b.security_lock = true;
    b.cloud_lock = true;
    b.expired = true;
    b.over_limit = true;
    let mut a = b.clone();
    a.phase = 7;
    a.security_lock = false;
    a.cloud_lock = false;
    a.expired = false;
    a.over_limit = false;
    assert!(r_check(
        &f,
        &b,
        &a,
        ConfirmProviderDeletionComplete,
        Actor::System
    ));
    // Old-owner restrictions are recomputed at verified transfer, not via
    // arbitrary state events. Test both restrictive and unblocked outcomes.
    let (mut b, mut a) = r_example(&f, CommitTransfer).unwrap();
    b.phase = 4;
    b.expired = true;
    b.over_limit = true;
    a.over_limit = false;
    assert!(r_check(&f, &b, &a, CommitTransfer, member_actor(&f)));
    a.over_limit = true;
    assert!(!r_check(&f, &b, &a, CommitTransfer, member_actor(&f)));
    let Some(TransitionEvidence::Transfer(mut evidence)) = a.evidence else {
        unreachable!()
    };
    evidence.used_after = evidence.limit + 1;
    a.evidence = Some(TransitionEvidence::Transfer(evidence));
    assert!(r_check(&f, &b, &a, CommitTransfer, member_actor(&f)));
}

#[test]
fn r_fenced_actor_and_cut_item_cannot_mutate() {
    use Operation::*;
    let f = Fixture::new();
    let (mut b, mut a) = r_example(&f, ChangeDeleteMode).unwrap();
    let fence = (b.owner, *f.owner.public().device().as_bytes());
    b.device_fences.insert(fence);
    a.device_fences.insert(fence);
    assert!(!r_check(&f, &b, &a, ChangeDeleteMode, owner_actor(&f)));
    let (mut b, mut a) = r_example(&f, ItemRequestDeletion).unwrap();
    b.account_cuts.insert(b.owner);
    a.account_cuts.insert(b.owner);
    assert!(!r_check(&f, &b, &a, ItemRequestDeletion, owner_actor(&f)));
    assert!(!r_check(&f, &b, &a, ItemRequestDeletion, member_actor(&f)));
}

#[test]
fn r_tombstone_digest_binds_identity_not_only_count() {
    let f = Fixture::new();
    let j = Journey::base(&f);
    let mut a = j.snap().clone();
    let mut b = a.clone();
    a.account_cuts.insert(a.owner);
    b.account_cuts.insert(MEMBER_ACCOUNT);
    assert_ne!(a.hashes().unwrap(), b.hashes().unwrap());
    b.account_cuts = a.account_cuts.clone();
    a.device_fences
        .insert((a.owner, *f.owner.public().device().as_bytes()));
    b.device_fences
        .insert((MEMBER_ACCOUNT, *f.member.public().device().as_bytes()));
    assert_ne!(a.hashes().unwrap(), b.hashes().unwrap());
}

#[test]
fn r_transfer_security_gate_independent_of_expected_fields() {
    let f = Fixture::new();
    let (mut b, mut a) = r_example(&f, Operation::CommitTransfer).unwrap();
    b.security_lock = true;
    a.security_lock = true;
    assert!(!r_check(
        &f,
        &b,
        &a,
        Operation::CommitTransfer,
        member_actor(&f)
    ));
}

#[test]
fn r_root_operation_actor_field_matrix() {
    let f = Fixture::new();
    let other = DeviceIdentity::generate(DeviceId::new([99; 16]).unwrap()).unwrap();
    let secondary = DeviceIdentity::generate(DeviceId::new([97; 16]).unwrap()).unwrap();
    let fresh = Journey::new(&f);
    let legacy = Journey::base(&f);
    let pos = legacy.last().position.unwrap();
    let old = legacy.snap().clone();
    let boot = Bootstrap::Legacy(Box::new(LegacyProof {
        snapshot: old.clone(),
        position: pos,
        anchor: legacy.latest_manifest(),
    }));
    let actors = [
        Actor::System,
        owner_actor(&f),
        member_actor(&f),
        Actor::Device {
            account: [99; 16],
            device: other.public().device(),
        },
        Actor::Device {
            account: f.chain.chain_account,
            device: secondary.public().device(),
        },
    ];
    let mut root_cases = 0;
    for (i, actor) in actors.iter().copied().enumerate() {
        for fresh_root in [true, false] {
            let (mut base, op, event, position, proof) = if fresh_root {
                (
                    fresh.snap().clone(),
                    Operation::Create,
                    Genesis,
                    None,
                    &Bootstrap::Fresh,
                )
            } else {
                let mut a = old.clone();
                a.fence = bumped(a.fence, Operation::UpgradeLegacy.rule().delta);
                (
                    a,
                    Operation::UpgradeLegacy,
                    LegacyBootstrap,
                    Some(pos),
                    &boot,
                )
            };
            base.intent = intent(op, 1, actor);
            let admitted = if fresh_root { i == 1 } else { i == 0 };
            let r = signed_receipt(&f, 1, &base, event, position, None);
            assert_eq!(check_bootstrap(proof, &base, &r).is_ok(), admitted);
            for (field, name) in R_FIELDS.iter().enumerate() {
                let mut bad = base.clone();
                r_edit(&mut bad, field, other.public());
                if fresh_root && field == 2 {
                    bad.expiry_term = Some(ExpiryTerm {
                        origin: ExpiryOrigin::Creation,
                        seconds: bad.policy_deadline.unwrap(),
                    });
                }
                let actual = if bad.hashes().is_ok() {
                    let candidate = signed_receipt(&f, 1, &bad, event, position, None);
                    check_bootstrap(proof, &bad, &candidate).is_ok()
                } else {
                    false
                };
                // Create has no predecessor, and may use a chosen canonical
                // config/storage/inventory from the independently committed
                // genesis row. Legacy has no such liberty.
                let allowed_initial = matches!(field, 2 | 3 | 12 | 13 | 15 | 16 | 20);
                assert_eq!(
                    actual,
                    fresh_root && admitted && allowed_initial,
                    "root {op:?}/{i}/{name}"
                );
                root_cases += 1;
            }
        }
    }
    println!("R root {root_cases} altered-field cases");
}

#[test]
fn r_nonterminal_cleanup_and_unknown_cut_targets_refused() {
    use Operation::*;
    let f = Fixture::new();
    let j = Journey::base(&f);
    let b = j.snap();
    let mut a = b.clone();
    a.account_cuts.insert([87; 16]);
    assert!(!r_check(&f, b, &a, AccountAuthorityCut, Actor::System));
    a = b.clone();
    a.device_fences.insert((b.owner, [87; 16]));
    assert!(!r_check(&f, b, &a, ExternalDeviceFence, Actor::System));
    let (mut b, a) = r_example(&f, CloudConfirmCleanup).unwrap();
    b.cloud_phase = 1;
    assert!(!r_check(&f, &b, &a, CloudConfirmCleanup, Actor::System));
    b.cloud_phase = 2;
    assert!(!r_check(&f, &b, &a, CloudConfirmCleanup, Actor::System));
}

#[test]
fn u_actor_cut_denies_all_device_operations() {
    let f = Fixture::new();
    let j = Journey::base(&f);
    for &op in OPERATIONS {
        for actor in [owner_actor(&f), member_actor(&f)] {
            let Actor::Device { account, device } = actor else {
                unreachable!()
            };
            let mut before = j.snap().clone();
            before.account_cuts.insert(account);
            assert!(
                !actor_matches(intent(op, 9, actor), &before, op.rule()),
                "account cut {op:?} {actor:?}"
            );
            before.account_cuts.clear();
            before.device_fences.insert((account, *device.as_bytes()));
            assert!(
                !actor_matches(intent(op, 9, actor), &before, op.rule()),
                "device cut {op:?} {actor:?}"
            );
        }
    }
}

#[test]
fn u_config_cannot_extend_observed_expiry() {
    let f = Fixture::new();
    let (mut before, mut after) = r_example(&f, Operation::ConfigChange).unwrap();
    before.expired = true;
    after.expired = true;
    after.policy_deadline = Some(20_000);
    assert!(!r_check(
        &f,
        &before,
        &after,
        Operation::ConfigChange,
        owner_actor(&f)
    ));
}

#[test]
fn u_transfer_flags_and_destination_not_self_certifying() {
    let f = Fixture::new();
    let (before, mut after) = r_example(&f, Operation::CommitTransfer).unwrap();
    after.over_limit = true;
    assert!(!r_check(
        &f,
        &before,
        &after,
        Operation::CommitTransfer,
        member_actor(&f)
    ));
    after.over_limit = false;
    after.storage = [91; 16];
    assert!(!r_check(
        &f,
        &before,
        &after,
        Operation::CommitTransfer,
        member_actor(&f)
    ));
}

#[test]
fn u_phase_expiry_cannot_lose_expired_fact() {
    let f = Fixture::new();
    let (before, mut after) = r_example(&f, Operation::ObserveSpaceExpiry).unwrap();
    after.phase = RECOVERY;
    after.expired = false;
    assert!(!r_check(
        &f,
        &before,
        &after,
        Operation::ObserveSpaceExpiry,
        Actor::System
    ));
}

#[test]
fn u_join_gates_and_old_manifest_base() {
    let f = Fixture::new();
    for flag in 0..2 {
        let (mut before, mut after) = r_example(&f, Operation::MemberJoined).unwrap();
        if flag == 0 {
            before.member_add_allowed = false;
            after.member_add_allowed = false;
        } else {
            before.cloud_phase = 1;
            after.cloud_phase = 1;
        }
        assert!(!r_check(
            &f,
            &before,
            &after,
            Operation::MemberJoined,
            Actor::System
        ));
    }
}

#[test]
fn u_member_cannot_mint_from_manifest_preceding_join() {
    let f = Fixture::new();
    let keys = f.keys();
    let boot = Bootstrap::Fresh;
    let mut j = Journey::new(&f);
    j.manifest(&f.owner, owner_actor(&f));
    j.join();
    let registry = j.registry(&keys, &boot);
    let v = j.verifier(&keys, &boot, &registry);
    let mut local = closed::LocalTrust::default();
    let old = v
        .checkpoint(&mut local, &j.steps(), &peer_sign(&f.peer, j.last()))
        .unwrap();
    let mut row = Some(row_for(old.latest(), f.member.public(), MEMBER_ACCOUNT, 2));
    let tx = closed::Transaction::fixture_begin(&mut row);
    assert!(
        v.write_base(&local, &old, tx.mint(f.member.public()).unwrap())
            .is_err()
    );
}

#[test]
fn u_reconciliation_approval_is_one_time_across_local_markers() {
    let f = Fixture::new();
    let keys = f.keys();
    let boot = Bootstrap::Fresh;
    let j = Journey::base(&f);
    let registry = j.registry(&keys, &boot);
    let v = j.verifier(&keys, &boot, &registry);
    let mut selected = j.last().clone();
    selected.observed_at += 1;
    resign_v2(&f, &mut selected);
    let mut steps = j.steps();
    steps.last_mut().unwrap().receipt = &selected;
    for attempt in 0..2 {
        let mut local = closed::LocalTrust::default();
        let old = v
            .checkpoint(&mut local, &j.steps(), &peer_sign(&f.peer, j.last()))
            .unwrap();
        let hold = v.begin_reconciliation(&mut local, &old, &selected).unwrap();
        let auth =
            closed::ResolutionAuthority::from_fixture_checked_reauth(closed::Reauth::fixture(
                f.chain.chain_account,
                f.owner.public().device(),
                [92; 16],
                old.latest(),
                &selected,
            ));
        let approval = closed::fixture_approve(&f.peer, old.latest(), &selected, &auth);
        assert_eq!(
            v.reconcile(&mut local, hold, &steps, auth, &approval)
                .is_ok(),
            attempt == 0
        );
    }
}

#[test]
fn u_unanchored_existing_space_cannot_bootstrap_as_fresh() {
    let f = Fixture::new();
    let j = Journey::base(&f);
    let mut after = j.snap().clone();
    after.fence = bumped(after.fence, Operation::UpgradeLegacy.rule().delta);
    after.intent = intent(Operation::UpgradeLegacy, 1, Actor::System);
    let r = signed_receipt(&f, 1, &after, LegacyBootstrap, None, None);
    assert!(check_bootstrap(&Bootstrap::LegacyUnanchored, &after, &r).is_err());
    assert!(check_bootstrap(&Bootstrap::Fresh, &after, &r).is_err());
}

// Hand-written actor oracle: existing R role table plus the two bootstrap
// rows. Non-receipt outcomes never enter the receipt transition verifier.
#[test]
#[allow(clippy::too_many_lines)]
fn u_each_actor_operation_and_block_reason() {
    use Operation::*;
    let f = Fixture::new();
    let outsider = DeviceIdentity::generate(DeviceId::new([97; 16]).unwrap()).unwrap();
    let secondary = DeviceIdentity::generate(DeviceId::new([96; 16]).unwrap()).unwrap();
    let actors = [
        Actor::System,
        owner_actor(&f),
        member_actor(&f),
        Actor::Device {
            account: [97; 16],
            device: outsider.public().device(),
        },
        Actor::Device {
            account: f.chain.chain_account,
            device: secondary.public().device(),
        },
    ];
    let j = Journey::base(&f);
    let mut count = 0;
    for &op in OPERATIONS {
        for (index, actor) in actors.iter().copied().enumerate() {
            let role = match op {
                Create => index == 1,
                UpgradeLegacy => index == 0,
                _ => r_actor_expected(op, index),
            };
            for phase in 0..=DELETED {
                for reason in 0..13 {
                    let mut b = j.snap().clone();
                    b.phase = phase;
                    b.devices.push(DeviceFact {
                        account: b.owner,
                        key: secondary.public(),
                        primary: false,
                    });
                    match reason {
                        0 => {}
                        1 => {
                            b.account_cuts.insert(b.owner);
                        }
                        2 => {
                            b.account_cuts.insert(MEMBER_ACCOUNT);
                        }
                        3 => {
                            b.device_fences
                                .insert((b.owner, *f.owner.public().device().as_bytes()));
                        }
                        4 => {
                            b.device_fences
                                .insert((MEMBER_ACCOUNT, *f.member.public().device().as_bytes()));
                        }
                        5 => b.security_lock = true,
                        6 => b.cloud_lock = true,
                        7 => b.expired = true,
                        8 => b.over_limit = true,
                        9 => b.cloud_phase = 1,
                        10 => b.member_add_allowed = false,
                        11 => {
                            b.devices.truncate(1);
                        }
                        12 => {
                            b.devices[0].primary = false;
                        }
                        _ => unreachable!(),
                    }
                    let admitted = if op.rule().event.is_none() {
                        // StateOnly forgery even with a legal actor never emits a receipt.
                        assert!(!r_check(&f, &b, &b, op, actor));
                        false
                    } else {
                        let mut permitted = role;
                        if index != 0 {
                            permitted &= match reason {
                                1 => {
                                    index == 2
                                        && matches!(
                                            (op, phase),
                                            (BeginTransferCopy, CLOSURE)
                                                | (CommitTransfer, CLOSURE_COPY)
                                        )
                                }
                                2 | 4 | 11 => index != 2,
                                3 | 12 => index != 1,
                                _ => true,
                            };
                            if matches!(
                                op,
                                UploadCommit
                                    | ManifestReconcile
                                    | ItemRequestDeletion
                                    | ItemRestore
                                    | ItemWithdrawOnLeave
                            ) {
                                permitted &=
                                    matches!(phase, OPEN | WAITING) && !(5..=9).contains(&reason);
                                if matches!(op, UploadCommit | ManifestReconcile) && index == 2 {
                                    permitted &= reason != 10;
                                }
                            }
                        }
                        assert_eq!(
                            actor_matches(intent(op, 9, actor), &b, op.rule()),
                            permitted,
                            "{op:?}/{index}/{phase}/{reason}"
                        );
                        permitted
                    };
                    let _ = admitted;
                    count += 1;
                }
            }
        }
    }
    assert_eq!(count, OPERATIONS.len() * 5 * 8 * 13);
    println!("U actor/op/phase/block reason: {count} cases");
}

#[test]
#[allow(clippy::too_many_lines)]
fn u_config_deadline_directions_and_evidence() {
    let f = Fixture::new();
    let (b, base) = r_example(&f, Operation::ConfigChange).unwrap();
    let Some(TransitionEvidence::Configuration(e)) = base.evidence else {
        unreachable!()
    };
    let check = |prior: &SnapshotV2<'_>, after: &SnapshotV2<'_>| {
        r_check(&f, prior, after, Operation::ConfigChange, owner_actor(&f))
    };
    assert!(check(&b, &base));
    // The before-deadline domain allows either direction and removing the limit.
    for deadline in [Some(9000), Some(11000), None] {
        let mut a = base.clone();
        let mut ev = e;
        ev.proposed = deadline.map(|seconds| ExpiryTerm {
            origin: ExpiryOrigin::Creation,
            seconds,
        });
        a.policy_deadline = deadline;
        a.expiry_term = ev.proposed;
        a.evidence = Some(TransitionEvidence::Configuration(ev));
        assert!(check(&b, &a));
    }
    for axis in 0..12 {
        let mut prior = b.clone();
        let mut after = base.clone();
        let mut bad = e;
        match axis {
            0 => {
                after.evidence = None;
                assert!(!check(&prior, &after));
                continue;
            }
            1 => bad.created_at = 101,
            2 => bad.joined_at = None,
            3 => bad.joined_at = Some(101),
            4 => {
                bad.prior = Some(ExpiryTerm {
                    origin: ExpiryOrigin::Creation,
                    seconds: 9999,
                });
            }
            5 => {
                bad.proposed = Some(ExpiryTerm {
                    origin: ExpiryOrigin::Creation,
                    seconds: 9999,
                });
            }
            6 => {
                prior.expired = true;
                after.expired = true;
            }
            7 => {
                bad.now = 10000;
                bad.proposed = Some(ExpiryTerm {
                    origin: ExpiryOrigin::Creation,
                    seconds: 11000,
                });
                after.policy_deadline = Some(11000);
            }
            8 => {
                bad.proposed = Some(ExpiryTerm {
                    origin: ExpiryOrigin::Creation,
                    seconds: 100,
                });
                after.policy_deadline = Some(100);
            }
            9 => {
                bad.proposed = Some(ExpiryTerm {
                    origin: ExpiryOrigin::Join,
                    seconds: 9990,
                });
            }
            10 => {
                bad.created_at = 1;
                bad.prior = Some(ExpiryTerm {
                    origin: ExpiryOrigin::Creation,
                    seconds: u64::MAX,
                });
            }
            11 => {
                bad.proposed = Some(ExpiryTerm {
                    origin: ExpiryOrigin::Creation,
                    seconds: 0,
                });
                after.policy_deadline = None;
            }
            _ => unreachable!(),
        }
        after.evidence = Some(TransitionEvidence::Configuration(bad));
        assert!(!check(&prior, &after), "config reason {axis}");
    }
    // Once joined, adding a previously absent deadline is only FromJoin.
    let mut prior = b.clone();
    prior.policy_deadline = None;
    prior.expiry_term = None;
    let mut after = base.clone();
    after.policy_deadline = Some(10000);
    let mut ev = e;
    ev.prior = None;
    after.evidence = Some(TransitionEvidence::Configuration(ev));
    assert!(!check(&prior, &after));
    ev.proposed = Some(ExpiryTerm {
        origin: ExpiryOrigin::Join,
        seconds: 9990,
    });
    after.expiry_term = ev.proposed;
    after.evidence = Some(TransitionEvidence::Configuration(ev));
    assert!(check(&prior, &after));
}

#[test]
#[allow(clippy::too_many_lines)]
fn u_transfer_independent_facts_and_both_quota_axes() {
    let f = Fixture::new();
    let (b, base) = r_example(&f, Operation::CommitTransfer).unwrap();
    let Some(TransitionEvidence::Transfer(e)) = base.evidence else {
        unreachable!()
    };
    let check = |after: &SnapshotV2<'_>| {
        r_check(&f, &b, after, Operation::CommitTransfer, member_actor(&f))
    };
    assert!(check(&base));
    for axis in 0..16 {
        let mut after = base.clone();
        let mut bad = e;
        match axis {
            0 => {
                after.evidence = None;
                assert!(!check(&after));
                continue;
            }
            1 => bad.former_owner = [42; 16],
            2 => bad.source = [42; 16],
            3 => bad.recipient = [43; 16],
            4 => {
                bad.destination = [0; 16];
                after.storage = [0; 16];
            }
            5 => bad.verified_copy = false,
            6 => bad.authorized_storage = false,
            7 => bad.verified_bytes -= 1,
            8 => bad.used_after -= 1,
            9 => bad.observed_at = bad.now + 1,
            10 => bad.valid_until = bad.now,
            11 => bad.valid_until = bad.observed_at + 901,
            12 => {
                bad.deadline = Some(bad.now);
                after.policy_deadline = bad.deadline;
            }
            13 => after.policy_deadline = Some(12000),
            14 => after.over_limit = true,
            15 => after.storage = [42; 16],
            _ => unreachable!(),
        }
        after.evidence = Some(TransitionEvidence::Transfer(bad));
        assert!(!check(&after), "transfer reason {axis}");
    }
    // Quota threshold exact: used == limit not over; owned == max over.
    for (used, owned, expected) in [
        (1000, 0, false),
        (1001, 0, true),
        (1000, 1, true),
        (1001, 1, true),
    ] {
        let mut after = base.clone();
        let mut ev = e;
        ev.used_after = used;
        ev.owned_before = owned;
        after.evidence = Some(TransitionEvidence::Transfer(ev));
        after.over_limit = expected;
        assert!(check(&after));
        after.over_limit = !expected;
        assert!(!check(&after));
    }
    // Explicit unlimited is not absent witness, but cannot erase an existing limit.
    let mut after = base.clone();
    let mut ev = e;
    ev.deadline = None;
    after.policy_deadline = None;
    after.expiry_term = None;
    after.evidence = Some(TransitionEvidence::Transfer(ev));
    assert!(!check(&after));
    let mut unlimited = b.clone();
    unlimited.policy_deadline = None;
    unlimited.expiry_term = None;
    assert!(r_check(
        &f,
        &unlimited,
        &after,
        Operation::CommitTransfer,
        member_actor(&f)
    ));
}

#[test]
fn u_expiry_recover_stays_write_blocked() {
    use Operation::*;
    let f = Fixture::new();
    let (b, mut expired) = r_example(&f, ObserveSpaceExpiry).unwrap();
    expired.phase = RECOVERY;
    assert!(r_check(&f, &b, &expired, ObserveSpaceExpiry, Actor::System));
    let mut recovered = expired.clone();
    recovered.phase = OPEN;
    assert!(r_check(
        &f,
        &expired,
        &recovered,
        RecoverKeep,
        owner_actor(&f)
    ));
    assert!(!recovered.can_write(b.owner, f.owner.public().device()));
    assert!(!recovered.can_write(MEMBER_ACCOUNT, f.member.public().device()));
    recovered.expired = false;
    assert!(!r_check(
        &f,
        &expired,
        &recovered,
        RecoverKeep,
        owner_actor(&f)
    ));
}

#[test]
fn u_join_owner_must_publish_current_membership_before_member_writes() {
    let f = Fixture::new();
    let keys = f.keys();
    let boot = Bootstrap::Fresh;
    let mut j = Journey::new(&f);
    j.manifest(&f.owner, owner_actor(&f));
    j.join();
    let registry = j.registry(&keys, &boot);
    let mut local = closed::LocalTrust::default();
    let v = j.verifier(&keys, &boot, &registry);
    let old = v
        .checkpoint(&mut local, &j.steps(), &peer_sign(&f.peer, j.last()))
        .unwrap();
    j.manifest(&f.member, member_actor(&f));
    let v = j.verifier(&keys, &boot, &registry);
    assert!(v.advance(&mut local, &old, &j.steps()).is_err());
    // Roll back only the synthetic candidate fixture; no trusted marker changed.
    let rejected = j.receipts.pop().unwrap();
    j.history.remove(&rejected.sequence);
    j.bytes.pop();
    j.manifest(&f.owner, owner_actor(&f));
    let v = j.verifier(&keys, &boot, &registry);
    let current = v.advance(&mut local, &old, &j.steps()).unwrap();
    let mut row = Some(row_for(
        current.latest(),
        f.member.public(),
        MEMBER_ACCOUNT,
        2,
    ));
    let tx = closed::Transaction::fixture_begin(&mut row);
    assert!(
        v.write_base(&local, &current, tx.mint(f.member.public()).unwrap())
            .is_ok()
    );
    j.manifest(&f.member, member_actor(&f));
    let v = j.verifier(&keys, &boot, &registry);
    assert!(v.advance(&mut local, &current, &j.steps()).is_ok());
}

#[test]
fn u_evidence_not_allowed_at_genesis_or_unrelated_events() {
    let f = Fixture::new();
    let j = Journey::new(&f);
    let mut bad = j.snap().clone();
    bad.evidence = Some(u_config_evidence());
    let receipt = signed_receipt(&f, 1, &bad, Genesis, None, None);
    assert!(check_bootstrap(&Bootstrap::Fresh, &bad, &receipt).is_err());
    let (b, mut a) = r_example(&f, Operation::ChangeDeleteMode).unwrap();
    a.evidence = Some(u_config_evidence());
    assert!(!r_check(
        &f,
        &b,
        &a,
        Operation::ChangeDeleteMode,
        owner_actor(&f)
    ));
}

#[test]
fn u_join_cut_owner_and_candidate_deny_even_system_observation() {
    let f = Fixture::new();
    for cut in [f.chain.chain_account, MEMBER_ACCOUNT] {
        let (mut b, mut a) = r_example(&f, Operation::MemberJoined).unwrap();
        b.account_cuts.insert(cut);
        a.account_cuts.insert(cut);
        assert!(!r_check(&f, &b, &a, Operation::MemberJoined, Actor::System));
    }
}

#[test]
fn u_configuration_evidence_time_and_duration_isolated() {
    let f = Fixture::new();
    let (mut b, mut a) = r_example(&f, Operation::ConfigChange).unwrap();
    let Some(TransitionEvidence::Configuration(mut ev)) = a.evidence else {
        unreachable!()
    };
    b.member = None;
    b.expiry_joined_at = None;
    b.devices.truncate(1);
    a.member = None;
    a.expiry_joined_at = None;
    a.devices.truncate(1);
    b.policy_deadline = Some(10200);
    a.policy_deadline = b.policy_deadline;
    b.expiry_created_at = 200;
    a.expiry_created_at = 200;
    ev.joined_at = None;
    ev.created_at = 200;
    ev.now = 100;
    assert!(!ev.permits(&b, &a)); // otherwise coherent future deadlines
    ev.created_at = 0;
    b.expiry_created_at = 0;
    a.expiry_created_at = 0;
    b.policy_deadline = None;
    a.policy_deadline = None;
    b.expiry_term = None;
    ev.prior = None;
    ev.proposed = Some(ExpiryTerm {
        origin: ExpiryOrigin::Join,
        seconds: 0,
    });
    a.expiry_term = ev.proposed;
    assert!(!ev.permits(&b, &a));
    ev.proposed = Some(ExpiryTerm {
        origin: ExpiryOrigin::Join,
        seconds: 1,
    });
    a.expiry_term = ev.proposed;
    assert!(ev.permits(&b, &a));
    let (mut b, mut a) = r_example(&f, Operation::ConfigChange).unwrap();
    let Some(TransitionEvidence::Configuration(mut ev)) = a.evidence else {
        unreachable!()
    };
    ev.created_at = 10;
    ev.prior = Some(ExpiryTerm {
        origin: ExpiryOrigin::Creation,
        seconds: 9990,
    });
    ev.proposed = ev.prior;
    b.expiry_created_at = 10;
    a.expiry_created_at = 10;
    b.expiry_term = ev.prior;
    a.expiry_term = ev.proposed;
    ev.joined_at = Some(9);
    b.expiry_joined_at = ev.joined_at;
    a.expiry_joined_at = ev.joined_at;
    assert!(!ev.permits(&b, &a));
    ev.joined_at = Some(10);
    b.expiry_joined_at = ev.joined_at;
    a.expiry_joined_at = ev.joined_at;
    assert!(ev.permits(&b, &a));
    ev.created_at = u64::MAX;
    assert!(
        ev.deadline(Some(ExpiryTerm {
            origin: ExpiryOrigin::Creation,
            seconds: 1
        }))
        .is_err()
    );
}

#[test]
fn u_state_hash_binds_each_transition_evidence_field() {
    let f = Fixture::new();
    let (_, base) = r_example(&f, Operation::CommitTransfer).unwrap();
    let h = base.hashes().unwrap();
    let Some(TransitionEvidence::Transfer(e)) = base.evidence else {
        unreachable!()
    };
    for axis in 0..17 {
        let mut a = base.clone();
        let mut bad = e;
        match axis {
            0 => bad.former_owner[0] ^= 1,
            1 => bad.source[0] ^= 1,
            2 => bad.recipient[0] ^= 1,
            3 => bad.destination[0] ^= 1,
            4 => bad.verified_copy = false,
            5 => bad.authorized_storage = false,
            6 => bad.required_bytes += 1,
            7 => bad.verified_bytes += 1,
            8 => bad.observed_at += 1,
            9 => bad.valid_until += 1,
            10 => bad.now += 1,
            11 => bad.deadline = None,
            12 => bad.used_after += 1,
            13 => bad.limit += 1,
            14 => bad.owned_before += 1,
            15 => bad.max_owned += 1,
            16 => bad.deadline = Some(11000),
            _ => unreachable!(),
        }
        a.evidence = Some(TransitionEvidence::Transfer(bad));
        assert_ne!(a.hashes().unwrap(), h, "transfer hash {axis}");
    }
    let (_, base) = r_example(&f, Operation::ConfigChange).unwrap();
    let h = base.hashes().unwrap();
    let Some(TransitionEvidence::Configuration(e)) = base.evidence else {
        unreachable!()
    };
    for axis in 0..10 {
        let mut a = base.clone();
        let mut bad = e;
        match axis {
            0 => bad.now += 1,
            1 => bad.created_at += 1,
            2 => bad.joined_at = None,
            3 => bad.joined_at = Some(11),
            4 => bad.prior = None,
            5 => bad.proposed = None,
            6 => bad.prior.as_mut().unwrap().seconds += 1,
            7 => bad.proposed.as_mut().unwrap().seconds += 1,
            8 => bad.proposed.as_mut().unwrap().origin = ExpiryOrigin::Join,
            9 => bad.prior.as_mut().unwrap().origin = ExpiryOrigin::Join,
            _ => unreachable!(),
        }
        a.evidence = Some(TransitionEvidence::Configuration(bad));
        assert_ne!(a.hashes().unwrap(), h, "config hash {axis}");
    }
}

#[test]
fn u_resolution_cut_actor_and_fenced_device_never_approve() {
    let f = Fixture::new();
    let keys = f.keys();
    let boot = Bootstrap::Fresh;
    for reason in 0..2 {
        let mut j = Journey::base(&f);
        if reason == 0 {
            j.push_state(Operation::AccountAuthorityCut, Actor::System, |s| {
                s.account_cuts.insert(s.owner);
            });
        } else {
            j.push_state(Operation::ExternalDeviceFence, Actor::System, |s| {
                s.device_fences
                    .insert((s.owner, *f.owner.public().device().as_bytes()));
            });
        }
        let registry = j.registry(&keys, &boot);
        let v = j.verifier(&keys, &boot, &registry);
        let mut local = closed::LocalTrust::default();
        let old = v
            .checkpoint(&mut local, &j.steps(), &peer_sign(&f.peer, j.last()))
            .unwrap();
        let mut selected = j.last().clone();
        selected.observed_at += 1;
        resign_v2(&f, &mut selected);
        let mut steps = j.steps();
        steps.last_mut().unwrap().receipt = &selected;
        let hold = v.begin_reconciliation(&mut local, &old, &selected).unwrap();
        let auth =
            closed::ResolutionAuthority::from_fixture_checked_reauth(closed::Reauth::fixture(
                f.chain.chain_account,
                f.owner.public().device(),
                [91; 16],
                old.latest(),
                &selected,
            ));
        let approval = closed::fixture_approve(&f.peer, old.latest(), &selected, &auth);
        assert!(
            v.reconcile(&mut local, hold, &steps, auth, &approval)
                .is_err()
        );
    }
}

#[test]
fn v0_from_join_must_not_vanish() {
    let f = Fixture::new();
    let (mut before, mut configured) = r_example(&f, Operation::ConfigChange).unwrap();
    before.member = None;
    before.expiry_joined_at = None;
    before.devices.truncate(1);
    configured.member = None;
    configured.expiry_joined_at = None;
    configured.devices.truncate(1);
    configured.policy_deadline = None;
    configured.expiry_term = Some(ExpiryTerm {
        origin: ExpiryOrigin::Join,
        seconds: 500,
    });
    configured.evidence = Some(TransitionEvidence::Configuration(ConfigEvidence {
        now: 100,
        created_at: 0,
        joined_at: None,
        prior: Some(ExpiryTerm {
            origin: ExpiryOrigin::Creation,
            seconds: 10_000,
        }),
        proposed: Some(ExpiryTerm {
            origin: ExpiryOrigin::Join,
            seconds: 500,
        }),
    }));
    assert!(r_check(
        &f,
        &before,
        &configured,
        Operation::ConfigChange,
        owner_actor(&f)
    ));
    let mut joined = configured.clone();
    joined.evidence = Some(TransitionEvidence::Join(JoinEvidence {
        member: MEMBER_ACCOUNT,
        created_at: 0,
        joined_at: 200,
        now: 201,
    }));
    joined.expiry_joined_at = Some(200);
    joined.member = Some(MEMBER_ACCOUNT);
    joined.devices.push(member_fact(&f));
    assert!(
        !r_check(
            &f,
            &configured,
            &joined,
            Operation::MemberJoined,
            Actor::System
        ),
        "FromJoin cannot silently remain without a deadline after join"
    );
    joined.policy_deadline = Some(700);
    assert!(r_check(
        &f,
        &configured,
        &joined,
        Operation::MemberJoined,
        Actor::System
    ));
}

fn v0_configured(f: &Fixture, term: Option<ExpiryTerm>, joined: bool) -> SnapshotV2<'_> {
    let mut s = fresh_snapshot(f);
    s.expiry_term = term;
    s.expiry_joined_at = joined.then_some(10);
    s.policy_deadline = term.and_then(|t| match t.origin {
        ExpiryOrigin::Creation => Some(t.seconds),
        ExpiryOrigin::Join => joined.then_some(10 + t.seconds),
    });
    if joined {
        s.member = Some(MEMBER_ACCOUNT);
        s.devices.push(member_fact(f));
    }
    s
}

fn v0_term(origin: ExpiryOrigin, seconds: u64) -> ExpiryTerm {
    ExpiryTerm { origin, seconds }
}

#[test]
#[allow(clippy::too_many_lines)]
fn v0_expiry_membership_operation_matrix() {
    use Operation::*;
    let f = Fixture::new();
    let actors = [Actor::System, owner_actor(&f), member_actor(&f)];
    let mut cases = 0;
    let mut yes = 0;
    for term in [
        None,
        Some(v0_term(ExpiryOrigin::Creation, 10_000)),
        Some(v0_term(ExpiryOrigin::Join, 10_000)),
    ] {
        for joined in [false, true] {
            let seed = v0_configured(&f, term, joined);
            for &op in OPERATIONS {
                if matches!(op, Create | UpgradeLegacy) {
                    // Bootstrap is checked independently from transition admission.
                    let mut root = seed.clone();
                    root.intent = intent(op, 1, owner_actor(&f));
                    let accepted = op == Create && !joined;
                    if op == Create {
                        let r = signed_receipt(&f, 1, &root, Genesis, None, None);
                        assert_eq!(
                            check_bootstrap(&Bootstrap::Fresh, &root, &r).is_ok(),
                            accepted
                        );
                    } else {
                        let r = signed_receipt(&f, 1, &root, LegacyBootstrap, None, None);
                        assert!(check_bootstrap(&Bootstrap::LegacyUnanchored, &root, &r).is_err());
                    }
                    cases += 1;
                    yes += usize::from(accepted);
                    continue;
                }
                let sample = r_example(&f, op);
                let (mut b, mut a) = sample
                    .clone()
                    .unwrap_or_else(|| (seed.clone(), seed.clone()));
                b.member = seed.member;
                b.devices = seed.devices.clone();
                b.expiry_term = term;
                b.expiry_joined_at = seed.expiry_joined_at;
                b.policy_deadline = seed.policy_deadline;
                b.expiry_ever_departed = false;
                a.expiry_term = term;
                a.expiry_joined_at = seed.expiry_joined_at;
                a.policy_deadline = seed.policy_deadline;
                a.expiry_extension_deadline = None;
                a.expiry_ever_departed = false;
                // Start each representative legal operation from the selected
                // membership axis, then apply its declared effects independently.
                match op {
                    MemberJoined => {
                        a.member = Some(MEMBER_ACCOUNT);
                        a.devices = vec![owner_fact(&f), member_fact(&f)];
                        a.expiry_joined_at = Some(10);
                        a.evidence = Some(u_join_evidence());
                        if term.is_some_and(|t| t.origin == ExpiryOrigin::Join) {
                            a.policy_deadline = Some(10 + term.unwrap().seconds);
                        }
                    }
                    RecoverRemove
                    | MemberDeparted
                    | SystemDepartureAccountClosed
                    | SystemDepartureBeforeDelete
                    | CommitTransfer => {
                        a.member = None;
                        a.expiry_ever_departed = joined;
                        if term.is_some_and(|t| t.origin == ExpiryOrigin::Join) && joined {
                            a.policy_deadline = None;
                            a.expiry_departed_at = Some(100);
                            if op != CommitTransfer {
                                a.evidence = Some(TransitionEvidence::Departure { now: 100 });
                            }
                        }
                        if op == CommitTransfer {
                            let Some(TransitionEvidence::Transfer(mut e)) = a.evidence else {
                                unreachable!()
                            };
                            e.deadline = seed.policy_deadline;
                            a.evidence = Some(TransitionEvidence::Transfer(e));
                        }
                    }
                    _ => {
                        a.member = seed.member;
                        a.devices
                            .retain(|d| d.account == a.owner || Some(d.account) == a.member);
                        if op == ExtendSpace {
                            a.policy_deadline = Some(20_000);
                            a.expiry_extension_deadline = a.policy_deadline;
                        }
                        if op == ConfigChange {
                            a.evidence = Some(TransitionEvidence::Configuration(ConfigEvidence {
                                now: 100,
                                created_at: 0,
                                joined_at: seed.expiry_joined_at,
                                prior: term,
                                proposed: term,
                            }));
                        }
                    }
                }
                // A finite, compiled set of legal R fixtures plus all rejected
                // operations. Actor selection is separately checked by R/U.
                let needs_member = matches!(
                    op,
                    RecoverRemove
                        | RequestTransfer
                        | BeginTransferCopy
                        | CommitTransfer
                        | BeginAccountClosureTransfer
                        | MemberDeparted
                        | SystemDepartureAccountClosed
                        | SystemDepartureBeforeDelete
                        | ItemWithdrawOnLeave
                );
                let allowed = sample.is_some()
                    && !(needs_member && !joined || op == MemberJoined && joined)
                    && (!matches!(op, ObserveSpaceExpiry | ExtendSpace)
                        || seed.policy_deadline.is_some());
                let actor = (0..actors.len())
                    .find(|&i| r_actor_expected(op, i))
                    .map_or(Actor::System, |i| actors[i]);
                assert_eq!(
                    r_check(&f, &b, &a, op, actor),
                    allowed,
                    "{term:?}/{joined}/{op:?}"
                );
                cases += 1;
                yes += usize::from(allowed);
                // Every otherwise accepted transition must reject a smuggled
                // origin/term or a missing absolute deadline (when present).
                if allowed {
                    let mut bad = a.clone();
                    bad.expiry_term = Some(v0_term(ExpiryOrigin::Creation, 1));
                    assert!(!r_check(&f, &b, &bad, op, actor), "term smuggling {op:?}");
                    if a.policy_deadline.is_some() {
                        bad = a.clone();
                        bad.policy_deadline = None;
                        assert!(
                            !r_check(&f, &b, &bad, op, actor),
                            "deadline smuggling {op:?}"
                        );
                    }
                }
            }
        }
    }
    assert_eq!(cases, OPERATIONS.len() * 6);
    println!("V0 expiry × joined × operation: {cases} cases, {yes} admitted");
}

#[test]
fn v0_join_evidence_bound_time_and_hash() {
    let f = Fixture::new();
    let before = v0_configured(&f, Some(v0_term(ExpiryOrigin::Join, 500)), false);
    let mut after = before.clone();
    after.member = Some(MEMBER_ACCOUNT);
    after.devices.push(member_fact(&f));
    after.expiry_joined_at = Some(200);
    after.policy_deadline = Some(700);
    let good = JoinEvidence {
        member: MEMBER_ACCOUNT,
        created_at: 0,
        joined_at: 200,
        now: 201,
    };
    after.evidence = Some(TransitionEvidence::Join(good));
    let check =
        |a: &SnapshotV2<'_>| r_check(&f, &before, a, Operation::MemberJoined, Actor::System);
    assert!(check(&after));
    let hash = after.hashes().unwrap();
    for axis in 0..4 {
        let mut bad = good;
        match axis {
            0 => bad.member = [99; 16],
            1 => bad.created_at = 1,
            2 => bad.joined_at = 202,
            3 => bad.now = 700,
            _ => unreachable!(),
        }
        let mut a = after.clone();
        a.evidence = Some(TransitionEvidence::Join(bad));
        assert_ne!(a.hashes().unwrap().2, hash.2);
        assert!(
            bad.deadline(&before, MEMBER_ACCOUNT).is_err(),
            "join evidence {axis}"
        );
        assert!(!check(&a));
    }
    let mut a = after.clone();
    a.evidence = None;
    assert!(!check(&a));
    a = after.clone();
    a.policy_deadline = Some(701);
    assert!(!check(&a));
    // Independent evidence checks before arithmetic and strict deadline boundary.
    let mut b = before.clone();
    b.expiry_created_at = 100;
    let early = JoinEvidence {
        created_at: 100,
        joined_at: 99,
        ..good
    };
    assert!(early.deadline(&b, MEMBER_ACCOUNT).is_err());
    b.expiry_term = Some(v0_term(ExpiryOrigin::Join, u64::MAX));
    assert!(
        JoinEvidence {
            created_at: 100,
            ..good
        }
        .deadline(&b, MEMBER_ACCOUNT)
        .is_err()
    );
    b.expiry_term = Some(v0_term(ExpiryOrigin::Join, 0));
    assert_eq!(
        JoinEvidence {
            created_at: 100,
            ..good
        }
        .deadline(&b, MEMBER_ACCOUNT),
        Err(Error::ContextMismatch)
    );
    let old = v0_configured(&f, Some(v0_term(ExpiryOrigin::Creation, 200)), false);
    assert!(good.deadline(&old, MEMBER_ACCOUNT).is_err());
    assert_eq!(
        JoinEvidence {
            now: 199,
            joined_at: 198,
            ..good
        }
        .deadline(&old, MEMBER_ACCOUNT),
        Ok(Some(200))
    );
}

#[test]
fn v0_prior_term_is_not_inferred_from_none() {
    let f = Fixture::new();
    let before = v0_configured(&f, Some(v0_term(ExpiryOrigin::Join, 500)), false);
    let mut after = before.clone();
    after.config_root = [99; 32];
    let good = ConfigEvidence {
        now: 100,
        created_at: 0,
        joined_at: None,
        prior: before.expiry_term,
        proposed: after.expiry_term,
    };
    after.evidence = Some(TransitionEvidence::Configuration(good));
    let check =
        |a: &SnapshotV2<'_>| r_check(&f, &before, a, Operation::ConfigChange, owner_actor(&f));
    assert!(check(&after));
    for prior in [None, Some(v0_term(ExpiryOrigin::Join, 501))] {
        let mut a = after.clone();
        a.evidence = Some(TransitionEvidence::Configuration(ConfigEvidence {
            prior,
            ..good
        }));
        assert!(!check(&a));
    }
    let mut a = after.clone();
    a.evidence = Some(TransitionEvidence::Configuration(ConfigEvidence {
        proposed: None,
        ..good
    }));
    assert!(!check(&a));
    // Legitimately remove the limit only when both independently witnessed
    // old/new term and durable new state agree, not from deadline None alone.
    a.expiry_term = None;
    assert!(check(&a));
    assert_ne!(a.hashes().unwrap().0, before.hashes().unwrap().0);
}

#[test]
fn v0_departure_rejoin_transfer_keep_or_deny_deadline() {
    use Operation::*;
    let f = Fixture::new();
    for term in [
        None,
        Some(v0_term(ExpiryOrigin::Creation, 10_000)),
        Some(v0_term(ExpiryOrigin::Join, 10_000)),
    ] {
        let b = v0_configured(&f, term, true);
        let mut a = b.clone();
        a.devices.truncate(1);
        a.member = None;
        a.expiry_ever_departed = true;
        let from_join = term.is_some_and(|t| t.origin == ExpiryOrigin::Join);
        if from_join {
            a.policy_deadline = None;
            a.expiry_departed_at = Some(100);
            a.evidence = Some(TransitionEvidence::Departure { now: 100 });
        }
        assert!(r_check(&f, &b, &a, MemberDeparted, Actor::System));
        let mut replacement = a.clone();
        replacement.member = Some(MEMBER_ACCOUNT);
        replacement.devices.push(member_fact(&f));
        replacement.expiry_joined_at = Some(200);
        replacement.evidence = Some(TransitionEvidence::Join(JoinEvidence {
            member: MEMBER_ACCOUNT,
            created_at: 0,
            joined_at: 200,
            now: 201,
        }));
        if from_join {
            // Live departure resets clock; new member starts a new term.
            replacement.policy_deadline = Some(10_200);
            assert!(a.can_write(a.owner, f.owner.public().device()));
        }
        assert!(r_check(&f, &a, &replacement, MemberJoined, Actor::System));
        let mut bad = replacement.clone();
        bad.expiry_ever_departed = false;
        assert!(!r_check(&f, &a, &bad, MemberJoined, Actor::System));
        // Transfer / recover may not erase the historical configuration or deadline.
        let mut recovery = b.clone();
        recovery.phase = RECOVERY;
        let mut recovered = a.clone();
        recovered.phase = OPEN;
        assert!(r_check(
            &f,
            &recovery,
            &recovered,
            RecoverRemove,
            owner_actor(&f)
        ));
        let mut invalid = recovered.clone();
        invalid.expiry_term = None;
        invalid.policy_deadline = None;
        if term.is_some() {
            assert!(!r_check(
                &f,
                &recovery,
                &invalid,
                RecoverRemove,
                owner_actor(&f)
            ));
        }
    }
}

#[test]
fn v0_config_join_readback_full_chain() {
    let f = Fixture::new();
    let mut j = Journey::new(&f);
    let keys = f.keys();
    let boot = Bootstrap::Fresh;
    let term = Some(v0_term(ExpiryOrigin::Join, 500));
    j.push_state(Operation::ConfigChange, owner_actor(&f), |s| {
        s.evidence = Some(TransitionEvidence::Configuration(ConfigEvidence {
            now: 100,
            created_at: 0,
            joined_at: None,
            prior: s.expiry_term,
            proposed: term,
        }));
        s.expiry_term = term;
        s.policy_deadline = None;
        s.config_root = [91; 32];
    });
    let registry = j.registry(&keys, &boot);
    let mut local = closed::LocalTrust::default();
    let old = j
        .verifier(&keys, &boot, &registry)
        .checkpoint(&mut local, &j.steps(), &peer_sign(&f.peer, j.last()))
        .unwrap();
    j.push_state(Operation::MemberJoined, Actor::System, |s| {
        s.member = Some(MEMBER_ACCOUNT);
        s.devices.push(member_fact(&f));
        s.expiry_joined_at = Some(200);
        s.policy_deadline = Some(700);
        s.evidence = Some(TransitionEvidence::Join(JoinEvidence {
            member: MEMBER_ACCOUNT,
            created_at: 0,
            joined_at: 200,
            now: 201,
        }));
    });
    let registry = j.registry(&keys, &boot);
    let v = j.verifier(&keys, &boot, &registry);
    assert!(v.advance(&mut local, &old, &j.steps()).is_ok());
    let mut reopened = closed::LocalTrust::default();
    assert!(
        v.checkpoint(&mut reopened, &j.steps(), &peer_sign(&f.peer, j.last()))
            .is_ok()
    );
    // Authentic receipt but different historical term cannot reconstruct it.
    let mut corrupt = j.snap().clone();
    corrupt.expiry_term = None;
    corrupt.policy_deadline = None;
    assert!(snapshot_matches(j.last(), &corrupt).is_err());
    assert_eq!(j.snap().expiry_term, term);
    assert_eq!(j.snap().policy_deadline, Some(700));
}

#[test]
fn v0_durable_policy_hash_each_field_and_inconsistent_snapshot() {
    let f = Fixture::new();
    let before = v0_configured(&f, Some(v0_term(ExpiryOrigin::Join, 500)), false);
    let h = before.hashes().unwrap();
    for axis in 0..6 {
        let mut a = before.clone();
        match axis {
            0 => a.expiry_term = Some(v0_term(ExpiryOrigin::Join, 501)),
            1 => a.expiry_created_at = 1,
            2 => a.expiry_joined_at = Some(20),
            3 => a.expiry_extension_deadline = Some(600),
            4 => a.expiry_ever_departed = true,
            5 => a.expiry_term = Some(v0_term(ExpiryOrigin::Creation, 500)),
            _ => unreachable!(),
        }
        assert_ne!(a.hashes().unwrap().0, h.0, "expiry policy hash axis {axis}");
        assert!(!same_payload(&before, &a), "expiry projection axis {axis}");
    }
    let mut malformed = before.clone();
    malformed.policy_deadline = Some(10);
    let r = signed_receipt(&f, 1, &malformed, Genesis, None, None);
    assert!(snapshot_matches(&r, &malformed).is_err());
    assert!(check_bootstrap(&Bootstrap::Fresh, &malformed, &r).is_err());
    assert!(!malformed.can_write(malformed.owner, f.owner.public().device()));
    let mut a = v0_configured(&f, Some(v0_term(ExpiryOrigin::Creation, 500)), true);
    a.expiry_extension_deadline = Some(500);
    assert!(!a.expiry_consistent()); // extension must actually extend configured deadline
    a.expiry_extension_deadline = Some(501);
    a.policy_deadline = Some(501);
    assert!(a.expiry_consistent());
    a.expiry_term = None;
    assert!(!a.expiry_consistent());
    a = before.clone();
    a.member = Some(MEMBER_ACCOUNT);
    assert!(!a.expiry_consistent());
    a = before.clone();
    a.expiry_joined_at = Some(10);
    a.policy_deadline = Some(510);
    assert!(!a.expiry_consistent());
    a.expiry_ever_departed = true;
    assert!(!a.expiry_consistent());
    a.policy_deadline = None;
    assert!(a.expiry_consistent());
    assert!(a.expiry_known());
}

#[test]
fn v0_independent_configuration_and_join_predicates() {
    let f = Fixture::new();
    let b = v0_configured(&f, None, true);
    let mut a = b.clone();
    a.config_root = [61; 32];
    let e = ConfigEvidence {
        now: 100,
        created_at: 0,
        joined_at: Some(10),
        prior: None,
        proposed: None,
    };
    assert!(e.permits(&b, &a));
    assert!(!ConfigEvidence { created_at: 1, ..e }.permits(&b, &a));
    assert!(
        !ConfigEvidence {
            joined_at: Some(11),
            ..e
        }
        .permits(&b, &a)
    );
    let unjoined = v0_configured(&f, Some(v0_term(ExpiryOrigin::Join, 500)), false);
    let cfg = ConfigEvidence {
        joined_at: None,
        prior: unjoined.expiry_term,
        proposed: unjoined.expiry_term,
        ..e
    };
    assert!(cfg.permits(&unjoined, &unjoined));
    assert!(!ConfigEvidence { prior: None, ..cfg }.permits(&unjoined, &unjoined));
    assert!(
        !ConfigEvidence {
            proposed: None,
            ..cfg
        }
        .permits(&unjoined, &unjoined)
    );
    let mut extended = v0_configured(&f, Some(v0_term(ExpiryOrigin::Creation, 500)), true);
    extended.policy_deadline = Some(600);
    extended.expiry_extension_deadline = Some(600);
    let mut altered = extended.clone();
    altered.expiry_term = Some(v0_term(ExpiryOrigin::Creation, 501));
    let e2 = ConfigEvidence {
        prior: extended.expiry_term,
        proposed: extended.expiry_term,
        ..e
    };
    assert!(e2.permits(&extended, &extended));
    assert!(
        !ConfigEvidence {
            proposed: altered.expiry_term,
            ..e2
        }
        .permits(&extended, &altered)
    );
    let join = JoinEvidence {
        member: MEMBER_ACCOUNT,
        created_at: 0,
        joined_at: 200,
        now: 201,
    };
    let active = v0_configured(&f, Some(v0_term(ExpiryOrigin::Join, 500)), true);
    assert!(join.deadline(&active, MEMBER_ACCOUNT).is_err());
    let mut prior_departed = b.clone();
    prior_departed.member = None;
    prior_departed.expiry_ever_departed = true;
    assert!(
        JoinEvidence {
            joined_at: 9,
            ..join
        }
        .deadline(&prior_departed, MEMBER_ACCOUNT)
        .is_err()
    );
    let mut overflow = unjoined.clone();
    overflow.expiry_term = Some(v0_term(ExpiryOrigin::Join, u64::MAX));
    assert_eq!(
        join.deadline(&overflow, MEMBER_ACCOUNT),
        Err(Error::LimitExceeded)
    );
}

#[test]
fn v0_transfer_and_extension_cannot_replace_configured_term() {
    let f = Fixture::new();
    let (b, a) = r_example(&f, Operation::CommitTransfer).unwrap();
    let Some(TransitionEvidence::Transfer(e)) = a.evidence else {
        unreachable!()
    };
    assert!(e.permits(&b, MEMBER_ACCOUNT));
    assert!(
        !TransferEvidence {
            deadline: None,
            ..e
        }
        .permits(&b, MEMBER_ACCOUNT)
    );
    let mut old = v0_configured(&f, Some(v0_term(ExpiryOrigin::Join, 500)), true);
    old.member = None;
    old.devices.truncate(1);
    old.expiry_ever_departed = true;
    old.expiry_departure_deadline = old.policy_deadline;
    old.expired = true;
    let mut extended = old.clone();
    extended.expired = false;
    extended.policy_deadline = Some(600);
    extended.expiry_extension_deadline = Some(600);
    extended.expiry_departure_deadline = None;
    assert!(r_check(
        &f,
        &old,
        &extended,
        Operation::ExtendSpace,
        owner_actor(&f)
    ));
    old.expiry_term = Some(v0_term(ExpiryOrigin::Creation, 510));
    old.expiry_departure_deadline = None;
    extended.expiry_term = old.expiry_term;
    assert!(r_check(
        &f,
        &old,
        &extended,
        Operation::ExtendSpace,
        owner_actor(&f)
    ));
}

#[test]
fn w_from_join_restarts_after_live_departure() {
    let f = Fixture::new();
    let mut empty = v0_configured(&f, Some(v0_term(ExpiryOrigin::Join, 500)), true);
    empty.member = None;
    empty.devices.truncate(1);
    empty.expiry_ever_departed = true;
    empty.expiry_departed_at = Some(100);
    empty.policy_deadline = None;
    assert!(empty.expiry_consistent());
    assert!(empty.expiry_known());
    assert!(empty.can_write(empty.owner, f.owner.public().device()));
    let join = JoinEvidence {
        member: MEMBER_ACCOUNT,
        created_at: 0,
        joined_at: 200,
        now: 201,
    };
    assert_eq!(join.deadline(&empty, MEMBER_ACCOUNT), Ok(Some(700)));
    assert!(
        JoinEvidence {
            joined_at: 99,
            ..join
        }
        .deadline(&empty, MEMBER_ACCOUNT)
        .is_err()
    );
}

#[test]
#[allow(clippy::too_many_lines)] // Explicit finite cross product and independent negative checks.
fn w_departure_boundary_and_override() {
    use Operation::*;
    let f = Fixture::new();
    for term in [
        None,
        Some(v0_term(ExpiryOrigin::Creation, 510)),
        Some(v0_term(ExpiryOrigin::Join, 500)),
    ] {
        for at in [509, 510, 511] {
            for absolute in [false, true] {
                if absolute && term.is_none() {
                    continue;
                }
                for observed in [false, true] {
                    if observed && term.is_none() {
                        continue;
                    }
                    let mut b = v0_configured(&f, term, true);
                    if absolute {
                        b.expiry_extension_deadline = Some(600);
                        b.policy_deadline = Some(600);
                    }
                    b.expired = observed;
                    let join = term.is_some_and(|t| t.origin == ExpiryOrigin::Join);
                    let old = b.policy_deadline;
                    let latched = join && (observed || old.is_some_and(|d| d <= at));
                    let expected = if join && !latched && !absolute {
                        None
                    } else {
                        old
                    };
                    let mut a = b.clone();
                    a.member = None;
                    a.devices.truncate(1);
                    a.expiry_ever_departed = true;
                    a.policy_deadline = expected;
                    if latched {
                        a.expiry_departure_deadline = old;
                    }
                    if join {
                        a.expiry_departed_at = Some(at);
                        a.evidence = Some(TransitionEvidence::Departure { now: at });
                    }
                    assert!(
                        r_check(&f, &b, &a, MemberDeparted, Actor::System),
                        "{term:?}/{at}/{absolute}/{observed}"
                    );
                    if join {
                        let mut bad = a.clone();
                        bad.evidence = None;
                        assert!(!r_check(&f, &b, &bad, MemberDeparted, Actor::System));
                        bad = a.clone();
                        bad.evidence = Some(TransitionEvidence::Departure { now: 9 });
                        assert!(!r_check(&f, &b, &bad, MemberDeparted, Actor::System));
                        if latched {
                            bad = a.clone();
                            bad.policy_deadline = None;
                            bad.expiry_departure_deadline = None;
                            assert!(!r_check(&f, &b, &bad, MemberDeparted, Actor::System));
                            assert!(!a.can_write(a.owner, f.owner.public().device()));
                        }
                    }
                    let now = at + 1;
                    let mut replacement = a.clone();
                    replacement.member = Some(MEMBER_ACCOUNT);
                    replacement.devices.push(member_fact(&f));
                    replacement.expiry_joined_at = Some(now);
                    replacement.evidence = Some(TransitionEvidence::Join(JoinEvidence {
                        member: MEMBER_ACCOUNT,
                        created_at: 0,
                        joined_at: now,
                        now,
                    }));
                    replacement.policy_deadline = if join && !absolute {
                        Some(now + 500)
                    } else {
                        expected
                    };
                    replacement.expiry_departure_deadline = None;
                    let allow = !observed && !latched && expected.is_none_or(|d| d > now);
                    assert_eq!(
                        r_check(&f, &a, &replacement, MemberJoined, Actor::System),
                        allow
                    );
                    if latched && !observed {
                        let mut expired = a.clone();
                        expired.expired = true;
                        expired.evidence = None;
                        assert!(r_check(&f, &a, &expired, ObserveSpaceExpiry, Actor::System));
                        let mut extended = expired.clone();
                        extended.expired = false;
                        extended.policy_deadline = Some(900);
                        extended.expiry_extension_deadline = Some(900);
                        extended.expiry_departure_deadline = None;
                        assert!(r_check(
                            &f,
                            &expired,
                            &extended,
                            ExtendSpace,
                            owner_actor(&f)
                        ));
                    }
                }
            }
        }
    }
}

#[test]
fn w_latched_projection_and_departure_time_hashes() {
    let f = Fixture::new();
    let mut prior = v0_configured(&f, Some(v0_term(ExpiryOrigin::Join, 500)), true);
    let mut invalid_time = prior.clone();
    assert!(!invalid_time.project_departure_expiry(9));
    prior.member = None;
    prior.devices.truncate(1);
    prior.expiry_ever_departed = true;
    prior.expiry_departed_at = Some(510);
    prior.expiry_departure_deadline = Some(510);
    assert!(prior.expiry_consistent());
    let mut altered = prior.clone();
    altered.expiry_departure_deadline = Some(511);
    assert_ne!(prior.policy_hash(), altered.policy_hash());
    assert!(!same_payload(&prior, &altered));
    altered.policy_deadline = Some(511);
    assert!(!altered.expiry_consistent());
    assert_ne!(prior.policy_hash(), altered.policy_hash());
    assert!(!same_payload(&prior, &altered));
    altered = prior.clone();
    altered.expiry_departed_at = Some(511);
    assert!(altered.expiry_consistent());
    assert_ne!(prior.policy_hash(), altered.policy_hash());
    assert!(!same_payload(&prior, &altered));
    altered = prior.clone();
    altered.expiry_departed_at = Some(9);
    assert!(!altered.expiry_consistent());
    altered = prior.clone();
    altered.expiry_departure_deadline = None;
    altered.policy_deadline = None;
    assert_ne!(prior.policy_hash(), altered.policy_hash());
    assert!(!same_payload(&prior, &altered));
}

#[path = "receipt_fork_oracle.rs"]
mod receipt_fork_oracle;
