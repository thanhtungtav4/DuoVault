//! Typed, in-memory model for the proposed server commit receipt. These
//! encodings are deliberately test-only, NOT DVRC wire vectors or a codec.
//! The authority history and root-authenticated key list are model inputs:
//! neither their distribution nor database durability is implemented here.

use super::*;
use crate::{ContainerId, ContainerKind};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::collections::BTreeMap;

const RECEIPT_SIGN: &[u8] = b"duetvault/test-only/receipt/sign\0";
const METADATA_HASH: &[u8] = b"duetvault/test-only/receipt/metadata\0";
const COMMIT_HASH: &[u8] = b"duetvault/test-only/receipt/commit\0";
const RECEIPT_HASH: &[u8] = b"duetvault/test-only/receipt/hash\0";
const PEER_SIGN: &[u8] = b"duetvault/test-only/receipt/peer\0";
const MEMBERS: &[u8] = b"duetvault/test-only/receipt/members\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ChainIdentity {
    deployment: [u8; 16],
    // Immutable account of chain genesis, not the current owner or recipient.
    chain_account: [u8; 16],
    space: ContainerId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Fence {
    epoch: u64,
    policy: u64,
    membership: u64,
    manifest_version: u64,
    state_version: u64,
    upload_state_version: u64,
}

impl Fence {
    fn monotone_from(self, old: Self) -> bool {
        self.epoch >= old.epoch
            && self.policy >= old.policy
            && self.membership >= old.membership
            && self.manifest_version >= old.manifest_version
            && self.state_version > old.state_version
            && self.upload_state_version >= old.upload_state_version
    }

    fn representable(self) -> bool {
        (1..=u64::from(u32::MAX)).contains(&self.epoch)
            && [
                self.policy,
                self.membership,
                self.manifest_version,
                self.state_version,
                self.upload_state_version,
            ]
            .iter()
            .all(|v| (1..=1_000_000_000).contains(v))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ManifestPosition {
    sequence: u64,
    manifest_version: u64,
    head: Hash,
    entries: Hash,
    prior_head: Hash,
}

impl ManifestPosition {
    fn from_signed(s: &SignedHead, manifest_version: u64) -> Self {
        Self {
            sequence: s.head.sequence,
            manifest_version,
            head: s.hash,
            entries: s.head.entries_hash,
            prior_head: s.head.previous,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum EventKind {
    Manifest,
    StateOnly,
    InvalidateManifest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Commitment {
    fence: Fence,
    current_owner: [u8; 16],
    policy_hash: Hash,
    membership_hash: Hash,
    state_hash: Hash,
    position: ManifestPosition,
    prior_commit: Hash,
    kind: EventKind,
}

#[derive(Clone, Debug)]
struct Receipt {
    chain: ChainIdentity,
    commit_sequence: u64,
    commitment: Commitment,
    // Issuance linkage, deliberately outside the content commitment.
    issuance_parent: Hash,
    signer_device: DeviceId,
    operation: [u8; 16],
    committed_at: u64, // deliberately NOT key validity or freshness authority
    kid: u32,
    sig: [u8; 64],
}

impl Receipt {
    fn well_formed(&self) -> bool {
        self.chain.deployment != [0; 16]
            && self.chain.chain_account != [0; 16]
            && self.commitment.current_owner != [0; 16]
            && self.operation != [0; 16]
            && self.commit_sequence > 0
            && self.commitment.fence.representable()
            && self.commitment.position.sequence > 0
            && self.commitment.position.manifest_version > 0
            && self.commitment.position.manifest_version <= self.commitment.fence.manifest_version
            && match self.commitment.kind {
                EventKind::Manifest => {
                    self.commitment.position.manifest_version
                        == self.commitment.fence.manifest_version
                }
                EventKind::StateOnly => true,
                EventKind::InvalidateManifest => {
                    self.commitment.position.manifest_version
                        < self.commitment.fence.manifest_version
                }
            }
            && (self.commitment.position.sequence == 1)
                == (self.commitment.position.prior_head == [0; 32])
            && (self.commit_sequence == 1) == (self.issuance_parent == [0; 32])
            && (self.commit_sequence == 1) == (self.commitment.prior_commit == [0; 32])
    }

    // Only committed content, including the previous content hash. Neither
    // issuance metadata nor the previous signed receipt can taint this chain.
    fn content(&self) -> Vec<u8> {
        let c = self.commitment;
        let f = c.fence;
        let p = c.position;
        let mut b = Writer::default();
        b.bytes(&self.chain.deployment)
            .bytes(&self.chain.chain_account)
            .u8(ContainerKind::Space as u8)
            .bytes(self.chain.space.as_bytes())
            .u64(self.commit_sequence)
            .u8(c.kind as u8)
            .u64(p.sequence)
            .u64(p.manifest_version)
            .u64(f.epoch)
            .u64(f.policy)
            .u64(f.membership)
            .u64(f.manifest_version)
            .u64(f.state_version)
            .u64(f.upload_state_version)
            .bytes(&c.current_owner)
            .bytes(&p.head)
            .bytes(&p.entries)
            .bytes(&p.prior_head)
            .bytes(&c.prior_commit)
            .bytes(&c.policy_hash)
            .bytes(&c.membership_hash)
            .bytes(&c.state_hash);
        b.finish()
    }

    fn committed_hash(&self) -> Hash {
        hash(COMMIT_HASH, &self.content())
    }

    fn metadata(&self) -> Vec<u8> {
        let mut b = Writer::default();
        b.bytes(self.signer_device.as_bytes())
            .bytes(&self.operation)
            .u64(self.committed_at)
            .u32(self.kid);
        b.finish()
    }

    fn metadata_hash(&self) -> Hash {
        hash(METADATA_HASH, &self.metadata())
    }

    fn body(&self) -> Vec<u8> {
        let mut b = Writer::default();
        b.bytes(&self.content())
            .bytes(&self.issuance_parent)
            .bytes(&self.metadata())
            .bytes(&self.metadata_hash());
        b.finish()
    }

    fn same_bytes(&self, other: &Self) -> bool {
        self.sig == other.sig && self.body() == other.body()
    }

    fn links(&self) -> (Hash, Hash) {
        (self.committed_hash(), self.digest())
    }

    fn sign(&mut self, key: &SigningKey) {
        self.sig = key.sign(&[RECEIPT_SIGN, &self.body()].concat()).to_bytes();
    }

    fn digest(&self) -> Hash {
        hash(RECEIPT_HASH, &[self.body().as_slice(), &self.sig].concat())
    }
}

// The model receives prevalidated historical policy/membership snapshots
// independently of the candidate head. Real implementation must authenticate
// canonical historical state and prove the membership/key/role at commit.
struct Snapshot<'a> {
    fence: Fence,
    owner: [u8; 16],
    policy_hash: Hash,
    state_hash: Hash,
    writers: Vec<&'a DevicePublicKeys>,
}

impl Snapshot<'_> {
    fn membership_hash(&self) -> Hash {
        let mut writers: Vec<_> = self.writers.iter().map(|k| k.fingerprint()).collect();
        writers.sort_unstable();
        hash(MEMBERS, &writers.concat())
    }
}

struct ReceiptKey {
    public: VerifyingKey,
    first: u64,
    last: u64,
    // None: ordinary signing interval; Some: compromise announced at
    // this authenticated key-list version, not a claimed wall-clock date.
    compromised_at_list: Option<u64>,
}

struct KeyHistory {
    list_version: u64,
    minimum_list_version: u64,
    keys: BTreeMap<u32, ReceiptKey>,
    // Model of previously persisted local authenticated evidence.
    previously_observed: BTreeMap<Hash, u64>,
}

impl KeyHistory {
    fn verify(&self, r: &Receipt) -> Result<(), Error> {
        if !r.well_formed() {
            return Err(Error::Malformed);
        }
        if self.list_version < self.minimum_list_version {
            return Err(Error::RolledBack);
        }
        let key = self.keys.get(&r.kid).ok_or(Error::UnauthorizedSigner)?;
        if !(key.first..=key.last).contains(&r.commit_sequence) {
            return Err(Error::UnauthorizedSigner);
        }
        if let Some(revoked) = key.compromised_at_list
            && !self
                .previously_observed
                .get(&r.digest())
                .is_some_and(|seen| *seen < revoked && *seen <= self.list_version)
        {
            return Err(Error::UnauthorizedSigner);
        }
        key.public
            .verify_strict(
                &[RECEIPT_SIGN, &r.body()].concat(),
                &Signature::from_bytes(&r.sig),
            )
            .map_err(|_| Error::Authentication)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ForkVerdict {
    Fork,
    IssuanceMismatch,
    NotFork,
    Invalid,
}

// A model-only error; production crypto error/API stays unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AdvanceError {
    Rejected(Error),
    IssuanceMismatch,
}

impl From<Error> for AdvanceError {
    fn from(error: Error) -> Self {
        Self::Rejected(error)
    }
}

// No constructor for VerifiedManifestContext is exposed outside this module.
// Only verified receipts + actual device signatures + historical authority
// can produce this capability. It does not authorize online writes.
mod verifier {
    use super::*;

    #[derive(Clone, Debug)]
    pub(super) struct VerifiedManifestContext {
        anchor: Anchor,
        receipt: Receipt,
    }

    impl VerifiedManifestContext {
        pub(super) fn anchor(&self) -> Anchor {
            self.anchor
        }

        pub(super) fn receipt(&self) -> &Receipt {
            &self.receipt
        }
    }

    // Model input: current transaction's authenticated authority, not a
    // snapshot supplied by the proposed writer or inferred from a receipt.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct LiveWriteAuthority {
        pub(super) chain: ChainIdentity,
        pub(super) sequence: u64,
        pub(super) commitment: Commitment,
        pub(super) receipt_hash: Hash,
        pub(super) receipt_key_list_version: u64,
        pub(super) actor: DeviceId,
        pub(super) actor_key: Hash,
        pub(super) key_scope: Option<Scope>,
        pub(super) domain_allows_write: bool,
    }

    #[derive(Clone, Debug)]
    pub(super) struct VerifiedStateContext {
        historical: VerifiedManifestContext,
        receipt: Receipt,
        // Retain the verified proof between the independently authenticated
        // origin and the tail, to reauthenticate if key status has changed.
        intermediate: Vec<Receipt>,
    }

    impl VerifiedStateContext {
        pub(super) fn anchor(&self) -> Anchor {
            self.historical.anchor()
        }

        pub(super) fn receipt(&self) -> &Receipt {
            &self.receipt
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    pub(super) struct CommittedProposal {
        pub(super) sequence: u64,
        pub(super) fence: Fence,
        pub(super) position: ManifestPosition,
        pub(super) prior_receipt_hash: Hash,
    }

    #[derive(Debug)]
    pub(super) struct VerifiedWriteBase {
        authority: LiveWriteAuthority,
        anchor: Anchor,
    }

    impl VerifiedWriteBase {
        pub(super) fn anchor(&self) -> Anchor {
            self.anchor
        }

        pub(super) fn cas(
            &self,
            row: &mut Option<LiveWriteAuthority>,
            actor: &DevicePublicKeys,
            bytes: &[u8],
        ) -> Result<CommittedProposal, Error> {
            // Single in-memory transaction: the row is consumed only after
            // all comparisons, signature/body validation and checked counters.
            if row.as_ref() != Some(&self.authority) {
                return Err(Error::ContextMismatch);
            }
            let live = self.authority;
            // Fingerprint covers the device ID as well as both keys.
            if actor.fingerprint() != live.actor_key {
                return Err(Error::UnauthorizedSigner);
            }
            let fence = live.commitment.fence;
            let scope = Scope::new(ContainerKind::Space, live.chain.space, fence.epoch)?;
            let (manifest, anchor, _) =
                Manifest::open(bytes, &scope, Some(&self.anchor), &[], |head| {
                    (head.scope == scope
                        && head.policy_version == fence.policy
                        && head.membership_version == fence.membership)
                        .then_some(actor)
                })?;
            if self.anchor.sequence().checked_add(1) != Some(anchor.sequence()) {
                return Err(Error::ContextMismatch);
            }
            let sequence = live.sequence.checked_add(1).ok_or(Error::LimitExceeded)?;
            let next = Fence {
                manifest_version: fence
                    .manifest_version
                    .checked_add(1)
                    .ok_or(Error::LimitExceeded)?,
                state_version: fence
                    .state_version
                    .checked_add(1)
                    .ok_or(Error::LimitExceeded)?,
                upload_state_version: fence
                    .upload_state_version
                    .checked_add(1)
                    .ok_or(Error::LimitExceeded)?,
                ..fence
            };
            if !next.representable() {
                return Err(Error::LimitExceeded);
            }
            let result = CommittedProposal {
                sequence,
                fence: next,
                position: ManifestPosition::from_signed(&manifest.signed, next.manifest_version),
                prior_receipt_hash: live.receipt_hash,
            };
            // No new receipt yet: post-commit issuance must reconcile this
            // new row before another WriteBase can be used. Never reuse old.
            *row = None;
            Ok(result)
        }
    }

    // Independently authenticated checkpoint. The peer key is provisioned
    // through an assumed trusted channel, never from the candidate receipt.
    pub(super) struct PeerWitness {
        receipt_hash: Hash,
        signature: Signature,
    }

    impl PeerWitness {
        pub(super) fn from_fixture_peer(r: &Receipt, trusted_peer: &SigningKey) -> Self {
            let receipt_hash = r.digest();
            let signature = trusted_peer.sign(&[PEER_SIGN, receipt_hash.as_slice()].concat());
            Self {
                receipt_hash,
                signature,
            }
        }

        fn verify(&self, r: &Receipt, peer: &VerifyingKey) -> Result<(), Error> {
            if self.receipt_hash != r.digest() {
                return Err(Error::ContextMismatch);
            }
            peer.verify_strict(
                &[PEER_SIGN, self.receipt_hash.as_slice()].concat(),
                &self.signature,
            )
            .map_err(|_| Error::Authentication)
        }
    }

    pub(super) struct Verifier<'a> {
        pub(super) chain: ChainIdentity,
        pub(super) keys: &'a KeyHistory,
        pub(super) peer: VerifyingKey,
        pub(super) history: &'a BTreeMap<u64, Snapshot<'a>>,
    }

    impl Verifier<'_> {
        fn authenticate(&self, r: &Receipt) -> Result<&Snapshot<'_>, Error> {
            self.keys.verify(r)?;
            if r.chain != self.chain
                || r.commit_sequence == 0
                || !r.commitment.fence.representable()
            {
                return Err(Error::ContextMismatch);
            }
            let snap = self
                .history
                .get(&r.commit_sequence)
                .ok_or(Error::ContextMismatch)?;
            let c = r.commitment;
            if c.fence != snap.fence
                || c.current_owner != snap.owner
                || c.policy_hash != snap.policy_hash
                || c.membership_hash != snap.membership_hash()
                || c.state_hash != snap.state_hash
            {
                return Err(Error::ContextMismatch);
            }
            Ok(snap)
        }

        fn signed_head(&self, r: &Receipt, raw: &[u8]) -> Result<SignedHead, Error> {
            let snap = self.authenticate(r)?;
            let c = r.commitment;
            if c.kind != EventKind::Manifest {
                return Err(Error::ContextMismatch);
            }
            let signed = SignedHead::verify(raw, |h| {
                if h.scope.kind() != ContainerKind::Space
                    || h.scope.id() != r.chain.space
                    || h.scope.epoch() != c.fence.epoch
                    || h.policy_version != c.fence.policy
                    || h.membership_version != c.fence.membership
                    || h.signer != r.signer_device
                {
                    return None;
                }
                snap.writers
                    .iter()
                    .copied()
                    .find(|k| k.device() == h.signer)
            })?;
            if ManifestPosition::from_signed(&signed, c.fence.manifest_version) != c.position {
                return Err(Error::ContextMismatch);
            }
            Ok(signed)
        }

        // No independent witness -> only read-only FirstSeen, no context.
        pub(super) fn first_seen(&self, r: &Receipt, bytes: &[u8]) -> Result<Trust, Error> {
            let raw = Manifest::head_bytes(bytes).ok_or(Error::Malformed)?;
            let signed = self.signed_head(r, raw)?;
            Ok(self.open_final(r, bytes, &signed, None, &[])?.1)
        }

        pub(super) fn peer_checkpoint(
            &self,
            witness: &PeerWitness,
            r: &Receipt,
            bytes: &[u8],
        ) -> Result<VerifiedManifestContext, Error> {
            witness.verify(r, &self.peer)?;
            let signed =
                self.signed_head(r, Manifest::head_bytes(bytes).ok_or(Error::Malformed)?)?;
            let (anchor, _) = self.open_final(r, bytes, &signed, None, &[])?;
            Ok(VerifiedManifestContext {
                anchor,
                receipt: r.clone(),
            })
        }

        fn open_final(
            &self,
            r: &Receipt,
            bytes: &[u8],
            signed: &SignedHead,
            prior: Option<&Anchor>,
            links: &[SignedHead],
        ) -> Result<(Anchor, Trust), Error> {
            let snap = self.authenticate(r)?;
            let scope = Scope::new(
                ContainerKind::Space,
                self.chain.space,
                r.commitment.fence.epoch,
            )?;
            let (_, anchor, trust) = Manifest::open(bytes, &scope, prior, links, |h| {
                (h == signed.head())
                    .then(|| {
                        snap.writers
                            .iter()
                            .copied()
                            .find(|k| k.device() == h.signer)
                    })
                    .flatten()
            })?;
            if anchor.head_hash() != r.commitment.position.head {
                return Err(Error::ContextMismatch);
            }
            Ok((anchor, trust))
        }

        pub(super) fn advance_state(
            &self,
            old: &VerifiedManifestContext,
            steps: &[(&Receipt, Option<&[u8]>)],
            final_bytes: &[u8],
        ) -> Result<VerifiedStateContext, AdvanceError> {
            if steps.is_empty() {
                return Err(Error::MissingLinks.into());
            }
            // Reuse the manifest verifier for the prefix, including every
            // intervening state event and the final complete historical body.
            let split = steps
                .iter()
                .rposition(|(r, _)| r.commitment.kind == EventKind::Manifest)
                .map_or(0, |i| i + 1);
            let historical = if split == 0 {
                self.advance(
                    old,
                    &[(&old.receipt, Manifest::head_bytes(final_bytes))],
                    final_bytes,
                )?
            } else {
                self.advance(old, &steps[..split], final_bytes)?
            };
            let mut prior = &historical.receipt;
            for (r, raw) in &steps[split..] {
                self.check_next(prior, r)?;
                Self::check_state_event(prior, r, *raw)?;
                prior = r;
            }
            let intermediate = std::iter::once(&old.receipt)
                .chain(steps.iter().map(|(receipt, _)| *receipt))
                .filter(|receipt| {
                    receipt.commit_sequence != historical.receipt.commit_sequence
                        && receipt.commit_sequence != prior.commit_sequence
                })
                .cloned()
                .collect();
            Ok(VerifiedStateContext {
                receipt: prior.clone(),
                historical,
                intermediate,
            })
        }

        pub(super) fn write_base(
            &self,
            ctx: &VerifiedStateContext,
            live: &LiveWriteAuthority,
            actor: &DevicePublicKeys,
        ) -> Result<VerifiedWriteBase, Error> {
            let r = &ctx.receipt;
            let snap = self.authenticate(r)?;
            self.authenticate(&ctx.historical.receipt)?;
            for receipt in &ctx.intermediate {
                self.authenticate(receipt)?;
            }
            let c = r.commitment;
            // A stale authenticated historical head is not a write base.
            // An epoch change requires content/key reconciliation even if a
            // bad event classification did not bump the mapped version.
            // check_state_event has already proved the historical mapping
            // stayed identical through the entire state-only tail.
            if c.position.manifest_version != c.fence.manifest_version
                || ctx.anchor().scope().epoch() != c.fence.epoch
            {
                return Err(Error::ContextMismatch);
            }
            let scope = Scope::new(ContainerKind::Space, r.chain.space, c.fence.epoch)?;
            if live.chain != r.chain
                || live.sequence != r.commit_sequence
                || live.commitment != c
                || live.receipt_hash != r.digest()
                || live.receipt_key_list_version != self.keys.list_version
                || !live.domain_allows_write
                || live.key_scope != Some(scope)
            {
                return Err(Error::ContextMismatch);
            }
            if live.actor != actor.device()
                || live.actor_key != actor.fingerprint()
                || !snap
                    .writers
                    .iter()
                    .any(|k| k.fingerprint() == actor.fingerprint())
            {
                return Err(Error::UnauthorizedSigner);
            }
            Ok(VerifiedWriteBase {
                authority: *live,
                anchor: ctx.anchor(),
            })
        }

        fn check_next(&self, prior: &Receipt, r: &Receipt) -> Result<(), AdvanceError> {
            self.authenticate(r)?;
            let c = r.commitment;
            if r.commit_sequence <= prior.commit_sequence {
                if r.commit_sequence == prior.commit_sequence {
                    if c != prior.commitment {
                        return Err(Error::Forked.into());
                    }
                    if !r.same_bytes(prior) {
                        return Err(AdvanceError::IssuanceMismatch);
                    }
                }
                return Err(Error::RolledBack.into());
            }
            if prior.commit_sequence.checked_add(1) != Some(r.commit_sequence) {
                return Err(Error::MissingLinks.into());
            }
            if c.prior_commit != prior.committed_hash() {
                return Err(Error::Forked.into());
            }
            if r.issuance_parent != prior.digest() {
                return Err(AdvanceError::IssuanceMismatch);
            }
            if !c.fence.monotone_from(prior.commitment.fence) {
                return Err(Error::RolledBack.into());
            }
            Ok(())
        }

        fn check_state_event(
            prior: &Receipt,
            r: &Receipt,
            raw: Option<&[u8]>,
        ) -> Result<(), AdvanceError> {
            let c = r.commitment;
            let p = prior.commitment;
            let version_ok = match c.kind {
                EventKind::StateOnly => c.fence.manifest_version == p.fence.manifest_version,
                EventKind::InvalidateManifest => {
                    p.fence.manifest_version.checked_add(1) == Some(c.fence.manifest_version)
                }
                EventKind::Manifest => false,
            };
            if raw.is_some() || c.position != p.position || !version_ok {
                return Err(Error::ContextMismatch.into());
            }
            Ok(())
        }

        // Each intermediate record is a manifest receipt + signed head OR a
        // state-only receipt with no new head. Last record must be a manifest
        // receipt with complete manifest bytes. No partial anchor publication.
        pub(super) fn advance(
            &self,
            old: &VerifiedManifestContext,
            steps: &[(&Receipt, Option<&[u8]>)],
            final_bytes: &[u8],
        ) -> Result<VerifiedManifestContext, AdvanceError> {
            self.authenticate(&old.receipt)?;
            let Some((last, _)) = steps.last() else {
                return Err(Error::MissingLinks.into());
            };
            if steps.len() == 1 && last.same_bytes(&old.receipt) {
                if steps[0].1 != Manifest::head_bytes(final_bytes) {
                    return Err(Error::ContextMismatch.into());
                }
                let signed = self.signed_head(
                    last,
                    Manifest::head_bytes(final_bytes).ok_or(Error::Malformed)?,
                )?;
                self.open_final(last, final_bytes, &signed, Some(&old.anchor), &[])?;
                return Ok(old.clone());
            }
            let mut prior = &old.receipt;
            let mut current = old.anchor;
            let mut links = Vec::new();
            for (i, (r, raw)) in steps.iter().enumerate() {
                self.check_next(prior, r)?;
                let c = r.commitment;
                let p = prior.commitment;
                if c.kind == EventKind::Manifest {
                    if p.fence.manifest_version.checked_add(1) != Some(c.fence.manifest_version) {
                        return Err(Error::ContextMismatch.into());
                    }
                    let signed = self.signed_head(r, raw.ok_or(Error::MissingLinks)?)?;
                    // Actual manifest chain also requires exact +1 in a
                    // different namespace from commit_sequence and DB version.
                    if current.sequence().checked_add(1) != Some(c.position.sequence) {
                        return Err(Error::MissingLinks.into());
                    }
                    current = current.advance(&signed)?;
                    if i + 1 == steps.len() {
                        if *raw != Manifest::head_bytes(final_bytes) {
                            return Err(Error::ContextMismatch.into());
                        }
                        let (anchor, trust) =
                            self.open_final(r, final_bytes, &signed, Some(&old.anchor), &links)?;
                        if anchor != current || trust != Trust::Anchored {
                            return Err(Error::ContextMismatch.into());
                        }
                        return Ok(VerifiedManifestContext {
                            anchor,
                            receipt: (*r).clone(),
                        });
                    }
                    links.push(signed);
                } else {
                    Self::check_state_event(prior, r, *raw)?;
                }
                prior = r;
            }
            Err(Error::MissingLinks.into()) // no terminal complete manifest
        }
    }

    // Pure B5 classification: same scope + same sequence only. A difference
    // in signed issuance bytes alone needs audit, never a freeze decision.
    pub(super) fn classify_pair(keys: &KeyHistory, a: &Receipt, b: &Receipt) -> ForkVerdict {
        if keys.verify(a).is_err() || keys.verify(b).is_err() {
            return ForkVerdict::Invalid;
        }
        if a.chain != b.chain || a.commit_sequence != b.commit_sequence {
            return ForkVerdict::NotFork;
        }
        if a.commitment != b.commitment {
            return ForkVerdict::Fork;
        }
        if !a.same_bytes(b) {
            return ForkVerdict::IssuanceMismatch;
        }
        ForkVerdict::NotFork
    }
}

struct Fixture {
    owner: DeviceIdentity,
    member: DeviceIdentity,
    signing: SigningKey,
    next_key: SigningKey,
    peer: SigningKey,
    chain: ChainIdentity,
}

impl Fixture {
    fn new() -> Self {
        Self {
            owner: DeviceIdentity::generate(DeviceId::new([1; 16]).unwrap()).unwrap(),
            member: DeviceIdentity::generate(DeviceId::new([2; 16]).unwrap()).unwrap(),
            signing: SigningKey::from_bytes(&[31; 32]),
            next_key: SigningKey::from_bytes(&[32; 32]),
            peer: SigningKey::from_bytes(&[33; 32]),
            chain: ChainIdentity {
                deployment: [11; 16],
                chain_account: [12; 16],
                space: ContainerId::new([13; 16]).unwrap(),
            },
        }
    }

    fn keys(&self) -> KeyHistory {
        KeyHistory {
            list_version: 2,
            minimum_list_version: 2,
            previously_observed: BTreeMap::new(),
            keys: BTreeMap::from([
                (
                    1,
                    ReceiptKey {
                        public: self.signing.verifying_key(),
                        first: 1,
                        last: 20,
                        compromised_at_list: None,
                    },
                ),
                (
                    2,
                    ReceiptKey {
                        public: self.next_key.verifying_key(),
                        first: 21,
                        last: u64::MAX,
                        compromised_at_list: None,
                    },
                ),
            ]),
        }
    }

    fn snap(&self, seq: u64, mv: u64, member_allowed: bool) -> Snapshot<'_> {
        let mut writers = vec![self.owner.public()];
        if member_allowed {
            writers.push(self.member.public());
        }
        Snapshot {
            fence: Fence {
                epoch: 1,
                policy: 1,
                membership: if member_allowed { 1 } else { 2 },
                manifest_version: mv,
                state_version: seq,
                upload_state_version: seq,
            },
            owner: self.chain.chain_account,
            policy_hash: [15; 32],
            state_hash: hash(b"duetvault/test-only/receipt/state\0", &seq.to_be_bytes()),
            writers,
        }
    }

    fn make_manifest(
        &self,
        author: &DeviceIdentity,
        anchor: Option<&Anchor>,
        fence: Fence,
    ) -> Vec<u8> {
        Manifest::sign(
            author,
            anchor,
            Change {
                scope: Scope::new(ContainerKind::Space, self.chain.space, fence.epoch).unwrap(),
                policy_version: fence.policy,
                membership_version: fence.membership,
                created_at: 1,
            },
            vec![],
        )
        .unwrap()
    }

    fn auth(&self, h: &Head) -> Option<&DevicePublicKeys> {
        [self.owner.public(), self.member.public()]
            .into_iter()
            .find(|k| k.device() == h.signer)
    }

    fn proposal(&self, bytes: &[u8]) -> SignedHead {
        SignedHead::verify(Manifest::head_bytes(bytes).unwrap(), |h| self.auth(h)).unwrap()
    }

    // Fixture model of a post-commit row, from a separate authoritative
    // snapshot, not from the untrusted head's self-declared counters.
    fn receipt(
        &self,
        seq: u64,
        snap: &Snapshot<'_>,
        signed: &SignedHead,
        prior: (Hash, Hash),
    ) -> Receipt {
        let mut r = Receipt {
            chain: self.chain,
            commit_sequence: seq,
            commitment: Commitment {
                fence: snap.fence,
                current_owner: snap.owner,
                policy_hash: snap.policy_hash,
                membership_hash: snap.membership_hash(),
                state_hash: snap.state_hash,
                position: ManifestPosition::from_signed(signed, snap.fence.manifest_version),
                prior_commit: prior.0,
                kind: EventKind::Manifest,
            },
            issuance_parent: prior.1,
            signer_device: signed.head.signer,
            operation: u128::from(seq).to_be_bytes(),
            committed_at: seq,
            kid: if seq <= 20 { 1 } else { 2 },
            sig: [0; 64],
        };
        self.resign(&mut r);
        r
    }

    fn resign(&self, r: &mut Receipt) {
        r.sign(if r.kid == 1 {
            &self.signing
        } else {
            &self.next_key
        });
    }

    fn base(&self) -> (Vec<u8>, Receipt, Anchor) {
        // Explicit mapping: manifest ordinal 1 -> DB content v2 at commit 2.
        // DB genesis v1 is not a cryptographic head.
        let snap = self.snap(2, 2, true);
        let bytes = self.make_manifest(&self.owner, None, snap.fence);
        let signed = self.proposal(&bytes);
        let r = self.receipt(2, &snap, &signed, ([8; 32], [9; 32]));
        (bytes, r, Anchor::at(&signed))
    }

    fn witness(&self, r: &Receipt) -> verifier::PeerWitness {
        verifier::PeerWitness::from_fixture_peer(r, &self.peer)
    }
}

fn extreme(axis: u8) {
    let f = Fixture::new();
    let (base, first, at) = f.base();
    let snap = f.snap(3, 3, true);
    let mut untrusted = snap.fence;
    match axis {
        0 => untrusted.epoch = u64::MAX,
        1 => untrusted.policy = u64::MAX,
        _ => untrusted.membership = u64::MAX,
    }
    let bad = f.make_manifest(&f.member, Some(&at), untrusted);
    let signed = f.proposal(&bad);
    let old = Manifest::open(&bad, &at.scope(), Some(&at), &[], |h| f.auth(h)).unwrap();
    assert_eq!(old.2, Trust::Anchored); // H1 historical control
    let good = f.make_manifest(&f.owner, Some(&at), snap.fence);
    let good_r = f.receipt(3, &snap, &f.proposal(&good), first.links());
    let history = BTreeMap::from([(2, f.snap(2, 2, true)), (3, snap)]);
    let keys = f.keys();
    let v = verifier::Verifier {
        chain: f.chain,
        keys: &keys,
        peer: f.peer.verifying_key(),
        history: &history,
    };
    let ctx = v
        .peer_checkpoint(&f.witness(&first), &first, &base)
        .unwrap();
    // A valid receipt for the honest commit cannot authorize another signed proposal.
    assert!(
        v.advance(&ctx, &[(&good_r, Manifest::head_bytes(&bad))], &bad)
            .is_err()
    );
    // Even a signed inconsistent model row cannot substitute head's numbers
    // for the independently supplied commit fence.
    let bad_r = f.receipt(3, &history[&3], &signed, first.links());
    assert!(
        v.advance(&ctx, &[(&bad_r, Manifest::head_bytes(&bad))], &bad)
            .is_err()
    );
    assert_eq!(ctx.anchor(), at);
    assert_eq!(
        v.advance(&ctx, &[(&good_r, Manifest::head_bytes(&good))], &good)
            .unwrap()
            .anchor()
            .sequence(),
        2
    );
}

#[test]
fn h1_epoch_receipt_context() {
    extreme(0);
}
#[test]
fn h1_policy_receipt_context() {
    extreme(1);
}
#[test]
fn h1_membership_receipt_context() {
    extreme(2);
}

#[test]
fn first_seen_and_exact_retry() {
    let f = Fixture::new();
    let (base, r, at) = f.base();
    // Same immutable committed facts and signing interval yield identical
    // receipt bytes in this deterministic fixture. Durable issuance/retry
    // storage and request-digest conflict handling remain server work.
    let same = f.receipt(
        2,
        &f.snap(2, 2, true),
        &f.proposal(&base),
        ([8; 32], [9; 32]),
    );
    assert_eq!(same.operation, r.operation);
    assert_eq!(same.body(), r.body());
    assert_eq!(same.sig, r.sig);
    assert_eq!(same.digest(), r.digest());
    let keys = f.keys();
    let history = BTreeMap::from([(2, f.snap(2, 2, true))]);
    let v = verifier::Verifier {
        chain: f.chain,
        keys: &keys,
        peer: f.peer.verifying_key(),
        history: &history,
    };
    assert_eq!(v.first_seen(&r, &base).unwrap(), Trust::FirstSeen);
    let mut different = r.clone();
    different.committed_at += 1;
    f.resign(&mut different);
    let witness = f.witness(&different);
    let fake_peer = verifier::PeerWitness::from_fixture_peer(&r, &f.signing);
    assert!(v.peer_checkpoint(&fake_peer, &r, &base).is_err());
    assert!(v.peer_checkpoint(&witness, &r, &base).is_err());
    let ctx = v.peer_checkpoint(&f.witness(&r), &r, &base).unwrap();
    let again = v
        .advance(&ctx, &[(&r, Manifest::head_bytes(&base))], &base)
        .unwrap();
    assert_eq!(again.anchor(), at);
    assert_eq!(again.receipt().digest(), r.digest());
    assert!(v.advance(&ctx, &[], &base).is_err());
    let mut damaged = base.clone();
    damaged.push(1);
    assert!(
        v.advance(&ctx, &[(&r, Manifest::head_bytes(&damaged))], &damaged)
            .is_err()
    );
}

#[test]
fn historical_revoked_writer_and_fence_mismatch() {
    let f = Fixture::new();
    let (base, r, at) = f.base();
    let snap = f.snap(3, 3, false);
    let bad = f.make_manifest(&f.member, Some(&at), snap.fence);
    let rejected = f.receipt(3, &snap, &f.proposal(&bad), r.links());
    let good = f.make_manifest(&f.owner, Some(&at), snap.fence);
    let accepted = f.receipt(3, &snap, &f.proposal(&good), r.links());
    let keys = f.keys();
    let history = BTreeMap::from([(2, f.snap(2, 2, true)), (3, snap)]);
    let v = verifier::Verifier {
        chain: f.chain,
        keys: &keys,
        peer: f.peer.verifying_key(),
        history: &history,
    };
    let ctx = v.peer_checkpoint(&f.witness(&r), &r, &base).unwrap();
    assert!(
        v.advance(&ctx, &[(&rejected, Manifest::head_bytes(&bad))], &bad)
            .is_err()
    );
    for index in 0..6 {
        let mut wrong = accepted.clone();
        match index {
            0 => wrong.commitment.fence.manifest_version += 1,
            1 => wrong.commitment.fence.state_version += 1,
            2 => wrong.commitment.fence.upload_state_version += 1,
            3 => wrong.commitment.membership_hash[0] ^= 1,
            4 => wrong.commitment.policy_hash[0] ^= 1,
            _ => wrong.commitment.state_hash[0] ^= 1,
        }
        f.resign(&mut wrong);
        assert!(
            v.advance(&ctx, &[(&wrong, Manifest::head_bytes(&good))], &good)
                .is_err()
        );
    }
    assert!(
        v.advance(&ctx, &[(&accepted, Manifest::head_bytes(&good))], &good)
            .is_ok()
    );
}

#[test]
fn catch_up_forty_manifest_steps_state_only_and_atomic_failure() {
    let f = Fixture::new();
    let (base, r, at) = f.base();
    let mut history = BTreeMap::from([(2, f.snap(2, 2, true))]);
    let mut receipts = vec![r.clone()];
    let mut manifests = vec![Some(base.clone())];
    let mut anchor = at;
    // One state-only commit in the ledger; no manifest ordinal or content
    // version change. Subsequent manifest and ledger sequences differ.
    let mut snap = f.snap(3, 2, true);
    snap.fence.policy = 2;
    snap.policy_hash = [16; 32];
    let mut state = f.receipt(3, &snap, &f.proposal(&base), r.links());
    state.commitment.kind = EventKind::StateOnly;
    f.resign(&mut state);
    history.insert(3, snap);
    receipts.push(state);
    manifests.push(None);
    // A defensive content invalidation advances DB manifest_version even
    // without a device head. It preserves the historical head mapping and
    // grants no new manifest context until a later actual manifest commit.
    let mut snap = f.snap(4, 3, true);
    snap.fence.policy = 2;
    snap.policy_hash = [16; 32];
    let mut invalidation = f.receipt(
        4,
        &snap,
        &f.proposal(&base),
        receipts.last().unwrap().links(),
    );
    invalidation.commitment.kind = EventKind::InvalidateManifest;
    invalidation.commitment.position = r.commitment.position;
    f.resign(&mut invalidation);
    history.insert(4, snap);
    receipts.push(invalidation);
    manifests.push(None);
    for n in 5..=44 {
        let mut snap = f.snap(n, n - 1, n < 25);
        snap.fence.policy = 2;
        snap.policy_hash = [16; 32];
        let author = if n < 25 { &f.member } else { &f.owner };
        let bytes = f.make_manifest(author, Some(&anchor), snap.fence);
        let signed = f.proposal(&bytes);
        let receipt = f.receipt(n, &snap, &signed, receipts.last().unwrap().links());
        anchor = anchor.advance(&signed).unwrap();
        history.insert(n, snap);
        receipts.push(receipt);
        manifests.push(Some(bytes));
    }
    let keys = f.keys();
    let v = verifier::Verifier {
        chain: f.chain,
        keys: &keys,
        peer: f.peer.verifying_key(),
        history: &history,
    };
    let ctx = v.peer_checkpoint(&f.witness(&r), &r, &base).unwrap();
    let steps: Vec<_> = receipts
        .iter()
        .zip(&manifests)
        .skip(1)
        .map(|(receipt, bytes)| (receipt, bytes.as_deref().and_then(Manifest::head_bytes)))
        .collect();
    let last = manifests.last().unwrap().as_deref().unwrap();
    let caught = v.advance(&ctx, &steps, last).unwrap();
    assert_eq!(caught.anchor(), anchor);
    assert_eq!(
        (
            caught.anchor().sequence(),
            caught.receipt().commit_sequence,
            caught.receipt().commitment.fence.manifest_version
        ),
        (41, 44, 43)
    );
    assert!(v.advance(&ctx, &steps[1..], last).is_err());
    assert!(v.advance(&ctx, &steps[..2], &base).is_err());
    let mut mislabeled = receipts[2].clone();
    mislabeled.commitment.kind = EventKind::StateOnly;
    f.resign(&mut mislabeled);
    assert_eq!(
        v.advance(&ctx, &[steps[0], (&mislabeled, None)], &base)
            .err(),
        Some(Error::ContextMismatch.into())
    );
    let mut repeated = steps.clone();
    repeated.insert(4, steps[3]);
    assert!(v.advance(&ctx, &repeated, last).is_err());
    assert_corrupt_links_rejected(&f, &v, &ctx, &steps, last);
    assert_eq!(ctx.anchor(), at);
    assert_eq!(ctx.receipt().digest(), r.digest());
    assert!(v.advance(&ctx, &steps, last).is_ok());
}

fn assert_corrupt_links_rejected(
    f: &Fixture,
    v: &verifier::Verifier<'_>,
    ctx: &verifier::VerifiedManifestContext,
    steps: &[(&Receipt, Option<&[u8]>)],
    last: &[u8],
) {
    for receipt_link in [true, false] {
        let mut bad = steps[14].0.clone();
        if receipt_link {
            bad.issuance_parent[0] ^= 1;
        } else {
            bad.commitment.prior_commit[0] ^= 1;
        }
        f.resign(&mut bad);
        let mut broken = steps.to_vec();
        broken[14].0 = &bad;
        assert_eq!(
            v.advance(ctx, &broken, last).err(),
            Some(if receipt_link {
                AdvanceError::IssuanceMismatch
            } else {
                Error::Forked.into()
            })
        );
    }
}

#[test]
fn receipt_fork_semantics_and_compromise() {
    let f = Fixture::new();
    let (_, a, _) = f.base();
    let mut keys = f.keys();
    assert_eq!(verifier::classify_pair(&keys, &a, &a), ForkVerdict::NotFork);
    // Two different recipients see the same receipt; recipient not part of
    // the chain identity. Distinct delivery metadata is not fork evidence.
    let mut equivalent = a.clone();
    equivalent.operation = [7; 16];
    equivalent.committed_at += 1;
    f.resign(&mut equivalent);
    assert_eq!(
        verifier::classify_pair(&keys, &a, &equivalent),
        ForkVerdict::IssuanceMismatch
    );
    let mut fork = a.clone();
    fork.commitment.position.head[0] ^= 1;
    f.resign(&mut fork);
    let owner_delivery = (f.owner.public().device(), &a);
    let member_delivery = (f.member.public().device(), &fork);
    assert_ne!(owner_delivery.0, member_delivery.0);
    assert_eq!(
        verifier::classify_pair(&keys, owner_delivery.1, member_delivery.1),
        ForkVerdict::Fork
    );
    assert_eq!(
        verifier::classify_pair(&keys, owner_delivery.1, &equivalent),
        ForkVerdict::IssuanceMismatch
    );
    let mut state_fork = a.clone();
    state_fork.commitment.state_hash[0] ^= 1;
    f.resign(&mut state_fork);
    assert_eq!(
        verifier::classify_pair(&keys, &a, &state_fork),
        ForkVerdict::Fork
    );
    let mut unsigned = a.clone();
    unsigned.sig = [0; 64];
    assert_eq!(unsigned.committed_hash(), a.committed_hash());
    assert!(keys.verify(&unsigned).is_err());
    let mut other = fork.clone();
    other.chain.chain_account = [90; 16];
    f.resign(&mut other);
    assert_eq!(
        verifier::classify_pair(&keys, &a, &other),
        ForkVerdict::NotFork
    );
    fork.sig[0] ^= 1;
    assert_eq!(
        verifier::classify_pair(&keys, &a, &fork),
        ForkVerdict::Invalid
    );
    keys.previously_observed.insert(a.digest(), 2);
    keys.list_version = 3;
    keys.minimum_list_version = 3;
    keys.keys.get_mut(&1).unwrap().compromised_at_list = Some(3);
    assert!(keys.verify(&a).is_ok());
    // Claimed earlier time cannot give a newly seen receipt pre-compromise status.
    assert!(keys.verify(&equivalent).is_err());
    keys.list_version = 2;
    assert!(keys.verify(&a).is_err());
}

#[test]
fn separate_sequences_wrong_prior_head_and_same_commit_fork() {
    let f = Fixture::new();
    let (base, first, at) = f.base();
    let snap = f.snap(3, 3, true);
    let valid = f.make_manifest(&f.owner, Some(&at), snap.fence);
    let good = f.receipt(3, &snap, &f.proposal(&valid), first.links());
    let history = BTreeMap::from([(2, f.snap(2, 2, true)), (3, snap)]);
    let keys = f.keys();
    let v = verifier::Verifier {
        chain: f.chain,
        keys: &keys,
        peer: f.peer.verifying_key(),
        history: &history,
    };
    let ctx = v
        .peer_checkpoint(&f.witness(&first), &first, &base)
        .unwrap();
    for jump in [true, false] {
        let mut head = f.proposal(&valid).head;
        if jump {
            head.sequence += 1;
        } else {
            head.previous[0] ^= 1;
        }
        let raw = head.encode();
        let bad = [raw.as_slice(), &f.owner.sign(SIGN_LABEL, &raw)].concat();
        let signed = SignedHead::verify(&bad, |h| f.auth(h)).unwrap();
        let r = f.receipt(3, &history[&3], &signed, first.links());
        assert_eq!(
            v.advance(&ctx, &[(&r, Some(&bad))], &bad).err(),
            Some(
                if jump {
                    Error::MissingLinks
                } else {
                    Error::Forked
                }
                .into()
            )
        );
    }
    let next = v
        .advance(&ctx, &[(&good, Manifest::head_bytes(&valid))], &valid)
        .unwrap();
    let alternate = f.make_manifest(&f.member, Some(&at), history[&3].fence);
    let fork = f.receipt(3, &history[&3], &f.proposal(&alternate), first.links());
    assert_eq!(
        v.advance(
            &next,
            &[(&fork, Manifest::head_bytes(&alternate))],
            &alternate
        )
        .err(),
        Some(Error::Forked.into())
    );
    assert_eq!(
        verifier::classify_pair(&keys, &good, &fork),
        ForkVerdict::Fork
    );
    assert_eq!(
        v.advance(&next, &[(&good, Manifest::head_bytes(&valid))], &valid)
            .unwrap()
            .anchor(),
        next.anchor()
    );
    let mut wrong_deployment = good.clone();
    wrong_deployment.chain.deployment = [88; 16];
    f.resign(&mut wrong_deployment);
    assert!(
        v.advance(
            &ctx,
            &[(&wrong_deployment, Manifest::head_bytes(&valid))],
            &valid
        )
        .is_err()
    );
    let mut wrong_key = good;
    wrong_key.kid = 2;
    f.resign(&mut wrong_key);
    assert!(
        v.advance(&ctx, &[(&wrong_key, Manifest::head_bytes(&valid))], &valid)
            .is_err()
    );
}

#[test]
fn review_metadata_only_difference_does_not_become_a_fork_one_step_later() {
    let f = Fixture::new();
    let (_, a, at) = f.base();
    let keys = f.keys();
    let mut b = a.clone();
    b.committed_at += 1;
    f.resign(&mut b);
    assert_eq!(
        verifier::classify_pair(&keys, &a, &b),
        ForkVerdict::IssuanceMismatch
    );
    assert_eq!(a.committed_hash(), b.committed_hash());
    assert_ne!(a.metadata_hash(), b.metadata_hash());
    // Signature still covers all metadata and both links. Invalidly edited
    // bytes are not even issuance evidence.
    for field in 0..5 {
        let mut tampered = a.clone();
        match field {
            0 => tampered.operation[0] ^= 1,
            1 => tampered.committed_at += 1,
            2 => tampered.signer_device = f.member.public().device(),
            3 => tampered.kid = 2,
            _ => tampered.issuance_parent[0] ^= 1,
        }
        assert_eq!(a.committed_hash(), tampered.committed_hash());
        assert_eq!(
            verifier::classify_pair(&keys, &a, &tampered),
            ForkVerdict::Invalid
        );
    }
    let snap = f.snap(3, 3, true);
    let bytes = f.make_manifest(&f.owner, Some(&at), snap.fence);
    let signed = f.proposal(&bytes);
    let na = f.receipt(3, &snap, &signed, a.links());
    let nb = f.receipt(3, &snap, &signed, b.links());
    assert_eq!(
        verifier::classify_pair(&keys, &na, &nb),
        ForkVerdict::IssuanceMismatch
    );
    assert_eq!(na.committed_hash(), nb.committed_hash());
    assert_ne!(na.digest(), nb.digest());
}

#[test]
fn genuine_content_conflict_propagates_to_next_content_hash() {
    let f = Fixture::new();
    let (_, a, at) = f.base();
    let keys = f.keys();
    let mut b = a.clone();
    b.commitment.state_hash[0] ^= 1;
    f.resign(&mut b);
    assert_eq!(verifier::classify_pair(&keys, &a, &b), ForkVerdict::Fork);
    assert_ne!(a.committed_hash(), b.committed_hash());
    let snap = f.snap(3, 3, true);
    let bytes = f.make_manifest(&f.owner, Some(&at), snap.fence);
    let signed = f.proposal(&bytes);
    let na = f.receipt(3, &snap, &signed, a.links());
    let nb = f.receipt(3, &snap, &signed, b.links());
    assert_ne!(na.committed_hash(), nb.committed_hash());
    assert_eq!(verifier::classify_pair(&keys, &na, &nb), ForkVerdict::Fork);
}

#[test]
fn alternate_issuance_chain_stops_without_switching_checkpoint() {
    let f = Fixture::new();
    let (base, a, at) = f.base();
    let mut b = a.clone();
    b.committed_at += 1;
    f.resign(&mut b);
    let snap = f.snap(3, 3, true);
    let bytes = f.make_manifest(&f.owner, Some(&at), snap.fence);
    let signed = f.proposal(&bytes);
    let na = f.receipt(3, &snap, &signed, a.links());
    let nb = f.receipt(3, &snap, &signed, b.links());
    let keys = f.keys();
    let history = BTreeMap::from([(2, f.snap(2, 2, true)), (3, snap)]);
    let v = verifier::Verifier {
        chain: f.chain,
        keys: &keys,
        peer: f.peer.verifying_key(),
        history: &history,
    };
    let ctx = v.peer_checkpoint(&f.witness(&a), &a, &base).unwrap();
    assert_eq!(
        v.advance(&ctx, &[(&b, Manifest::head_bytes(&base))], &base)
            .err(),
        Some(AdvanceError::IssuanceMismatch)
    );
    assert_eq!(
        v.advance(&ctx, &[(&nb, Manifest::head_bytes(&bytes))], &bytes)
            .err(),
        Some(AdvanceError::IssuanceMismatch)
    );
    assert_eq!(ctx.anchor(), at);
    assert_eq!(ctx.receipt().digest(), a.digest());
    assert!(
        v.advance(&ctx, &[(&na, Manifest::head_bytes(&bytes))], &bytes)
            .is_ok()
    );
}

#[test]
fn owner_transfer_preserves_chain_identity_and_advances_content() {
    let f = Fixture::new();
    let (base, first, at) = f.base();
    // The modeled transfer invalidates the content version and changes
    // owner/fence; it does not silently create a new chain.
    let mut transferred = f.snap(3, 3, false);
    transferred.owner = [42; 16];
    transferred.fence.epoch = 2;
    transferred.fence.policy = 2;
    transferred.policy_hash = [16; 32];
    transferred.writers = vec![f.member.public()];
    let mut state = f.receipt(3, &transferred, &f.proposal(&base), first.links());
    state.commitment.kind = EventKind::InvalidateManifest;
    state.commitment.position = first.commitment.position;
    f.resign(&mut state);
    let mut current = f.snap(4, 4, false);
    current.owner = transferred.owner;
    current.fence.epoch = 2;
    current.fence.policy = 2;
    current.policy_hash = transferred.policy_hash;
    current.writers = vec![f.member.public()];
    let bytes = f.make_manifest(&f.member, Some(&at), current.fence);
    let next = f.receipt(4, &current, &f.proposal(&bytes), state.links());
    let history = BTreeMap::from([(2, f.snap(2, 2, true)), (3, transferred), (4, current)]);
    let keys = f.keys();
    let v = verifier::Verifier {
        chain: f.chain,
        keys: &keys,
        peer: f.peer.verifying_key(),
        history: &history,
    };
    let ctx = v
        .peer_checkpoint(&f.witness(&first), &first, &base)
        .unwrap();
    let caught = v
        .advance(
            &ctx,
            &[(&state, None), (&next, Manifest::head_bytes(&bytes))],
            &bytes,
        )
        .unwrap();
    assert_eq!(caught.receipt().chain, first.chain);
    assert_ne!(
        caught.receipt().commitment.current_owner,
        first.commitment.current_owner
    );
    assert_eq!(caught.receipt().commitment.current_owner, [42; 16]);
    assert_eq!(
        (
            caught.anchor().sequence(),
            caught.receipt().commit_sequence,
            caught.receipt().commitment.fence.manifest_version
        ),
        (2, 4, 4)
    );
    let mut rekeyed_scope = next;
    rekeyed_scope.chain.chain_account = [42; 16];
    f.resign(&mut rekeyed_scope);
    assert!(
        v.advance(
            &ctx,
            &[
                (&state, None),
                (&rekeyed_scope, Manifest::head_bytes(&bytes))
            ],
            &bytes
        )
        .is_err()
    );
}

fn state_event(
    f: &Fixture,
    seq: u64,
    snap: &Snapshot<'_>,
    historical: &Receipt,
    prior: &Receipt,
    kind: EventKind,
) -> Receipt {
    let mut r = prior.clone();
    r.commit_sequence = seq;
    r.commitment = Commitment {
        fence: snap.fence,
        current_owner: snap.owner,
        policy_hash: snap.policy_hash,
        membership_hash: snap.membership_hash(),
        state_hash: snap.state_hash,
        position: historical.commitment.position,
        prior_commit: prior.committed_hash(),
        kind,
    };
    r.issuance_parent = prior.digest();
    r.operation = u128::from(seq).to_be_bytes();
    r.committed_at = seq;
    r.kid = if seq <= 20 { 1 } else { 2 };
    f.resign(&mut r);
    r
}

// Trusted model input: in production these fields must come from current
// server state and authenticated device/key/domain authority, not the client.
fn live_authority(r: &Receipt, actor: &DevicePublicKeys) -> verifier::LiveWriteAuthority {
    verifier::LiveWriteAuthority {
        chain: r.chain,
        sequence: r.commit_sequence,
        commitment: r.commitment,
        receipt_hash: r.digest(),
        receipt_key_list_version: 2,
        actor: actor.device(),
        actor_key: actor.fingerprint(),
        key_scope: Some(
            Scope::new(
                ContainerKind::Space,
                r.chain.space,
                r.commitment.fence.epoch,
            )
            .unwrap(),
        ),
        domain_allows_write: true,
    }
}

struct Quiet<'a> {
    base: Vec<u8>,
    first: Receipt,
    anchor: Anchor,
    history: BTreeMap<u64, Snapshot<'a>>,
    receipts: Vec<Receipt>,
}

impl<'a> Quiet<'a> {
    fn new(f: &'a Fixture, count: u64, revoke: bool) -> Self {
        let (base, first, anchor) = f.base();
        let mut history = BTreeMap::from([(2, f.snap(2, 2, true))]);
        let mut receipts = Vec::new();
        for seq in 3..=2 + count {
            let mut snap = f.snap(seq, 2, !revoke);
            snap.fence.policy = 2;
            snap.policy_hash = [16; 32];
            let prior = receipts.last().unwrap_or(&first);
            receipts.push(state_event(
                f,
                seq,
                &snap,
                &first,
                prior,
                EventKind::StateOnly,
            ));
            history.insert(seq, snap);
        }
        Self {
            base,
            first,
            anchor,
            history,
            receipts,
        }
    }

    fn verifier(&self, f: &Fixture, keys: &'a KeyHistory) -> verifier::Verifier<'_> {
        verifier::Verifier {
            chain: f.chain,
            keys,
            peer: f.peer.verifying_key(),
            history: &self.history,
        }
    }

    fn steps(&self) -> Vec<(&Receipt, Option<&[u8]>)> {
        self.receipts.iter().map(|r| (r, None)).collect()
    }

    fn checkpoint(
        &self,
        f: &Fixture,
        v: &verifier::Verifier<'_>,
    ) -> verifier::VerifiedManifestContext {
        v.peer_checkpoint(&f.witness(&self.first), &self.first, &self.base)
            .unwrap()
    }
}

#[test]
fn j3_quiet_forty_state_only_then_write() {
    let f = Fixture::new();
    let keys = f.keys();
    let q = Quiet::new(&f, 40, false);
    let v = q.verifier(&f, &keys);
    let old = q.checkpoint(&f, &v);
    let state = v.advance_state(&old, &q.steps(), &q.base).unwrap();
    let last = q.receipts.last().unwrap();
    assert_eq!(state.receipt().digest(), last.digest());
    assert_eq!(state.anchor(), q.anchor);
    assert_eq!(last.commit_sequence, 42);
    // No synthetic DVMF was issued during the quiet period.
    assert!(v.advance(&old, &q.steps(), &q.base).is_err());
    let live = live_authority(last, f.member.public());
    let wb = v.write_base(&state, &live, f.member.public()).unwrap();
    assert_eq!(wb.anchor(), q.anchor);
    let proposal = f.make_manifest(&f.member, Some(&wb.anchor()), live.commitment.fence);
    let mut row = Some(live);
    let result = wb.cas(&mut row, f.member.public(), &proposal).unwrap();
    assert_eq!(
        (
            result.sequence,
            result.position.sequence,
            result.position.manifest_version
        ),
        (43, 2, 3)
    );
    assert_eq!(
        (
            result.fence.state_version,
            result.fence.upload_state_version
        ),
        (43, 43)
    );
    assert_eq!(result.prior_receipt_hash, last.digest());
    assert!(row.is_none());
    assert!(wb.cas(&mut row, f.member.public(), &proposal).is_err());
}

#[test]
fn j3_live_authority_and_cas_are_exact() {
    let f = Fixture::new();
    let keys = f.keys();
    let q = Quiet::new(&f, 2, false);
    let v = q.verifier(&f, &keys);
    let state = v
        .advance_state(&q.checkpoint(&f, &v), &q.steps(), &q.base)
        .unwrap();
    let last = state.receipt();
    let live = live_authority(last, f.member.public());
    let wb = v.write_base(&state, &live, f.member.public()).unwrap();
    let proposal = f.make_manifest(&f.member, Some(&wb.anchor()), live.commitment.fence);
    // All six fence counters, content mapping, receipt, owner, domain,
    // actor, encryption scope, deployment and chain identity are CAS inputs.
    for axis in 0..28 {
        let mut changed = live;
        match axis {
            0 => changed.commitment.fence.epoch += 1,
            1 => changed.commitment.fence.policy += 1,
            2 => changed.commitment.fence.membership += 1,
            3 => changed.commitment.fence.manifest_version += 1,
            4 => changed.commitment.fence.state_version += 1,
            5 => changed.commitment.fence.upload_state_version += 1,
            6 => changed.commitment.position.head[0] ^= 1,
            7 => changed.receipt_hash[0] ^= 1,
            8 => changed.commitment.current_owner[0] ^= 1,
            9 => changed.domain_allows_write = false,
            10 => changed.actor = f.owner.public().device(),
            11 => changed.actor_key[0] ^= 1,
            12 => changed.key_scope = None,
            13 => changed.chain.deployment[0] ^= 1,
            14 => changed.chain.chain_account[0] ^= 1,
            15 => changed.sequence += 1,
            16 => changed.commitment.state_hash[0] ^= 1,
            17 => changed.commitment.policy_hash[0] ^= 1,
            18 => changed.commitment.membership_hash[0] ^= 1,
            19 => {
                changed.key_scope =
                    Some(Scope::new(ContainerKind::Space, f.chain.space, 2).unwrap());
            }
            20 => changed.commitment.kind = EventKind::Manifest,
            21 => changed.commitment.prior_commit[0] ^= 1,
            22 => changed.commitment.position.entries[0] ^= 1,
            23 => changed.commitment.position.prior_head[0] ^= 1,
            24 => changed.commitment.position.sequence += 1,
            25 => changed.commitment.position.manifest_version += 1,
            26 => changed.chain.space = ContainerId::new([99; 16]).unwrap(),
            _ => changed.receipt_key_list_version += 1,
        }
        assert!(
            v.write_base(&state, &changed, f.member.public()).is_err(),
            "derive axis {axis}"
        );
        let mut row = Some(changed);
        assert!(
            wb.cas(&mut row, f.member.public(), &proposal).is_err(),
            "CAS axis {axis}"
        );
        assert_eq!(row, Some(changed));
    }
    let mut row = Some(live);
    assert!(wb.cas(&mut row, f.owner.public(), &proposal).is_err());
    assert_eq!(row, Some(live));
}

#[test]
fn j3_revoked_writer_no_write_base() {
    let f = Fixture::new();
    let keys = f.keys();
    let q = Quiet::new(&f, 1, true);
    let v = q.verifier(&f, &keys);
    let state = v
        .advance_state(&q.checkpoint(&f, &v), &q.steps(), &q.base)
        .unwrap();
    assert!(
        v.write_base(
            &state,
            &live_authority(state.receipt(), f.member.public()),
            f.member.public()
        )
        .is_err()
    );
    let checkpoint = q.checkpoint(&f, &v);
    let before = v
        .advance_state(
            &checkpoint,
            &[(&q.first, Manifest::head_bytes(&q.base))],
            &q.base,
        )
        .unwrap();
    let wb = v
        .write_base(
            &before,
            &live_authority(&q.first, f.member.public()),
            f.member.public(),
        )
        .unwrap();
    let mut row = Some(live_authority(state.receipt(), f.member.public()));
    let proposal = f.make_manifest(&f.member, Some(&wb.anchor()), q.first.commitment.fence);
    assert!(wb.cas(&mut row, f.member.public(), &proposal).is_err());
    assert_eq!(
        row,
        Some(live_authority(state.receipt(), f.member.public()))
    );
    assert!(
        v.write_base(
            &state,
            &live_authority(state.receipt(), f.owner.public()),
            f.owner.public()
        )
        .is_ok()
    );
}

#[test]
fn j3_state_chain_rejects_gap_replay_fork_and_issuance_mismatch() {
    let f = Fixture::new();
    let keys = f.keys();
    let q = Quiet::new(&f, 3, false);
    let v = q.verifier(&f, &keys);
    let old = q.checkpoint(&f, &v);
    let steps = q.steps();
    assert_eq!(
        v.advance_state(&old, &steps[1..], &q.base).err(),
        Some(Error::MissingLinks.into())
    );
    let mut repeated = steps.clone();
    repeated.insert(1, repeated[0]);
    assert_eq!(
        v.advance_state(&old, &repeated, &q.base).err(),
        Some(Error::RolledBack.into())
    );
    let mut wrong = q.receipts[1].clone();
    wrong.commitment.prior_commit[0] ^= 1;
    f.resign(&mut wrong);
    assert_eq!(
        v.advance_state(&old, &[steps[0], (&wrong, None)], &q.base)
            .err(),
        Some(Error::Forked.into())
    );
    wrong = q.receipts[1].clone();
    wrong.issuance_parent[0] ^= 1;
    f.resign(&mut wrong);
    assert_eq!(
        v.advance_state(&old, &[steps[0], (&wrong, None)], &q.base)
            .err(),
        Some(AdvanceError::IssuanceMismatch)
    );
    assert_eq!(old.anchor(), q.anchor);
    assert_eq!(old.receipt().digest(), q.first.digest());
    assert_eq!(v.first_seen(&q.first, &q.base).unwrap(), Trust::FirstSeen);
    // A valid chain is not by itself a current live fence.
    let state = v.advance_state(&old, &steps[..1], &q.base).unwrap();
    assert!(
        v.write_base(
            &state,
            &live_authority(steps[2].0, f.member.public()),
            f.member.public()
        )
        .is_err()
    );
    assert!(v.advance_state(&old, &steps, &q.base).is_ok());
}

#[test]
fn j3_transfer_invalidation_cannot_be_hidden_by_state_only() {
    let f = Fixture::new();
    let keys = f.keys();
    let (base, first, anchor) = f.base();
    let mut transfer = f.snap(3, 3, false);
    transfer.owner = [42; 16];
    transfer.fence.epoch = 2;
    transfer.fence.policy = 2;
    transfer.writers = vec![f.member.public()];
    let invalid = state_event(
        &f,
        3,
        &transfer,
        &first,
        &first,
        EventKind::InvalidateManifest,
    );
    let mut quiet = f.snap(4, 3, false);
    quiet.owner = transfer.owner;
    quiet.fence.epoch = 2;
    quiet.fence.policy = 2;
    quiet.writers = vec![f.member.public()];
    let state = state_event(&f, 4, &quiet, &first, &invalid, EventKind::StateOnly);
    let mut reconciled = f.snap(5, 4, false);
    reconciled.owner = transfer.owner;
    reconciled.fence.epoch = 2;
    reconciled.fence.policy = 2;
    reconciled.writers = vec![f.member.public()];
    let bytes = f.make_manifest(&f.member, Some(&anchor), reconciled.fence);
    let manifest = f.receipt(5, &reconciled, &f.proposal(&bytes), state.links());
    let mut after = f.snap(6, 4, false);
    after.owner = transfer.owner;
    after.fence.epoch = 2;
    after.fence.policy = 2;
    after.writers = vec![f.member.public()];
    let tail = state_event(&f, 6, &after, &manifest, &manifest, EventKind::StateOnly);
    let history = BTreeMap::from([
        (2, f.snap(2, 2, true)),
        (3, transfer),
        (4, quiet),
        (5, reconciled),
        (6, after),
    ]);
    let v = verifier::Verifier {
        chain: f.chain,
        keys: &keys,
        peer: f.peer.verifying_key(),
        history: &history,
    };
    assert_j3_transfer(
        &f,
        &v,
        [&base, &bytes],
        [&first, &invalid, &state, &manifest, &tail],
    );
}

fn assert_j3_transfer(
    f: &Fixture,
    v: &verifier::Verifier<'_>,
    [base, bytes]: [&[u8]; 2],
    [first, invalid, state, manifest, tail]: [&Receipt; 5],
) {
    let old = v.peer_checkpoint(&f.witness(first), first, base).unwrap();
    let old_state = v
        .advance_state(&old, &[(first, Manifest::head_bytes(base))], base)
        .unwrap();
    let before = live_authority(first, f.owner.public());
    let previous_base = v.write_base(&old_state, &before, f.owner.public()).unwrap();
    let old_proposal = f.make_manifest(&f.owner, Some(&old.anchor()), before.commitment.fence);
    let steps = [(invalid, None), (state, None)];
    for n in 1..=steps.len() {
        let ctx = v.advance_state(&old, &steps[..n], base).unwrap();
        let current = live_authority(steps[n - 1].0, f.member.public());
        assert!(v.write_base(&ctx, &current, f.member.public()).is_err());
        let mut row = Some(current);
        assert!(
            previous_base
                .cas(&mut row, f.owner.public(), &old_proposal)
                .is_err()
        );
        assert_eq!(row, Some(current));
    }
    let mut full = steps.to_vec();
    full.push((manifest, Manifest::head_bytes(bytes)));
    full.push((tail, None));
    let ctx = v.advance_state(&old, &full, bytes).unwrap();
    assert_eq!(ctx.anchor().sequence(), 2);
    assert_eq!(ctx.receipt().chain, first.chain);
    assert_eq!(ctx.receipt().commitment.current_owner, [42; 16]);
    assert!(
        v.write_base(
            &ctx,
            &live_authority(tail, f.owner.public()),
            f.owner.public()
        )
        .is_err()
    );
    let wb = v
        .write_base(
            &ctx,
            &live_authority(tail, f.member.public()),
            f.member.public(),
        )
        .unwrap();
    assert_eq!(wb.anchor(), Anchor::at(&f.proposal(bytes)));
    assert!(v.advance_state(&old, &full, base).is_err());
}

#[test]
fn j3_same_epoch_invalidation_and_epoch_only_change_are_independent_fences() {
    let f = Fixture::new();
    let keys = f.keys();
    let (base, first, _) = f.base();
    for kind in [EventKind::InvalidateManifest, EventKind::StateOnly] {
        let mut snap = f.snap(
            3,
            if kind == EventKind::InvalidateManifest {
                3
            } else {
                2
            },
            true,
        );
        if kind == EventKind::StateOnly {
            snap.fence.epoch = 2;
        }
        let r = state_event(&f, 3, &snap, &first, &first, kind);
        let history = BTreeMap::from([(2, f.snap(2, 2, true)), (3, snap)]);
        let v = verifier::Verifier {
            chain: f.chain,
            keys: &keys,
            peer: f.peer.verifying_key(),
            history: &history,
        };
        let old = v
            .peer_checkpoint(&f.witness(&first), &first, &base)
            .unwrap();
        let ctx = v.advance_state(&old, &[(&r, None)], &base).unwrap();
        assert!(
            v.write_base(
                &ctx,
                &live_authority(&r, f.member.public()),
                f.member.public()
            )
            .is_err()
        );
    }
}

#[test]
fn j3_h1_all_ingress_paths_and_exact_proposal() {
    let f = Fixture::new();
    let keys = f.keys();
    let q = Quiet::new(&f, 1, false);
    let v = q.verifier(&f, &keys);
    let old = q.checkpoint(&f, &v);
    let state = v.advance_state(&old, &q.steps(), &q.base).unwrap();
    let live = live_authority(state.receipt(), f.member.public());
    let wb = v.write_base(&state, &live, f.member.public()).unwrap();
    let mut snap = f.snap(4, 3, true);
    snap.fence.policy = live.commitment.fence.policy;
    snap.policy_hash = [16; 32];
    let mut prior = f.snap(3, 2, true);
    prior.fence.policy = snap.fence.policy;
    prior.policy_hash = snap.policy_hash;
    let next_history = BTreeMap::from([(2, f.snap(2, 2, true)), (3, prior), (4, snap)]);
    let next_v = verifier::Verifier {
        chain: f.chain,
        keys: &keys,
        peer: f.peer.verifying_key(),
        history: &next_history,
    };
    for axis in 0..6 {
        let mut fence = live.commitment.fence;
        // Test both extreme and merely greater-than-authority numbers.
        match axis % 3 {
            0 => fence.epoch = if axis < 3 { u64::MAX } else { fence.epoch + 1 },
            1 => fence.policy = if axis < 3 { u64::MAX } else { fence.policy + 1 },
            _ => {
                fence.membership = if axis < 3 {
                    u64::MAX
                } else {
                    fence.membership + 1
                }
            }
        }
        let bad = f.make_manifest(&f.member, Some(&wb.anchor()), fence);
        let signed = f.proposal(&bad);
        // Control for the design model; the candidate API is unchanged (H1 open).
        assert!(
            Manifest::open(&bad, &wb.anchor().scope(), Some(&wb.anchor()), &[], |h| f
                .auth(h))
            .is_ok()
        );
        let mut row = Some(live);
        assert!(
            wb.cas(&mut row, f.member.public(), &bad).is_err(),
            "proposal axis {axis}"
        );
        assert_eq!(row, Some(live));
        assert_j3_h1_receipt(
            &f,
            &next_v,
            &old,
            state.receipt(),
            &next_history[&4],
            &bad,
            &signed,
        );
    }
    let mut row = Some(live);
    assert!(wb.cas(&mut row, f.member.public(), &q.base).is_err());
    let other = f.make_manifest(&f.owner, Some(&wb.anchor()), live.commitment.fence);
    assert!(wb.cas(&mut row, f.member.public(), &other).is_err());
    assert_eq!(row, Some(live));
    let good = f.make_manifest(&f.member, Some(&wb.anchor()), live.commitment.fence);
    let mut tampered = good.clone();
    tampered.push(1);
    assert!(wb.cas(&mut row, f.member.public(), &tampered).is_err());
    assert!(wb.cas(&mut row, f.member.public(), &good).is_ok());
    let receipt = f.receipt(
        4,
        &next_history[&4],
        &f.proposal(&good),
        state.receipt().links(),
    );
    assert_eq!(
        next_v.first_seen(&receipt, &good).unwrap(),
        Trust::FirstSeen
    );
    assert!(
        next_v
            .peer_checkpoint(&f.witness(&receipt), &receipt, &good)
            .is_ok()
    );
    assert!(
        next_v
            .advance_state(
                &old,
                &[
                    (state.receipt(), None),
                    (&receipt, Manifest::head_bytes(&good))
                ],
                &good
            )
            .is_ok()
    );
}

fn assert_j3_h1_receipt(
    f: &Fixture,
    v: &verifier::Verifier<'_>,
    old: &verifier::VerifiedManifestContext,
    prior: &Receipt,
    snap: &Snapshot<'_>,
    bad: &[u8],
    signed: &SignedHead,
) {
    let receipt = f.receipt(4, snap, signed, prior.links());
    for forged in [false, true] {
        let mut r = receipt.clone();
        if forged {
            r.commitment.fence.epoch = signed.head.scope.epoch();
            r.commitment.fence.policy = signed.head.policy_version;
            r.commitment.fence.membership = signed.head.membership_version;
            f.resign(&mut r);
        }
        assert!(v.first_seen(&r, bad).is_err());
        assert!(v.peer_checkpoint(&f.witness(&r), &r, bad).is_err());
        assert!(
            v.advance_state(old, &[(prior, None), (&r, Manifest::head_bytes(bad))], bad)
                .is_err()
        );
    }
}

#[test]
fn j3_checked_overflow_and_schema_ceiling_do_not_consume_row() {
    let f = Fixture::new();
    let keys = f.keys();
    for seq in [u64::MAX, 21] {
        let mut snap = f.snap(seq, 2, true);
        snap.fence.state_version = if seq == u64::MAX { 2 } else { 1_000_000_000 };
        snap.fence.upload_state_version = snap.fence.state_version;
        let bytes = f.make_manifest(&f.owner, None, snap.fence);
        let r = f.receipt(seq, &snap, &f.proposal(&bytes), ([8; 32], [9; 32]));
        let history = BTreeMap::from([(seq, snap)]);
        let v = verifier::Verifier {
            chain: f.chain,
            keys: &keys,
            peer: f.peer.verifying_key(),
            history: &history,
        };
        let checkpoint = v.peer_checkpoint(&f.witness(&r), &r, &bytes).unwrap();
        let ctx = v
            .advance_state(&checkpoint, &[(&r, Manifest::head_bytes(&bytes))], &bytes)
            .unwrap();
        let live = live_authority(&r, f.member.public());
        let wb = v.write_base(&ctx, &live, f.member.public()).unwrap();
        let proposal = f.make_manifest(&f.member, Some(&wb.anchor()), live.commitment.fence);
        let mut row = Some(live);
        assert_eq!(
            wb.cas(&mut row, f.member.public(), &proposal),
            Err(Error::LimitExceeded)
        );
        assert_eq!(row, Some(live));
    }
}

#[test]
fn j3_exact_actor_key_and_replay_cas() {
    let f = Fixture::new();
    let keys = f.keys();
    let (bytes, first, at) = f.base();
    let history = BTreeMap::from([(2, f.snap(2, 2, true))]);
    let v = verifier::Verifier {
        chain: f.chain,
        keys: &keys,
        peer: f.peer.verifying_key(),
        history: &history,
    };
    let old = v
        .peer_checkpoint(&f.witness(&first), &first, &bytes)
        .unwrap();
    let ctx = v
        .advance_state(&old, &[(&first, Manifest::head_bytes(&bytes))], &bytes)
        .unwrap();
    let live = live_authority(&first, f.owner.public());
    let wb = v.write_base(&ctx, &live, f.owner.public()).unwrap();
    let imposter = DeviceIdentity::generate(f.owner.public().device()).unwrap();
    assert_ne!(
        imposter.public().fingerprint(),
        f.owner.public().fingerprint()
    );
    assert!(
        v.write_base(
            &ctx,
            &live_authority(&first, imposter.public()),
            imposter.public()
        )
        .is_err()
    );
    let forged = f.make_manifest(&imposter, Some(&at), live.commitment.fence);
    let mut row = Some(live);
    assert!(wb.cas(&mut row, imposter.public(), &forged).is_err());
    assert!(wb.cas(&mut row, f.owner.public(), &bytes).is_err());
    assert_eq!(row, Some(live));
    assert!(
        wb.cas(
            &mut row,
            f.owner.public(),
            &f.make_manifest(&f.owner, Some(&at), live.commitment.fence)
        )
        .is_ok()
    );
}

#[test]
fn j3_state_tail_validation_and_reauthentication() {
    let f = Fixture::new();
    let mut keys = f.keys();
    let q = Quiet::new(&f, 40, false);
    let v = q.verifier(&f, &keys);
    let old = q.checkpoint(&f, &v);
    assert!(v.advance_state(&old, &[], &q.base).is_err());
    let r = &q.receipts[0];
    assert!(
        v.advance_state(&old, &[(r, Manifest::head_bytes(&q.base))], &q.base)
            .is_err()
    );
    let mut wrong = r.clone();
    wrong.sig[0] ^= 1;
    assert!(v.advance_state(&old, &[(&wrong, None)], &q.base).is_err());
    wrong = r.clone();
    wrong.commitment.state_hash[0] ^= 1;
    f.resign(&mut wrong);
    assert!(v.advance_state(&old, &[(&wrong, None)], &q.base).is_err());
    wrong = r.clone();
    wrong.commitment.position.head[0] ^= 1;
    f.resign(&mut wrong);
    assert!(v.advance_state(&old, &[(&wrong, None)], &q.base).is_err());
    let mut damaged = q.base.clone();
    damaged.push(1);
    assert!(v.advance_state(&old, &q.steps(), &damaged).is_err());
    let ctx = v.advance_state(&old, &q.steps(), &q.base).unwrap();
    let live = live_authority(ctx.receipt(), f.member.public());
    // New authenticated key list invalidates historical/intermediate
    // receipts, independently of the key signing the current tail.
    let mut live = live;
    live.receipt_key_list_version = 3;
    keys.list_version = 3;
    keys.minimum_list_version = 3;
    keys.keys.get_mut(&1).unwrap().compromised_at_list = Some(3);
    for receipt in &q.receipts {
        keys.previously_observed.insert(receipt.digest(), 2);
    }
    let v = q.verifier(&f, &keys);
    assert!(keys.verify(ctx.receipt()).is_ok());
    // Only historical receipt missing observation.
    assert!(v.write_base(&ctx, &live, f.member.public()).is_err());
    keys.previously_observed.insert(q.first.digest(), 2);
    keys.previously_observed.remove(&q.receipts[0].digest());
    let v = q.verifier(&f, &keys);
    // Both endpoints admissible, one intermediate not.
    assert!(v.write_base(&ctx, &live, f.member.public()).is_err());
    keys.previously_observed.insert(q.receipts[0].digest(), 2);
    keys.keys.get_mut(&2).unwrap().compromised_at_list = Some(3);
    keys.previously_observed.remove(&ctx.receipt().digest());
    let v = q.verifier(&f, &keys);
    // All other receipts admissible, latest not.
    assert!(keys.verify(&q.first).is_ok());
    assert!(v.write_base(&ctx, &live, f.member.public()).is_err());
    keys.previously_observed.insert(ctx.receipt().digest(), 2);
    let v = q.verifier(&f, &keys);
    assert!(v.write_base(&ctx, &live, f.member.public()).is_ok());
}

// Q v2 is the closed verifier model. J/J2/J3 above remain historical
// regression fixtures; no production module is exposed.
#[path = "manifest_receipt_v2.rs"]
mod v2;
