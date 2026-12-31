//! Local Space history only. This does not alter the personal Vault Store or
//! DVMF/DVTR formats. DVFH is a provisional local marker in the independently
//! protected `AnchorStore`, never a network receipt encoding. All state changes
//! are one durable exact CAS; no disk object or caller callback is mutated
//! outside that transaction. A Disk lease prevents competing handles for the
//! local directory; CAS also fences stale handles sharing an anchor backend.

use crate::disk::{Disk, Held, Lease};
use crate::{AnchorStore, Error};
use duovault_vault_crypto::receipt_fork::{
    Chain, ConflictEvidence, Context, VerifiedAnchor, VerifiedReceipt,
};
use duovault_vault_crypto::{ContainerId, PROTOTYPE_VERSION};
use sha2::{Digest, Sha256};
use std::sync::Arc;

const MAGIC: &[u8; 4] = b"DVFH";
const PAYLOAD_LEN: usize = 4 + 2 + 1 + 48 + 8 + 3 * 32 + 8 + 5 * 32;
const LEN: usize = PAYLOAD_LEN + 32;
type Hash = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HistoryError {
    #[error("space_history.frozen")]
    Frozen,
    #[error("space_history.unanchored")]
    Unanchored,
    #[error("space_history.destroyed")]
    Destroyed,
    #[error("space_history.context_mismatch")]
    Mismatch,
    #[error("space_history.damaged")]
    Damaged,
    #[error("space_history.reopen_required")]
    ReopenRequired,
    #[error(transparent)]
    Storage(#[from] Error),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistoryStatus {
    Missing,
    Active,
    Frozen,
    Destroyed,
}

/// Last locally accepted point; on Frozen it is retained for inspection, NOT
/// a proof that this point lies before the fork or permission to read plaintext
/// from a divergent branch. This module stores no object bytes or content keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HistoryPoint {
    context: Context,
    content: Hash,
    issuance: Hash,
}
impl HistoryPoint {
    fn receipt(r: &VerifiedReceipt) -> Self {
        Self {
            context: r.context(),
            content: r.content(),
            issuance: r.issuance(),
        }
    }
    #[must_use]
    pub const fn context(self) -> Context {
        self.context
    }
    #[must_use]
    pub const fn content(self) -> Hash {
        self.content
    }
    #[must_use]
    pub const fn issuance(self) -> Hash {
        self.issuance
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Conflict {
    context: Context,
    contents: [Hash; 2],
    issuances: [Hash; 2],
}
impl Conflict {
    fn verified(proof: &ConflictEvidence) -> Self {
        Self {
            context: proof.context(),
            contents: proof.contents(),
            issuances: proof.issuances(),
        }
    }
    fn valid(self) -> bool {
        // Only content inequality defines a fork. Issuance digests are opaque
        // evidence, not an additional discriminator, and no digest value is
        // reserved by the verified receipt interface.
        self.contents[0] != self.contents[1]
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
enum State {
    Active,
    Frozen(Box<Conflict>),
    Destroyed,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Record {
    chain: Chain,
    point: Option<HistoryPoint>,
    state: State,
}
impl Record {
    fn status(&self) -> HistoryStatus {
        match self.state {
            State::Active => HistoryStatus::Active,
            State::Frozen(_) => HistoryStatus::Frozen,
            State::Destroyed => HistoryStatus::Destroyed,
        }
    }
    fn active(self) -> Result<Self, HistoryError> {
        match self.state {
            State::Active => Ok(self),
            State::Frozen(_) => Err(HistoryError::Frozen),
            State::Destroyed => Err(HistoryError::Destroyed),
        }
    }
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(LEN);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&PROTOTYPE_VERSION.to_be_bytes());
        out.push(match self.state {
            State::Active => 1,
            State::Frozen(_) => 2,
            State::Destroyed => 3,
        });
        let chain = self.chain;
        out.extend_from_slice(&chain.deployment());
        out.extend_from_slice(&chain.account());
        out.extend_from_slice(chain.space().as_bytes());
        if let Some(point) = self.point {
            out.extend_from_slice(&point.context.sequence().to_be_bytes());
            out.extend_from_slice(&point.context.key());
            out.extend_from_slice(&point.content);
            out.extend_from_slice(&point.issuance);
        } else {
            out.resize(4 + 2 + 1 + 48 + 8 + 3 * 32, 0);
        }
        if let State::Frozen(proof) = &self.state {
            out.extend_from_slice(&proof.context.sequence().to_be_bytes());
            out.extend_from_slice(&proof.context.key());
            for hash in proof.contents.into_iter().chain(proof.issuances) {
                out.extend_from_slice(&hash);
            }
        } else {
            out.resize(PAYLOAD_LEN, 0);
        }
        out.extend_from_slice(&Sha256::digest(&out));
        out
    }
    fn decode(input: &[u8], chain: Chain) -> Result<Self, HistoryError> {
        if input.len() != LEN
            || Sha256::digest(&input[..PAYLOAD_LEN]).as_slice() != &input[PAYLOAD_LEN..]
        {
            return Err(HistoryError::Damaged);
        }
        let mut rest = &input[..PAYLOAD_LEN];
        if take::<4>(&mut rest)? != *MAGIC
            || u16::from_be_bytes(take(&mut rest)?) != PROTOTYPE_VERSION
        {
            return Err(HistoryError::Damaged);
        }
        let [tag] = take(&mut rest)?;
        let stored_chain = Chain::new(
            take(&mut rest)?,
            take(&mut rest)?,
            ContainerId::new(take(&mut rest)?).map_err(|_| HistoryError::Damaged)?,
        )
        .map_err(|_| HistoryError::Damaged)?;
        if stored_chain != chain {
            return Err(HistoryError::Mismatch);
        }
        let sequence = u64::from_be_bytes(take(&mut rest)?);
        let key = take(&mut rest)?;
        let commitment = take(&mut rest)?;
        let issuance = take(&mut rest)?;
        let point = if sequence == 0
            && key == [0; 32]
            && commitment == [0; 32]
            && issuance == [0; 32]
            && tag == 2
        {
            None
        } else {
            let context = Context::new(chain, sequence, key).map_err(|_| HistoryError::Damaged)?;
            let point = HistoryPoint {
                context,
                content: commitment,
                issuance,
            };
            Some(point)
        };
        let state = match tag {
            1 | 3 if rest.iter().all(|b| *b == 0) => {
                if tag == 1 {
                    State::Active
                } else {
                    State::Destroyed
                }
            }
            2 => {
                let context = Context::new(
                    chain,
                    u64::from_be_bytes(take(&mut rest)?),
                    take(&mut rest)?,
                )
                .map_err(|_| HistoryError::Damaged)?;
                let proof = Conflict {
                    context,
                    contents: [take(&mut rest)?, take(&mut rest)?],
                    issuances: [take(&mut rest)?, take(&mut rest)?],
                };
                if !rest.is_empty() || !proof.valid() {
                    return Err(HistoryError::Damaged);
                }
                State::Frozen(Box::new(proof))
            }
            _ => return Err(HistoryError::Damaged),
        };
        Ok(Self {
            chain,
            point,
            state,
        })
    }
}
fn take<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N], HistoryError> {
    let (bytes, tail) = rest.split_at_checked(N).ok_or(HistoryError::Damaged)?;
    *rest = tail;
    bytes.try_into().map_err(|_| HistoryError::Damaged)
}

/// Local history for exactly one chain. Use a dedicated trusted anchor slot
/// (not the personal-vault DVTR slot), and a dedicated directory lease.
/// The backend must provide the durable atomic CAS contract of `AnchorStore`.
/// No public raw state writer, constructor for receipt proof, or unfreeze API.
/// ```compile_fail
/// use duovault_vault_store::space_history::SpaceHistory;
/// fn cannot_unfreeze<A: duovault_vault_store::AnchorStore>(s: &mut SpaceHistory<A>) { s.unfreeze().unwrap(); }
/// ```
/// ```compile_fail
/// use duovault_vault_store::space_history::{SpaceHistory, HistoryPoint};
/// fn cannot_bootstrap_raw<A: duovault_vault_store::AnchorStore>(s: &mut SpaceHistory<A>, p: HistoryPoint) { s.bootstrap_point(p).unwrap(); }
/// ```
/// ```compile_fail
/// use duovault_vault_store::space_history::SpaceHistory;
/// fn cannot_freeze_raw<A: duovault_vault_store::AnchorStore>(s: &mut SpaceHistory<A>) { s.freeze(todo!()).unwrap(); }
/// ```
pub struct SpaceHistory<A> {
    _held: Arc<Held>,
    anchors: A,
    chain: Chain,
    uncertain: bool,
}
impl<A: AnchorStore> SpaceHistory<A> {
    /// Open and validate existing state, without rewriting missing or corrupt
    /// markers. Missing legacy state remains read-only until an independent
    /// verified checkpoint is supplied.
    /// # Errors
    /// In-use directory, unreadable/corrupt/foreign marker.
    pub fn open(disk: &impl Disk, anchors: A, chain: Chain) -> Result<Self, HistoryError> {
        Self::open_lease(disk.lease(), anchors, chain)
    }
    fn open_lease(lease: Lease, anchors: A, chain: Chain) -> Result<Self, HistoryError> {
        let store = Self {
            _held: lease.take()?,
            anchors,
            chain,
            uncertain: false,
        };
        store.load()?;
        Ok(store)
    }
    fn load(&self) -> Result<Option<(Record, Vec<u8>)>, HistoryError> {
        self.anchors
            .load()?
            .map(|bytes| Record::decode(&bytes, self.chain).map(|r| (r, bytes)))
            .transpose()
    }
    /// # Errors
    /// Unreadable or damaged marker; never interpret it as Active.
    pub fn status(&self) -> Result<HistoryStatus, HistoryError> {
        if self.uncertain {
            return Err(HistoryError::ReopenRequired);
        }
        Ok(self
            .load()?
            .map_or(HistoryStatus::Missing, |(r, _)| r.status()))
    }
    /// Last accepted point retained for inspection, even after freeze/destroy.
    /// # Errors
    /// Unreadable or damaged marker.
    pub fn point(&self) -> Result<Option<HistoryPoint>, HistoryError> {
        Ok(self.load()?.and_then(|(r, _)| r.point))
    }
    /// Bootstrap only a missing marker with an independently verified anchor.
    /// Never replaces Active, Frozen, or Destroyed.
    /// # Errors
    /// Existing marker, wrong chain, storage or unknown CAS outcome.
    pub fn bootstrap(&mut self, anchor: &VerifiedAnchor) -> Result<(), HistoryError> {
        self.bootstrap_point(HistoryPoint::receipt(anchor.receipt()))
    }
    fn bootstrap_point(&mut self, point: HistoryPoint) -> Result<(), HistoryError> {
        self.ensure_certain()?;
        self.check_point(point)?;
        if self.load()?.is_some() {
            return Err(HistoryError::Mismatch);
        }
        self.publish(
            None,
            &Record {
                chain: self.chain,
                point: Some(point),
                state: State::Active,
            },
        )
    }
    /// Commit the exact next verified receipt. A same-context content conflict
    /// freezes durably before returning Frozen. No write authority is returned.
    /// # Errors
    /// Frozen, missing, destroyed, wrong lineage, or storage failure.
    pub fn commit(&mut self, receipt: &VerifiedReceipt) -> Result<(), HistoryError> {
        self.advance(
            HistoryPoint::receipt(receipt),
            receipt.prior_content(),
            receipt.prior_issuance(),
            false,
        )
    }
    /// Observe an exact replay or next verified receipt; no rollback, skip,
    /// alternative issuance or anchor overwrite. A same-context content conflict
    /// freezes durably before returning Frozen. Even an exact replay is denied
    /// when frozen (read-only inspection is a different operation).
    /// # Errors
    /// As for commit.
    pub fn observe(&mut self, receipt: &VerifiedReceipt) -> Result<(), HistoryError> {
        self.advance(
            HistoryPoint::receipt(receipt),
            receipt.prior_content(),
            receipt.prior_issuance(),
            true,
        )
    }
    fn advance(
        &mut self,
        point: HistoryPoint,
        prior_content: Hash,
        prior_issuance: Hash,
        replay_ok: bool,
    ) -> Result<(), HistoryError> {
        let (old, bytes) = self.active()?;
        self.check_point(point)?;
        let current = old.point.ok_or(HistoryError::Damaged)?;
        // Both points have verified provenance: the old one was accepted under
        // the trusted marker, and the incoming point comes from VerifiedReceipt.
        // Compare complete historical context before classifying content.
        if current.context == point.context && current.content != point.content {
            let proof = Conflict {
                context: current.context,
                contents: [current.content, point.content],
                issuances: [current.issuance, point.issuance],
            };
            return self.auto_freeze(old, bytes, proof);
        }
        if replay_ok && current == point {
            return self.publish(Some(&bytes), &old);
        }
        if current.context.sequence().checked_add(1) != Some(point.context.sequence())
            || prior_content != current.content
            || prior_issuance != current.issuance
        {
            return Err(HistoryError::Mismatch);
        }
        self.publish(
            Some(&bytes),
            &Record {
                chain: self.chain,
                point: Some(point),
                state: State::Active,
            },
        )
    }
    // The first attempt is the very same CAS that would publish the advance.
    // A *definite* compare miss does not invalidate the already verified pair.
    // Preserve it, reload the authoritative marker, and retry against that exact
    // snapshot without moving its point. Ambiguous I/O never permits a retry.
    fn auto_freeze(
        &mut self,
        old: Record,
        bytes: Vec<u8>,
        proof: Conflict,
    ) -> Result<(), HistoryError> {
        let mut snapshot = (old, bytes);
        for _ in 0..3 {
            let (record, expected) = snapshot;
            match record.state {
                State::Frozen(_) => return Err(HistoryError::Frozen),
                State::Destroyed => return Err(HistoryError::Destroyed),
                State::Active => {}
            }
            let replacement = Record {
                state: State::Frozen(Box::new(proof)),
                ..record
            };
            if self.try_publish(Some(&expected), &replacement)? {
                return Err(HistoryError::Frozen);
            }
            snapshot = match self.load() {
                Ok(Some(value)) => value,
                _ => return self.uncertain(),
            };
        }
        // Contention exhausted the bounded attempts. Only an authoritative
        // terminal marker can report its state; otherwise fail closed.
        match snapshot.0.state {
            State::Frozen(_) => Err(HistoryError::Frozen),
            State::Destroyed => Err(HistoryError::Destroyed),
            State::Active => self.uncertain(),
        }
    }

    /// Ordinary local history destruction. A current independently checked
    /// checkpoint is required; the durable tombstone retains the anchor and
    /// prevents new bootstrap. No physical object deletion is exposed here.
    /// # Errors
    /// Frozen/missing/destroyed, stale/wrong checkpoint, storage failure.
    pub fn destroy(&mut self, anchor: &VerifiedAnchor) -> Result<(), HistoryError> {
        self.destroy_point(HistoryPoint::receipt(anchor.receipt()))
    }
    fn destroy_point(&mut self, point: HistoryPoint) -> Result<(), HistoryError> {
        let (old, bytes) = self.active()?;
        if Some(point) != old.point {
            return Err(HistoryError::Mismatch);
        }
        self.publish(
            Some(&bytes),
            &Record {
                state: State::Destroyed,
                ..old
            },
        )
    }
    /// Report genuine conflict for this chain. The first proof is retained;
    /// repeated valid reports do not overwrite it, and no action opens freeze.
    /// # Errors
    /// Wrong chain, destroyed, or storage failure.
    pub fn report_conflict(&mut self, evidence: &ConflictEvidence) -> Result<(), HistoryError> {
        self.freeze(Conflict::verified(evidence))
    }
    fn freeze(&mut self, proof: Conflict) -> Result<(), HistoryError> {
        self.ensure_certain()?;
        if proof.context.chain() != self.chain || !proof.valid() {
            return Err(HistoryError::Mismatch);
        }
        let loaded = match self.load() {
            Ok(value) => value,
            Err(error) => {
                self.uncertain = true;
                return Err(error);
            }
        };
        let Some((old, bytes)) = loaded else {
            // Valid conflict must also hold an unanchored legacy history; do
            // not invent an anchor, or let a later bootstrap reset the hold.
            return self.publish(
                None,
                &Record {
                    chain: self.chain,
                    point: None,
                    state: State::Frozen(Box::new(proof)),
                },
            );
        };
        match old.state {
            State::Frozen(_) => Ok(()),
            State::Destroyed => Err(HistoryError::Destroyed),
            State::Active => self.publish(
                Some(&bytes),
                &Record {
                    state: State::Frozen(Box::new(proof)),
                    ..old
                },
            ),
        }
    }
    fn ensure_certain(&self) -> Result<(), HistoryError> {
        if self.uncertain {
            Err(HistoryError::ReopenRequired)
        } else {
            Ok(())
        }
    }
    fn check_point(&self, point: HistoryPoint) -> Result<(), HistoryError> {
        if point.context.chain() == self.chain {
            Ok(())
        } else {
            Err(HistoryError::Mismatch)
        }
    }
    fn active(&self) -> Result<(Record, Vec<u8>), HistoryError> {
        self.ensure_certain()?;
        let (old, bytes) = self.load()?.ok_or(HistoryError::Unanchored)?;
        Ok((old.active()?, bytes))
    }
    fn uncertain<T>(&mut self) -> Result<T, HistoryError> {
        self.uncertain = true;
        Err(HistoryError::ReopenRequired)
    }
    fn publish(
        &mut self,
        expected: Option<&[u8]>,
        replacement: &Record,
    ) -> Result<(), HistoryError> {
        if self.try_publish(expected, replacement)? {
            Ok(())
        } else {
            self.uncertain()
        }
    }
    // Only an exact false CAS is known not to have written the replacement.
    // An error has unknown outcome; only exact authoritative reread settles it.
    fn try_publish(
        &mut self,
        expected: Option<&[u8]>,
        replacement: &Record,
    ) -> Result<bool, HistoryError> {
        let bytes = replacement.encode();
        match self.anchors.compare_and_swap(expected, &bytes) {
            Ok(applied) => Ok(applied),
            Err(_)
                if self
                    .anchors
                    .load()
                    .is_ok_and(|actual| actual.as_deref() == Some(&bytes)) =>
            {
                Ok(true)
            }
            Err(_) => self.uncertain(),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::{Condvar, Mutex};
    use std::time::Duration;

    #[derive(Default)]
    struct Pause {
        flags: Mutex<(bool, bool)>,
        wake: Condvar,
    }
    impl Pause {
        fn block(&self) {
            let mut flags = self.flags.lock().unwrap();
            flags.0 = true;
            self.wake.notify_all();
            let (flags, _) = self
                .wake
                .wait_timeout_while(flags, Duration::from_secs(10), |f| !f.1)
                .unwrap();
            assert!(flags.1, "race release timeout");
        }
        fn entered(&self) {
            let flags = self.flags.lock().unwrap();
            let (flags, _) = self
                .wake
                .wait_timeout_while(flags, Duration::from_secs(10), |f| !f.0)
                .unwrap();
            assert!(flags.0, "CAS was never attempted");
        }
        fn release(&self) {
            self.flags.lock().unwrap().1 = true;
            self.wake.notify_all();
        }
    }

    // This models the existing AnchorStore atomic-durable contract, not a
    // Keychain/Keystore qualification. A crash is before or after its single
    // atomic replacement. No test exposes a receipt or unfreeze constructor.
    #[derive(Clone, Copy, Debug, Default)]
    enum Fault {
        #[default]
        None,
        Load,
        Before,
        After,
        AfterUnreadable,
        CrashBefore,
        CrashAfter,
    }
    #[derive(Default)]
    struct Saved {
        bytes: Option<Vec<u8>>,
        fault: Fault,
        reads_fail: bool,
        writes: usize,
    }
    #[derive(Clone, Default)]
    struct Anchor {
        saved: Arc<Mutex<Saved>>,
        pause: Option<Arc<Pause>>,
    }
    impl AnchorStore for Anchor {
        fn load(&self) -> Result<Option<Vec<u8>>, Error> {
            let mut s = self.saved.lock().unwrap();
            if s.reads_fail || matches!(s.fault, Fault::Load) {
                s.fault = Fault::None;
                return Err(Error::Io);
            }
            Ok(s.bytes.clone())
        }
        fn compare_and_swap(
            &self,
            expected: Option<&[u8]>,
            replacement: &[u8],
        ) -> Result<bool, Error> {
            if let Some(pause) = &self.pause {
                pause.block();
            }
            let mut s = self.saved.lock().unwrap();
            let fault = std::mem::take(&mut s.fault);
            match fault {
                Fault::Before => return Err(Error::Io),
                Fault::CrashBefore => {
                    drop(s);
                    panic!("before durable CAS");
                }
                _ => {}
            }
            if s.bytes.as_deref() != expected {
                return Ok(false);
            }
            s.bytes = Some(replacement.to_vec());
            s.writes += 1;
            match fault {
                Fault::After => Err(Error::Io),
                Fault::AfterUnreadable => {
                    s.reads_fail = true;
                    Err(Error::Io)
                }
                Fault::CrashAfter => {
                    drop(s);
                    panic!("after durable CAS");
                }
                _ => Ok(true),
            }
        }
    }
    impl Anchor {
        fn bytes(&self) -> Option<Vec<u8>> {
            self.saved.lock().unwrap().bytes.clone()
        }
        fn fault(&self, fault: Fault) {
            self.saved.lock().unwrap().fault = fault;
        }
        fn heal(&self) {
            let mut s = self.saved.lock().unwrap();
            s.reads_fail = false;
            s.fault = Fault::None;
        }
        fn set(&self, bytes: Vec<u8>) {
            self.saved.lock().unwrap().bytes = Some(bytes);
        }
    }
    fn chain(n: u8) -> Chain {
        Chain::new([11; 16], [12; 16], ContainerId::new([n; 16]).unwrap()).unwrap()
    }
    fn point(chain: Chain, sequence: u64, content: u8, issuance: u8) -> HistoryPoint {
        HistoryPoint {
            context: Context::new(chain, sequence, [19; 32]).unwrap(),
            content: [content; 32],
            issuance: [issuance; 32],
        }
    }
    fn proof(chain: Chain) -> Conflict {
        Conflict {
            context: Context::new(chain, 1, [19; 32]).unwrap(),
            contents: [[2; 32], [3; 32]],
            issuances: [[4; 32], [5; 32]],
        }
    }
    fn open(a: &Anchor, c: Chain) -> SpaceHistory<Anchor> {
        SpaceHistory::open_lease(Lease::default(), a.clone(), c).unwrap()
    }
    fn bootstrap(a: &Anchor, c: Chain) -> SpaceHistory<Anchor> {
        let mut s = open(a, c);
        s.bootstrap_point(point(c, 1, 2, 4)).unwrap();
        s
    }
    fn frozen(s: &mut SpaceHistory<Anchor>, c: Chain, current: Option<HistoryPoint>) {
        assert_eq!(s.status(), Ok(HistoryStatus::Frozen));
        assert_eq!(s.point(), Ok(current));
        let p = current.unwrap_or(point(c, 1, 2, 4));
        let next = point(c, p.context.sequence() + 1, 6, 7);
        assert_eq!(
            s.advance(next, p.content, p.issuance, false),
            Err(HistoryError::Frozen)
        );
        assert_eq!(
            s.advance(next, p.content, p.issuance, true),
            Err(HistoryError::Frozen)
        );
        assert_eq!(
            s.advance(p, p.content, p.issuance, true),
            Err(HistoryError::Frozen)
        );
        assert_eq!(s.destroy_point(p), Err(HistoryError::Frozen));
        assert_eq!(s.bootstrap_point(p), Err(HistoryError::Mismatch));
    }
    #[test]
    fn v7_space_active_and_frozen_gate_real_mutators() {
        let a = Anchor::default();
        let c = chain(13);
        let mut s = bootstrap(&a, c);
        let first = point(c, 1, 2, 4);
        let next = point(c, 2, 6, 7);
        let third = point(c, 3, 8, 9);
        assert_eq!(
            s.advance(next, first.content, first.issuance, false),
            Ok(())
        );
        assert_eq!(s.advance(next, first.content, first.issuance, true), Ok(()));
        assert_eq!(s.advance(third, next.content, next.issuance, true), Ok(()));
        assert_eq!(s.point(), Ok(Some(third)));
        for invalid in [
            first,
            point(c, 3, 8, 10),
            point(c, 5, 10, 11),
            point(chain(99), 4, 10, 11),
        ] {
            assert_eq!(
                s.advance(invalid, third.content, third.issuance, true),
                Err(HistoryError::Mismatch)
            );
        }
        let fourth = point(c, 4, 10, 11);
        assert_eq!(
            s.advance(fourth, first.content, third.issuance, false),
            Err(HistoryError::Mismatch)
        );
        assert_eq!(
            s.advance(fourth, third.content, first.issuance, false),
            Err(HistoryError::Mismatch)
        );
        assert_eq!(s.destroy_point(first), Err(HistoryError::Mismatch));
        assert_eq!(s.freeze(proof(chain(99))), Err(HistoryError::Mismatch));
        let mut invalid = proof(c);
        invalid.contents[1] = invalid.contents[0];
        assert_eq!(s.freeze(invalid), Err(HistoryError::Mismatch));
        assert_eq!(s.status(), Ok(HistoryStatus::Active));
        s.freeze(proof(c)).unwrap();
        let frozen_bytes = a.bytes();
        frozen(&mut s, c, Some(third));
        let mut another = proof(c);
        another.contents[1] = [44; 32];
        another.issuances[1] = [45; 32];
        s.freeze(another).unwrap();
        assert_eq!(a.bytes(), frozen_bytes, "first conflict retained");
        drop(s);
        let mut reopened = open(&a, c);
        frozen(&mut reopened, c, Some(third));
        assert_eq!(a.bytes(), frozen_bytes);
    }
    #[test]
    fn v7_space_missing_and_destroyed_cannot_rebootstrap_over_freeze() {
        let a = Anchor::default();
        let c = chain(13);
        let p = point(c, 1, 2, 4);
        let mut s = open(&a, c);
        assert_eq!(s.status(), Ok(HistoryStatus::Missing));
        assert_eq!(s.point(), Ok(None));
        assert_eq!(
            s.advance(p, [0; 32], [0; 32], false),
            Err(HistoryError::Unanchored)
        );
        assert_eq!(
            s.advance(p, [0; 32], [0; 32], true),
            Err(HistoryError::Unanchored)
        );
        assert_eq!(s.destroy_point(p), Err(HistoryError::Unanchored));
        assert_eq!(a.bytes(), None);
        s.freeze(proof(c)).unwrap();
        frozen(&mut s, c, None);
        drop(s);
        frozen(&mut open(&a, c), c, None);
        let other_anchor = Anchor::default();
        let mut s = bootstrap(&other_anchor, c);
        s.destroy_point(p).unwrap();
        assert_eq!(s.status(), Ok(HistoryStatus::Destroyed));
        assert_eq!(s.point(), Ok(Some(p)));
        assert_eq!(
            s.advance(point(c, 2, 6, 7), p.content, p.issuance, false),
            Err(HistoryError::Destroyed)
        );
        assert_eq!(s.bootstrap_point(p), Err(HistoryError::Mismatch));
        assert_eq!(s.freeze(proof(c)), Err(HistoryError::Destroyed));
        drop(s);
        assert_eq!(
            open(&other_anchor, c).status(),
            Ok(HistoryStatus::Destroyed)
        );
    }
    #[test]
    fn v7_space_corrupt_or_foreign_marker_fails_closed() {
        let a = Anchor::default();
        let c = chain(13);
        let mut s = bootstrap(&a, c);
        s.freeze(proof(c)).unwrap();
        drop(s);
        let good = a.bytes().unwrap();
        assert_eq!(good.len(), LEN);
        let other = Anchor::default();
        drop(bootstrap(&other, c));
        let mut unknown = other.bytes().unwrap();
        unknown[6] = 9;
        let checksum = Sha256::digest(&unknown[..PAYLOAD_LEN]);
        unknown[PAYLOAD_LEN..].copy_from_slice(&checksum);
        other.set(unknown);
        assert_eq!(
            SpaceHistory::open_lease(Lease::default(), other, c).err(),
            Some(HistoryError::Damaged)
        );

        for offset in 0..LEN {
            let mut bytes = good.clone();
            bytes[offset] ^= 1;
            a.set(bytes);
            assert_eq!(
                SpaceHistory::open_lease(Lease::default(), a.clone(), c).err(),
                Some(HistoryError::Damaged),
                "byte {offset}"
            );
        }
        for length in [0, 1, LEN - 1, LEN + 1] {
            let mut bytes = good.clone();
            bytes.resize(length, 0);
            a.set(bytes);
            assert_eq!(
                SpaceHistory::open_lease(Lease::default(), a.clone(), c).err(),
                Some(HistoryError::Damaged)
            );
        }
        // A valid checksum is not sufficient: reject noncanonical fields.
        for (offset, new) in [(0, 0), (4, 0), (6, 9), (6, 1), (55, 0)] {
            let mut bytes = good.clone();
            bytes[offset] = new;
            if offset == 55 {
                bytes[55..63].fill(0);
            }
            let hash = Sha256::digest(&bytes[..PAYLOAD_LEN]);
            bytes[PAYLOAD_LEN..].copy_from_slice(&hash);
            a.set(bytes);
            assert_eq!(
                SpaceHistory::open_lease(Lease::default(), a.clone(), c).err(),
                Some(HistoryError::Damaged),
                "field {offset}"
            );
        }
        a.set(good);
        assert_eq!(
            SpaceHistory::open_lease(Lease::default(), a.clone(), chain(99)).err(),
            Some(HistoryError::Mismatch)
        );
        let mut reopened = open(&a, c);
        a.set(vec![1]);
        assert_eq!(
            reopened.advance(point(c, 2, 6, 7), [2; 32], [4; 32], false),
            Err(HistoryError::Damaged)
        );
        assert_eq!(
            reopened.destroy_point(point(c, 1, 2, 4)),
            Err(HistoryError::Damaged)
        );
        assert_eq!(a.bytes(), Some(vec![1]));
    }
    #[test]
    fn v7_space_freeze_atomic_cas_cutpoints() {
        let c = chain(13);
        let p = point(c, 1, 2, 4);
        for fault in [
            Fault::Load,
            Fault::Before,
            Fault::After,
            Fault::AfterUnreadable,
            Fault::CrashBefore,
            Fault::CrashAfter,
        ] {
            let a = Anchor::default();
            let mut s = bootstrap(&a, c);
            a.fault(fault);
            let result = catch_unwind(AssertUnwindSafe(|| s.freeze(proof(c))));
            match fault {
                Fault::After => assert_eq!(result.unwrap(), Ok(())),
                Fault::Load => {
                    assert_eq!(result.unwrap(), Err(HistoryError::Storage(Error::Io)));
                    assert_eq!(s.status(), Err(HistoryError::ReopenRequired));
                }
                Fault::Before | Fault::AfterUnreadable => {
                    assert_eq!(result.unwrap(), Err(HistoryError::ReopenRequired));
                    assert_eq!(s.status(), Err(HistoryError::ReopenRequired));
                }
                Fault::CrashBefore | Fault::CrashAfter => assert!(result.is_err()),
                Fault::None => unreachable!(),
            }
            drop(s);
            a.heal();
            let mut reopened = open(&a, c);
            if matches!(
                fault,
                Fault::After | Fault::AfterUnreadable | Fault::CrashAfter
            ) {
                frozen(&mut reopened, c, Some(p));
            } else {
                assert_eq!(reopened.status(), Ok(HistoryStatus::Active));
                assert_eq!(reopened.point(), Ok(Some(p)));
                reopened.freeze(proof(c)).unwrap();
                frozen(&mut reopened, c, Some(p));
            }
        }
    }
    #[test]
    fn v7_space_every_transition_atomic_cutpoints() {
        let history_chain = chain(13);
        let first = point(history_chain, 1, 2, 4);
        let next = point(history_chain, 2, 6, 7);
        for action in 0..5 {
            for fault in [
                Fault::Load,
                Fault::Before,
                Fault::After,
                Fault::AfterUnreadable,
                Fault::CrashBefore,
                Fault::CrashAfter,
            ] {
                let anchor = Anchor::default();
                let mut store = if action == 0 {
                    open(&anchor, history_chain)
                } else {
                    bootstrap(&anchor, history_chain)
                };
                let old = anchor.bytes();
                anchor.fault(fault);
                let result = catch_unwind(AssertUnwindSafe(|| match action {
                    0 => store.bootstrap_point(first),
                    1 => store.advance(next, first.content, first.issuance, false),
                    2 => store.advance(next, first.content, first.issuance, true),
                    3 => store.destroy_point(first),
                    _ => store.freeze(proof(history_chain)),
                }));
                let durable = matches!(
                    fault,
                    Fault::After | Fault::AfterUnreadable | Fault::CrashAfter
                );
                if matches!(fault, Fault::CrashBefore | Fault::CrashAfter) {
                    assert!(result.is_err(), "action {action}, {fault:?}");
                } else if matches!(fault, Fault::After) {
                    assert_eq!(result.unwrap(), Ok(()));
                } else {
                    assert!(result.unwrap().is_err(), "action {action}, {fault:?}");
                }
                drop(store);
                anchor.heal();
                let reopened = open(&anchor, history_chain);
                if durable {
                    assert_ne!(anchor.bytes(), old);
                    assert_eq!(
                        reopened.status(),
                        Ok(match action {
                            3 => HistoryStatus::Destroyed,
                            4 => HistoryStatus::Frozen,
                            _ => HistoryStatus::Active,
                        })
                    );
                    assert_eq!(
                        reopened.point(),
                        Ok(Some(if matches!(action, 1 | 2) { next } else { first }))
                    );
                } else {
                    assert_eq!(anchor.bytes(), old);
                    assert_eq!(
                        reopened.status(),
                        Ok(if action == 0 {
                            HistoryStatus::Missing
                        } else {
                            HistoryStatus::Active
                        })
                    );
                }
            }
        }
    }

    #[test]
    fn v7_space_real_directory_excludes_second_handle() {
        use crate::disk::StdDisk;
        let root = std::env::temp_dir().join(format!("duovault-v7-history-{}", std::process::id()));
        let anchor = Anchor::default();
        let history_chain = chain(13);
        {
            let disk = StdDisk::open(&root, || None).unwrap();
            let mut store = SpaceHistory::open(&disk, anchor.clone(), history_chain).unwrap();
            assert_eq!(
                SpaceHistory::open(&disk, anchor.clone(), history_chain).err(),
                Some(HistoryError::Storage(Error::InUse))
            );
            assert_eq!(StdDisk::open(&root, || None).err(), Some(Error::InUse));
            store
                .bootstrap_point(point(history_chain, 1, 2, 4))
                .unwrap();
            store.freeze(proof(history_chain)).unwrap();
        }
        {
            let disk = StdDisk::open(&root, || None).unwrap();
            let mut reopened = SpaceHistory::open(&disk, anchor, history_chain).unwrap();
            frozen(
                &mut reopened,
                history_chain,
                Some(point(history_chain, 1, 2, 4)),
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    // Synthetic already-verified point/proof projection: the model producer
    // remains private to the crypto crate; no fabricated signature or token.
    #[test]
    fn v7b_conflict_content_only_including_equal_issuance() {
        let scope = chain(13);
        for (content, issuance) in [(2, 4), (0, 4), (2, 0), (0, 0)] {
            for anchored in [false, true] {
                let anchor = Anchor::default();
                let mut store = open(&anchor, scope);
                let current = point(scope, 1, content, issuance);
                if anchored {
                    store.bootstrap_point(current).unwrap();
                }
                let mut evidence = proof(scope);
                evidence.contents[0] = current.content;
                evidence.issuances = [current.issuance; 2];
                assert_eq!(
                    store.freeze(evidence),
                    Ok(()),
                    "equal issuance {issuance}, anchored {anchored}"
                );
                let retained = anchored.then_some(current);
                frozen(&mut store, scope, retained);
                let saved = anchor.bytes().unwrap();
                assert_eq!(
                    Record::decode(&saved, scope).unwrap().state,
                    State::Frozen(Box::new(evidence))
                );
                drop(store);
                frozen(&mut open(&anchor, scope), scope, retained);
            }
        }
    }

    #[test]
    fn v7b_commit_observe_auto_freeze_same_context() {
        let scope = chain(13);
        let first = point(scope, 1, 2, 4);
        for observe in [false, true] {
            for (content, issuance) in [(3, 4), (3, 5), (0, 0)] {
                let anchor = Anchor::default();
                let mut store = bootstrap(&anchor, scope);
                let conflict = point(scope, 1, content, issuance);
                assert_eq!(
                    store.advance(conflict, [0; 32], [0; 32], observe),
                    Err(HistoryError::Frozen)
                );
                let expected = Conflict {
                    context: first.context,
                    contents: [first.content, conflict.content],
                    issuances: [first.issuance, conflict.issuance],
                };
                assert_eq!(
                    Record::decode(&anchor.bytes().unwrap(), scope)
                        .unwrap()
                        .state,
                    State::Frozen(Box::new(expected))
                );
                frozen(&mut store, scope, Some(first));
                drop(store);
                frozen(&mut open(&anchor, scope), scope, Some(first));
            }
        }
    }

    #[test]
    fn v7b_nonconflict_mismatches_do_not_freeze() {
        let scope = chain(13);
        let first = point(scope, 1, 2, 4);
        for observe in [false, true] {
            let anchor = Anchor::default();
            let mut store = bootstrap(&anchor, scope);
            let original = anchor.bytes();
            let different_key = HistoryPoint {
                context: Context::new(scope, 1, [20; 32]).unwrap(),
                ..point(scope, 1, 3, 4)
            };
            for (candidate, prior_content, prior_issuance) in [
                (point(scope, 1, 2, 5), [0; 32], [0; 32]),
                (different_key, [0; 32], [0; 32]),
                (point(scope, 2, 3, 5), [9; 32], first.issuance),
                (point(scope, 2, 3, 5), first.content, [9; 32]),
                (point(chain(99), 1, 3, 4), [0; 32], [0; 32]),
            ] {
                assert_eq!(
                    store.advance(candidate, prior_content, prior_issuance, observe),
                    Err(HistoryError::Mismatch)
                );
                assert_eq!(anchor.bytes(), original);
                assert_eq!(store.status(), Ok(HistoryStatus::Active));
            }
        }
    }

    #[test]
    fn v7b_auto_freeze_atomic_cutpoints() {
        let scope = chain(13);
        let first = point(scope, 1, 2, 4);
        let conflict = point(scope, 1, 3, 4);
        for observe in [false, true] {
            for fault in [
                Fault::Before,
                Fault::After,
                Fault::AfterUnreadable,
                Fault::CrashBefore,
                Fault::CrashAfter,
            ] {
                let anchor = Anchor::default();
                let mut store = bootstrap(&anchor, scope);
                anchor.fault(fault);
                let result = catch_unwind(AssertUnwindSafe(|| {
                    store.advance(conflict, [0; 32], [0; 32], observe)
                }));
                match fault {
                    Fault::After => assert_eq!(result.unwrap(), Err(HistoryError::Frozen)),
                    Fault::Before | Fault::AfterUnreadable => {
                        assert_eq!(result.unwrap(), Err(HistoryError::ReopenRequired));
                    }
                    Fault::CrashBefore | Fault::CrashAfter => assert!(result.is_err()),
                    _ => unreachable!(),
                }
                drop(store);
                anchor.heal();
                let mut reopened = open(&anchor, scope);
                if matches!(
                    fault,
                    Fault::After | Fault::AfterUnreadable | Fault::CrashAfter
                ) {
                    frozen(&mut reopened, scope, Some(first));
                } else {
                    assert_eq!(reopened.status(), Ok(HistoryStatus::Active));
                    assert_eq!(
                        reopened.advance(conflict, [0; 32], [0; 32], observe),
                        Err(HistoryError::Frozen)
                    );
                    frozen(&mut reopened, scope, Some(first));
                }
            }
        }
    }

    #[test]
    fn v7b_auto_freeze_races_both_orders() {
        let scope = chain(13);
        let first = point(scope, 1, 2, 4);
        let conflict = point(scope, 1, 3, 4);
        let next = point(scope, 2, 6, 7);
        for observe in [false, true] {
            // Freeze wins; in-flight ordinary publication cannot replace it.
            let anchor = Anchor::default();
            let mut live = bootstrap(&anchor, scope);
            let pause = Arc::new(Pause::default());
            let mut stale = open(
                &Anchor {
                    saved: anchor.saved.clone(),
                    pause: Some(pause.clone()),
                },
                scope,
            );
            let worker = std::thread::spawn(move || {
                stale.advance(next, first.content, first.issuance, false)
            });
            pause.entered();
            assert_eq!(
                live.advance(conflict, [0; 32], [0; 32], observe),
                Err(HistoryError::Frozen)
            );
            pause.release();
            assert_eq!(worker.join().unwrap(), Err(HistoryError::ReopenRequired));
            frozen(&mut live, scope, Some(first));
            // An ordinary advance wins before the first freeze CAS. The pair
            // was already established on the old authenticated point; retain
            // it and retry exact CAS on the new point, never overwrite it.
            let anchor = Anchor::default();
            let mut live = bootstrap(&anchor, scope);
            let pause = Arc::new(Pause::default());
            let mut stale = open(
                &Anchor {
                    saved: anchor.saved.clone(),
                    pause: Some(pause.clone()),
                },
                scope,
            );
            let worker =
                std::thread::spawn(move || stale.advance(conflict, [0; 32], [0; 32], observe));
            pause.entered();
            live.advance(next, first.content, first.issuance, false)
                .unwrap();
            pause.release();
            assert_eq!(worker.join().unwrap(), Err(HistoryError::Frozen));
            frozen(&mut live, scope, Some(next));
            let State::Frozen(evidence) = Record::decode(&anchor.bytes().unwrap(), scope)
                .unwrap()
                .state
            else {
                panic!("missing persisted evidence");
            };
            assert_eq!(evidence.context, first.context);
            assert_eq!(evidence.contents, [first.content, conflict.content]);
        }
    }

    #[test]
    fn v7b_auto_freeze_preserves_competing_terminal_marker() {
        let scope = chain(13);
        let first = point(scope, 1, 2, 4);
        for destroyed in [false, true] {
            let anchor = Anchor::default();
            let mut winner = bootstrap(&anchor, scope);
            let pause = Arc::new(Pause::default());
            let mut loser = open(
                &Anchor {
                    saved: anchor.saved.clone(),
                    pause: Some(pause.clone()),
                },
                scope,
            );
            let worker = std::thread::spawn(move || {
                loser.advance(point(scope, 1, 3, 4), [0; 32], [0; 32], true)
            });
            pause.entered();
            if destroyed {
                winner.destroy_point(first).unwrap();
            } else {
                assert_eq!(
                    winner.advance(point(scope, 1, 5, 4), [0; 32], [0; 32], false),
                    Err(HistoryError::Frozen)
                );
            }
            let saved = anchor.bytes();
            pause.release();
            assert_eq!(
                worker.join().unwrap(),
                Err(if destroyed {
                    HistoryError::Destroyed
                } else {
                    HistoryError::Frozen
                })
            );
            assert_eq!(anchor.bytes(), saved);
            assert_eq!(winner.point(), Ok(Some(first)));
        }
    }

    #[test]
    fn v7_space_lease_and_cas_races() {
        let c = chain(13);
        let p = point(c, 1, 2, 4);
        let a = Anchor::default();
        let lease = Lease::default();
        let held = SpaceHistory::open_lease(lease.clone(), a.clone(), c).unwrap();
        assert_eq!(
            SpaceHistory::open_lease(lease.clone(), a.clone(), c).err(),
            Some(HistoryError::Storage(Error::InUse))
        );
        drop(held);
        assert!(SpaceHistory::open_lease(lease, a, c).is_ok());
        for action in 0..4 {
            let a = Anchor::default();
            let mut live = bootstrap(&a, c);
            let pause = Arc::new(Pause::default());
            let mut stale = open(
                &Anchor {
                    saved: a.saved.clone(),
                    pause: Some(pause.clone()),
                },
                c,
            );
            let worker = std::thread::spawn(move || match action {
                0 => stale.advance(point(c, 2, 6, 7), p.content, p.issuance, false),
                1 => stale.advance(point(c, 2, 6, 7), p.content, p.issuance, true),
                2 => stale.destroy_point(p),
                _ => stale.advance(p, [0; 32], [0; 32], true),
            });
            pause.entered();
            live.freeze(proof(c)).unwrap();
            let expected = a.bytes();
            pause.release();
            assert_eq!(
                worker.join().unwrap(),
                Err(HistoryError::ReopenRequired),
                "action {action}"
            );
            assert_eq!(a.bytes(), expected);
            frozen(&mut live, c, Some(p));
        }
        // Opposite ordering: a commit linearizes first. Stale freeze CAS must
        // not overwrite the new anchor. Retry from authoritative state freezes.
        let a = Anchor::default();
        let mut live = bootstrap(&a, c);
        let pause = Arc::new(Pause::default());
        let mut stale = open(
            &Anchor {
                saved: a.saved.clone(),
                pause: Some(pause.clone()),
            },
            c,
        );
        let worker = std::thread::spawn(move || stale.freeze(proof(c)));
        pause.entered();
        let next = point(c, 2, 6, 7);
        live.advance(next, p.content, p.issuance, false).unwrap();
        pause.release();
        assert_eq!(worker.join().unwrap(), Err(HistoryError::ReopenRequired));
        assert_eq!(live.point(), Ok(Some(next)));
        live.freeze(proof(c)).unwrap();
        frozen(&mut live, c, Some(next));
    }

    // V8: an independent bounded replay schedule oracle. The numbered
    // positions are *already checked* synthetic points, not minted receipts;
    // the production verifier is still absent. All observations use the same
    // real advance/CAS implementation reached by commit and observe.
    #[derive(Clone, Copy, Debug)]
    enum ReplayWire {
        Canonical(u8),
        ForeignDeployment,
        ForeignAccount,
        ForeignSpace,
        Gap,
        WrongContentLink,
        WrongIssuanceLink,
        WrongHistoricalKey,
        AlternateIssuance,
        ConflictingContent,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum ReplayStep {
        Advance(u8),
        ExactObservation,
        Reject,
        Freeze,
        AlreadyFrozen,
    }

    fn replay_oracle(head: u8, frozen: bool, wire: ReplayWire, observe: bool) -> ReplayStep {
        if frozen {
            return ReplayStep::AlreadyFrozen;
        }
        match wire {
            ReplayWire::Canonical(n) if n == head + 1 => ReplayStep::Advance(n),
            ReplayWire::Canonical(n) if observe && n == head => ReplayStep::ExactObservation,
            ReplayWire::ConflictingContent => ReplayStep::Freeze,
            _ => ReplayStep::Reject,
        }
    }

    fn replay_position(c: Chain, n: u8) -> HistoryPoint {
        point(c, u64::from(n), 32 + n, 64 + n)
    }

    fn replay_wire(c: Chain, head: u8, wire: ReplayWire) -> (HistoryPoint, Hash, Hash) {
        let current = replay_position(c, head);
        let mut next = replay_position(c, head + 1);
        let (mut content_link, mut issuance_link) = (current.content, current.issuance);
        match wire {
            ReplayWire::Canonical(n) => {
                next = replay_position(c, n);
                (content_link, issuance_link) = if n == 1 {
                    ([0; 32], [0; 32])
                } else {
                    let predecessor = replay_position(c, n - 1);
                    (predecessor.content, predecessor.issuance)
                };
            }
            ReplayWire::ForeignDeployment => {
                let other = Chain::new([21; 16], c.account(), c.space()).unwrap();
                next = replay_position(other, head + 1);
            }
            ReplayWire::ForeignAccount => {
                let other = Chain::new(c.deployment(), [21; 16], c.space()).unwrap();
                next = replay_position(other, head + 1);
            }
            ReplayWire::ForeignSpace => next = replay_position(chain(99), head + 1),
            ReplayWire::Gap => next = replay_position(c, head + 2),
            ReplayWire::WrongContentLink => content_link = [99; 32],
            ReplayWire::WrongIssuanceLink => issuance_link = [99; 32],
            ReplayWire::WrongHistoricalKey => {
                next = HistoryPoint {
                    context: Context::new(c, u64::from(head), [21; 32]).unwrap(),
                    content: [99; 32],
                    ..current
                };
            }
            ReplayWire::AlternateIssuance => {
                next = HistoryPoint {
                    issuance: [99; 32],
                    ..current
                }
            }
            // Same context and same issuance, genuinely different content.
            ReplayWire::ConflictingContent => {
                next = HistoryPoint {
                    content: [99; 32],
                    ..current
                }
            }
        }
        (next, content_link, issuance_link)
    }

    #[test]
    fn v8_receipt_replay_bounded_real_gate() {
        const WIRES: [ReplayWire; 13] = [
            ReplayWire::Canonical(1),
            ReplayWire::Canonical(2),
            ReplayWire::Canonical(3),
            ReplayWire::Canonical(4),
            ReplayWire::ForeignDeployment,
            ReplayWire::ForeignAccount,
            ReplayWire::ForeignSpace,
            ReplayWire::Gap,
            ReplayWire::WrongContentLink,
            ReplayWire::WrongIssuanceLink,
            ReplayWire::WrongHistoricalKey,
            ReplayWire::AlternateIssuance,
            ReplayWire::ConflictingContent,
        ];
        let c = chain(13);
        let options = WIRES.len() * 2;
        let (mut schedules, mut steps, mut witnesses) = (0, 0, 0);
        let mut coverage = [0_usize; 5];
        for first in 0..options {
            for second in 0..options {
                for third in 0..options {
                    let a = Anchor::default();
                    let mut store = open(&a, c);
                    store.bootstrap_point(replay_position(c, 1)).unwrap();
                    let (mut head, mut is_frozen, mut advanced) = (1_u8, false, 0_u8);
                    for index in [first, second, third] {
                        let wire = WIRES[index / 2];
                        let observe = index % 2 == 1;
                        let expected = replay_oracle(head, is_frozen, wire, observe);
                        let (candidate, prior_content, prior_issuance) = replay_wire(c, head, wire);
                        let before = a.bytes();
                        let actual =
                            store.advance(candidate, prior_content, prior_issuance, observe);
                        let expected_result = match expected {
                            ReplayStep::Advance(n) => {
                                // Count actual state transitions, not Ok observations.
                                let bit = 1_u8 << n;
                                assert_eq!(advanced & bit, 0, "position advanced twice");
                                advanced |= bit;
                                head = n;
                                coverage[0] += 1;
                                assert_ne!(a.bytes(), before, "advance must publish a new marker");
                                Ok(())
                            }
                            ReplayStep::ExactObservation => {
                                coverage[1] += 1;
                                assert_eq!(a.bytes(), before, "observation cannot advance");
                                Ok(())
                            }
                            ReplayStep::Reject => {
                                coverage[2] += 1;
                                assert_eq!(a.bytes(), before, "reject cannot change marker");
                                Err(HistoryError::Mismatch)
                            }
                            ReplayStep::Freeze => {
                                coverage[3] += 1;
                                is_frozen = true;
                                assert_ne!(a.bytes(), before, "conflict must persist freeze");
                                Err(HistoryError::Frozen)
                            }
                            ReplayStep::AlreadyFrozen => {
                                coverage[4] += 1;
                                assert_eq!(a.bytes(), before, "frozen marker is immutable");
                                Err(HistoryError::Frozen)
                            }
                        };
                        assert_eq!(
                            actual, expected_result,
                            "schedule {first}/{second}/{third}, wire {wire:?}, observe {observe}"
                        );
                        // Drop/reopen after every action so the oracle observes
                        // committed bytes, not a cached in-memory head.
                        drop(store);
                        store = open(&a, c);
                        assert_eq!(store.point(), Ok(Some(replay_position(c, head))));
                        assert_eq!(
                            store.status(),
                            Ok(if is_frozen {
                                HistoryStatus::Frozen
                            } else {
                                HistoryStatus::Active
                            })
                        );
                        steps += 1;
                    }
                    if head == 4 {
                        assert_eq!(advanced, (1 << 2) | (1 << 3) | (1 << 4));
                        witnesses += 1;
                    }
                    schedules += 1;
                }
            }
        }
        assert_eq!(schedules, 17_576);
        assert_eq!(steps, 52_728);
        assert_eq!(witnesses, 8, "all commit/observe variants of 2→3→4");
        assert!(coverage.iter().all(|count| *count > 0));
        eprintln!(
            "v8 schedules={schedules} steps={steps} witnesses={witnesses} categories={coverage:?}"
        );
    }

    #[test]
    fn v8_receipt_replay_max_position_no_wrap() {
        let c = chain(13);
        let a = Anchor::default();
        let mut store = open(&a, c);
        let penultimate = point(c, u64::MAX - 1, 2, 4);
        let last = point(c, u64::MAX, 3, 5);
        store.bootstrap_point(penultimate).unwrap();
        assert_eq!(
            store.advance(last, penultimate.content, penultimate.issuance, false),
            Ok(())
        );
        let exact = a.bytes();
        for observe in [false, true] {
            for wire in [point(c, 1, 6, 7), penultimate, point(c, u64::MAX, 3, 6)] {
                assert_eq!(
                    store.advance(wire, last.content, last.issuance, observe),
                    Err(HistoryError::Mismatch)
                );
                assert_eq!(a.bytes(), exact);
            }
        }
        assert_eq!(
            store.advance(last, penultimate.content, penultimate.issuance, false),
            Err(HistoryError::Mismatch)
        );
        assert_eq!(
            store.advance(last, penultimate.content, penultimate.issuance, true),
            Ok(())
        );
        assert_eq!(a.bytes(), exact);
        drop(store);
        assert_eq!(open(&a, c).point(), Ok(Some(last)));
    }

    #[test]
    fn v8_receipt_replay_one_successor_cas_two_handles() {
        let c = chain(13);
        for observe in [false, true] {
            let a = Anchor::default();
            let mut live = bootstrap(&a, c);
            let first = point(c, 1, 2, 4);
            let next = point(c, 2, 6, 7);
            let pause = Arc::new(Pause::default());
            let mut stale = open(
                &Anchor {
                    saved: a.saved.clone(),
                    pause: Some(pause.clone()),
                },
                c,
            );
            let worker = std::thread::spawn(move || {
                stale.advance(next, first.content, first.issuance, observe)
            });
            pause.entered();
            assert_eq!(
                live.advance(next, first.content, first.issuance, false),
                Ok(())
            );
            let exact = a.bytes();
            pause.release();
            assert_eq!(worker.join().unwrap(), Err(HistoryError::ReopenRequired));
            assert_eq!(a.bytes(), exact);
            drop(live);
            let mut reopened = open(&a, c);
            assert_eq!(reopened.point(), Ok(Some(next)));
            assert_eq!(
                reopened.advance(next, first.content, first.issuance, false),
                Err(HistoryError::Mismatch)
            );
            assert_eq!(
                reopened.advance(next, first.content, first.issuance, true),
                Ok(())
            );
            assert_eq!(a.bytes(), exact);
        }
    }
}
