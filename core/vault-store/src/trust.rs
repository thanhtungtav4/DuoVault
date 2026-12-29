//! Versioned local trusted marker. The atomic compare-and-swap on the external
//! secure store is the commit authority; bytes on the disk are only candidates.
//! This prototype encoding deliberately does not accept the former bare DVAN.

use duovault_vault_crypto::manifest::Anchor;
use duovault_vault_crypto::{ContainerKind, Error as CryptoError, PROTOTYPE_VERSION};
use sha2::{Digest, Sha256};

use crate::Error;

const MAGIC: &[u8; 4] = b"DVTR";
const LAYOUT: u16 = 1;
const ANCHOR_LEN: usize = 8 + 25 + 3 * 8 + 32;
const STATE_LEN: usize = ANCHOR_LEN + 8 + 32;
const HEADER_LEN: usize = 9;
const MAX_LEN: usize = HEADER_LEN + 2 * STATE_LEN;

/// The exact manifest and key-ring bytes of one committed or prepared state.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TrustState {
    anchor: Anchor,
    key_generation: u64,
    ring_hash: [u8; 32],
}

impl TrustState {
    /// # Errors
    /// Invalid key generation or non-vault scope.
    pub fn new(anchor: Anchor, key_generation: u64, key_ring: &[u8]) -> Result<Self, Error> {
        Self::from_hash(anchor, key_generation, Sha256::digest(key_ring).into())
    }

    fn from_hash(anchor: Anchor, key_generation: u64, ring_hash: [u8; 32]) -> Result<Self, Error> {
        if key_generation == 0 || anchor.scope().kind() != ContainerKind::Vault {
            return Err(Error::Damaged);
        }
        Ok(Self {
            anchor,
            key_generation,
            ring_hash,
        })
    }

    #[must_use]
    pub const fn anchor(self) -> Anchor {
        self.anchor
    }

    #[must_use]
    pub const fn key_generation(self) -> u64 {
        self.key_generation
    }

    /// Compare the complete serialized key ring, not a slot, scope or checksum.
    #[must_use]
    pub fn matches_ring(self, bytes: &[u8]) -> bool {
        Sha256::digest(bytes).as_slice() == self.ring_hash
    }

    fn encode(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.anchor.to_bytes());
        out.extend_from_slice(&self.key_generation.to_be_bytes());
        out.extend_from_slice(&self.ring_hash);
    }

    fn decode(input: &[u8]) -> Result<Self, Error> {
        if input.len() != STATE_LEN {
            return Err(Error::Damaged);
        }
        let anchor = Anchor::from_bytes(&input[..ANCHOR_LEN])?;
        let generation = u64::from_be_bytes(
            input[ANCHOR_LEN..ANCHOR_LEN + 8]
                .try_into()
                .map_err(|_| Error::Damaged)?,
        );
        let ring_hash = input[ANCHOR_LEN + 8..]
            .try_into()
            .map_err(|_| Error::Damaged)?;
        Self::from_hash(anchor, generation, ring_hash)
    }
}

/// A committed trust state and at most one prepared successor. The secure
/// store must atomically replace the whole record; neither field is a
/// credential, and the record need not contain any plaintext key material.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TrustRecord {
    current: TrustState,
    next: Option<TrustState>,
}

impl TrustRecord {
    #[must_use]
    pub const fn committed(current: TrustState) -> Self {
        Self {
            current,
            next: None,
        }
    }

    #[must_use]
    pub const fn current(self) -> TrustState {
        self.current
    }

    #[must_use]
    pub const fn next(self) -> Option<TrustState> {
        self.next
    }

    /// Prepare a single monotonic successor. Same-epoch catalog and key-ring
    /// updates remain independent; a rotation advances both exactly once.
    ///
    /// # Errors
    /// Already pending, identity mismatch, rollback, gap, or inconsistent
    /// generation/hash transition.
    pub fn prepare(self, next: TrustState) -> Result<Self, Error> {
        if self.next.is_some() {
            return Err(Error::ReopenRequired);
        }
        let old = self.current;
        let old_scope = old.anchor.scope();
        let new_scope = next.anchor.scope();
        if !old_scope.same_container(&new_scope) {
            return Err(CryptoError::ContextMismatch.into());
        }
        let ring_unchanged =
            old.key_generation == next.key_generation && old.ring_hash == next.ring_hash;
        let ring_changed = old.key_generation.checked_add(1) == Some(next.key_generation)
            && old.ring_hash != next.ring_hash;
        let head_unchanged = old.anchor == next.anchor;
        let head_advanced = old.anchor.sequence().checked_add(1) == Some(next.anchor.sequence())
            && old.anchor.head_hash() != next.anchor.head_hash();
        let valid = if old_scope == new_scope {
            (ring_unchanged && head_advanced) || (ring_changed && head_unchanged)
        } else {
            old_scope.epoch().checked_add(1) == Some(new_scope.epoch())
                && ring_changed
                && head_advanced
        };
        if !valid {
            return Err(CryptoError::RolledBack.into());
        }
        Ok(Self {
            current: old,
            next: Some(next),
        })
    }

    /// Return a committed record only for a state actually named by this
    /// record. Callers must prove durability and state completeness first.
    ///
    /// # Errors
    /// Selected state is not current or next.
    pub fn select(self, state: TrustState) -> Result<Self, Error> {
        if state != self.current && self.next != Some(state) {
            return Err(CryptoError::ContextMismatch.into());
        }
        Ok(Self::committed(state))
    }

    #[must_use]
    pub fn to_bytes(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MAX_LEN);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&PROTOTYPE_VERSION.to_be_bytes());
        out.extend_from_slice(&LAYOUT.to_be_bytes());
        out.push(u8::from(self.next.is_some()));
        self.current.encode(&mut out);
        if let Some(next) = self.next {
            next.encode(&mut out);
        }
        out
    }

    /// Parse only canonical fixed-size records, including a valid monotonic
    /// transition. Legacy, damaged or unknown bytes are not fresh authority.
    ///
    /// # Errors
    /// Invalid header, payload, length, or transition.
    pub fn from_bytes(input: &[u8]) -> Result<Self, Error> {
        if (input.len() != HEADER_LEN + STATE_LEN && input.len() != MAX_LEN)
            || &input[..4] != MAGIC
            || input[4..6] != PROTOTYPE_VERSION.to_be_bytes()
            || input[6..8] != LAYOUT.to_be_bytes()
        {
            return Err(Error::Damaged);
        }
        let current = TrustState::decode(&input[HEADER_LEN..HEADER_LEN + STATE_LEN])?;
        let committed = Self::committed(current);
        match input[8] {
            0 if input.len() == HEADER_LEN + STATE_LEN => Ok(committed),
            1 if input.len() == MAX_LEN => {
                committed.prepare(TrustState::decode(&input[HEADER_LEN + STATE_LEN..])?)
            }
            _ => Err(Error::Damaged),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use duovault_vault_crypto::grant::DeviceIdentity;
    use duovault_vault_crypto::manifest::{Change, Manifest};
    use duovault_vault_crypto::{ContainerId, DeviceId, Scope};

    fn anchor(signer: &DeviceIdentity, prior: Option<&Anchor>, epoch: u64) -> Anchor {
        let scope = Scope::new(
            ContainerKind::Vault,
            ContainerId::new([1; 16]).unwrap(),
            epoch,
        )
        .unwrap();
        let manifest_bytes = Manifest::sign(
            signer,
            prior,
            Change {
                scope,
                policy_version: 1,
                membership_version: 1,
                created_at: 1,
            },
            Vec::new(),
        )
        .unwrap();
        Manifest::open(&manifest_bytes, &scope, prior, &[], |_| {
            Some(signer.public())
        })
        .unwrap()
        .1
    }

    #[test]
    fn canonical_record_binds_exact_ring_and_anchor() {
        let signer = DeviceIdentity::generate(DeviceId::new([3; 16]).unwrap()).unwrap();
        let a = anchor(&signer, None, 1);
        let next = anchor(&signer, Some(&a), 1);
        let current = TrustState::new(a, 1, b"key ring A").unwrap();
        assert!(current.matches_ring(b"key ring A"));
        assert!(!current.matches_ring(b"key ring B"));
        let committed = TrustRecord::committed(current);
        let pending = committed
            .prepare(TrustState::new(next, 1, b"key ring A").unwrap())
            .unwrap();
        for record in [committed, pending] {
            let bytes = record.to_bytes();
            let parsed = TrustRecord::from_bytes(&bytes).unwrap();
            assert!(parsed == record);
            assert_eq!(parsed.to_bytes(), bytes);
            for len in 0..bytes.len() {
                assert!(TrustRecord::from_bytes(&bytes[..len]).is_err());
            }
            let mut extra = bytes.clone();
            extra.push(0);
            assert!(TrustRecord::from_bytes(&extra).is_err());
            let mut unknown = bytes;
            unknown[7] ^= 1;
            assert!(TrustRecord::from_bytes(&unknown).is_err());
        }
        assert!(TrustRecord::from_bytes(&a.to_bytes()).is_err());
        assert!(pending.select(current).unwrap() == committed);
        assert!(
            pending
                .select(pending.next().unwrap())
                .unwrap()
                .next()
                .is_none()
        );
    }

    #[test]
    fn permits_only_monotonic_single_step_transitions() {
        let signer = DeviceIdentity::generate(DeviceId::new([3; 16]).unwrap()).unwrap();
        let a = anchor(&signer, None, 1);
        let b = anchor(&signer, Some(&a), 1);
        let c = anchor(&signer, Some(&a), 2);
        let d = anchor(&signer, Some(&b), 1);
        let committed = TrustRecord::committed(TrustState::new(a, 1, b"A").unwrap());
        for (head, generation, ring) in [(b, 1, b"A"), (a, 2, b"B"), (c, 2, b"B")] {
            let next = TrustState::new(head, generation, ring).unwrap();
            let pending = committed.prepare(next).unwrap();
            assert!(pending.next() == Some(next));
            assert!(pending.prepare(next).is_err());
        }
        for (head, generation, ring) in [
            (a, 1, b"A"),
            (b, 1, b"B"),
            (a, 2, b"A"),
            (a, 3, b"B"),
            (c, 1, b"A"),
            (c, 2, b"A"),
            (d, 1, b"A"),
        ] {
            assert!(
                committed
                    .prepare(TrustState::new(head, generation, ring).unwrap())
                    .is_err()
            );
        }
        assert!(TrustState::new(a, 0, b"A").is_err());
    }
}
