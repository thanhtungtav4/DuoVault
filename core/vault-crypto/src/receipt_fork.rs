//! Wire-independent receipt fork gate. No production receipt producer exists
//! yet. The test-only V2 verifier is the only source of tokens in this tree.
//! Neither claimed network fields nor a device proposal can mint one.
use crate::manifest::SignedHead;
use crate::{ContainerId, ContainerKind, Error};

/// Immutable history namespace; the account is the genesis account, not the
/// current owner. This is an identifier, not proof of authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chain {
    deployment: [u8; 16],
    account: [u8; 16],
    space: ContainerId,
}

impl Chain {
    /// # Errors
    /// A missing deployment or genesis-account identifier.
    pub fn new(deployment: [u8; 16], account: [u8; 16], space: ContainerId) -> Result<Self, Error> {
        if deployment == [0; 16] || account == [0; 16] {
            return Err(Error::Malformed);
        }
        Ok(Self {
            deployment,
            account,
            space,
        })
    }
    #[must_use]
    pub const fn deployment(self) -> [u8; 16] {
        self.deployment
    }
    #[must_use]
    pub const fn account(self) -> [u8; 16] {
        self.account
    }
    #[must_use]
    pub const fn space(self) -> ContainerId {
        self.space
    }
}

/// Expected historical context comes from an independent trusted source, not
/// a receipt's self-declared fields. The fingerprint identifies the actual
/// authorized key, rather than a mutable key identifier alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Context {
    chain: Chain,
    sequence: u64,
    key: [u8; 32],
}
impl Context {
    /// # Errors
    /// Missing sequence or key fingerprint.
    pub fn new(chain: Chain, sequence: u64, key: [u8; 32]) -> Result<Self, Error> {
        if sequence == 0 || key == [0; 32] {
            return Err(Error::Malformed);
        }
        Ok(Self {
            chain,
            sequence,
            key,
        })
    }
    #[must_use]
    pub const fn chain(self) -> Chain {
        self.chain
    }
    #[must_use]
    pub const fn sequence(self) -> u64 {
        self.sequence
    }
    #[must_use]
    pub const fn key(self) -> [u8; 32] {
        self.key
    }
}

/// A verified server receipt, deliberately without a public constructor or
/// deserializer. All digests must be bound by the future approved verifier.
/// ```compile_fail
/// let _ = duovault_vault_crypto::receipt_fork::VerifiedReceipt { context: todo!(), content: [0;32], issuance: [0;32], prior_content: [0;32], prior_issuance: [0;32] };
/// ```
/// ```compile_fail
/// let _ = duovault_vault_crypto::receipt_fork::VerifiedReceipt::model_verified(todo!(), [0;32], [0;32], [0;32], [0;32]);
/// ```
#[derive(Debug)]
pub struct VerifiedReceipt {
    context: Context,
    content: [u8; 32],
    issuance: [u8; 32],
    prior_content: [u8; 32],
    prior_issuance: [u8; 32],
}
impl VerifiedReceipt {
    // Only the V2 model adapter calls this after raw signature and historical
    // provenance verification. It is absent from all non-test builds.
    #[cfg(test)]
    pub(crate) const fn model_verified(
        context: Context,
        commitment: [u8; 32],
        issuance: [u8; 32],
        prior_content: [u8; 32],
        prior_issuance: [u8; 32],
    ) -> Self {
        Self {
            context,
            content: commitment,
            issuance,
            prior_content,
            prior_issuance,
        }
    }
    #[must_use]
    pub const fn context(&self) -> Context {
        self.context
    }
    #[must_use]
    pub const fn content(&self) -> [u8; 32] {
        self.content
    }
    #[must_use]
    pub const fn issuance(&self) -> [u8; 32] {
        self.issuance
    }
    #[must_use]
    pub const fn prior_content(&self) -> [u8; 32] {
        self.prior_content
    }
    #[must_use]
    pub const fn prior_issuance(&self) -> [u8; 32] {
        self.prior_issuance
    }
}

/// Independent checkpoint authority is stronger than a server signature.
/// No public constructor, including for test clients.
/// ```compile_fail
/// let _ = duovault_vault_crypto::receipt_fork::VerifiedAnchor { receipt: todo!() };
/// ```
#[derive(Debug)]
pub struct VerifiedAnchor {
    receipt: VerifiedReceipt,
}
impl VerifiedAnchor {
    #[cfg(test)]
    pub(crate) const fn model_checkpoint(receipt: VerifiedReceipt) -> Self {
        Self { receipt }
    }
    #[must_use]
    pub const fn receipt(&self) -> &VerifiedReceipt {
        &self.receipt
    }
}

/// Proof of a content conflict; even choosing a verdict name is not sufficient
/// to construct the payload. It is minted only by `classify`.
/// ```compile_fail
/// let _ = duovault_vault_crypto::receipt_fork::ConflictEvidence { context: todo!(), contents: [[0;32];2], issuances: [[0;32];2] };
/// ```
#[derive(Debug)]
pub struct ConflictEvidence {
    context: Context,
    contents: [[u8; 32]; 2],
    issuances: [[u8; 32]; 2],
}
impl ConflictEvidence {
    #[must_use]
    pub const fn context(&self) -> Context {
        self.context
    }
    #[must_use]
    pub const fn contents(&self) -> [[u8; 32]; 2] {
        self.contents
    }
    #[must_use]
    pub const fn issuances(&self) -> [[u8; 32]; 2] {
        self.issuances
    }
}

#[derive(Clone, Copy)]
pub enum Evidence<'a> {
    Receipt(&'a VerifiedReceipt),
    Proposal(&'a SignedHead),
    Unverified,
}

#[derive(Debug)]
pub enum Verdict {
    Conflict(Box<ConflictEvidence>),
    IssuanceMismatch,
    Identical,
    ProposalReport,
    Rejected,
}

/// Compare only verified evidence to independently expected context. Proposals
/// have manifest ordinals/device keys, not server commit ordinals/key history;
/// they can be reported for the expected Space but cannot prove a receipt fork.
#[must_use]
pub fn classify(expected: Context, a: Evidence<'_>, b: Evidence<'_>) -> Verdict {
    let eligible = |input| match input {
        Evidence::Receipt(r) => r.context == expected,
        Evidence::Proposal(p) => {
            p.head().scope.kind() == ContainerKind::Space
                && p.head().scope.id() == expected.chain.space
        }
        Evidence::Unverified => false,
    };
    if !eligible(a) || !eligible(b) {
        return Verdict::Rejected;
    }
    let (Evidence::Receipt(a), Evidence::Receipt(b)) = (a, b) else {
        return Verdict::ProposalReport;
    };
    if a.content != b.content {
        return Verdict::Conflict(Box::new(ConflictEvidence {
            context: expected,
            contents: [a.content, b.content],
            issuances: [a.issuance, b.issuance],
        }));
    }
    if a.issuance == b.issuance {
        Verdict::Identical
    } else {
        Verdict::IssuanceMismatch
    }
}
