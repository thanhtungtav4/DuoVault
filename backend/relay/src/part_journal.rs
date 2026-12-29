//! Pure classification of an opaque upload attempt against committed journal
//! data. No byte cap formula, SQL writes, device authorization or disk proof.
//! Caller loads independent object/progress and exact historical part under
//! authoritative locks; only a new reservation may consume the ingress meter.
use crate::package_layout::{LayoutLimits, ObjectDeclaration, validate_part};
use std::fmt;
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PartDescriptor {
    pub id: Uuid,
    pub object: Uuid,
    pub offset: u64,
    pub bytes: u64,
    pub sha256: [u8; 32],
}
impl fmt::Debug for PartDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PartDescriptor(..)")
    }
}

/// The durable state of the most recent attempt. The caller must enforce
/// append-only attempt history and exactly one outstanding/committed attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptState {
    Reserved,
    Aborted,
    Committed,
}

/// Plain persisted data, not a proof of disk durability. Committed must have
/// been written only after trusted disk publication and exact offset CAS.
pub struct ExistingPart {
    pub descriptor: PartDescriptor,
    pub last_attempt: AttemptState,
    pub committed: bool,
}
impl fmt::Debug for ExistingPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExistingPart(..)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartPlan {
    /// Existing exact bytes; reply before reading or charging the request body.
    AlreadyCommitted,
    /// A reservation is still outstanding. Reconcile under its old owner
    /// fence; never read body or charge a second reservation until settled.
    RecoverOutstanding,
    /// A new logical part and first attempt, to admit/charge atomically.
    ReserveInitial,
    /// Attempt history exists and is aborted. New attempt/fence after proving
    /// the old staging bytes absent; charge again, never refund the old one.
    ReserveRetry,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalError {
    InvalidPresentation,
    Conflict,
    InvalidStoredState,
}

/// Classify a part with the authoritative object and committed prefix length.
/// The SQL adapter separately loads the exact part ID/offset (including older
/// committed rows); missing historical records must not be fabricated as new.
/// # Errors
/// Invalid geometry, mismatched exact ID/metadata, gap/overlap or impossible
/// part/attempt/progress snapshot. No returned mutable authority.
pub fn classify_part(
    object: &ObjectDeclaration,
    limits: LayoutLimits,
    committed_prefix: u64,
    presented: &PartDescriptor,
    existing: Option<&ExistingPart>,
) -> Result<PartPlan, JournalError> {
    if committed_prefix > object.bytes
        || (committed_prefix != object.bytes
            && (limits.chunk_bytes == 0 || !committed_prefix.is_multiple_of(limits.chunk_bytes)))
    {
        return Err(JournalError::InvalidStoredState);
    }
    if presented.id.is_nil()
        || presented.object != object.id
        || validate_part(object, limits, presented.offset, presented.bytes).is_err()
    {
        return Err(JournalError::InvalidPresentation);
    }
    let end = presented
        .offset
        .checked_add(presented.bytes)
        .ok_or(JournalError::InvalidPresentation)?;
    if let Some(record) = existing {
        if record.descriptor != *presented {
            return Err(JournalError::Conflict);
        }
        match (record.committed, record.last_attempt) {
            (true, AttemptState::Committed) if end <= committed_prefix => {
                Ok(PartPlan::AlreadyCommitted)
            }
            (false, AttemptState::Reserved) if presented.offset == committed_prefix => {
                Ok(PartPlan::RecoverOutstanding)
            }
            (false, AttemptState::Aborted) if presented.offset == committed_prefix => {
                Ok(PartPlan::ReserveRetry)
            }
            _ => Err(JournalError::InvalidStoredState),
        }
    } else if presented.offset == committed_prefix {
        Ok(PartPlan::ReserveInitial)
    } else {
        // Missing historical exact row is not a new part. A gap also fails.
        Err(JournalError::Conflict)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package_layout::ObjectKind;
    const LIMIT: LayoutLimits = LayoutLimits {
        chunk_bytes: 4,
        max_objects: 2,
        max_parts: 3,
    };
    fn object() -> ObjectDeclaration {
        ObjectDeclaration {
            id: Uuid::from_u128(1),
            kind: ObjectKind::CiphertextFile,
            bytes: 9,
        }
    }
    fn part(id: u128, offset: u64, bytes: u64) -> PartDescriptor {
        PartDescriptor {
            id: Uuid::from_u128(id),
            object: Uuid::from_u128(1),
            offset,
            bytes,
            sha256: [5; 32],
        }
    }
    #[test]
    fn exact_replay_and_new_attempts_are_distinct() {
        let object = object();
        let first = part(2, 0, 4);
        assert_eq!(
            classify_part(&object, LIMIT, 0, &first, None),
            Ok(PartPlan::ReserveInitial)
        );
        for (state, expected) in [
            (AttemptState::Reserved, PartPlan::RecoverOutstanding),
            (AttemptState::Aborted, PartPlan::ReserveRetry),
        ] {
            let row = ExistingPart {
                descriptor: part(2, 0, 4),
                last_attempt: state,
                committed: false,
            };
            assert_eq!(
                classify_part(&object, LIMIT, 0, &first, Some(&row)),
                Ok(expected)
            );
        }
        let done = ExistingPart {
            descriptor: part(2, 0, 4),
            last_attempt: AttemptState::Committed,
            committed: true,
        };
        assert_eq!(
            classify_part(&object, LIMIT, 8, &first, Some(&done)),
            Ok(PartPlan::AlreadyCommitted)
        );
        assert_eq!(
            classify_part(&object, LIMIT, 8, &first, None),
            Err(JournalError::Conflict)
        );
        let mut wrong = part(2, 0, 4);
        wrong.sha256 = [6; 32];
        assert_eq!(
            classify_part(&object, LIMIT, 8, &wrong, Some(&done)),
            Err(JournalError::Conflict)
        );
        assert_eq!(
            classify_part(&object, LIMIT, 8, &part(3, 8, 1), None),
            Ok(PartPlan::ReserveInitial)
        );
    }
    #[test]
    fn inconsistent_progress_gap_overlap_nil_wrong_object_fail() {
        let object = object();
        let first = part(2, 0, 4);
        let invalid = ExistingPart {
            descriptor: part(2, 0, 4),
            last_attempt: AttemptState::Reserved,
            committed: true,
        };
        assert_eq!(
            classify_part(&object, LIMIT, 4, &first, Some(&invalid)),
            Err(JournalError::InvalidStoredState)
        );
        let stale = ExistingPart {
            descriptor: part(2, 0, 4),
            last_attempt: AttemptState::Aborted,
            committed: false,
        };
        assert_eq!(
            classify_part(&object, LIMIT, 4, &first, Some(&stale)),
            Err(JournalError::InvalidStoredState)
        );
        assert_eq!(
            classify_part(&object, LIMIT, 0, &part(3, 4, 4), None),
            Err(JournalError::Conflict)
        );
        assert_eq!(
            classify_part(&object, LIMIT, 1, &first, None),
            Err(JournalError::InvalidStoredState)
        );
        assert_eq!(
            classify_part(&object, LIMIT, 0, &part(0, 0, 4), None),
            Err(JournalError::InvalidPresentation)
        );
        let mut other = first;
        other.object = Uuid::from_u128(9);
        assert_eq!(
            classify_part(&object, LIMIT, 0, &other, None),
            Err(JournalError::InvalidPresentation)
        );
    }
}
