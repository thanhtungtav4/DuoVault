//! Pure object range geometry. No byte read, egress counter, PoP or lease
//! authority. A real request remains disabled until egress policy is approved.
//! Caller must supply the complete committed journal and reserve the **whole**
//! requested range against a separate durable egress budget before any read.
use crate::{
    package_layout::{LayoutLimits, ObjectDeclaration, validate_part},
    part_journal::PartDescriptor,
};
use std::{collections::HashSet, fmt};
use uuid::Uuid;

pub struct RangeSegment {
    pub part: Uuid,
    pub part_offset: u64,
    pub len: u64,
}
impl fmt::Debug for RangeSegment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RangeSegment(..)")
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeError {
    InvalidRange,
    InvalidJournal,
}
/// Map a checked, nonempty half-open object range to immutable parts in
/// exact offset order. HTTP syntax, suffix/multipart behavior, authorization,
/// egress reservation and outstanding-reader fencing remain outside this
/// pure function. Does not read disk or claim the requested bytes are present.
/// # Errors
/// Range overflow/outside object, missing/duplicate/invalid journal rows.
pub fn plan_object_range(
    object: &ObjectDeclaration,
    limits: LayoutLimits,
    parts: &[PartDescriptor],
    offset: u64,
    len: u64,
) -> Result<Vec<RangeSegment>, RangeError> {
    let end = offset
        .checked_add(len)
        .filter(|end| len > 0 && *end <= object.bytes)
        .ok_or(RangeError::InvalidRange)?;
    if u64::try_from(parts.len()).map_err(|_| RangeError::InvalidJournal)? > limits.max_parts
        || parts.is_empty()
    {
        return Err(RangeError::InvalidJournal);
    }
    let mut prefix = 0u64;
    let mut output_bytes = 0u64;
    let mut ids = HashSet::with_capacity(parts.len());
    let mut result = Vec::new();
    for p in parts {
        if p.object != object.id
            || p.id.is_nil()
            || p.offset != prefix
            || !ids.insert(p.id)
            || validate_part(object, limits, p.offset, p.bytes).is_err()
        {
            return Err(RangeError::InvalidJournal);
        }
        let part_end = p
            .offset
            .checked_add(p.bytes)
            .ok_or(RangeError::InvalidJournal)?;
        let first = offset.max(p.offset);
        let last = end.min(part_end);
        if first < last {
            let segment_len = last - first;
            output_bytes = output_bytes
                .checked_add(segment_len)
                .ok_or(RangeError::InvalidJournal)?;
            result.push(RangeSegment {
                part: p.id,
                part_offset: first - p.offset,
                len: segment_len,
            });
        }
        prefix = part_end;
    }
    if prefix != object.bytes || output_bytes != len {
        return Err(RangeError::InvalidJournal);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package_layout::ObjectKind;
    fn fixture() -> (ObjectDeclaration, LayoutLimits, Vec<PartDescriptor>) {
        let object = ObjectDeclaration {
            id: Uuid::new_v4(),
            kind: ObjectKind::CiphertextFile,
            bytes: 9,
        };
        let limits = LayoutLimits {
            chunk_bytes: 4,
            max_objects: 2,
            max_parts: 3,
        };
        let parts = [(0, 4), (4, 4), (8, 1)]
            .into_iter()
            .map(|(offset, bytes)| PartDescriptor {
                id: Uuid::new_v4(),
                object: object.id,
                offset,
                bytes,
                sha256: [5; 32],
            })
            .collect();
        (object, limits, parts)
    }
    #[test]
    fn exact_boundary_and_cross_part_ranges() {
        let (obj, lim, parts) = fixture();
        let shown = plan_object_range(&obj, lim, &parts, 3, 6).unwrap();
        assert_eq!(
            shown
                .iter()
                .map(|s| (s.part, s.part_offset, s.len))
                .collect::<Vec<_>>(),
            vec![
                (parts[0].id, 3, 1),
                (parts[1].id, 0, 4),
                (parts[2].id, 0, 1)
            ]
        );
        assert_eq!(
            plan_object_range(&obj, lim, &parts, 8, 1).unwrap()[0].len,
            1
        );
        assert_eq!(plan_object_range(&obj, lim, &parts, 0, 9).unwrap().len(), 3);
        for (off, len) in [(0, 0), (9, 1), (8, 2), (u64::MAX, 1)] {
            assert_eq!(
                plan_object_range(&obj, lim, &parts, off, len).unwrap_err(),
                RangeError::InvalidRange
            );
        }
    }
    #[test]
    fn even_unrequested_missing_or_duplicate_parts_invalidate_journal() {
        let (obj, lim, mut parts) = fixture();
        assert_eq!(
            plan_object_range(&obj, lim, &parts[..2], 0, 1).unwrap_err(),
            RangeError::InvalidJournal
        );
        parts.swap(0, 1);
        assert!(plan_object_range(&obj, lim, &parts, 8, 1).is_err());
        parts.swap(0, 1);
        parts[1].id = parts[0].id;
        assert!(plan_object_range(&obj, lim, &parts, 8, 1).is_err());
    }
}
