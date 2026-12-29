//! Opaque package geometry for a future durable journal. No manifest parsing,
//! admission policy, egress, storage reservation or device authorization.
use crate::disk_store::MAX_PART_BYTES;
use std::{collections::HashSet, fmt};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    KeyPackage,
    CiphertextFile,
}

/// Random object ID supplied in the immutable package declaration. No path,
/// filename, cleartext or type beyond key package vs opaque ciphertext file.
pub struct ObjectDeclaration {
    pub id: Uuid,
    pub kind: ObjectKind,
    pub bytes: u64,
}
impl fmt::Debug for ObjectDeclaration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ObjectDeclaration(..)")
    }
}

/// App-provisioned operational limits. There is intentionally no default.
/// A route must obtain this config from trusted operator state, never JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayoutLimits {
    pub chunk_bytes: u64,
    pub max_objects: u64,
    pub max_parts: u64,
}

/// Actual declared geometry to feed an independent global capacity check.
/// Not a claim that the package is signed/authentic or committed to disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackageShape {
    pub total_bytes: u64,
    pub objects: u64,
    pub parts: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutError {
    InvalidConfig,
    InvalidDeclaration,
    Limit,
    InvalidPart,
}

fn validate_limits(limits: LayoutLimits) -> Result<(), LayoutError> {
    if limits.chunk_bytes == 0
        || limits.chunk_bytes > MAX_PART_BYTES
        || limits.max_objects == 0
        || limits.max_parts == 0
    {
        return Err(LayoutError::InvalidConfig);
    }
    Ok(())
}

/// Validate only aggregate geometry. `expected_total` must be loaded
/// from the authoritative existing VaultTransfer.total_bytes (already checked
/// against the domain package cap), not an ingress meter with retry allowance
/// or an untrusted request. Count/byte bounds are checked
/// before any physical or DB allocation. Object and part count caps prevent
/// one-byte files/parts exhausting metadata/inodes under a large byte budget.
/// # Errors
/// Invalid limits, duplicate/nil ID, missing/extra key object, empty object,
/// overflow or exceeding the supplied bound.
pub fn validate_layout(
    objects: &[ObjectDeclaration],
    limits: LayoutLimits,
    expected_total: u64,
) -> Result<PackageShape, LayoutError> {
    validate_limits(limits)?;
    if expected_total == 0 {
        return Err(LayoutError::InvalidConfig);
    }
    let count = u64::try_from(objects.len()).map_err(|_| LayoutError::Limit)?;
    if count == 0 || count > limits.max_objects {
        return Err(LayoutError::Limit);
    }
    let mut ids = HashSet::with_capacity(objects.len());
    let mut key_count = 0u32;
    let mut total = 0u64;
    let mut parts = 0u64;
    for object in objects {
        if object.id.is_nil() || object.bytes == 0 || !ids.insert(object.id) {
            return Err(LayoutError::InvalidDeclaration);
        }
        if object.kind == ObjectKind::KeyPackage {
            key_count += 1;
            if key_count > 1 {
                return Err(LayoutError::InvalidDeclaration);
            }
        }
        total = total.checked_add(object.bytes).ok_or(LayoutError::Limit)?;
        let count = object.bytes.div_ceil(limits.chunk_bytes);
        parts = parts.checked_add(count).ok_or(LayoutError::Limit)?;
        if total > expected_total || parts > limits.max_parts {
            return Err(LayoutError::Limit);
        }
    }
    if key_count != 1 || total != expected_total {
        return Err(LayoutError::InvalidDeclaration);
    }
    Ok(PackageShape {
        total_bytes: total,
        objects: count,
        parts,
    })
}

/// Deterministic part grid. Only the tail may be smaller than the configured
/// chunk, so arbitrary one-byte offsets cannot circumvent part-count limits.
/// Check part checksum, journal offset/idempotency and PoP separately.
/// # Errors
/// Invalid configuration, offset beyond object, misaligned offset, or wrong
/// length (including zero and checked arithmetic boundary).
pub fn validate_part(
    object: &ObjectDeclaration,
    limits: LayoutLimits,
    offset: u64,
    len: u64,
) -> Result<(), LayoutError> {
    validate_limits(limits)?;
    if object.id.is_nil()
        || object.bytes == 0
        || offset >= object.bytes
        || !offset.is_multiple_of(limits.chunk_bytes)
        || len != limits.chunk_bytes.min(object.bytes - offset)
    {
        return Err(LayoutError::InvalidPart);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn obj(n: u128, kind: ObjectKind, bytes: u64) -> ObjectDeclaration {
        ObjectDeclaration {
            id: Uuid::from_u128(n),
            kind,
            bytes,
        }
    }
    const LIMIT: LayoutLimits = LayoutLimits {
        chunk_bytes: 4,
        max_objects: 3,
        max_parts: 5,
    };
    #[test]
    fn exact_shape_and_grid() {
        let objects = [
            obj(1, ObjectKind::KeyPackage, 1),
            obj(2, ObjectKind::CiphertextFile, 9),
            obj(3, ObjectKind::CiphertextFile, 4),
        ];
        assert_eq!(
            validate_layout(&objects, LIMIT, 14),
            Ok(PackageShape {
                total_bytes: 14,
                objects: 3,
                parts: 5
            })
        );
        assert_eq!(
            validate_layout(&objects, LIMIT, 13),
            Err(LayoutError::Limit)
        );
        assert_eq!(
            validate_layout(&objects, LIMIT, 15),
            Err(LayoutError::InvalidDeclaration)
        );
        for (off, len) in [(0, 4), (4, 4), (8, 1)] {
            assert_eq!(validate_part(&objects[1], LIMIT, off, len), Ok(()));
        }
        for (off, len) in [(0, 1), (1, 4), (8, 2), (9, 0), (u64::MAX, 4)] {
            assert_eq!(
                validate_part(&objects[1], LIMIT, off, len),
                Err(LayoutError::InvalidPart)
            );
        }
    }
    #[test]
    fn rejects_metadata_spam_and_bad_declarations() {
        for objects in [
            vec![obj(1, ObjectKind::CiphertextFile, 1)],
            vec![
                obj(1, ObjectKind::KeyPackage, 1),
                obj(2, ObjectKind::KeyPackage, 1),
            ],
            vec![
                obj(1, ObjectKind::KeyPackage, 1),
                obj(1, ObjectKind::CiphertextFile, 1),
            ],
            vec![obj(0, ObjectKind::KeyPackage, 1)],
            vec![obj(1, ObjectKind::KeyPackage, 0)],
        ] {
            assert_eq!(
                validate_layout(&objects, LIMIT, 100),
                Err(LayoutError::InvalidDeclaration)
            );
        }
        assert_eq!(
            validate_layout(&[obj(1, ObjectKind::KeyPackage, 21)], LIMIT, 100),
            Err(LayoutError::Limit)
        );
        assert_eq!(
            validate_layout(
                &[
                    obj(1, ObjectKind::KeyPackage, 1),
                    obj(2, ObjectKind::CiphertextFile, 1),
                    obj(3, ObjectKind::CiphertextFile, 1),
                    obj(4, ObjectKind::CiphertextFile, 1)
                ],
                LIMIT,
                100
            ),
            Err(LayoutError::Limit)
        );
    }
    #[test]
    fn no_default_or_overflow() {
        let both = [
            obj(1, ObjectKind::KeyPackage, u64::MAX),
            obj(2, ObjectKind::CiphertextFile, 1),
        ];
        let limits = LayoutLimits {
            chunk_bytes: MAX_PART_BYTES,
            max_objects: 2,
            max_parts: u64::MAX,
        };
        assert_eq!(
            validate_layout(&both, limits, u64::MAX),
            Err(LayoutError::Limit)
        );
        assert_eq!(
            validate_layout(
                &both,
                LayoutLimits {
                    chunk_bytes: MAX_PART_BYTES + 1,
                    ..limits
                },
                u64::MAX
            ),
            Err(LayoutError::InvalidConfig)
        );
        assert_eq!(
            validate_layout(
                &both,
                LayoutLimits {
                    chunk_bytes: 0,
                    ..limits
                },
                u64::MAX
            ),
            Err(LayoutError::InvalidConfig)
        );
    }
}
