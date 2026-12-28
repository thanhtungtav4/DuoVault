//! Bounded opaque object verification after a complete journal prefix.
//! This is not a receipt, authority, manifest authentication or phase change.
//! The composition must hold the disk owner fence and recheck the complete
//! authoritative package/journal and phase under DB locks before marking stored.
use crate::{
    disk_store::{DiskError, OpaquePartStore, PartKey, PartMetadata},
    package_layout::{LayoutLimits, ObjectDeclaration, validate_part},
    part_journal::PartDescriptor,
};
use duovault_domain::ids::{AccountId, VaultTransferId};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

/// Check exact immutable geometry, each committed part via the byte store,
/// and the digest of the *whole* ciphertext object. No bytes returned or
/// ciphertext parsed. Memory is one bounded chunk plus bounded part IDs;
/// the caller provides only committed rows in authoritative offset order.
/// # Errors
/// Invalid geometry, missing/duplicate/mismatched parts, disk failure, or
/// whole-object digest mismatch. Nothing may be reported stored on error.
pub fn verify_completed_object(
    disk: &mut impl OpaquePartStore,
    account: AccountId,
    transfer: VaultTransferId,
    object: &ObjectDeclaration,
    expected_sha256: [u8; 32],
    limits: LayoutLimits,
    parts: &[PartDescriptor],
) -> Result<(), DiskError> {
    let count = u64::try_from(parts.len()).map_err(|_| DiskError::Conflict)?;
    if object.bytes == 0
        || limits.chunk_bytes == 0
        || count == 0
        || count > limits.max_parts
        || count != object.bytes.div_ceil(limits.chunk_bytes)
    {
        return Err(DiskError::Conflict);
    }
    let mut ids = HashSet::with_capacity(parts.len());
    let mut prefix = 0u64;
    let mut hash = Sha256::new();
    let mut buffer = Vec::new();
    for part in parts {
        if part.object != object.id
            || part.offset != prefix
            || !ids.insert(part.id)
            || validate_part(object, limits, part.offset, part.bytes).is_err()
        {
            return Err(DiskError::Conflict);
        }
        let key = PartKey::from_ids(account, transfer, part.id).ok_or(DiskError::Conflict)?;
        let len = usize::try_from(part.bytes).map_err(|_| DiskError::Conflict)?;
        buffer.resize(len, 0);
        disk.read_range(
            key,
            PartMetadata {
                len: part.bytes,
                sha256: part.sha256,
            },
            0,
            &mut buffer,
        )?;
        hash.update(&buffer);
        prefix = prefix.checked_add(part.bytes).ok_or(DiskError::Conflict)?;
    }
    let digest: [u8; 32] = hash.finalize().into();
    if prefix != object.bytes || digest != expected_sha256 {
        return Err(DiskError::Conflict);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{disk_store::DiskPartStore, package_layout::ObjectKind};
    use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf};
    use uuid::Uuid;
    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn actual_disk_whole_object_requires_exact_order_bytes_and_digest() {
        let root = Temp(std::env::temp_dir().join(format!("relay-object-test-{}", Uuid::new_v4())));
        fs::create_dir(&root.0).unwrap();
        fs::set_permissions(&root.0, fs::Permissions::from_mode(0o700)).unwrap();
        let mut disk = DiskPartStore::open(&root.0).unwrap();
        let account = AccountId::new();
        let transfer = VaultTransferId::new();
        let object = ObjectDeclaration {
            id: Uuid::new_v4(),
            kind: ObjectKind::CiphertextFile,
            bytes: 6,
        };
        let limits = LayoutLimits {
            chunk_bytes: 4,
            max_objects: 2,
            max_parts: 2,
        };
        let first = b"abcd";
        let second = b"ef";
        let p1 = PartDescriptor {
            id: Uuid::new_v4(),
            object: object.id,
            offset: 0,
            bytes: 4,
            sha256: Sha256::digest(first).into(),
        };
        let p2 = PartDescriptor {
            id: Uuid::new_v4(),
            object: object.id,
            offset: 4,
            bytes: 2,
            sha256: Sha256::digest(second).into(),
        };
        for (p, bytes) in [(&p1, first.as_slice()), (&p2, second.as_slice())] {
            disk.publish(
                PartKey::from_ids(account, transfer, p.id).unwrap(),
                PartMetadata {
                    len: p.bytes,
                    sha256: p.sha256,
                },
                bytes,
            )
            .unwrap();
        }
        let digest: [u8; 32] = Sha256::digest(b"abcdef").into();
        let parts = [p1, p2];
        assert_eq!(
            verify_completed_object(
                &mut disk, account, transfer, &object, digest, limits, &parts
            ),
            Ok(())
        );
        assert_eq!(
            verify_completed_object(
                &mut disk, account, transfer, &object, [0; 32], limits, &parts
            ),
            Err(DiskError::Conflict)
        );
        assert!(
            verify_completed_object(
                &mut disk,
                account,
                transfer,
                &object,
                digest,
                limits,
                &parts[..1]
            )
            .is_err()
        );
        let mut parts = parts;
        parts.swap(0, 1);
        assert!(
            verify_completed_object(
                &mut disk, account, transfer, &object, digest, limits, &parts
            )
            .is_err()
        );
        parts.swap(0, 1);
        parts[1].id = parts[0].id;
        assert!(
            verify_completed_object(
                &mut disk, account, transfer, &object, digest, limits, &parts
            )
            .is_err()
        );
    }
}
