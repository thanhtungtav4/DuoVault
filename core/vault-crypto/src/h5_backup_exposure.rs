//! The candidate format uses VMK itself for the backup body, not a separate KEK.
use super::*;
use crate::file::ContentSuite;
use crate::h5_exposure::{Fixture, NOW, scope};
use crate::slots::{PasswordCost, seal_with_password};

fn backup(f: &Fixture, password: &str, recovery: &RecoveryKey, version: u64) -> Vec<u8> {
    let pwd = seal_with_password(&f.key, password, PasswordCost::MINIMUM, version).unwrap();
    let rec = recovery.seal_vault_key(&f.key, version).unwrap();
    create(
        &f.source(),
        &BackupSlots {
            password: &pwd,
            password_version: version,
            recovery: &rec,
            recovery_version: version,
        },
        version,
        NOW,
    )
    .unwrap()
}

#[test]
fn h5_backup_body_uses_vmk_and_retained_old_slots_still_open() {
    let old = Fixture::new(
        scope(ContainerKind::Vault, 11, 1),
        ContentSuite::XChaCha20Poly1305,
    );
    let fresh = Fixture::new(
        scope(ContainerKind::Vault, 11, 2),
        ContentSuite::XChaCha20Poly1305,
    );
    let other = Fixture::new(
        scope(ContainerKind::Vault, 12, 1),
        ContentSuite::XChaCha20Poly1305,
    );
    let recovery = RecoveryKey::generate().unwrap();
    let next_recovery = RecoveryKey::generate().unwrap();
    let old_bytes = backup(&old, "synthetic prior credential", &recovery, 1);
    let rewrap_bytes = backup(&old, "synthetic new credential", &next_recovery, 2);
    let new_bytes = backup(&fresh, "synthetic new credential", &next_recovery, 3);
    let other_bytes = backup(&other, "synthetic other credential", &next_recovery, 1);
    let old_head = Backup::read(&old_bytes, old.key.scope().id()).unwrap();
    let retained = ContainerKey::from_slice(old.key.scope(), old.key.expose()).unwrap();
    old.prove_opens(
        &old_head
            .open(
                ContainerKey::from_slice(old.key.scope(), retained.expose()).unwrap(),
                0,
            )
            .unwrap()
            .key,
    );
    old.prove_opens(
        &Backup::read(&rewrap_bytes, old.key.scope().id())
            .unwrap()
            .open(
                ContainerKey::from_slice(old.key.scope(), retained.expose()).unwrap(),
                0,
            )
            .unwrap()
            .key,
    );
    // Retained old password and recovery key can read captured backup even after a new backup exists.
    old.prove_opens(
        &old_head
            .open_with_password("synthetic prior credential", 0)
            .unwrap()
            .key,
    );
    old.prove_opens(&old_head.open_with_recovery_key(&recovery, 0).unwrap().key);
    assert_eq!(
        old_head.open_with_recovery_key(&recovery, 3).err(),
        Some(Error::RolledBack)
    );
    let new_head = Backup::read(&new_bytes, fresh.key.scope().id()).unwrap();
    let other_head = Backup::read(&other_bytes, other.key.scope().id()).unwrap();
    assert!(new_head.open_with_recovery_key(&recovery, 0).is_err());
    assert!(
        new_head
            .open_with_password("synthetic prior credential", 0)
            .is_err()
    );
    fresh.prove_opens(
        &new_head
            .open_with_recovery_key(&next_recovery, 0)
            .unwrap()
            .key,
    );
    for (target, head) in [(&fresh, new_head), (&other, other_head)] {
        // Correct destination scope, raw material of the old vault remains wrong.
        assert!(
            head.open(
                ContainerKey::from_slice(target.key.scope(), retained.expose()).unwrap(),
                0
            )
            .is_err()
        );
    }
}
