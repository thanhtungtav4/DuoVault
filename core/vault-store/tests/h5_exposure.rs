//! H5 synthetic retained-copy, real Store rotation and DVTR parser properties.
#![allow(clippy::unwrap_used)]
#[path = "../../test-vectors/parser_cases.rs"]
mod parser_cases;
mod support;
use duovault_vault_crypto::backup::Backup;
use duovault_vault_crypto::file::{ChunkSize, ContentSuite, EncryptedFile, FileContext};
use duovault_vault_crypto::keys::FileKey;
use duovault_vault_crypto::slots::PasswordCost;
use duovault_vault_crypto::{ContainerKind, Error as CryptoError};
use duovault_vault_store::disk::Dir;
use duovault_vault_store::{AnchorStore, CommitStatus, Secrets, TrustRecord, TrustState};
use support::{ModelAnchors, ModelDisk, NOW, PASSWORD, Phone, contents, hex, import, vault_id};
use zeroize::Zeroizing;

fn read(bytes: &[u8], key: &FileKey, context: &FileContext) -> Vec<u8> {
    let mut file = EncryptedFile::open(bytes, key, context).unwrap();
    let mut plain = vec![0; usize::try_from(file.layout().content_len()).unwrap()];
    assert_eq!(file.read_at(0, &mut plain).unwrap(), plain.len());
    file.verify_all().unwrap();
    plain
}

#[test]
fn h5_actual_store_rewrap_vs_full_rotation_retained_old_backup() {
    let old = Phone::new(1);
    let rewrap = Phone::new(2);
    let rotated = Phone::new(3);
    let disk = ModelDisk::default();
    let anchors = ModelAnchors::new(&disk);
    let mut store = old.create(disk.clone(), anchors.clone()).unwrap();
    let ids = import(
        &mut store,
        old.signing(),
        &[("one", b"synthetic A"), ("two", b"synthetic B")],
    )
    .unwrap();
    let expected = contents(&store);
    let backup1 = store.backup(1, NOW).unwrap();
    let leaked = Backup::read(&backup1, vault_id())
        .unwrap()
        .open_with_password(PASSWORD, 0)
        .unwrap();
    let old_objects: Vec<_> = leaked
        .manifest
        .entries()
        .iter()
        .map(|entry| {
            let bytes = disk.read(Dir::Objects, &hex(&entry.file.file));
            let dek = leaked
                .key
                .unwrap_file_key(&entry.wrapped_key, &entry.file)
                .unwrap();
            let data = read(&bytes, &dek, &entry.file);
            (entry.clone(), bytes, dek, data)
        })
        .collect();
    assert_eq!(old_objects.len(), 2);
    // Same-generation credential changes: no re-encryption, old disclosed VMK
    // and DEK retain access to the real active object ciphertext.
    const REWRAPPED_PASSWORD: &str = "synthetic rewrapped password";
    store
        .set_password(REWRAPPED_PASSWORD, PasswordCost::MINIMUM)
        .unwrap();
    store.set_recovery(&rewrap.recovery).unwrap();
    let backup2 = store.backup(2, NOW + 1).unwrap();
    let after_rewrap = Backup::read(&backup2, vault_id())
        .unwrap()
        .open_with_password(REWRAPPED_PASSWORD, 0)
        .unwrap();
    assert_eq!(after_rewrap.anchor.scope().epoch(), 1);
    assert!(
        Backup::read(&backup2, vault_id())
            .unwrap()
            .open_with_password(PASSWORD, 0)
            .is_err()
    );
    for (entry, bytes, dek, plain) in &old_objects {
        let current = after_rewrap
            .manifest
            .entries()
            .iter()
            .find(|e| e.file.file == entry.file.file)
            .unwrap();
        let current_bytes = disk.read(Dir::Objects, &hex(&current.file.file));
        assert_eq!(&current_bytes, bytes);
        let from_leak = leaked
            .key
            .unwrap_file_key(&current.wrapped_key, &current.file)
            .unwrap();
        assert_eq!(read(&current_bytes, &from_leak, &current.file), *plain);
        assert_eq!(read(&current_bytes, dek, &current.file), *plain);
    }
    const ROTATED_PASSWORD: &str = "synthetic rotated credential";
    let secrets = Secrets {
        password: ROTATED_PASSWORD,
        cost: PasswordCost::MINIMUM,
        recovery: &rotated.recovery,
        device: None,
    };
    let report = store
        .rotate(
            &secrets,
            old.signing(),
            ContentSuite::XChaCha20Poly1305,
            ChunkSize::KiB64,
            |_, meta, map| {
                assert_eq!(map.len(), ids.len());
                assert!(map.values().all(|id| !ids.contains(id)));
                Ok(Zeroizing::new(meta.to_vec()))
            },
        )
        .unwrap();
    assert_eq!(report.status, CommitStatus::Settled);
    assert!(report.old_backups_need_replacement);
    assert_eq!(contents(&store), expected);
    let backup3 = store.backup(3, NOW + 2).unwrap();
    let new_head = Backup::read(&backup3, vault_id()).unwrap();
    let current = new_head.open_with_password(ROTATED_PASSWORD, 0).unwrap();
    assert_eq!(current.anchor.scope().epoch(), 2);
    assert!(new_head.open_with_password(REWRAPPED_PASSWORD, 0).is_err());
    assert!(new_head.open_with_password(PASSWORD, 0).is_err());
    assert!(new_head.open_with_recovery_key(&old.recovery, 0).is_err());
    for new_entry in current.manifest.entries() {
        let name = format!("@0000000000000002-{}", hex(&new_entry.file.file));
        let cipher = disk.read(Dir::Objects, &name);
        let new_dek = current
            .key
            .unwrap_file_key(&new_entry.wrapped_key, &new_entry.file)
            .unwrap();
        let new_plain = read(&cipher, &new_dek, &new_entry.file);
        assert!(expected.values().any(|v| *v == new_plain));
        for (old_entry, old_cipher, old_dek, plain) in &old_objects {
            // Exact target context: isolated old DEK is insufficient, not just a label check.
            assert!(EncryptedFile::open(cipher.as_slice(), old_dek, &new_entry.file).is_err());
            assert!(EncryptedFile::open(old_cipher.as_slice(), &new_dek, &old_entry.file).is_err());
            assert_ne!(cipher, *old_cipher);
            assert_eq!(read(old_cipher, old_dek, &old_entry.file), *plain);
        }
    }
    // Store cleans its own old names; the synthetic captured backup and object
    // copies remain readable offline. Trusted floor only governs honest restore.
    assert!(
        disk.names(Dir::Objects)
            .iter()
            .all(|n| n.starts_with("@0000000000000002-"))
    );
    let old_head = Backup::read(&backup1, vault_id()).unwrap();
    assert_eq!(
        old_head.open_with_password(PASSWORD, 3).err(),
        Some(CryptoError::RolledBack)
    );
    let offline = old_head.open_with_password(PASSWORD, 0).unwrap();
    for (entry, bytes, _, plain) in &old_objects {
        let dek = offline
            .key
            .unwrap_file_key(&entry.wrapped_key, &entry.file)
            .unwrap();
        assert_eq!(read(bytes, &dek, &entry.file), *plain);
    }
}

#[test]
fn h5_dvtr_reader_seeded_properties_for_gap_and_external_trust() {
    let phone = Phone::new(7);
    let disk = ModelDisk::default();
    let anchors = ModelAnchors::new(&disk);
    let store = phone.create(disk, anchors.clone()).unwrap();
    let committed = TrustRecord::from_bytes(&anchors.load().unwrap().unwrap()).unwrap();
    assert!(committed.next().is_none());
    assert_eq!(committed.current().anchor(), *store.anchor());
    let c = committed.current();
    let pending = committed
        .prepare(
            TrustState::new(c.anchor(), c.key_generation() + 1, b"synthetic next ring").unwrap(),
        )
        .unwrap();
    let mut checked = 0;
    for record in [committed, pending] {
        let seed = record.to_bytes();
        assert_eq!(TrustRecord::from_bytes(&seed).unwrap().to_bytes(), seed);
        parser_cases::exercise(&seed, |candidate| {
            checked += 1;
            // This is a structural, not an authenticated record. Canonical
            // accepted mutations are possible; secure store must assure origin.
            if let Ok(parsed) = TrustRecord::from_bytes(candidate) {
                assert_eq!(parsed.to_bytes(), candidate);
                let current = parsed.current();
                assert!(current.key_generation() > 0);
                assert_eq!(current.anchor().scope().kind(), ContainerKind::Vault);
                if let Some(next) = parsed.next() {
                    assert_eq!(next.anchor().scope().kind(), ContainerKind::Vault);
                    assert!(
                        current
                            .anchor()
                            .scope()
                            .same_container(&next.anchor().scope())
                    );
                    let same_epoch = current.anchor().scope() == next.anchor().scope();
                    let same_seq = current.anchor() == next.anchor();
                    let seq_advanced = current.anchor().sequence().checked_add(1)
                        == Some(next.anchor().sequence())
                        && current.anchor().head_hash() != next.anchor().head_hash();
                    let same_gen = current.key_generation() == next.key_generation();
                    let gen_advanced =
                        current.key_generation().checked_add(1) == Some(next.key_generation());
                    assert!(if same_epoch {
                        (same_seq && gen_advanced) || (seq_advanced && same_gen)
                    } else {
                        current.anchor().scope().epoch().checked_add(1)
                            == Some(next.anchor().scope().epoch())
                            && seq_advanced
                            && gen_advanced
                    });
                }
            }
        });
    }
    assert_eq!(checked, 526);
    println!(
        "H5 DVTR corpus: {checked} deterministic malformed/structured inputs, two valid seeds"
    );
}
