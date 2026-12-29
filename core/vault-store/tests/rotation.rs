//! Synthetic personal-vault rotation and trusted-state regression controls.
#![allow(clippy::unwrap_used)]
mod support;

use duovault_vault_crypto::backup::Backup;
use duovault_vault_crypto::file::{ChunkSize, ContentSuite, FileContext};
use duovault_vault_crypto::slots::PasswordCost;
use duovault_vault_crypto::{Error as CryptoError, FileId};
use duovault_vault_store::disk::Dir;
use duovault_vault_store::{
    AnchorStore, CommitStatus, Error, LockedVault, Restore, Secrets, Store, TrustRecord,
};
use std::collections::BTreeMap;
use support::{Fault, ModelAnchors, ModelDisk, PASSWORD, Phone, Survives, contents, import};
use zeroize::Zeroizing;

const NEW_PASSWORD: &str = "mật khẩu giả mới";
type Vault = Store<ModelDisk, ModelAnchors>;

struct Base {
    old: Phone,
    new: Phone,
    disk: ModelDisk,
    anchors: ModelAnchors,
    expected: BTreeMap<String, Vec<u8>>,
    ids: Vec<FileId>,
    sequence: u64,
}

impl Base {
    fn new() -> Self {
        let old = Phone::new(1);
        let new = Phone::new(2);
        let disk = ModelDisk::default();
        let anchors = ModelAnchors::new(&disk);
        let mut store = old.create(disk.clone(), anchors.clone()).unwrap();
        let ids = import(
            &mut store,
            old.signing(),
            &[("one", b"fake-a"), ("two", b"fake-b")],
        )
        .unwrap();
        let expected = contents(&store);
        let sequence = store.anchor().sequence();
        drop(store);
        Self {
            old,
            new,
            disk,
            anchors,
            expected,
            ids,
            sequence,
        }
    }

    fn credentials(&self) -> Secrets<'_> {
        Secrets {
            password: NEW_PASSWORD,
            cost: PasswordCost::MINIMUM,
            recovery: &self.new.recovery,
            device: None,
        }
    }

    fn transform(&self, store: &mut Vault) -> Result<CommitStatus, Error> {
        let report = store.rotate(
            &self.credentials(),
            self.old.signing(),
            ContentSuite::XChaCha20Poly1305,
            ChunkSize::KiB64,
            |_, meta, map| {
                assert_eq!(map.len(), self.ids.len());
                assert!(
                    self.ids
                        .iter()
                        .all(|id| map.contains_key(id) && !self.ids.contains(&map[id]))
                );
                Ok(Zeroizing::new(meta.to_vec()))
            },
        )?;
        assert!(report.old_backups_need_replacement);
        Ok(report.status)
    }

    fn reopen(&self, disk: &ModelDisk, anchors: &ModelAnchors) -> (Vault, bool) {
        let locked = LockedVault::open(disk.clone(), anchors, &self.old.keys()).unwrap();
        let old = locked.key_from_password(PASSWORD);
        let new = locked.key_from_password(NEW_PASSWORD);
        assert_ne!(old.is_ok(), new.is_ok());
        let rotated = new.is_ok();
        let key = old.or(new).unwrap();
        if rotated {
            assert!(!locked.has_device_slot());
        }
        let (store, _) = locked
            .open_with(key, anchors.clone(), &self.old.keys())
            .unwrap();
        assert!(store.is_settled());
        assert_eq!(contents(&store), self.expected);
        assert_eq!(store.anchor().scope().epoch(), if rotated { 2 } else { 1 });
        assert_eq!(
            store.anchor().sequence(),
            self.sequence + u64::from(rotated)
        );
        assert!(store.files().iter().all(|entry| {
            entry.file.scope == store.anchor().scope()
                && (self.ids.contains(&entry.file.file) != rotated)
        }));
        let record = TrustRecord::from_bytes(&anchors.load().unwrap().unwrap()).unwrap();
        assert!(record.next().is_none());
        assert_eq!(record.current().anchor(), *store.anchor());
        (store, rotated)
    }
}

#[test]
fn old_password_ring_rollback_is_denied_before_credential_selection() {
    let base = Base::new();
    let disk = base.disk.fork();
    let anchors = base.anchors.on(&disk);
    let old_ring = disk.read(Dir::Root, "keys");
    let (mut store, _) = base.old.open(disk.clone(), anchors.clone()).unwrap();
    store
        .set_password(NEW_PASSWORD, PasswordCost::MINIMUM)
        .unwrap();
    drop(store);
    for name in ["keys", "keys.copy"] {
        disk.overwrite(Dir::Root, name, old_ring.clone());
    }
    assert!(LockedVault::open(disk, &anchors, &base.old.keys()).is_err());
}

#[test]
fn rotation_has_new_credentials_ids_and_rejects_mixed_ciphertext_and_old_backup() {
    let base = Base::new();
    let disk = base.disk.fork();
    let anchors = base.anchors.on(&disk);
    let locked = LockedVault::open(disk.clone(), &anchors, &base.old.keys()).unwrap();
    let old_vmk = locked.key_from_password(PASSWORD).unwrap();
    let (mut store, _) = locked
        .open_with(old_vmk, anchors.clone(), &base.old.keys())
        .unwrap();
    // Existing password/recovery/hardware credentials may not authorize the new keys.
    assert!(
        store
            .rotate(
                &base.old.secrets(),
                base.old.signing(),
                ContentSuite::Aes256Gcm,
                ChunkSize::KiB64,
                |_, meta, _| Ok(Zeroizing::new(meta.to_vec()))
            )
            .is_err()
    );
    let backup = store.backup(1, support::NOW).unwrap();
    let head = Backup::read(&backup, support::vault_id()).unwrap();
    let stale = head.open_with_password(PASSWORD, 0).unwrap();
    let old_ciphertext = disk.read(Dir::Objects, &support::hex(&base.ids[0]));
    let old_ring = disk.read(Dir::Root, "keys");
    assert_eq!(base.transform(&mut store).unwrap(), CommitStatus::Settled);
    assert!(
        disk.names(Dir::Root)
            .iter()
            .all(|name| name.starts_with('@'))
    );
    assert!(
        disk.names(Dir::Objects)
            .iter()
            .all(|name| name.starts_with("@0000000000000002-"))
    );
    let new_entry = store.files()[0].clone();
    assert!(
        stale
            .key
            .unwrap_file_key(&new_entry.wrapped_key, &new_entry.file)
            .is_err()
    );
    assert_eq!(contents(&store), base.expected);
    drop(store);
    // A replayed epoch-one ring cannot be selected under a final epoch-two marker.
    for name in ["keys", "keys.copy"] {
        disk.overwrite(Dir::Root, name, old_ring.clone());
    }
    let (store, rotated) = base.reopen(&disk, &anchors);
    assert!(rotated);
    drop(store);
    // Restore into a disposable empty folder with the same retained trusted
    // marker must reject before writing any names or changing that marker.
    let empty = ModelDisk::default();
    let retained = anchors.on(&empty);
    let before = retained.load().unwrap();
    assert_eq!(
        Restore::begin(empty.clone(), &stale.manifest, &retained).err(),
        Some(Error::Crypto(CryptoError::RolledBack))
    );
    assert_eq!(retained.load().unwrap(), before);
    assert!(empty.names(Dir::Objects).is_empty());
    let name = format!("@0000000000000002-{}", support::hex(&new_entry.file.file));
    disk.overwrite(Dir::Objects, &name, old_ciphertext);
    let locked = LockedVault::open(disk, &anchors, &base.old.keys()).unwrap();
    let new = locked.key_from_password(NEW_PASSWORD).unwrap();
    match locked.open_with(new, anchors, &base.old.keys()) {
        Err(_) => {}
        Ok((store, _)) => assert!(store.check(&new_entry.file.file).is_err()),
    }
}

#[test]
fn capacity_and_metadata_reference_failure_leave_committed_old_vault() {
    let base = Base::new();
    let disk = base.disk.fork();
    let anchors = base.anchors.on(&disk);
    let (mut store, _) = base.old.open(disk.clone(), anchors.clone()).unwrap();
    disk.set_free(Some(0));
    assert_eq!(base.transform(&mut store), Err(Error::StorageFull));
    disk.set_free(None);
    let failure = store.rotate(
        &base.credentials(),
        base.old.signing(),
        ContentSuite::Aes256Gcm,
        ChunkSize::KiB64,
        |_: &FileContext, _, _| Ok(Zeroizing::new(base.ids[0].as_bytes().to_vec())),
    );
    assert!(failure.is_err());
    drop(store);
    let (store, rotated) = base.reopen(&disk, &anchors);
    assert!(!rotated);
    assert_eq!(contents(&store), base.expected);
}

#[test]
fn cut_every_rotation_operation_keeps_only_a_complete_old_or_new_generation() {
    let base = Base::new();
    let reference = base.disk.fork();
    let marker = base.anchors.on(&reference);
    let (mut store, _) = base.old.open(reference.clone(), marker).unwrap();
    let before = reference.steps();
    assert_eq!(base.transform(&mut store).unwrap(), CommitStatus::Settled);
    let operations = reference.steps() - before;
    assert!(operations > 30);
    println!("rotation cut campaign: {operations} operations x 3 faults x 3 survival models");
    drop(store);
    for fault in [Fault::Crash, Fault::LiesAboutFailing, Fault::Full] {
        for step in 0..operations {
            let disk = base.disk.fork();
            let marker = base.anchors.on(&disk);
            let (mut store, _) = base.old.open(disk.clone(), marker.clone()).unwrap();
            disk.inject(step, fault);
            let result = base.transform(&mut store);
            assert!(disk.fired(), "unreached fault {fault:?} {step}");
            drop(store);
            for survives in [Survives::Nothing, Survives::Everything, Survives::Some(2)] {
                let restarted = disk.after_power_loss(survives);
                let marker = marker.on(&restarted);
                let (_store, rotated) = base.reopen(&restarted, &marker);
                if result == Ok(CommitStatus::Settled) {
                    assert!(rotated, "{fault:?} {step} {survives:?}");
                }
            }
        }
    }
}

#[test]
fn abandoned_future_namespace_is_removed_only_with_current_trust() {
    let base = Base::new();
    let disk = base.disk.fork();
    let anchors = base.anchors.on(&disk);
    for (dir, name) in [
        (Dir::Root, "@0000000000000002-keys.part"),
        (Dir::Objects, "@0000000000000002-deadbeef"),
        (Dir::Incoming, "@0000000000000002-deadbeef.part"),
    ] {
        disk.overwrite(dir, name, b"synthetic staging".to_vec());
    }
    let missing = ModelAnchors::new(&disk);
    let locked = LockedVault::open(disk.clone(), &missing, &base.old.keys()).unwrap();
    let vmk = locked.key_from_password(PASSWORD).unwrap();
    let (view, _) = locked.open_with(vmk, missing, &base.old.keys()).unwrap();
    assert!(!view.is_anchored());
    drop(view);
    assert!(
        disk.names(Dir::Objects)
            .iter()
            .any(|name| name.starts_with('@'))
    );
    let (store, rotated) = base.reopen(&disk, &anchors);
    assert!(!rotated);
    assert_eq!(contents(&store), base.expected);
    for dir in [Dir::Root, Dir::Objects, Dir::Incoming] {
        assert!(disk.names(dir).iter().all(|name| !name.starts_with('@')));
    }
}

#[test]
fn corrupted_stage_never_prepares_or_commits_marker() {
    let base = Base::new();
    let disk = base.disk.fork();
    let anchors = base.anchors.on(&disk);
    let before = anchors.load().unwrap();
    let (mut store, _) = base.old.open(disk.clone(), anchors.clone()).unwrap();
    disk.corrupt_rotation_stage();
    assert!(base.transform(&mut store).is_err());
    assert!(disk.rotation_corruption_fired());
    assert_eq!(anchors.load().unwrap(), before);
    drop(store);
    let (old, rotated) = base.reopen(&disk, &anchors);
    assert!(!rotated);
    assert_eq!(contents(&old), base.expected);
}

#[test]
fn prepare_refusal_keeps_old_generation_and_marker() {
    use std::sync::atomic::Ordering;
    let base = Base::new();
    let disk = base.disk.fork();
    let anchors = base.anchors.on(&disk);
    let before = anchors.load().unwrap();
    let (mut store, _) = base.old.open(disk.clone(), anchors.clone()).unwrap();
    anchors.refuse.store(true, Ordering::SeqCst);
    assert!(base.transform(&mut store).is_err());
    assert_eq!(anchors.load().unwrap(), before);
    anchors.refuse.store(false, Ordering::SeqCst);
    drop(store);
    let (old, rotated) = base.reopen(&disk, &anchors);
    assert!(!rotated);
    assert_eq!(contents(&old), base.expected);
}

#[test]
fn rotation_rejects_retained_hardware_slot_and_accepts_new_hardware_key() {
    let base = Base::new();
    let disk = base.disk.fork();
    let anchors = base.anchors.on(&disk);
    let (mut store, _) = base.old.open(disk.clone(), anchors.clone()).unwrap();
    let mut secrets = base.credentials();
    secrets.device = Some(&base.old.wrap);
    let before = anchors.load().unwrap();
    let rotate = |store: &mut Vault, secrets: &Secrets<'_>| {
        store.rotate(
            secrets,
            base.old.signing(),
            ContentSuite::Aes256Gcm,
            ChunkSize::KiB64,
            |_, meta, _| Ok(Zeroizing::new(meta.to_vec())),
        )
    };
    assert!(rotate(&mut store, &secrets).is_err());
    assert_eq!(anchors.load().unwrap(), before);
    secrets.device = Some(&base.new.wrap);
    assert_eq!(
        rotate(&mut store, &secrets).unwrap().status,
        CommitStatus::Settled
    );
    drop(store);
    let locked = LockedVault::open(disk, &anchors, &base.old.keys()).unwrap();
    assert!(locked.has_device_slot());
    assert!(locked.key_from_device(&base.old.wrap).is_err());
    let key = locked.key_from_device(&base.new.wrap).unwrap();
    let (store, _) = locked.open_with(key, anchors, &base.old.keys()).unwrap();
    assert_eq!(contents(&store), base.expected);
}

#[test]
fn rotation_remaps_thumbnail_reference_and_rejects_missing_mapping() {
    use duovault_vault_crypto::file::{ContentKind, EncryptedFile};
    use duovault_vault_store::NewFile;
    let old = Phone::new(1);
    let new = Phone::new(2);
    let disk = ModelDisk::default();
    let marker = ModelAnchors::new(&disk);
    let mut store = old.create(disk.clone(), marker.clone()).unwrap();

    let missing = FileId::new([0xab; 16]).unwrap();
    let mut original = store
        .start_import(&NewFile {
            kind: ContentKind::Original,
            suite: ContentSuite::Aes256Gcm,
            chunk: ChunkSize::KiB64,
            content_len: 9,
            metadata: b"fake name",
        })
        .unwrap();
    original.write(b"fake main").unwrap();
    let original = original.seal().unwrap();
    let original_id = original.file();
    let mut thumbnail = store
        .start_import(&NewFile {
            kind: ContentKind::Thumbnail,
            suite: ContentSuite::Aes256Gcm,
            chunk: ChunkSize::KiB64,
            content_len: 9,
            metadata: missing.as_bytes(),
        })
        .unwrap();
    thumbnail.write(b"fake tiny").unwrap();
    let thumbnail = thumbnail.seal().unwrap();
    let thumbnail_id = thumbnail.file();
    assert!(missing != original_id && missing != thumbnail_id);
    store
        .commit_imports(vec![original, thumbnail], old.signing())
        .unwrap();

    let remap = |file: &FileContext, meta: &[u8], map: &BTreeMap<FileId, FileId>| match file.kind {
        ContentKind::Original => Ok(Zeroizing::new(meta.to_vec())),
        ContentKind::Thumbnail => {
            let id = FileId::new(meta.try_into().map_err(|_| CryptoError::ContextMismatch)?)?;
            let updated = map.get(&id).ok_or(CryptoError::ContextMismatch)?;
            Ok(Zeroizing::new(updated.as_bytes().to_vec()))
        }
        ContentKind::Optimized => Err(CryptoError::ContextMismatch.into()),
    };
    let secrets = Secrets {
        password: NEW_PASSWORD,
        cost: PasswordCost::MINIMUM,
        recovery: &new.recovery,
        device: None,
    };
    let before = marker.load().unwrap();
    assert_eq!(
        store
            .rotate(
                &secrets,
                old.signing(),
                ContentSuite::XChaCha20Poly1305,
                ChunkSize::KiB64,
                remap,
            )
            .err(),
        Some(Error::Crypto(CryptoError::ContextMismatch))
    );
    assert_eq!(marker.load().unwrap(), before);
    assert_eq!(
        store.metadata(&thumbnail_id).unwrap().as_slice(),
        missing.as_bytes()
    );
    assert!(store.is_settled());
    assert_eq!(store.files().len(), 2);
    store
        .set_metadata(&thumbnail_id, original_id.as_bytes(), old.signing())
        .unwrap();
    let prior = *store.anchor();
    drop(store);

    let locked = LockedVault::open(disk.clone(), &marker, &old.keys()).unwrap();
    let old_key = locked.key_from_password(PASSWORD).unwrap();
    let unlocked = locked.key_from_password(PASSWORD).unwrap();
    let (mut store, _) = locked
        .open_with(unlocked, marker.clone(), &old.keys())
        .unwrap();
    let old_main = store
        .files()
        .iter()
        .find(|e| e.file.kind == ContentKind::Original)
        .unwrap()
        .clone();
    let old_tiny = store
        .files()
        .iter()
        .find(|e| e.file.kind == ContentKind::Thumbnail)
        .unwrap()
        .clone();
    let old_main_dek = old_key
        .unwrap_file_key(&old_main.wrapped_key, &old_main.file)
        .unwrap();
    let old_tiny_dek = old_key
        .unwrap_file_key(&old_tiny.wrapped_key, &old_tiny.file)
        .unwrap();
    assert_eq!(
        store
            .rotate(
                &secrets,
                old.signing(),
                ContentSuite::XChaCha20Poly1305,
                ChunkSize::KiB64,
                remap,
            )
            .unwrap()
            .status,
        CommitStatus::Settled
    );
    assert_eq!(store.anchor().sequence(), prior.sequence() + 1);
    let main = store
        .files()
        .iter()
        .find(|e| e.file.kind == ContentKind::Original)
        .unwrap()
        .clone();
    let tiny = store
        .files()
        .iter()
        .find(|e| e.file.kind == ContentKind::Thumbnail)
        .unwrap()
        .clone();
    assert_ne!(main.file.file, tiny.file.file);
    for entry in [&main, &tiny] {
        assert!(![original_id, thumbnail_id].contains(&entry.file.file));
        assert_eq!(entry.file.scope.epoch(), prior.scope().epoch() + 1);
    }
    assert_eq!(
        store.metadata(&tiny.file.file).unwrap().as_slice(),
        main.file.file.as_bytes()
    );
    assert_eq!(
        store.metadata(&main.file.file).unwrap().as_slice(),
        b"fake name"
    );
    assert_ne!(main.digest, old_main.digest);
    assert_ne!(tiny.digest, old_tiny.digest);
    let primary_bytes = disk.read(
        Dir::Objects,
        &format!("@0000000000000002-{}", support::hex(&main.file.file)),
    );
    let thumbnail_bytes = disk.read(
        Dir::Objects,
        &format!("@0000000000000002-{}", support::hex(&tiny.file.file)),
    );
    assert!(EncryptedFile::open(primary_bytes.as_slice(), &old_main_dek, &main.file).is_err());
    assert!(EncryptedFile::open(thumbnail_bytes.as_slice(), &old_tiny_dek, &tiny.file).is_err());
    drop(store);

    let locked = LockedVault::open(disk, &marker, &old.keys()).unwrap();
    let vmk = locked.key_from_password(NEW_PASSWORD).unwrap();
    let primary_dek = vmk.unwrap_file_key(&main.wrapped_key, &main.file).unwrap();
    let thumbnail_dek = vmk.unwrap_file_key(&tiny.wrapped_key, &tiny.file).unwrap();
    assert!(EncryptedFile::open(primary_bytes.as_slice(), &thumbnail_dek, &main.file).is_err());
    assert!(EncryptedFile::open(thumbnail_bytes.as_slice(), &primary_dek, &tiny.file).is_err());
    for (encrypted, key, context, expected) in [
        (&primary_bytes, &primary_dek, &main.file, b"fake main"),
        (&thumbnail_bytes, &thumbnail_dek, &tiny.file, b"fake tiny"),
    ] {
        let mut opened = EncryptedFile::open(encrypted.as_slice(), key, context).unwrap();
        let mut content = Zeroizing::new([0u8; 9]);
        assert_eq!(opened.read_at(0, &mut content[..]).unwrap(), 9);
        assert_eq!(&content[..], expected);
    }
}
