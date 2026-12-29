//! Synthetic personal-vault rotation and trusted-state regression controls.
#![allow(clippy::unwrap_used)]
mod support;

use duovault_vault_crypto::backup::Backup;
use duovault_vault_crypto::file::{ChunkSize, ContentSuite, FileContext};
use duovault_vault_crypto::slots::PasswordCost;
use duovault_vault_crypto::{Error as CryptoError, FileId};
use duovault_vault_store::disk::Dir;
use duovault_vault_store::{
    AnchorStore, CommitStatus, Error, LockedVault, Report, Restore, Secrets, Store, TrustRecord,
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

// A signed, committed catalog describes the objects, not their continued
// physical health. A single broken object must not hold the whole vault hostage.
#[derive(Clone, Copy, Debug)]
enum Damage {
    Healthy,
    Flipped,
    Missing,
}

#[derive(Clone, Copy, Debug)]
enum ChangeKind {
    Import,
    Remove,
    Metadata,
    Password,
}

const CHANGED_PASSWORD: &str = "mật khẩu giả khác";

fn name_for(epoch: u64, id: &FileId) -> String {
    let id = support::hex(id);
    if epoch == 1 {
        id
    } else {
        format!("@{epoch:016x}-{id}")
    }
}

fn change(store: &mut Vault, phone: &Phone, good: FileId, kind: ChangeKind) -> Result<(), Error> {
    match kind {
        ChangeKind::Import => import(store, phone.signing(), &[("three", b"fake-c")]).map(drop),
        ChangeKind::Remove => store.remove(&[good], phone.signing()).map(drop),
        ChangeKind::Metadata => store
            .set_metadata(&good, b"changed", phone.signing())
            .map(drop),
        ChangeKind::Password => store.set_password(CHANGED_PASSWORD, PasswordCost::MINIMUM),
    }
}

fn damage_case(epoch: u64, damage: Damage) -> usize {
    let base = Base::new();
    let disk = base.disk.fork();
    let anchors = base.anchors.on(&disk);
    let (mut store, _) = base.old.open(disk.clone(), anchors.clone()).unwrap();
    if epoch == 2 {
        base.transform(&mut store).unwrap();
    }
    let sequence = store.anchor().sequence();
    let good = store
        .files()
        .iter()
        .find(|entry| &store.metadata(&entry.file.file).unwrap()[..] == b"two")
        .unwrap()
        .file
        .file;
    let bad = store
        .files()
        .iter()
        .find(|entry| entry.file.file != good)
        .unwrap()
        .file
        .file;
    drop(store);
    let name = name_for(epoch, &bad);
    match damage {
        Damage::Healthy => {}
        Damage::Flipped => disk.flip(Dir::Objects, &name, 90),
        Damage::Missing => disk.delete(Dir::Objects, &name),
    }
    let password = if epoch == 1 { PASSWORD } else { NEW_PASSWORD };
    let reopen = |disk: &ModelDisk, marker: &ModelAnchors, password: &str| {
        let locked = LockedVault::open(disk.clone(), marker, &base.old.keys()).unwrap();
        let key = locked.key_from_password(password).unwrap();
        locked
            .open_with(key, marker.clone(), &base.old.keys())
            .unwrap()
    };
    let mut cases = 0;
    for kind in [
        ChangeKind::Import,
        ChangeKind::Remove,
        ChangeKind::Metadata,
        ChangeKind::Password,
    ] {
        let reference = disk.fork();
        let marker = anchors.on(&reference);
        let (mut store, _) = reopen(&reference, &marker, password);
        let before = reference.steps();
        let good_name = name_for(epoch, &good);
        let before_good = reference.bytes_read(Dir::Objects, &good_name);
        let before_bad =
            (!matches!(damage, Damage::Missing)).then(|| reference.bytes_read(Dir::Objects, &name));
        change(&mut store, &base.old, good, kind).unwrap();
        assert!(store.is_settled(), "{epoch} {damage:?} {kind:?}");
        if !matches!(kind, ChangeKind::Remove) {
            assert_eq!(
                reference.bytes_read(Dir::Objects, &good_name),
                before_good,
                "ordinary commit reread healthy object"
            );
        }
        if let Some(before_bad) = before_bad {
            assert_eq!(
                reference.bytes_read(Dir::Objects, &name),
                before_bad,
                "ordinary commit reread retained object"
            );
        }
        let operations = reference.steps() - before;
        assert!(operations > 0);
        drop(store);
        for step in 0..operations {
            let attempt = disk.fork();
            let marker = anchors.on(&attempt);
            let (mut store, _) = reopen(&attempt, &marker, password);
            attempt.inject(step, Fault::Crash);
            let _ = change(&mut store, &base.old, good, kind);
            assert!(attempt.fired(), "{epoch} {damage:?} {kind:?} {step}");
            drop(store);
            for survives in [Survives::Nothing, Survives::Everything, Survives::Some(13)] {
                let after = attempt.after_power_loss(survives);
                let marker = marker.on(&after);
                let locked =
                    LockedVault::open(after, &marker, &base.old.keys()).unwrap_or_else(|e| {
                        panic!("{epoch} {damage:?} {kind:?} {step} {survives:?}: {e:?}")
                    });
                let old = locked.key_from_password(password);
                let new = locked.key_from_password(CHANGED_PASSWORD);
                let changed_password = new.is_ok();
                assert!(old.is_ok() ^ changed_password);
                assert!(!changed_password || matches!(kind, ChangeKind::Password));
                let (store, report) = locked
                    .open_with(old.or(new).unwrap(), marker.clone(), &base.old.keys())
                    .unwrap();
                assert!(
                    store.is_settled(),
                    "{epoch} {damage:?} {kind:?} {step} {survives:?}"
                );
                assert_eq!(store.anchor().scope().epoch(), epoch);
                let selected = TrustRecord::from_bytes(&marker.load().unwrap().unwrap()).unwrap();
                assert!(selected.next().is_none());
                assert_eq!(selected.current().anchor(), *store.anchor());
                let seq = store.anchor().sequence();
                assert!(seq == sequence || seq == sequence + 1);
                // Đúng độ dài mà sai nội dung thì `check` ngay dưới mới thấy.
                assert!(report.damaged.is_empty());
                assert_eq!(
                    report.missing,
                    if matches!(damage, Damage::Missing) {
                        vec![bad]
                    } else {
                        vec![]
                    }
                );
                assert_eq!(store.check(&bad).is_ok(), matches!(damage, Damage::Healthy));
                for entry in store.files() {
                    if entry.file.file != bad {
                        store.check(&entry.file.file).unwrap();
                    }
                }
                let next = seq > sequence;
                assert_eq!(
                    store.files().len(),
                    match kind {
                        ChangeKind::Import if next => 3,
                        ChangeKind::Remove if next => 1,
                        _ => 2,
                    }
                );
                if matches!(kind, ChangeKind::Metadata) {
                    assert_eq!(
                        &store.metadata(&good).unwrap()[..],
                        if next { &b"changed"[..] } else { &b"two"[..] }
                    );
                }
                cases += 1;
            }
        }
        println!(
            "ordinary campaign epoch={epoch} damage={damage:?} operation={kind:?} cuts={operations} x 3 survivals"
        );
    }
    cases
}

#[test]
fn ordinary_epoch_one_cuts_preserve_healthy_siblings() {
    let total: usize = [Damage::Healthy, Damage::Flipped, Damage::Missing]
        .into_iter()
        .map(|damage| damage_case(1, damage))
        .sum();
    println!("epoch 1: {total} reopen checks");
}

#[test]
fn ordinary_epoch_two_cuts_preserve_healthy_siblings() {
    let total: usize = [Damage::Healthy, Damage::Flipped, Damage::Missing]
        .into_iter()
        .map(|damage| damage_case(2, damage))
        .sum();
    println!("epoch 2: {total} reopen checks");
}

#[test]
fn rotation_refuses_damaged_source_but_removal_allows_retry() {
    for damage in [Damage::Flipped, Damage::Missing] {
        let base = Base::new();
        let disk = base.disk.fork();
        let marker = base.anchors.on(&disk);
        let bad = base.ids[0];
        let name = name_for(1, &bad);
        match damage {
            Damage::Flipped => disk.flip(Dir::Objects, &name, 90),
            Damage::Missing => disk.delete(Dir::Objects, &name),
            Damage::Healthy => unreachable!(),
        }
        let before = marker.load().unwrap();
        let (mut store, _) = base.old.open(disk.clone(), marker.clone()).unwrap();
        assert!(base.transform(&mut store).is_err());
        assert_eq!(marker.load().unwrap(), before);
        assert!(store.is_settled());
        assert_eq!(
            store.remove(&[bad], base.old.signing()).unwrap(),
            CommitStatus::Settled
        );
        let status = store
            .rotate(
                &base.credentials(),
                base.old.signing(),
                ContentSuite::XChaCha20Poly1305,
                ChunkSize::KiB64,
                |_, meta, _| Ok(Zeroizing::new(meta.to_vec())),
            )
            .unwrap();
        assert_eq!(status.status, CommitStatus::Settled);
        assert_eq!(store.files().len(), 1);
        store.check(&store.files()[0].file.file).unwrap();
    }
}

/// Mở két không được phụ thuộc dung lượng ảnh, kể cả khi đọc ảnh đang lỗi.
#[test]
fn opening_a_settled_vault_reads_no_object() {
    for epoch in [1, 2] {
        let base = Base::new();
        let marker = base.anchors.on(&base.disk);
        let (mut store, _) = base.old.open(base.disk.clone(), marker.clone()).unwrap();
        if epoch == 2 {
            base.transform(&mut store).unwrap();
        }
        let bad = store.files()[0].file.file;
        drop(store);
        let disk = base.disk.fork();
        disk.lock(Dir::Objects, &name_for(epoch, &bad));
        let names = disk.names(Dir::Objects);
        assert_eq!(names.len(), 2);
        let read = || -> Vec<_> {
            names
                .iter()
                .map(|name| disk.bytes_read(Dir::Objects, name))
                .collect()
        };
        let before = read();
        let locked = LockedVault::open(disk.clone(), &marker, &base.old.keys()).unwrap();
        let password = if epoch == 1 { PASSWORD } else { NEW_PASSWORD };
        let key = locked.key_from_password(password).unwrap();
        let (mut store, report) = locked
            .open_with(key, marker.clone(), &base.old.keys())
            .unwrap();
        assert!(store.is_settled());
        assert_eq!(report, Report::default());
        assert_eq!(read(), before, "epoch {epoch}");
        import(&mut store, base.old.signing(), &[("three", b"fake-c")]).unwrap();
        assert!(store.check(&bad).is_err());
        disk.unlock();
        store.check(&bad).unwrap();
        // Bộ đếm có răng.
        assert_ne!(read(), before);
    }
}

#[test]
fn failed_pending_epoch_inventory_selects_old_but_committed_epoch_never_rolls_back() {
    let base = Base::new();
    let mut found = false;
    for step in 0..100 {
        let disk = base.disk.fork();
        let marker = base.anchors.on(&disk);
        let (mut store, _) = base.old.open(disk.clone(), marker.clone()).unwrap();
        disk.inject(step, Fault::Crash);
        let _ = base.transform(&mut store);
        drop(store);
        let record = TrustRecord::from_bytes(&marker.load().unwrap().unwrap()).unwrap();
        if record.next().is_none() {
            continue;
        }
        let after = disk.after_power_loss(Survives::Everything);
        let marker = marker.on(&after);
        let next_name = after
            .names(Dir::Objects)
            .into_iter()
            .find(|n| n.starts_with('@'))
            .unwrap();
        after.flip(Dir::Objects, &next_name, 90);
        let (old, rotated) = base.reopen(&after, &marker);
        assert!(!rotated);
        assert_eq!(contents(&old), base.expected);
        found = true;
        break;
    }
    assert!(found, "must exercise actual pending epoch");

    let disk = base.disk.fork();
    let marker = base.anchors.on(&disk);
    let (mut store, _) = base.old.open(disk.clone(), marker.clone()).unwrap();
    assert_eq!(base.transform(&mut store).unwrap(), CommitStatus::Settled);
    let damaged = store.files()[0].file.file;
    drop(store);
    // Replay old, unauthorized storage left after a committed transition.
    for dir in [Dir::Root, Dir::Objects] {
        for name in base.disk.names(dir) {
            disk.overwrite(dir, &name, base.disk.read(dir, &name));
        }
    }
    disk.flip(Dir::Objects, &name_for(2, &damaged), 90);
    let locked = LockedVault::open(disk.clone(), &marker, &base.old.keys()).unwrap();
    assert!(locked.key_from_password(PASSWORD).is_err());
    let key = locked.key_from_password(NEW_PASSWORD).unwrap();
    let (mut store, report) = locked.open_with(key, marker, &base.old.keys()).unwrap();
    assert_eq!(report.damaged, []);
    assert!(store.check(&damaged).is_err());
    assert!(store.is_settled());
    assert!(disk.names(Dir::Objects).iter().all(|n| n.starts_with('@')));
    import(&mut store, base.old.signing(), &[("new", b"fake")]).unwrap();
}

#[test]
fn transient_anchor_read_does_not_poison_open_store() {
    use std::sync::atomic::Ordering;
    let base = Base::new();
    let disk = base.disk.fork();
    let marker = base.anchors.on(&disk);
    let (mut store, _) = base.old.open(disk, marker.clone()).unwrap();
    marker.refuse_read.store(true, Ordering::SeqCst);
    assert_eq!(store.retry_pending(), Err(Error::Io));
    assert!(!store.is_settled());
    assert!(store.source().is_err());
    marker.refuse_read.store(false, Ordering::SeqCst);
    store.retry_pending().unwrap();
    assert!(store.is_settled());
    import(&mut store, base.old.signing(), &[("new", b"fake")]).unwrap();
}

/// Restore a real epoch-2 backup onto a destination with durable remnants of
/// epoch 1 (old ciphertext, old ring part, and old catalog copy).
struct RestoreEpoch {
    base: Base,
    source: Vault,
    marker: ModelAnchors,
    backup: Vec<u8>,
    remnants: Vec<(Dir, String, Vec<u8>)>,
}

impl RestoreEpoch {
    fn new() -> Self {
        let base = Base::new();
        let disk = base.disk.fork();
        let marker = base.anchors.on(&disk);
        let (mut source, _) = base.old.open(disk.clone(), marker.clone()).unwrap();
        let mut remnants = vec![
            (
                Dir::Root,
                "keys.part".to_owned(),
                disk.read(Dir::Root, "keys"),
            ),
            (
                Dir::Root,
                "catalog.copy".to_owned(),
                disk.read(Dir::Root, "catalog"),
            ),
        ];
        for id in &base.ids {
            let name = name_for(1, id);
            remnants.push((Dir::Objects, name.clone(), disk.read(Dir::Objects, &name)));
        }
        assert_eq!(base.transform(&mut source).unwrap(), CommitStatus::Settled);
        let backup = source.backup(1, support::NOW).unwrap();
        Self {
            base,
            source,
            marker,
            backup,
            remnants,
        }
    }

    fn staged(
        &self,
        retained: bool,
    ) -> (
        ModelDisk,
        ModelAnchors,
        Restore<ModelDisk>,
        duovault_vault_crypto::vault::Vault,
    ) {
        let disk = ModelDisk::default();
        for (dir, name, bytes) in &self.remnants {
            disk.overwrite(*dir, name, bytes.clone());
        }
        let marker = if retained {
            self.marker.on(&disk)
        } else {
            ModelAnchors::new(&disk)
        };
        let backup = Backup::read(&self.backup, support::vault_id()).unwrap();
        let vault = backup.open_with_password(NEW_PASSWORD, 0).unwrap();
        let mut restore = Restore::begin(disk.clone(), &vault.manifest, &marker).unwrap();
        let mut checklist = vault.checklist();
        for entry in self.source.files() {
            use duovault_vault_crypto::file::ReadAt;
            let id = entry.file.file;
            let source = self.source.encrypted_object(&id).unwrap();
            let mut bytes = vec![0; source.len().unwrap() as usize];
            source.read_exact_at(0, &mut bytes).unwrap();
            let mut object = restore.receive(&id).unwrap();
            object.write(&bytes).unwrap();
            restore.accept(object, &mut checklist).unwrap();
        }
        checklist.finish().unwrap();
        (disk, marker, restore, vault)
    }

    fn assert_remnants(&self, disk: &ModelDisk, present: bool) {
        for (dir, name, bytes) in &self.remnants {
            assert_eq!(disk.names(*dir).contains(name), present, "{name}");
            if present {
                assert_eq!(&disk.read(*dir, name), bytes);
            }
        }
    }

    fn finish(
        &self,
        restore: Restore<ModelDisk>,
        vault: duovault_vault_crypto::vault::Vault,
        marker: ModelAnchors,
    ) -> Result<Vault, Error> {
        restore.finish(
            vault,
            &self.base.credentials(),
            marker,
            &self.base.old.keys(),
        )
    }
}

#[test]
fn restore_epoch_two_cleans_old_generation_only_with_retained_marker() {
    let case = RestoreEpoch::new();
    for retained in [true, false] {
        let (disk, marker, restore, vault) = case.staged(retained);
        case.assert_remnants(&disk, true);
        let store = case.finish(restore, vault, marker.clone()).unwrap();
        assert_eq!(store.anchor().scope().epoch(), 2);
        assert_eq!(contents(&store), case.base.expected);
        assert_eq!(store.is_settled(), retained);
        assert_eq!(store.is_anchored(), retained);
        case.assert_remnants(&disk, !retained);
        if !retained {
            assert!(marker.load().unwrap().is_none());
        }
    }
}

#[test]
fn restore_epoch_two_restarts_after_every_cleanup_fault() {
    let case = RestoreEpoch::new();
    let (disk, marker, restore, vault) = case.staged(true);
    let before = disk.steps();
    let store = case.finish(restore, vault, marker).unwrap();
    assert!(store.is_settled());
    case.assert_remnants(&disk, false);
    let operations = disk.steps() - before;
    // clear_generation removes each known old file then fsyncs all three
    // directories. These final operations are AFTER publication of the marker.
    let cleanup_operations = case.remnants.len() as u64 + 3;
    let first = operations.checked_sub(cleanup_operations).unwrap();
    drop(store);
    for fault in [
        Fault::Crash,
        Fault::Fails,
        Fault::LiesAboutFailing,
        Fault::Stuck,
    ] {
        for step in first..operations {
            let (disk, marker, restore, vault) = case.staged(true);
            disk.inject(step, fault);
            let result = case.finish(restore, vault, marker.clone());
            assert!(disk.fired(), "unreached cleanup step {step}");
            assert_eq!(
                result.err(),
                Some(Error::ReopenRequired),
                "{fault:?} {step}"
            );
            let record = TrustRecord::from_bytes(&marker.load().unwrap().unwrap()).unwrap();
            assert!(record.next().is_none());
            assert_eq!(record.current().anchor().scope().epoch(), 2);
            for survives in [Survives::Nothing, Survives::Everything, Survives::Some(2)] {
                let restarted = disk.after_power_loss(survives);
                let marker = marker.on(&restarted);
                let (store, rotated) = case.base.reopen(&restarted, &marker);
                assert!(rotated);
                assert_eq!(contents(&store), case.base.expected);
                case.assert_remnants(&restarted, false);
            }
        }
    }
    println!("restore cleanup: {cleanup_operations} steps x 4 faults x 3 survival models");
}

#[test]
fn restore_epoch_two_refuses_cleanup_when_final_marker_cannot_be_rechecked() {
    use std::sync::atomic::{AtomicBool, Ordering};
    struct FailFinalRead {
        real: ModelAnchors,
        final_written: AtomicBool,
    }
    impl AnchorStore for FailFinalRead {
        fn load(&self) -> Result<Option<Vec<u8>>, Error> {
            if self.final_written.load(Ordering::SeqCst) {
                Err(Error::Io)
            } else {
                self.real.load()
            }
        }
        fn compare_and_swap(
            &self,
            expected: Option<&[u8]>,
            replacement: &[u8],
        ) -> Result<bool, Error> {
            let applied = self.real.compare_and_swap(expected, replacement)?;
            if applied
                && TrustRecord::from_bytes(replacement)
                    .unwrap()
                    .next()
                    .is_none()
            {
                self.final_written.store(true, Ordering::SeqCst);
            }
            Ok(applied)
        }
    }

    let case = RestoreEpoch::new();
    let (disk, marker, restore, vault) = case.staged(true);
    let blocked = FailFinalRead {
        real: marker.clone(),
        final_written: AtomicBool::new(false),
    };
    let result = restore.finish(
        vault,
        &case.base.credentials(),
        blocked,
        &case.base.old.keys(),
    );
    assert_eq!(result.err(), Some(Error::ReopenRequired));
    case.assert_remnants(&disk, true);
    let record = TrustRecord::from_bytes(&marker.load().unwrap().unwrap()).unwrap();
    assert!(record.next().is_none());
    assert_eq!(record.current().anchor().scope().epoch(), 2);
    // Keychain readable again; exact durable marker permits cleanup only now.
    let (store, rotated) = case.base.reopen(&disk, &marker);
    assert!(rotated);
    assert_eq!(contents(&store), case.base.expected);
    case.assert_remnants(&disk, false);
}
