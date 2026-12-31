//! Chuyển máy và khôi phục từ sao lưu qua kho thật, kể cả khi bị ngắt (AC-26).
#![allow(clippy::unwrap_used)]
mod support;

use duovault_vault_crypto::backup::Backup;
use duovault_vault_crypto::file::ReadAt;
use duovault_vault_crypto::manifest::{Change, Manifest};
use duovault_vault_crypto::pairing::{PairingOffer, SourcePairing};
use duovault_vault_crypto::transfer::{OutgoingTransfer, ReceivedVault};
use duovault_vault_crypto::vault::Checklist;
use duovault_vault_crypto::{ContainerKind, Error as CryptoError, FileId, Scope, TransferId};
use duovault_vault_store::disk::{Dir, Disk};
use duovault_vault_store::{AnchorStore, Checker, Error, LockedVault, Progress, Restore, Store};
use support::{
    Fault, ModelAnchors, ModelDisk, NOW, PASSWORD, Phone, Survives, content, contents, import,
};

type Vault = Store<ModelDisk, ModelAnchors>;

struct Old {
    phone: Phone,
    store: Vault,
    anchors: ModelAnchors,
}

impl Old {
    fn new() -> Self {
        let phone = Phone::new(1);
        let disk = ModelDisk::default();
        let anchors = ModelAnchors::new(&disk);
        let mut store = phone.create(disk, anchors.clone()).unwrap();
        let (a, b) = (content(1, 100_000), content(2, 500));
        import(&mut store, phone.signing(), &[("a", &a), ("b", &b)]).unwrap();
        Self {
            phone,
            store,
            anchors,
        }
    }

    fn object(&self, file: &FileId) -> Vec<u8> {
        let source = self.store.encrypted_object(file).unwrap();
        let mut bytes = vec![0; usize::try_from(source.len().unwrap()).unwrap()];
        source.read_exact_at(0, &mut bytes).unwrap();
        bytes
    }

    fn send_to(&self, new: &Phone) -> (OutgoingTransfer, ReceivedVault) {
        let account = [self.phone.keys(), new.keys()].concat();
        let transfer = TransferId::new([5; 16]).unwrap();
        let offer = PairingOffer::create(&new.identity, transfer, NOW).unwrap();
        let (source, first) = SourcePairing::scan(&offer.qr(), offer.offer(), NOW).unwrap();
        let (destination, reply) = offer.respond(&first, NOW).unwrap();
        let mut source = source.read_reply(&reply, NOW).unwrap();
        assert_eq!(source.code(), destination.code());
        let shown = source.code().as_str().to_owned();
        let consent = source
            .confirm_screen(&shown, self.phone.identity.public(), NOW)
            .unwrap();
        let sent = source
            .send(
                &self.phone.identity,
                &self.store.source().unwrap(),
                &account,
                consent,
                NOW,
            )
            .unwrap();
        let mut received = destination
            .receive(&sent.message, &new.identity, NOW)
            .unwrap();
        let consent = received
            .confirm_screen(&shown, self.phone.identity.public(), NOW)
            .unwrap();
        let received = received
            .confirm(&account, consent, NOW)
            .unwrap()
            .open_package(&sent.package)
            .unwrap();
        (sent, received)
    }

    /// Nhận mọi tệp còn thiếu, theo từng đoạn 30.000 byte.
    fn feed(&self, restore: &mut Restore<ModelDisk>, to: &mut impl Checker) -> Result<(), Error> {
        let files: Vec<_> = restore.files().copied().collect();
        for file in files {
            match restore.progress(&file)? {
                Progress::Accepted => continue,
                Progress::Stored => {
                    if restore.recheck(&file, to).is_ok() {
                        continue;
                    }
                }
                Progress::Missing | Progress::Partial(_) => {}
            }
            let bytes = self.object(&file);
            for attempt in 0.. {
                let mut object = restore.receive(&file)?;
                let from = usize::try_from(object.written()).unwrap();
                for part in bytes[from..].chunks(30_000) {
                    object.write(part)?;
                }
                match restore.accept(object, to) {
                    Ok(()) => break,
                    // Đuôi hỏng sau mất điện: phần đã nhận bị bỏ, tải lại một lần.
                    Err(Error::Crypto(CryptoError::Authentication)) if attempt == 0 => {}
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(())
    }
}

#[test]
fn a_vault_moves_between_two_real_stores() {
    let (old, new) = (Old::new(), Phone::new(2));
    let (sent, mut received) = old.send_to(&new);
    let disk = ModelDisk::default();
    let anchors = ModelAnchors::new(&disk);
    let signers = [new.keys(), old.phone.keys()].concat();
    let mut restore = Restore::begin(disk.clone(), received.manifest(), &anchors).unwrap();
    old.feed(&mut restore, &mut received).unwrap();
    // Chưa có tệp khóa thì chưa có két.
    assert_eq!(
        LockedVault::open(disk.fork(), &anchors, &signers).err(),
        Some(Error::NoVault)
    );

    let (vault, receipt) = received.finish(&new.identity).unwrap();
    let mut store = restore
        .finish_paired(vault, &new.secrets(), anchors.clone(), &signers)
        .unwrap();
    sent.terms
        .verify_receipt(&receipt, new.identity.public())
        .unwrap();
    assert_eq!(contents(&store), contents(&old.store));
    assert_eq!(store.anchor(), old.store.anchor());
    assert!(store.is_anchored() && store.is_settled());

    // Máy mới ký lại danh mục; máy cũ rời tài khoản mà két vẫn mở được.
    store.adopt(new.signing()).unwrap();
    import(&mut store, new.signing(), &[("c", b"c")]).unwrap();
    drop(store);
    let (store, report) = new.open(disk, anchors).unwrap();
    assert_eq!(report, duovault_vault_store::Report::default());
    assert_eq!(store.files().len(), 3);
}

#[test]
fn a_backup_restores_with_password_or_recovery_key() {
    let old = Old::new();
    let head = old.store.backup(1, NOW).unwrap();
    let backup = Backup::read(&head, support::vault_id()).unwrap();
    for vault in [
        backup.open_with_password(PASSWORD, 0).unwrap(),
        backup
            .open_with_recovery_key(&old.phone.recovery, 0)
            .unwrap(),
    ] {
        let new = Phone::new(2);
        let disk = ModelDisk::default();
        let anchors = ModelAnchors::new(&disk);
        let mut checklist: Checklist = vault.checklist();
        let mut restore = Restore::begin(disk.clone(), &vault.manifest, &anchors).unwrap();
        old.feed(&mut restore, &mut checklist).unwrap();
        checklist.finish().unwrap();
        let signers = [new.keys(), old.phone.keys()].concat();
        let mut store = restore
            .finish(vault, &new.secrets(), anchors.clone(), &signers)
            .unwrap();
        assert_eq!(contents(&store), contents(&old.store));
        assert!(!store.is_anchored() && !store.is_settled());
        assert!(anchors.load().unwrap().is_none());
        assert_eq!(store.adopt(new.signing()), Err(Error::Unanchored));
        assert_eq!(store.backup(1, NOW).err(), Some(Error::Unanchored));
        let trusted = old.store.anchor().head_hash();
        let mut wrong = trusted;
        wrong[0] ^= 1;
        assert_eq!(
            store.trust_current(wrong),
            Err(Error::Crypto(CryptoError::ContextMismatch))
        );
        assert!(anchors.load().unwrap().is_none());
        store.trust_current(trusted).unwrap();
        assert!(store.is_settled());
        drop(store);
        let locked = LockedVault::open(disk, &anchors, &signers).unwrap();
        let key = locked.key_from_device(&new.wrap).unwrap();
        let (store, _) = locked.open_with(key, anchors, &signers).unwrap();
        assert!(store.is_settled());
        assert_eq!(contents(&store), contents(&old.store));
    }
}

#[test]
fn a_retained_marker_rejects_an_older_backup_before_touching_the_disk() {
    let mut old = Old::new();
    let saved = old.store.backup(1, NOW).unwrap();
    let backup = Backup::read(&saved, support::vault_id()).unwrap();
    let older = backup.open_with_password(PASSWORD, 0).unwrap();
    import(&mut old.store, old.phone.signing(), &[("newer", b"new")]).unwrap();

    let disk = ModelDisk::default();
    let anchors = old.anchors.on(&disk); // actual latest trusted source state
    let marker = anchors.load().unwrap();
    disk.overwrite(Dir::Incoming, "still here", vec![7; 3]);
    assert_eq!(
        Restore::begin(disk.clone(), &older.manifest, &anchors).err(),
        Some(Error::Crypto(CryptoError::RolledBack))
    );
    assert_eq!(anchors.load().unwrap(), marker);
    assert_eq!(disk.names(Dir::Root), [""; 0]);
    assert_eq!(disk.read(Dir::Incoming, "still here"), vec![7; 3]);
}

#[test]
fn a_restore_rejects_a_changed_marker_before_publication() {
    let (old, new) = (Old::new(), Phone::new(2));
    let (_, mut received) = old.send_to(&new);
    let disk = ModelDisk::default();
    let anchors = ModelAnchors::new(&disk);
    let mut restore = Restore::begin(disk.clone(), received.manifest(), &anchors).unwrap();
    old.feed(&mut restore, &mut received).unwrap();
    let (vault, _) = received.finish(&new.identity).unwrap();
    let vault = vault.into_vault();
    // Another trusted observation occurred after begin, using a real record
    // produced by the independently held source, not an invented marker.
    let observed = old.anchors.load().unwrap().unwrap();
    assert!(anchors.compare_and_swap(None, &observed).unwrap());
    let signers = [new.keys(), old.phone.keys()].concat();
    assert_eq!(
        restore
            .finish(vault, &new.secrets(), anchors.clone(), &signers)
            .err(),
        Some(Error::ReopenRequired)
    );
    assert_eq!(
        anchors.load().unwrap().as_deref(),
        Some(observed.as_slice())
    );
    assert_eq!(
        LockedVault::open(disk, &anchors, &signers).err(),
        Some(Error::NoVault)
    );
}

#[test]
fn a_restore_with_a_missing_or_wrong_file_is_not_a_vault() {
    let (old, new) = (Old::new(), Phone::new(2));
    let (_, mut received) = old.send_to(&new);
    let disk = ModelDisk::default();
    let anchors = ModelAnchors::new(&disk);
    let mut restore = Restore::begin(disk.clone(), received.manifest(), &anchors).unwrap();
    let files: Vec<_> = restore.files().copied().collect();
    let bytes = old.object(&files[0]);

    let mut object = restore.receive(&files[0]).unwrap();
    let mut wrong = bytes.clone();
    wrong[bytes.len() / 2] ^= 1;
    object.write(&wrong).unwrap();
    assert_eq!(
        object.write(b"x"),
        Err(Error::Crypto(CryptoError::LengthMismatch))
    );
    assert_eq!(
        restore.accept(object, &mut received),
        Err(Error::Crypto(CryptoError::Authentication))
    );
    // Nội dung sai thì bỏ hẳn, không nối tiếp vào nó.
    assert_eq!(restore.progress(&files[0]).unwrap(), Progress::Missing);

    let mut object = restore.receive(&files[0]).unwrap();
    object.write(&bytes[..100]).unwrap();
    assert_eq!(
        restore.accept(object, &mut received),
        Err(Error::Crypto(CryptoError::Incomplete))
    );
    assert_eq!(restore.progress(&files[0]).unwrap(), Progress::Partial(100));
    let mut object = restore.receive(&files[0]).unwrap();
    object.write(&bytes[100..]).unwrap();
    restore.accept(object, &mut received).unwrap();
    assert_eq!(restore.progress(&files[0]).unwrap(), Progress::Accepted);
    assert_eq!(
        restore.recheck(&files[0], &mut received),
        Err(Error::NotFound)
    );

    let unknown = FileId::new([0x77; 16]).unwrap();
    assert_eq!(restore.progress(&unknown), Err(Error::NotFound));
    assert_eq!(restore.receive(&unknown).err(), Some(Error::NotFound));

    // Còn thiếu tệp thứ hai: gói chuyển của phiên khác có đủ chữ ký cũng không qua.
    let head = old.store.backup(1, NOW).unwrap();
    let vault = Backup::read(&head, support::vault_id())
        .unwrap()
        .open_with_recovery_key(&old.phone.recovery, 0)
        .unwrap();
    let signers = [new.keys(), old.phone.keys()].concat();
    assert_eq!(
        restore
            .finish(vault, &new.secrets(), anchors.clone(), &signers)
            .err(),
        Some(Error::Crypto(CryptoError::Incomplete))
    );
    assert_eq!(
        LockedVault::open(disk.clone(), &anchors, &signers).err(),
        Some(Error::NoVault)
    );
    assert_eq!(
        new.create(disk.clone(), anchors.clone()).err(),
        Some(Error::AlreadyExists)
    );
    disk.overwrite(Dir::Objects, "còn sót", vec![1]);
    Restore::discard(&disk, &anchors).unwrap();
    let later = disk.after_power_loss(Survives::Nothing);
    assert_eq!(later.names(Dir::Objects), [""; 0]);
    new.create(disk.clone(), anchors.clone()).unwrap();
    // Từ đây là két thật: không hàm khôi phục nào được đụng vào.
    assert_eq!(Restore::discard(&disk, &anchors), Err(Error::AlreadyExists));
    let marker = anchors.load().unwrap();
    assert_eq!(
        Restore::begin(disk.clone(), received.manifest(), &anchors).err(),
        Some(Error::Crypto(CryptoError::RolledBack))
    );
    assert_eq!(anchors.load().unwrap(), marker);
    assert!(new.open(disk, anchors).unwrap().0.is_settled());
}

#[test]
fn a_restore_only_finishes_with_the_vault_it_started() {
    let (mut old, new) = (Old::new(), Phone::new(2));
    let signers = [new.keys(), old.phone.keys()].concat();
    let read = |old: &Old| {
        let head = old.store.backup(1, NOW).unwrap();
        let backup = Backup::read(&head, support::vault_id()).unwrap();
        backup.open_with_password(PASSWORD, 0).unwrap()
    };
    let old_backup = old.store.backup(1, NOW).unwrap();
    let before = read(&old);
    old.store
        .set_metadata(
            &before.manifest.entries()[0].file.file,
            b"x",
            old.phone.signing(),
        )
        .unwrap();
    import(&mut old.store, old.phone.signing(), &[("c", b"c")]).unwrap();
    let after = read(&old);

    let disk = ModelDisk::default();
    let anchors = ModelAnchors::new(&disk);
    let mut restore = Restore::begin(disk.clone(), &before.manifest, &anchors).unwrap();
    // Người kiểm theo danh mục khác không có quyền nói gì về lần này.
    let (files, mut done) = (
        restore.files().copied().collect::<Vec<_>>(),
        before.checklist(),
    );
    let bytes = old.object(&files[0]);
    done.verify(&files[0], &bytes.as_slice()).unwrap();
    let mut object = restore.receive(&files[0]).unwrap();
    object.write(&bytes).unwrap();
    assert_eq!(
        restore.accept(object, &mut done),
        Err(Error::Crypto(CryptoError::ContextMismatch))
    );
    assert_eq!(
        restore.progress(&files[0]).unwrap(),
        Progress::Partial(bytes.len() as u64)
    );
    old.feed(&mut restore, &mut before.checklist()).unwrap();

    drop(restore);

    // Bản đã đọc là A nhưng chuỗi byte đã ký là B, chữ ký đều thật. Kể cả khi B
    // chỉ khác mã băm của một tệp cùng độ dài.
    let mut entries = before.manifest.entries().to_vec();
    entries[0].digest.encrypted_sha256[0] ^= 1;
    let change = Change {
        scope: before.key.scope(),
        policy_version: 1,
        membership_version: 1,
        created_at: NOW,
    };
    let resigned = Manifest::sign(&old.phone.identity, None, change, entries).unwrap();
    let head = old_backup;
    for signed in [after.signed_manifest, resigned] {
        let backup = Backup::read(&head, support::vault_id()).unwrap();
        let mut mixed = backup.open_with_password(PASSWORD, 0).unwrap();
        mixed.signed_manifest = signed;
        let mut restore = Restore::begin(disk.clone(), &mixed.manifest, &anchors).unwrap();
        old.feed(&mut restore, &mut mixed.checklist()).unwrap();
        assert_eq!(
            restore
                .finish(mixed, &new.secrets(), anchors.clone(), &signers)
                .err(),
            Some(Error::Crypto(CryptoError::ContextMismatch))
        );
    }
    assert_eq!(
        LockedVault::open(disk, &anchors, &signers).err(),
        Some(Error::NoVault)
    );
}

/// Cùng tệp, cùng mã băm, chỉ khác tên ảnh: bản cũ không được thế chỗ bản đang
/// khôi phục.
#[test]
fn a_restore_refuses_an_older_catalog_of_the_same_files() {
    let (mut old, new) = (Old::new(), Phone::new(2));
    let signers = [new.keys(), old.phone.keys()].concat();
    let read = |old: &Old| {
        let head = old.store.backup(1, NOW).unwrap();
        let backup = Backup::read(&head, support::vault_id()).unwrap();
        backup.open_with_password(PASSWORD, 0).unwrap()
    };
    let before = read(&old);
    let file = before.manifest.entries()[0].file.file;
    let signing = old.phone.signing();
    old.store.set_metadata(&file, b"x", signing).unwrap();
    let after = read(&old);
    let disk = ModelDisk::default();
    let anchors = ModelAnchors::new(&disk);
    let mut restore = Restore::begin(disk.clone(), &after.manifest, &anchors).unwrap();
    old.feed(&mut restore, &mut after.checklist()).unwrap();
    assert_eq!(
        restore
            .finish(before, &new.secrets(), anchors.clone(), &signers)
            .err(),
        Some(Error::Crypto(CryptoError::ContextMismatch))
    );
    assert_eq!(
        LockedVault::open(disk, &anchors, &signers).err(),
        Some(Error::NoVault)
    );
}

/// Khóa két phải là khóa đã bọc các tệp trong danh mục, ở đúng epoch của danh mục.
#[test]
fn a_restore_refuses_a_key_that_does_not_open_the_files() {
    let (old, other, new) = (Old::new(), Old::new(), Phone::new(2));
    let signers = [new.keys(), old.phone.keys()].concat();
    let read = |old: &Old| {
        let head = old.store.backup(1, NOW).unwrap();
        let backup = Backup::read(&head, support::vault_id()).unwrap();
        backup.open_with_password(PASSWORD, 0).unwrap()
    };

    // Cặp khóa hợp lệ của một két khác cùng ID và epoch.
    let (mut key, stranger) = (read(&old), read(&other));
    key.key = stranger.key;
    key.wrapped_metadata_key = stranger.wrapped_metadata_key;

    // Khóa siêu dữ liệu bọc đúng bằng khóa két, nhưng không phải khóa đã dùng.
    let mut metadata = read(&old);
    metadata.wrapped_metadata_key = metadata.key.create_metadata_key().unwrap().1;

    // Danh mục ký thật, nhưng ở epoch sau.
    let mut epoch = read(&old);
    let change = Change {
        scope: Scope::new(ContainerKind::Vault, support::vault_id(), 2).unwrap(),
        policy_version: 1,
        membership_version: 1,
        created_at: NOW,
    };
    let entries = epoch.manifest.entries().to_vec();
    epoch.signed_manifest = Manifest::sign(&old.phone.identity, None, change, entries).unwrap();
    let scope = epoch.key.scope();
    let keys = old.phone.keys();
    epoch.manifest = Manifest::open(&epoch.signed_manifest, &scope, None, &[], |_| keys.first())
        .unwrap()
        .0;

    // A mixed-epoch catalog is now rejected even before staging ciphertext.
    let disk = ModelDisk::default();
    let anchors = ModelAnchors::new(&disk);
    assert_eq!(
        Restore::begin(disk.clone(), &epoch.manifest, &anchors).err(),
        Some(Error::Crypto(CryptoError::ContextMismatch))
    );
    assert!(disk.names(Dir::Objects).is_empty() && disk.names(Dir::Incoming).is_empty());
    assert!(anchors.load().unwrap().is_none());

    for (vault, reason) in [
        (key, CryptoError::Authentication),
        (metadata, CryptoError::Authentication),
    ] {
        let disk = ModelDisk::default();
        let anchors = ModelAnchors::new(&disk);
        let mut restore = Restore::begin(disk.clone(), &vault.manifest, &anchors).unwrap();
        old.feed(&mut restore, &mut vault.checklist()).unwrap();
        assert_eq!(
            restore
                .finish(vault, &new.secrets(), anchors.clone(), &signers)
                .err(),
            Some(Error::Crypto(reason))
        );
        assert_eq!(
            LockedVault::open(disk, &anchors, &signers).err(),
            Some(Error::NoVault)
        );
    }
}

/// Người ghi thứ hai có thể ghi thêm vào tệp **sau khi** nó đã được kiểm.
#[test]
fn a_file_has_one_writer_and_none_once_it_is_checked() {
    let (old, new) = (Old::new(), Phone::new(2));
    let (_, mut received) = old.send_to(&new);
    let disk = ModelDisk::default();
    let anchors = ModelAnchors::new(&disk);
    let mut restore = Restore::begin(disk.clone(), received.manifest(), &anchors).unwrap();
    let files: Vec<_> = restore.files().copied().collect();
    let mut object = restore.receive(&files[0]).unwrap();
    assert_eq!(restore.receive(&files[0]).err(), Some(Error::InUse));
    object.write(&old.object(&files[0])).unwrap();
    restore.accept(object, &mut received).unwrap();
    assert_eq!(restore.receive(&files[0]).err(), Some(Error::AlreadyExists));

    // Người ghi còn sống giữ cả thư mục, kể cả khi lần khôi phục đã bị bỏ.
    let mut stale = restore.receive(&files[1]).unwrap();
    stale.write(b"x").unwrap();
    drop(restore);
    assert_eq!(
        Restore::begin(disk.clone(), received.manifest(), &anchors).err(),
        Some(Error::InUse)
    );
    assert_eq!(Restore::discard(&disk, &anchors), Err(Error::InUse));

    // Và không nộp được cho lần khôi phục khác, dù ở thư mục khác.
    let elsewhere = ModelDisk::default();
    let mut other = Restore::begin(
        elsewhere.clone(),
        received.manifest(),
        &ModelAnchors::new(&elsewhere),
    )
    .unwrap();
    assert_eq!(
        other.accept(stale, &mut received),
        Err(Error::Crypto(CryptoError::ContextMismatch))
    );
    Restore::begin(disk, received.manifest(), &anchors).unwrap();
}

#[test]
fn a_restore_does_not_finish_while_a_writer_is_open() {
    let (mut old, new) = (Old::new(), Phone::new(2));
    let signers = [new.keys(), old.phone.keys()].concat();
    let ids: Vec<_> = old.store.files().iter().map(|e| e.file.file).collect();
    old.store.remove(&ids[1..], old.phone.signing()).unwrap();
    let (_, mut received) = old.send_to(&new);
    let disk = ModelDisk::default();
    let anchors = ModelAnchors::new(&disk);
    let mut restore = Restore::begin(disk.clone(), received.manifest(), &anchors).unwrap();
    let object = restore.receive(&ids[0]).unwrap();
    // Tệp đủ byte từ lần trước được kiểm lại trong khi vẫn có người đang ghi nó.
    disk.overwrite(Dir::Objects, &support::hex(&ids[0]), old.object(&ids[0]));
    restore.recheck(&ids[0], &mut received).unwrap();
    let (vault, _) = received.finish(&new.identity).unwrap();
    let vault = vault.into_vault();
    assert_eq!(
        restore
            .finish(vault, &new.secrets(), anchors.clone(), &signers)
            .err(),
        Some(Error::InUse)
    );
    drop(object);
    assert_eq!(
        LockedVault::open(disk, &anchors, &signers).err(),
        Some(Error::NoVault)
    );
}

/// Báo lỗi chắc chắn thì không được có két: máy cũ vẫn đang giữ bản chính, hai
/// két cùng ID mà rẽ nhánh thì không gộp lại được.
#[test]
fn a_restore_that_reports_failure_leaves_no_vault() {
    let (old, new) = (Old::new(), Phone::new(2));
    let signers = [new.keys(), old.phone.keys()].concat();
    let ready = ModelDisk::default();
    {
        let (_, mut received) = old.send_to(&new);
        let mut restore = Restore::begin(
            ready.clone(),
            received.manifest(),
            &ModelAnchors::new(&ready),
        )
        .unwrap();
        old.feed(&mut restore, &mut received).unwrap();
    }
    let mut unanchored = 0;
    for fault in [Fault::Fails, Fault::LiesAboutFailing, Fault::Full] {
        for step in 0.. {
            let disk = ready.fork();
            let anchors = ModelAnchors::new(&disk);
            let (_, mut received) = old.send_to(&new);
            let mut restore = Restore::begin(disk.clone(), received.manifest(), &anchors).unwrap();
            old.feed(&mut restore, &mut received).unwrap();
            let (vault, _) = received.finish(&new.identity).unwrap();
            let vault = vault.into_vault();
            disk.inject(step, fault);
            let result = restore
                .finish(vault, &new.secrets(), anchors.clone(), &signers)
                .map(|mut store| {
                    // Chưa được gửi biên nhận khi máy này mới có một bản khóa.
                    let both = disk.names(Dir::Root).contains(&"keys.copy".to_owned());
                    assert!(both || !store.is_settled(), "{fault:?} {step}");
                    let fired = disk.fired();
                    assert!(!store.is_anchored() && !store.is_settled());
                    assert_eq!(store.source().err(), Some(Error::Unanchored));
                    unanchored += 1;
                    disk.heal();
                    store.trust_current(old.store.anchor().head_hash()).unwrap();
                    assert!(store.is_settled());
                    let copy = disk.read(Dir::Root, "keys.copy");
                    assert_eq!(disk.read(Dir::Root, "keys"), copy);
                    fired
                });
            let fired = result.unwrap_or_else(|_| disk.fired());
            let result = result.map(drop);
            disk.heal();
            let opened = LockedVault::open(disk, &anchors, &signers).map(drop);
            match result {
                Ok(()) => opened.unwrap(),
                Err(Error::ReopenRequired) => {}
                Err(_) => assert_eq!(opened, Err(Error::NoVault), "{fault:?} {step}"),
            }
            if !fired {
                result.unwrap();
                assert!(step > 10);
                break;
            }
        }
    }
    assert!(unanchored > 0);
}

/// Một thao tác lỗi lúc nhận tệp, app thử lại và báo xong, rồi mất điện: không
/// được tin một tệp chỉ vì đọc lại từ bộ nhớ đệm thấy đúng.
#[test]
fn a_retry_after_a_failed_write_is_really_on_the_disk() {
    let (old, new) = (Old::new(), Phone::new(2));
    let expected = contents(&old.store);
    let signers = [new.keys(), old.phone.keys()].concat();
    // Số thao tác của một lần nhận trọn, để biết đã thử hết từng bước.
    let steps = {
        let disk = ModelDisk::default();
        let anchors = ModelAnchors::new(&disk);
        let (_, mut received) = old.send_to(&new);
        let mut restore = Restore::begin(disk.clone(), received.manifest(), &anchors).unwrap();
        old.feed(&mut restore, &mut received).unwrap();
        disk.steps()
    };
    assert!((9..40).contains(&steps));
    for (fault, step) in [Fault::Fails, Fault::Stuck]
        .into_iter()
        .flat_map(|fault| (0..40).map(move |step| (fault, step)))
    {
        let disk = ModelDisk::default();
        let anchors = ModelAnchors::new(&disk);
        disk.inject(step, fault);
        let (_, mut received) = old.send_to(&new);
        let mut restore = Restore::begin(disk.clone(), received.manifest(), &anchors).unwrap();
        let first = old.feed(&mut restore, &mut received);
        let fired = disk.fired();
        disk.heal();
        if first.is_err() {
            drop(restore);
            (_, received) = old.send_to(&new);
            restore = Restore::begin(disk.clone(), received.manifest(), &anchors).unwrap();
            old.feed(&mut restore, &mut received).unwrap();
        }
        let (vault, _) = received.finish(&new.identity).unwrap();
        let vault = vault.into_vault();
        let mut done = restore
            .finish(vault, &new.secrets(), anchors.clone(), &signers)
            .unwrap();
        assert!(!done.is_anchored());
        done.trust_current(old.store.anchor().head_hash()).unwrap();
        assert!(done.is_settled());
        drop(done);

        let disk = disk.after_power_loss(Survives::Nothing);
        let anchors = anchors.on(&disk);
        let locked = LockedVault::open(disk, &anchors, &signers).unwrap();
        let key = locked.key_from_device(&new.wrap).unwrap();
        let (store, _) = locked.open_with(key, anchors, &signers).unwrap();
        assert_eq!(contents(&store), expected, "{fault:?} bước {step}");
        assert_eq!(fired, step < steps, "{fault:?} bước {step}");
    }
}

/// The marker must be on durable directory metadata before a potentially failed
/// file fsync. Even if cleanup also fails and power is lost, the previous
/// durable .part name must not reappear.
#[test]
fn a_failed_file_sync_has_a_durable_discard_marker() {
    let (old, new) = (Old::new(), Phone::new(2));
    let (_, mut received) = old.send_to(&new);
    let disk = ModelDisk::default();
    let anchors = ModelAnchors::new(&disk);
    let mut restore = Restore::begin(disk.clone(), received.manifest(), &anchors).unwrap();
    let file = *restore.files().next().unwrap();
    let mut object = restore.receive(&file).unwrap();
    object.write(&old.object(&file)).unwrap();
    disk.sync_dir(Dir::Incoming).unwrap(); // .part was durable before accept.
    // Accept: rename to .sync, fsync directory, fsync file. Fail the
    // file fsync and all subsequent cleanup operations.
    disk.inject(2, Fault::Stuck);
    assert!(restore.accept(object, &mut received).is_err());
    assert!(disk.fired());
    drop(restore);
    let disk = disk.after_power_loss(Survives::Nothing);
    let anchors = anchors.on(&disk);
    let names = disk.names(Dir::Incoming);
    assert_eq!(names.len(), 1);
    assert!(names[0].ends_with(".sync"), "{names:?}");
    let restore = Restore::begin(disk.clone(), received.manifest(), &anchors).unwrap();
    assert!(disk.names(Dir::Incoming).is_empty());
    assert_eq!(restore.progress(&file).unwrap(), Progress::Missing);
}

#[test]
fn a_restore_needs_room_only_for_what_is_missing() {
    const MIB: u64 = 1024 * 1024;
    let (old, new) = (Old::new(), Phone::new(2));
    let (_, mut received) = old.send_to(&new);
    let disk = ModelDisk::default();
    let anchors = ModelAnchors::new(&disk);
    disk.overwrite(Dir::Objects, "tệp của lần khác", vec![0; 10]);
    disk.overwrite(Dir::Incoming, "tệp của lần khác", vec![0; 10]);
    disk.set_free(Some(16 * MIB));
    assert_eq!(
        Restore::begin(disk.clone(), received.manifest(), &anchors).err(),
        Some(Error::StorageFull)
    );
    disk.set_free(Some(17 * MIB));
    let mut restore = Restore::begin(disk.clone(), received.manifest(), &anchors).unwrap();
    assert!(disk.names(Dir::Objects).is_empty() && disk.names(Dir::Incoming).is_empty());
    old.feed(&mut restore, &mut received).unwrap();
    drop(restore);
    disk.set_free(Some(16 * MIB));
    Restore::begin(disk, received.manifest(), &anchors).unwrap();
}

/// Mất điện ở từng bước, rồi làm tiếp trên đúng đĩa đó.
#[test]
fn an_interrupted_restore_resumes_to_the_same_vault() {
    let (old, new) = (Old::new(), Phone::new(2));
    let expected = contents(&old.store);
    let signers = [new.keys(), old.phone.keys()].concat();
    let run = |disk: &ModelDisk, anchors: &ModelAnchors| {
        let (_, mut received) = old.send_to(&new);
        let mut restore = Restore::begin(disk.clone(), received.manifest(), anchors)?;
        old.feed(&mut restore, &mut received)?;
        let (vault, _) = received.finish(&new.identity)?;
        let vault = vault.into_vault();
        let mut store = restore.finish(vault, &new.secrets(), anchors.clone(), &signers)?;
        store.trust_current(old.store.anchor().head_hash())
    };
    let survivals = [Survives::Nothing, Survives::Everything, Survives::Some(9)];
    std::thread::scope(|scope| {
        for survives in survivals {
            let (run, old, new, signers, expected) = (&run, &old, &new, &signers, &expected);
            scope.spawn(move || {
                for step in 0.. {
                    let disk = ModelDisk::default();
                    let anchors = ModelAnchors::new(&disk);
                    disk.inject(step, Fault::Crash);
                    let first = run(&disk, &anchors);
                    if !disk.fired() {
                        first.unwrap();
                        assert!(step > 25);
                        break;
                    }
                    let disk = disk.after_power_loss(survives);
                    let anchors = anchors.on(&disk);
                    match run(&disk, &anchors) {
                        // Lần trước đã kịp xong, chỉ chưa kịp báo.
                        Err(Error::AlreadyExists) | Ok(()) => {}
                        Err(error) => panic!("bước {step} {survives:?}: {error}"),
                    }
                    // Báo xong rồi mới mất điện: không được mất gì.
                    let disk = disk.after_power_loss(Survives::Nothing);
                    let anchors = anchors.on(&disk);
                    let locked = LockedVault::open(disk, &anchors, signers).unwrap();
                    let key = locked.key_from_device(&new.wrap).unwrap();
                    let (mut store, _) = locked.open_with(key, anchors, signers).unwrap();
                    assert_eq!(&contents(&store), expected, "bước {step} {survives:?}");
                    if !store.is_anchored() {
                        store.trust_current(old.store.anchor().head_hash()).unwrap();
                    }
                    assert!(store.is_settled());
                }
            });
        }
    });
}

#[test]
fn check_rejects_valid_alternate_ciphertext_from_the_same_key_and_context() {
    let raw = include_bytes!("../../test-vectors/check-digest-backup.bin");
    let good = include_bytes!("../../test-vectors/check-digest-good.bin");
    let other = include_bytes!("../../test-vectors/check-digest-other.bin");
    let id = FileId::new([0x12; 16]).unwrap();
    let vault_id = duovault_vault_crypto::ContainerId::new([9; 16]).unwrap();
    let backup = Backup::read(raw, vault_id).unwrap();
    let vault = backup.open_with_password("tiếng Việt giả", 0).unwrap();
    let signers = [vault.signer.clone()];
    let phone = Phone::new(2);
    let disk = ModelDisk::default();
    let anchors = ModelAnchors::new(&disk);
    let mut restore = Restore::begin(disk.clone(), &vault.manifest, &anchors).unwrap();
    let mut checker = vault.checklist();
    let mut object = restore.receive(&id).unwrap();
    object.write(good).unwrap();
    restore.accept(object, &mut checker).unwrap();
    checker.finish().unwrap();
    let store = restore
        .finish(vault, &phone.secrets(), anchors, &signers)
        .unwrap();
    let name = support::hex(&id);
    let before = disk.bytes_read(Dir::Objects, &name);
    store.check(&id).unwrap();
    assert_eq!(
        disk.bytes_read(Dir::Objects, &name) - before,
        good.len() as u64
    );
    let pending = store.prepare_check(&id).unwrap();
    disk.spoil(Dir::Objects, &name);
    assert_eq!(pending.verify(), Err(Error::Crypto(CryptoError::Io)));
    disk.overwrite(Dir::Objects, &name, other.to_vec());
    // Prove this is valid AEAD with the same DEK/context, not a broken tag.
    let mut opened = store.open(&id).unwrap();
    opened.verify_all().unwrap();
    let mut actual = [0u8; 13];
    assert_eq!(opened.read_at(0, &mut actual).unwrap(), actual.len());
    assert_eq!(&actual, b"synthetic-alt");
    assert_eq!(
        store.check(&id),
        Err(Error::Crypto(CryptoError::Authentication))
    );
    disk.overwrite(Dir::Objects, &name, good.to_vec());
    store.check(&id).unwrap();
    disk.flip(Dir::Objects, &name, good.len() - 1);
    assert!(store.check(&id).is_err());
}

#[test]
fn check_streaming_timing_control() {
    let old = Old::new();
    let mut store = old.store;
    let data = content(7, 8 * 1024 * 1024);
    let id = import(&mut store, old.phone.signing(), &[("timing", &data)]).unwrap()[0];
    let start = std::time::Instant::now();
    for _ in 0..5 {
        store.check(&id).unwrap();
    }
    println!(
        "five checks of 8MiB synthetic plaintext: {:?}",
        start.elapsed()
    );
}
