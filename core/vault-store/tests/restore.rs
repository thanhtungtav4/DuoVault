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
use duovault_vault_store::{Checker, Error, LockedVault, Progress, Restore, Store};
use support::{
    Fault, ModelAnchors, ModelDisk, NOW, PASSWORD, Phone, Survives, content, contents, import,
};

type Vault = Store<ModelDisk, ModelAnchors>;

struct Old {
    phone: Phone,
    store: Vault,
}

impl Old {
    fn new() -> Self {
        let phone = Phone::new(1);
        let disk = ModelDisk::default();
        let mut store = phone
            .create(disk.clone(), ModelAnchors::new(&disk))
            .unwrap();
        let (a, b) = (content(1, 100_000), content(2, 500));
        import(&mut store, phone.signing(), &[("a", &a), ("b", &b)]).unwrap();
        Self { phone, store }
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
        let sent = source
            .read_reply(&reply, NOW)
            .unwrap()
            .send(
                &self.phone.identity,
                &self.store.source().unwrap(),
                &account,
                NOW,
            )
            .unwrap();
        let received = destination
            .receive(&sent.message, &new.identity, NOW)
            .unwrap()
            .confirm(&account, NOW)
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
    let mut restore = Restore::begin(disk.clone(), received.manifest()).unwrap();
    old.feed(&mut restore, &mut received).unwrap();
    // Chưa có tệp khóa thì chưa có két.
    assert_eq!(LockedVault::open(disk.fork()).err(), Some(Error::NoVault));

    let (vault, receipt) = received.finish(&new.identity).unwrap();
    let vault = vault.into_vault();
    let signers = [new.keys(), old.phone.keys()].concat();
    let mut store = restore
        .finish(vault, &new.secrets(), anchors.clone(), &signers)
        .unwrap();
    sent.terms
        .verify_receipt(&receipt, new.identity.public())
        .unwrap();
    assert_eq!(contents(&store), contents(&old.store));
    assert_eq!(store.anchor(), old.store.anchor());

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
        let mut checklist: Checklist = vault.checklist();
        let mut restore = Restore::begin(disk.clone(), &vault.manifest).unwrap();
        old.feed(&mut restore, &mut checklist).unwrap();
        checklist.finish().unwrap();
        let signers = [new.keys(), old.phone.keys()].concat();
        let store = restore
            .finish(vault, &new.secrets(), ModelAnchors::new(&disk), &signers)
            .unwrap();
        assert_eq!(contents(&store), contents(&old.store));
    }
}

#[test]
fn a_restore_with_a_missing_or_wrong_file_is_not_a_vault() {
    let (old, new) = (Old::new(), Phone::new(2));
    let (_, mut received) = old.send_to(&new);
    let disk = ModelDisk::default();
    let mut restore = Restore::begin(disk.clone(), received.manifest()).unwrap();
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
            .finish(vault, &new.secrets(), ModelAnchors::new(&disk), &signers)
            .err(),
        Some(Error::Crypto(CryptoError::Incomplete))
    );
    assert_eq!(LockedVault::open(disk.clone()).err(), Some(Error::NoVault));
    assert_eq!(
        new.create(disk.clone(), ModelAnchors::new(&disk)).err(),
        Some(Error::AlreadyExists)
    );
    disk.overwrite(Dir::Objects, "còn sót", vec![1]);
    Restore::discard(&disk).unwrap();
    let later = disk.after_power_loss(Survives::Nothing);
    assert_eq!(later.names(Dir::Objects), [""; 0]);
    new.create(disk.clone(), ModelAnchors::new(&disk)).unwrap();
    // Từ đây là két thật: không hàm khôi phục nào được đụng vào.
    assert_eq!(Restore::discard(&disk), Err(Error::AlreadyExists));
    assert_eq!(
        Restore::begin(disk, received.manifest()).err(),
        Some(Error::AlreadyExists)
    );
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
    let mut restore = Restore::begin(disk.clone(), &before.manifest).unwrap();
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
        let mut restore = Restore::begin(disk.clone(), &mixed.manifest).unwrap();
        old.feed(&mut restore, &mut mixed.checklist()).unwrap();
        assert_eq!(
            restore
                .finish(mixed, &new.secrets(), ModelAnchors::new(&disk), &signers)
                .err(),
            Some(Error::Crypto(CryptoError::ContextMismatch))
        );
    }
    assert_eq!(LockedVault::open(disk).err(), Some(Error::NoVault));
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
    let mut restore = Restore::begin(disk.clone(), &after.manifest).unwrap();
    old.feed(&mut restore, &mut after.checklist()).unwrap();
    assert_eq!(
        restore
            .finish(before, &new.secrets(), ModelAnchors::new(&disk), &signers)
            .err(),
        Some(Error::Crypto(CryptoError::ContextMismatch))
    );
    assert_eq!(LockedVault::open(disk).err(), Some(Error::NoVault));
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

    for (vault, reason) in [
        (key, CryptoError::Authentication),
        (metadata, CryptoError::Authentication),
        (epoch, CryptoError::ContextMismatch),
    ] {
        let disk = ModelDisk::default();
        let mut restore = Restore::begin(disk.clone(), &vault.manifest).unwrap();
        old.feed(&mut restore, &mut vault.checklist()).unwrap();
        assert_eq!(
            restore
                .finish(vault, &new.secrets(), ModelAnchors::new(&disk), &signers)
                .err(),
            Some(Error::Crypto(reason))
        );
        assert_eq!(LockedVault::open(disk).err(), Some(Error::NoVault));
    }
}

/// Người ghi thứ hai có thể ghi thêm vào tệp **sau khi** nó đã được kiểm.
#[test]
fn a_file_has_one_writer_and_none_once_it_is_checked() {
    let (old, new) = (Old::new(), Phone::new(2));
    let (_, mut received) = old.send_to(&new);
    let disk = ModelDisk::default();
    let mut restore = Restore::begin(disk.clone(), received.manifest()).unwrap();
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
        Restore::begin(disk.clone(), received.manifest()).err(),
        Some(Error::InUse)
    );
    assert_eq!(Restore::discard(&disk), Err(Error::InUse));

    // Và không nộp được cho lần khôi phục khác, dù ở thư mục khác.
    let elsewhere = ModelDisk::default();
    let mut other = Restore::begin(elsewhere, received.manifest()).unwrap();
    assert_eq!(
        other.accept(stale, &mut received),
        Err(Error::Crypto(CryptoError::ContextMismatch))
    );
    Restore::begin(disk, received.manifest()).unwrap();
}

#[test]
fn a_restore_does_not_finish_while_a_writer_is_open() {
    let (mut old, new) = (Old::new(), Phone::new(2));
    let signers = [new.keys(), old.phone.keys()].concat();
    let ids: Vec<_> = old.store.files().iter().map(|e| e.file.file).collect();
    old.store.remove(&ids[1..], old.phone.signing()).unwrap();
    let (_, mut received) = old.send_to(&new);
    let disk = ModelDisk::default();
    let mut restore = Restore::begin(disk.clone(), received.manifest()).unwrap();
    let object = restore.receive(&ids[0]).unwrap();
    // Tệp đủ byte từ lần trước được kiểm lại trong khi vẫn có người đang ghi nó.
    disk.overwrite(Dir::Objects, &support::hex(&ids[0]), old.object(&ids[0]));
    restore.recheck(&ids[0], &mut received).unwrap();
    let (vault, _) = received.finish(&new.identity).unwrap();
    let vault = vault.into_vault();
    assert_eq!(
        restore
            .finish(vault, &new.secrets(), ModelAnchors::new(&disk), &signers)
            .err(),
        Some(Error::InUse)
    );
    drop(object);
    assert_eq!(LockedVault::open(disk).err(), Some(Error::NoVault));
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
        let mut restore = Restore::begin(ready.clone(), received.manifest()).unwrap();
        old.feed(&mut restore, &mut received).unwrap();
    }
    let mut unsettled = 0;
    for fault in [Fault::Fails, Fault::LiesAboutFailing, Fault::Full] {
        for step in 0.. {
            let disk = ready.fork();
            let anchors = ModelAnchors::new(&disk);
            let (_, mut received) = old.send_to(&new);
            let mut restore = Restore::begin(disk.clone(), received.manifest()).unwrap();
            old.feed(&mut restore, &mut received).unwrap();
            let (vault, _) = received.finish(&new.identity).unwrap();
            let vault = vault.into_vault();
            disk.inject(step, fault);
            let result = restore
                .finish(vault, &new.secrets(), anchors, &signers)
                .map(|mut store| {
                    // Chưa được gửi biên nhận khi máy này mới có một bản khóa.
                    let both = disk.names(Dir::Root).contains(&"keys.copy".to_owned());
                    assert!(both || !store.is_settled(), "{fault:?} {step}");
                    let fired = disk.fired();
                    if !store.is_settled() {
                        unsettled += 1;
                        disk.heal();
                        store.retry_pending().unwrap();
                    }
                    assert!(store.is_settled());
                    let copy = disk.read(Dir::Root, "keys.copy");
                    assert_eq!(disk.read(Dir::Root, "keys"), copy);
                    fired
                });
            let fired = result.unwrap_or_else(|_| disk.fired());
            let result = result.map(drop);
            disk.heal();
            let opened = LockedVault::open(disk).map(drop);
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
    assert!(unsettled > 0);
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
        let (_, mut received) = old.send_to(&new);
        let mut restore = Restore::begin(disk.clone(), received.manifest()).unwrap();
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
        let mut restore = Restore::begin(disk.clone(), received.manifest()).unwrap();
        let first = old.feed(&mut restore, &mut received);
        let fired = disk.fired();
        disk.heal();
        if first.is_err() {
            drop(restore);
            (_, received) = old.send_to(&new);
            restore = Restore::begin(disk.clone(), received.manifest()).unwrap();
            old.feed(&mut restore, &mut received).unwrap();
        }
        let (vault, _) = received.finish(&new.identity).unwrap();
        let vault = vault.into_vault();
        let done = restore.finish(vault, &new.secrets(), anchors.clone(), &signers);
        assert!(done.unwrap().is_settled());

        let disk = disk.after_power_loss(Survives::Nothing);
        let anchors = anchors.on(&disk);
        let locked = LockedVault::open(disk).unwrap();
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
    let mut restore = Restore::begin(disk.clone(), received.manifest()).unwrap();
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
    let names = disk.names(Dir::Incoming);
    assert_eq!(names.len(), 1);
    assert!(names[0].ends_with(".sync"), "{names:?}");
    let restore = Restore::begin(disk.clone(), received.manifest()).unwrap();
    assert!(disk.names(Dir::Incoming).is_empty());
    assert_eq!(restore.progress(&file).unwrap(), Progress::Missing);
}

#[test]
fn a_restore_needs_room_only_for_what_is_missing() {
    const MIB: u64 = 1024 * 1024;
    let (old, new) = (Old::new(), Phone::new(2));
    let (_, mut received) = old.send_to(&new);
    let disk = ModelDisk::default();
    disk.overwrite(Dir::Objects, "tệp của lần khác", vec![0; 10]);
    disk.overwrite(Dir::Incoming, "tệp của lần khác", vec![0; 10]);
    disk.set_free(Some(16 * MIB));
    assert_eq!(
        Restore::begin(disk.clone(), received.manifest()).err(),
        Some(Error::StorageFull)
    );
    disk.set_free(Some(17 * MIB));
    let mut restore = Restore::begin(disk.clone(), received.manifest()).unwrap();
    assert!(disk.names(Dir::Objects).is_empty() && disk.names(Dir::Incoming).is_empty());
    old.feed(&mut restore, &mut received).unwrap();
    drop(restore);
    disk.set_free(Some(16 * MIB));
    Restore::begin(disk, received.manifest()).unwrap();
}

/// Mất điện ở từng bước, rồi làm tiếp trên đúng đĩa đó.
#[test]
fn an_interrupted_restore_resumes_to_the_same_vault() {
    let (old, new) = (Old::new(), Phone::new(2));
    let expected = contents(&old.store);
    let signers = [new.keys(), old.phone.keys()].concat();
    let run = |disk: &ModelDisk, anchors: &ModelAnchors| {
        let (_, mut received) = old.send_to(&new);
        let mut restore = Restore::begin(disk.clone(), received.manifest())?;
        old.feed(&mut restore, &mut received)?;
        let (vault, _) = received.finish(&new.identity)?;
        let vault = vault.into_vault();
        restore
            .finish(vault, &new.secrets(), anchors.clone(), &signers)
            .map(drop)
    };
    let survivals = [Survives::Nothing, Survives::Everything, Survives::Some(9)];
    std::thread::scope(|scope| {
        for survives in survivals {
            let (run, new, signers, expected) = (&run, &new, &signers, &expected);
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
                    let locked = LockedVault::open(disk).unwrap();
                    let key = locked.key_from_device(&new.wrap).unwrap();
                    let (store, _) = locked.open_with(key, anchors, signers).unwrap();
                    assert_eq!(&contents(&store), expected, "bước {step} {survives:?}");
                }
            });
        }
    });
}
