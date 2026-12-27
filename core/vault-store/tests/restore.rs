//! Chuyển máy và khôi phục từ sao lưu qua kho thật, kể cả khi bị ngắt (AC-26).
#![allow(clippy::unwrap_used)]
mod support;

use duovault_vault_crypto::backup::Backup;
use duovault_vault_crypto::file::ReadAt;
use duovault_vault_crypto::pairing::{PairingOffer, SourcePairing};
use duovault_vault_crypto::transfer::{OutgoingTransfer, ReceivedVault};
use duovault_vault_crypto::vault::Checklist;
use duovault_vault_crypto::{Error as CryptoError, FileId, TransferId};
use duovault_vault_store::disk::Dir;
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
            .confirm(&account)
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
    assert_eq!(LockedVault::open(disk.clone()).err(), Some(Error::NoVault));

    let (vault, receipt) = received.finish(&new.identity).unwrap();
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
    Restore::discard(&disk).unwrap();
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
    let (old, new) = (Old::new(), Phone::new(2));
    let (_, mut received) = old.send_to(&new);
    let disk = ModelDisk::default();
    let mut restore = Restore::begin(disk.clone(), received.manifest()).unwrap();
    old.feed(&mut restore, &mut received).unwrap();
    let head = Old::new().store.backup(1, NOW).unwrap();
    let other = Backup::read(&head, support::vault_id()).unwrap();
    let other = other.open_with_password(PASSWORD, 0).unwrap();
    let signers = [new.keys(), old.phone.keys()].concat();
    assert_eq!(
        restore
            .finish(other, &new.secrets(), ModelAnchors::new(&disk), &signers)
            .err(),
        Some(Error::Crypto(CryptoError::ContextMismatch))
    );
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
