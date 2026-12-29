//! Nhập, xem, xóa, sửa hỏng, quay lui và hết chỗ.
#![allow(clippy::unwrap_used)]
mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use duovault_vault_crypto::file::EncryptedFile;
use duovault_vault_crypto::slots::{DeviceWrapKey, PasswordCost, RecoveryKey};
use duovault_vault_crypto::{DeviceId, Error as CryptoError, FileId};
use duovault_vault_store::disk::Dir;
use duovault_vault_store::{
    AnchorStore, CommitStatus, Error, LockedVault, Report, Store, TrustRecord,
};
use support::{
    Fault, ModelAnchors, ModelDisk, PASSWORD, Phone, Survives, content, contents, hex, import,
    new_file, seal,
};

type Vault = Store<ModelDisk, ModelAnchors>;

fn vault() -> (Phone, ModelDisk, ModelAnchors, Vault, Vec<FileId>) {
    let phone = Phone::new(1);
    let disk = ModelDisk::default();
    let anchors = ModelAnchors::new(&disk);
    let mut store = phone.create(disk.clone(), anchors.clone()).unwrap();
    let files = [("một", &content(1, 100_000)[..]), ("hai", b"xin chao")];
    let ids = import(&mut store, phone.signing(), &files).unwrap();
    (phone, disk, anchors, store, ids)
}

#[test]
fn files_come_back_after_reopening_by_every_way_in() {
    let (phone, disk, anchors, store, _) = vault();
    let expected = contents(&store);
    assert_eq!(expected["một"], content(1, 100_000));
    assert_eq!(expected["hai"], b"xin chao");
    drop(store);
    let open = |key: &dyn Fn(&LockedVault<ModelDisk>) -> _| {
        let locked = LockedVault::open(disk.clone(), &anchors, &phone.keys()).unwrap();
        assert_eq!(locked.vault(), support::vault_id());
        let key = key(&locked)?;
        let (store, report) = locked.open_with(key, anchors.clone(), &phone.keys())?;
        assert_eq!(report, Report::default());
        Ok::<_, Error>(contents(&store))
    };
    assert_eq!(open(&|v| v.key_from_password(PASSWORD)).unwrap(), expected);
    assert_eq!(
        open(&|v| v.key_from_recovery(&phone.recovery)).unwrap(),
        expected
    );
    assert_eq!(open(&|v| v.key_from_device(&phone.wrap)).unwrap(), expected);
    let wrong = Err(Error::Crypto(CryptoError::Authentication));
    assert_eq!(open(&|v| v.key_from_password("sai")), wrong);
    let other = RecoveryKey::generate().unwrap();
    assert_eq!(open(&|v| v.key_from_recovery(&other)), wrong);
    // AC-25: sinh trắc học đổi thì khóa phần cứng đổi, khe cũ không mở được nữa.
    let changed = DeviceWrapKey::generate(DeviceId::new([1; 16]).unwrap()).unwrap();
    assert_eq!(open(&|v| v.key_from_device(&changed)), wrong);
}

#[test]
fn nothing_readable_ever_reaches_the_disk() {
    let (phone, disk, _, mut store, ids) = vault();
    let secret = b"noi dung bi mat khong lap lai 0123456789";
    let name = "tên tệp riêng tư.jpg";
    import(&mut store, phone.signing(), &[(name, secret)]).unwrap();
    store
        .set_metadata(&ids[0], "tên mới riêng tư".as_bytes(), phone.signing())
        .unwrap();
    let mut dropped = store.start_import(&new_file(100_000, b"x")).unwrap();
    dropped.write(&content(7, 90_000)).unwrap();
    drop(dropped);
    for needle in [
        &secret[..16],
        &name.as_bytes()[..12],
        &"tên mới riêng tư".as_bytes()[..12],
        &content(1, 5_032)[5_000..],
        &content(7, 5_032)[5_000..],
        &phone.wrap.expose_for_hardware()[..16],
        &PASSWORD.as_bytes()[..10],
    ] {
        assert!(!disk.ever_wrote(needle));
    }
    // Bài kiểm này có răng: bản mã thì tìm thấy.
    let object = disk.read(Dir::Objects, &hex(&ids[0]));
    assert!(disk.ever_wrote(&object[200..232]));
}

#[test]
fn a_file_enters_the_vault_only_on_commit() {
    let (phone, disk, _, mut store, _) = vault();
    let before = store.files().len();
    let sealed = seal(&store, "ba", b"ba").unwrap();
    assert_eq!(store.files().len(), before);
    drop(sealed);
    assert_eq!(disk.names(Dir::Incoming), [""; 0]);

    let mut import = store.start_import(&new_file(10, b"x")).unwrap();
    import.write(b"12345").unwrap();
    assert_eq!(import.progress(), (5, 10));
    assert!(matches!(
        import.seal().err(),
        Some(Error::Crypto(CryptoError::LengthMismatch))
    ));
    let mut import = store.start_import(&new_file(4, b"x")).unwrap();
    assert_eq!(
        import.write(b"12345"),
        Err(Error::Crypto(CryptoError::LengthMismatch))
    );
    drop(import);
    assert_eq!(disk.names(Dir::Incoming), [""; 0]);
    store.commit_imports(Vec::new(), phone.signing()).unwrap();
    assert_eq!(store.files().len(), before);
}

/// Đĩa trả lại byte khác thứ đã ghi: phải biết trước khi báo đã nhập.
#[test]
fn a_write_the_disk_corrupted_is_never_reported_as_imported() {
    let (_, disk, _, store, _) = vault();
    let mut import = store.start_import(&new_file(200_000, b"x")).unwrap();
    import.write(&content(1, 200_000)).unwrap();
    let name = disk.names(Dir::Incoming)[0].clone();
    // Ba khúc đầu đã xuống đĩa. Sửa khúc hai: chỉ đọc lại trọn tệp mới thấy.
    disk.flip(Dir::Incoming, &name, 100_000);
    assert_eq!(
        import.seal().err(),
        Some(Error::Crypto(CryptoError::Authentication))
    );
}

#[test]
fn removal_deletes_the_object_and_unknown_ids_change_nothing() {
    let (phone, disk, anchors, mut store, ids) = vault();
    let unknown = FileId::new([0x77; 16]).unwrap();
    assert_eq!(
        store.remove(&[ids[0], unknown], phone.signing()),
        Err(Error::NotFound)
    );
    assert_eq!(store.files().len(), 2);
    assert_eq!(
        store.remove(&[ids[0], ids[0]], phone.signing()).unwrap(),
        CommitStatus::Settled
    );
    assert_eq!(disk.names(Dir::Objects), [hex(&ids[1])]);
    assert_eq!(store.open(&ids[0]).err(), Some(Error::NotFound));
    assert_eq!(store.metadata(&ids[0]).err(), Some(Error::NotFound));
    assert_eq!(store.encrypted_object(&ids[0]).err(), Some(Error::NotFound));
    assert_eq!(
        store.set_metadata(&ids[0], b"x", phone.signing()),
        Err(Error::NotFound)
    );
    drop(store);
    let (store, report) = phone.open(disk, anchors).unwrap();
    assert_eq!(report, Report::default());
    assert_eq!(contents(&store).len(), 1);
}

#[test]
fn damaged_objects_are_named_and_never_shown() {
    let (phone, disk, anchors, store, ids) = vault();
    drop(store);
    let (big, small) = (hex(&ids[0]), hex(&ids[1]));
    let whole = disk.read(Dir::Objects, &big);

    // Đúng độ dài, sai một bit ở khúc sau: mở được, tới đúng khúc đó thì dừng.
    disk.flip(Dir::Objects, &big, 80_000);
    let (store, report) = phone.open(disk.clone(), anchors.clone()).unwrap();
    assert_eq!(report.damaged, [ids[0]]);
    assert!(report.missing.is_empty() && report.unavailable.is_empty());
    assert!(store.is_settled());
    let broken = Error::Crypto(CryptoError::Authentication);
    assert_eq!(store.check(&ids[0]), Err(broken));
    let mut file = store.open(&ids[0]).unwrap();
    let mut out = vec![0; 100_000];
    assert_eq!(file.read_at(0, &mut out), Err(CryptoError::Authentication));
    assert!(out.iter().all(|byte| *byte == 0));
    store.check(&ids[1]).unwrap();
    drop((file, store));

    disk.overwrite(Dir::Objects, &big, whole[..whole.len() - 1].to_vec());
    disk.delete(Dir::Objects, &small);
    let (store, report) = phone.open(disk.clone(), anchors.clone()).unwrap();
    assert_eq!(
        (&report.damaged[..], &report.missing[..]),
        (&ids[..1], &ids[1..])
    );
    assert_eq!(store.open(&ids[0]).err(), Some(Error::Damaged));
    assert_eq!(store.open(&ids[1]).err(), Some(Error::Damaged));
    // Mục vẫn còn trong danh mục: chưa ai quyết định bỏ chúng.
    assert_eq!(store.files().len(), 2);
    drop(store);

    // Tráo hai tệp cho nhau.
    disk.overwrite(Dir::Objects, &big, whole.clone());
    disk.overwrite(Dir::Objects, &small, whole);
    let (store, report) = phone.open(disk, anchors).unwrap();
    assert_eq!(report.damaged, [ids[1]]);
    assert_eq!(store.open(&ids[1]).err(), Some(Error::Damaged));
}

/// Chép lại cả thư mục két của hôm qua: có chữ ký thật nhưng cũ hơn mốc. Không
/// được mở như bản mới, và nhất là không được dọn tệp nào.
#[test]
fn an_old_copy_of_the_folder_is_refused() {
    let (phone, disk, anchors, mut store, _) = vault();
    let old = disk.fork();
    import(&mut store, phone.signing(), &[("ba", b"ba")]).unwrap();
    drop(store);
    let objects = old.names(Dir::Objects);
    assert_eq!(
        phone.open(old.clone(), anchors.on(&old)).err(),
        Some(Error::Crypto(CryptoError::RolledBack))
    );
    // Danh mục cũ, tệp mới: tệp thứ ba là "tệp lạ" với danh mục cũ.
    for name in ["catalog", "catalog.copy"] {
        disk.overwrite(Dir::Root, name, old.read(Dir::Root, name));
    }
    assert!(phone.open(disk.clone(), anchors).is_err());
    assert_eq!(disk.names(Dir::Objects).len(), objects.len() + 1);
}

/// Mất mốc thì không biết danh mục có phải bản mới nhất: xem được, không ghi được,
/// không dọn gì, tới khi người dùng xác nhận.
#[test]
fn without_an_anchor_the_vault_is_read_only() {
    for lost in [None, Some(vec![1, 2, 3])] {
        let (phone, disk, anchors, mut store, ids) = vault();
        let old = disk.fork();
        import(&mut store, phone.signing(), &[("ba", b"ba")]).unwrap();
        let trusted_hash = store.anchor().head_hash();
        drop(store);
        let newest = disk.fork();
        for name in ["catalog", "catalog.copy"] {
            disk.overwrite(Dir::Root, name, old.read(Dir::Root, name));
        }
        *anchors.saved.lock().unwrap() = lost;
        let (mut store, report) = phone.open(disk.clone(), anchors.clone()).unwrap();
        assert!(!store.is_anchored());
        assert_eq!(report.removed_orphans, 0);
        assert_eq!(disk.names(Dir::Objects).len(), 3);
        assert_eq!(contents(&store).len(), 2);
        let refused = Err(Error::Unanchored);
        assert_eq!(store.remove(&ids, phone.signing()), refused);
        assert_eq!(store.set_metadata(&ids[0], b"x", phone.signing()), refused);
        assert_eq!(
            store.set_password("mới", PasswordCost::MINIMUM),
            Err(Error::Unanchored)
        );
        assert_eq!(store.adopt(phone.signing()), refused);
        assert_eq!(
            store.start_import(&new_file(1, b"x")).err(),
            Some(Error::Unanchored)
        );
        assert_eq!(store.source().err(), Some(Error::Unanchored));
        assert_eq!(store.backup(1, 0).err(), Some(Error::Unanchored));
        let marker_before = anchors.saved.lock().unwrap().clone();
        assert_eq!(
            store.trust_current(trusted_hash),
            Err(Error::Crypto(CryptoError::ContextMismatch))
        );
        assert_eq!(*anchors.saved.lock().unwrap(), marker_before);
        assert!(!store.is_anchored());
        drop(store);

        // Only the separately retained authenticated latest head may be trusted.
        for name in ["catalog", "catalog.copy"] {
            disk.overwrite(Dir::Root, name, newest.read(Dir::Root, name));
        }
        let (mut store, _) = phone.open(disk.clone(), anchors.clone()).unwrap();
        assert!(!store.is_anchored());
        store.trust_current(trusted_hash).unwrap();
        import(&mut store, phone.signing(), &[("bốn", b"4")]).unwrap();
        drop(store);
        let (store, _) = phone.open(disk, anchors).unwrap();
        assert!(store.is_anchored());
    }
}

/// Hỏng một vùng đĩa: bản kia thay thế, và lần mở sau lại có đủ hai bản.
#[test]
fn either_copy_of_the_catalog_and_the_keys_is_enough() {
    for name in ["catalog", "catalog.copy", "keys", "keys.copy"] {
        for damage in 0..4 {
            let (phone, disk, anchors, store, _) = vault();
            let expected = contents(&store);
            drop(store);
            let good = disk.read(Dir::Root, name);
            match damage {
                0 => disk.delete(Dir::Root, name),
                1 => disk.flip(Dir::Root, name, good.len() / 2),
                2 => disk.overwrite(Dir::Root, name, good[..good.len() / 2].to_vec()),
                _ => disk.overwrite(Dir::Root, name, vec![0; 4_000]),
            }
            let (store, report) = phone.open(disk.clone(), anchors.clone()).unwrap();
            assert!(report.repaired, "{name} {damage}");
            assert_eq!(contents(&store), expected);
            drop(store);
            assert_eq!(disk.read(Dir::Root, name), good, "{name} {damage}");
            let (_, report) = phone.open(disk, anchors).unwrap();
            assert_eq!(report, Report::default());
        }
    }
}

#[test]
fn losing_both_copies_is_reported_not_replaced() {
    for (main, copy) in [("catalog", "catalog.copy"), ("keys", "keys.copy")] {
        let (phone, disk, anchors, store, _) = vault();
        drop(store);
        disk.flip(Dir::Root, main, 100);
        disk.flip(Dir::Root, copy, 100);
        assert!(phone.open(disk.clone(), anchors.clone()).is_err());
        assert_eq!(
            phone.create(disk.clone(), anchors.clone()).err(),
            Some(Error::AlreadyExists)
        );
        if main == "catalog" {
            disk.delete(Dir::Root, main);
            disk.delete(Dir::Root, copy);
            assert_eq!(
                phone.open(disk.clone(), anchors.clone()).err(),
                Some(Error::Damaged)
            );
        } else {
            // Mất hẳn tệp khóa nhưng còn ảnh: không tạo két mới đè lên.
            disk.delete(Dir::Root, main);
            disk.delete(Dir::Root, copy);
            assert_eq!(
                phone.open(disk.clone(), anchors.clone()).err(),
                Some(Error::NoVault)
            );
            assert_eq!(
                phone.create(disk.clone(), anchors).err(),
                Some(Error::AlreadyExists)
            );
        }
        assert_eq!(disk.names(Dir::Objects).len(), 2);
    }
}

// Test only: fail exactly the final CAS, after prepare and durable candidate
// publication. A refusal of prepare must keep the old generation unchanged.
#[derive(Clone)]
struct FinalCasAnchors {
    inner: ModelAnchors,
    mode: Arc<AtomicU8>,
}

impl AnchorStore for FinalCasAnchors {
    fn load(&self) -> Result<Option<Vec<u8>>, Error> {
        self.inner.load()
    }

    fn compare_and_swap(&self, expected: Option<&[u8]>, replacement: &[u8]) -> Result<bool, Error> {
        let finalizing = expected
            .and_then(|bytes| TrustRecord::from_bytes(bytes).ok())
            .is_some_and(|record| record.next().is_some())
            && TrustRecord::from_bytes(replacement)?.next().is_none();
        if finalizing {
            match self.mode.load(Ordering::SeqCst) {
                1 => return Err(Error::Io), // known refusal, pending is intact
                2 => {
                    // write succeeded but the response was lost
                    let wrote = self.inner.compare_and_swap(expected, replacement)?;
                    assert!(wrote);
                    return Err(Error::Io);
                }
                _ => {}
            }
        }
        self.inner.compare_and_swap(expected, replacement)
    }
}

type FinalCasVault = Store<ModelDisk, FinalCasAnchors>;

fn vault_with_final_cas_fault() -> (
    Phone,
    ModelDisk,
    FinalCasAnchors,
    FinalCasVault,
    Vec<FileId>,
) {
    let phone = Phone::new(1);
    let disk = ModelDisk::default();
    let anchors = FinalCasAnchors {
        inner: ModelAnchors::new(&disk),
        mode: Arc::default(),
    };
    let mut store = phone.create(disk.clone(), anchors.clone()).unwrap();
    let ids = import(&mut store, phone.signing(), &[("một", b"a"), ("hai", b"b")]).unwrap();
    (phone, disk, anchors, store, ids)
}

#[test]
fn prepare_refusal_never_changes_the_catalog_or_marker() {
    let (phone, disk, anchors, mut store, ids) = vault();
    let before = contents(&store);
    let marker = anchors.saved.lock().unwrap().clone();
    let files = disk.names(Dir::Objects);
    anchors.refuse.store(true, Ordering::SeqCst);
    assert_eq!(store.remove(&ids[..1], phone.signing()), Err(Error::Io));
    assert_eq!(
        store.set_metadata(&ids[0], b"new", phone.signing()),
        Err(Error::Io)
    );
    assert_eq!(store.adopt(phone.signing()), Err(Error::Io));
    assert_eq!(contents(&store), before);
    assert_eq!(disk.names(Dir::Objects), files);
    assert_eq!(*anchors.saved.lock().unwrap(), marker);
    assert!(store.is_settled());
}

#[test]
fn final_cas_lost_response_is_resolved_by_reloading_the_exact_record() {
    let (phone, _, anchors, mut store, ids) = vault_with_final_cas_fault();
    anchors.mode.store(2, Ordering::SeqCst);
    assert_eq!(
        store
            .set_metadata(&ids[0], b"new", phone.signing())
            .unwrap(),
        CommitStatus::Settled
    );
    assert!(store.is_settled());
    let bytes = anchors.load().unwrap().unwrap();
    let record = TrustRecord::from_bytes(&bytes).unwrap();
    assert!(record.next().is_none());
    assert_eq!(record.current().anchor(), *store.anchor());
}

/// Keychain không ghi được một lúc: thay đổi đầu vẫn tính, thay đổi sau phải chờ,
/// vì cách mốc hai bước thì lần mở sau không nối được chuỗi nữa.
#[test]
fn the_anchor_catches_up_before_the_next_change() {
    let (phone, disk, anchors, mut store, _) = vault_with_final_cas_fault();
    anchors.mode.store(1, Ordering::SeqCst);
    import(&mut store, phone.signing(), &[("ba", b"ba")]).unwrap();
    assert!(!store.is_settled());
    assert_eq!(store.source().err(), Some(Error::ReopenRequired));
    assert_eq!(store.backup(1, 0).err(), Some(Error::ReopenRequired));
    assert_eq!(seal(&store, "bốn", b"4").err(), Some(Error::ReopenRequired));
    assert_eq!(store.adopt(phone.signing()), Err(Error::Io));
    let copy = disk.after_power_loss(Survives::Nothing);
    let (reopened, _) = phone.open(copy.clone(), anchors.inner.on(&copy)).unwrap();
    assert_eq!(contents(&reopened).len(), 3);

    anchors.mode.store(0, Ordering::SeqCst);
    store.retry_pending().unwrap();
    import(&mut store, phone.signing(), &[("bốn", b"4")]).unwrap();
    drop(store);
    let (store, report) = phone.open(disk, anchors).unwrap();
    assert_eq!(report, Report::default());
    assert_eq!(store.files().len(), 4);
}

// A caller must be told a committed change is not yet settled; an Ok(())
// hides precisely the status that the app needs before considering it final.
#[test]
fn removal_reports_unsettled_when_anchor_save_fails() {
    let (phone, _, anchors, mut store, ids) = vault_with_final_cas_fault();
    anchors.mode.store(1, Ordering::SeqCst);
    let status = store.remove(&ids[..1], phone.signing()).unwrap();
    assert_eq!(status, CommitStatus::Unsettled);
    assert_eq!(store.files().len(), 1);
    assert!(!store.is_settled());
    anchors.mode.store(0, Ordering::SeqCst);
    store.retry_pending().unwrap();
    assert!(store.is_settled());
}
#[test]
fn metadata_reports_unsettled_when_anchor_save_fails() {
    let (phone, _, anchors, mut store, ids) = vault_with_final_cas_fault();
    anchors.mode.store(1, Ordering::SeqCst);
    let status = store
        .set_metadata(&ids[0], b"synthetic metadata", phone.signing())
        .unwrap();
    assert_eq!(status, CommitStatus::Unsettled);
    assert_eq!(
        store.metadata(&ids[0]).unwrap().as_slice(),
        b"synthetic metadata"
    );
    assert!(!store.is_settled());
    anchors.mode.store(0, Ordering::SeqCst);
    store.retry_pending().unwrap();
    assert!(store.is_settled());
}
#[test]
fn adoption_reports_unsettled_when_anchor_save_fails() {
    let (phone, _, anchors, mut store, _) = vault_with_final_cas_fault();
    let before = *store.anchor();
    anchors.mode.store(1, Ordering::SeqCst);
    let status = store.adopt(phone.signing()).unwrap();
    assert_eq!(status, CommitStatus::Unsettled);
    assert_ne!(*store.anchor(), before);
    assert!(!store.is_settled());
    anchors.mode.store(0, Ordering::SeqCst);
    store.retry_pending().unwrap();
    assert!(store.is_settled());
}

/// Lần ghi hỏng ở giữa phải đưa bản sao về như bản chính, nếu không thay đổi đã
/// báo hỏng sẽ sống lại khi bản chính hỏng. Đĩa hỏng hẳn thì chưa làm được ngay,
/// nên việc kế tiếp phải làm.
#[test]
fn a_failed_change_leaves_no_trace_in_the_copies() {
    type Work = fn(&Phone, &mut Vault) -> Result<(), Error>;
    let adopt: Work = |phone, store| store.adopt(phone.signing()).map(|_| ());
    let password: Work = |_, store| store.set_password("mới", PasswordCost::MINIMUM);
    for (name, copy, fails, then) in [
        ("catalog", "catalog.copy", adopt, password),
        ("keys", "keys.copy", password, adopt),
    ] {
        let (phone, base, base_anchors, store, _) = vault();
        drop(store);
        let mut refused = 0;
        let mut ambiguous = 0;
        for (fault, step) in [Fault::Fails, Fault::Stuck]
            .into_iter()
            .flat_map(|fault| (0..40).map(move |step| (fault, step)))
        {
            let disk = base.fork();
            let (mut store, _) = phone.open(disk.clone(), base_anchors.on(&disk)).unwrap();
            disk.inject(step, fault);
            let result = fails(&phone, &mut store);
            if !disk.fired() {
                assert!(step > 8);
                continue;
            }
            disk.heal();
            if result == Err(Error::ReopenRequired) {
                ambiguous += 1;
                assert_eq!(then(&phone, &mut store), Err(Error::ReopenRequired));
                assert_eq!(store.source().err(), Some(Error::ReopenRequired));
            } else if result.is_err() {
                let same =
                    |disk: &ModelDisk| disk.read(Dir::Root, name) == disk.read(Dir::Root, copy);
                refused += 1;
                // With prepare-first CAS, a definite rejection leaves both
                // original copies equal even if subsequent disk work is stuck.
                assert!(same(&disk), "{name} {step}");
                then(&phone, &mut store).unwrap();
                assert!(same(&disk), "{name} {step}");
            }
        }
        assert!(refused > 0 && ambiguous > 0, "{name}");
    }
}

#[test]
fn only_an_account_device_may_sign() {
    let (phone, disk, anchors, mut store, _) = vault();
    let stranger = Phone::new(3);
    let refused = Error::Crypto(CryptoError::UnauthorizedSigner);
    assert_eq!(store.adopt(stranger.signing()), Err(refused));
    let sealed = seal(&store, "ba", b"ba").unwrap();
    assert_eq!(
        store.commit_imports(vec![sealed], stranger.signing()),
        Err(refused)
    );
    assert_eq!(disk.names(Dir::Objects).len(), 2);
    drop(store);
    assert_eq!(
        LockedVault::open(disk.clone(), &anchors, &stranger.keys()).err(),
        Some(refused)
    );
    let locked = LockedVault::open(disk, &anchors, &phone.keys()).unwrap();
    let key = locked.key_from_device(&phone.wrap).unwrap();
    let opened = locked.open_with(key, anchors, &stranger.keys());
    assert_eq!(opened.err(), Some(refused));
}

#[test]
fn a_new_way_in_replaces_the_old_one() {
    let (phone, disk, anchors, mut store, _) = vault();
    store.set_password("mới", PasswordCost::MINIMUM).unwrap();
    let recovery = RecoveryKey::generate().unwrap();
    store.set_recovery(&recovery).unwrap();
    store.set_device(None).unwrap();
    drop(store);
    // Cả hai bản đều đã đổi: xóa bản chính không làm mật khẩu cũ sống lại.
    disk.delete(Dir::Root, "keys");
    let locked = LockedVault::open(disk.clone(), &anchors, &phone.keys()).unwrap();
    assert!(!locked.has_device_slot());
    assert!(locked.key_from_password(PASSWORD).is_err());
    assert!(locked.key_from_recovery(&phone.recovery).is_err());
    assert_eq!(
        locked.key_from_device(&phone.wrap).err(),
        Some(Error::NotFound)
    );
    locked.key_from_recovery(&recovery).unwrap();
    let key = locked.key_from_password("mới").unwrap();
    let (mut store, _) = locked
        .open_with(key, anchors.clone(), &phone.keys())
        .unwrap();
    store.set_device(Some(&phone.wrap)).unwrap();
    drop(store);
    let locked = LockedVault::open(disk, &anchors, &phone.keys()).unwrap();
    locked.key_from_device(&phone.wrap).unwrap();
}

const MIB: u64 = 1024 * 1024;

#[test]
fn space_is_checked_before_and_during_an_import() {
    let (phone, disk, anchors, mut store, _) = vault();
    let expected = contents(&store);
    let big = new_file(30 * 1024 * 1024, b"x");
    disk.set_free(Some(40 * MIB));
    assert_eq!(store.start_import(&big).err(), Some(Error::StorageFull));
    assert_eq!(disk.names(Dir::Incoming), [""; 0]);

    // Vừa cho một tệp, không vừa cho hai tệp nhập cùng lúc.
    disk.set_free(Some(60 * MIB));
    let mut first = store.start_import(&big).unwrap();
    assert_eq!(store.start_import(&big).err(), Some(Error::StorageFull));
    // Lần bị từ chối phải trả chỗ đã giữ: tệp nhỏ vẫn vào được.
    store.start_import(&new_file(1000, b"x")).unwrap();

    // App khác chiếm chỗ giữa chừng.
    let part = content(1, 1024 * 1024);
    for _ in 0..9 {
        first.write(&part).unwrap();
    }
    disk.set_free(Some(20 * MIB));
    let error = (0..21).find_map(|_| first.write(&part).err());
    assert_eq!(error, Some(Error::StorageFull));
    // Dừng khi còn chỗ cho danh mục, không phải khi đã cạn.
    assert!(duovault_vault_store::disk::Disk::available(&disk).unwrap() >= 10 * MIB);
    drop(first);
    assert_eq!(disk.names(Dir::Incoming), [""; 0]);
    assert_eq!(contents(&store), expected);

    disk.set_free(Some(60 * MIB));
    drop(store.start_import(&big).unwrap());
    import(&mut store, phone.signing(), &[("ba", b"ba")]).unwrap();

    // Đĩa đầy hẳn vẫn mở được két để xem.
    disk.set_free(Some(0));
    disk.delete(Dir::Root, "catalog.copy");
    drop(store);
    let (store, report) = phone.open(disk, anchors).unwrap();
    assert!(
        !report.repaired,
        "repair cannot be reported complete on a full disk"
    );
    assert!(!store.is_settled());
    assert_eq!(contents(&store).len(), 3);
}

#[test]
fn leftovers_are_cleared_and_unrelated_vaults_are_refused() {
    let (phone, disk, anchors, store, ids) = vault();
    let import = store.start_import(&new_file(100_000, b"x")).unwrap();
    std::mem::forget(import); // app bị hệ điều hành tắt
    drop(store);
    let disk = disk.fork();
    let anchors = anchors.on(&disk);
    disk.overwrite(Dir::Objects, &"ab".repeat(16), vec![1; 50]);
    let (store, report) = phone.open(disk.clone(), anchors.clone()).unwrap();
    assert_eq!((report.removed_partial, report.removed_orphans), (1, 1));
    assert_eq!(disk.names(Dir::Objects).len(), ids.len());
    drop(store);

    let other = ModelDisk::default();
    let other_anchors = ModelAnchors::new(&other);
    let stranger = Phone::new(1);
    drop(
        stranger
            .create(other.clone(), other_anchors.clone())
            .unwrap(),
    );
    let locked = LockedVault::open(disk, &anchors, &phone.keys()).unwrap();
    let wrong = LockedVault::open(other, &other_anchors, &stranger.keys())
        .unwrap()
        .key_from_device(&stranger.wrap)
        .unwrap();
    assert!(
        locked
            .open_with(wrong, anchors.clone(), &phone.keys())
            .is_err()
    );
    assert_eq!(
        LockedVault::open(ModelDisk::default(), &anchors, &phone.keys()).err(),
        Some(Error::NoVault)
    );
}

/// Xem được trong lúc đang nhập, và phần đã mở vẫn đọc được khi danh mục đổi.
#[test]
fn viewing_continues_while_importing() {
    let (phone, _, _, mut store, ids) = vault();
    let mut long = store
        .start_import(&new_file(100_000, "dài".as_bytes()))
        .unwrap();
    long.write(&content(5, 60_000)).unwrap();
    let mut open: EncryptedFile<_> = store.open(&ids[0]).unwrap();
    import(&mut store, phone.signing(), &[("ngắn", b"n")]).unwrap();
    let mut out = [0; 100];
    open.read_at(99_900, &mut out).unwrap();
    assert_eq!(out, content(1, 100_000)[99_900..]);
    long.write(&content(5, 100_000)[60_000..]).unwrap();
    let sealed = long.seal().unwrap();
    store.commit_imports(vec![sealed], phone.signing()).unwrap();
    assert_eq!(contents(&store)["dài"], content(5, 100_000));
}

/// Hai két đang mở trên một thư mục sẽ ghi đè danh mục của nhau: lần nhập đã báo
/// xong ở két này bị két kia coi là tệp lạ và xóa.
#[test]
fn one_folder_has_one_owner_even_inside_a_process() {
    let (phone, disk, anchors, store, _) = vault();
    let import_running = store
        .start_import(&support::new_file(100_000, b"m"))
        .unwrap();
    assert_eq!(
        LockedVault::open(disk.clone(), &anchors, &phone.keys()).err(),
        Some(Error::InUse)
    );
    assert_eq!(
        phone.create(disk.clone(), anchors.clone()).err(),
        Some(Error::InUse)
    );
    // Két đóng rồi mà lần nhập còn chạy: mở lại sẽ dọn mất tệp nó đang ghi.
    drop(store);
    assert_eq!(
        LockedVault::open(disk.clone(), &anchors, &phone.keys()).err(),
        Some(Error::InUse)
    );
    let sealed = {
        let mut import = import_running;
        import.write(&content(1, 100_000)).unwrap();
        import.seal().unwrap()
    };
    assert_eq!(
        LockedVault::open(disk.clone(), &anchors, &phone.keys()).err(),
        Some(Error::InUse)
    );
    drop(sealed);
    assert_eq!(disk.names(Dir::Incoming), [""; 0]);
    // Một nửa đường mở cũng đã là chủ; mở hỏng thì trả lại quyền.
    let locked = LockedVault::open(disk.clone(), &anchors, &phone.keys()).unwrap();
    assert_eq!(
        LockedVault::open(disk.clone(), &anchors, &phone.keys()).err(),
        Some(Error::InUse)
    );
    assert!(locked.key_from_password("sai").is_err());
    drop(locked);
    phone.open(disk, anchors).unwrap();
}

/// Cùng ID két và cùng máy, nhưng khóa két khác: danh mục sẽ ký một tệp không mở
/// được, và tệp thì nằm ở thư mục kia.
#[test]
fn a_file_imported_into_another_vault_is_refused() {
    let (phone, disk, _, mut store, ids) = vault();
    let (_, other_disk, _, other, _) = vault();
    let stray = seal(&other, "lạ", b"la").unwrap();
    let own = seal(&store, "ba", b"ba").unwrap();
    assert_eq!(
        store.commit_imports(vec![own, stray], phone.signing()),
        Err(Error::Crypto(CryptoError::ContextMismatch))
    );
    assert_eq!(store.files().len(), ids.len());
    assert_eq!(disk.names(Dir::Objects).len(), ids.len());
    for disk in [disk, other_disk] {
        assert_eq!(disk.names(Dir::Incoming), [""; 0]);
    }
}

/// Tệp đã xóa không hiện lại sau khi mất điện.
#[test]
fn a_removed_file_stays_removed_after_power_loss() {
    let (phone, disk, _, mut store, ids) = vault();
    store.remove(&ids[..1], phone.signing()).unwrap();
    let disk = disk.after_power_loss(Survives::Nothing);
    assert_eq!(disk.names(Dir::Objects), [hex(&ids[1])]);
}

#[test]
fn an_unreadable_copy_never_hides_the_good_one() {
    let (phone, disk, anchors, store, ids) = vault();
    let expected = contents(&store);
    drop(store);
    for (main, copy) in [("catalog", "catalog.copy"), ("keys", "keys.copy")] {
        for name in [main, copy] {
            for broken in [ModelDisk::spoil, ModelDisk::lock] {
                let disk = disk.fork();
                // The exact trusted marker and both repaired copies authorize cleanup.
                disk.overwrite(Dir::Objects, "tệp lạ", vec![1]);
                broken(&disk, Dir::Root, name);
                let (store, report) = phone.open(disk.clone(), anchors.on(&disk)).unwrap();
                assert!(report.repaired, "{name}");
                assert_eq!(report.removed_orphans, 1);
                assert!(store.is_settled());
                assert_eq!(contents(&store), expected);
            }
        }
        // Cả hai chưa đọc được: có thể chỉ là tạm thời, không được nói là hỏng.
        let disk = disk.fork();
        disk.lock(Dir::Root, main);
        disk.lock(Dir::Root, copy);
        let opened = phone.open(disk.clone(), anchors.on(&disk));
        assert_eq!(opened.err(), Some(Error::Io));
        disk.unlock();
        let (store, report) = phone.open(disk.clone(), anchors.on(&disk)).unwrap();
        assert!(!report.repaired);
        assert_eq!(store.files().len(), ids.len());
        // Một bản hỏng thật, bản kia chưa đọc được: vẫn chưa biết.
        drop(store);
        disk.overwrite(Dir::Root, main, vec![0; 200]);
        disk.lock(Dir::Root, copy);
        let opened = phone.open(disk.clone(), anchors.on(&disk));
        assert_eq!(opened.err(), Some(Error::Io));
    }
}

#[test]
fn a_leftover_half_written_file_is_cleared() {
    let (phone, disk, anchors, store, _) = vault();
    drop(store);
    let parts = [
        "catalog.part",
        "catalog.copy.part",
        "keys.part",
        "keys.copy.part",
    ];
    for name in parts {
        disk.overwrite(Dir::Root, name, vec![7; 90]);
    }
    phone.open(disk.clone(), anchors).unwrap();
    let left = disk.names(Dir::Root);
    assert!(
        parts
            .iter()
            .all(|part| !left.iter().any(|name| name == part))
    );
}

#[test]
fn a_change_is_settled_only_once_the_anchor_is_saved() {
    let (phone, _, anchors, mut store, ids) = vault_with_final_cas_fault();
    assert!(store.is_settled());
    anchors.mode.store(1, Ordering::SeqCst);
    store.set_metadata(&ids[0], b"a", phone.signing()).unwrap();
    assert!(!store.is_settled());
    assert_eq!(store.retry_pending(), Err(Error::Io));
    anchors.mode.store(0, Ordering::SeqCst);
    store.retry_pending().unwrap();
    assert!(store.is_settled());
}

/// Báo lỗi chắc chắn khi tạo thì không được để lại két nào.
#[test]
fn a_creation_that_reports_failure_leaves_no_vault() {
    let phone = Phone::new(1);
    for fault in [Fault::Fails, Fault::LiesAboutFailing, Fault::Full] {
        for step in 0.. {
            let disk = ModelDisk::default();
            let anchors = ModelAnchors::new(&disk);
            disk.inject(step, fault);
            let mut fired = true;
            let result = phone
                .create(disk.clone(), anchors.clone())
                .map(|mut store| {
                    fired = disk.fired();
                    // Két đã có nhưng còn thiếu bản sao: phải nói ra, rồi ghi bù.
                    let both = disk.names(Dir::Root).contains(&"keys.copy".to_owned());
                    assert!(both || !store.is_settled(), "{fault:?} {step}");
                    disk.heal();
                    store.retry_pending().unwrap();
                    assert_eq!(
                        disk.read(Dir::Root, "keys"),
                        disk.read(Dir::Root, "keys.copy")
                    );
                });
            disk.heal();
            match result {
                Ok(()) => drop(phone.open(disk, anchors).unwrap()),
                Err(Error::ReopenRequired) => {}
                Err(_) => {
                    let opened = LockedVault::open(disk.clone(), &anchors, &phone.keys()).err();
                    assert_eq!(opened, Some(Error::NoVault), "{fault:?} {step}");
                    drop(phone.create(disk, anchors).unwrap());
                }
            }
            if !fired {
                assert!(step > 10);
                break;
            }
        }
    }
}

#[test]
fn file_identifier_debug_is_opaque() {
    let id = FileId::new([42; 16]).unwrap();
    assert_eq!(format!("{id:?}"), "FileId { .. }");
}
#[test]
fn new_file_debug_does_not_expose_metadata() {
    assert_eq!(
        format!("{:?}", new_file(123, b"synthetic metadata")),
        "NewFile { .. }"
    );
}
#[test]
fn catalog_entry_debug_does_not_expose_metadata_or_ids() {
    let (_, _, _, store, _) = vault();
    assert_eq!(format!("{:?}", store.files()[0]), "Entry { .. }");
}
