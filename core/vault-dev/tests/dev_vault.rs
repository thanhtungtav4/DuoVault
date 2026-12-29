//! Luồng thật trên hệ tệp thật: tạo, thêm, khóa, mở lại, xem, xóa.
#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::Duration;
use std::{fs, thread};

use duovault_vault_dev::{
    DevVault, NewPhoto, Platform, PlatformError, SecretItem, VaultError as Error,
};

const PASSWORD: &str = "mật khẩu giả để thử";
type Hook = Box<dyn Fn() + Send + Sync>;

/// Keychain giả: có thể mất mục, từ chối ghi, hoặc chen việc vào giữa lần nhập.
#[derive(Default)]
struct Fake {
    items: Mutex<HashMap<SecretItem, Vec<u8>>>,
    refuse_anchor: Mutex<bool>,
    free: Mutex<Option<u64>>,
    on_free: Mutex<Option<Hook>>,
    /// Chạy một lần, ngay trước khi khóa thiết bị được ghi.
    on_device_key: Mutex<Option<Hook>>,
}

impl Platform for Fake {
    fn load(&self, item: SecretItem) -> Result<Option<Vec<u8>>, PlatformError> {
        Ok(self.items.lock().unwrap().get(&item).cloned())
    }
    fn save(&self, item: SecretItem, value: Vec<u8>) -> Result<(), PlatformError> {
        if item == SecretItem::Anchor
            && *self.refuse_anchor.lock().unwrap()
            && duovault_vault_store::TrustRecord::from_bytes(&value)
                .is_ok_and(|record| record.next().is_none())
        {
            return Err(PlatformError::Unavailable);
        }
        if item == SecretItem::DeviceKey {
            let hook = self.on_device_key.lock().unwrap().take();
            if let Some(hook) = hook {
                hook();
            }
        }
        self.items.lock().unwrap().insert(item, value);
        Ok(())
    }
    fn free_bytes(&self) -> Option<u64> {
        if let Some(hook) = &*self.on_free.lock().unwrap() {
            hook();
        }
        *self.free.lock().unwrap()
    }
}

struct Phone {
    root: PathBuf,
    keychain: Arc<Fake>,
    vault: Arc<DevVault>,
}

impl Phone {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let name = format!(
            "duovault-dev-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let root = std::env::temp_dir().join(name);
        let keychain = Arc::new(Fake::default());
        let vault = Arc::new(DevVault::new(
            root.to_str().unwrap().into(),
            keychain.clone(),
        ));
        Self {
            root,
            keychain,
            vault,
        }
    }

    fn with_vault() -> (Self, String) {
        let phone = Self::new();
        let recovery = phone
            .vault
            .create(phone.vault.session(), PASSWORD.into())
            .unwrap();
        (phone, recovery)
    }

    fn unlock(&self) -> Result<duovault_vault_dev::OpenedVault, Error> {
        self.vault.unlock(self.vault.session(), PASSWORD.into())
    }
}

impl Drop for Phone {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Nội dung dễ nhận ra nếu nó lọt xuống đĩa.
fn photo(name: &str, len: usize) -> NewPhoto {
    NewPhoto {
        name: name.into(),
        content: b"NOI-DUNG-ANH-GIA"
            .iter()
            .copied()
            .cycle()
            .take(len)
            .collect(),
        thumbnail: b"ANH-THU-NHO-GIA!".repeat(64),
    }
}

fn every_file(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            every_file(&path, found);
        } else {
            found.push(path);
        }
    }
}

#[test]
fn a_photo_survives_lock_and_a_new_process() {
    let (phone, _) = Phone::with_vault();
    // Hơn hai khúc, lẻ byte.
    let expected = photo("Biển.jpg", 600_001).content;
    let added = phone
        .vault
        .add_photo(phone.vault.session(), photo("Biển.jpg", 600_001))
        .unwrap();
    assert!(added.settled);

    phone.vault.lock();
    assert_eq!(
        phone.vault.photos(phone.vault.session()),
        Err(Error::Locked)
    );
    assert_eq!(
        phone.vault.photo(phone.vault.session(), added.id.clone()),
        Err(Error::Locked)
    );

    // Đối tượng mới, chỉ còn đĩa và Keychain: như khi mở lại app.
    let reopened = DevVault::new(phone.root.to_str().unwrap().into(), phone.keychain.clone());
    assert_eq!(reopened.exists(), Ok(true));
    let opened = reopened
        .unlock(reopened.session(), PASSWORD.into())
        .unwrap();
    assert!(!opened.read_only);
    assert_eq!(opened.unreadable_files, 0);
    let photos = reopened.photos(reopened.session()).unwrap();
    assert_eq!(photos.len(), 1, "ảnh thu nhỏ không phải một ảnh");
    assert_eq!(photos[0].name, "Biển.jpg");
    assert_eq!(photos[0].byte_count, 600_001);
    assert_eq!(
        reopened.photo(reopened.session(), added.id.clone()),
        Ok(expected)
    );
    assert_eq!(
        reopened.thumbnail(reopened.session(), added.id),
        Ok(photo("", 1).thumbnail)
    );
}

#[test]
fn nothing_readable_reaches_the_disk() {
    let (phone, recovery) = Phone::with_vault();
    phone
        .vault
        .add_photo(phone.vault.session(), photo("ten-anh-bi-mat.jpg", 300_000))
        .unwrap();
    let device_key = phone.keychain.items.lock().unwrap()[&SecretItem::DeviceKey].clone();
    let mut files = Vec::new();
    every_file(&phone.root, &mut files);
    assert!(files.len() >= 6, "{files:?}");
    for file in files {
        let bytes = fs::read(&file).unwrap();
        for secret in [
            &b"NOI-DUNG-ANH-GIA"[..],
            b"ANH-THU-NHO-GIA!",
            b"ten-anh-bi-mat",
            PASSWORD.as_bytes(),
            recovery.as_bytes(),
            &device_key[16..],
        ] {
            assert!(
                !bytes.windows(secret.len()).any(|window| window == secret),
                "bản rõ trong {}",
                file.display()
            );
        }
    }
}

#[test]
fn only_the_right_secret_opens_it() {
    let (phone, recovery) = Phone::with_vault();
    phone.vault.lock();
    assert_eq!(
        phone.vault.unlock(phone.vault.session(), "sai".into()),
        Err(Error::WrongPassword)
    );
    assert_eq!(
        phone.vault.unlock(phone.vault.session(), String::new()),
        Err(Error::InvalidInput)
    );
    let mut typo = recovery.clone();
    typo.replace_range(..1, if recovery.starts_with('7') { "8" } else { "7" });
    assert_eq!(
        phone
            .vault
            .unlock_with_recovery(phone.vault.session(), typo),
        Err(Error::WrongPassword)
    );
    assert!(!phone.vault.is_unlocked());
    phone
        .vault
        .unlock_with_recovery(phone.vault.session(), recovery)
        .unwrap();
    assert!(phone.vault.is_unlocked());
}

#[test]
fn creating_again_never_touches_the_vault_or_its_keys() {
    let (phone, _) = Phone::with_vault();
    phone
        .vault
        .add_photo(phone.vault.session(), photo("a", 10))
        .unwrap();
    let keys = phone.keychain.items.lock().unwrap().clone();
    // Đang mở, rồi đang khóa.
    assert_eq!(
        phone.vault.create(phone.vault.session(), "khác".into()),
        Err(Error::InUse)
    );
    phone.vault.lock();
    assert_eq!(
        phone.vault.create(phone.vault.session(), "khác".into()),
        Err(Error::AlreadyExists)
    );
    assert_eq!(*phone.keychain.items.lock().unwrap(), keys);
    phone.unlock().unwrap();
    assert_eq!(phone.vault.photos(phone.vault.session()).unwrap().len(), 1);
}

#[test]
fn two_handles_creating_at_once_cannot_overwrite_each_others_keys() {
    let phone = Phone::new();
    let other = Arc::new(DevVault::new(
        phone.root.to_str().unwrap().into(),
        phone.keychain.clone(),
    ));
    // Bên kia chen vào đúng lúc bên này đã thấy "chưa có két" và sắp ghi khóa.
    let seen = Arc::new(Mutex::new(None));
    let hook = {
        let (other, seen) = (other.clone(), seen.clone());
        move || {
            let result = other.create(other.session(), "khác".into());
            *seen.lock().unwrap() = Some(result);
        }
    };
    *phone.keychain.on_device_key.lock().unwrap() = Some(Box::new(hook));
    phone
        .vault
        .create(phone.vault.session(), PASSWORD.into())
        .unwrap();
    assert_eq!(*seen.lock().unwrap(), Some(Err(Error::InUse)));
    phone.vault.lock();
    phone.unlock().unwrap();
}

#[test]
fn a_call_that_arrives_after_locking_is_refused() {
    let (phone, recovery) = Phone::with_vault();
    let old = phone.vault.session();
    let id = phone.vault.add_photo(old, photo("a", 10)).unwrap().id;
    phone.vault.lock();
    // Chưa ai mở lại: việc cũ không được tự mở két.
    assert_eq!(phone.vault.unlock(old, PASSWORD.into()), Err(Error::Locked));
    assert_eq!(
        phone.vault.unlock_with_recovery(old, recovery),
        Err(Error::Locked)
    );
    assert!(!phone.vault.is_unlocked());
    // Đã mở phiên mới: việc cũ vẫn không được đụng vào.
    phone.unlock().unwrap();
    let vault = &phone.vault;
    assert_eq!(vault.add_photo(old, photo("b", 10)), Err(Error::Locked));
    assert_eq!(vault.photos(old), Err(Error::Locked));
    assert_eq!(vault.photo(old, id.clone()), Err(Error::Locked));
    assert_eq!(vault.thumbnail(old, id.clone()), Err(Error::Locked));
    assert_eq!(vault.remove(old, id), Err(Error::Locked));
    assert_eq!(vault.photos(vault.session()).unwrap().len(), 1);

    let empty = Phone::new();
    let old = empty.vault.session();
    empty.vault.lock();
    assert_eq!(empty.vault.create(old, PASSWORD.into()), Err(Error::Locked));
    assert_eq!(empty.vault.exists(), Ok(false));
    assert!(empty.keychain.items.lock().unwrap().is_empty());
}

#[test]
fn a_new_phone_has_no_vault() {
    let phone = Phone::new();
    assert_eq!(phone.vault.exists(), Ok(false));
    assert_eq!(phone.unlock(), Err(Error::NoVault));
    assert_eq!(
        phone.vault.create(phone.vault.session(), String::new()),
        Err(Error::InvalidInput)
    );
    assert_eq!(phone.vault.exists(), Ok(false), "tạo lỗi thì chưa có két");
}

#[test]
fn locking_during_an_import_wins_and_leaves_no_trace() {
    let (phone, _) = Phone::with_vault();
    // Khóa đúng lúc lần nhập hỏi chỗ trống, từ luồng khác như app thật.
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let waiting = {
        let (vault, gate) = (phone.vault.clone(), gate.clone());
        thread::spawn(move || {
            let (asked, signal) = &*gate;
            drop(
                signal
                    .wait_while(asked.lock().unwrap(), |asked| !*asked)
                    .unwrap(),
            );
            vault.lock();
        })
    };
    *phone.keychain.on_free.lock().unwrap() = Some(Box::new(move || {
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();
    }));
    let result = phone
        .vault
        .add_photo(phone.vault.session(), photo("a", 40_000_000));
    waiting.join().unwrap();
    *phone.keychain.on_free.lock().unwrap() = None;
    assert_eq!(result, Err(Error::Locked));
    assert!(!phone.vault.is_unlocked());
    phone.unlock().unwrap();
    assert_eq!(phone.vault.photos(phone.vault.session()), Ok(vec![]));
    let mut files = Vec::new();
    every_file(&phone.root.join("incoming"), &mut files);
    every_file(&phone.root.join("objects"), &mut files);
    assert!(files.is_empty(), "{files:?}");
}

#[test]
fn locking_while_the_password_is_checked_keeps_it_locked() {
    let (phone, _) = Phone::with_vault();
    phone.vault.lock();
    // Argon2 chạy hàng chục mili giây; khóa dồn dập suốt lúc đó.
    let opening = {
        let vault = phone.vault.clone();
        thread::spawn(move || vault.unlock(vault.session(), PASSWORD.into()))
    };
    while !opening.is_finished() {
        phone.vault.lock();
        thread::yield_now();
    }
    let result = opening.join().unwrap();
    phone.vault.lock();
    assert!(!phone.vault.is_unlocked());
    assert_eq!(result, Err(Error::Locked));
    phone.unlock().unwrap();
}

#[test]
fn an_old_copy_of_the_folder_is_refused() {
    let (phone, _) = Phone::with_vault();
    phone
        .vault
        .add_photo(phone.vault.session(), photo("cũ", 10))
        .unwrap();
    let old: Vec<_> = ["catalog", "catalog.copy"]
        .map(|name| (name, fs::read(phone.root.join(name)).unwrap()))
        .into();
    phone
        .vault
        .add_photo(phone.vault.session(), photo("mới", 10))
        .unwrap();
    phone.vault.lock();
    for (name, bytes) in old {
        fs::write(phone.root.join(name), bytes).unwrap();
    }
    assert_eq!(phone.unlock(), Err(Error::RolledBack));
}

#[test]
fn a_keychain_that_refuses_the_anchor_blocks_deleting_the_original() {
    let (phone, _) = Phone::with_vault();
    *phone.keychain.refuse_anchor.lock().unwrap() = true;
    assert!(
        !phone
            .vault
            .add_photo(phone.vault.session(), photo("a", 10))
            .unwrap()
            .settled
    );
    assert_eq!(
        phone.vault.add_photo(phone.vault.session(), photo("b", 10)),
        Err(Error::Unavailable)
    );
    *phone.keychain.refuse_anchor.lock().unwrap() = false;
    assert!(
        phone
            .vault
            .add_photo(phone.vault.session(), photo("b", 10))
            .unwrap()
            .settled
    );
    assert_eq!(phone.vault.photos(phone.vault.session()).unwrap().len(), 2);
}

#[test]
fn losing_the_keychain_is_reported_not_guessed() {
    let (phone, _) = Phone::with_vault();
    phone
        .vault
        .add_photo(phone.vault.session(), photo("a", 10))
        .unwrap();
    phone.vault.lock();
    phone
        .keychain
        .items
        .lock()
        .unwrap()
        .remove(&SecretItem::Anchor);
    assert!(phone.unlock().unwrap().read_only);
    assert_eq!(phone.vault.photos(phone.vault.session()).unwrap().len(), 1);
    assert_eq!(
        phone.vault.add_photo(phone.vault.session(), photo("b", 10)),
        Err(Error::ReadOnly)
    );
    phone.vault.lock();
    phone
        .keychain
        .items
        .lock()
        .unwrap()
        .remove(&SecretItem::Identity);
    assert_eq!(phone.unlock(), Err(Error::DeviceKeysMissing));
}

#[test]
fn a_changed_photo_is_never_shown() {
    let (phone, _) = Phone::with_vault();
    let id = phone
        .vault
        .add_photo(phone.vault.session(), photo("a", 600_000))
        .unwrap()
        .id;
    let path = phone.root.join("objects");
    let mut files = Vec::new();
    every_file(&path, &mut files);
    let largest = files
        .into_iter()
        .max_by_key(|file| fs::metadata(file).unwrap().len())
        .unwrap();
    let mut bytes = fs::read(&largest).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    fs::write(&largest, bytes).unwrap();
    assert_eq!(
        phone.vault.photo(phone.vault.session(), id),
        Err(Error::Damaged)
    );
}

#[test]
fn removing_takes_the_thumbnail_too() {
    let (phone, _) = Phone::with_vault();
    let gone = phone
        .vault
        .add_photo(phone.vault.session(), photo("a", 10))
        .unwrap()
        .id;
    let kept = phone
        .vault
        .add_photo(phone.vault.session(), photo("b", 10))
        .unwrap()
        .id;
    phone
        .vault
        .remove(phone.vault.session(), gone.clone())
        .unwrap();
    assert_eq!(
        phone.vault.photo(phone.vault.session(), gone.clone()),
        Err(Error::NotFound)
    );
    assert_eq!(
        phone.vault.thumbnail(phone.vault.session(), gone.clone()),
        Err(Error::NotFound)
    );
    assert_eq!(
        phone.vault.remove(phone.vault.session(), gone),
        Err(Error::NotFound)
    );
    assert!(phone.vault.photo(phone.vault.session(), kept).is_ok());
    let mut files = Vec::new();
    every_file(&phone.root.join("objects"), &mut files);
    assert_eq!(files.len(), 2);
}

#[test]
fn bad_input_is_refused_before_anything_is_written() {
    let (phone, _) = Phone::with_vault();
    let empty = NewPhoto {
        content: vec![],
        ..photo("a", 1)
    };
    let no_thumbnail = NewPhoto {
        thumbnail: vec![],
        ..photo("a", 1)
    };
    let huge = photo("a", 64 * 1024 * 1024 + 1);
    let long_name = photo(&"a".repeat(256), 1);
    for bad in [empty, no_thumbnail, huge, long_name] {
        assert_eq!(
            phone.vault.add_photo(phone.vault.session(), bad),
            Err(Error::InvalidInput)
        );
    }
    let plus = format!("+{}", "0".repeat(31));
    for bad in ["", "xyz", &"0".repeat(32), &"A".repeat(32), &plus] {
        assert_eq!(
            phone.vault.photo(phone.vault.session(), bad.into()),
            Err(Error::InvalidInput),
            "{bad}"
        );
    }
    *phone.keychain.free.lock().unwrap() = Some(1024);
    assert_eq!(
        phone.vault.add_photo(phone.vault.session(), photo("a", 1)),
        Err(Error::StorageFull)
    );
    assert_eq!(phone.vault.photos(phone.vault.session()), Ok(vec![]));
}

/// Lưu trữ có thể chậm; khóa không được đợi nó, nếu không app vào nền với ảnh còn
/// trên màn hình.
#[test]
fn locking_never_waits_for_a_step_that_holds_the_vault() {
    let (phone, _) = Phone::with_vault();
    let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let hold = gate.clone();
    *phone.keychain.on_free.lock().unwrap() = Some(Box::new(move || {
        let (state, signal) = &*hold;
        let mut state = state.lock().unwrap();
        state.0 = true;
        signal.notify_all();
        drop(signal.wait_while(state, |state| !state.1).unwrap());
    }));
    let old = phone.vault.session();
    let importing = {
        let vault = phone.vault.clone();
        thread::spawn(move || vault.add_photo(old, photo("a", 10)))
    };
    let (state, signal) = &*gate;
    drop(
        signal
            .wait_while(state.lock().unwrap(), |state| !state.0)
            .unwrap(),
    );
    // Bước kia đang giữ két và chỉ được chạy tiếp sau khi `lock` đã trả về.
    phone.vault.lock();
    assert_ne!(phone.vault.session(), old);
    state.lock().unwrap().1 = true;
    signal.notify_all();
    assert_eq!(importing.join().unwrap(), Err(Error::Locked));
    *phone.keychain.on_free.lock().unwrap() = None;
    // Người giữ két đã tự dọn: đối tượng khác mở được mà không ai hỏi tới cái cũ.
    let other = DevVault::new(phone.root.to_str().unwrap().into(), phone.keychain.clone());
    other.unlock(other.session(), PASSWORD.into()).unwrap();
}

/// Còn ảnh mà mất cả hai tệp khóa: khóa thiết bị cũ vẫn cần để cứu két.
#[test]
fn creating_over_a_vault_without_its_key_files_changes_nothing() {
    let (phone, _) = Phone::with_vault();
    phone
        .vault
        .add_photo(phone.vault.session(), photo("a", 10))
        .unwrap();
    phone.vault.lock();
    let names = ["keys", "keys.copy"];
    let saved = names.map(|name| fs::read(phone.root.join(name)).unwrap());
    for name in names {
        fs::remove_file(phone.root.join(name)).unwrap();
    }
    let before = phone.keychain.items.lock().unwrap().clone();
    assert_eq!(phone.vault.exists(), Ok(true));
    assert_eq!(phone.unlock(), Err(Error::Damaged));
    assert_eq!(
        phone.vault.create(phone.vault.session(), PASSWORD.into()),
        Err(Error::Damaged)
    );
    assert_eq!(*phone.keychain.items.lock().unwrap(), before);
    for (name, bytes) in names.iter().zip(saved) {
        fs::write(phone.root.join(name), bytes).unwrap();
    }
    phone.unlock().unwrap();
    assert_eq!(phone.vault.photos(phone.vault.session()).unwrap().len(), 1);
}

/// Một bước sập khi đang giữ két: két đóng ngay, và khóa sau đó không tự kẹt.
#[test]
fn a_crash_while_holding_the_vault_closes_it_and_locking_still_works() {
    let (phone, _) = Phone::with_vault();
    *phone.keychain.on_free.lock().unwrap() = Some(Box::new(|| panic!("fake crash")));
    let (done, finished) = mpsc::channel();
    let vault = phone.vault.clone();
    thread::spawn(move || {
        let crashed = catch_unwind(AssertUnwindSafe(|| {
            vault.add_photo(vault.session(), photo("a", 10))
        }));
        let open = vault.is_unlocked();
        vault.lock();
        done.send((crashed.is_err(), open)).unwrap();
    });
    // Tự kẹt thì hết giờ thay vì treo cả bộ kiểm.
    let result = finished.recv_timeout(Duration::from_secs(30));
    assert_eq!(result, Ok((true, false)));
    phone.keychain.on_free.clear_poison();
    *phone.keychain.on_free.lock().unwrap() = None;
    phone.unlock().unwrap();
}

#[test]
fn invalid_password_does_not_store_identity_or_device_key() {
    for password in [String::new(), "a".repeat(1025)] {
        let phone = Phone::new();
        assert_eq!(
            phone.vault.create(phone.vault.session(), password),
            Err(Error::InvalidInput)
        );
        assert!(phone.keychain.items.lock().unwrap().is_empty());
        assert_eq!(phone.vault.exists(), Ok(false));
    }
}
#[test]
fn removal_warns_if_the_anchor_cannot_settle() {
    let (phone, _) = Phone::with_vault();
    let added = phone
        .vault
        .add_photo(phone.vault.session(), photo("synthetic.jpg", 200))
        .unwrap();
    *phone.keychain.refuse_anchor.lock().unwrap() = true;
    let removed = phone.vault.remove(phone.vault.session(), added.id).unwrap();
    assert!(!removed.settled);
    assert!(
        phone
            .vault
            .photos(phone.vault.session())
            .unwrap()
            .is_empty()
    );
}
#[test]
fn photo_debug_redacts_private_facts() {
    let photo = duovault_vault_dev::Photo {
        id: "fake-private-id-9876".into(),
        name: "synthetic-private-name.jpg".into(),
        added_at: 234_567,
        byte_count: 456_789,
    };
    let added = duovault_vault_dev::AddedPhoto {
        id: photo.id.clone(),
        settled: true,
    };
    for value in [format!("{photo:?}"), format!("{added:?}")] {
        assert!(!value.contains("fake-private-id-9876"));
        assert!(!value.contains("synthetic-private-name.jpg"));
        assert!(!value.contains("234567"));
        assert!(!value.contains("456789"));
    }
}

fn scan(phone: &Phone) -> duovault_vault_dev::ScanProgress {
    phone.vault.scan_step(phone.vault.session()).unwrap()
}

fn add_for_scan(phone: &Phone, len: usize) -> String {
    phone
        .vault
        .add_photo(phone.vault.session(), photo("fake", len))
        .unwrap()
        .id
}

#[test]
fn scan_authenticates_the_last_chunk_even_when_unlock_reports_no_length_problem() {
    let (phone, _) = Phone::with_vault();
    let id = add_for_scan(&phone, 600_001);
    phone.vault.lock();
    let path = phone.root.join("objects").join(id);
    let mut bytes = fs::read(&path).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&path, &bytes).unwrap();
    assert_eq!(phone.unlock().unwrap().unreadable_files, 0);
    assert_eq!(
        scan(&phone),
        duovault_vault_dev::ScanProgress {
            total: 1,
            checked: 1,
            damaged: 1,
            ..Default::default()
        }
    );
    assert_eq!(fs::read(path).unwrap(), bytes);
}

#[test]
fn scan_separates_missing_truncated_and_damaged_thumbnail_counting_each_photo_once() {
    let (phone, _) = Phone::with_vault();
    let objects = phone.root.join("objects");
    let first = add_for_scan(&phone, 8);
    let thumb = fs::read_dir(&objects)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| *p != objects.join(&first))
        .unwrap();
    let mut bytes = fs::read(&thumb).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(thumb, bytes).unwrap();
    let missing = objects.join(add_for_scan(&phone, 8));
    let short = objects.join(add_for_scan(&phone, 8));
    fs::remove_file(&missing).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&short)
        .unwrap()
        .set_len(9)
        .unwrap();
    let _ = scan(&phone);
    let _ = scan(&phone);
    assert_eq!(
        scan(&phone),
        duovault_vault_dev::ScanProgress {
            total: 3,
            checked: 3,
            damaged: 2,
            missing: 1,
            unavailable: 0
        }
    );
    assert!(!missing.exists());
    assert_eq!(fs::metadata(short).unwrap().len(), 9);
    assert_eq!(phone.vault.photos(phone.vault.session()).unwrap().len(), 3);
}

#[test]
fn scan_temporary_read_error_is_not_damage_and_reopen_retries() {
    let (phone, _) = Phone::with_vault();
    let path = phone.root.join("objects").join(add_for_scan(&phone, 8));
    let saved = phone.root.join("saved-object");
    fs::rename(&path, &saved).unwrap();
    // StdDisk từ chối mở thư mục như tệp, kể cả khi chạy với quyền cao.
    fs::create_dir(&path).unwrap();
    assert_eq!(
        scan(&phone),
        duovault_vault_dev::ScanProgress {
            total: 1,
            unavailable: 1,
            ..Default::default()
        }
    );
    fs::remove_dir(&path).unwrap();
    fs::rename(saved, path).unwrap();
    phone.vault.lock();
    phone.unlock().unwrap();
    assert_eq!(
        scan(&phone),
        duovault_vault_dev::ScanProgress {
            total: 1,
            checked: 1,
            ..Default::default()
        }
    );
}

#[test]
fn scan_empty_then_many_one_at_a_time_resuming_only_the_same_session() {
    let (phone, _) = Phone::with_vault();
    assert_eq!(scan(&phone), Default::default());
    for _ in 0..24 {
        add_for_scan(&phone, 10);
    }
    let old = phone.vault.session();
    assert_eq!(scan(&phone).checked, 1);
    phone.vault.lock();
    assert_eq!(phone.vault.scan_step(old), Err(Error::Locked));
    phone.unlock().unwrap();
    assert_eq!(phone.vault.scan_step(old), Err(Error::Locked));
    for checked in 1..=24 {
        assert_eq!(
            scan(&phone),
            duovault_vault_dev::ScanProgress {
                total: 24,
                checked,
                ..Default::default()
            }
        );
    }
    assert_eq!(scan(&phone).checked, 24);
}

#[test]
fn scan_follows_add_and_remove_without_recounting_or_retaining_old_failures() {
    let (phone, _) = Phone::with_vault();
    let old = add_for_scan(&phone, 8);
    fs::remove_file(phone.root.join("objects").join(&old)).unwrap();
    assert_eq!(scan(&phone).missing, 1);
    let deleted = add_for_scan(&phone, 9);
    let kept = add_for_scan(&phone, 11);
    let session = phone.vault.session();
    phone.vault.remove(session, deleted).unwrap();
    phone.vault.remove(session, old).unwrap();
    assert_eq!(phone.vault.photo(session, kept).unwrap().len(), 11);
    assert_eq!(
        scan(&phone),
        duovault_vault_dev::ScanProgress {
            total: 1,
            checked: 1,
            ..Default::default()
        }
    );
    add_for_scan(&phone, 10);
    assert_eq!(scan(&phone).checked, 2);
}
