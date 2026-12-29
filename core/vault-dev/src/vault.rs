use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{SystemTime, UNIX_EPOCH};

use duovault_vault_crypto::file::{ChunkSize, ContentKind, ContentSuite};
use duovault_vault_crypto::grant::DeviceIdentity;
use duovault_vault_crypto::keys::ContainerKey;
use duovault_vault_crypto::slots::{PasswordCost, RecoveryKey, validate_password_input};
use duovault_vault_crypto::{ContainerId, Error as CryptoError, FileId};
use duovault_vault_store::disk::StdDisk;
use duovault_vault_store::{
    AnchorStore, CommitStatus, Error as StoreError, Import, LockedVault, NewFile, SealedImport,
    Secrets, Signing, Store, vault_exists,
};
use zeroize::Zeroizing;

use crate::VaultError;
use crate::metadata::{MAX_NAME_BYTES, Metadata};
use crate::platform::{Anchors, Platform, create_identity, load_identity};
use crate::scan_disk::{DevDisk, ScanReads};

mod scan;
use scan::Scan;
pub use scan::ScanProgress;

/// Cả ảnh nằm trong bộ nhớ khi qua cầu nối; video cần đường nhập theo khúc.
const MAX_PHOTO_BYTES: usize = 64 * 1024 * 1024;
const MAX_THUMBNAIL_BYTES: usize = 1024 * 1024;
const CHUNK: ChunkSize = ChunkSize::KiB256;

/// Ảnh sắp thêm. App tự tạo ảnh thu nhỏ vì chỉ hệ điều hành đọc được mọi loại ảnh.
#[derive(uniffi::Record)]
pub struct NewPhoto {
    pub name: String,
    pub content: Vec<u8>,
    pub thumbnail: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct AddedPhoto {
    pub id: String,
    /// `false`: ảnh đã an toàn trên đĩa nhưng Keychain chưa ghi được mốc. App chỉ
    /// được hỏi xóa bản gốc khi là `true`.
    pub settled: bool,
}

#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct Photo {
    pub id: String,
    pub name: String,
    /// Giây Unix.
    pub added_at: u64,
    pub byte_count: u64,
}

impl std::fmt::Debug for Photo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Photo { .. }")
    }
}
impl std::fmt::Debug for AddedPhoto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AddedPhoto")
            .field("settled", &self.settled)
            .finish_non_exhaustive()
    }
}
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RemovedPhoto {
    /// Danh mục đã cam kết; `false` nếu mốc chống quay lui chưa lưu được.
    pub settled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OpenedVault {
    pub read_only: bool,
    /// Số tệp có trong danh mục nhưng mất hoặc sai độ dài trên đĩa.
    pub unreadable_files: u64,
}

struct Open {
    /// Phiên đã mở nó. Lệch với phiên hiện tại là đã bị khóa, chờ dọn.
    session: u64,
    store: Store<DevDisk, Anchors>,
    reads: ScanReads,
    scan: Scan,
    identity: DeviceIdentity,
}

/// Két của máy này. App giữ đúng một đối tượng cho mỗi thư mục.
#[derive(uniffi::Object)]
pub struct DevVault {
    root: PathBuf,
    platform: Arc<dyn Platform>,
    open: Mutex<Option<Open>>,
    /// Số phiên, tăng mỗi lần khóa. Việc của phiên trước không được dùng két.
    epoch: Arc<AtomicU64>,
    /// Lần nhập đang chạy giữ quyền làm chủ thư mục, nên mở lại phải đợi nó hủy xong.
    importing: Mutex<()>,
    #[cfg(test)]
    after_unlock_install: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(test)]
    after_scan_open: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

// `UniFFI` chỉ nhận chuỗi từ app theo giá trị.
#[allow(clippy::needless_pass_by_value)]
#[uniffi::export]
impl DevVault {
    /// `root` là thư mục riêng của két, nằm ngoài vùng được sao lưu.
    #[uniffi::constructor]
    #[must_use]
    pub fn new(root: String, platform: Arc<dyn Platform>) -> Self {
        Self {
            root: root.into(),
            platform,
            open: Mutex::new(None),
            epoch: Arc::new(AtomicU64::new(0)),
            importing: Mutex::new(()),
            #[cfg(test)]
            after_unlock_install: Mutex::new(None),
            #[cfg(test)]
            after_scan_open: Mutex::new(None),
        }
    }

    /// Máy đã có két chưa.
    ///
    /// # Errors
    /// Khi chưa đọc được đĩa.
    pub fn exists(&self) -> Result<bool, VaultError> {
        if self.is_unlocked() {
            return Ok(true);
        }
        let _idle = quiet(&self.importing);
        match self.disk().and_then(|disk| {
            if vault_exists(&disk)? {
                Ok(true)
            } else {
                Ok(Anchors::new(self.platform.clone(), &disk).load()?.is_some())
            }
        }) {
            // Damaged or busy still means occupied; never offer overwrite.
            Ok(exists) => Ok(exists),
            Err(StoreError::Damaged | StoreError::InUse) => Ok(true),
            Err(error) => Err(error.into()),
        }
    }

    /// Phiên hiện tại; [`Self::lock`] kết thúc nó. App lấy số này **trước khi** rời
    /// luồng giao diện và đưa vào từng việc: việc đến muộn, sau khi đã khóa, bị từ
    /// chối dù két đã được mở lại.
    #[must_use]
    pub fn session(&self) -> u64 {
        self.epoch.load(Ordering::SeqCst)
    }

    /// Tạo két rỗng và mở nó. Trả khóa khôi phục để hiện **một lần**.
    ///
    /// # Errors
    /// [`VaultError::AlreadyExists`], hoặc [`VaultError::Damaged`] khi mất tệp khóa
    /// mà còn ảnh. Cả hai không đụng tới khóa thiết bị của két đang có.
    pub fn create(&self, session: u64, password: String) -> Result<String, VaultError> {
        let password = Zeroizing::new(password);
        let _idle = quiet(&self.importing);
        self.enter(|_| self.still(session))?;
        // Giữ đĩa, tức khóa tệp của thư mục, từ lúc thấy chưa có két tới lúc tạo
        // xong: người khác tạo xen vào thì khóa thiết bị của họ sẽ bị ghi đè.
        let disk = self.disk()?;
        if vault_exists(&disk)? {
            return Err(VaultError::AlreadyExists);
        }
        let anchors = Anchors::new(self.platform.clone(), &disk);
        if anchors.load()?.is_some() {
            return Err(VaultError::Damaged);
        }
        // A rejected input must not write or replace the device identity.
        validate_password_input(&password)?;
        let identity = create_identity(&*self.platform)?;
        let recovery = RecoveryKey::generate()?;
        let secrets = Secrets {
            password: &password,
            cost: PasswordCost::PROVISIONAL,
            recovery: &recovery,
            device: None,
        };
        let disk = DevDisk::new(disk);
        let reads = disk.reads.clone();
        let store = Store::create(
            disk,
            ContainerId::new(random_id()?)?,
            &secrets,
            signing(&identity),
            anchors,
        )?;
        // Bị khóa giữa chừng thì két vẫn đã có; khóa khôi phục phải tới tay người
        // dùng dù két đóng lại ngay.
        let _ = self.install(Open {
            session,
            reads,
            scan: Scan::default(),
            store,
            identity,
        });
        Ok(recovery.to_display().to_string())
    }

    /// # Errors
    /// [`VaultError::WrongPassword`], [`VaultError::NoVault`],
    /// [`VaultError::RolledBack`], hoặc [`VaultError::Locked`] khi bị khóa giữa chừng.
    pub fn unlock(&self, session: u64, password: String) -> Result<OpenedVault, VaultError> {
        let password = Zeroizing::new(password);
        self.unlock_with(session, |vault| vault.key_from_password(&password))
    }

    /// # Errors
    /// Như [`Self::unlock`]; [`VaultError::WrongPassword`] cả khi chép sai khóa.
    pub fn unlock_with_recovery(
        &self,
        session: u64,
        recovery_key: String,
    ) -> Result<OpenedVault, VaultError> {
        let recovery_key = Zeroizing::new(recovery_key);
        let recovery =
            RecoveryKey::from_display(&recovery_key).map_err(|_| VaultError::WrongPassword)?;
        self.unlock_with(session, |vault| vault.key_from_recovery(&recovery))
    }

    /// Khóa ngay và không đợi ai, nên gọi được từ luồng giao diện. Gọi khi đã khóa
    /// cũng được. Bước ngắn đang giữ két thì xóa khóa khỏi bộ nhớ khi nó xong; mở
    /// lại két phải đợi bước đó.
    pub fn lock(&self) {
        // Tăng trước: việc đang chạy thấy số mới, hoặc đã xong trước khi ta bỏ két.
        self.epoch.fetch_add(1, Ordering::SeqCst);
        self.sweep();
    }

    #[must_use]
    pub fn is_unlocked(&self) -> bool {
        self.enter(|open| open.is_some())
    }

    /// Mã hóa, ghi bền, đọc lại rồi mới đưa ảnh cùng ảnh thu nhỏ vào két: có cả
    /// hai hoặc không có gì.
    ///
    /// # Errors
    /// Khi lỗi thì két không đổi, trừ [`VaultError::ReopenRequired`]: chưa rõ, phải
    /// mở lại két mới biết.
    pub fn add_photo(&self, session: u64, photo: NewPhoto) -> Result<AddedPhoto, VaultError> {
        let content = Zeroizing::new(photo.content);
        let thumbnail = Zeroizing::new(photo.thumbnail);
        let name = photo.name;
        if !(1..=MAX_PHOTO_BYTES).contains(&content.len())
            || !(1..=MAX_THUMBNAIL_BYTES).contains(&thumbnail.len())
            || name.len() > MAX_NAME_BYTES
        {
            return Err(VaultError::InvalidInput);
        }
        let _importing = quiet(&self.importing);
        let details = Metadata::Photo {
            added_at: now(),
            byte_count: content.len() as u64,
            name,
        };
        let original = self.encrypt(session, ContentKind::Original, &content, &details)?;
        let id = original.file();
        let small = self.encrypt(
            session,
            ContentKind::Thumbnail,
            &thumbnail,
            &Metadata::ThumbnailOf(id),
        )?;
        self.with(session, |open| {
            let signing = signing(&open.identity);
            let thumbnail = small.file();
            open.store.commit_imports(vec![original, small], signing)?;
            open.scan.add(id, thumbnail);
            Ok(AddedPhoto {
                id: to_hex(&id),
                settled: open.store.is_settled(),
            })
        })
    }

    /// Ảnh trong két, mới nhất trước.
    ///
    /// # Errors
    /// [`VaultError::Locked`].
    pub fn photos(&self, session: u64) -> Result<Vec<Photo>, VaultError> {
        let photos = self.with(session, |open| {
            let mut photos = Vec::new();
            for entry in open.store.files() {
                if entry.file.kind != ContentKind::Original {
                    continue;
                }
                let id = entry.file.file;
                let Metadata::Photo {
                    added_at,
                    byte_count,
                    name,
                } = Metadata::decode(&open.store.metadata(&id)?)?
                else {
                    return Err(VaultError::Damaged);
                };
                photos.push(Photo {
                    id: to_hex(&id),
                    name,
                    added_at,
                    byte_count,
                });
            }
            photos.sort_by(|a, b| b.added_at.cmp(&a.added_at).then_with(|| a.id.cmp(&b.id)));
            Ok(photos)
        })?;
        self.still(session)?;
        Ok(photos)
    }

    /// Ảnh đầy đủ, đã xác thực từng khúc.
    ///
    /// # Errors
    /// [`VaultError::Damaged`] khi tệp mất hoặc bị sửa.
    pub fn photo(&self, session: u64, id: String) -> Result<Vec<u8>, VaultError> {
        let id = from_hex(&id)?;
        self.read(session, |_| Ok(id), MAX_PHOTO_BYTES)
    }

    /// # Errors
    /// Như [`Self::photo`].
    pub fn thumbnail(&self, session: u64, id: String) -> Result<Vec<u8>, VaultError> {
        let id = from_hex(&id)?;
        self.read(
            session,
            |open| {
                thumbnails(open)?
                    .get(&id)
                    .copied()
                    .ok_or(VaultError::NotFound)
            },
            MAX_THUMBNAIL_BYTES,
        )
    }

    /// Xóa ảnh và ảnh thu nhỏ của nó khỏi két.
    ///
    /// # Errors
    /// [`VaultError::NotFound`] khi có ID lạ.
    pub fn remove(&self, session: u64, id: String) -> Result<RemovedPhoto, VaultError> {
        let id = from_hex(&id)?;
        self.with(session, |open| {
            let mut gone = vec![id];
            gone.extend(thumbnails(open)?.get(&id));
            let signing = signing(&open.identity);
            let status = open.store.remove(&gone, signing)?;
            open.scan.remove(id, &gone);
            Ok(RemovedPhoto {
                settled: status == CommitStatus::Settled,
            })
        })
    }
}

impl DevVault {
    fn still(&self, session: u64) -> Result<(), VaultError> {
        if self.session() == session {
            Ok(())
        } else {
            Err(VaultError::Locked)
        }
    }

    /// Một lần sập giữa thay đổi để lại két không rõ trạng thái: bỏ nó, coi như khóa.
    fn state(&self) -> MutexGuard<'_, Option<Open>> {
        self.open
            .lock()
            .unwrap_or_else(|poisoned| self.recover(poisoned))
    }

    /// Dùng lại chính khóa đang giữ: khóa thêm lần nữa là tự kẹt.
    fn recover<'a>(
        &self,
        poisoned: PoisonError<MutexGuard<'a, Option<Open>>>,
    ) -> MutexGuard<'a, Option<Open>> {
        let mut open = poisoned.into_inner();
        *open = None;
        self.open.clear_poison();
        open
    }

    fn with<T>(
        &self,
        session: u64,
        work: impl FnOnce(&mut Open) -> Result<T, VaultError>,
    ) -> Result<T, VaultError> {
        self.enter(|open| {
            self.still(session)?;
            work(open.as_mut().ok_or(VaultError::Locked)?)
        })
    }

    fn install(&self, new: Open) -> Result<(), VaultError> {
        self.enter(|open| {
            self.still(new.session)?;
            *open = Some(new);
            Ok(())
        })
    }

    /// Đường duy nhất vào két. Két của phiên đã khóa được bỏ cả trước lẫn sau `work`:
    /// [`Self::lock`] không đợi, nên người đang giữ két phải dọn thay nó.
    fn enter<T>(&self, work: impl FnOnce(&mut Option<Open>) -> T) -> T {
        // Khai báo trước nên chạy sau khi đã nhả két, kể cả khi `work` panic.
        let _sweep = SweepOnDrop(self);
        let mut open = self.state();
        self.drop_stale(&mut open);
        work(&mut open)
    }

    /// Bỏ két của phiên đã khóa nếu không ai đang giữ; có người giữ thì người đó
    /// gọi lại hàm này sau khi nhả. Lặp vì một lần khóa có thể chen vào đúng lúc
    /// chính ta đang giữ.
    fn sweep(&self) {
        loop {
            let seen = self.session();
            match self.open.try_lock() {
                Ok(mut open) => self.drop_stale(&mut open),
                Err(TryLockError::Poisoned(poisoned)) => drop(self.recover(poisoned)),
                Err(TryLockError::WouldBlock) => return,
            }
            if self.session() == seen {
                return;
            }
        }
    }

    fn drop_stale(&self, open: &mut Option<Open>) {
        if open
            .as_ref()
            .is_some_and(|open| open.session != self.session())
        {
            *open = None;
        }
    }

    fn disk(&self) -> Result<StdDisk, StoreError> {
        let platform = self.platform.clone();
        StdDisk::open(self.root.clone(), move || platform.free_bytes())
    }

    fn unlock_with(
        &self,
        session: u64,
        key: impl FnOnce(&LockedVault<DevDisk>) -> Result<ContainerKey, StoreError>,
    ) -> Result<OpenedVault, VaultError> {
        let _idle = quiet(&self.importing);
        self.enter(|_| self.still(session))?;
        let disk = self.disk()?;
        if !vault_exists(&disk)? {
            return Err(VaultError::NoVault);
        }
        let anchors = Anchors::new(self.platform.clone(), &disk);
        let identity = load_identity(&*self.platform)?;
        let signers = [identity.public().clone()];
        let disk = DevDisk::new(disk);
        let reads = disk.reads.clone();
        let vault = LockedVault::open(disk, &anchors, &signers)?;
        let key = key(&vault).map_err(|error| match error {
            StoreError::Crypto(CryptoError::Authentication) => VaultError::WrongPassword,
            other => other.into(),
        })?;
        let (store, report) = vault.open_with(key, anchors, &signers)?;
        let opened = OpenedVault {
            read_only: !store.is_settled(),
            unreadable_files: (report.missing.len() + report.damaged.len()) as u64,
        };
        self.install(Open {
            session,
            reads,
            scan: Scan::new(&store),
            store,
            identity,
        })?;
        // Test a deterministic lock that wins after installation but before
        // the unlock result returns (not a timing/sleep-based race).
        #[cfg(test)]
        {
            let hook = self
                .after_unlock_install
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            if let Some(hook) = hook {
                hook();
            }
        }
        // A lock can win immediately after install (or whilst the mutex is
        // held). Never return a successful opening for that stale session.
        self.still(session)?;
        Ok(opened)
    }

    /// Không giữ két trong lúc mã hóa, để [`Self::lock`] không phải đợi.
    fn encrypt(
        &self,
        session: u64,
        kind: ContentKind,
        content: &[u8],
        metadata: &Metadata,
    ) -> Result<SealedImport<DevDisk>, VaultError> {
        let mut import: Import<DevDisk> = self.with(session, |open| {
            if !open.store.is_settled() {
                open.store.retry_pending()?;
            }
            Ok(open.store.start_import(&NewFile {
                kind,
                suite: ContentSuite::Aes256Gcm,
                chunk: CHUNK,
                content_len: content.len() as u64,
                metadata: &metadata.encode(),
            })?)
        })?;
        for piece in content.chunks(CHUNK.bytes()) {
            self.still(session)?;
            import.write(piece)?;
        }
        Ok(import.seal()?)
    }

    fn read(
        &self,
        session: u64,
        find: impl FnOnce(&Open) -> Result<FileId, VaultError>,
        limit: usize,
    ) -> Result<Vec<u8>, VaultError> {
        let mut file = self.with(session, |open| Ok(open.store.open(&find(open)?)?))?;
        let len = usize::try_from(file.layout().content_len())
            .ok()
            .filter(|len| *len <= limit)
            .ok_or(VaultError::Damaged)?;
        let mut content = Zeroizing::new(vec![0; len]);
        self.fill(session, &mut content, |at, piece| {
            Ok(file.read_at(at, piece)?)
        })?;
        Ok(std::mem::take(&mut *content))
    }

    /// Đọc từng khúc, dừng khi bị khóa, kể cả khóa trong lúc đọc khúc cuối.
    fn fill(
        &self,
        session: u64,
        content: &mut [u8],
        mut read_at: impl FnMut(u64, &mut [u8]) -> Result<usize, VaultError>,
    ) -> Result<(), VaultError> {
        for (index, piece) in content.chunks_mut(CHUNK.bytes()).enumerate() {
            self.still(session)?;
            if read_at((index * CHUNK.bytes()) as u64, piece)? != piece.len() {
                return Err(VaultError::Damaged);
            }
        }
        self.still(session)
    }
}

struct SweepOnDrop<'a>(&'a DevVault);

impl Drop for SweepOnDrop<'_> {
    fn drop(&mut self) {
        self.0.sweep();
    }
}

/// Ảnh gốc → ảnh thu nhỏ của nó.
fn thumbnails(open: &Open) -> Result<HashMap<FileId, FileId>, VaultError> {
    let mut found = HashMap::new();
    for entry in open.store.files() {
        if entry.file.kind == ContentKind::Thumbnail {
            let id = entry.file.file;
            if let Metadata::ThumbnailOf(photo) = Metadata::decode(&open.store.metadata(&id)?)? {
                found.insert(photo, id);
            }
        }
    }
    Ok(found)
}

/// Khóa này không bảo vệ dữ liệu nào nên một lần sập không làm nó sai.
fn quiet(lock: &Mutex<()>) -> MutexGuard<'_, ()> {
    lock.lock().unwrap_or_else(PoisonError::into_inner)
}

fn signing(identity: &DeviceIdentity) -> Signing<'_> {
    Signing {
        identity,
        now: now(),
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

pub(crate) fn random_id() -> Result<[u8; 16], VaultError> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| VaultError::Unavailable)?;
    Ok(id)
}

fn to_hex(id: &FileId) -> String {
    use std::fmt::Write;
    id.as_bytes().iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

fn from_hex(text: &str) -> Result<FileId, VaultError> {
    // Chỉ nhận đúng dạng `to_hex` viết ra; `from_str_radix` còn nhận dấu cộng.
    if text.len() != 32 || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(VaultError::InvalidInput);
    }
    let id = u128::from_str_radix(text, 16).map_err(|_| VaultError::InvalidInput)?;
    FileId::new(id.to_be_bytes()).map_err(|_| VaultError::InvalidInput)
}

#[cfg(test)]
use crate::parser_cases;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::{PlatformError, SecretItem};

    struct Nothing;
    impl Platform for Nothing {
        fn load(&self, _: SecretItem) -> Result<Option<Vec<u8>>, PlatformError> {
            Ok(None)
        }
        fn save(&self, _: SecretItem, _: Vec<u8>) -> Result<(), PlatformError> {
            Ok(())
        }
        fn free_bytes(&self) -> Option<u64> {
            None
        }
    }

    #[derive(Default)]
    struct Memory(Mutex<HashMap<SecretItem, Vec<u8>>>);
    impl Platform for Memory {
        fn load(&self, item: SecretItem) -> Result<Option<Vec<u8>>, PlatformError> {
            Ok(self.0.lock().unwrap().get(&item).cloned())
        }
        fn save(&self, item: SecretItem, value: Vec<u8>) -> Result<(), PlatformError> {
            self.0.lock().unwrap().insert(item, value);
            Ok(())
        }
        fn free_bytes(&self) -> Option<u64> {
            None
        }
    }
    #[test]
    fn scan_rejects_valid_alternate_ciphertext() {
        use duovault_vault_crypto::backup::Backup;
        use duovault_vault_store::Restore;

        let root =
            std::env::temp_dir().join(format!("duovault-scan-digest-{:x?}", random_id().unwrap()));
        let platform = Arc::new(Memory::default());
        let vault = DevVault::new(root.to_str().unwrap().into(), platform.clone());
        let session = vault.session();
        let disk = vault.disk().unwrap();
        let anchors = Anchors::new(platform.clone(), &disk);
        let disk = DevDisk::new(disk);
        let reads = disk.reads.clone();
        let id = FileId::new([0x12; 16]).unwrap();
        let raw = include_bytes!("../../test-vectors/check-digest-backup.bin");
        let good = include_bytes!("../../test-vectors/check-digest-good.bin");
        let other = include_bytes!("../../test-vectors/check-digest-other.bin");
        let backup = Backup::read(raw, ContainerId::new([9; 16]).unwrap()).unwrap();
        let saved = backup.open_with_password("tiếng Việt giả", 0).unwrap();
        let signers = [saved.signer.clone()];
        let identity = create_identity(&*platform).unwrap();
        let recovery = RecoveryKey::generate().unwrap();
        let secrets = Secrets {
            password: "synthetic password",
            cost: PasswordCost::MINIMUM,
            recovery: &recovery,
            device: None,
        };
        let mut restore = Restore::begin(disk, &saved.manifest, &anchors).unwrap();
        let mut checker = saved.checklist();
        let mut object = restore.receive(&id).unwrap();
        object.write(good).unwrap();
        restore.accept(object, &mut checker).unwrap();
        checker.finish().unwrap();
        let store = restore.finish(saved, &secrets, anchors, &signers).unwrap();
        vault
            .install(Open {
                session,
                reads,
                scan: Scan::new(&store),
                store,
                identity,
            })
            .unwrap();
        // The existing public vector contains one original and no thumbnail:
        // good original -> missing pair. Valid alternate -> damaged, not missing.
        assert_eq!(
            vault.scan_step(session).unwrap(),
            ScanProgress {
                total: 1,
                checked: 1,
                missing: 1,
                ..Default::default()
            }
        );
        let path = root.join("objects").join(to_hex(&id));
        std::fs::write(&path, other).unwrap();
        vault
            .with(session, |open| {
                open.scan = Scan::new(&open.store);
                Ok(())
            })
            .unwrap();
        assert_eq!(
            vault.scan_step(session).unwrap(),
            ScanProgress {
                total: 1,
                checked: 1,
                damaged: 1,
                ..Default::default()
            }
        );
        vault.lock();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn scan_releases_the_vault_and_discards_the_in_flight_result() {
        let root = std::env::temp_dir().join(format!("duovault-scan-{:x?}", random_id().unwrap()));
        let vault = Arc::new(DevVault::new(
            root.to_str().unwrap().into(),
            Arc::new(Memory::default()),
        ));
        let session = vault.session();
        vault.create(session, "synthetic password".into()).unwrap();
        let sample = || NewPhoto {
            name: "fake".into(),
            content: vec![8; 600_000],
            thumbnail: vec![1],
        };
        let old = vault.add_photo(session, sample()).unwrap().id;
        let other = vault.clone();
        *vault.after_scan_open.lock().unwrap() = Some(Box::new(move || {
            assert_eq!(other.photo(session, old.clone()).unwrap().len(), 600_000);
            other.remove(session, old).unwrap();
            other.add_photo(session, sample()).unwrap();
        }));
        assert_eq!(
            vault.scan_step(session).unwrap(),
            ScanProgress {
                total: 1,
                ..Default::default()
            }
        );
        let other = vault.clone();
        *vault.after_scan_open.lock().unwrap() = Some(Box::new(move || other.lock()));
        assert_eq!(vault.scan_step(session), Err(VaultError::Locked));
        assert!(!vault.is_unlocked());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unlock_does_not_report_success_after_lock_wins() {
        let root = std::env::temp_dir().join(format!(
            "duovault-unlock-fixture-{:x?}",
            random_id().unwrap()
        ));
        let vault = Arc::new(DevVault::new(
            root.to_str().unwrap().into(),
            Arc::new(Memory::default()),
        ));
        let password = "synthetic password";
        vault.create(vault.session(), password.into()).unwrap();
        vault.lock();
        let weak = Arc::downgrade(&vault);
        *vault.after_unlock_install.lock().unwrap() =
            Some(Box::new(move || weak.upgrade().unwrap().lock()));
        let result = vault.unlock(vault.session(), password.into());
        assert!(!vault.is_unlocked());
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(result, Err(VaultError::Locked));
    }
    #[test]
    fn seeded_photo_id_reader_roundtrips() {
        let id = FileId::new([8; 16]).unwrap();
        let seed = to_hex(&id);
        assert_eq!(from_hex(&seed), Ok(id));
        parser_cases::exercise(seed.as_bytes(), |bytes| {
            if let Ok(text) = std::str::from_utf8(bytes)
                && let Ok(parsed) = from_hex(text)
            {
                assert_eq!(to_hex(&parsed), text);
            }
        });
    }

    #[test]
    fn locking_during_any_chunk_even_the_last_returns_nothing() {
        let mut content = vec![0; 2 * CHUNK.bytes() + 1];
        for locked_at in 0..3 {
            let vault = DevVault::new(String::new(), Arc::new(Nothing));
            let mut reads = 0;
            let result = vault.fill(vault.session(), &mut content, |_, piece| {
                if reads == locked_at {
                    vault.lock();
                }
                reads += 1;
                Ok(piece.len())
            });
            assert_eq!(result, Err(VaultError::Locked), "chunk {locked_at}");
            assert_eq!(reads, locked_at + 1);
        }
    }
}
