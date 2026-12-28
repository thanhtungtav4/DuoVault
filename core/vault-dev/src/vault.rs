use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use duovault_vault_crypto::file::{ChunkSize, ContentKind, ContentSuite};
use duovault_vault_crypto::grant::DeviceIdentity;
use duovault_vault_crypto::keys::ContainerKey;
use duovault_vault_crypto::slots::{PasswordCost, RecoveryKey};
use duovault_vault_crypto::{ContainerId, Error as CryptoError, FileId};
use duovault_vault_store::disk::StdDisk;
use duovault_vault_store::{
    Error as StoreError, Import, LockedVault, NewFile, SealedImport, Secrets, Signing, Store,
};
use zeroize::Zeroizing;

use crate::VaultError;
use crate::metadata::{MAX_NAME_BYTES, Metadata};
use crate::platform::{Anchors, Platform, create_identity, load_identity};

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

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AddedPhoto {
    pub id: String,
    /// `false`: ảnh đã an toàn trên đĩa nhưng Keychain chưa ghi được mốc. App chỉ
    /// được hỏi xóa bản gốc khi là `true`.
    pub settled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Photo {
    pub id: String,
    pub name: String,
    /// Giây Unix.
    pub added_at: u64,
    pub byte_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OpenedVault {
    pub read_only: bool,
    /// Số tệp có trong danh mục nhưng mất hoặc sai độ dài trên đĩa.
    pub unreadable_files: u64,
}

struct Open {
    store: Store<StdDisk, Anchors>,
    identity: DeviceIdentity,
}

/// Két của máy này. App giữ đúng một đối tượng cho mỗi thư mục.
#[derive(uniffi::Object)]
pub struct DevVault {
    root: PathBuf,
    platform: Arc<dyn Platform>,
    open: Mutex<Option<Open>>,
    /// Tăng mỗi lần khóa. Việc nào bắt đầu trước lần khóa thì không được dùng két.
    epoch: AtomicU64,
    /// Lần nhập đang chạy giữ quyền làm chủ thư mục, nên mở lại phải đợi nó hủy xong.
    importing: Mutex<()>,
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
            epoch: AtomicU64::new(0),
            importing: Mutex::new(()),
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
        match self.locked_vault() {
            // Hỏng vẫn là có: không được mời người dùng tạo két đè lên.
            Ok(_) | Err(StoreError::Damaged | StoreError::InUse) => Ok(true),
            Err(StoreError::NoVault) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    /// Tạo két rỗng và mở nó. Trả khóa khôi phục để hiện **một lần**.
    ///
    /// # Errors
    /// [`VaultError::AlreadyExists`]; khóa thiết bị của két đang có không bị đụng tới.
    pub fn create(&self, password: String) -> Result<String, VaultError> {
        let password = Zeroizing::new(password);
        let epoch = self.epoch();
        let _idle = quiet(&self.importing);
        match self.locked_vault() {
            Err(StoreError::NoVault) => {}
            Ok(_) => return Err(VaultError::AlreadyExists),
            Err(error) => return Err(error.into()),
        }
        let identity = create_identity(&*self.platform)?;
        let recovery = RecoveryKey::generate()?;
        let secrets = Secrets {
            password: &password,
            cost: PasswordCost::PROVISIONAL,
            recovery: &recovery,
            device: None,
        };
        let store = Store::create(
            self.disk()?,
            ContainerId::new(random_id()?)?,
            &secrets,
            signing(&identity),
            Anchors(self.platform.clone()),
        )?;
        // Bị khóa giữa chừng thì két vẫn đã có; khóa khôi phục phải tới tay người
        // dùng dù két đóng lại ngay.
        let _ = self.install(epoch, Open { store, identity });
        Ok(recovery.to_display().to_string())
    }

    /// # Errors
    /// [`VaultError::WrongPassword`], [`VaultError::NoVault`],
    /// [`VaultError::RolledBack`], hoặc [`VaultError::Locked`] khi bị khóa giữa chừng.
    pub fn unlock(&self, password: String) -> Result<OpenedVault, VaultError> {
        let password = Zeroizing::new(password);
        self.unlock_with(|vault| vault.key_from_password(&password))
    }

    /// # Errors
    /// Như [`Self::unlock`]; [`VaultError::WrongPassword`] cả khi chép sai khóa.
    pub fn unlock_with_recovery(&self, recovery_key: String) -> Result<OpenedVault, VaultError> {
        let recovery_key = Zeroizing::new(recovery_key);
        let recovery =
            RecoveryKey::from_display(&recovery_key).map_err(|_| VaultError::WrongPassword)?;
        self.unlock_with(|vault| vault.key_from_recovery(&recovery))
    }

    /// Khóa ngay, xóa mọi khóa khỏi bộ nhớ. Gọi khi đã khóa cũng được.
    pub fn lock(&self) {
        // Tăng trước: việc đang chạy thấy số mới, hoặc đã xong trước khi ta bỏ két.
        self.epoch.fetch_add(1, Ordering::SeqCst);
        *self.state() = None;
    }

    #[must_use]
    pub fn is_unlocked(&self) -> bool {
        self.state().is_some()
    }

    /// Mã hóa, ghi bền, đọc lại rồi mới đưa ảnh cùng ảnh thu nhỏ vào két: có cả
    /// hai hoặc không có gì.
    ///
    /// # Errors
    /// Khi lỗi thì két không đổi, trừ [`VaultError::ReopenRequired`]: chưa rõ, phải
    /// mở lại két mới biết.
    pub fn add_photo(&self, photo: NewPhoto) -> Result<AddedPhoto, VaultError> {
        let content = Zeroizing::new(photo.content);
        let thumbnail = Zeroizing::new(photo.thumbnail);
        let name = photo.name;
        if !(1..=MAX_PHOTO_BYTES).contains(&content.len())
            || !(1..=MAX_THUMBNAIL_BYTES).contains(&thumbnail.len())
            || name.len() > MAX_NAME_BYTES
        {
            return Err(VaultError::InvalidInput);
        }
        let epoch = self.epoch();
        let _importing = quiet(&self.importing);
        let details = Metadata::Photo {
            added_at: now(),
            byte_count: content.len() as u64,
            name,
        };
        let original = self.encrypt(epoch, ContentKind::Original, &content, &details)?;
        let id = original.file();
        let small = self.encrypt(
            epoch,
            ContentKind::Thumbnail,
            &thumbnail,
            &Metadata::ThumbnailOf(id),
        )?;
        self.with(epoch, |open| {
            let signing = signing(&open.identity);
            open.store.commit_imports(vec![original, small], signing)?;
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
    pub fn photos(&self) -> Result<Vec<Photo>, VaultError> {
        self.with(self.epoch(), |open| {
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
        })
    }

    /// Ảnh đầy đủ, đã xác thực từng khúc.
    ///
    /// # Errors
    /// [`VaultError::Damaged`] khi tệp mất hoặc bị sửa.
    pub fn photo(&self, id: String) -> Result<Vec<u8>, VaultError> {
        let id = from_hex(&id)?;
        self.read(|_| Ok(id), MAX_PHOTO_BYTES)
    }

    /// # Errors
    /// Như [`Self::photo`].
    pub fn thumbnail(&self, id: String) -> Result<Vec<u8>, VaultError> {
        let id = from_hex(&id)?;
        self.read(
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
    pub fn remove(&self, id: String) -> Result<(), VaultError> {
        let id = from_hex(&id)?;
        self.with(self.epoch(), |open| {
            let mut gone = vec![id];
            gone.extend(thumbnails(open)?.get(&id));
            let signing = signing(&open.identity);
            Ok(open.store.remove(&gone, signing)?)
        })
    }
}

impl DevVault {
    fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::SeqCst)
    }

    /// Một lần sập giữa thay đổi để lại két không rõ trạng thái: bỏ nó, coi như khóa.
    fn state(&self) -> MutexGuard<'_, Option<Open>> {
        self.open.lock().unwrap_or_else(|poisoned| {
            let mut guard = poisoned.into_inner();
            *guard = None;
            self.open.clear_poison();
            guard
        })
    }

    fn with<T>(
        &self,
        epoch: u64,
        work: impl FnOnce(&mut Open) -> Result<T, VaultError>,
    ) -> Result<T, VaultError> {
        let mut state = self.state();
        if self.epoch() != epoch {
            return Err(VaultError::Locked);
        }
        work(state.as_mut().ok_or(VaultError::Locked)?)
    }

    fn install(&self, epoch: u64, open: Open) -> Result<(), VaultError> {
        let mut state = self.state();
        if self.epoch() != epoch {
            return Err(VaultError::Locked);
        }
        *state = Some(open);
        Ok(())
    }

    fn disk(&self) -> Result<StdDisk, StoreError> {
        let platform = self.platform.clone();
        StdDisk::open(self.root.clone(), move || platform.free_bytes())
    }

    fn locked_vault(&self) -> Result<LockedVault<StdDisk>, StoreError> {
        LockedVault::open(self.disk()?)
    }

    fn unlock_with(
        &self,
        key: impl FnOnce(&LockedVault<StdDisk>) -> Result<ContainerKey, StoreError>,
    ) -> Result<OpenedVault, VaultError> {
        let epoch = self.epoch();
        let _idle = quiet(&self.importing);
        let vault = self.locked_vault()?;
        let key = key(&vault).map_err(|error| match error {
            StoreError::Crypto(CryptoError::Authentication) => VaultError::WrongPassword,
            other => other.into(),
        })?;
        let identity = load_identity(&*self.platform)?;
        let signers = [identity.public().clone()];
        let (store, report) = vault.open_with(key, Anchors(self.platform.clone()), &signers)?;
        let opened = OpenedVault {
            read_only: !store.is_anchored(),
            unreadable_files: (report.missing.len() + report.damaged.len()) as u64,
        };
        self.install(epoch, Open { store, identity })?;
        Ok(opened)
    }

    /// Không giữ két trong lúc mã hóa, để [`Self::lock`] không phải đợi.
    fn encrypt(
        &self,
        epoch: u64,
        kind: ContentKind,
        content: &[u8],
        metadata: &Metadata,
    ) -> Result<SealedImport<StdDisk>, VaultError> {
        let mut import: Import<StdDisk> = self.with(epoch, |open| {
            Ok(open.store.start_import(&NewFile {
                kind,
                suite: ContentSuite::Aes256Gcm,
                chunk: CHUNK,
                content_len: content.len() as u64,
                metadata: &metadata.encode(),
            })?)
        })?;
        for piece in content.chunks(CHUNK.bytes()) {
            if self.epoch() != epoch {
                return Err(VaultError::Locked);
            }
            import.write(piece)?;
        }
        Ok(import.seal()?)
    }

    fn read(
        &self,
        find: impl FnOnce(&Open) -> Result<FileId, VaultError>,
        limit: usize,
    ) -> Result<Vec<u8>, VaultError> {
        let epoch = self.epoch();
        let mut file = self.with(epoch, |open| Ok(open.store.open(&find(open)?)?))?;
        let len = usize::try_from(file.layout().content_len())
            .ok()
            .filter(|len| *len <= limit)
            .ok_or(VaultError::Damaged)?;
        let mut content = Zeroizing::new(vec![0; len]);
        for (index, piece) in content.chunks_mut(CHUNK.bytes()).enumerate() {
            if self.epoch() != epoch {
                return Err(VaultError::Locked);
            }
            let read = file.read_at((index * CHUNK.bytes()) as u64, piece)?;
            if read != piece.len() {
                return Err(VaultError::Damaged);
            }
        }
        if self.epoch() != epoch {
            return Err(VaultError::Locked);
        }
        Ok(std::mem::take(&mut *content))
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
