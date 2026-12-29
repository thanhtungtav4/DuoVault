//! Két đang mở và mọi thay đổi trong đó.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use duovault_vault_crypto::backup::{self, BackupSlots};
use duovault_vault_crypto::file::{EncryptedFile, ReadAt};
use duovault_vault_crypto::grant::{DeviceIdentity, DevicePublicKeys};
use duovault_vault_crypto::keys::{ContainerKey, MetadataKey};
use duovault_vault_crypto::manifest::{Anchor, Change, Entry, MAX_MANIFEST_LEN, Manifest, Trust};
use duovault_vault_crypto::slots::{DeviceWrapKey, PasswordCost, RecoveryKey, open_with_password};
use duovault_vault_crypto::vault::VaultSource;
use duovault_vault_crypto::{ContainerId, ContainerKind, Error as CryptoError, FileId, Scope};
use zeroize::Zeroizing;

use crate::Error;
use crate::disk::{Dir, Disk, Held};
use crate::files::{CATALOG, KEYS, Pair, object_name, part_name};
use crate::import::{self, Import, KEEP_FREE, NewFile, SealedImport};
use crate::ring::{KeyRing, MAX_RING_LEN};

/// Nơi giữ mốc: Keychain hoặc Keystore, **ngoài** thư mục két, để ai chép lại thư
/// mục cũ vào máy thì bị phát hiện.
pub trait AnchorStore {
    /// `None` khi chưa có hoặc đã mất.
    ///
    /// # Errors
    /// Khi kho không đọc được lúc này, ví dụ máy đang khóa. Khác với mất mốc.
    fn load(&self) -> Result<Option<Vec<u8>>, Error>;
    /// # Errors
    /// Khi chưa ghi được; kho két thử lại trước thay đổi kế tiếp.
    fn save(&self, anchor: &[u8]) -> Result<(), Error>;
}

/// Ai ký thay đổi và lúc nào.
#[derive(Debug, Clone, Copy)]
pub struct Signing<'a> {
    pub identity: &'a DeviceIdentity,
    /// Giây Unix, chỉ để hiển thị.
    pub now: u64,
}

/// Các đường mở két khi tạo hoặc khôi phục.
#[derive(Clone, Copy)]
pub struct Secrets<'a> {
    pub password: &'a str,
    pub cost: PasswordCost,
    pub recovery: &'a RecoveryKey,
    pub device: Option<&'a DeviceWrapKey>,
}

/// Việc đã làm và điều đã thấy khi mở két.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Report {
    /// Một bản danh mục hoặc tệp khóa hỏng hay cũ, đã dựng lại từ bản kia.
    pub repaired: bool,
    pub removed_partial: usize,
    pub removed_orphans: usize,
    /// Có trong danh mục nhưng không còn trên đĩa.
    pub missing: Vec<FileId>,
    /// Sai độ dài. Nội dung hỏng mà đúng độ dài chỉ lộ ở [`Store::check`].
    pub damaged: Vec<FileId>,
}

/// Kết quả của thay đổi danh mục đã cam kết trên đĩa. `Unsettled` không
/// nghĩa là chưa thay đổi: mốc/bản sao còn thiếu, phải cảnh báo và thử lại
/// trước thao tác mới; không báo người dùng rằng bước đã hoàn tất hẳn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitStatus {
    Settled,
    Unsettled,
}

/// Két trên đĩa, chưa có khóa.
pub struct LockedVault<D: Disk> {
    disk: D,
    held: Arc<Held>,
    ring: KeyRing,
    ring_intact: bool,
}

impl<D: Disk> LockedVault<D> {
    /// # Errors
    /// [`Error::NoVault`] khi máy chưa có két hoặc lần tạo, khôi phục trước chưa
    /// xong; [`Error::Damaged`] khi cả hai bản khóa đều hỏng; [`Error::Io`] khi
    /// chưa đọc được lúc này; [`Error::InUse`] khi két đang mở.
    pub fn open(disk: D) -> Result<Self, Error> {
        let held = disk.lease().take()?;
        if !KEYS.exists(&disk)? {
            return Err(Error::NoVault);
        }
        let loaded = KEYS
            .read(&disk, MAX_RING_LEN, KeyRing::decode)
            .map_err(unreadable)?;
        Ok(Self {
            disk,
            held,
            ring: loaded.value,
            ring_intact: loaded.same,
        })
    }

    #[must_use]
    pub const fn vault(&self) -> ContainerId {
        self.ring.scope.id()
    }

    #[must_use]
    pub const fn has_device_slot(&self) -> bool {
        !self.ring.device.sealed.is_empty()
    }

    /// # Errors
    /// [`CryptoError::Authentication`] khi sai mật khẩu.
    pub fn key_from_password(&self, password: &str) -> Result<ContainerKey, Error> {
        let slot = &self.ring.password;
        Ok(open_with_password(
            &slot.sealed,
            password,
            self.ring.scope,
            slot.version,
        )?)
    }

    /// # Errors
    /// [`CryptoError::Authentication`] khi sai khóa.
    pub fn key_from_recovery(&self, recovery: &RecoveryKey) -> Result<ContainerKey, Error> {
        let slot = &self.ring.recovery;
        Ok(recovery.open_vault_key(&slot.sealed, self.ring.scope, slot.version)?)
    }

    /// # Errors
    /// [`Error::NotFound`] khi chưa bật; [`CryptoError::Authentication`] khi khóa
    /// phần cứng đã đổi (AC-25).
    pub fn key_from_device(&self, device: &DeviceWrapKey) -> Result<ContainerKey, Error> {
        if !self.has_device_slot() {
            return Err(Error::NotFound);
        }
        Ok(device.open_vault_key(&self.ring.device.sealed, self.ring.scope)?)
    }

    /// Kiểm danh mục theo mốc, dọn việc dở dang. `signers` là các máy được phép
    /// ký danh mục, gồm máy này.
    ///
    /// Không ghi được đĩa vẫn mở được để xem.
    ///
    /// # Errors
    /// [`CryptoError::RolledBack`] và các lỗi khác của danh mục khi cả hai bản đều
    /// không dùng được.
    pub fn open_with<A: AnchorStore>(
        self,
        key: ContainerKey,
        anchors: A,
        signers: &[DevicePublicKeys],
    ) -> Result<(Store<D, A>, Report), Error> {
        let scope = self.ring.scope;
        // Khóa của két khác không mở được hộp này: ID két và epoch nằm trong nhãn.
        let metadata_key = key.unwrap_metadata_key(&self.ring.metadata_key)?;
        // Mốc hỏng là mất mốc, không phải bắt đầu lại.
        let saved = anchors
            .load()?
            .and_then(|bytes| Anchor::from_bytes(&bytes).ok());
        let loaded = CATALOG
            .read(&self.disk, MAX_MANIFEST_LEN, |bytes| {
                let opened = Manifest::open(bytes, &scope, saved.as_ref(), &[], |head| {
                    signers.iter().find(|keys| keys.device() == head.signer)
                })?;
                if opened.0.head().scope == scope {
                    Ok(opened)
                } else {
                    Err(CryptoError::ContextMismatch.into())
                }
            })
            .map_err(unreadable)?;
        let (catalog, anchor, trust) = loaded.value;
        let anchored = trust == Trust::Anchored;
        let mut store = Store {
            disk: self.disk,
            held: self.held,
            anchors,
            key,
            metadata_key,
            ring: self.ring,
            ring_written: self.ring_intact,
            catalog,
            signed: loaded.bytes,
            catalog_written: loaded.same,
            anchor_saved: saved == Some(anchor),
            anchor,
            anchored,
            uncertain: false,
            copy_ahead: false,
            signers: signers.to_vec(),
        };
        let mut report = Report {
            repaired: !(store.ring_written && store.catalog_written),
            ..Report::default()
        };
        // Sửa bản sao trước khi dọn, để không bản nào còn nhắc tới tệp sắp xóa.
        let settled = anchored && store.settle().is_ok();
        store.inspect(settled && loaded.from_main, &mut report)?;
        CATALOG.clear_partial(&store.disk);
        KEYS.clear_partial(&store.disk);
        Ok((store, report))
    }
}

/// Thư mục chưa có gì của một két. Hỏi trước khi thay khóa thiết bị: mất cả hai tệp
/// khóa mà còn ảnh thì tạo két không được, và khóa cũ vẫn có thể cần tới.
///
/// # Errors
/// [`Error::AlreadyExists`]; lỗi của hệ tệp.
pub fn ensure_vacant<D: Disk>(disk: &D) -> Result<(), Error> {
    if KEYS.exists(disk)? || !disk.list(Dir::Objects)?.is_empty() {
        return Err(Error::AlreadyExists);
    }
    Ok(())
}

/// Có tệp mà không đọc được, khác với chưa từng có.
fn unreadable(error: Error) -> Error {
    if error == Error::NotFound {
        Error::Damaged
    } else {
        error
    }
}

// Bốn cờ độc lập: ba thứ còn phải ghi và một lần đổi tên chưa rõ kết quả.
#[allow(clippy::struct_excessive_bools)]
pub struct Store<D: Disk, A> {
    pub(crate) disk: D,
    pub(crate) held: Arc<Held>,
    anchors: A,
    pub(crate) key: ContainerKey,
    pub(crate) metadata_key: MetadataKey,
    ring: KeyRing,
    /// Cả hai bản trên đĩa đều là `ring`; tương tự với danh mục.
    ring_written: bool,
    catalog: Manifest,
    signed: Vec<u8>,
    catalog_written: bool,
    anchor: Anchor,
    anchor_saved: bool,
    anchored: bool,
    /// Một lần đổi tên không rõ kết quả: thứ trong bộ nhớ có thể cũ hơn đĩa.
    uncertain: bool,
    /// Bản sao danh mục có thể là của một thay đổi đã báo thất bại.
    copy_ahead: bool,
    signers: Vec<DevicePublicKeys>,
}

impl<D: Disk, A: AnchorStore> Store<D, A> {
    /// Tạo két rỗng.
    ///
    /// # Errors
    /// [`Error::AlreadyExists`] khi thư mục đã có két hoặc còn tệp của lần khôi
    /// phục dở; [`Error::ReopenRequired`] khi không rõ đã tạo xong chưa. Với mọi
    /// lỗi khác thì chắc chắn chưa có két.
    pub fn create(
        disk: D,
        vault: ContainerId,
        secrets: &Secrets<'_>,
        signing: Signing<'_>,
        anchors: A,
    ) -> Result<Self, Error> {
        let held = disk.lease().take()?;
        ensure_vacant(&disk)?;
        let scope = Scope::new(ContainerKind::Vault, vault, 1)?;
        let key = ContainerKey::generate(scope)?;
        let (_, wrapped) = key.create_metadata_key()?;
        let change = Change {
            scope,
            policy_version: 1,
            membership_version: 1,
            created_at: signing.now,
        };
        let signed = Manifest::sign(signing.identity, None, change, Vec::new())?;
        let signers = std::slice::from_ref(signing.identity.public());
        let catalog = SignedCatalog::open(signed, &key, &wrapped, signers)?;
        let ring = KeyRing::new(scope, wrapped);
        establish(disk, held, key, ring, catalog, secrets, anchors, signers)
    }

    /// Mọi tệp trong két, theo ID.
    #[must_use]
    pub fn files(&self) -> &[Entry] {
        self.catalog.entries()
    }

    #[must_use]
    pub const fn anchor(&self) -> &Anchor {
        &self.anchor
    }

    /// `false` khi chưa có mốc: chỉ xem được tới khi [`Self::trust_current`].
    #[must_use]
    pub const fn is_anchored(&self) -> bool {
        self.anchored
    }

    /// Mọi thứ đã bền, gồm cả bản sao và mốc. Một thay đổi trả `Ok` thì đã bền
    /// trên đĩa, nhưng nếu Keychain chưa ghi được thì mốc còn chậm một bước: tới
    /// lúc hàm này trả `true`, ai chép lại thư mục của bước trước vẫn chưa bị
    /// phát hiện.
    #[must_use]
    pub const fn is_settled(&self) -> bool {
        self.anchored
            && !self.uncertain
            && self.anchor_saved
            && self.catalog_written
            && self.ring_written
    }

    /// Thử ghi nốt những gì [`Self::is_settled`] còn thiếu.
    ///
    /// # Errors
    /// Khi vẫn chưa ghi được; két không đổi.
    pub fn retry_pending(&mut self) -> Result<(), Error> {
        self.ready()
    }

    /// Nhận danh mục hiện tại làm mốc. Chỉ gọi khi người dùng đã xác nhận đây là
    /// bản mới nhất, tốt nhất là đối chiếu với một máy khác.
    ///
    /// # Errors
    /// Khi chưa lưu được mốc.
    pub fn trust_current(&mut self) -> Result<(), Error> {
        self.anchors.save(&self.anchor.to_bytes())?;
        self.anchored = true;
        self.anchor_saved = true;
        Ok(())
    }

    /// Bắt đầu nhập. Có thể chạy nhiều lần nhập cùng lúc; chỗ trống được tính
    /// chung.
    ///
    /// # Errors
    /// [`Error::StorageFull`] khi không đủ chỗ cho **cả** tệp.
    pub fn start_import(&self, new: &NewFile<'_>) -> Result<Import<D>, Error> {
        self.writable()?;
        import::start(self, new, KEEP_FREE + self.signed.len() as u64)
    }

    /// Đưa các tệp đã kiểm vào két, tất cả hoặc không tệp nào: ảnh gốc và ảnh thu
    /// nhỏ của nó không bao giờ lẻ cặp.
    ///
    /// Chỉ khi hàm này trả `Ok` **và** [`Self::is_settled`] app mới được hỏi xóa
    /// bản gốc trong thư viện.
    ///
    /// # Errors
    /// [`Error::ReopenRequired`] khi không rõ kết quả; lỗi khác thì két không đổi.
    /// [`CryptoError::ContextMismatch`] khi có tệp được nhập từ két khác.
    #[allow(clippy::needless_pass_by_value)] // mỗi tệp chỉ được nhập một lần
    pub fn commit_imports(
        &mut self,
        files: Vec<SealedImport<D>>,
        signing: Signing<'_>,
    ) -> Result<(), Error> {
        self.ready()?;
        if files.is_empty() {
            return Ok(());
        }
        if files.iter().any(|file| !file.belongs_to(&self.held)) {
            return Err(CryptoError::ContextMismatch.into());
        }
        let mut entries = self.catalog.entries().to_vec();
        entries.extend(files.iter().map(|file| file.entry.clone()));
        let result = self
            .store_objects(&files)
            .and_then(|()| self.commit(entries, signing));
        // Kết quả không rõ, hoặc bản sao chưa lùi lại được, thì danh mục trên đĩa
        // có thể đã nhắc tới các tệp này. Sót lại thì lần mở sau dọn như tệp lạ.
        if result.is_err() && !self.uncertain && !self.copy_ahead {
            for file in &files {
                let _ = self.disk.remove(Dir::Objects, &object_name(&file.file()));
            }
        }
        result
    }

    fn store_objects(&self, files: &[SealedImport<D>]) -> Result<(), Error> {
        for file in files {
            let id = file.file();
            self.disk.rename(
                (Dir::Incoming, &part_name(&id)),
                (Dir::Objects, &object_name(&id)),
            )?;
        }
        sync_moved(&self.disk)
    }

    /// Xóa khỏi két: danh mục trước, tệp sau. Khóa tệp mất cùng mục danh mục.
    /// Không cam kết byte cũ đã biến mất khỏi chip nhớ. Trả trạng thái mốc/bản sao
    /// để app phân biệt đã cam kết nhưng chưa settled.
    ///
    /// # Errors
    /// [`Error::NotFound`] khi có ID lạ, và khi đó không xóa gì.
    pub fn remove(
        &mut self,
        files: &[FileId],
        signing: Signing<'_>,
    ) -> Result<CommitStatus, Error> {
        self.ready()?;
        let gone: HashSet<_> = files.iter().collect();
        if gone.iter().any(|file| self.catalog.find(file).is_none()) {
            return Err(Error::NotFound);
        }
        let mut entries = self.catalog.entries().to_vec();
        entries.retain(|entry| !gone.contains(&entry.file.file));
        self.commit(entries, signing)?;
        for file in gone {
            // Sót lại thì lần mở sau dọn như tệp lạ.
            let _ = self.disk.remove(Dir::Objects, &object_name(file));
        }
        // Không thì mất điện có thể làm tệp hiện lại tới lần mở sau.
        let _ = self.disk.sync_dir(Dir::Objects);
        Ok(self.commit_status())
    }

    /// Thay siêu dữ liệu: đổi tên, đổi album; trả trạng thái settled của lần cam kết.
    ///
    /// # Errors
    /// [`Error::NotFound`].
    pub fn set_metadata(
        &mut self,
        file: &FileId,
        metadata: &[u8],
        signing: Signing<'_>,
    ) -> Result<CommitStatus, Error> {
        self.ready()?;
        let mut entries = self.catalog.entries().to_vec();
        let entry = entries
            .iter_mut()
            .find(|entry| entry.file.file == *file)
            .ok_or(Error::NotFound)?;
        entry.sealed_metadata = self.metadata_key.seal(&entry.file, metadata)?;
        self.commit(entries, signing)?;
        Ok(self.commit_status())
    }

    /// Ký lại danh mục bằng khóa máy này. Cần làm sau khi chuyển két, trước khi
    /// máy cũ bị gỡ khỏi tài khoản: danh mục do máy đã gỡ ký thì không mở được.
    /// Chỉ coi bước hoàn tất khi trạng thái là Settled.
    ///
    /// # Errors
    /// Như mọi thay đổi khác.
    pub fn adopt(&mut self, signing: Signing<'_>) -> Result<CommitStatus, Error> {
        self.ready()?;
        self.commit(self.catalog.entries().to_vec(), signing)?;
        Ok(self.commit_status())
    }

    fn commit_status(&self) -> CommitStatus {
        if self.is_settled() {
            CommitStatus::Settled
        } else {
            CommitStatus::Unsettled
        }
    }

    /// # Errors
    /// [`Error::NotFound`]; [`CryptoError::Authentication`] khi bị sửa.
    pub fn metadata(&self, file: &FileId) -> Result<Zeroizing<Vec<u8>>, Error> {
        let entry = self.catalog.find(file).ok_or(Error::NotFound)?;
        Ok(self
            .metadata_key
            .open(&entry.file, &entry.sealed_metadata)?)
    }

    /// Mở để xem, phát hoặc tua. Bản rõ chỉ ở trong bộ nhớ.
    ///
    /// # Errors
    /// [`Error::Damaged`] khi tệp mất hoặc sai độ dài; lỗi xác thực khi bị sửa.
    pub fn open(&self, file: &FileId) -> Result<EncryptedFile<D::Reader>, Error> {
        let entry = self.catalog.find(file).ok_or(Error::NotFound)?;
        let stored =
            self.disk
                .open(Dir::Objects, &object_name(file))
                .map_err(|error| match error.kind() {
                    std::io::ErrorKind::NotFound => Error::Damaged,
                    _ => error.into(),
                })?;
        if stored.len()? != entry.digest.encrypted_len {
            return Err(Error::Damaged);
        }
        let key = self.key.unwrap_file_key(&entry.wrapped_key, &entry.file)?;
        Ok(EncryptedFile::open(stored, &key, &entry.file)?)
    }

    /// Đọc và xác thực trọn một tệp.
    ///
    /// # Errors
    /// Như [`Self::open`].
    pub fn check(&self, file: &FileId) -> Result<(), Error> {
        Ok(self.open(file)?.verify_all()?)
    }

    /// Đổi mật khẩu. `Ok` nghĩa là không bản nào trên máy còn khe của mật khẩu cũ;
    /// bản sao lưu cũ thì vẫn còn, phải tạo lại.
    ///
    /// # Errors
    /// Khi lỗi khác [`Error::ReopenRequired`], mật khẩu cũ vẫn là mật khẩu.
    pub fn set_password(&mut self, password: &str, cost: PasswordCost) -> Result<(), Error> {
        self.replace_ring(|ring, key| ring.set_password(key, password, cost))
    }

    /// # Errors
    /// Như [`Self::set_password`].
    pub fn set_recovery(&mut self, recovery: &RecoveryKey) -> Result<(), Error> {
        self.replace_ring(|ring, key| ring.set_recovery(key, recovery))
    }

    /// Bật, thay hoặc tắt (`None`) mở két bằng khóa phần cứng.
    ///
    /// # Errors
    /// Như [`Self::set_password`].
    pub fn set_device(&mut self, device: Option<&DeviceWrapKey>) -> Result<(), Error> {
        self.replace_ring(|ring, key| ring.set_device(key, device))
    }

    /// Két ở dạng để chuyển máy ([`duovault_vault_crypto::pairing`]).
    ///
    /// # Errors
    /// [`Error::Unanchored`] hoặc [`Error::ReopenRequired`]: không gửi đi bản có
    /// thể là bản cũ.
    pub fn source(&self) -> Result<VaultSource<'_>, Error> {
        self.writable()?;
        let signer = self.catalog.head().signer;
        Ok(VaultSource {
            key: &self.key,
            wrapped_metadata_key: &self.ring.metadata_key,
            manifest: &self.signed,
            signer: self
                .signers
                .iter()
                .find(|keys| keys.device() == signer)
                .ok_or(CryptoError::UnauthorizedSigner)?,
            anchor: &self.anchor,
        })
    }

    /// Phần đầu của bản sao lưu; tệp chép nguyên từ `objects/`.
    ///
    /// # Errors
    /// Như [`Self::source`].
    pub fn backup(&self, version: u64, now: u64) -> Result<Vec<u8>, Error> {
        let slots = BackupSlots {
            password: &self.ring.password.sealed,
            password_version: self.ring.password.version,
            recovery: &self.ring.recovery.sealed,
            recovery_version: self.ring.recovery.version,
        };
        Ok(backup::create(&self.source()?, &slots, version, now)?)
    }

    /// Bản mã nguyên trạng của một tệp, để sao lưu hoặc chuyển máy.
    ///
    /// # Errors
    /// [`Error::NotFound`] hoặc lỗi của hệ tệp.
    pub fn encrypted_object(&self, file: &FileId) -> Result<D::Reader, Error> {
        self.catalog.find(file).ok_or(Error::NotFound)?;
        Ok(self.disk.open(Dir::Objects, &object_name(file))?)
    }

    fn writable(&self) -> Result<(), Error> {
        if self.uncertain {
            Err(Error::ReopenRequired)
        } else if self.anchored {
            Ok(())
        } else {
            Err(Error::Unanchored)
        }
    }

    /// Mốc phải bắt kịp trước thay đổi kế tiếp: cách hai bước thì lần mở sau
    /// không nối được chuỗi nữa.
    fn ready(&mut self) -> Result<(), Error> {
        self.writable()?;
        self.settle()
    }

    fn settle(&mut self) -> Result<(), Error> {
        // Ghi lại đúng thứ đang có hiệu lực, nên đổi tên không rõ kết quả cũng
        // không làm sai trạng thái: chỉ cần thử lại.
        let again = |error| match error {
            Error::ReopenRequired => Error::Io,
            other => other,
        };
        if !self.catalog_written {
            CATALOG.replace(&self.disk, &self.signed).map_err(again)?;
            self.catalog_written = true;
            self.copy_ahead = false;
        }
        if !self.ring_written {
            KEYS.replace(&self.disk, &self.ring.encode())
                .map_err(again)?;
            self.ring_written = true;
        }
        if !self.anchor_saved {
            self.anchors.save(&self.anchor.to_bytes())?;
            self.anchor_saved = true;
        }
        Ok(())
    }

    fn commit(&mut self, entries: Vec<Entry>, signing: Signing<'_>) -> Result<(), Error> {
        let identity = signing.identity.public();
        if !self.signers.contains(identity) {
            return Err(CryptoError::UnauthorizedSigner.into());
        }
        let head = self.catalog.head();
        let change = Change {
            scope: head.scope,
            policy_version: head.policy_version,
            membership_version: head.membership_version,
            created_at: signing.now,
        };
        let signed = Manifest::sign(signing.identity, Some(&self.anchor), change, entries)?;
        // Đọc lại bằng đúng đường mà lần mở sau sẽ đi.
        let (catalog, anchor, _) =
            Manifest::open(&signed, &self.key.scope(), Some(&self.anchor), &[], |_| {
                Some(identity)
            })?;
        if let Err(error) = CATALOG.replace(&self.disk, &signed) {
            self.uncertain = error == Error::ReopenRequired;
            let reverted = self.revert_copy(CATALOG, &self.signed);
            self.catalog_written = reverted == Ok(true);
            self.copy_ahead = reverted.is_err();
            return Err(error);
        }
        self.catalog = catalog;
        self.signed = signed;
        self.anchor = anchor;
        self.anchor_saved = false;
        // Đã cam kết. Mốc chưa lưu được thì thử lại ở `ready`.
        let _ = self.settle();
        Ok(())
    }

    /// Không rõ bản chính là cũ hay mới thì không đụng tới bản sao.
    fn revert_copy(&self, pair: Pair, bytes: &[u8]) -> Result<bool, Error> {
        if self.uncertain {
            Err(Error::ReopenRequired)
        } else {
            pair.revert_copy(&self.disk, bytes)
        }
    }

    fn replace_ring(
        &mut self,
        change: impl FnOnce(&mut KeyRing, &ContainerKey) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.ready()?;
        let mut ring = self.ring.clone();
        change(&mut ring, &self.key)?;
        if let Err(error) = KEYS.replace(&self.disk, &ring.encode()) {
            self.uncertain = error == Error::ReopenRequired;
            self.ring_written = self.revert_copy(KEYS, &self.ring.encode()) == Ok(true);
            return Err(error);
        }
        self.ring = ring;
        Ok(())
    }

    fn inspect(&self, may_remove: bool, report: &mut Report) -> Result<(), Error> {
        // Tệp dở không bao giờ mở được nữa: khóa của nó chỉ từng ở trong bộ nhớ.
        for (name, _) in self.disk.list(Dir::Incoming)? {
            report.removed_partial += usize::from(self.disk.remove(Dir::Incoming, &name).is_ok());
        }
        let mut stored: BTreeMap<String, u64> = self.disk.list(Dir::Objects)?.into_iter().collect();
        for entry in self.catalog.entries() {
            match stored.remove(&object_name(&entry.file.file)) {
                None => report.missing.push(entry.file.file),
                Some(len) if len != entry.digest.encrypted_len => {
                    report.damaged.push(entry.file.file);
                }
                Some(_) => {}
            }
        }
        if may_remove {
            for name in stored.keys() {
                report.removed_orphans += usize::from(self.disk.remove(Dir::Objects, name).is_ok());
            }
        }
        Ok(())
    }
}

/// Bền hóa các lần đổi tên từ `incoming` sang `objects`. Đích trước để tệp không
/// lúc nào mất cả hai tên; nguồn sau, vì còn sót tên cũ thì lần dọn kế tiếp xóa
/// tên đó và có thể kéo theo cả tệp.
pub(crate) fn sync_moved<D: Disk>(disk: &D) -> Result<(), Error> {
    disk.sync_dir(Dir::Objects)?;
    disk.sync_dir(Dir::Incoming)?;
    Ok(())
}

/// Danh mục đã kiểm chữ ký và mở được bằng đúng khóa két sẽ được ghi, cùng chuỗi
/// byte sẽ được ghi.
pub(crate) struct SignedCatalog {
    pub(crate) manifest: Manifest,
    anchor: Anchor,
    signed: Vec<u8>,
}

impl SignedCatalog {
    pub(crate) fn open(
        signed: Vec<u8>,
        key: &ContainerKey,
        wrapped_metadata_key: &[u8],
        signers: &[DevicePublicKeys],
    ) -> Result<Self, Error> {
        let scope = key.scope();
        let (manifest, anchor, _) = Manifest::open(&signed, &scope, None, &[], |head| {
            signers.iter().find(|keys| keys.device() == head.signer)
        })?;
        // `Manifest::open` chỉ đòi cùng két; ở đây phải cùng cả epoch.
        if manifest.head().scope != scope {
            return Err(CryptoError::ContextMismatch.into());
        }
        // Chữ ký không nói gì về khóa két: khóa của một két khác cùng ID và epoch
        // vẫn đi tới đây được, rồi không mở nổi ảnh nào.
        // Khóa siêu dữ liệu cũng vậy: bọc đúng chưa chắc là khóa đã dùng.
        let metadata_key = key.unwrap_metadata_key(wrapped_metadata_key)?;
        for entry in manifest.entries() {
            key.unwrap_file_key(&entry.wrapped_key, &entry.file)?;
            metadata_key.open(&entry.file, &entry.sealed_metadata)?;
        }
        Ok(Self {
            manifest,
            anchor,
            signed,
        })
    }
}

/// Danh mục, mốc, rồi mới tới khóa: có tệp khóa nghĩa là có trọn két.
#[allow(clippy::too_many_arguments)]
pub(crate) fn establish<D: Disk, A: AnchorStore>(
    disk: D,
    held: Arc<Held>,
    key: ContainerKey,
    mut ring: KeyRing,
    catalog: SignedCatalog,
    secrets: &Secrets<'_>,
    anchors: A,
    signers: &[DevicePublicKeys],
) -> Result<Store<D, A>, Error> {
    let SignedCatalog {
        manifest: catalog,
        anchor,
        signed,
    } = catalog;
    ring.set_password(&key, secrets.password, secrets.cost)?;
    ring.set_recovery(&key, secrets.recovery)?;
    if secrets.device.is_some() {
        ring.set_device(&key, secrets.device)?;
    }
    let metadata_key = key.unwrap_metadata_key(&ring.metadata_key)?;
    CATALOG
        .replace(&disk, &signed)
        .map_err(|error| match error {
            // Chưa có tệp khóa thì chưa có két, không có gì để mở lại.
            Error::ReopenRequired => Error::Io,
            other => other,
        })?;
    anchors.save(&anchor.to_bytes())?;
    // Bản sao chưa ghi được thì két vẫn đã có; thay đổi kế tiếp ghi lại.
    let ring_written = KEYS.establish(&disk, &ring.encode())?;
    Ok(Store {
        disk,
        held,
        anchors,
        key,
        metadata_key,
        ring,
        ring_written,
        catalog,
        signed,
        catalog_written: true,
        anchor,
        anchor_saved: true,
        anchored: true,
        uncertain: false,
        copy_ahead: false,
        signers: signers.to_vec(),
    })
}
