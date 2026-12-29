//! Két đang mở và mọi thay đổi trong đó.

mod rotation;
pub use rotation::RotationReport;

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use duovault_vault_crypto::backup::{self, BackupSlots};
use duovault_vault_crypto::file::{
    EncryptedDigest, EncryptedFile, FileContext, ReadAt, rotation::verify_exact,
};
use duovault_vault_crypto::grant::{DeviceIdentity, DevicePublicKeys};
use duovault_vault_crypto::keys::{ContainerKey, FileKey, MetadataKey};
use duovault_vault_crypto::manifest::{Anchor, Change, Entry, MAX_MANIFEST_LEN, Manifest, Trust};
use duovault_vault_crypto::slots::{DeviceWrapKey, PasswordCost, RecoveryKey, open_with_password};
use duovault_vault_crypto::vault::VaultSource;
use duovault_vault_crypto::{ContainerId, ContainerKind, Error as CryptoError, FileId, Scope};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::Error;
use crate::disk::{Dir, Disk, Held};
use crate::files::{
    CATALOG, KEYS, Loaded, clear_generation, generation_files, key_epochs, name_in_epoch,
    object_name, part_name, scoped_name,
};
use crate::import::{self, Import, KEEP_FREE, NewFile, SealedImport};
use crate::ring::{KeyRing, MAX_RING_LEN};
use crate::{TrustRecord, TrustState};

/// One opened ciphertext source pinned to its signed catalog entry. It can
/// outlive the store mutex, but exposes neither the key nor plaintext.
pub struct PreparedCheck<R> {
    source: R,
    digest: EncryptedDigest,
    context: FileContext,
    key: FileKey,
}

impl<R: ReadAt> PreparedCheck<R> {
    /// Verify the same sequential ciphertext bytes against both AEAD and the
    /// signed digest, using the bounded zeroizing crypto reader.
    ///
    /// # Errors
    /// Authentication, malformed ciphertext, or I/O errors.
    pub fn verify(self) -> Result<(), Error> {
        Ok(verify_exact(
            self.source,
            self.digest,
            &self.context,
            &self.key,
        )?)
    }
}

/// Nơi giữ mốc: Keychain hoặc Keystore, **ngoài** thư mục két, để ai chép lại thư
/// mục cũ vào máy thì bị phát hiện.
pub trait AnchorStore {
    /// `None` khi chưa có hoặc đã mất.
    ///
    /// # Errors
    /// Khi kho không đọc được lúc này, ví dụ máy đang khóa. Khác với mất mốc.
    fn load(&self) -> Result<Option<Vec<u8>>, Error>;
    /// Atomic durable compare-and-swap of the entire trusted record. A lost
    /// response or other error may have applied the replacement: callers must
    /// reload before resolving, and may not emulate this with load plus save.
    ///
    /// # Errors
    /// Store unavailable or outcome not known. `load` must read the authoritative
    /// durable record, never a potentially stale cache. `Ok(false)` means exact
    /// comparison failed and this call did not change the record.
    fn compare_and_swap(&self, expected: Option<&[u8]>, replacement: &[u8]) -> Result<bool, Error>;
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
    selected: Option<TrustState>,
    record: Option<TrustRecord>,
    record_bytes: Option<Vec<u8>>,
    catalog: Loaded<(Manifest, Anchor, Trust)>,
}

impl<D: Disk> LockedVault<D> {
    /// # Errors
    /// [`Error::NoVault`] khi máy chưa có két hoặc lần tạo, khôi phục trước chưa
    /// xong; [`Error::Damaged`] khi cả hai bản khóa đều hỏng; [`Error::Io`] khi
    /// chưa đọc được lúc này; [`Error::InUse`] khi két đang mở.
    pub fn open(
        disk: D,
        anchors: &impl AnchorStore,
        signers: &[DevicePublicKeys],
    ) -> Result<Self, Error> {
        let held = disk.lease().take()?;
        let epochs = key_epochs(&disk)?;
        if epochs.is_empty() {
            return Err(Error::NoVault);
        }
        let record_bytes = anchors.load()?;
        let record = record_bytes
            .as_deref()
            .and_then(|bytes| TrustRecord::from_bytes(bytes).ok());
        let (ring, catalog, selected) = if let Some(record) = record {
            let current = record.current();
            // A complete pending successor wins; an unavailable read is not
            // evidence that the successor is absent.
            let next = record.next().map(|state| {
                load_candidate(
                    &disk,
                    Some(state),
                    Some(current.anchor()),
                    state.anchor().scope().epoch(),
                    signers,
                )
                .and_then(|(ring, catalog)| {
                    if state.anchor().scope().epoch() != current.anchor().scope().epoch() {
                        verify_inventory(&disk, &catalog.value.0)?;
                    }
                    Ok((ring, catalog, Some(state)))
                })
            });
            match next {
                Some(Ok(loaded)) => loaded,
                Some(Err(
                    Error::Io
                    | Error::StorageFull
                    | Error::ReopenRequired
                    | Error::Crypto(CryptoError::Io),
                )) => {
                    return Err(Error::ReopenRequired);
                }
                _ => {
                    let (ring, catalog) = load_candidate(
                        &disk,
                        Some(current),
                        None,
                        current.anchor().scope().epoch(),
                        signers,
                    )?;
                    (ring, catalog, Some(current))
                }
            }
        } else {
            // Missing, damaged or legacy marker: only a read-only candidate.
            // No automatic trust and no deletion of any epoch.
            let epoch = *epochs.last().ok_or(Error::NoVault)?;
            let (ring, catalog) = load_candidate(&disk, None, None, epoch, signers)?;
            (ring, catalog, None)
        };
        Ok(Self {
            disk,
            held,
            ring: ring.value,
            ring_intact: ring.same,
            selected,
            record,
            record_bytes,
            catalog,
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
        // Credential derivation and catalog selection were based on this
        // exact secure-record snapshot; do not continue after a concurrent CAS.
        if anchors.load()? != self.record_bytes {
            return Err(Error::ReopenRequired);
        }
        let scope = self.ring.scope;
        let metadata_key = key.unwrap_metadata_key(&self.ring.metadata_key)?;
        let loaded = self.catalog;
        let (catalog, anchor, trust) = loaded.value;
        // Reverify the selected bytes with the caller's current signer set.
        let (_, checked, _) = Manifest::open(
            &loaded.bytes,
            &scope,
            self.selected.map(TrustState::anchor).as_ref(),
            &[],
            |head| signers.iter().find(|keys| keys.device() == head.signer),
        )?;
        if checked != anchor || catalog.head().scope != scope {
            return Err(CryptoError::ContextMismatch.into());
        }
        let anchored = trust == Trust::Anchored && self.selected.is_some();
        let anchor_saved = self.record.is_some_and(|r| r.next().is_none());
        let selected = self.selected;
        // A new epoch is not finalized until all stored ciphertext opens with
        // its actual new keys and metadata, not merely the signed digest.
        if self.record.is_some_and(|r| {
            r.next().is_some_and(|next| {
                self.selected == Some(next)
                    && next.anchor().scope().epoch() != r.current().anchor().scope().epoch()
            })
        }) {
            verify_generation(&self.disk, &key, &metadata_key, &catalog)?;
        }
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
            anchor_saved,
            trust: self.record,
            trust_bytes: self.record_bytes,
            selected,
            anchor,
            anchored,
            uncertain: false,
            cleanup_pending: false,
            signers: signers.to_vec(),
        };
        store.cleanup_pending =
            !generation_files(&store.disk, |epoch| epoch != scope.epoch())?.is_empty();
        let needs_repair = !(store.ring_written && store.catalog_written);
        let mut report = Report {
            repaired: false,
            ..Report::default()
        };
        // Sửa bản sao trước khi dọn, để không bản nào còn nhắc tới tệp sắp xóa.
        let settled = anchored && store.settle().is_ok();
        if store.uncertain {
            return Err(Error::ReopenRequired);
        }
        report.repaired = needs_repair && store.catalog_written && store.ring_written;
        // The exact secure marker + durable repaired pair now authorizes
        // cleanup even when recovery originally found the matching copy.
        // Neither an old copy nor a missing marker can reach this path.
        store.inspect(settled, &mut report)?;
        if settled {
            CATALOG.at(scope.epoch()).clear_partial(&store.disk);
            KEYS.at(scope.epoch()).clear_partial(&store.disk);
        }
        Ok((store, report))
    }
}

type Candidate = (Loaded<KeyRing>, Loaded<(Manifest, Anchor, Trust)>);

fn load_candidate<D: Disk>(
    disk: &D,
    expected: Option<TrustState>,
    previous: Option<Anchor>,
    epoch: u64,
    signers: &[DevicePublicKeys],
) -> Result<Candidate, Error> {
    let ring = KEYS
        .at(epoch)
        .read(disk, MAX_RING_LEN, |bytes| {
            if expected.is_some_and(|state| !state.matches_ring(bytes)) {
                return Err(CryptoError::RolledBack.into());
            }
            let ring = KeyRing::decode(bytes)?;
            if ring.scope.epoch() != epoch
                || expected.is_some_and(|state| state.anchor().scope() != ring.scope)
            {
                return Err(CryptoError::ContextMismatch.into());
            }
            Ok(ring)
        })
        .map_err(unreadable)?;
    let scope = ring.value.scope;
    let catalog = CATALOG
        .at(epoch)
        .read(disk, MAX_MANIFEST_LEN, |bytes| {
            let opened = Manifest::open(
                bytes,
                &scope,
                previous.or(expected.map(TrustState::anchor)).as_ref(),
                &[],
                |head| signers.iter().find(|keys| keys.device() == head.signer),
            )?;
            if opened.0.head().scope != scope
                || expected.is_some_and(|state| opened.1 != state.anchor())
            {
                return Err(CryptoError::RolledBack.into());
            }
            Ok(opened)
        })
        .map_err(unreadable)?;
    Ok((ring, catalog))
}

fn verify_inventory<D: Disk>(disk: &D, catalog: &Manifest) -> Result<(), Error> {
    let epoch = catalog.head().scope.epoch();
    let mut buffer = vec![0; 256 * 1024];
    for entry in catalog.entries() {
        if entry.file.scope != catalog.head().scope {
            return Err(CryptoError::ContextMismatch.into());
        }
        let source = disk
            .open(
                Dir::Objects,
                &scoped_name(epoch, &object_name(&entry.file.file)),
            )
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    Error::Damaged
                } else {
                    e.into()
                }
            })?;
        if source.len()? != entry.digest.encrypted_len {
            return Err(Error::Damaged);
        }
        let mut hash = Sha256::new();
        let mut offset = 0;
        while offset < entry.digest.encrypted_len {
            let count = usize::try_from(entry.digest.encrypted_len - offset)
                .unwrap_or(usize::MAX)
                .min(buffer.len());
            source.read_exact_at(offset, &mut buffer[..count])?;
            hash.update(&buffer[..count]);
            offset += count as u64;
        }
        if hash.finalize().as_slice() != entry.digest.encrypted_sha256 {
            return Err(CryptoError::Authentication.into());
        }
    }
    Ok(())
}

fn verify_generation<D: Disk>(
    disk: &D,
    key: &ContainerKey,
    metadata: &MetadataKey,
    catalog: &Manifest,
) -> Result<(), Error> {
    for entry in catalog.entries() {
        if entry.file.scope != catalog.head().scope {
            return Err(CryptoError::ContextMismatch.into());
        }
        let file_key = key.unwrap_file_key(&entry.wrapped_key, &entry.file)?;
        metadata.open(&entry.file, &entry.sealed_metadata)?;
        let source = disk.open(
            Dir::Objects,
            &scoped_name(key.scope().epoch(), &object_name(&entry.file.file)),
        )?;
        verify_exact(source, entry.digest, &entry.file, &file_key)?;
    }
    Ok(())
}

/// Probe storage without deriving any key or trusting disk contents.
/// A damaged or partial vault must not be overwritten by fresh creation.
///
/// # Errors
/// Damaged storage or I/O failure.
pub fn vault_exists<D: Disk>(disk: &D) -> Result<bool, Error> {
    if !key_epochs(disk)?.is_empty() {
        Ok(true)
    } else if !disk.list(Dir::Objects)?.is_empty() {
        Err(Error::Damaged)
    } else {
        Ok(false)
    }
}

/// Thư mục chưa có gì của một két. Hỏi trước khi thay khóa thiết bị: mất cả hai tệp
/// khóa mà còn ảnh thì tạo két không được, và khóa cũ vẫn có thể cần tới.
///
/// # Errors
/// [`Error::AlreadyExists`]; lỗi của hệ tệp.
pub fn ensure_vacant<D: Disk>(disk: &D) -> Result<(), Error> {
    if !key_epochs(disk)?.is_empty() || !disk.list(Dir::Objects)?.is_empty() {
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

// Ba bản ghi phải bền (hai cặp tệp, mốc); còn cờ tin cậy, chưa rõ kết quả, dọn epoch.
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
    trust: Option<TrustRecord>,
    trust_bytes: Option<Vec<u8>>,
    selected: Option<TrustState>,
    anchored: bool,
    /// Một lần đổi tên không rõ kết quả: thứ trong bộ nhớ có thể cũ hơn đĩa.
    uncertain: bool,
    cleanup_pending: bool,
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
        establish(
            disk,
            held,
            key,
            ring,
            catalog,
            secrets,
            anchors,
            signers,
            Establish::Create,
        )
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

    /// Hai cặp tệp và mốc chính xác đã bền, không còn epoch thừa cần dọn.
    /// Không đồng nghĩa từng ảnh còn nguyên; kiểm từng ảnh bằng `check`.
    /// Pending chỉ cho phép khôi phục một trong hai trạng thái đã ghi trong mốc.
    #[must_use]
    pub const fn is_settled(&self) -> bool {
        self.anchored
            && !self.uncertain
            && !self.cleanup_pending
            && self.anchor_saved
            && self.catalog_written
            && self.ring_written
    }

    /// Thử ghi nốt những gì [`Self::is_settled`] còn thiếu.
    ///
    /// # Errors
    /// Khi vẫn chưa ghi được hoặc chưa xác định được mốc. Có thể đã ghi
    /// một phần; đọc lại khi kết quả chưa rõ.
    pub fn retry_pending(&mut self) -> Result<(), Error> {
        self.ready()
    }

    /// Nhận danh mục hiện tại làm mốc. Chỉ gọi khi người dùng đã xác nhận đây là
    /// bản mới nhất, tốt nhất là đối chiếu với một máy khác.
    ///
    /// # Errors
    /// Khi chưa lưu được mốc.
    pub fn trust_current(&mut self, expected_head_hash: [u8; 32]) -> Result<(), Error> {
        // The app must obtain this hash via independent, authenticated cross-
        // check. Supplying the hash displayed by an untrusted catalog is NOT
        // proof, and this API does not authenticate the external channel.
        if self.uncertain
            || self.anchored
            || self.trust.is_some()
            || self.anchor.head_hash() != expected_head_hash
        {
            return Err(CryptoError::ContextMismatch.into());
        }
        verify_generation(&self.disk, &self.key, &self.metadata_key, &self.catalog)?;
        let epoch = self.key.scope().epoch();
        CATALOG.at(epoch).replace(&self.disk, &self.signed)?;
        KEYS.at(epoch).replace(&self.disk, &self.ring.encode())?;
        sync_moved(&self.disk)?;
        let state = TrustState::new(self.anchor, 1, &self.ring.encode())?;
        self.cas(TrustRecord::committed(state))?;
        self.selected = Some(state);
        self.anchored = true;
        self.anchor_saved = true;
        self.catalog_written = true;
        self.ring_written = true;
        Ok(())
    }

    /// Bắt đầu nhập. Có thể chạy nhiều lần nhập cùng lúc; chỗ trống được tính
    /// chung.
    ///
    /// # Errors
    /// [`Error::StorageFull`] khi không đủ chỗ cho **cả** tệp.
    pub fn start_import(&self, new: &NewFile<'_>) -> Result<Import<D>, Error> {
        self.writable()?;
        if !self.is_settled() {
            return Err(Error::ReopenRequired);
        }
        import::start(self, new, KEEP_FREE + self.signed.len() as u64)
    }

    /// Đưa các tệp đã kiểm vào két, tất cả hoặc không tệp nào: ảnh gốc và ảnh thu
    /// nhỏ của nó không bao giờ lẻ cặp.
    ///
    /// Chỉ khi hàm này trả `Ok` **và** [`Self::is_settled`] app mới được hỏi xóa
    /// bản gốc trong thư viện.
    ///
    /// # Errors
    /// [`Error::ReopenRequired`] khi đã chuẩn bị mốc nhưng ghi cặp danh mục lỗi,
    /// kể cả hết chỗ: cần mở lại để biết cặp nào có hiệu lực. Lỗi chắc chắn trước
    /// chuẩn bị không thay danh mục.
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
        if result.is_err() && !self.uncertain {
            for file in &files {
                let _ = self.disk.remove(
                    Dir::Objects,
                    &scoped_name(self.key.scope().epoch(), &object_name(&file.file())),
                );
            }
        }
        result
    }

    fn store_objects(&self, files: &[SealedImport<D>]) -> Result<(), Error> {
        for file in files {
            let id = file.file();
            self.disk.rename(
                (
                    Dir::Incoming,
                    &scoped_name(self.key.scope().epoch(), &part_name(&id)),
                ),
                (
                    Dir::Objects,
                    &scoped_name(self.key.scope().epoch(), &object_name(&id)),
                ),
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
        if !self.is_settled() {
            return Ok(CommitStatus::Unsettled);
        }
        for file in gone {
            // Sót lại thì lần mở sau dọn như tệp lạ.
            let _ = self.disk.remove(
                Dir::Objects,
                &scoped_name(self.key.scope().epoch(), &object_name(file)),
            );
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
        let (stored, entry) = self.open_entry(file)?;
        let key = self.key.unwrap_file_key(&entry.wrapped_key, &entry.file)?;
        Ok(EncryptedFile::open(stored, &key, &entry.file)?)
    }

    fn open_entry(&self, file: &FileId) -> Result<(D::Reader, &Entry), Error> {
        let entry = self.catalog.find(file).ok_or(Error::NotFound)?;
        let stored = self
            .disk
            .open(
                Dir::Objects,
                &scoped_name(self.key.scope().epoch(), &object_name(file)),
            )
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::NotFound => Error::Damaged,
                _ => error.into(),
            })?;
        if stored.len()? != entry.digest.encrypted_len {
            return Err(Error::Damaged);
        }
        Ok((stored, entry))
    }

    /// Pin a reader, key and signed digest for a full check without retaining
    /// the Store borrow. It does not return any plaintext or reusable key.
    ///
    /// # Errors
    /// Missing or wrong-length file, unavailable storage, or invalid wrapping.
    pub fn prepare_check(&self, file: &FileId) -> Result<PreparedCheck<D::Reader>, Error> {
        let (source, entry) = self.open_entry(file)?;
        let key = self.key.unwrap_file_key(&entry.wrapped_key, &entry.file)?;
        Ok(PreparedCheck {
            source,
            digest: entry.digest,
            context: entry.file,
            key,
        })
    }

    /// Đọc và xác thực trọn một tệp, kể cả digest đã ký.
    ///
    /// # Errors
    /// Như [`Self::open`], hoặc digest không khớp.
    pub fn check(&self, file: &FileId) -> Result<(), Error> {
        self.prepare_check(file)?.verify()
    }

    /// Đổi mật khẩu. `Ok` nghĩa là không bản nào trên máy còn khe của mật khẩu cũ;
    /// bản sao lưu cũ thì vẫn còn, phải tạo lại.
    ///
    /// # Errors
    /// Khi lỗi trước prepare, mật khẩu cũ vẫn là mật khẩu. [`Error::ReopenRequired`]
    /// nghĩa là có thể đã ghi khe hoặc mốc pending; mở lại để xác định.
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
        if !self.is_settled() {
            return Err(Error::ReopenRequired);
        }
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
        self.writable()?;
        if !self.is_settled() {
            return Err(Error::ReopenRequired);
        }
        self.catalog.find(file).ok_or(Error::NotFound)?;
        Ok(self.disk.open(
            Dir::Objects,
            &scoped_name(self.key.scope().epoch(), &object_name(file)),
        )?)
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

    fn cas(&mut self, replacement: TrustRecord) -> Result<(), Error> {
        let next = replacement.to_bytes();
        let old = self.trust_bytes.as_deref();
        let result = self.anchors.compare_and_swap(old, &next);
        match result {
            Ok(true) => {}
            Ok(false) => {
                self.uncertain = true;
                return Err(Error::ReopenRequired);
            }
            Err(_) => match self.anchors.load() {
                Ok(Some(ref actual)) if actual == &next => {}
                Ok(actual) if actual.as_deref() == old => return Err(Error::Io),
                _ => {
                    self.uncertain = true;
                    return Err(Error::ReopenRequired);
                }
            },
        }
        self.trust_bytes = Some(next);
        self.trust = Some(replacement);
        Ok(())
    }

    fn prepare(&mut self, state: TrustState) -> Result<(), Error> {
        let old = self.trust.ok_or(Error::Unanchored)?;
        self.cas(old.prepare(state)?)?;
        self.anchor_saved = false;
        Ok(())
    }

    fn settle(&mut self) -> Result<(), Error> {
        match self.anchors.load() {
            Ok(actual) if actual == self.trust_bytes => {}
            Ok(_) => {
                self.uncertain = true;
                return Err(Error::ReopenRequired);
            }
            Err(error) => {
                self.anchor_saved = false;
                return Err(error);
            }
        }
        let epoch = self.key.scope().epoch();
        let pending = self.trust.is_some_and(|trust| trust.next().is_some());
        // A pending state is repaired into BOTH durable copies before changing
        // the marker. A visible copy after a failed rename/sync is not durable.
        if pending || !self.catalog_written {
            CATALOG.at(epoch).replace(&self.disk, &self.signed)?;
            self.catalog_written = true;
        }
        if pending || !self.ring_written {
            KEYS.at(epoch).replace(&self.disk, &self.ring.encode())?;
            self.ring_written = true;
        }
        if pending {
            let state = self.selected.ok_or(Error::Unanchored)?;
            let record = self.trust.ok_or(Error::Unanchored)?;
            // Ordinary catalog/credential updates may retain damaged objects.
            // Only publication of a different generation requires a complete
            // authenticated inventory. Restore verifies its full inventory
            // before preparing the marker.
            if state.anchor().scope().epoch() != record.current().anchor().scope().epoch() {
                verify_generation(&self.disk, &self.key, &self.metadata_key, &self.catalog)?;
            }
            sync_moved(&self.disk)?;
            self.cas(record.select(state)?)?;
        }
        self.anchor_saved = self.trust.is_some_and(|trust| trust.next().is_none());
        if self.anchor_saved && self.cleanup_pending {
            // The final exact marker proves publication already verified the
            // new generation. Later per-object damage cannot roll it back or
            // authorize obsolete keys. Recheck the marker before deleting any abandoned
            // namespace, whether previous or an uncommitted future staging.
            if self.anchors.load()? != self.trust_bytes {
                self.uncertain = true;
                return Err(Error::ReopenRequired);
            }
            clear_generation(&self.disk, |other| other != epoch)?;
            self.cleanup_pending = false;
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
        let (catalog, anchor, _) =
            Manifest::open(&signed, &self.key.scope(), Some(&self.anchor), &[], |_| {
                Some(identity)
            })?;
        let generation = self.selected.ok_or(Error::Unanchored)?.key_generation();
        let next = TrustState::new(anchor, generation, &self.ring.encode())?;
        self.prepare(next)?;
        // From this point, a newer copy may be on disk. Do not delete newly
        // imported objects or overwrite the candidate after ambiguous I/O.
        if CATALOG
            .at(self.key.scope().epoch())
            .replace(&self.disk, &signed)
            .is_err()
        {
            self.uncertain = true;
            return Err(Error::ReopenRequired);
        }
        self.catalog = catalog;
        self.signed = signed;
        self.anchor = anchor;
        self.selected = Some(next);
        self.catalog_written = true;
        let _ = self.settle();
        if self.uncertain {
            Err(Error::ReopenRequired)
        } else {
            Ok(())
        }
    }

    fn replace_ring(
        &mut self,
        change: impl FnOnce(&mut KeyRing, &ContainerKey) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.ready()?;
        let mut ring = self.ring.clone();
        change(&mut ring, &self.key)?;
        let generation = self
            .selected
            .ok_or(Error::Unanchored)?
            .key_generation()
            .checked_add(1)
            .ok_or(CryptoError::LimitExceeded)?;
        let next = TrustState::new(self.anchor, generation, &ring.encode())?;
        self.prepare(next)?;
        if KEYS
            .at(self.key.scope().epoch())
            .replace(&self.disk, &ring.encode())
            .is_err()
        {
            self.uncertain = true;
            return Err(Error::ReopenRequired);
        }
        self.ring = ring;
        self.selected = Some(next);
        self.ring_written = true;
        if self.settle().is_err() {
            self.uncertain = true;
            return Err(Error::ReopenRequired);
        }
        Ok(())
    }

    fn inspect(&self, may_remove: bool, report: &mut Report) -> Result<(), Error> {
        let epoch = self.key.scope().epoch();
        if may_remove {
            if self.anchors.load()? != self.trust_bytes {
                return Err(Error::ReopenRequired);
            }
            for (name, _) in self.disk.list(Dir::Incoming)? {
                if name_in_epoch(epoch, &name) {
                    report.removed_partial +=
                        usize::from(self.disk.remove(Dir::Incoming, &name).is_ok());
                }
            }
        }
        let mut stored: BTreeMap<String, u64> = self
            .disk
            .list(Dir::Objects)?
            .into_iter()
            .filter(|(name, _)| name_in_epoch(epoch, name))
            .collect();
        for entry in self.catalog.entries() {
            match stored.remove(&scoped_name(epoch, &object_name(&entry.file.file))) {
                None => report.missing.push(entry.file.file),
                Some(len) if len != entry.digest.encrypted_len => {
                    report.damaged.push(entry.file.file);
                }
                // Không đọc nội dung ở đây: mở két phải nhanh dù két lớn cỡ nào.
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

/// Fresh creation is independently authorized by the app. An ordinary
/// restored backup without a trusted exact marker stays read-only.
pub(crate) enum Establish {
    Create,
    Restore {
        observed: Option<Vec<u8>>,
        paired: bool,
    },
}

pub(crate) fn restore_preflight(
    observed: Option<&[u8]>,
    incoming: Anchor,
) -> Result<Option<TrustRecord>, Error> {
    let Some(record) = observed.and_then(|bytes| TrustRecord::from_bytes(bytes).ok()) else {
        return Ok(None);
    };
    if record.next().is_some() {
        return Err(Error::ReopenRequired);
    }
    let current = record.current().anchor();
    if current != incoming {
        if current.scope().same_container(&incoming.scope()) {
            // A bare restored manifest is not proof of a newer trusted chain.
            return Err(CryptoError::RolledBack.into());
        }
        return Err(CryptoError::ContextMismatch.into());
    }
    Ok(Some(record))
}

/// Publish a newly created or restored vault only after a complete durable
/// generation; the external trusted marker is the commit authority.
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
    mode: Establish,
) -> Result<Store<D, A>, Error> {
    let SignedCatalog {
        manifest: catalog,
        anchor,
        signed,
    } = catalog;
    let observed = anchors.load()?;
    let (create, prior) = match mode {
        Establish::Create => {
            if observed.is_some() {
                return Err(Error::AlreadyExists);
            }
            (true, None)
        }
        Establish::Restore {
            observed: expected,
            paired,
        } => {
            if observed != expected {
                return Err(Error::ReopenRequired);
            }
            (paired, restore_preflight(observed.as_deref(), anchor)?)
        }
    };
    ring.set_password(&key, secrets.password, secrets.cost)?;
    ring.set_recovery(&key, secrets.recovery)?;
    if secrets.device.is_some() {
        ring.set_device(&key, secrets.device)?;
    }
    let metadata_key = key.unwrap_metadata_key(&ring.metadata_key)?;
    verify_generation(&disk, &key, &metadata_key, &catalog)?;
    // Restore may retain remnants of earlier epochs even though no committed
    // key pair exists on the destination. Detect them before publication so
    // a failed inventory cannot be reported as settled. Only settle(), with
    // an exact trusted durable marker, may remove them.
    let cleanup_pending =
        !generation_files(&disk, |epoch| epoch != key.scope().epoch())?.is_empty();
    let mut store = Store {
        disk,
        held,
        anchors,
        key,
        metadata_key,
        ring,
        ring_written: false,
        catalog,
        signed,
        catalog_written: false,
        anchor,
        anchor_saved: false,
        trust: prior,
        trust_bytes: observed,
        selected: None,
        anchored: false,
        uncertain: false,
        cleanup_pending,
        signers: signers.to_vec(),
    };
    let epoch = store.key.scope().epoch();
    let generation = match prior {
        Some(record) => record
            .current()
            .key_generation()
            .checked_add(1)
            .ok_or(CryptoError::LimitExceeded)?,
        None => 1,
    };
    let state = TrustState::new(anchor, generation, &store.ring.encode())?;
    if prior.is_some() {
        store.prepare(state)?;
    }
    CATALOG
        .at(epoch)
        .replace(&store.disk, &store.signed)
        .map_err(|_| Error::ReopenRequired)?;
    store.catalog_written = true;
    KEYS.at(epoch)
        .replace(&store.disk, &store.ring.encode())
        .map_err(|_| Error::ReopenRequired)?;
    store.ring_written = true;
    sync_moved(&store.disk).map_err(|_| Error::ReopenRequired)?;
    if prior.is_some() {
        store.selected = Some(state);
        store.anchored = true;
        store.settle().map_err(|_| Error::ReopenRequired)?;
    } else if create {
        store
            .cas(TrustRecord::committed(state))
            .map_err(|_| Error::ReopenRequired)?;
        store.selected = Some(state);
        store.anchored = true;
        store.anchor_saved = true;
    }
    // Ordinary restore with no exact trusted anchor deliberately returns
    // unanchored, read-only; no automatic advancement from backup bytes.
    Ok(store)
}
